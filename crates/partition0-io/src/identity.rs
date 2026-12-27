//! Partition 0 boot identity, `REPORT_DATA` builder, and test evidence verifier.
//!
//! Implements `KM01-boot-identity-report-data` per `docs/skyuos-design.md`
//! §6.5 and §8.1:
//! - [`BootIdentity`] holds one X25519 HPKE recipient key pair and one Ed25519
//!   signing key pair generated once at boot from an injected
//!   [`EntropySource`]. Private keys never leave the opaque
//!   [`HpkeRecipientHandle`] / [`SigningKeyHandle`] types, are redacted from
//!   `Debug`, and are zeroized on drop (`aws-lc-rs` backs host
//!   [`HpkeRecipientHandle`] via `EVP_PKEY` freed with `OPENSSL_free`; bare
//!   metal backs it with constant-time blinded dual-checked X25519 from
//!   [`crate::x25519_blinded`]).
//! - [`SigningKeyHandle::sign`] enforces verify-after-sign (§8.1 DFA
//!   mitigation) using strict Ed25519 verification (`ed25519-dalek`) before
//!   returning any signature. Host `SigningKeyHandle` intentionally remains on
//!   `ed25519-dalek` because `aws-lc-sys` 0.48.0 `ed25519_verify_internal`
//!   implements RFC 8032 §5.1.7 canonical-`S` verification without rejecting
//!   small-order `A`/`R` points, so it cannot guarantee `verify_strict` parity;
//!   `KM05` scopes the host `aws-lc-rs` migration to HPKE / X25519.
//! - [`compute_report_data`] implements the exact §8.1 SHA-512 formula over
//!   `hv_abi::p0::AttestationProtocolTag` (`"skyuos/p0-kms/v1"` and
//!   `"skyuos/p0-coord/v1"`), reusing [`hv_abi::p0::AttestationReq`] and
//!   [`hv_abi::p0::ATTESTATION_MAX_PUBKEY_LEN`] directly.
//! - [`AttestationEvidence`], [`EvidencePolicy`], [`TestEvidenceSigner`], and
//!   [`TestEvidenceVerifier`] provide an evidence container and policy-checking
//!   verifier for test evidence used by downstream mock KMS and coordinator
//!   tests.

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hv_abi::hypercall::HvStatus;
pub use hv_abi::p0::{
    AttestationProtocolTag, AttestationReq, AttestationRespHeader, ATTESTATION_MAX_PUBKEY_LEN,
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::x25519_blinded::{
    x25519_basepoint_blinded_dual_check, x25519_blinded_dual_check, X25519BlindedError,
    X25519_BLINDING_MASK_LEN,
};

/// Byte length of SHA-512 `REPORT_DATA`, matching [`AttestationRespHeader::report_data`].
///
/// `hv-abi` declares `report_data: [u8; 64]` without a named length constant;
/// the compile-time assertion below keeps this constant locked to the ABI.
pub const REPORT_DATA_LEN: usize = 64;

/// Byte length of the attestation challenge nonce, matching [`AttestationReq::nonce`].
pub const NONCE_LEN: usize = 32;

/// Byte length of the TLS exporter binding value, matching [`AttestationReq::tls_exporter`].
pub const TLS_EXPORTER_LEN: usize = 32;

/// Byte length of an X25519 public key or shared secret.
pub const X25519_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 public key.
pub const ED25519_PUBKEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Byte length of the measured launch digest (SHA-384, matching SEV-SNP
/// `MEASUREMENT` and TDX `MRTD`).
pub const LAUNCH_DIGEST_LEN: usize = 48;

/// Measured outer CVM + Partition 0 launch digest.
pub type LaunchDigest = [u8; LAUNCH_DIGEST_LEN];

/// Domain-separation prefix for deriving the X25519 and Ed25519 boot seeds from
/// a 32-byte master seed.
const BOOT_SEED_DOMAIN: &[u8] = b"skyuos/p0-boot-identity/v1";

/// Sub-domain label for deriving the bare-metal HPKE blinding key from the
/// boot master seed without altering the `hpke`/`signing` key pair outputs.
const BOOT_BLINDING_LABEL: &[u8] = b"hpke-blinding";

/// Domain-separation prefix for ratcheting per-call bare-metal X25519 blinding masks.
const BLINDING_RATCHET_DOMAIN: &[u8] = b"skyuos/p0-hpke-blinding/v1";

/// Domain-separation prefix for the canonical [`AttestationEvidence`] signing payload.
const EVIDENCE_SIGNING_DOMAIN: &[u8] = b"skyuos/test-evidence/v1";

/// Fixed byte length of [`AttestationEvidence::signing_payload`].
pub const EVIDENCE_SIGNING_PAYLOAD_LEN: usize =
    EVIDENCE_SIGNING_DOMAIN.len() + 4 + LAUNCH_DIGEST_LEN + 8 + 1 + 1 + REPORT_DATA_LEN;

// Keep local ABI-mirror constants type-checked against `hv-abi`.
const _: () = {
    let hdr = AttestationRespHeader {
        tee_kind: 0,
        protocol_tag: 0,
        evidence_len: 0,
        reserved: 0,
        report_data: [0u8; REPORT_DATA_LEN],
    };
    let req = AttestationReq {
        protocol_tag: 0,
        hpke_pubkey_len: 0,
        signing_pubkey_len: 0,
        reserved0: 0,
        hpke_pubkey: [0u8; ATTESTATION_MAX_PUBKEY_LEN],
        signing_pubkey: [0u8; ATTESTATION_MAX_PUBKEY_LEN],
        reserved1: [0u8; 6],
        nonce: [0u8; NONCE_LEN],
        tls_exporter: [0u8; TLS_EXPORTER_LEN],
    };
    let _ = (hdr, req);
};

/// Errors produced by [`BootIdentity`], key handles, and `REPORT_DATA` helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// The injected [`EntropySource`] failed to provide random bytes.
    EntropyFailed,
    /// Entropy or key-agreement output was degenerate (all-zero or non-contributory).
    DegenerateKey,
    /// Dual-execution DFA verification detected mismatched outputs.
    FaultDetected,
    /// Verify-after-sign detected that the produced signature failed verification.
    SigningVerificationFailed,
    /// A public key slice was empty or longer than [`ATTESTATION_MAX_PUBKEY_LEN`].
    InvalidPublicKeyLength,
    /// A public key or signature failed format or cryptographic verification.
    InvalidSignature,
    /// An [`AttestationReq`] failed `hv-abi` validation.
    AbiValidation(HvStatus),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyFailed => f.write_str("entropy source failed"),
            Self::DegenerateKey => f.write_str("degenerate cryptographic key or shared secret"),
            Self::FaultDetected => {
                f.write_str("fault detected during dual-execution cryptographic check")
            }
            Self::SigningVerificationFailed => {
                f.write_str("verify-after-sign check failed for generated signature")
            }
            Self::InvalidPublicKeyLength => write!(
                f,
                "invalid public key length (expected 1..={ATTESTATION_MAX_PUBKEY_LEN} bytes)"
            ),
            Self::InvalidSignature => f.write_str("invalid cryptographic signature"),
            Self::AbiValidation(status) => {
                write!(f, "attestation ABI validation failed: {status:?}")
            }
        }
    }
}

impl core::error::Error for IdentityError {}

/// Policy and verification errors returned by [`TestEvidenceVerifier`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// The verifier's configured Ed25519 public key bytes are invalid.
    InvalidTestVerifierKey,
    /// The evidence signature is invalid under the configured verifier key.
    InvalidEvidenceSignature,
    /// Evidence was minted for a different protocol domain tag (cross-protocol replay).
    DomainTagMismatch {
        /// Domain tag required by the verifier policy.
        expected: AttestationProtocolTag,
        /// Domain tag carried by the presented evidence.
        actual: AttestationProtocolTag,
    },
    /// Evidence launch digest does not match the policy's allowed measurement.
    LaunchDigestMismatch,
    /// Evidence TCB version is strictly below the policy minimum.
    TcbVersionTooLow {
        /// Minimum acceptable TCB version.
        min_required: u64,
        /// TCB version reported in the evidence.
        actual: u64,
    },
    /// Evidence reports SMT enabled (`POLICY[SMT] != 0`).
    SmtEnabled,
    /// Evidence reports platform debugging enabled.
    DebugEnabled,
    /// Evidence `REPORT_DATA` does not match the expected SHA-512 binding digest.
    ReportDataMismatch,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTestVerifierKey => f.write_str("invalid test verifier public key"),
            Self::InvalidEvidenceSignature => f.write_str("invalid evidence signature"),
            Self::DomainTagMismatch { expected, actual } => write!(
                f,
                "evidence domain tag mismatch (expected {expected:?}, got {actual:?})"
            ),
            Self::LaunchDigestMismatch => f.write_str("evidence launch digest mismatch"),
            Self::TcbVersionTooLow {
                min_required,
                actual,
            } => write!(
                f,
                "evidence TCB version too low (required >= {min_required}, got {actual})"
            ),
            Self::SmtEnabled => f.write_str("evidence reports SMT enabled"),
            Self::DebugEnabled => f.write_str("evidence reports debugging enabled"),
            Self::ReportDataMismatch => f.write_str("evidence REPORT_DATA mismatch"),
        }
    }
}

impl core::error::Error for VerificationError {}

/// Source of cryptographic entropy for generating the Partition 0 boot identity.
///
/// Entropy is injected rather than pulled from an OS RNG so `partition0-io`
/// remains `#![no_std]` and builds cleanly for `x86_64-unknown-none`.
pub trait EntropySource {
    /// Fill `dest` with cryptographically strong random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError>;
}

/// Zeroizing wrapper around a 32-byte X25519 Diffie-Hellman shared secret.
///
/// Returned by [`HpkeRecipientHandle::diffie_hellman`] so downstream HPKE
/// implementations can derive traffic keys without exposing raw secrets in
/// `Debug` output or leaving them behind on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecretBytes([u8; X25519_KEY_LEN]);

impl SharedSecretBytes {
    /// Returns the raw shared secret bytes for immediate KDF input.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SharedSecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedSecretBytes")
            .field(&"[REDACTED]")
            .finish()
    }
}

/// Returns the active cryptographic backend powering [`HpkeRecipientHandle`].
#[inline]
#[must_use]
pub const fn hpke_handle_backend_name() -> &'static str {
    #[cfg(not(target_os = "none"))]
    {
        "aws-lc-rs"
    }
    #[cfg(target_os = "none")]
    {
        "blinded-x25519-no-std"
    }
}

/// Always-compiled `#![no_std]` HPKE recipient handle backed by
/// [`crate::x25519_blinded`] (128-bit additive group-order scalar blinding,
/// randomized projective coordinates, and dual-execution DFA verification).
///
/// On bare-metal targets (`cfg(target_os = "none")`), [`HpkeRecipientHandle`]
/// wraps this struct directly; exposing it unconditionally lets host
/// integration tests exercise the exact bare-metal handle wiring alongside the
/// host `aws-lc-rs` handle.
pub struct BlindedHpkeRecipientHandle {
    secret: Zeroizing<[u8; X25519_KEY_LEN]>,
    blinding_key: Zeroizing<[u8; 32]>,
    blinding_counter: AtomicU64,
    public: [u8; X25519_KEY_LEN],
}

impl BlindedHpkeRecipientHandle {
    /// Derives a blinded handle from the same 32-byte boot master seed used by
    /// [`BootIdentity::generate`].
    pub fn from_boot_master_seed(master_seed: &[u8; 32]) -> Result<Self, IdentityError> {
        let seeds = derive_boot_seeds(master_seed)?;
        Self::from_seed_with_blinding(&seeds.hpke, &seeds.blinding)
    }

    fn from_seed_with_blinding(
        seed: &[u8; X25519_KEY_LEN],
        blinding_key: &[u8; 32],
    ) -> Result<Self, IdentityError> {
        if is_all_zero(seed) {
            return Err(IdentityError::DegenerateKey);
        }
        let (mask_a, mask_b) = derive_blinding_pair(blinding_key, 0);
        let public =
            x25519_basepoint_blinded_dual_check(seed, &mask_a, &mask_b).map_err(map_blinded_err)?;
        if is_all_zero(&public) {
            return Err(IdentityError::DegenerateKey);
        }
        Ok(Self {
            secret: Zeroizing::new(*seed),
            blinding_key: Zeroizing::new(*blinding_key),
            blinding_counter: AtomicU64::new(1),
            public,
        })
    }

    fn next_blinding_masks(
        &self,
    ) -> (
        Zeroizing<[u8; X25519_BLINDING_MASK_LEN]>,
        Zeroizing<[u8; X25519_BLINDING_MASK_LEN]>,
    ) {
        let ctr = self.blinding_counter.fetch_add(1, Ordering::Relaxed);
        derive_blinding_pair(&self.blinding_key, ctr)
    }

    /// Returns the 32-byte X25519 recipient public key.
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.public
    }

    /// Performs blinded dual-checked X25519 Diffie-Hellman using ratcheted
    /// per-handle blinding masks.
    pub fn diffie_hellman(
        &self,
        ephemeral_pub: &[u8; X25519_KEY_LEN],
    ) -> Result<SharedSecretBytes, IdentityError> {
        if is_all_zero(ephemeral_pub) {
            return Err(IdentityError::DegenerateKey);
        }
        let (mask_a, mask_b) = self.next_blinding_masks();
        let shared = x25519_blinded_dual_check(&self.secret, ephemeral_pub, &mask_a, &mask_b)
            .map_err(map_blinded_err)?;
        Ok(SharedSecretBytes(*shared))
    }

    /// Performs blinded dual-checked X25519 Diffie-Hellman mixing fresh caller
    /// entropy with the handle's ratcheted blinding key.
    pub fn diffie_hellman_blinded<E: EntropySource + ?Sized>(
        &self,
        ephemeral_pub: &[u8; X25519_KEY_LEN],
        entropy: &mut E,
    ) -> Result<SharedSecretBytes, IdentityError> {
        let mut caller_masks = Zeroizing::new([0u8; 2 * X25519_BLINDING_MASK_LEN]);
        entropy.fill_bytes(&mut *caller_masks)?;
        if is_all_zero(ephemeral_pub) {
            return Err(IdentityError::DegenerateKey);
        }
        let (ratchet_a, ratchet_b) = self.next_blinding_masks();
        let mask_a = mix_blinding_mask(&ratchet_a, &caller_masks[..X25519_BLINDING_MASK_LEN]);
        let mask_b = mix_blinding_mask(&ratchet_b, &caller_masks[X25519_BLINDING_MASK_LEN..]);
        let shared = x25519_blinded_dual_check(&self.secret, ephemeral_pub, &mask_a, &mask_b)
            .map_err(map_blinded_err)?;
        Ok(SharedSecretBytes(*shared))
    }
}

impl fmt::Debug for BlindedHpkeRecipientHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedHpkeRecipientHandle")
            .field("public_key", &self.public)
            .field("secret", &"[REDACTED]")
            .field("blinding_key", &"[REDACTED]")
            .finish()
    }
}

/// Opaque handle to Partition 0's boot-time X25519 HPKE recipient key pair.
///
/// The private scalar never leaves this handle and is redacted from `Debug`.
/// - On host (`cfg(not(target_os = "none"))`), backed by
///   `aws_lc_rs::agreement::PrivateKey` (`EVP_PKEY` freed via `OPENSSL_free`).
/// - On bare metal (`cfg(target_os = "none")`), wraps
///   [`BlindedHpkeRecipientHandle`] directly.
pub struct HpkeRecipientHandle {
    #[cfg(not(target_os = "none"))]
    private_key: aws_lc_rs::agreement::PrivateKey,
    #[cfg(not(target_os = "none"))]
    public: [u8; X25519_KEY_LEN],
    #[cfg(target_os = "none")]
    inner: BlindedHpkeRecipientHandle,
}

impl HpkeRecipientHandle {
    #[cfg(not(target_os = "none"))]
    fn from_seed_with_blinding(
        seed: &[u8; X25519_KEY_LEN],
        _blinding_key: &[u8; 32],
    ) -> Result<Self, IdentityError> {
        if is_all_zero(seed) {
            return Err(IdentityError::DegenerateKey);
        }
        let private_key =
            aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, seed)
                .map_err(|_| IdentityError::DegenerateKey)?;
        let pub_key = private_key
            .compute_public_key()
            .map_err(|_| IdentityError::DegenerateKey)?;
        let pub_bytes = pub_key.as_ref();
        if pub_bytes.len() != X25519_KEY_LEN {
            return Err(IdentityError::DegenerateKey);
        }
        let mut public = [0u8; X25519_KEY_LEN];
        public.copy_from_slice(pub_bytes);
        if is_all_zero(&public) {
            return Err(IdentityError::DegenerateKey);
        }
        Ok(Self {
            private_key,
            public,
        })
    }

    #[cfg(target_os = "none")]
    fn from_seed_with_blinding(
        seed: &[u8; X25519_KEY_LEN],
        blinding_key: &[u8; 32],
    ) -> Result<Self, IdentityError> {
        Ok(Self {
            inner: BlindedHpkeRecipientHandle::from_seed_with_blinding(seed, blinding_key)?,
        })
    }

    /// Returns the 32-byte X25519 recipient public key.
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> &[u8; X25519_KEY_LEN] {
        #[cfg(not(target_os = "none"))]
        {
            &self.public
        }
        #[cfg(target_os = "none")]
        {
            self.inner.public_key()
        }
    }

    /// Performs X25519 Diffie-Hellman with a peer's ephemeral public key.
    ///
    /// Rejects non-contributory (low-order) peer keys per RFC 7748 with
    /// [`IdentityError::DegenerateKey`]. On bare metal, executes dual-checked
    /// scalar + projective blinding and returns
    /// [`IdentityError::FaultDetected`] if the two ladders disagree.
    pub fn diffie_hellman(
        &self,
        ephemeral_pub: &[u8; X25519_KEY_LEN],
    ) -> Result<SharedSecretBytes, IdentityError> {
        #[cfg(not(target_os = "none"))]
        {
            if is_all_zero(ephemeral_pub) {
                return Err(IdentityError::DegenerateKey);
            }
            let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(
                &aws_lc_rs::agreement::X25519,
                ephemeral_pub,
            );
            aws_lc_rs::agreement::agree(
                &self.private_key,
                peer,
                IdentityError::DegenerateKey,
                |shared| {
                    if shared.len() != X25519_KEY_LEN || is_all_zero(shared) {
                        return Err(IdentityError::DegenerateKey);
                    }
                    let mut out = [0u8; X25519_KEY_LEN];
                    out.copy_from_slice(shared);
                    Ok(SharedSecretBytes(out))
                },
            )
        }
        #[cfg(target_os = "none")]
        {
            self.inner.diffie_hellman(ephemeral_pub)
        }
    }

    /// Performs X25519 Diffie-Hellman with caller-supplied fresh blinding entropy.
    ///
    /// Pulls two 64-byte blinding masks from `entropy` (propagating
    /// [`IdentityError::EntropyFailed`] and zeroizing them on drop). On bare
    /// metal, mixes the caller masks with the handle's ratcheting blinding key
    /// and executes dual-checked blinded X25519; on host, validates entropy
    /// availability and delegates to `aws-lc-rs`.
    pub fn diffie_hellman_blinded<E: EntropySource + ?Sized>(
        &self,
        ephemeral_pub: &[u8; X25519_KEY_LEN],
        entropy: &mut E,
    ) -> Result<SharedSecretBytes, IdentityError> {
        #[cfg(not(target_os = "none"))]
        {
            let mut caller_masks = Zeroizing::new([0u8; 2 * X25519_BLINDING_MASK_LEN]);
            entropy.fill_bytes(&mut *caller_masks)?;
            let _ = &caller_masks;
            self.diffie_hellman(ephemeral_pub)
        }
        #[cfg(target_os = "none")]
        {
            self.inner.diffie_hellman_blinded(ephemeral_pub, entropy)
        }
    }
}

fn map_blinded_err(err: X25519BlindedError) -> IdentityError {
    match err {
        X25519BlindedError::FaultDetected => IdentityError::FaultDetected,
        X25519BlindedError::DegenerateKey => IdentityError::DegenerateKey,
    }
}

struct BootSeeds {
    hpke: Zeroizing<[u8; X25519_KEY_LEN]>,
    sign: Zeroizing<[u8; 32]>,
    blinding: Zeroizing<[u8; 32]>,
}

fn derive_boot_seeds(master_seed: &[u8; 32]) -> Result<BootSeeds, IdentityError> {
    if is_all_zero(master_seed) {
        return Err(IdentityError::DegenerateKey);
    }
    let mut derived = Zeroizing::new([0u8; 64]);
    let mut digest = Sha512::new()
        .chain_update(BOOT_SEED_DOMAIN)
        .chain_update(master_seed.as_slice())
        .finalize();
    derived.copy_from_slice(&digest);
    digest.zeroize();

    let mut hpke = Zeroizing::new([0u8; X25519_KEY_LEN]);
    let mut sign = Zeroizing::new([0u8; 32]);
    hpke.copy_from_slice(&derived[..32]);
    sign.copy_from_slice(&derived[32..64]);

    if *hpke == *sign {
        return Err(IdentityError::DegenerateKey);
    }

    let mut bk_digest = Zeroizing::new([0u8; 64]);
    let mut d = Sha512::new()
        .chain_update(BOOT_SEED_DOMAIN)
        .chain_update(BOOT_BLINDING_LABEL)
        .chain_update(master_seed.as_slice())
        .finalize();
    bk_digest.copy_from_slice(&d);
    d.zeroize();
    let mut blinding = Zeroizing::new([0u8; 32]);
    blinding.copy_from_slice(&bk_digest[..32]);

    Ok(BootSeeds {
        hpke,
        sign,
        blinding,
    })
}

fn derive_blinding_pair(
    blinding_key: &[u8; 32],
    counter: u64,
) -> (
    Zeroizing<[u8; X25519_BLINDING_MASK_LEN]>,
    Zeroizing<[u8; X25519_BLINDING_MASK_LEN]>,
) {
    let ctr_bytes = counter.to_le_bytes();
    let mut a = Zeroizing::new([0u8; X25519_BLINDING_MASK_LEN]);
    let mut da = Sha512::new()
        .chain_update(BLINDING_RATCHET_DOMAIN)
        .chain_update(blinding_key.as_slice())
        .chain_update(ctr_bytes)
        .chain_update(b"a")
        .finalize();
    a.copy_from_slice(&da);
    da.zeroize();

    let mut b = Zeroizing::new([0u8; X25519_BLINDING_MASK_LEN]);
    let mut db = Sha512::new()
        .chain_update(BLINDING_RATCHET_DOMAIN)
        .chain_update(blinding_key.as_slice())
        .chain_update(ctr_bytes)
        .chain_update(b"b")
        .finalize();
    b.copy_from_slice(&db);
    db.zeroize();

    (a, b)
}

fn mix_blinding_mask(
    ratchet: &[u8; X25519_BLINDING_MASK_LEN],
    caller: &[u8],
) -> Zeroizing<[u8; X25519_BLINDING_MASK_LEN]> {
    let mut out = Zeroizing::new([0u8; X25519_BLINDING_MASK_LEN]);
    let mut digest = Sha512::new()
        .chain_update(BLINDING_RATCHET_DOMAIN)
        .chain_update(ratchet.as_slice())
        .chain_update(caller)
        .finalize();
    out.copy_from_slice(&digest);
    digest.zeroize();
    out
}

impl fmt::Debug for HpkeRecipientHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeRecipientHandle")
            .field("public_key", self.public_key())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Opaque handle to Partition 0's boot-time Ed25519 signing key pair.
///
/// The private seed never leaves this handle, is redacted from `Debug`, and is
/// zeroized on drop by `ed25519_dalek::SigningKey` (compiled with `zeroize`).
/// Host builds intentionally keep `ed25519-dalek` here because `aws-lc-sys`
/// 0.48.0 `ed25519_verify_internal` implements RFC 8032 §5.1.7 canonical-`S`
/// verification without rejecting small-order `A`/`R` points.
pub struct SigningKeyHandle {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl SigningKeyHandle {
    fn from_seed(seed: &[u8; 32]) -> Result<Self, IdentityError> {
        if is_all_zero(seed) {
            return Err(IdentityError::DegenerateKey);
        }
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        if is_all_zero(verifying_key.as_bytes()) {
            return Err(IdentityError::DegenerateKey);
        }
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Returns the 32-byte Ed25519 verifying (public) key.
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> &[u8; ED25519_PUBKEY_LEN] {
        self.verifying_key.as_bytes()
    }

    /// Signs `message` with verify-after-sign (§8.1 DFA mitigation).
    ///
    /// Every produced signature is strictly verified against the handle's own
    /// verifying key before returning; a mismatch returns
    /// [`IdentityError::SigningVerificationFailed`].
    pub fn sign(&self, message: &[u8]) -> Result<[u8; ED25519_SIGNATURE_LEN], IdentityError> {
        sign_and_verify(&self.signing_key, &self.verifying_key, message)
    }

    /// Strictly verifies `signature` over `message` against this handle's public key.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> Result<(), IdentityError> {
        let sig = Signature::from_bytes(signature);
        self.verifying_key
            .verify_strict(message, &sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

impl fmt::Debug for SigningKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyHandle")
            .field("public_key", self.verifying_key.as_bytes())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Partition 0's ephemeral boot identity (§6.5, §8.1).
///
/// Generated once per boot with distinct X25519 (HPKE recipient) and Ed25519
/// (signing) key pairs derived from an injected [`EntropySource`]. Neither
/// private key is exposed outside its opaque handle.
pub struct BootIdentity {
    hpke: HpkeRecipientHandle,
    signing: SigningKeyHandle,
}

impl BootIdentity {
    /// Generates a new boot identity from `entropy`.
    ///
    /// Draws a 32-byte master seed, rejects all-zero entropy, and derives
    /// distinct 32-byte seeds for the X25519 HPKE recipient key and the Ed25519
    /// signing key via domain-separated SHA-512. Intermediate seeds are
    /// zeroized before returning.
    pub fn generate<E: EntropySource + ?Sized>(entropy: &mut E) -> Result<Self, IdentityError> {
        let mut master_seed = Zeroizing::new([0u8; 32]);
        entropy.fill_bytes(&mut *master_seed)?;
        let seeds = derive_boot_seeds(&master_seed)?;

        let hpke = HpkeRecipientHandle::from_seed_with_blinding(&seeds.hpke, &seeds.blinding)?;
        let signing = SigningKeyHandle::from_seed(&seeds.sign)?;
        Ok(Self { hpke, signing })
    }

    /// Returns the opaque handle to the boot HPKE recipient key pair.
    #[inline]
    #[must_use]
    pub fn hpke_recipient(&self) -> &HpkeRecipientHandle {
        &self.hpke
    }

    /// Returns the opaque handle to the boot Ed25519 signing key pair.
    #[inline]
    #[must_use]
    pub fn signing_key(&self) -> &SigningKeyHandle {
        &self.signing
    }

    /// Computes §8.1 `REPORT_DATA` binding both boot public keys to `tag`,
    /// `nonce`, and `tls_exporter`.
    pub fn report_data(
        &self,
        tag: AttestationProtocolTag,
        nonce: &[u8; NONCE_LEN],
        tls_exporter: &[u8; TLS_EXPORTER_LEN],
    ) -> Result<[u8; REPORT_DATA_LEN], IdentityError> {
        compute_report_data(
            tag,
            self.hpke.public_key(),
            self.signing.public_key(),
            nonce,
            tls_exporter,
        )
    }

    /// Builds a validated [`AttestationReq`] for this boot identity.
    pub fn build_attestation_req(
        &self,
        tag: AttestationProtocolTag,
        nonce: [u8; NONCE_LEN],
        tls_exporter: [u8; TLS_EXPORTER_LEN],
    ) -> Result<AttestationReq, IdentityError> {
        build_attestation_req(
            tag,
            self.hpke.public_key(),
            self.signing.public_key(),
            nonce,
            tls_exporter,
        )
    }
}

impl fmt::Debug for BootIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootIdentity")
            .field("hpke", &self.hpke)
            .field("signing", &self.signing)
            .finish()
    }
}

/// Computes the exact §8.1 `REPORT_DATA` digest:
///
/// `SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`
pub fn compute_report_data(
    tag: AttestationProtocolTag,
    hpke_pk: &[u8],
    sign_pk: &[u8],
    nonce: &[u8; NONCE_LEN],
    tls_exporter: &[u8; TLS_EXPORTER_LEN],
) -> Result<[u8; REPORT_DATA_LEN], IdentityError> {
    if hpke_pk.is_empty()
        || hpke_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
        || sign_pk.is_empty()
        || sign_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
    {
        return Err(IdentityError::InvalidPublicKeyLength);
    }
    let hpke_len =
        u32::try_from(hpke_pk.len()).map_err(|_| IdentityError::InvalidPublicKeyLength)?;
    let sign_len =
        u32::try_from(sign_pk.len()).map_err(|_| IdentityError::InvalidPublicKeyLength)?;

    let mut hasher = Sha512::new();
    hasher.update(tag.domain_tag());
    hasher.update(hpke_len.to_le_bytes());
    hasher.update(hpke_pk);
    hasher.update(sign_len.to_le_bytes());
    hasher.update(sign_pk);
    hasher.update(nonce);
    hasher.update(tls_exporter);

    let digest = hasher.finalize();
    let mut out = [0u8; REPORT_DATA_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Builds and validates an [`AttestationReq`] from active key slices, a
/// challenge nonce, and a TLS exporter value.
pub fn build_attestation_req(
    tag: AttestationProtocolTag,
    hpke_pk: &[u8],
    sign_pk: &[u8],
    nonce: [u8; NONCE_LEN],
    tls_exporter: [u8; TLS_EXPORTER_LEN],
) -> Result<AttestationReq, IdentityError> {
    if hpke_pk.is_empty()
        || hpke_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
        || sign_pk.is_empty()
        || sign_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
    {
        return Err(IdentityError::InvalidPublicKeyLength);
    }

    let mut req = AttestationReq {
        protocol_tag: tag.as_u32(),
        hpke_pubkey_len: u32::try_from(hpke_pk.len())
            .map_err(|_| IdentityError::InvalidPublicKeyLength)?,
        signing_pubkey_len: u32::try_from(sign_pk.len())
            .map_err(|_| IdentityError::InvalidPublicKeyLength)?,
        nonce,
        tls_exporter,
        ..AttestationReq::default()
    };
    req.hpke_pubkey[..hpke_pk.len()].copy_from_slice(hpke_pk);
    req.signing_pubkey[..sign_pk.len()].copy_from_slice(sign_pk);
    req.validate().map_err(IdentityError::AbiValidation)?;
    Ok(req)
}

/// Validates an [`AttestationReq`] and computes its §8.1 `REPORT_DATA`.
pub fn report_data_for_req(req: &AttestationReq) -> Result<[u8; REPORT_DATA_LEN], IdentityError> {
    req.validate().map_err(IdentityError::AbiValidation)?;
    let tag = req
        .protocol()
        .map_err(|_| IdentityError::AbiValidation(HvStatus::Einval))?;
    let hpke_len = req.hpke_pubkey_len as usize;
    let sign_len = req.signing_pubkey_len as usize;
    compute_report_data(
        tag,
        &req.hpke_pubkey[..hpke_len],
        &req.signing_pubkey[..sign_len],
        &req.nonce,
        &req.tls_exporter,
    )
}

/// Strictly verifies an Ed25519 signature over `message`.
pub fn verify_ed25519_signature(
    public_key: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), IdentityError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::InvalidSignature)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| IdentityError::InvalidSignature)
}

/// Attestation evidence container carrying measured platform fields and the
/// bound `REPORT_DATA` (§6.5, §8.1).
///
/// In production, hardware TEE verification validates the platform report
/// signature chain (SEV-SNP VCEK/ARK or TDX Quoting Enclave quote). For test
/// fixtures and mock verifiers, [`signature`](Self::signature) is an Ed25519
/// signature over [`signing_payload`](Self::signing_payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationEvidence {
    /// Protocol domain tag bound into this evidence (`P0KmsV1` or `P0CoordV1`).
    pub domain_tag: AttestationProtocolTag,
    /// Measured outer CVM + Partition 0 launch digest.
    pub launch_digest: LaunchDigest,
    /// Platform TCB version reported in the evidence.
    pub tcb_version: u64,
    /// Whether simultaneous multithreading (SMT) was enabled (`POLICY[SMT] != 0`).
    pub smt_enabled: bool,
    /// Whether platform debugging was enabled.
    pub debug_enabled: bool,
    /// 64-byte SHA-512 `REPORT_DATA` bound into the report.
    pub report_data: [u8; REPORT_DATA_LEN],
    /// Test-evidence Ed25519 signature over [`Self::signing_payload`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl AttestationEvidence {
    /// Returns the canonical domain-separated byte string covered by
    /// [`Self::signature`].
    #[must_use]
    pub fn signing_payload(&self) -> [u8; EVIDENCE_SIGNING_PAYLOAD_LEN] {
        let mut buf = [0u8; EVIDENCE_SIGNING_PAYLOAD_LEN];
        let mut off = 0;

        buf[off..off + EVIDENCE_SIGNING_DOMAIN.len()].copy_from_slice(EVIDENCE_SIGNING_DOMAIN);
        off += EVIDENCE_SIGNING_DOMAIN.len();

        buf[off..off + 4].copy_from_slice(&self.domain_tag.as_u32().to_le_bytes());
        off += 4;

        buf[off..off + LAUNCH_DIGEST_LEN].copy_from_slice(&self.launch_digest);
        off += LAUNCH_DIGEST_LEN;

        buf[off..off + 8].copy_from_slice(&self.tcb_version.to_le_bytes());
        off += 8;

        buf[off] = u8::from(self.smt_enabled);
        off += 1;

        buf[off] = u8::from(self.debug_enabled);
        off += 1;

        buf[off..off + REPORT_DATA_LEN].copy_from_slice(&self.report_data);
        off += REPORT_DATA_LEN;

        debug_assert_eq!(off, EVIDENCE_SIGNING_PAYLOAD_LEN);
        buf
    }
}

/// Policy checked by [`TestEvidenceVerifier`] against presented evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidencePolicy {
    /// Exact protocol domain tag expected by the relying party.
    pub expected_domain_tag: AttestationProtocolTag,
    /// Exact allowed CVM + Partition 0 launch digest.
    pub expected_launch_digest: LaunchDigest,
    /// Minimum acceptable platform TCB version (inclusive).
    pub min_tcb_version: u64,
}

/// Test-only signer representing the hardware attestation root for unit and
/// integration tests.
pub struct TestEvidenceSigner {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl TestEvidenceSigner {
    /// Creates a test evidence signer from a 32-byte Ed25519 seed, zeroizing
    /// the local copy before returning.
    pub fn from_seed(mut seed: [u8; 32]) -> Result<Self, IdentityError> {
        let res = Self::from_seed_ref(&seed);
        seed.zeroize();
        res
    }

    fn from_seed_ref(seed: &[u8; 32]) -> Result<Self, IdentityError> {
        if is_all_zero(seed) {
            return Err(IdentityError::DegenerateKey);
        }
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Generates a test evidence signer from an [`EntropySource`].
    pub fn generate<E: EntropySource + ?Sized>(entropy: &mut E) -> Result<Self, IdentityError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        entropy.fill_bytes(&mut *seed)?;
        Self::from_seed_ref(&seed)
    }

    /// Returns the signer's 32-byte Ed25519 public key for [`TestEvidenceVerifier::new`].
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> &[u8; ED25519_PUBKEY_LEN] {
        self.verifying_key.as_bytes()
    }

    /// Constructs and signs an [`AttestationEvidence`] record (with verify-after-sign).
    pub fn sign_evidence(
        &self,
        domain_tag: AttestationProtocolTag,
        launch_digest: LaunchDigest,
        tcb_version: u64,
        smt_enabled: bool,
        debug_enabled: bool,
        report_data: [u8; REPORT_DATA_LEN],
    ) -> Result<AttestationEvidence, IdentityError> {
        let mut evidence = AttestationEvidence {
            domain_tag,
            launch_digest,
            tcb_version,
            smt_enabled,
            debug_enabled,
            report_data,
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        let payload = evidence.signing_payload();
        evidence.signature = sign_and_verify(&self.signing_key, &self.verifying_key, &payload)?;
        Ok(evidence)
    }
}

impl fmt::Debug for TestEvidenceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestEvidenceSigner")
            .field("public_key", self.verifying_key.as_bytes())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Verifier for test [`AttestationEvidence`] enforcing §6.5 / §8.1 checks.
#[derive(Clone, Debug)]
pub struct TestEvidenceVerifier {
    verifier_key: VerifyingKey,
    policy: EvidencePolicy,
}

impl TestEvidenceVerifier {
    /// Creates a verifier trusting `verifier_public_key` under `policy`.
    pub fn new(
        verifier_public_key: [u8; ED25519_PUBKEY_LEN],
        policy: EvidencePolicy,
    ) -> Result<Self, VerificationError> {
        let verifier_key = VerifyingKey::from_bytes(&verifier_public_key)
            .map_err(|_| VerificationError::InvalidTestVerifierKey)?;
        Ok(Self {
            verifier_key,
            policy,
        })
    }

    /// Returns the active [`EvidencePolicy`].
    #[inline]
    #[must_use]
    pub fn policy(&self) -> &EvidencePolicy {
        &self.policy
    }

    /// Verifies signature authenticity, domain tag separation, launch digest,
    /// minimum TCB version, `POLICY[SMT] == 0`, debugging disabled, and exact
    /// `REPORT_DATA` match.
    ///
    /// The cryptographic signature is verified before inspecting policy fields
    /// so tampering with any single field reports
    /// [`VerificationError::InvalidEvidenceSignature`], while a validly signed
    /// cross-protocol replay reports [`VerificationError::DomainTagMismatch`].
    pub fn verify(
        &self,
        evidence: &AttestationEvidence,
        expected_report_data: &[u8; REPORT_DATA_LEN],
    ) -> Result<(), VerificationError> {
        let payload = evidence.signing_payload();
        let sig = Signature::from_bytes(&evidence.signature);
        self.verifier_key
            .verify_strict(&payload, &sig)
            .map_err(|_| VerificationError::InvalidEvidenceSignature)?;

        if evidence.domain_tag != self.policy.expected_domain_tag {
            return Err(VerificationError::DomainTagMismatch {
                expected: self.policy.expected_domain_tag,
                actual: evidence.domain_tag,
            });
        }
        if !ct_eq(&evidence.launch_digest, &self.policy.expected_launch_digest) {
            return Err(VerificationError::LaunchDigestMismatch);
        }
        if evidence.tcb_version < self.policy.min_tcb_version {
            return Err(VerificationError::TcbVersionTooLow {
                min_required: self.policy.min_tcb_version,
                actual: evidence.tcb_version,
            });
        }
        if evidence.smt_enabled {
            return Err(VerificationError::SmtEnabled);
        }
        if evidence.debug_enabled {
            return Err(VerificationError::DebugEnabled);
        }
        if !ct_eq(&evidence.report_data, expected_report_data) {
            return Err(VerificationError::ReportDataMismatch);
        }

        Ok(())
    }
}

fn sign_and_verify(
    signing_key: &SigningKey,
    verifying_key: &VerifyingKey,
    message: &[u8],
) -> Result<[u8; ED25519_SIGNATURE_LEN], IdentityError> {
    let signature = signing_key.sign(message);
    verify_produced_signature(verifying_key, message, &signature)?;
    Ok(signature.to_bytes())
}

fn verify_produced_signature(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), IdentityError> {
    verifying_key
        .verify_strict(message, signature)
        .map_err(|_| IdentityError::SigningVerificationFailed)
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

    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

    use super::*;

    struct DeterministicEntropy {
        seed: [u8; 32],
        fail: bool,
    }

    impl DeterministicEntropy {
        fn new(seed: [u8; 32]) -> Self {
            Self { seed, fail: false }
        }

        fn failing() -> Self {
            Self {
                seed: [0u8; 32],
                fail: true,
            }
        }
    }

    impl EntropySource for DeterministicEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            if self.fail {
                return Err(IdentityError::EntropyFailed);
            }
            for (i, byte) in dest.iter_mut().enumerate() {
                *byte = self.seed[i % self.seed.len()];
            }
            Ok(())
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn types_are_send_and_sync() {
        assert_send_sync::<BootIdentity>();
        assert_send_sync::<HpkeRecipientHandle>();
        assert_send_sync::<SigningKeyHandle>();
        assert_send_sync::<SharedSecretBytes>();
        assert_send_sync::<TestEvidenceSigner>();
        assert_send_sync::<TestEvidenceVerifier>();
    }

    #[test]
    fn generate_boot_identity_and_error_cases() {
        assert_eq!(
            BootIdentity::generate(&mut DeterministicEntropy::failing()).unwrap_err(),
            IdentityError::EntropyFailed
        );
        assert_eq!(
            BootIdentity::generate(&mut DeterministicEntropy::new([0u8; 32])).unwrap_err(),
            IdentityError::DegenerateKey
        );

        let mut e1 = DeterministicEntropy::new([0x42u8; 32]);
        let mut e2 = DeterministicEntropy::new([0x42u8; 32]);
        let mut e3 = DeterministicEntropy::new([0x43u8; 32]);

        let id1 = BootIdentity::generate(&mut e1).unwrap();
        let id2 = BootIdentity::generate(&mut e2).unwrap();
        let id3 = BootIdentity::generate(&mut e3).unwrap();

        // Deterministic for identical seed, distinct across different seeds.
        assert_eq!(
            id1.hpke_recipient().public_key(),
            id2.hpke_recipient().public_key()
        );
        assert_eq!(
            id1.signing_key().public_key(),
            id2.signing_key().public_key()
        );
        assert_ne!(
            id1.hpke_recipient().public_key(),
            id3.hpke_recipient().public_key()
        );
        assert_ne!(
            id1.signing_key().public_key(),
            id3.signing_key().public_key()
        );

        // HPKE and signing keys are derived from distinct domain-separated seeds.
        assert_ne!(
            id1.hpke_recipient().public_key(),
            id1.signing_key().public_key()
        );
        assert!(!is_all_zero(id1.hpke_recipient().public_key()));
        assert!(!is_all_zero(id1.signing_key().public_key()));
    }

    #[test]
    fn debug_output_redacts_all_secret_bytes() {
        let master = [0x7Au8; 32];
        let mut entropy = DeterministicEntropy::new(master);
        let id = BootIdentity::generate(&mut entropy).unwrap();

        let derived = Sha512::new()
            .chain_update(BOOT_SEED_DOMAIN)
            .chain_update(master)
            .finalize();
        let hpke_secret_dbg = format!("{:?}", &derived[..32]);
        let sign_secret_dbg = format!("{:?}", id.signing_key().signing_key.as_bytes());

        let id_dbg = format!("{id:?}");
        let hpke_dbg = format!("{:?}", id.hpke_recipient());
        let sign_dbg = format!("{:?}", id.signing_key());

        assert!(id_dbg.contains("[REDACTED]"));
        assert!(hpke_dbg.contains("[REDACTED]"));
        assert!(sign_dbg.contains("[REDACTED]"));
        assert!(!id_dbg.contains(&hpke_secret_dbg));
        assert!(!id_dbg.contains(&sign_secret_dbg));
        assert!(!hpke_dbg.contains(&hpke_secret_dbg));
        assert!(!sign_dbg.contains(&sign_secret_dbg));

        let peer_secret = X25519StaticSecret::from([0x19u8; 32]);
        let peer_pub = X25519PublicKey::from(&peer_secret);
        let shared = id
            .hpke_recipient()
            .diffie_hellman(peer_pub.as_bytes())
            .unwrap();
        let shared_dbg = format!("{shared:?}");
        assert_eq!(shared_dbg, "SharedSecretBytes(\"[REDACTED]\")");
        assert!(!shared_dbg.contains(&format!("{:?}", shared.as_bytes())));

        // Verify blinded DH helper matches standard DH and propagates entropy failure.
        let blinded_shared = id
            .hpke_recipient()
            .diffie_hellman_blinded(peer_pub.as_bytes(), &mut entropy)
            .unwrap();
        assert_eq!(blinded_shared.as_bytes(), shared.as_bytes());
        assert_eq!(
            id.hpke_recipient()
                .diffie_hellman_blinded(peer_pub.as_bytes(), &mut DeterministicEntropy::failing())
                .unwrap_err(),
            IdentityError::EntropyFailed
        );

        let signer = TestEvidenceSigner::from_seed([0x5Cu8; 32]).unwrap();
        let signer_dbg = format!("{signer:?}");
        assert!(signer_dbg.contains("[REDACTED]"));
        assert!(!signer_dbg.contains(&format!("{:?}", signer.signing_key.as_bytes())));
    }

    #[test]
    fn handle_backend_name_and_fault_error_display() {
        assert_eq!(hpke_handle_backend_name(), "aws-lc-rs");
        assert!(format!("{}", IdentityError::FaultDetected).contains("fault detected"));
    }

    #[test]
    fn blinded_handle_counter_advances_on_every_call() {
        let master = [0x99u8; 32];
        let mut entropy = DeterministicEntropy::new([0x31u8; 32]);
        let handle = BlindedHpkeRecipientHandle::from_boot_master_seed(&master).unwrap();
        assert_eq!(handle.blinding_counter.load(Ordering::Relaxed), 1);

        let peer = [9u8; X25519_KEY_LEN];
        let _ = handle.diffie_hellman(&peer).unwrap();
        assert_eq!(handle.blinding_counter.load(Ordering::Relaxed), 2);

        let _ = handle.diffie_hellman_blinded(&peer, &mut entropy).unwrap();
        assert_eq!(handle.blinding_counter.load(Ordering::Relaxed), 3);

        // Low-order peer must still fail closed after ratcheting.
        assert_eq!(
            handle.diffie_hellman(&[0u8; X25519_KEY_LEN]).unwrap_err(),
            IdentityError::DegenerateKey
        );
    }

    #[test]
    fn signing_verify_after_sign_and_fault_detection() {
        let mut entropy = DeterministicEntropy::new([0xA5u8; 32]);
        let id = BootIdentity::generate(&mut entropy).unwrap();
        let msg = b"skyuos session transcript";

        let sig = id.signing_key().sign(msg).unwrap();
        assert_eq!(id.signing_key().verify(msg, &sig), Ok(()));
        assert_eq!(
            verify_ed25519_signature(id.signing_key().public_key(), msg, &sig),
            Ok(())
        );

        // Tampered message fails.
        assert_eq!(
            id.signing_key().verify(b"tampered transcript", &sig),
            Err(IdentityError::InvalidSignature)
        );

        // Tampered signature fails.
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            id.signing_key().verify(msg, &bad_sig),
            Err(IdentityError::InvalidSignature)
        );

        // Direct test of the verify-after-sign DFA guard with a corrupted signature.
        let faulted = Signature::from_bytes(&bad_sig);
        assert_eq!(
            verify_produced_signature(&id.signing_key().verifying_key, msg, &faulted),
            Err(IdentityError::SigningVerificationFailed)
        );
    }

    #[test]
    fn x25519_diffie_hellman_agreement_and_low_order_rejection() {
        let mut entropy = DeterministicEntropy::new([0x33u8; 32]);
        let id = BootIdentity::generate(&mut entropy).unwrap();

        let peer_secret = X25519StaticSecret::from([0x88u8; 32]);
        let peer_pub = X25519PublicKey::from(&peer_secret);

        let p0_shared = id
            .hpke_recipient()
            .diffie_hellman(peer_pub.as_bytes())
            .unwrap();
        let recipient_pub = X25519PublicKey::from(*id.hpke_recipient().public_key());
        let peer_shared = peer_secret.diffie_hellman(&recipient_pub);

        assert!(peer_shared.was_contributory());
        assert_eq!(p0_shared.as_bytes(), peer_shared.as_bytes());

        // RFC 7748 all-zero low-order point must be rejected.
        assert!(matches!(
            id.hpke_recipient().diffie_hellman(&[0u8; X25519_KEY_LEN]),
            Err(IdentityError::DegenerateKey)
        ));
    }

    #[test]
    fn report_data_matches_spec_golden_vector_and_separates_domains() {
        let hpke_pk = [0x11u8; 32];
        let sign_pk = [0x22u8; 32];
        let nonce = [0x33u8; NONCE_LEN];
        let tls_exporter = [0x44u8; TLS_EXPORTER_LEN];

        let kms_rd = compute_report_data(
            AttestationProtocolTag::P0KmsV1,
            &hpke_pk,
            &sign_pk,
            &nonce,
            &tls_exporter,
        )
        .unwrap();

        // Independently recompute per docs/skyuos-design.md §8.1:
        // SHA-512("skyuos/p0-kms/v1" || u32_le(len(hpke_pk)) || hpke_pk
        //         || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)
        let mut expected_hasher = Sha512::new();
        expected_hasher.update(b"skyuos/p0-kms/v1");
        expected_hasher.update(32u32.to_le_bytes());
        expected_hasher.update(hpke_pk);
        expected_hasher.update(32u32.to_le_bytes());
        expected_hasher.update(sign_pk);
        expected_hasher.update(nonce);
        expected_hasher.update(tls_exporter);
        let expected_kms: [u8; 64] = expected_hasher.finalize().into();
        assert_eq!(kms_rd, expected_kms);

        // Distinct domain tag yields distinct REPORT_DATA.
        let coord_rd = compute_report_data(
            AttestationProtocolTag::P0CoordV1,
            &hpke_pk,
            &sign_pk,
            &nonce,
            &tls_exporter,
        )
        .unwrap();
        assert_ne!(kms_rd, coord_rd);

        let mut expected_coord = Sha512::new();
        expected_coord.update(b"skyuos/p0-coord/v1");
        expected_coord.update(32u32.to_le_bytes());
        expected_coord.update(hpke_pk);
        expected_coord.update(32u32.to_le_bytes());
        expected_coord.update(sign_pk);
        expected_coord.update(nonce);
        expected_coord.update(tls_exporter);
        assert_eq!(coord_rd, <[u8; 64]>::from(expected_coord.finalize()));

        // Variable-length keys (e.g., 65-byte uncompressed P-256) are length-prefixed cleanly.
        let long_hpke = [0x04u8; ATTESTATION_MAX_PUBKEY_LEN];
        assert!(compute_report_data(
            AttestationProtocolTag::P0KmsV1,
            &long_hpke,
            &sign_pk,
            &nonce,
            &tls_exporter
        )
        .is_ok());

        // Changing nonce or TLS exporter changes REPORT_DATA.
        let mut nonce2 = nonce;
        nonce2[31] ^= 1;
        assert_ne!(
            kms_rd,
            compute_report_data(
                AttestationProtocolTag::P0KmsV1,
                &hpke_pk,
                &sign_pk,
                &nonce2,
                &tls_exporter
            )
            .unwrap()
        );
        let mut exp2 = tls_exporter;
        exp2[0] ^= 1;
        assert_ne!(
            kms_rd,
            compute_report_data(
                AttestationProtocolTag::P0KmsV1,
                &hpke_pk,
                &sign_pk,
                &nonce,
                &exp2
            )
            .unwrap()
        );

        // Invalid key lengths rejected.
        assert_eq!(
            compute_report_data(
                AttestationProtocolTag::P0KmsV1,
                &[],
                &sign_pk,
                &nonce,
                &tls_exporter
            ),
            Err(IdentityError::InvalidPublicKeyLength)
        );
        assert_eq!(
            compute_report_data(
                AttestationProtocolTag::P0KmsV1,
                &[1u8; ATTESTATION_MAX_PUBKEY_LEN + 1],
                &sign_pk,
                &nonce,
                &tls_exporter
            ),
            Err(IdentityError::InvalidPublicKeyLength)
        );
    }

    #[test]
    fn attestation_req_builder_passes_hv_abi_validation() {
        let mut entropy = DeterministicEntropy::new([0x55u8; 32]);
        let id = BootIdentity::generate(&mut entropy).unwrap();
        let nonce = [0x91u8; NONCE_LEN];
        let tls_exporter = [0x92u8; TLS_EXPORTER_LEN];

        let req = id
            .build_attestation_req(AttestationProtocolTag::P0KmsV1, nonce, tls_exporter)
            .unwrap();
        assert_eq!(req.validate(), Ok(()));
        assert_eq!(req.protocol(), Ok(AttestationProtocolTag::P0KmsV1));
        assert_eq!(req.hpke_pubkey_len, X25519_KEY_LEN as u32);
        assert_eq!(req.signing_pubkey_len, ED25519_PUBKEY_LEN as u32);
        assert_eq!(
            &req.hpke_pubkey[..X25519_KEY_LEN],
            id.hpke_recipient().public_key()
        );
        assert_eq!(
            &req.signing_pubkey[..ED25519_PUBKEY_LEN],
            id.signing_key().public_key()
        );
        assert_eq!(req.nonce, nonce);
        assert_eq!(req.tls_exporter, tls_exporter);

        let rd_from_id = id
            .report_data(AttestationProtocolTag::P0KmsV1, &nonce, &tls_exporter)
            .unwrap();
        let rd_from_req = report_data_for_req(&req).unwrap();
        assert_eq!(rd_from_id, rd_from_req);

        let mut bad_req = req;
        bad_req.reserved0 = 1;
        assert_eq!(
            report_data_for_req(&bad_req),
            Err(IdentityError::AbiValidation(HvStatus::Einval))
        );
    }

    #[test]
    fn test_evidence_verifier_enforces_all_policy_checks() {
        let mut entropy = DeterministicEntropy::new([0x66u8; 32]);
        let id = BootIdentity::generate(&mut entropy).unwrap();
        let signer = TestEvidenceSigner::from_seed([0xCCu8; 32]).unwrap();

        let launch_digest = [0xABu8; LAUNCH_DIGEST_LEN];
        let nonce = [0x01u8; NONCE_LEN];
        let exporter = [0x02u8; TLS_EXPORTER_LEN];
        let min_tcb = 7;

        let kms_rd = id
            .report_data(AttestationProtocolTag::P0KmsV1, &nonce, &exporter)
            .unwrap();
        let coord_rd = id
            .report_data(AttestationProtocolTag::P0CoordV1, &nonce, &exporter)
            .unwrap();

        let kms_verifier = TestEvidenceVerifier::new(
            *signer.public_key(),
            EvidencePolicy {
                expected_domain_tag: AttestationProtocolTag::P0KmsV1,
                expected_launch_digest: launch_digest,
                min_tcb_version: min_tcb,
            },
        )
        .unwrap();

        // Valid evidence passes (exact min TCB and higher TCB).
        let valid_exact = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb,
                false,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(kms_verifier.verify(&valid_exact, &kms_rd), Ok(()));

        let valid_newer = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb + 5,
                false,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(kms_verifier.verify(&valid_newer, &kms_rd), Ok(()));

        // Cross-protocol replay: validly signed coordinator evidence presented to KMS verifier.
        let coord_evidence = signer
            .sign_evidence(
                AttestationProtocolTag::P0CoordV1,
                launch_digest,
                min_tcb,
                false,
                false,
                coord_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&coord_evidence, &kms_rd),
            Err(VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0KmsV1,
                actual: AttestationProtocolTag::P0CoordV1,
            })
        );

        // Wrong launch digest rejected.
        let bad_digest = [0xCDu8; LAUNCH_DIGEST_LEN];
        let ev_bad_digest = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                bad_digest,
                min_tcb,
                false,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&ev_bad_digest, &kms_rd),
            Err(VerificationError::LaunchDigestMismatch)
        );

        // Low TCB version rejected.
        let ev_low_tcb = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb - 1,
                false,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&ev_low_tcb, &kms_rd),
            Err(VerificationError::TcbVersionTooLow {
                min_required: min_tcb,
                actual: min_tcb - 1,
            })
        );

        // SMT enabled rejected (`POLICY[SMT] != 0`).
        let ev_smt = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb,
                true,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&ev_smt, &kms_rd),
            Err(VerificationError::SmtEnabled)
        );

        // Debug enabled rejected.
        let ev_debug = signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb,
                false,
                true,
                kms_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&ev_debug, &kms_rd),
            Err(VerificationError::DebugEnabled)
        );

        // Wrong REPORT_DATA (e.g., different recipient key / nonce / exporter) rejected.
        let mut wrong_rd = kms_rd;
        wrong_rd[0] ^= 0xFF;
        assert_eq!(
            kms_verifier.verify(&valid_exact, &wrong_rd),
            Err(VerificationError::ReportDataMismatch)
        );

        // Tampered signature rejected.
        let mut tampered_sig = valid_exact.clone();
        tampered_sig.signature[63] ^= 0x01;
        assert_eq!(
            kms_verifier.verify(&tampered_sig, &kms_rd),
            Err(VerificationError::InvalidEvidenceSignature)
        );

        // Tampered field without re-signing rejected as invalid signature.
        let mut tampered_rd = valid_exact;
        tampered_rd.report_data[10] ^= 0x01;
        assert_eq!(
            kms_verifier.verify(&tampered_rd, &tampered_rd.report_data),
            Err(VerificationError::InvalidEvidenceSignature)
        );

        // Signed by an untrusted signer rejected.
        let other_signer = TestEvidenceSigner::from_seed([0xDDu8; 32]).unwrap();
        let ev_wrong_signer = other_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                launch_digest,
                min_tcb,
                false,
                false,
                kms_rd,
            )
            .unwrap();
        assert_eq!(
            kms_verifier.verify(&ev_wrong_signer, &kms_rd),
            Err(VerificationError::InvalidEvidenceSignature)
        );
    }
}
