//! RFC 9180 HPKE Base Mode (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`,
//! `AES-256-GCM`) with dual host (`aws-lc-rs`) and bare-metal (`no_std`) backends.
//!
//! # Target Backend Split (`KM05`)
//!
//! - **Host targets (`cfg(not(target_os = "none"))`):** Execute the **entire**
//!   HPKE pipeline — including [`HpkeRecipientHandle::diffie_hellman`],
//!   `DeriveKeyPair`, `X25519` agreement (`agreement::X25519`), `HKDF-SHA256`
//!   (`hmac::HMAC_SHA256` extract, `hkdf::HKDF_SHA256` expand), and `AES-GCM`
//!   (`aead::AES_256_GCM` / `AES_128_GCM`) — 100% through `aws-lc-rs`.
//! - **Bare-metal targets (`cfg(target_os = "none")`, `x86_64-unknown-none`):**
//!   Because `aws-lc-sys` requires C libc/`std` and cannot target
//!   `x86_64-unknown-none`, bare-metal builds execute constant-time X25519 with
//!   128-bit additive group-order scalar blinding (`8 * l` on `E(F_p)`,
//!   `4 * l'` on `E'(F_p)`), randomized projective coordinates, and
//!   dual-execution DFA checking ([`crate::x25519_blinded`]) paired with
//!   pure-Rust `#![no_std]` `hkdf`, `sha2`, and `aes-gcm` without a C toolchain.
//! - Under `cfg(test)` on the host, both backends are compiled and tested
//!   against the official RFC 9180 Appendix A.1.1 (`AES-128-GCM`) and CFRG
//!   `AES-256-GCM` test vectors as well as cross-backend seal/open interop.

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::identity::{
    BlindedHpkeRecipientHandle, EntropySource, HpkeRecipientHandle, IdentityError, X25519_KEY_LEN,
};

/// RFC 9180 mode byte for Base mode (no PSK, no sender auth).
pub const HPKE_MODE_BASE: u8 = 0x00;

/// RFC 9180 KEM identifier for `DHKEM(X25519, HKDF-SHA256)`.
pub const HPKE_KEM_ID_X25519_HKDF_SHA256: u16 = 0x0020;

/// RFC 9180 KDF identifier for `HKDF-SHA256`.
pub const HPKE_KDF_ID_HKDF_SHA256: u16 = 0x0001;

/// RFC 9180 AEAD identifier for `AES-128-GCM` (used by Appendix A.1.1 KATs).
#[cfg(test)]
const HPKE_AEAD_ID_AES_128_GCM: u16 = 0x0001;

/// RFC 9180 AEAD identifier for `AES-256-GCM` (production SkyuOS suite).
pub const HPKE_AEAD_ID_AES_256_GCM: u16 = 0x0002;

/// Byte length of an encapsulated X25519 ephemeral public key (`enc`).
pub const HPKE_ENC_LEN: usize = X25519_KEY_LEN;

/// Byte length of an AES-GCM authentication tag.
pub const HPKE_TAG_LEN: usize = 16;

/// Byte length of an `AES-256-GCM` content encryption key.
pub const HPKE_KEY_LEN: usize = 32;

/// Byte length of an AES-GCM nonce (`Nn`).
pub const HPKE_NONCE_LEN: usize = 12;

/// Byte length of a `HKDF-SHA256` digest / secret (`Nh`).
const HKDF_SHA256_LEN: usize = 32;

/// RFC 9180 version label.
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

/// RFC 9180 §4.1 `suite_id` for `DHKEM(X25519, HKDF-SHA256)`.
const KEM_SUITE_ID: [u8; 5] = [
    b'K',
    b'E',
    b'M',
    (HPKE_KEM_ID_X25519_HKDF_SHA256 >> 8) as u8,
    (HPKE_KEM_ID_X25519_HKDF_SHA256 & 0xff) as u8,
];

/// Errors produced by RFC 9180 HPKE Base mode operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HpkeError {
    /// The injected [`EntropySource`] failed to provide random bytes.
    EntropyFailed,
    /// Ephemeral or recipient key material or DH shared secret was degenerate
    /// (all-zero or RFC 7748 non-contributory low-order point).
    DegenerateKey,
    /// An input key, `enc`, or ciphertext length was invalid.
    InvalidLength,
    /// Output length requested from `LabeledExpand` did not fit in `u16`.
    InvalidExpandLength,
    /// The underlying cryptographic backend rejected an operation.
    CryptoError,
    /// AEAD authentication failed (wrong recipient key, tampered `enc`,
    /// tampered ciphertext/tag, wrong `info`, or wrong `aad`).
    AuthenticationFailed,
}

impl fmt::Display for HpkeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyFailed => f.write_str("HPKE entropy source failed"),
            Self::DegenerateKey => f.write_str("HPKE degenerate key or shared secret"),
            Self::InvalidLength => f.write_str("HPKE invalid key or ciphertext length"),
            Self::InvalidExpandLength => f.write_str("HPKE expand length exceeds u16::MAX"),
            Self::CryptoError => f.write_str("HPKE cryptographic backend error"),
            Self::AuthenticationFailed => f.write_str("HPKE AEAD authentication failed"),
        }
    }
}

impl core::error::Error for HpkeError {}

impl From<IdentityError> for HpkeError {
    fn from(err: IdentityError) -> Self {
        match err {
            IdentityError::EntropyFailed => Self::EntropyFailed,
            IdentityError::DegenerateKey => Self::DegenerateKey,
            IdentityError::InvalidPublicKeyLength => Self::InvalidLength,
            IdentityError::FaultDetected
            | IdentityError::SigningVerificationFailed
            | IdentityError::InvalidSignature
            | IdentityError::AbiValidation(_) => Self::CryptoError,
        }
    }
}

/// Output of single-shot HPKE Base mode sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeBaseSealed {
    /// Encapsulated ephemeral X25519 public key (`enc`).
    pub enc: [u8; HPKE_ENC_LEN],
    /// AEAD ciphertext concatenated with its 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Supported RFC 9180 AEAD algorithms for the internal parameterized engine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AeadAlg {
    #[cfg(test)]
    Aes128Gcm,
    Aes256Gcm,
}

impl AeadAlg {
    const fn id(self) -> u16 {
        match self {
            #[cfg(test)]
            Self::Aes128Gcm => HPKE_AEAD_ID_AES_128_GCM,
            Self::Aes256Gcm => HPKE_AEAD_ID_AES_256_GCM,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            #[cfg(test)]
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => HPKE_KEY_LEN,
        }
    }

    const fn suite_id(self) -> [u8; 10] {
        let aead_id = self.id();
        [
            b'H',
            b'P',
            b'K',
            b'E',
            (HPKE_KEM_ID_X25519_HKDF_SHA256 >> 8) as u8,
            (HPKE_KEM_ID_X25519_HKDF_SHA256 & 0xff) as u8,
            (HPKE_KDF_ID_HKDF_SHA256 >> 8) as u8,
            (HPKE_KDF_ID_HKDF_SHA256 & 0xff) as u8,
            (aead_id >> 8) as u8,
            (aead_id & 0xff) as u8,
        ]
    }
}

/// Derived RFC 9180 Base mode key schedule values.
struct KeySchedule {
    key: Zeroizing<Vec<u8>>,
    base_nonce: Zeroizing<[u8; HPKE_NONCE_LEN]>,
    #[cfg(test)]
    exporter_secret: Zeroizing<[u8; HKDF_SHA256_LEN]>,
}

/// Returns the active HPKE cryptographic backend name.
#[inline]
#[must_use]
pub const fn hpke_backend_name() -> &'static str {
    #[cfg(not(target_os = "none"))]
    {
        "aws-lc-rs"
    }
    #[cfg(target_os = "none")]
    {
        "rustcrypto-no-std"
    }
}

/// Seals `plaintext` to `recipient_pk` using RFC 9180 HPKE Base mode
/// (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`).
///
/// Draws a fresh 32-byte `ikmE` from `entropy` and derives the ephemeral key
/// pair via RFC 9180 §7.1.3 `DeriveKeyPair`.
pub fn hpke_seal_base<E: EntropySource + ?Sized>(
    entropy: &mut E,
    recipient_pk: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeBaseSealed, HpkeError> {
    let mut ikm_e = Zeroizing::new([0u8; 32]);
    entropy.fill_bytes(&mut *ikm_e)?;
    if is_all_zero(&*ikm_e) {
        return Err(HpkeError::DegenerateKey);
    }

    #[cfg(not(target_os = "none"))]
    {
        seal_base_with_ikm_backend::<HostCrypto>(
            AeadAlg::Aes256Gcm,
            &*ikm_e,
            recipient_pk,
            info,
            aad,
            plaintext,
        )
    }
    #[cfg(target_os = "none")]
    {
        seal_base_with_ikm_backend::<BareCrypto>(
            AeadAlg::Aes256Gcm,
            &*ikm_e,
            recipient_pk,
            info,
            aad,
            plaintext,
        )
    }
}

/// Opens an RFC 9180 HPKE Base mode ciphertext using Partition 0's opaque
/// [`HpkeRecipientHandle`], keeping the recipient private key inside the handle.
pub fn hpke_open_base_with_handle(
    recipient: &HpkeRecipientHandle,
    enc: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    if is_all_zero(enc) || is_all_zero(recipient.public_key()) {
        return Err(HpkeError::DegenerateKey);
    }
    if ciphertext.len() < HPKE_TAG_LEN {
        return Err(HpkeError::InvalidLength);
    }
    let dh = recipient.diffie_hellman(enc)?;

    #[cfg(not(target_os = "none"))]
    {
        open_base_with_dh_backend::<HostCrypto>(
            AeadAlg::Aes256Gcm,
            dh.as_bytes(),
            enc,
            recipient.public_key(),
            info,
            aad,
            ciphertext,
        )
    }
    #[cfg(target_os = "none")]
    {
        open_base_with_dh_backend::<BareCrypto>(
            AeadAlg::Aes256Gcm,
            dh.as_bytes(),
            enc,
            recipient.public_key(),
            info,
            aad,
            ciphertext,
        )
    }
}

/// Opens an RFC 9180 HPKE Base mode ciphertext using the always-compiled
/// bare-metal [`BlindedHpkeRecipientHandle`] and [`BareCrypto`] pipeline.
///
/// Allows host integration tests to verify end-to-end interoperability between
/// host `aws-lc-rs` sealing and the exact bare-metal handle + crypto path.
pub fn hpke_open_base_with_blinded_handle(
    recipient: &BlindedHpkeRecipientHandle,
    enc: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    if is_all_zero(enc) || is_all_zero(recipient.public_key()) {
        return Err(HpkeError::DegenerateKey);
    }
    if ciphertext.len() < HPKE_TAG_LEN {
        return Err(HpkeError::InvalidLength);
    }
    let dh = recipient.diffie_hellman(enc)?;
    open_base_with_dh_backend::<BareCrypto>(
        AeadAlg::Aes256Gcm,
        dh.as_bytes(),
        enc,
        recipient.public_key(),
        info,
        aad,
        ciphertext,
    )
}

// -----------------------------------------------------------------------------
// Backend trait shared by aws-lc-rs (host) and RustCrypto (bare-metal no_std)
// -----------------------------------------------------------------------------

trait HpkeCryptoBackend {
    fn hkdf_extract(salt: &[u8], ikm: &[u8])
        -> Result<Zeroizing<[u8; HKDF_SHA256_LEN]>, HpkeError>;

    fn hkdf_expand(
        prk: &[u8; HKDF_SHA256_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpkeError>;

    fn x25519_public_from_private(
        sk: &[u8; X25519_KEY_LEN],
    ) -> Result<[u8; X25519_KEY_LEN], HpkeError>;

    fn x25519_agree(
        sk: &[u8; X25519_KEY_LEN],
        peer_pk: &[u8; X25519_KEY_LEN],
    ) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, HpkeError>;

    fn aead_seal_in_place_append_tag(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError>;

    fn aead_open_in_place(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError>;
}

fn labeled_extract<B: HpkeCryptoBackend>(
    salt: &[u8],
    suite_id: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<Zeroizing<[u8; HKDF_SHA256_LEN]>, HpkeError> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    B::hkdf_extract(salt, &labeled_ikm)
}

fn labeled_expand<B: HpkeCryptoBackend>(
    prk: &[u8; HKDF_SHA256_LEN],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), HpkeError> {
    let len_u16 = u16::try_from(out.len()).map_err(|_| HpkeError::InvalidExpandLength)?;
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    B::hkdf_expand(prk, &labeled_info, out)
}

/// RFC 9180 §7.1.3 `DeriveKeyPair(ikm)` for `DHKEM(X25519, HKDF-SHA256)`.
fn derive_key_pair<B: HpkeCryptoBackend>(
    ikm: &[u8],
) -> Result<(Zeroizing<[u8; X25519_KEY_LEN]>, [u8; X25519_KEY_LEN]), HpkeError> {
    let dkp_prk = labeled_extract::<B>(b"", &KEM_SUITE_ID, b"dkp_prk", ikm)?;
    let mut sk = Zeroizing::new([0u8; X25519_KEY_LEN]);
    labeled_expand::<B>(&dkp_prk, &KEM_SUITE_ID, b"sk", b"", &mut *sk)?;
    let pk = B::x25519_public_from_private(&sk)?;
    if is_all_zero(&pk) {
        return Err(HpkeError::DegenerateKey);
    }
    Ok((sk, pk))
}

/// RFC 9180 §4.1 `ExtractAndExpand(dh, kem_context)`.
fn extract_and_expand<B: HpkeCryptoBackend>(
    dh: &[u8; X25519_KEY_LEN],
    enc: &[u8; HPKE_ENC_LEN],
    pk_r: &[u8; X25519_KEY_LEN],
) -> Result<Zeroizing<[u8; HKDF_SHA256_LEN]>, HpkeError> {
    if is_all_zero(dh) {
        return Err(HpkeError::DegenerateKey);
    }
    let eae_prk = labeled_extract::<B>(b"", &KEM_SUITE_ID, b"eae_prk", dh)?;
    let mut kem_context = [0u8; HPKE_ENC_LEN + X25519_KEY_LEN];
    kem_context[..HPKE_ENC_LEN].copy_from_slice(enc);
    kem_context[HPKE_ENC_LEN..].copy_from_slice(pk_r);

    let mut shared_secret = Zeroizing::new([0u8; HKDF_SHA256_LEN]);
    labeled_expand::<B>(
        &eae_prk,
        &KEM_SUITE_ID,
        b"shared_secret",
        &kem_context,
        &mut *shared_secret,
    )?;
    Ok(shared_secret)
}

/// RFC 9180 §5.1 `KeyScheduleBase(shared_secret, info)`.
fn key_schedule_base<B: HpkeCryptoBackend>(
    alg: AeadAlg,
    shared_secret: &[u8; HKDF_SHA256_LEN],
    info: &[u8],
) -> Result<KeySchedule, HpkeError> {
    let suite_id = alg.suite_id();

    let psk_id_hash = labeled_extract::<B>(b"", &suite_id, b"psk_id_hash", b"")?;
    let info_hash = labeled_extract::<B>(b"", &suite_id, b"info_hash", info)?;

    let mut key_schedule_context = [0u8; 1 + HKDF_SHA256_LEN + HKDF_SHA256_LEN];
    key_schedule_context[0] = HPKE_MODE_BASE;
    key_schedule_context[1..1 + HKDF_SHA256_LEN].copy_from_slice(&*psk_id_hash);
    key_schedule_context[1 + HKDF_SHA256_LEN..].copy_from_slice(&*info_hash);

    let secret = labeled_extract::<B>(shared_secret, &suite_id, b"secret", b"")?;

    let mut key = Zeroizing::new(alloc::vec![0u8; alg.key_len()]);
    labeled_expand::<B>(&secret, &suite_id, b"key", &key_schedule_context, &mut key)?;

    let mut base_nonce = Zeroizing::new([0u8; HPKE_NONCE_LEN]);
    labeled_expand::<B>(
        &secret,
        &suite_id,
        b"base_nonce",
        &key_schedule_context,
        &mut *base_nonce,
    )?;

    #[cfg(test)]
    let exporter_secret = {
        let mut exp = Zeroizing::new([0u8; HKDF_SHA256_LEN]);
        labeled_expand::<B>(&secret, &suite_id, b"exp", &key_schedule_context, &mut *exp)?;
        exp
    };

    Ok(KeySchedule {
        key,
        base_nonce,
        #[cfg(test)]
        exporter_secret,
    })
}

#[cfg(test)]
fn compute_seq_nonce(base_nonce: &[u8; HPKE_NONCE_LEN], seq: u64) -> [u8; HPKE_NONCE_LEN] {
    let mut nonce = *base_nonce;
    let seq_be = seq.to_be_bytes();
    for i in 0..seq_be.len() {
        nonce[HPKE_NONCE_LEN - seq_be.len() + i] ^= seq_be[i];
    }
    nonce
}

fn seal_base_with_ikm_backend<B: HpkeCryptoBackend>(
    alg: AeadAlg,
    ikm_e: &[u8],
    recipient_pk: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeBaseSealed, HpkeError> {
    if is_all_zero(recipient_pk) {
        return Err(HpkeError::DegenerateKey);
    }
    let (sk_e, enc) = derive_key_pair::<B>(ikm_e)?;
    let dh = B::x25519_agree(&sk_e, recipient_pk)?;
    let shared_secret = extract_and_expand::<B>(&dh, &enc, recipient_pk)?;
    let ks = key_schedule_base::<B>(alg, &shared_secret, info)?;

    let mut buffer = Vec::with_capacity(plaintext.len() + HPKE_TAG_LEN);
    buffer.extend_from_slice(plaintext);
    B::aead_seal_in_place_append_tag(alg, &ks.key, &ks.base_nonce, aad, &mut buffer)?;
    Ok(HpkeBaseSealed {
        enc,
        ciphertext: buffer,
    })
}

fn open_base_with_dh_backend<B: HpkeCryptoBackend>(
    alg: AeadAlg,
    dh: &[u8; X25519_KEY_LEN],
    enc: &[u8; HPKE_ENC_LEN],
    recipient_pk: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    if is_all_zero(dh) || is_all_zero(enc) || is_all_zero(recipient_pk) {
        return Err(HpkeError::DegenerateKey);
    }
    if ciphertext.len() < HPKE_TAG_LEN {
        return Err(HpkeError::InvalidLength);
    }
    let shared_secret = extract_and_expand::<B>(dh, enc, recipient_pk)?;
    let ks = key_schedule_base::<B>(alg, &shared_secret, info)?;

    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    B::aead_open_in_place(alg, &ks.key, &ks.base_nonce, aad, &mut buffer)?;
    Ok(buffer)
}

#[cfg(test)]
fn open_base_with_sk_backend<B: HpkeCryptoBackend>(
    alg: AeadAlg,
    sk_r: &[u8; X25519_KEY_LEN],
    enc: &[u8; HPKE_ENC_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let pk_r = B::x25519_public_from_private(sk_r)?;
    let dh = B::x25519_agree(sk_r, enc)?;
    open_base_with_dh_backend::<B>(alg, &dh, enc, &pk_r, info, aad, ciphertext)
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

// -----------------------------------------------------------------------------
// Host backend: aws-lc-rs
// -----------------------------------------------------------------------------

#[cfg(not(target_os = "none"))]
struct HostCrypto;

#[cfg(not(target_os = "none"))]
struct SliceKeyType(usize);

#[cfg(not(target_os = "none"))]
impl aws_lc_rs::hkdf::KeyType for SliceKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(not(target_os = "none"))]
impl HpkeCryptoBackend for HostCrypto {
    fn hkdf_extract(
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<Zeroizing<[u8; HKDF_SHA256_LEN]>, HpkeError> {
        let zero_salt = [0u8; HKDF_SHA256_LEN];
        let effective_salt = if salt.is_empty() { &zero_salt } else { salt };
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, effective_salt);
        let tag = aws_lc_rs::hmac::sign(&key, ikm);
        let mut out = Zeroizing::new([0u8; HKDF_SHA256_LEN]);
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn hkdf_expand(
        prk: &[u8; HKDF_SHA256_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpkeError> {
        let prk = aws_lc_rs::hkdf::Prk::new_less_safe(aws_lc_rs::hkdf::HKDF_SHA256, prk);
        let info_slices = [info];
        let okm = prk
            .expand(&info_slices, SliceKeyType(out.len()))
            .map_err(|_| HpkeError::CryptoError)?;
        okm.fill(out).map_err(|_| HpkeError::CryptoError)
    }

    fn x25519_public_from_private(
        sk: &[u8; X25519_KEY_LEN],
    ) -> Result<[u8; X25519_KEY_LEN], HpkeError> {
        let priv_key =
            aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, sk)
                .map_err(|_| HpkeError::DegenerateKey)?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| HpkeError::DegenerateKey)?;
        let mut out = [0u8; X25519_KEY_LEN];
        if pub_key.as_ref().len() != X25519_KEY_LEN {
            return Err(HpkeError::InvalidLength);
        }
        out.copy_from_slice(pub_key.as_ref());
        Ok(out)
    }

    fn x25519_agree(
        sk: &[u8; X25519_KEY_LEN],
        peer_pk: &[u8; X25519_KEY_LEN],
    ) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, HpkeError> {
        if is_all_zero(peer_pk) {
            return Err(HpkeError::DegenerateKey);
        }
        let priv_key =
            aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, sk)
                .map_err(|_| HpkeError::DegenerateKey)?;
        let peer =
            aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::X25519, peer_pk);
        aws_lc_rs::agreement::agree(&priv_key, peer, HpkeError::DegenerateKey, |shared| {
            if shared.len() != X25519_KEY_LEN || is_all_zero(shared) {
                return Err(HpkeError::DegenerateKey);
            }
            let mut out = Zeroizing::new([0u8; X25519_KEY_LEN]);
            out.copy_from_slice(shared);
            Ok(out)
        })
    }

    fn aead_seal_in_place_append_tag(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError> {
        let aead_alg = match alg {
            #[cfg(test)]
            AeadAlg::Aes128Gcm => &aws_lc_rs::aead::AES_128_GCM,
            AeadAlg::Aes256Gcm => &aws_lc_rs::aead::AES_256_GCM,
        };
        let unbound = aws_lc_rs::aead::UnboundKey::new(aead_alg, key)
            .map_err(|_| HpkeError::InvalidLength)?;
        let sealing_key = aws_lc_rs::aead::LessSafeKey::new(unbound);
        let nonce = aws_lc_rs::aead::Nonce::assume_unique_for_key(*nonce);
        sealing_key
            .seal_in_place_append_tag(nonce, aws_lc_rs::aead::Aad::from(aad), buffer)
            .map_err(|_| HpkeError::CryptoError)
    }

    fn aead_open_in_place(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError> {
        let aead_alg = match alg {
            #[cfg(test)]
            AeadAlg::Aes128Gcm => &aws_lc_rs::aead::AES_128_GCM,
            AeadAlg::Aes256Gcm => &aws_lc_rs::aead::AES_256_GCM,
        };
        let unbound = aws_lc_rs::aead::UnboundKey::new(aead_alg, key)
            .map_err(|_| HpkeError::InvalidLength)?;
        let opening_key = aws_lc_rs::aead::LessSafeKey::new(unbound);
        let nonce = aws_lc_rs::aead::Nonce::assume_unique_for_key(*nonce);
        let plain_len = opening_key
            .open_in_place(nonce, aws_lc_rs::aead::Aad::from(aad), buffer)
            .map_err(|_| HpkeError::AuthenticationFailed)?
            .len();
        buffer.truncate(plain_len);
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Bare-metal no_std backend: blinded dual-checked X25519 + hkdf + sha2 + aes-gcm
// -----------------------------------------------------------------------------

struct BareCrypto;

/// Derives a pair of 64-byte blinding masks for `BareCrypto` X25519 operations.
///
/// **Note:** Because the internal `HpkeCryptoBackend` trait methods do not take
/// an `EntropySource` (so RFC 9180 KAT vectors stay deterministic), these masks
/// are deterministic per `(domain, sk, peer)` input. By contrast,
/// [`BlindedHpkeRecipientHandle`] (and bare-metal [`HpkeRecipientHandle`])
/// ratchet fresh counter-keyed masks on every call and mix caller entropy in
/// `diffie_hellman_blinded`.
#[cfg_attr(not(any(target_os = "none", test)), allow(dead_code))]
fn derive_bare_x25519_masks(
    domain: &[u8],
    sk: &[u8; X25519_KEY_LEN],
    peer: &[u8; X25519_KEY_LEN],
) -> (
    Zeroizing<[u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]>,
    Zeroizing<[u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]>,
) {
    use sha2::Digest;
    use zeroize::Zeroize;

    let mut mask_a = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    let mut da = sha2::Sha512::new()
        .chain_update(domain)
        .chain_update(b"/a")
        .chain_update(sk.as_slice())
        .chain_update(peer.as_slice())
        .finalize();
    mask_a.copy_from_slice(&da);
    da.zeroize();

    let mut mask_b = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    let mut db = sha2::Sha512::new()
        .chain_update(domain)
        .chain_update(b"/b")
        .chain_update(sk.as_slice())
        .chain_update(peer.as_slice())
        .finalize();
    mask_b.copy_from_slice(&db);
    db.zeroize();

    (mask_a, mask_b)
}

impl HpkeCryptoBackend for BareCrypto {
    fn hkdf_extract(
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<Zeroizing<[u8; HKDF_SHA256_LEN]>, HpkeError> {
        let (mut prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm);
        let mut out = Zeroizing::new([0u8; HKDF_SHA256_LEN]);
        out.copy_from_slice(prk.as_slice());
        zeroize::Zeroize::zeroize(prk.as_mut_slice());
        Ok(out)
    }

    fn hkdf_expand(
        prk: &[u8; HKDF_SHA256_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpkeError> {
        let hk = hkdf::Hkdf::<sha2::Sha256>::from_prk(prk).map_err(|_| HpkeError::InvalidLength)?;
        hk.expand(info, out).map_err(|_| HpkeError::CryptoError)
    }

    fn x25519_public_from_private(
        sk: &[u8; X25519_KEY_LEN],
    ) -> Result<[u8; X25519_KEY_LEN], HpkeError> {
        let (mask_a, mask_b) = derive_bare_x25519_masks(
            b"skyuos/hpke-bare-x25519-pub/v1",
            sk,
            &crate::x25519_blinded::X25519_BASEPOINT,
        );
        let out = crate::x25519_blinded::x25519_basepoint_blinded_dual_check(sk, &mask_a, &mask_b)
            .map_err(|err| match err {
                crate::x25519_blinded::X25519BlindedError::DegenerateKey => {
                    HpkeError::DegenerateKey
                }
                crate::x25519_blinded::X25519BlindedError::FaultDetected => HpkeError::CryptoError,
            })?;
        Ok(out)
    }

    fn x25519_agree(
        sk: &[u8; X25519_KEY_LEN],
        peer_pk: &[u8; X25519_KEY_LEN],
    ) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, HpkeError> {
        if is_all_zero(peer_pk) {
            return Err(HpkeError::DegenerateKey);
        }
        let (mask_a, mask_b) =
            derive_bare_x25519_masks(b"skyuos/hpke-bare-x25519-dh/v1", sk, peer_pk);
        let shared =
            crate::x25519_blinded::x25519_blinded_dual_check(sk, peer_pk, &mask_a, &mask_b)
                .map_err(|err| match err {
                    crate::x25519_blinded::X25519BlindedError::DegenerateKey => {
                        HpkeError::DegenerateKey
                    }
                    crate::x25519_blinded::X25519BlindedError::FaultDetected => {
                        HpkeError::CryptoError
                    }
                })?;
        Ok(shared)
    }

    fn aead_seal_in_place_append_tag(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError> {
        use aes_gcm::aead::{AeadInOut, KeyInit};
        let nonce_ref = aes_gcm::Nonce::from(*nonce);
        match alg {
            #[cfg(test)]
            AeadAlg::Aes128Gcm => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                    .map_err(|_| HpkeError::InvalidLength)?;
                cipher
                    .encrypt_in_place(&nonce_ref, aad, buffer)
                    .map_err(|_| HpkeError::CryptoError)
            }
            AeadAlg::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                    .map_err(|_| HpkeError::InvalidLength)?;
                cipher
                    .encrypt_in_place(&nonce_ref, aad, buffer)
                    .map_err(|_| HpkeError::CryptoError)
            }
        }
    }

    fn aead_open_in_place(
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8; HPKE_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), HpkeError> {
        use aes_gcm::aead::{AeadInOut, KeyInit};
        let nonce_ref = aes_gcm::Nonce::from(*nonce);
        match alg {
            #[cfg(test)]
            AeadAlg::Aes128Gcm => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                    .map_err(|_| HpkeError::InvalidLength)?;
                cipher
                    .decrypt_in_place(&nonce_ref, aad, buffer)
                    .map_err(|_| HpkeError::AuthenticationFailed)
            }
            AeadAlg::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                    .map_err(|_| HpkeError::InvalidLength)?;
                cipher
                    .decrypt_in_place(&nonce_ref, aad, buffer)
                    .map_err(|_| HpkeError::AuthenticationFailed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::BootIdentity;

    struct CounterEntropy(u64);

    impl EntropySource for CounterEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for b in dest.iter_mut() {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                *b = (z & 0xff) as u8;
            }
            Ok(())
        }
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2));
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).expect("hex") as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_32(hex: &str) -> [u8; 32] {
        hex_decode(hex).try_into().expect("32 bytes")
    }

    fn hex_12(hex: &str) -> [u8; 12] {
        hex_decode(hex).try_into().expect("12 bytes")
    }

    struct Rfc9180Vector<'a> {
        alg: AeadAlg,
        info: &'a str,
        ikm_e: &'a str,
        pk_em: &'a str,
        sk_em: &'a str,
        ikm_r: &'a str,
        pk_rm: &'a str,
        sk_rm: &'a str,
        enc: &'a str,
        shared_secret: &'a str,
        key: &'a str,
        base_nonce: &'a str,
        exporter_secret: &'a str,
        encryptions: &'a [(&'a str, &'a str, &'a str, &'a str)], // (aad, pt, ct, nonce)
    }

    // Official RFC 9180 Appendix A.1.1:
    // mode=0 (Base), kem=0x0020 DHKEM(X25519, HKDF-SHA256), kdf=0x0001 HKDF-SHA256,
    // aead=0x0001 AES-128-GCM.
    const RFC9180_A1_1: Rfc9180Vector<'static> = Rfc9180Vector {
        alg: AeadAlg::Aes128Gcm,
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        pk_em: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        ikm_r: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        sk_rm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        shared_secret: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
        key: "4531685d41d65f03dc48f6b8302c05b0",
        base_nonce: "56d890e5accaaf011cff4b7d",
        exporter_secret: "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8",
        encryptions: &[
            (
                "436f756e742d30",
                "4265617574792069732074727574682c20747275746820626561757479",
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                "56d890e5accaaf011cff4b7d",
            ),
            (
                "436f756e742d31",
                "4265617574792069732074727574682c20747275746820626561757479",
                "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
                "56d890e5accaaf011cff4b7c",
            ),
            (
                "436f756e742d32",
                "4265617574792069732074727574682c20747275746820626561757479",
                "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180",
                "56d890e5accaaf011cff4b7f",
            ),
        ],
    };

    // Official CFRG RFC 9180 test vector:
    // mode=0 (Base), kem=0x0020 DHKEM(X25519, HKDF-SHA256), kdf=0x0001 HKDF-SHA256,
    // aead=0x0002 AES-256-GCM.
    const RFC9180_AES256_BASE: Rfc9180Vector<'static> = Rfc9180Vector {
        alg: AeadAlg::Aes256Gcm,
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9",
        pk_em: "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        sk_em: "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11",
        ikm_r: "dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee",
        pk_rm: "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c",
        sk_rm: "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d",
        enc: "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        shared_secret: "3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b",
        key: "f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f",
        base_nonce: "151d9929e2449747889bc923",
        exporter_secret: "86017151bbff6a1940e8abae2ac9e0e7032e33df1eaaecc02ca6259b130d62df",
        encryptions: &[
            (
                "436f756e742d30",
                "4265617574792069732074727574682c20747275746820626561757479",
                "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a",
                "151d9929e2449747889bc923",
            ),
            (
                "436f756e742d31",
                "4265617574792069732074727574682c20747275746820626561757479",
                "2c43aff25343fdbff864506f0818b9d87df84ea01b1a2144d23b4d40c26bf655fdf197fe40297a8aebeed5cc2d",
                "151d9929e2449747889bc922",
            ),
            (
                "436f756e742d32",
                "4265617574792069732074727574682c20747275746820626561757479",
                "e0a8f2cf92ff61215edbb8c55dc31fe9e2eb42a5685867bb6854211542099f9e940c4b41c192bc390835b1a5f7",
                "151d9929e2449747889bc921",
            ),
        ],
    };

    fn check_vector<B: HpkeCryptoBackend>(vec: &Rfc9180Vector<'_>) {
        let info = hex_decode(vec.info);
        let ikm_e = hex_decode(vec.ikm_e);
        let ikm_r = hex_decode(vec.ikm_r);
        let expected_sk_e = hex_32(vec.sk_em);
        let expected_pk_e = hex_32(vec.pk_em);
        let expected_sk_r = hex_32(vec.sk_rm);
        let expected_pk_r = hex_32(vec.pk_rm);
        let expected_enc = hex_32(vec.enc);
        let expected_ss = hex_32(vec.shared_secret);
        let expected_key = hex_decode(vec.key);
        let expected_nonce = hex_12(vec.base_nonce);
        let expected_exp = hex_32(vec.exporter_secret);

        let (sk_e, pk_e) = derive_key_pair::<B>(&ikm_e).unwrap();
        assert_eq!(*sk_e, expected_sk_e);
        assert_eq!(pk_e, expected_pk_e);

        let (sk_r, pk_r) = derive_key_pair::<B>(&ikm_r).unwrap();
        assert_eq!(*sk_r, expected_sk_r);
        assert_eq!(pk_r, expected_pk_r);

        let dh_sender = B::x25519_agree(&sk_e, &pk_r).unwrap();
        let ss_sender = extract_and_expand::<B>(&dh_sender, &pk_e, &pk_r).unwrap();
        assert_eq!(*ss_sender, expected_ss);

        let dh_recv = B::x25519_agree(&sk_r, &expected_enc).unwrap();
        let ss_recv = extract_and_expand::<B>(&dh_recv, &expected_enc, &pk_r).unwrap();
        assert_eq!(*ss_recv, expected_ss);

        let ks = key_schedule_base::<B>(vec.alg, &ss_sender, &info).unwrap();
        assert_eq!(*ks.key, expected_key);
        assert_eq!(*ks.base_nonce, expected_nonce);
        assert_eq!(*ks.exporter_secret, expected_exp);

        for (seq, &(aad_hex, pt_hex, ct_hex, nonce_hex)) in vec.encryptions.iter().enumerate() {
            let aad = hex_decode(aad_hex);
            let pt = hex_decode(pt_hex);
            let expected_ct = hex_decode(ct_hex);
            let nonce = compute_seq_nonce(&ks.base_nonce, seq as u64);
            assert_eq!(nonce, hex_12(nonce_hex));

            let mut buf = pt.clone();
            B::aead_seal_in_place_append_tag(vec.alg, &ks.key, &nonce, &aad, &mut buf).unwrap();
            assert_eq!(buf, expected_ct);

            B::aead_open_in_place(vec.alg, &ks.key, &nonce, &aad, &mut buf).unwrap();
            assert_eq!(buf, pt);
        }

        // Single-shot seq=0 seal/open matches enc[0].
        let (aad0, pt0, ct0, _) = vec.encryptions[0];
        let sealed = seal_base_with_ikm_backend::<B>(
            vec.alg,
            &ikm_e,
            &pk_r,
            &info,
            &hex_decode(aad0),
            &hex_decode(pt0),
        )
        .unwrap();
        assert_eq!(sealed.enc, expected_enc);
        assert_eq!(sealed.ciphertext, hex_decode(ct0));

        let opened = open_base_with_sk_backend::<B>(
            vec.alg,
            &sk_r,
            &sealed.enc,
            &info,
            &hex_decode(aad0),
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(*opened, hex_decode(pt0));
    }

    #[test]
    fn rfc9180_appendix_a1_and_aes256_kat_both_backends() {
        check_vector::<HostCrypto>(&RFC9180_A1_1);
        check_vector::<BareCrypto>(&RFC9180_A1_1);
        check_vector::<HostCrypto>(&RFC9180_AES256_BASE);
        check_vector::<BareCrypto>(&RFC9180_AES256_BASE);
    }

    #[test]
    fn cross_backend_interop_and_handle_unwrap() {
        let mut entropy = CounterEntropy(0xC003_1234);
        let ikm_e = [0x42u8; 32];
        let info = b"skyuos/p0-kms-hpke/v1";
        let aad = b"tenant-a|dek-v7";
        let dek = [0xA5u8; 32];

        // Raw key cross-backend: host -> bare and bare -> host.
        let (sk_r, pk_r) = derive_key_pair::<HostCrypto>(&[0x77u8; 32]).unwrap();
        let sealed_host = seal_base_with_ikm_backend::<HostCrypto>(
            AeadAlg::Aes256Gcm,
            &ikm_e,
            &pk_r,
            info,
            aad,
            &dek,
        )
        .unwrap();
        let opened_bare = open_base_with_sk_backend::<BareCrypto>(
            AeadAlg::Aes256Gcm,
            &sk_r,
            &sealed_host.enc,
            info,
            aad,
            &sealed_host.ciphertext,
        )
        .unwrap();
        assert_eq!(opened_bare.as_slice(), dek);

        let sealed_bare = seal_base_with_ikm_backend::<BareCrypto>(
            AeadAlg::Aes256Gcm,
            &ikm_e,
            &pk_r,
            info,
            aad,
            &dek,
        )
        .unwrap();
        assert_eq!(sealed_host, sealed_bare);
        let opened_host = open_base_with_sk_backend::<HostCrypto>(
            AeadAlg::Aes256Gcm,
            &sk_r,
            &sealed_bare.enc,
            info,
            aad,
            &sealed_bare.ciphertext,
        )
        .unwrap();
        assert_eq!(opened_host.as_slice(), dek);

        // With BootIdentity / HpkeRecipientHandle (public API uses host aws-lc-rs).
        let p0 = BootIdentity::generate(&mut entropy).unwrap();
        let sealed = hpke_seal_base(
            &mut entropy,
            p0.hpke_recipient().public_key(),
            info,
            aad,
            &dek,
        )
        .unwrap();
        let opened_via_api = hpke_open_base_with_handle(
            p0.hpke_recipient(),
            &sealed.enc,
            info,
            aad,
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(opened_via_api.as_slice(), dek);

        let dh_bare = p0.hpke_recipient().diffie_hellman(&sealed.enc).unwrap();
        let opened_via_bare = open_base_with_dh_backend::<BareCrypto>(
            AeadAlg::Aes256Gcm,
            dh_bare.as_bytes(),
            &sealed.enc,
            p0.hpke_recipient().public_key(),
            info,
            aad,
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(opened_via_bare.as_slice(), dek);
    }

    #[test]
    fn reject_tampering_aad_mismatch_wrong_key_and_low_order_points() {
        let mut entropy = CounterEntropy(0xBEEF_9180);
        let p0_a = BootIdentity::generate(&mut entropy).unwrap();
        let p0_b = BootIdentity::generate(&mut entropy).unwrap();
        let info = b"skyuos/p0-kms-hpke/v1";
        let aad = b"tenant-a|dek-v1";
        let dek = [0x33u8; 32];

        let sealed = hpke_seal_base(
            &mut entropy,
            p0_a.hpke_recipient().public_key(),
            info,
            aad,
            &dek,
        )
        .unwrap();

        // Wrong AAD.
        assert_eq!(
            hpke_open_base_with_handle(
                p0_a.hpke_recipient(),
                &sealed.enc,
                info,
                b"tenant-b|dek-v1",
                &sealed.ciphertext,
            ),
            Err(HpkeError::AuthenticationFailed)
        );
        // Wrong info.
        assert_eq!(
            hpke_open_base_with_handle(
                p0_a.hpke_recipient(),
                &sealed.enc,
                b"other-info",
                aad,
                &sealed.ciphertext,
            ),
            Err(HpkeError::AuthenticationFailed)
        );
        // Wrong recipient key.
        assert_eq!(
            hpke_open_base_with_handle(
                p0_b.hpke_recipient(),
                &sealed.enc,
                info,
                aad,
                &sealed.ciphertext,
            ),
            Err(HpkeError::AuthenticationFailed)
        );
        // Tampered enc.
        let mut bad_enc = sealed.enc;
        bad_enc[0] ^= 0x01;
        assert!(hpke_open_base_with_handle(
            p0_a.hpke_recipient(),
            &bad_enc,
            info,
            aad,
            &sealed.ciphertext,
        )
        .is_err());
        // Tampered ciphertext and tag.
        let mut bad_ct = sealed.ciphertext.clone();
        bad_ct[0] ^= 0x80;
        assert_eq!(
            hpke_open_base_with_handle(p0_a.hpke_recipient(), &sealed.enc, info, aad, &bad_ct,),
            Err(HpkeError::AuthenticationFailed)
        );
        let mut bad_tag = sealed.ciphertext.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            hpke_open_base_with_handle(p0_a.hpke_recipient(), &sealed.enc, info, aad, &bad_tag,),
            Err(HpkeError::AuthenticationFailed)
        );
        // Truncated ciphertext.
        assert_eq!(
            hpke_open_base_with_handle(
                p0_a.hpke_recipient(),
                &sealed.enc,
                info,
                aad,
                &sealed.ciphertext[..HPKE_TAG_LEN - 1],
            ),
            Err(HpkeError::InvalidLength)
        );

        // RFC 7748 all-zero and small-order X25519 points rejected on both backends.
        let order8_point: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        assert_eq!(
            hpke_seal_base(&mut entropy, &[0u8; 32], info, aad, &dek),
            Err(HpkeError::DegenerateKey)
        );
        assert_eq!(
            hpke_seal_base(&mut entropy, &order8_point, info, aad, &dek),
            Err(HpkeError::DegenerateKey)
        );
        assert_eq!(
            seal_base_with_ikm_backend::<BareCrypto>(
                AeadAlg::Aes256Gcm,
                &[0x11u8; 32],
                &order8_point,
                info,
                aad,
                &dek,
            ),
            Err(HpkeError::DegenerateKey)
        );
    }

    #[test]
    fn assert_send_sync_and_backend() {
        fn check<T: Send + Sync>() {}
        check::<HpkeError>();
        check::<HpkeBaseSealed>();
        assert_eq!(hpke_backend_name(), "aws-lc-rs");
    }
}
