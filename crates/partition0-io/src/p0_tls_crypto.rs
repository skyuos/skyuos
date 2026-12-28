//! Pure-Rust `#![no_std]` `rustls::crypto::CryptoProvider` for Partition 0 TLS 1.3.
//!
//! Supported algorithms (TLS 1.3 only; zero C/asm, zero `std`, zero `getrandom`):
//! - **Cipher suites:** `TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`
//!   (backed by `aes-gcm` + `sha2` + `hmac` + `hkdf`).
//! - **Key exchange:** `X25519` (`aws-lc-rs` on host, blinded dual-checked
//!   [`crate::x25519_blinded`] on bare metal) and `secp256r1` (`p256::ecdh`),
//!   with constant-time all-zero shared-secret rejection.
//! - **Signature verification:** `ED25519` (`ed25519-dalek` strict verification) and
//!   `ECDSA_P256_SHA256` (`p256::ecdsa` ASN.1 DER verification, uncompressed SEC1 only).
//! - **Signing keys (`KeyProvider`):** PKCS#8 Ed25519 and PKCS#8/SEC1 P-256
//!   (for mTLS client authentication and in-tree TLS 1.3 server tests).
//! - **Randomness (`SecureRandom`):** fail-closed SHA-256 ratcheting DRBG seeded
//!   from a caller-injected [`EntropySource`] (returns `GetRandomFailed` if unseeded;
//!   all-zero seeds are rejected).
//! - **Wall clock (`TimeProvider`):** [`P0TimeProvider`] backed by caller-injected
//!   Unix epoch seconds (returns `None` when unset so certificate validity checks
//!   fail closed instead of silently trusting epoch 0).
//!
//! ## Scope & §4.3 / §7.3 Design Note
//! This `#![no_std]` pure-Rust provider supports **Ed25519 and ECDSA-P256-SHA256
//! certificate chains only** (suitable for private PKIs / mTLS coordinator, KMS,
//! and private object-store endpoints). RSA and P-384 public CA chains are
//! intentionally excluded to avoid pure-Rust `rsa` Marvin-attack risk on bare-metal
//! software backends; peers offering only RSA/P-384 fail closed with a TLS
//! handshake error (`HandshakeFailure` / `CertificateError`).
//!
//! Bare-metal `p0-kernel` builds on `x86_64-unknown-none` compile with software
//! backends (`curve25519_dalek_backend="serial"`, `sha2_backend="soft"`,
//! `aes_backend="soft"`, `polyval_backend="soft"`), which intentionally deviates
//! from §4.3 (`aws-lc-rs`) and §7.3's 10+ Gbps throughput target until hardware
//! offload / `aws-lc-rs` integration (`KM03` / `p0-vaes`) is wired.
//!
//! All symmetric keys, IVs, HMAC keys, ephemeral KX seeds, and private signing keys
//! are zeroized on drop and redacted in `Debug` output.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce, Tag as AesTag};
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519DalekSigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use hkdf::Hkdf as RustCryptoHkdf;
use hmac::{Hmac as RustCryptoHmac, Mac as _};
use p256::ecdh::diffie_hellman as p256_diffie_hellman;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256EcdsaSigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::subtle::ConstantTimeEq;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::hash::{self, HashAlgorithm};
use rustls::crypto::hmac as rustls_hmac;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider,
    SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{
    alg_id, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::sign::{Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error as RustlsError, NamedGroup,
    ProtocolVersion, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{EntropySource, IdentityError};

const AES_128_KEY_LEN: usize = 16;
const AES_256_KEY_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;
const SHA256_LEN: usize = 32;
const SHA384_LEN: usize = 48;
const X25519_KEY_LEN: usize = 32;
const P256_SCALAR_LEN: usize = 32;
const P256_UNCOMPRESSED_POINT_LEN: usize = 65;
const P256_MAX_KEYGEN_ATTEMPTS: usize = 64;
const RNG_SEED_LEN: usize = 32;

const RNG_RESEED_DOMAIN: &[u8] = b"skyuos/p0-tls-rng/reseed/v1";
const RNG_BLOCK_DOMAIN: &[u8] = b"skyuos/p0-tls-rng/block/v1";
const RNG_RATCHET_DOMAIN: &[u8] = b"skyuos/p0-tls-rng/ratchet/v1";

/// RFC 8446 §7.1 prefix prepended to every TLS 1.3 HKDF-Expand-Label string.
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";

// ============================================================================
// Fail-closed, zeroizing SHA-256 ratcheting DRBG
// ============================================================================

/// Thread-safe, lock-based (zero `unsafe`) SHA-256 DRBG state.
///
/// The pool starts **unseeded**; callers must inject non-zero entropy via
/// [`P0SecureRandom::mix_seed`] or [`P0SecureRandom::mix_entropy_source`]
/// before [`SecureRandom::fill`] succeeds.
pub struct P0SecureRandom {
    lock: AtomicBool,
    initialized: AtomicBool,
    key_words: [AtomicU64; 4],
    counter: AtomicU64,
}

struct SpinGuard<'a>(&'a AtomicBool);

impl Drop for SpinGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl fmt::Debug for P0SecureRandom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P0SecureRandom")
            .field("initialized", &self.initialized.load(Ordering::Acquire))
            .finish()
    }
}

impl P0SecureRandom {
    /// Creates a new unseeded DRBG that fails closed until entropy is injected.
    pub const fn new_unseeded() -> Self {
        Self {
            lock: AtomicBool::new(false),
            initialized: AtomicBool::new(false),
            key_words: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            counter: AtomicU64::new(0),
        }
    }

    /// Creates a new DRBG seeded from a caller-provided [`EntropySource`].
    pub fn from_entropy(source: &mut dyn EntropySource) -> Result<Self, IdentityError> {
        let rng = Self::new_unseeded();
        rng.mix_entropy_source(source)?;
        Ok(rng)
    }

    /// Returns `true` if non-zero entropy has been mixed into this DRBG.
    #[inline]
    pub fn is_seeded(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    fn acquire(&self) -> SpinGuard<'_> {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        SpinGuard(&self.lock)
    }

    fn read_key_locked(&self) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0u8; 32]);
        for (i, word) in self.key_words.iter().enumerate() {
            let bytes = word.load(Ordering::Relaxed).to_le_bytes();
            key[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
        }
        key
    }

    fn write_key_locked(&self, key: &[u8; 32]) {
        for (i, word) in self.key_words.iter().enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&key[i * 8..(i + 1) * 8]);
            word.store(u64::from_le_bytes(bytes), Ordering::Relaxed);
        }
    }

    /// Mixes a mandatory non-zero 32-byte entropy seed into the DRBG state.
    ///
    /// Rejects all-zero seeds with [`IdentityError::DegenerateKey`].
    pub fn mix_seed(&self, seed: &[u8; RNG_SEED_LEN]) -> Result<(), IdentityError> {
        if bool::from(seed.ct_eq(&[0u8; RNG_SEED_LEN])) {
            return Err(IdentityError::DegenerateKey);
        }
        let _guard = self.acquire();
        let old_key = self.read_key_locked();
        let ctr = self.counter.fetch_add(1, Ordering::Relaxed);

        let mut hasher = Sha256::new();
        hasher.update(RNG_RESEED_DOMAIN);
        hasher.update(*old_key);
        hasher.update(ctr.to_be_bytes());
        hasher.update(seed);
        let mut digest = Zeroizing::new([0u8; 32]);
        digest.copy_from_slice(&hasher.finalize());

        self.write_key_locked(&digest);
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    /// Pulls 32 bytes from `source`, rejects all-zero output, and mixes it in.
    pub fn mix_entropy_source(&self, source: &mut dyn EntropySource) -> Result<(), IdentityError> {
        let mut seed = Zeroizing::new([0u8; RNG_SEED_LEN]);
        source.fill_bytes(&mut *seed)?;
        self.mix_seed(&seed)
    }

    /// Fills `buf` from the CSPRNG pool, returning [`IdentityError::EntropyFailed`]
    /// if the pool is unseeded or locked.
    pub fn fill_bytes_checked(&self, buf: &mut [u8]) -> Result<(), IdentityError> {
        self.fill_checked(buf)
            .map_err(|_| IdentityError::EntropyFailed)
    }

    fn fill_checked(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if !self.is_seeded() {
            return Err(GetRandomFailed);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let _guard = self.acquire();
        if !self.initialized.load(Ordering::Relaxed) {
            return Err(GetRandomFailed);
        }
        let key = self.read_key_locked();
        let ctr = self.counter.fetch_add(1, Ordering::Relaxed);

        let mut block_idx: u64 = 0;
        for chunk in buf.chunks_mut(SHA256_LEN) {
            let mut hasher = Sha256::new();
            hasher.update(RNG_BLOCK_DOMAIN);
            hasher.update(*key);
            hasher.update(ctr.to_be_bytes());
            hasher.update(block_idx.to_be_bytes());
            let mut block = Zeroizing::new([0u8; SHA256_LEN]);
            block.copy_from_slice(&hasher.finalize());
            chunk.copy_from_slice(&block[..chunk.len()]);
            block_idx = block_idx.wrapping_add(1);
        }

        // Ratchet the key immediately for backtracking resistance.
        let mut ratchet = Sha256::new();
        ratchet.update(RNG_RATCHET_DOMAIN);
        ratchet.update(*key);
        ratchet.update(ctr.to_be_bytes());
        ratchet.update(block_idx.to_be_bytes());
        let mut next_key = Zeroizing::new([0u8; 32]);
        next_key.copy_from_slice(&ratchet.finalize());
        self.write_key_locked(&next_key);
        Ok(())
    }
}

impl SecureRandom for P0SecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.fill_checked(buf)
    }
}

/// Process-wide static DRBG referenced by [`p0_crypto_provider`].
///
/// Starts unseeded; callers must seed it via [`seed_global_entropy`],
/// [`seed_global_bytes`], [`crypto_provider_from_entropy`], or constructing a
/// [`crate::p0_net_tls::P0NetEndpoint`] with a non-zero seed.
pub static P0_SECURE_RANDOM: P0SecureRandom = P0SecureRandom::new_unseeded();

/// Seeds the global [`P0_SECURE_RANDOM`] pool from a caller-injected [`EntropySource`].
pub fn seed_global_entropy(source: &mut dyn EntropySource) -> Result<(), IdentityError> {
    P0_SECURE_RANDOM.mix_entropy_source(source)
}

/// Mixes a mandatory non-zero 32-byte seed into the global [`P0_SECURE_RANDOM`] pool.
pub fn seed_global_bytes(seed: &[u8; RNG_SEED_LEN]) -> Result<(), IdentityError> {
    P0_SECURE_RANDOM.mix_seed(seed)
}

// ============================================================================
// Caller-injected TimeProvider (fail-closed when unset)
// ============================================================================

/// Caller-injected wall-clock [`TimeProvider`] backed by Unix epoch seconds.
///
/// Starts unset so `current_time()` returns `None` (failing closed in `rustls`
/// certificate validity verification) until [`Self::set_unix_secs`] is called.
#[derive(Clone)]
pub struct P0TimeProvider {
    unix_secs: Arc<AtomicU64>,
    is_set: Arc<AtomicBool>,
}

impl fmt::Debug for P0TimeProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = self.is_set.load(Ordering::Acquire);
        let secs = if set {
            Some(self.unix_secs.load(Ordering::Acquire))
        } else {
            None
        };
        f.debug_struct("P0TimeProvider")
            .field("unix_secs", &secs)
            .finish()
    }
}

impl Default for P0TimeProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl P0TimeProvider {
    /// Creates an unset clock whose [`TimeProvider::current_time`] returns `None`.
    pub fn new() -> Self {
        Self {
            unix_secs: Arc::new(AtomicU64::new(0)),
            is_set: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Creates a clock initialized to `unix_secs` seconds since the Unix epoch.
    pub fn from_unix_secs(unix_secs: u64) -> Self {
        Self {
            unix_secs: Arc::new(AtomicU64::new(unix_secs)),
            is_set: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Updates the current wall-clock time in seconds since the Unix epoch.
    pub fn set_unix_secs(&self, unix_secs: u64) {
        self.unix_secs.store(unix_secs, Ordering::Release);
        self.is_set.store(true, Ordering::Release);
    }

    /// Clears the wall clock so subsequent checks fail closed.
    pub fn clear(&self) {
        self.is_set.store(false, Ordering::Release);
        self.unix_secs.store(0, Ordering::Release);
    }

    /// Returns the configured Unix timestamp in seconds, if set.
    pub fn unix_secs(&self) -> Option<u64> {
        if self.is_set.load(Ordering::Acquire) {
            Some(self.unix_secs.load(Ordering::Acquire))
        } else {
            None
        }
    }
}

impl TimeProvider for P0TimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        self.unix_secs()
            .map(|secs| UnixTime::since_unix_epoch(Duration::from_secs(secs)))
    }
}

// ============================================================================
// Hash providers (SHA-256 and SHA-384)
// ============================================================================

struct Sha256Hash;
struct Sha384Hash;

struct Sha256Context(Sha256);
struct Sha384Context(Sha384);

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Context(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        SHA256_LEN
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

impl hash::Context for Sha256Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Context(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl hash::Hash for Sha384Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha384Context(Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha384::digest(data))
    }

    fn output_len(&self) -> usize {
        SHA384_LEN
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

impl hash::Context for Sha384Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Sha384Context(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

// ============================================================================
// HMAC providers (HMAC-SHA256 and HMAC-SHA384)
// ============================================================================

struct HmacSha256Provider;
struct HmacSha384Provider;

struct HmacSha256Key(Zeroizing<Vec<u8>>);
struct HmacSha384Key(Zeroizing<Vec<u8>>);

impl rustls_hmac::Hmac for HmacSha256Provider {
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls_hmac::Key> {
        Box::new(HmacSha256Key(Zeroizing::new(key.to_vec())))
    }

    fn hash_output_len(&self) -> usize {
        SHA256_LEN
    }
}

impl rustls_hmac::Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rustls_hmac::Tag {
        let mut mac = RustCryptoHmac::<Sha256>::new_from_slice(&self.0)
            .expect("HMAC accepts keys of any length");
        mac.update(first);
        for slice in middle {
            mac.update(slice);
        }
        mac.update(last);
        let out = Zeroizing::new(mac.finalize().into_bytes());
        rustls_hmac::Tag::new(&out[..])
    }

    fn tag_len(&self) -> usize {
        SHA256_LEN
    }
}

impl rustls_hmac::Hmac for HmacSha384Provider {
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls_hmac::Key> {
        Box::new(HmacSha384Key(Zeroizing::new(key.to_vec())))
    }

    fn hash_output_len(&self) -> usize {
        SHA384_LEN
    }
}

impl rustls_hmac::Key for HmacSha384Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rustls_hmac::Tag {
        let mut mac = RustCryptoHmac::<Sha384>::new_from_slice(&self.0)
            .expect("HMAC accepts keys of any length");
        mac.update(first);
        for slice in middle {
            mac.update(slice);
        }
        mac.update(last);
        let out = Zeroizing::new(mac.finalize().into_bytes());
        rustls_hmac::Tag::new(&out[..])
    }

    fn tag_len(&self) -> usize {
        SHA384_LEN
    }
}

// ============================================================================
// TLS 1.3 AES-GCM AEAD algorithms (with zeroized IV/key material)
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizingIv([u8; NONCE_LEN]);

impl ZeroizingIv {
    fn from_iv(iv: &Iv) -> Self {
        let mut bytes = [0u8; NONCE_LEN];
        bytes.copy_from_slice(iv.as_ref());
        Self(bytes)
    }

    fn nonce_for_seq(&self, seq: u64) -> Zeroizing<[u8; NONCE_LEN]> {
        let iv = Iv::from(self.0);
        Zeroizing::new(Nonce::new(&iv, seq).0)
    }
}

struct Aes128GcmAead;
struct Aes256GcmAead;

struct Aes128GcmEncrypter {
    cipher: Aes128Gcm,
    iv: ZeroizingIv,
}

struct Aes128GcmDecrypter {
    cipher: Aes128Gcm,
    iv: ZeroizingIv,
}

struct Aes256GcmEncrypter {
    cipher: Aes256Gcm,
    iv: ZeroizingIv,
}

struct Aes256GcmDecrypter {
    cipher: Aes256Gcm,
    iv: ZeroizingIv,
}

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = Aes128Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 16-byte AES-128-GCM key");
        Box::new(Aes128GcmEncrypter {
            cipher,
            iv: ZeroizingIv::from_iv(&iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = Aes128Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 16-byte AES-128-GCM key");
        Box::new(Aes128GcmDecrypter {
            cipher,
            iv: ZeroizingIv::from_iv(&iv),
        })
    }

    fn key_len(&self) -> usize {
        AES_128_KEY_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte AES-256-GCM key");
        Box::new(Aes256GcmEncrypter {
            cipher,
            iv: ZeroizingIv::from_iv(&iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .expect("rustls supplies a 32-byte AES-256-GCM key");
        Box::new(Aes256GcmDecrypter {
            cipher,
            iv: ZeroizingIv::from_iv(&iv),
        })
    }

    fn key_len(&self) -> usize {
        AES_256_KEY_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }
}

macro_rules! impl_tls13_aes_gcm {
    ($enc:ty, $dec:ty) => {
        impl MessageEncrypter for $enc {
            fn encrypt(
                &mut self,
                msg: OutboundPlainMessage<'_>,
                seq: u64,
            ) -> Result<OutboundOpaqueMessage, RustlsError> {
                let total_len = self.encrypted_payload_len(msg.payload.len());
                let mut payload = PrefixedPayload::with_capacity(total_len);
                payload.extend_from_chunks(&msg.payload);
                payload.extend_from_slice(&msg.typ.to_array());

                let nonce_bytes = self.iv.nonce_for_seq(seq);
                let nonce = AesNonce::from(*nonce_bytes);
                let aad = make_tls13_aad(total_len);

                let tag = self
                    .cipher
                    .encrypt_inout_detached(&nonce, &aad, InOutBuf::from(payload.as_mut()))
                    .map_err(|_| RustlsError::EncryptError)?;
                payload.extend_from_slice(tag.as_slice());

                Ok(OutboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    payload,
                ))
            }

            fn encrypted_payload_len(&self, payload_len: usize) -> usize {
                payload_len + 1 + GCM_TAG_LEN
            }
        }

        impl MessageDecrypter for $dec {
            fn decrypt<'a>(
                &mut self,
                mut msg: InboundOpaqueMessage<'a>,
                seq: u64,
            ) -> Result<InboundPlainMessage<'a>, RustlsError> {
                let payload_len = msg.payload.len();
                if payload_len < GCM_TAG_LEN {
                    return Err(RustlsError::DecryptError);
                }
                let ct_len = payload_len - GCM_TAG_LEN;
                let nonce_bytes = self.iv.nonce_for_seq(seq);
                let nonce = AesNonce::from(*nonce_bytes);
                let aad = make_tls13_aad(payload_len);

                let (ct, tag_slice) = msg.payload.split_at_mut(ct_len);
                let tag = AesTag::try_from(&*tag_slice).map_err(|_| RustlsError::DecryptError)?;

                if self
                    .cipher
                    .decrypt_inout_detached(&nonce, &aad, InOutBuf::from(&mut *ct), &tag)
                    .is_err()
                {
                    ct.zeroize();
                    return Err(RustlsError::DecryptError);
                }

                msg.payload.truncate(ct_len);
                msg.into_tls13_unpadded_message()
            }
        }
    };
}

impl_tls13_aes_gcm!(Aes128GcmEncrypter, Aes128GcmDecrypter);
impl_tls13_aes_gcm!(Aes256GcmEncrypter, Aes256GcmDecrypter);

/// TLS 1.3 cipher suite `TLS_AES_256_GCM_SHA384`.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &Sha384Hash,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&HmacSha384Provider),
        aead_alg: &Aes256GcmAead,
        quic: None,
    });

/// TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256`.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&HmacSha256Provider),
        aead_alg: &Aes128GcmAead,
        quic: None,
    });

/// Supported TLS 1.3 cipher suites in preference order.
pub static SUPPORTED_CIPHER_SUITES: &[SupportedCipherSuite] =
    &[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];

// ============================================================================
// Key exchange groups: X25519 and secp256r1 (P-256)
// ============================================================================

#[derive(Debug)]
struct X25519KxGroup;

struct X25519ActiveKx {
    #[cfg(not(target_os = "none"))]
    private_key: aws_lc_rs::agreement::PrivateKey,
    #[cfg(target_os = "none")]
    secret: Zeroizing<[u8; X25519_KEY_LEN]>,
    public: [u8; X25519_KEY_LEN],
}

#[cfg(any(target_os = "none", test))]
fn bare_x25519_start_with_rng(
    rng: &P0SecureRandom,
) -> Result<(Zeroizing<[u8; X25519_KEY_LEN]>, [u8; X25519_KEY_LEN]), RustlsError> {
    let mut raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
    rng.fill(&mut *raw)?;
    let mut mask_a = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    let mut mask_b = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    rng.fill(&mut *mask_a)?;
    rng.fill(&mut *mask_b)?;
    let public = crate::x25519_blinded::x25519_basepoint_blinded_dual_check(&raw, &mask_a, &mask_b)
        .map_err(|_| RustlsError::General("blinded X25519 keygen failed".into()))?;
    Ok((raw, public))
}

#[cfg(any(target_os = "none", test))]
fn bare_x25519_complete_with_rng(
    secret: &[u8; X25519_KEY_LEN],
    peer_bytes: &[u8; X25519_KEY_LEN],
    rng: &P0SecureRandom,
) -> Result<SharedSecret, RustlsError> {
    if bool::from(peer_bytes.ct_eq(&[0u8; X25519_KEY_LEN])) {
        return Err(RustlsError::General(
            "non-contributory X25519 shared secret".into(),
        ));
    }
    let mut mask_a = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    let mut mask_b = Zeroizing::new([0u8; crate::x25519_blinded::X25519_BLINDING_MASK_LEN]);
    rng.fill(&mut *mask_a)?;
    rng.fill(&mut *mask_b)?;
    let shared_bytes =
        crate::x25519_blinded::x25519_blinded_dual_check(secret, peer_bytes, &mask_a, &mask_b)
            .map_err(|err| match err {
                crate::x25519_blinded::X25519BlindedError::DegenerateKey => {
                    RustlsError::General("non-contributory X25519 shared secret".into())
                }
                crate::x25519_blinded::X25519BlindedError::FaultDetected => {
                    RustlsError::General("X25519 dual-execution fault detected".into())
                }
            })?;
    Ok(SharedSecret::from(&shared_bytes[..]))
}

#[cfg(not(target_os = "none"))]
fn host_x25519_from_raw(
    raw: &[u8; X25519_KEY_LEN],
) -> Result<(aws_lc_rs::agreement::PrivateKey, [u8; X25519_KEY_LEN]), RustlsError> {
    let private_key =
        aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, raw)
            .map_err(|_| RustlsError::General("invalid X25519 private key".into()))?;
    let pub_key = private_key
        .compute_public_key()
        .map_err(|_| RustlsError::General("failed to compute X25519 public key".into()))?;
    let mut public = [0u8; X25519_KEY_LEN];
    let pub_bytes = pub_key.as_ref();
    if pub_bytes.len() != X25519_KEY_LEN {
        return Err(RustlsError::General(
            "unexpected X25519 public key length".into(),
        ));
    }
    public.copy_from_slice(pub_bytes);
    if bool::from(public.ct_eq(&[0u8; X25519_KEY_LEN])) {
        return Err(RustlsError::General("degenerate X25519 public key".into()));
    }
    Ok((private_key, public))
}

#[cfg(not(target_os = "none"))]
fn host_x25519_complete(
    private_key: &aws_lc_rs::agreement::PrivateKey,
    peer_bytes: &[u8; X25519_KEY_LEN],
) -> Result<SharedSecret, RustlsError> {
    let peer =
        aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::X25519, peer_bytes);
    let shared_bytes: Zeroizing<[u8; X25519_KEY_LEN]> = aws_lc_rs::agreement::agree(
        private_key,
        peer,
        RustlsError::General("non-contributory X25519 shared secret".into()),
        |shared| {
            if shared.len() != X25519_KEY_LEN {
                return Err(RustlsError::General(
                    "unexpected X25519 shared secret length".into(),
                ));
            }
            let mut out = Zeroizing::new([0u8; X25519_KEY_LEN]);
            out.copy_from_slice(shared);
            Ok(out)
        },
    )?;
    // RFC 7748 §6.1 / RFC 8446 §7.4.1: reject low-order / all-zero shared secrets.
    if bool::from(shared_bytes.ct_eq(&[0u8; X25519_KEY_LEN])) {
        return Err(RustlsError::General(
            "non-contributory X25519 shared secret".into(),
        ));
    }
    Ok(SharedSecret::from(&shared_bytes[..]))
}

impl SupportedKxGroup for X25519KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        #[cfg(not(target_os = "none"))]
        {
            let mut raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
            P0_SECURE_RANDOM.fill(&mut *raw)?;
            let (private_key, public) = host_x25519_from_raw(&raw)?;
            Ok(Box::new(X25519ActiveKx {
                private_key,
                public,
            }))
        }
        #[cfg(target_os = "none")]
        {
            let (secret, public) = bare_x25519_start_with_rng(&P0_SECURE_RANDOM)?;
            Ok(Box::new(X25519ActiveKx { secret, public }))
        }
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for X25519ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let peer_bytes: [u8; X25519_KEY_LEN] = peer_pub_key
            .try_into()
            .map_err(|_| RustlsError::General("invalid X25519 peer public key length".into()))?;
        if bool::from(peer_bytes.ct_eq(&[0u8; X25519_KEY_LEN])) {
            return Err(RustlsError::General(
                "non-contributory X25519 shared secret".into(),
            ));
        }

        #[cfg(not(target_os = "none"))]
        {
            host_x25519_complete(&self.private_key, &peer_bytes)
        }
        #[cfg(target_os = "none")]
        {
            bare_x25519_complete_with_rng(&self.secret, &peer_bytes, &P0_SECURE_RANDOM)
        }
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Debug)]
struct P256KxGroup;

struct P256ActiveKx {
    secret: P256SecretKey,
    public: [u8; P256_UNCOMPRESSED_POINT_LEN],
}

impl SupportedKxGroup for P256KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let mut raw = Zeroizing::new([0u8; P256_SCALAR_LEN]);
        let secret = (0..P256_MAX_KEYGEN_ATTEMPTS)
            .find_map(|_| {
                if P0_SECURE_RANDOM.fill(&mut *raw).is_err() {
                    return None;
                }
                P256SecretKey::from_slice(&*raw).ok()
            })
            .ok_or(RustlsError::FailedToGetRandomBytes)?;

        let pub_key = P256PublicKey::from_secret_scalar(&secret.to_nonzero_scalar());
        let sec1 = pub_key.to_sec1_point(false);
        let sec1_bytes = sec1.as_bytes();
        let public: [u8; P256_UNCOMPRESSED_POINT_LEN] = sec1_bytes
            .try_into()
            .map_err(|_| RustlsError::General("unexpected P-256 public key encoding".into()))?;
        Ok(Box::new(P256ActiveKx { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl ActiveKeyExchange for P256ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        // RFC 8446 §4.2.8.2: ECDHE key shares MUST use uncompressed point format.
        if peer_pub_key.len() != P256_UNCOMPRESSED_POINT_LEN || peer_pub_key[0] != 0x04 {
            return Err(RustlsError::General(
                "invalid P-256 peer public key format".into(),
            ));
        }
        let peer = P256PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| RustlsError::General("invalid P-256 peer public key point".into()))?;
        let shared = p256_diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let raw = shared.raw_secret_bytes();
        if bool::from(raw.as_slice().ct_eq(&[0u8; P256_SCALAR_LEN])) {
            return Err(RustlsError::General(
                "degenerate P-256 shared secret".into(),
            ));
        }
        Ok(SharedSecret::from(raw.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

/// Key exchange group `X25519` backed by `x25519-dalek` and [`P0_SECURE_RANDOM`].
pub static KX_X25519: &dyn SupportedKxGroup = &X25519KxGroup;

/// Key exchange group `secp256r1` (NIST P-256) backed by `p256` and [`P0_SECURE_RANDOM`].
pub static KX_SECP256R1: &dyn SupportedKxGroup = &P256KxGroup;

/// Supported key exchange groups in preference order.
pub static SUPPORTED_KX_GROUPS: &[&dyn SupportedKxGroup] = &[KX_X25519, KX_SECP256R1];

// ============================================================================
// Signature verification algorithms (ED25519 and ECDSA_P256_SHA256)
// ============================================================================

#[derive(Debug)]
struct Ed25519VerifyAlg;

impl SignatureVerificationAlgorithm for Ed25519VerifyAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let vk = Ed25519VerifyingKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?;
        let sig = Ed25519Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        vk.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
        alg_id::ED25519
    }
}

#[derive(Debug)]
struct EcdsaP256Sha256VerifyAlg;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256VerifyAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let vk = P256VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = P256Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        use p256::ecdsa::signature::Verifier as _;
        vk.verify(message, &sig).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> rustls::pki_types::AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

/// Ed25519 verification algorithm for `rustls-webpki`.
pub static VERIFY_ED25519: &dyn SignatureVerificationAlgorithm = &Ed25519VerifyAlg;

/// ECDSA P-256 + SHA-256 verification algorithm for `rustls-webpki`.
pub static VERIFY_ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm =
    &EcdsaP256Sha256VerifyAlg;

/// Supported certificate and TLS 1.3 handshake signature verification algorithms.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[VERIFY_ED25519, VERIFY_ECDSA_P256_SHA256],
    mapping: &[
        (SignatureScheme::ED25519, &[VERIFY_ED25519]),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[VERIFY_ECDSA_P256_SHA256],
        ),
    ],
};

// ============================================================================
// Signing keys & KeyProvider (Ed25519 and P-256)
// ============================================================================

/// DER-encoded SubjectPublicKeyInfo prefix for Ed25519 (RFC 8410).
const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// DER-encoded SubjectPublicKeyInfo prefix for uncompressed secp256r1 (RFC 5480).
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Ed25519 signing key implementing [`rustls::sign::SigningKey`].
#[derive(Clone)]
pub struct Ed25519SigningKey {
    inner: Ed25519DalekSigningKey,
    spki: Vec<u8>,
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &"ED25519")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Ed25519SigningKey {
    /// Constructs an Ed25519 signing key from a 32-byte seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        let mut seed = Zeroizing::new(seed);
        let inner = Ed25519DalekSigningKey::from_bytes(&seed);
        let pk = inner.verifying_key().to_bytes();
        let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + pk.len());
        spki.extend_from_slice(ED25519_SPKI_PREFIX);
        spki.extend_from_slice(&pk);
        seed.zeroize();
        Self { inner, spki }
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key().to_bytes()
    }

    /// Returns the RFC 8410 DER-encoded SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> SubjectPublicKeyInfoDer<'static> {
        SubjectPublicKeyInfoDer::from(self.spki.clone())
    }
}

#[derive(Clone)]
struct Ed25519RustlsSigner(Ed25519DalekSigningKey);

impl fmt::Debug for Ed25519RustlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519RustlsSigner")
            .field("scheme", &SignatureScheme::ED25519)
            .finish()
    }
}

impl RustlsSigner for Ed25519RustlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl RustlsSigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519RustlsSigner(self.inner.clone())) as Box<dyn RustlsSigner>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

/// ECDSA P-256 signing key implementing [`rustls::sign::SigningKey`].
///
/// Uses deterministic RFC 6979 nonces with SHA-256 and DER-encoded signatures.
#[derive(Clone)]
pub struct P256SigningKey {
    inner: P256EcdsaSigningKey,
    spki: Vec<u8>,
}

impl fmt::Debug for P256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256SigningKey")
            .field("algorithm", &"ECDSA_P256_SHA256")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl P256SigningKey {
    /// Constructs a P-256 signing key from a 32-byte big-endian private scalar.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, RustlsError> {
        let inner = P256EcdsaSigningKey::from_slice(bytes)
            .map_err(|_| RustlsError::General("invalid P-256 private scalar".into()))?;
        let pub_pt = inner.verifying_key().to_sec1_point(false);
        let pub_bytes = pub_pt.as_bytes();
        if pub_bytes.len() != P256_UNCOMPRESSED_POINT_LEN {
            return Err(RustlsError::General(
                "unexpected P-256 public key length".into(),
            ));
        }
        let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + pub_bytes.len());
        spki.extend_from_slice(P256_SPKI_PREFIX);
        spki.extend_from_slice(pub_bytes);
        Ok(Self { inner, spki })
    }

    /// Returns the uncompressed 65-byte SEC1 public key point.
    pub fn public_key_sec1(&self) -> [u8; P256_UNCOMPRESSED_POINT_LEN] {
        let pt = self.inner.verifying_key().to_sec1_point(false);
        let mut out = [0u8; P256_UNCOMPRESSED_POINT_LEN];
        out.copy_from_slice(pt.as_bytes());
        out
    }

    /// Returns the RFC 5480 DER-encoded SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> SubjectPublicKeyInfoDer<'static> {
        SubjectPublicKeyInfoDer::from(self.spki.clone())
    }
}

#[derive(Clone)]
struct P256RustlsSigner(P256EcdsaSigningKey);

impl fmt::Debug for P256RustlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256RustlsSigner")
            .field("scheme", &SignatureScheme::ECDSA_NISTP256_SHA256)
            .finish()
    }
}

impl RustlsSigner for P256RustlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        use p256::ecdsa::signature::Signer as _;
        let sig: P256Signature = self.0.sign(message);
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

impl RustlsSigningKey for P256SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(P256RustlsSigner(self.inner.clone())) as Box<dyn RustlsSigner>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

// Minimal strict ASN.1 DER reader for PKCS#8 / SEC1 key loading.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(count);
        // Reject non-canonical leading zero bytes.
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = len.checked_shl(8)?.checked_add(b as usize)?;
        }
        if len < 0x80 {
            return None;
        }
        (len, tail)
    };
    if rest.len() < len {
        return None;
    }
    let (val, tail) = rest.split_at(len);
    Some((tag, val, tail))
}

fn expect_der_exact(input: &[u8], expected_tag: u8) -> Option<&[u8]> {
    let (tag, val, rest) = read_der_tlv(input)?;
    if tag != expected_tag || !rest.is_empty() {
        return None;
    }
    Some(val)
}

fn parse_sec1_p256_private_key(der: &[u8]) -> Result<Arc<dyn RustlsSigningKey>, RustlsError> {
    let seq = expect_der_exact(der, 0x30)
        .ok_or_else(|| RustlsError::General("invalid SEC1 ECPrivateKey SEQUENCE".into()))?;
    let (ver_tag, ver_val, rest) = read_der_tlv(seq)
        .ok_or_else(|| RustlsError::General("missing SEC1 ECPrivateKey version".into()))?;
    if ver_tag != 0x02 || ver_val != [1] {
        return Err(RustlsError::General(
            "unsupported SEC1 ECPrivateKey version".into(),
        ));
    }
    let (key_tag, key_val, mut rest) = read_der_tlv(rest)
        .ok_or_else(|| RustlsError::General("missing SEC1 privateKey OCTET STRING".into()))?;
    if key_tag != 0x04 || key_val.len() != P256_SCALAR_LEN {
        return Err(RustlsError::General(
            "invalid SEC1 P-256 private key length".into(),
        ));
    }
    // Optional [0] namedCurve parameter: if present, must be secp256r1.
    if let Some((tag, val, tail)) = read_der_tlv(rest) {
        if tag == 0xa0 {
            let oid = expect_der_exact(val, 0x06)
                .ok_or_else(|| RustlsError::General("invalid SEC1 curve OID".into()))?;
            if oid != OID_SECP256R1 {
                return Err(RustlsError::General(
                    "unsupported SEC1 curve (expected secp256r1)".into(),
                ));
            }
            rest = tail;
        }
    }
    // Allow optional [1] publicKey, reject anything else.
    if !rest.is_empty() {
        let (tag, _val, tail) = read_der_tlv(rest)
            .ok_or_else(|| RustlsError::General("trailing garbage in SEC1 key".into()))?;
        if tag != 0xa1 || !tail.is_empty() {
            return Err(RustlsError::General(
                "unexpected field in SEC1 ECPrivateKey".into(),
            ));
        }
    }
    let mut scalar = Zeroizing::new([0u8; P256_SCALAR_LEN]);
    scalar.copy_from_slice(key_val);
    Ok(Arc::new(P256SigningKey::from_secret_bytes(&scalar)?))
}

fn parse_pkcs8_private_key(der: &[u8]) -> Result<Arc<dyn RustlsSigningKey>, RustlsError> {
    let seq = expect_der_exact(der, 0x30)
        .ok_or_else(|| RustlsError::General("invalid PKCS#8 PrivateKeyInfo SEQUENCE".into()))?;
    let (ver_tag, ver_val, rest) =
        read_der_tlv(seq).ok_or_else(|| RustlsError::General("missing PKCS#8 version".into()))?;
    if ver_tag != 0x02 || (ver_val != [0] && ver_val != [1]) {
        return Err(RustlsError::General("unsupported PKCS#8 version".into()));
    }
    let (alg_tag, alg_val, rest) = read_der_tlv(rest)
        .ok_or_else(|| RustlsError::General("missing PKCS#8 algorithmIdentifier".into()))?;
    if alg_tag != 0x30 {
        return Err(RustlsError::General(
            "invalid PKCS#8 algorithmIdentifier".into(),
        ));
    }
    let (oid_tag, oid_val, alg_params) = read_der_tlv(alg_val)
        .ok_or_else(|| RustlsError::General("missing PKCS#8 algorithm OID".into()))?;
    if oid_tag != 0x06 {
        return Err(RustlsError::General("invalid PKCS#8 algorithm OID".into()));
    }
    let (pk_tag, pk_val, tail) = read_der_tlv(rest)
        .ok_or_else(|| RustlsError::General("missing PKCS#8 privateKey OCTET STRING".into()))?;
    if pk_tag != 0x04 {
        return Err(RustlsError::General(
            "invalid PKCS#8 privateKey OCTET STRING".into(),
        ));
    }
    if !tail.is_empty() {
        return Err(RustlsError::General(
            "trailing bytes in PKCS#8 PrivateKeyInfo".into(),
        ));
    }

    if oid_val == OID_ED25519 {
        if !alg_params.is_empty() {
            return Err(RustlsError::General(
                "unexpected parameters for Ed25519 PKCS#8 key".into(),
            ));
        }
        let inner_seed = expect_der_exact(pk_val, 0x04)
            .ok_or_else(|| RustlsError::General("invalid Ed25519 CurvePrivateKey".into()))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        let bytes: &[u8; 32] = inner_seed
            .try_into()
            .map_err(|_| RustlsError::General("invalid Ed25519 seed length".into()))?;
        seed.copy_from_slice(bytes);
        Ok(Arc::new(Ed25519SigningKey::from_bytes(*seed)))
    } else if oid_val == OID_EC_PUBLIC_KEY {
        let curve_oid = expect_der_exact(alg_params, 0x06)
            .ok_or_else(|| RustlsError::General("missing PKCS#8 EC curve OID".into()))?;
        if curve_oid != OID_SECP256R1 {
            return Err(RustlsError::General(
                "unsupported PKCS#8 EC curve (expected secp256r1)".into(),
            ));
        }
        parse_sec1_p256_private_key(pk_val)
    } else {
        Err(RustlsError::General(
            "unsupported PKCS#8 private key algorithm".into(),
        ))
    }
}

#[derive(Debug)]
struct P0KeyProvider;

impl KeyProvider for P0KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn RustlsSigningKey>, RustlsError> {
        let res = match &key_der {
            PrivateKeyDer::Pkcs8(der) => parse_pkcs8_private_key(der.secret_pkcs8_der()),
            PrivateKeyDer::Sec1(der) => parse_sec1_p256_private_key(der.secret_sec1_der()),
            PrivateKeyDer::Pkcs1(_) => Err(RustlsError::General(
                "RSA PKCS#1 private keys are not supported in Partition 0".into(),
            )),
            _ => Err(RustlsError::General(
                "unsupported private key DER format".into(),
            )),
        };
        drop(key_der);
        res
    }
}

/// Static [`KeyProvider`] supporting PKCS#8 Ed25519 and PKCS#8/SEC1 P-256 keys.
pub static P0_KEY_PROVIDER: &dyn KeyProvider = &P0KeyProvider;

// ============================================================================
// CryptoProvider constructors
// ============================================================================

/// Returns the Partition 0 pure-Rust `#![no_std]` TLS 1.3 [`CryptoProvider`].
///
/// The provider uses [`P0_SECURE_RANDOM`], which fails closed until seeded by
/// [`seed_global_entropy`], [`seed_global_bytes`], [`crypto_provider_from_entropy`],
/// or [`crate::p0_net_tls::P0NetEndpoint::new`].
pub fn p0_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: SUPPORTED_CIPHER_SUITES.to_vec(),
        kx_groups: SUPPORTED_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &P0_SECURE_RANDOM,
        key_provider: P0_KEY_PROVIDER,
    })
}

/// Seeds [`P0_SECURE_RANDOM`] from `source` and returns the Partition 0 [`CryptoProvider`].
pub fn crypto_provider_from_entropy(
    source: &mut dyn EntropySource,
) -> Result<Arc<CryptoProvider>, IdentityError> {
    seed_global_entropy(source)?;
    Ok(p0_crypto_provider())
}

/// Mixes a mandatory non-zero 32-byte seed into [`P0_SECURE_RANDOM`] and returns
/// the Partition 0 [`CryptoProvider`].
pub fn seeded_crypto_provider(
    seed: &[u8; RNG_SEED_LEN],
) -> Result<Arc<CryptoProvider>, IdentityError> {
    seed_global_bytes(seed)?;
    Ok(p0_crypto_provider())
}

// ============================================================================
// RFC 8446 §7.5 TLS-Exporter derivation (zeroizing, pure Rust)
// ============================================================================

/// Hash suite matching a negotiated TLS 1.3 cipher suite for RFC 8446 §7.5 export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls13HashSuite {
    /// SHA-256 (32-byte digest, used by `TLS13_AES_128_GCM_SHA256`).
    Sha256,
    /// SHA-384 (48-byte digest, used by `TLS13_AES_256_GCM_SHA384`).
    Sha384,
}

impl Tls13HashSuite {
    /// Returns the hash digest length in bytes.
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
        }
    }

    /// Maps a negotiated rustls [`CipherSuite`] to its TLS 1.3 hash suite.
    pub const fn from_cipher_suite(suite: CipherSuite) -> Option<Self> {
        match suite {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(Self::Sha256),
            CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// Computes RFC 8446 §7.1 `HKDF-Expand-Label(secret, label, context, out.len())`.
///
/// Fails if `"tls13 " + label` exceeds 255 bytes, `context` exceeds 255 bytes,
/// `out.len()` exceeds `u16::MAX`, or `out.len()` exceeds `255 * hash_len`.
pub fn hkdf_expand_label_rfc8446(
    suite: Tls13HashSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), &'static str> {
    if secret.len() != suite.hash_len() {
        return Err("exporter secret length mismatch");
    }
    let full_label_len = TLS13_LABEL_PREFIX
        .len()
        .checked_add(label.len())
        .ok_or("label length overflow")?;
    if full_label_len > 255 {
        return Err("label too long (max 249 bytes)");
    }
    if context.len() > 255 {
        return Err("context too long (max 255 bytes)");
    }
    let out_len_u16 = u16::try_from(out.len()).map_err(|_| "output length exceeds u16::MAX")?;
    if out.len() > 255 * suite.hash_len() {
        return Err("output length exceeds HKDF limit");
    }

    let mut info = Zeroizing::new(Vec::with_capacity(
        2 + 1 + full_label_len + 1 + context.len(),
    ));
    info.extend_from_slice(&out_len_u16.to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(TLS13_LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    match suite {
        Tls13HashSuite::Sha256 => {
            let hk = RustCryptoHkdf::<Sha256>::from_prk(secret)
                .map_err(|_| "invalid SHA-256 PRK length")?;
            hk.expand(&info, out)
                .map_err(|_| "HKDF-SHA256 expand failed")
        }
        Tls13HashSuite::Sha384 => {
            let hk = RustCryptoHkdf::<Sha384>::from_prk(secret)
                .map_err(|_| "invalid SHA-384 PRK length")?;
            hk.expand(&info, out)
                .map_err(|_| "HKDF-SHA384 expand failed")
        }
    }
}

/// Derives RFC 8446 §7.5 `TLS-Exporter(label, context, out.len())` from
/// `exporter_master_secret`.
///
/// Matches `rustls::ConnectionCommon::export_keying_material` byte-for-byte.
pub fn derive_tls13_exporter(
    suite: Tls13HashSuite,
    exporter_master_secret: &[u8],
    label: &[u8],
    context: Option<&[u8]>,
    out: &mut [u8],
) -> Result<(), &'static str> {
    if label.is_empty() {
        return Err("exporter label must not be empty");
    }
    if out.is_empty() {
        return Err("exporter output must not be empty");
    }
    let ctx = context.unwrap_or(&[]);

    match suite {
        Tls13HashSuite::Sha256 => {
            let h_empty = Sha256::digest([]);
            let mut derived = Zeroizing::new([0u8; SHA256_LEN]);
            hkdf_expand_label_rfc8446(
                suite,
                exporter_master_secret,
                label,
                &h_empty,
                &mut *derived,
            )?;
            let h_ctx = Sha256::digest(ctx);
            hkdf_expand_label_rfc8446(suite, &*derived, b"exporter", &h_ctx, out)
        }
        Tls13HashSuite::Sha384 => {
            let h_empty = Sha384::digest([]);
            let mut derived = Zeroizing::new([0u8; SHA384_LEN]);
            hkdf_expand_label_rfc8446(
                suite,
                exporter_master_secret,
                label,
                &h_empty,
                &mut *derived,
            )?;
            let h_ctx = Sha384::digest(ctx);
            hkdf_expand_label_rfc8446(suite, &*derived, b"exporter", &h_ctx, out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_x25519_kx_matches_host_aws_lc_and_fails_closed() {
        // Unseeded DRBG fails closed.
        let unseeded = P0SecureRandom::new_unseeded();
        assert!(bare_x25519_start_with_rng(&unseeded).is_err());

        let rng = P0SecureRandom::new_unseeded();
        rng.mix_seed(&[0x5Au8; RNG_SEED_LEN]).unwrap();
        let (bare_secret, bare_pub) = bare_x25519_start_with_rng(&rng).unwrap();
        let (host_priv, host_pub) = host_x25519_from_raw(&bare_secret).unwrap();
        assert_eq!(bare_pub, host_pub);

        let mut twist_u2 = [0u8; X25519_KEY_LEN];
        twist_u2[0] = 2;
        let mut non_canon = [0xffu8; X25519_KEY_LEN];
        non_canon[0] = 0xf6; // p + 9
        non_canon[31] = 0x7f;
        let mut base = [0u8; X25519_KEY_LEN];
        base[0] = 9;

        for peer in [base, twist_u2, non_canon] {
            let bare_ss = bare_x25519_complete_with_rng(&bare_secret, &peer, &rng).unwrap();
            let host_ss = host_x25519_complete(&host_priv, &peer).unwrap();
            assert_eq!(bare_ss.secret_bytes(), host_ss.secret_bytes());
        }

        // Low-order / all-zero peers rejected identically.
        let order8: [u8; X25519_KEY_LEN] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        for low in [[0u8; X25519_KEY_LEN], order8] {
            assert!(bare_x25519_complete_with_rng(&bare_secret, &low, &rng).is_err());
            assert!(host_x25519_complete(&host_priv, &low).is_err());
        }
    }
}
