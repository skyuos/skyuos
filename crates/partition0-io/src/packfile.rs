//! Per-tenant encrypted LZ4 packfile format and index object (`docs/skyuos-design.md` §7.1).
//!
//! Implements `CK04-packfile-format` in pure safe `#![no_std]` Rust (`#![forbid(unsafe_code)]`):
//! - **HKDF-SHA256 (RFC 5869):** [`hkdf_extract`], [`hkdf_expand`], and
//!   [`derive_pack_key`] built over the crate's existing `sha2 0.11` dependency
//!   with zeroized intermediates.
//! - **AES-256-GCM (NIST SP 800-38D / RFC 5116):** [`Aes256Gcm`] built over the
//!   crate's existing `aes::Aes256Enc` (`aes 0.9`) with branchless bitwise
//!   `GF(2^128)` `GHASH`, 96-bit nonces, constant-time 128-bit tag verification,
//!   and buffer zeroization on authentication failure.
//! - **Per-tenant packfiles (up to 16 MiB):** [`PackfileWriter`] and
//!   [`PackfileReader`] pack LZ4-compressed extents (falling back to raw when
//!   incompressible) into 64 KiB plaintext chunks sealed with AES-256-GCM under
//!   a per-packfile key and canonical domain-separated AAD binding
//!   `(tenant_id, pack_id, chunk_index)`. Every packfile holds extents from
//!   exactly one tenant, carries a nonzero single-use random [`PackId`], and
//!   ends with a `BLAKE3-256` footer matching `ckpt-types` integrity conventions.
//! - **Index object:** [`PackIndex`] maps validated [`ExtentKey`] entries to
//!   `(pack_id, offset, compressed_len, raw_len, compression, chunk_range, blake3_256)`
//!   for a single tenant with deterministic canonical little-endian encoding and
//!   strict decoding checks (header/version, bounds, checksum, tenant match, no
//!   duplicate pack IDs or keys, and no overlapping byte spans within a pack).
//!
//! # Packfile wire format
//!
//! All multi-byte integers are little-endian with no padding:
//!
//! 1. Header:
//!    - `magic`: 8 bytes ([`PACKFILE_MAGIC`], `SKYUPK01`)
//!    - `version`: `u32` ([`PACKFILE_VERSION`], `1`)
//!    - `tenant_id_len`: `u32` (`1..=MAX_TENANT_ID_LEN`)
//!    - `tenant_id`: `[u8; tenant_id_len]` (UTF-8, no NUL bytes)
//!    - `pack_id`: `[u8; 16]` (nonzero single-use random ID)
//!    - `chunk_size`: `u32` ([`PACKFILE_CHUNK_SIZE`], `65_536`)
//!    - `chunk_count`: `u32` (`0` iff `stream_len == 0`, else `ceil(stream_len / chunk_size)`)
//!    - `stream_len`: `u64` (total decrypted plaintext byte length across all chunks)
//! 2. `chunk_count` consecutive chunk frames (`i = 0..chunk_count`):
//!    - `chunk_index`: `u32` (must equal `i`)
//!    - `plain_len`: `u32` (`chunk_size` for `i < chunk_count - 1`, `1..=chunk_size` for last)
//!    - `ciphertext`: `[u8; plain_len]`
//!    - `tag`: `[u8; 16]` (AES-256-GCM tag over `ciphertext` with nonce
//!      `[0u8; 8] || i.to_le_bytes()` and [`encode_chunk_aad`])
//! 3. Footer (40 bytes):
//!    - `footer_magic`: 8 bytes ([`PACKFILE_FOOTER_MAGIC`], `SKYUPKE1`)
//!    - `blake3_256`: `[u8; 32]` (`BLAKE3-256` over all preceding bytes)
//!
//! Inside the decrypted plaintext stream (`0..stream_len`), each extent is
//! framed as:
//! - `compression`: `u8` (`0` = [`CompressionKind::None`], `1` = [`CompressionKind::Lz4`])
//! - `raw_len`: `u32` (exact uncompressed byte length, `<= PACKFILE_MAX_EXTENT_BYTES`)
//! - `stored_len`: `u32` (`== raw_len` for `None`; `1..raw_len` for `Lz4`)
//! - `payload`: `[u8; stored_len]`
//!
//! # Chunk AAD layout
//!
//! - `domain`: `b"skyuos/pack-chunk-aad/v1"` (24 bytes)
//! - `tenant_id_len`: `u32` LE
//! - `tenant_id`: `[u8; tenant_id_len]`
//! - `pack_id`: `[u8; 16]`
//! - `chunk_index`: `u32` LE
//!
//! # Pack index wire format
//!
//! 1. `magic`: 8 bytes ([`PACK_INDEX_MAGIC`], `SKYUIX01`)
//! 2. `version`: `u32` ([`PACK_INDEX_VERSION`], `1`)
//! 3. `tenant_id_len`: `u32`, `tenant_id`: `[u8; tenant_id_len]`
//! 4. `pack_count`: `u32` (`<= ckpt_types::MAX_PACKS`)
//! 5. `packs` sorted strictly ascending by `pack_id`:
//!    `pack_id (16)`, `key_len (u32)`, `key`, `len (u64)`, `blake3_256 (32)`,
//!    `stream_len (u64)`, `chunk_count (u32)`
//! 6. `entry_count`: `u32` (`<= MAX_INDEX_ENTRIES`)
//! 7. `entries` sorted strictly ascending by `ExtentKey`:
//!    `key_len (u32)`, `key`, `pack_id (16)`, `offset (u64)`,
//!    `compressed_len (u32)`, `raw_len (u32)`, `compression (u8)`,
//!    `chunk_start (u32)`, `chunk_count (u32)`, `blake3_256 (32)`
//! 8. Footer (40 bytes):
//!    `footer_magic` ([`PACK_INDEX_FOOTER_MAGIC`], `SKYUIXE1`),
//!    `blake3_256` (`BLAKE3-256` over all preceding bytes)

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::str::FromStr;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes256Enc;
use ckpt_types::{ObjectRef, DIGEST_256_LEN, MAX_OBJECT_KEY_LEN, MAX_PACKS};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::mock_kms::DEK_LEN;

/// Magic bytes identifying a SkyuOS packfile header (version 1).
pub const PACKFILE_MAGIC: [u8; 8] = *b"SKYUPK01";

/// Magic bytes identifying a SkyuOS packfile footer (version 1).
pub const PACKFILE_FOOTER_MAGIC: [u8; 8] = *b"SKYUPKE1";

/// Current packfile wire format version.
pub const PACKFILE_VERSION: u32 = 1;

/// Magic bytes identifying a SkyuOS pack index header (version 1).
pub const PACK_INDEX_MAGIC: [u8; 8] = *b"SKYUIX01";

/// Magic bytes identifying a SkyuOS pack index footer (version 1).
pub const PACK_INDEX_FOOTER_MAGIC: [u8; 8] = *b"SKYUIXE1";

/// Current pack index wire format version.
pub const PACK_INDEX_VERSION: u32 = 1;

/// Maximum encoded wire size of a single packfile (16 MiB, design §7.1).
pub const PACKFILE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Plaintext chunk size sealed by each AES-256-GCM invocation (64 KiB, design §7.1).
pub const PACKFILE_CHUNK_SIZE: usize = 65_536;

/// Maximum allowed uncompressed byte length of a single extent inside a packfile.
pub const PACKFILE_MAX_EXTENT_BYTES: usize = PACKFILE_MAX_BYTES;

/// Tenant DEK length in bytes (`32`), matching [`crate::mock_kms::DEK_LEN`].
pub const PACKFILE_DEK_LEN: usize = DEK_LEN;

/// Byte length of a single-use random packfile identifier (128 bits).
pub const PACK_ID_LEN: usize = 16;

/// Byte length of a derived per-packfile AES-256 key.
pub const PACK_KEY_LEN: usize = 32;

/// AES-256 key length in bytes.
pub const AES256_KEY_LEN: usize = 32;

/// AES-GCM 96-bit nonce length in bytes.
pub const GCM_NONCE_LEN: usize = 12;

/// AES-GCM 128-bit authentication tag length in bytes.
pub const GCM_TAG_LEN: usize = 16;

/// AES block size in bytes.
pub const GCM_BLOCK_LEN: usize = 16;

/// Domain-separation label for per-packfile HKDF-SHA256 key derivation (§7.1).
pub const PACK_HKDF_DOMAIN: &[u8] = b"skyuos/pack/v1";

/// Domain-separation prefix for per-chunk AES-256-GCM associated data (§7.1).
pub const PACK_CHUNK_AAD_DOMAIN: &[u8] = b"skyuos/pack-chunk-aad/v1";

/// Maximum allowed UTF-8 byte length of a [`TenantId`].
pub const MAX_TENANT_ID_LEN: usize = 255;

/// Maximum allowed UTF-8 byte length of an [`ExtentKey`].
pub const MAX_EXTENT_KEY_LEN: usize = MAX_OBJECT_KEY_LEN;

/// Maximum allowed number of entries in a [`PackIndex`].
pub const MAX_INDEX_ENTRIES: usize = 1_048_576;

/// Encoded header length of each extent inside the decrypted plaintext stream
/// (`compression: u8` + `raw_len: u32` + `stored_len: u32`).
pub const EXTENT_HEADER_LEN: usize = 1 + 4 + 4;

/// Framing overhead of each encrypted chunk (`chunk_index: u32` + `plain_len: u32` + `tag: [u8; 16]`).
pub const PACKFILE_CHUNK_OVERHEAD: usize = 4 + 4 + GCM_TAG_LEN;

/// Fixed footer length for both packfiles and pack indices (`footer_magic: [u8; 8]` + `blake3_256: [u8; 32]`).
pub const PACKFILE_FOOTER_LEN: usize = 8 + DIGEST_256_LEN;

/// SHA-256 internal block size in bytes (RFC 2104 / FIPS 180-4).
const SHA256_BLOCK_LEN: usize = 64;

/// SHA-256 digest length in bytes.
const SHA256_DIGEST_LEN: usize = 32;

/// Maximum output length allowed by RFC 5869 HKDF-Expand with SHA-256 (`255 * 32`).
const HKDF_SHA256_MAX_LEN: usize = 255 * SHA256_DIGEST_LEN;

/// NIST SP 800-38D §6.3 GF(2^128) reduction constant (`11100001 || 0^120`).
const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// NIST SP 800-38D §5.2.1.1 maximum plaintext byte length per GCM invocation (`2^36 - 32`).
const GCM_MAX_PLAINTEXT_BYTES: u64 = (1u64 << 36) - 32;

/// Minimum encoded byte length of a [`PackIndexPack`] record on the wire.
const MIN_INDEX_PACK_WIRE_LEN: usize = PACK_ID_LEN + 4 + 1 + 8 + DIGEST_256_LEN + 8 + 4;

/// Minimum encoded byte length of a [`PackIndexEntry`] record on the wire.
const MIN_INDEX_ENTRY_WIRE_LEN: usize =
    4 + 1 + PACK_ID_LEN + 8 + 4 + 4 + 1 + 4 + 4 + DIGEST_256_LEN;

const _: () = {
    assert!(PACKFILE_MAX_BYTES == 16 * 1024 * 1024);
    assert!(PACKFILE_CHUNK_SIZE == 65_536);
    assert!(PACKFILE_DEK_LEN == 32);
    assert!(PACK_ID_LEN == 16);
    assert!(PACK_KEY_LEN == AES256_KEY_LEN);
    assert!(GCM_NONCE_LEN == 12);
    assert!(GCM_TAG_LEN == 16);
    assert!(GCM_BLOCK_LEN == 16);
    assert!(EXTENT_HEADER_LEN == 9);
    assert!(PACKFILE_CHUNK_OVERHEAD == 24);
    assert!(PACKFILE_FOOTER_LEN == 40);
};

/// Errors returned by HKDF, AES-256-GCM, packfile, and pack index operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PackfileError {
    /// Tenant identifier was empty, exceeded [`MAX_TENANT_ID_LEN`], or contained a NUL byte.
    InvalidTenantId,
    /// Extent key was empty, exceeded [`MAX_EXTENT_KEY_LEN`], or contained a NUL byte.
    InvalidExtentKey,
    /// Pack identifier was all zeros.
    InvalidPackId,
    /// Tenant DEK was all zeros.
    DegenerateKey,
    /// Requested HKDF-Expand output length exceeded `255 * 32` bytes.
    HkdfLengthTooLarge,
    /// Input plaintext exceeded AES-256-GCM's per-invocation limit.
    MessageTooLarge,
    /// AES-256-GCM ciphertext/tag buffer was shorter than [`GCM_TAG_LEN`].
    InvalidCiphertextLength,
    /// AES-256-GCM authentication tag verification failed (plaintext zeroized).
    AuthFailed,
    /// Magic bytes did not match expected packfile or index magic.
    InvalidMagic,
    /// Wire format version is not supported.
    UnsupportedVersion(u32),
    /// Input ended before the complete structure could be decoded.
    Truncated,
    /// Unexpected bytes remained after the end of the structure.
    TrailingBytes,
    /// Invalid UTF-8 bytes in a tenant ID, extent key, or object key.
    InvalidUtf8,
    /// Object reference failed `ckpt-types` validation or exceeded packfile bounds.
    InvalidObjectRef,
    /// Footer or `ObjectRef` `BLAKE3-256` checksum did not match stored bytes.
    ChecksumMismatch,
    /// Extent `BLAKE3-256` checksum did not match the index entry.
    ExtentChecksumMismatch,
    /// Encoded packfile size exceeded [`PACKFILE_MAX_BYTES`] (16 MiB).
    PackfileFull,
    /// Extent raw length exceeded [`PACKFILE_MAX_EXTENT_BYTES`].
    ExtentTooLarge,
    /// Packfile header chunk size did not match [`PACKFILE_CHUNK_SIZE`].
    InvalidChunkSize(u32),
    /// Chunk index did not match its sequential position in the packfile.
    ChunkOrderMismatch {
        /// Expected zero-based chunk index.
        expected: u32,
        /// Actual chunk index encoded in the frame.
        found: u32,
    },
    /// Header chunk count or per-chunk plaintext length violated stream invariants.
    InvalidChunkLayout,
    /// Packfile or index tenant ID did not match the expected tenant.
    TenantMismatch,
    /// Entry pack ID did not match the opened packfile.
    PackIdMismatch,
    /// Unknown compression codec discriminant byte.
    InvalidCompression(u8),
    /// LZ4 compression or decompression failed.
    CompressionFailed,
    /// Decompressed extent length did not match declared `raw_len` (bomb guard).
    DecompressedLengthMismatch {
        /// Expected uncompressed length.
        expected: usize,
        /// Actual decompressed length.
        found: usize,
    },
    /// Embedded extent header disagreed with the index entry or stream bounds.
    InvalidExtentHeader,
    /// Duplicate pack ID encountered in a [`PackIndex`] or registry.
    DuplicatePackId,
    /// Duplicate object store key encountered in a [`PackIndex`].
    DuplicateObjectKey,
    /// Duplicate extent key encountered in a [`PackIndex`].
    DuplicateExtentKey,
    /// Index entry referenced a pack ID absent from the index's pack table.
    UnknownPackId,
    /// Two extent spans overlapped within the same packfile.
    OverlappingExtentSpan,
    /// Index entry offset, length, or chunk range fell outside the packfile bounds.
    ExtentOutOfBounds,
    /// Index pack count exceeded `ckpt_types::MAX_PACKS`.
    TooManyPacks(usize),
    /// Index entry count exceeded [`MAX_INDEX_ENTRIES`].
    TooManyEntries(usize),
    /// Encoded pack list or entry list was not in strictly ascending canonical order.
    NonCanonicalOrder,
    /// Checked length or offset arithmetic overflowed.
    IntegerOverflow,
}

impl fmt::Display for PackfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTenantId => write!(
                f,
                "invalid tenant ID (expected 1..={MAX_TENANT_ID_LEN} UTF-8 bytes without NUL)"
            ),
            Self::InvalidExtentKey => write!(
                f,
                "invalid extent key (expected 1..={MAX_EXTENT_KEY_LEN} UTF-8 bytes without NUL)"
            ),
            Self::InvalidPackId => f.write_str("pack ID must be nonzero"),
            Self::DegenerateKey => f.write_str("tenant DEK must not be all zeros"),
            Self::HkdfLengthTooLarge => f.write_str("HKDF-Expand output exceeds 255 * 32 bytes"),
            Self::MessageTooLarge => f.write_str("message exceeds AES-256-GCM length limit"),
            Self::InvalidCiphertextLength => {
                f.write_str("ciphertext buffer shorter than 16-byte GCM tag")
            }
            Self::AuthFailed => f.write_str("AES-256-GCM authentication failed"),
            Self::InvalidMagic => f.write_str("invalid packfile or index magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported format version: {v}"),
            Self::Truncated => f.write_str("truncated packfile or index input"),
            Self::TrailingBytes => f.write_str("trailing bytes after footer"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string in packfile or index"),
            Self::InvalidObjectRef => f.write_str("invalid ObjectRef in pack index"),
            Self::ChecksumMismatch => f.write_str("BLAKE3-256 checksum mismatch"),
            Self::ExtentChecksumMismatch => f.write_str("extent BLAKE3-256 checksum mismatch"),
            Self::PackfileFull => f.write_str("packfile exceeds 16 MiB maximum size"),
            Self::ExtentTooLarge => f.write_str("extent exceeds maximum allowed uncompressed size"),
            Self::InvalidChunkSize(sz) => {
                write!(
                    f,
                    "invalid chunk size {sz} (expected {PACKFILE_CHUNK_SIZE})"
                )
            }
            Self::ChunkOrderMismatch { expected, found } => {
                write!(
                    f,
                    "chunk index mismatch: expected {expected}, found {found}"
                )
            }
            Self::InvalidChunkLayout => f.write_str("invalid packfile chunk count or chunk length"),
            Self::TenantMismatch => f.write_str("tenant ID mismatch"),
            Self::PackIdMismatch => f.write_str("pack ID mismatch"),
            Self::InvalidCompression(tag) => write!(f, "invalid compression tag: {tag}"),
            Self::CompressionFailed => f.write_str("LZ4 compression or decompression failed"),
            Self::DecompressedLengthMismatch { expected, found } => {
                write!(
                    f,
                    "decompressed extent length mismatch: expected {expected}, found {found}"
                )
            }
            Self::InvalidExtentHeader => f.write_str("invalid or mismatched extent header"),
            Self::DuplicatePackId => f.write_str("duplicate or reused pack ID"),
            Self::DuplicateObjectKey => f.write_str("duplicate object key in pack index"),
            Self::DuplicateExtentKey => f.write_str("duplicate extent key in pack index"),
            Self::UnknownPackId => f.write_str("extent references unknown pack ID"),
            Self::OverlappingExtentSpan => f.write_str("overlapping extent spans in pack index"),
            Self::ExtentOutOfBounds => f.write_str("extent span or chunk range out of bounds"),
            Self::TooManyPacks(n) => write!(f, "too many packs in index: {n} (max {MAX_PACKS})"),
            Self::TooManyEntries(n) => {
                write!(
                    f,
                    "too many entries in index: {n} (max {MAX_INDEX_ENTRIES})"
                )
            }
            Self::NonCanonicalOrder => f.write_str("index entries are not canonically sorted"),
            Self::IntegerOverflow => f.write_str("integer overflow in packfile codec"),
        }
    }
}

impl core::error::Error for PackfileError {}

/// Validated single-tenant identifier (non-empty UTF-8, `<= MAX_TENANT_ID_LEN`, no NUL bytes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(String);

impl TenantId {
    /// Validates and wraps a tenant identifier string.
    pub fn new(id: impl Into<String>) -> Result<Self, PackfileError> {
        let s = id.into();
        if s.is_empty() || s.len() > MAX_TENANT_ID_LEN || s.as_bytes().contains(&0) {
            return Err(PackfileError::InvalidTenantId);
        }
        Ok(Self(s))
    }

    /// Returns the tenant identifier as a UTF-8 string slice.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the tenant identifier as raw UTF-8 bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TenantId {
    type Err = PackfileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for TenantId {
    type Error = PackfileError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for TenantId {
    type Error = PackfileError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Validated extent key stored in a [`PackIndex`]
/// (non-empty UTF-8, `<= MAX_EXTENT_KEY_LEN`, no NUL bytes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtentKey(String);

impl ExtentKey {
    /// Validates and wraps an extent key string.
    pub fn new(key: impl Into<String>) -> Result<Self, PackfileError> {
        let s = key.into();
        if s.is_empty() || s.len() > MAX_EXTENT_KEY_LEN || s.as_bytes().contains(&0) {
            return Err(PackfileError::InvalidExtentKey);
        }
        Ok(Self(s))
    }

    /// Returns the key as a UTF-8 string slice.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the key as raw UTF-8 bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for ExtentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ExtentKey {
    type Err = PackfileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for ExtentKey {
    type Error = PackfileError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for ExtentKey {
    type Error = PackfileError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Single-use random 128-bit packfile identifier (guaranteed nonzero).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackId(pub [u8; PACK_ID_LEN]);

impl PackId {
    /// Wraps a raw 128-bit pack ID, rejecting all-zero values.
    pub fn new(bytes: [u8; PACK_ID_LEN]) -> Result<Self, PackfileError> {
        if is_all_zero(&bytes) {
            return Err(PackfileError::InvalidPackId);
        }
        Ok(Self(bytes))
    }

    /// Returns the raw 16-byte pack identifier.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PACK_ID_LEN] {
        &self.0
    }

    /// Returns `true` if all 16 bytes are zero.
    #[inline]
    #[must_use]
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

/// Tracks issued [`PackId`] values so a caller never reuses a pack ID across encryptions.
#[derive(Clone, Debug, Default)]
pub struct PackIdRegistry {
    used: BTreeSet<PackId>,
}

impl PackIdRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `pack_id` as used, rejecting zero or previously registered IDs.
    pub fn claim(&mut self, pack_id: PackId) -> Result<(), PackfileError> {
        if pack_id.is_zero() {
            return Err(PackfileError::InvalidPackId);
        }
        if !self.used.insert(pack_id) {
            return Err(PackfileError::DuplicatePackId);
        }
        Ok(())
    }

    /// Returns `true` if `pack_id` has already been claimed.
    #[must_use]
    pub fn contains(&self, pack_id: &PackId) -> bool {
        self.used.contains(pack_id)
    }

    /// Returns the number of claimed pack IDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.used.len()
    }

    /// Returns `true` if no pack IDs have been claimed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }
}

/// Zeroizing, `Debug`-redacted 32-byte per-packfile AES-256 key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PackKey([u8; PACK_KEY_LEN]);

impl PackKey {
    /// Wraps raw 32-byte key material.
    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; PACK_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte key material.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PACK_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for PackKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PackKey").field(&"[REDACTED]").finish()
    }
}

/// Compression codec stored for an individual extent inside a packfile.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CompressionKind {
    /// Uncompressed raw extent payload.
    None = 0,
    /// LZ4 block-compressed extent payload (`lz4_flex`).
    Lz4 = 1,
}

impl CompressionKind {
    /// Converts a wire discriminant byte to a [`CompressionKind`].
    pub const fn from_byte(b: u8) -> Result<Self, PackfileError> {
        match b {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4),
            other => Err(PackfileError::InvalidCompression(other)),
        }
    }

    /// Returns the wire discriminant byte.
    #[inline]
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

// ============================================================================
// HKDF-SHA256 (RFC 5869) over existing `sha2 0.11`
// ============================================================================

/// RFC 5869 HKDF-Extract using HMAC-SHA256, returning a zeroizing 32-byte PRK.
///
/// An empty `salt` defaults to 32 zero bytes per RFC 5869 §2.2.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let empty_salt = [0u8; SHA256_DIGEST_LEN];
    let effective_salt = if salt.is_empty() { &empty_salt } else { salt };
    hmac_sha256(effective_salt, ikm)
}

/// RFC 5869 HKDF-Expand using HMAC-SHA256 with zero heap allocation.
///
/// Rejects `out.len() > 255 * 32` with [`PackfileError::HkdfLengthTooLarge`].
pub fn hkdf_expand(
    prk: &[u8; SHA256_DIGEST_LEN],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), PackfileError> {
    if out.len() > HKDF_SHA256_MAX_LEN {
        return Err(PackfileError::HkdfLengthTooLarge);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    let mut has_prev = false;
    let mut counter = 1u8;

    for chunk in out.chunks_mut(SHA256_DIGEST_LEN) {
        let mut t = hmac_sha256_expand_step(
            prk,
            if has_prev { prev.as_slice() } else { &[] },
            info,
            counter,
        );
        chunk.copy_from_slice(&t[..chunk.len()]);
        prev.copy_from_slice(&*t);
        t.zeroize();
        has_prev = true;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// Derives a unique 32-byte per-packfile AES-256 key from `(tenant_dek, tenant_id, pack_id)`
/// using RFC 5869 HKDF-SHA256 with domain separation (`PACK_HKDF_DOMAIN`).
///
/// Rejects all-zero `tenant_dek` and zero `pack_id`. Intermediate PRK and OKM
/// buffers are zeroized before returning.
pub fn derive_pack_key(
    tenant_dek: &[u8; PACKFILE_DEK_LEN],
    tenant_id: &TenantId,
    pack_id: &PackId,
) -> Result<PackKey, PackfileError> {
    if is_all_zero(tenant_dek) {
        return Err(PackfileError::DegenerateKey);
    }
    if pack_id.is_zero() {
        return Err(PackfileError::InvalidPackId);
    }

    let prk = hkdf_extract(PACK_HKDF_DOMAIN, tenant_dek);

    let tenant_bytes = tenant_id.as_bytes();
    let tenant_len =
        u32::try_from(tenant_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
    let mut info =
        ZeroizingBuf::with_capacity(PACK_HKDF_DOMAIN.len() + PACK_ID_LEN + 4 + tenant_bytes.len());
    info.extend_from_slice(PACK_HKDF_DOMAIN);
    info.extend_from_slice(pack_id.as_bytes());
    info.extend_from_slice(&tenant_len.to_le_bytes());
    info.extend_from_slice(tenant_bytes);

    let mut okm = Zeroizing::new([0u8; PACK_KEY_LEN]);
    hkdf_expand(&prk, &info, &mut *okm)?;
    Ok(PackKey::new(*okm))
}

/// RFC 2104 HMAC-SHA256 returning a zeroizing 32-byte digest.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut hashed = Sha256::digest(key);
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_digest = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(message)
        .finalize();
    let mut inner = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    inner.copy_from_slice(&inner_digest);
    inner_digest.zeroize();

    let mut outer_digest = Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner.as_slice())
        .finalize();
    let mut out = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.zeroize();
    out
}

fn hmac_sha256_expand_step(
    prk: &[u8; SHA256_DIGEST_LEN],
    prev: &[u8],
    info: &[u8],
    counter: u8,
) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    key_block[..SHA256_DIGEST_LEN].copy_from_slice(prk);

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_digest = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(prev)
        .chain_update(info)
        .chain_update([counter])
        .finalize();
    let mut inner = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    inner.copy_from_slice(&inner_digest);
    inner_digest.zeroize();

    let mut outer_digest = Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner.as_slice())
        .finalize();
    let mut out = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.zeroize();
    out
}

// ============================================================================
// AES-256-GCM (NIST SP 800-38D / RFC 5116) over existing `aes 0.9`
// ============================================================================

/// Pure safe Rust AES-256-GCM AEAD (96-bit nonces, 128-bit tags).
///
/// Key schedules (`Aes256Enc` with `aes/zeroize`) and the GHASH subkey `H` are
/// zeroized on drop. `GHASH` multiplication uses branchless bitwise arithmetic
/// over `GF(2^128)` with no secret-dependent table indexing.
pub struct Aes256Gcm {
    cipher: Aes256Enc,
    h: Zeroizing<[u8; GCM_BLOCK_LEN]>,
}

impl Aes256Gcm {
    /// Initializes an AES-256-GCM instance from a 32-byte key.
    #[must_use]
    pub fn new(key: &[u8; AES256_KEY_LEN]) -> Self {
        let cipher = Aes256Enc::new(key.into());
        let mut h = Zeroizing::new([0u8; GCM_BLOCK_LEN]);
        cipher.encrypt_block((&mut *h).into());
        Self { cipher, h }
    }

    /// Initializes an AES-256-GCM instance from a derived [`PackKey`].
    #[inline]
    #[must_use]
    pub fn from_pack_key(key: &PackKey) -> Self {
        Self::new(key.as_bytes())
    }

    /// Encrypts `buffer` in place under `(nonce, aad)` and returns the 16-byte tag.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; GCM_TAG_LEN], PackfileError> {
        let buf_len = u64::try_from(buffer.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        if buf_len > GCM_MAX_PLAINTEXT_BYTES {
            return Err(PackfileError::MessageTooLarge);
        }

        let j0 = make_j0(nonce);
        let mut counter = j0;
        inc32(&mut counter);
        self.gctr(&mut counter, buffer);

        let tag = self.compute_tag(&j0, aad, buffer)?;
        counter.zeroize();
        Ok(tag)
    }

    /// Authenticates `(aad, buffer, tag)` in constant time and decrypts `buffer` in place.
    ///
    /// If tag verification fails, `buffer` is zeroized before returning
    /// [`PackfileError::AuthFailed`].
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; GCM_TAG_LEN],
    ) -> Result<(), PackfileError> {
        let buf_len = u64::try_from(buffer.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        if buf_len > GCM_MAX_PLAINTEXT_BYTES {
            buffer.zeroize();
            return Err(PackfileError::MessageTooLarge);
        }

        let j0 = make_j0(nonce);
        let expected_tag = match self.compute_tag(&j0, aad, buffer) {
            Ok(t) => Zeroizing::new(t),
            Err(err) => {
                buffer.zeroize();
                return Err(err);
            }
        };

        if !ct_eq(&*expected_tag, tag) {
            buffer.zeroize();
            return Err(PackfileError::AuthFailed);
        }

        let mut counter = j0;
        inc32(&mut counter);
        self.gctr(&mut counter, buffer);
        counter.zeroize();
        Ok(())
    }

    /// Encrypts `plaintext` with `(nonce, aad)` and returns `ciphertext || tag`.
    pub fn seal(
        &self,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PackfileError> {
        let out_len = plaintext
            .len()
            .checked_add(GCM_TAG_LEN)
            .ok_or(PackfileError::IntegerOverflow)?;
        let mut out = Vec::with_capacity(out_len);
        out.extend_from_slice(plaintext);
        let tag = self.encrypt_in_place_detached(nonce, aad, &mut out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Authenticates and decrypts `ciphertext || tag` under `(nonce, aad)`.
    pub fn open(
        &self,
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, PackfileError> {
        if ciphertext_and_tag.len() < GCM_TAG_LEN {
            return Err(PackfileError::InvalidCiphertextLength);
        }
        let ct_len = ciphertext_and_tag.len() - GCM_TAG_LEN;
        let (ct, tag_slice) = ciphertext_and_tag.split_at(ct_len);
        let mut tag = [0u8; GCM_TAG_LEN];
        tag.copy_from_slice(tag_slice);

        let mut buf = ZeroizingBuf::with_capacity(ct_len);
        buf.extend_from_slice(ct);
        self.decrypt_in_place_detached(nonce, aad, &mut buf, &tag)?;
        Ok(buf.take())
    }

    fn gctr(&self, counter: &mut [u8; GCM_BLOCK_LEN], data: &mut [u8]) {
        let mut keystream = Zeroizing::new([0u8; GCM_BLOCK_LEN]);
        for chunk in data.chunks_mut(GCM_BLOCK_LEN) {
            keystream.copy_from_slice(counter);
            self.cipher.encrypt_block((&mut *keystream).into());
            for (dst, &ks) in chunk.iter_mut().zip(keystream.iter()) {
                *dst ^= ks;
            }
            inc32(counter);
        }
    }

    fn compute_tag(
        &self,
        j0: &[u8; GCM_BLOCK_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; GCM_TAG_LEN], PackfileError> {
        let aad_bits = u64::try_from(aad.len())
            .ok()
            .and_then(|n| n.checked_mul(8))
            .ok_or(PackfileError::IntegerOverflow)?;
        let ct_bits = u64::try_from(ciphertext.len())
            .ok()
            .and_then(|n| n.checked_mul(8))
            .ok_or(PackfileError::IntegerOverflow)?;

        let h_val = u128::from_be_bytes(*self.h);
        let mut y = 0u128;
        y = ghash_update(y, h_val, aad);
        y = ghash_update(y, h_val, ciphertext);

        let mut len_block = [0u8; GCM_BLOCK_LEN];
        len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
        len_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
        y = gf128_mul_constant_time(y ^ u128::from_be_bytes(len_block), h_val);

        let mut s = Zeroizing::new(y.to_be_bytes());
        let mut tag_mask = Zeroizing::new(*j0);
        self.cipher.encrypt_block((&mut *tag_mask).into());

        let mut tag = [0u8; GCM_TAG_LEN];
        for i in 0..GCM_TAG_LEN {
            tag[i] = s[i] ^ tag_mask[i];
        }
        s.zeroize();
        tag_mask.zeroize();
        Ok(tag)
    }
}

impl ZeroizeOnDrop for Aes256Gcm {}

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256Gcm")
            .field("cipher", &"[REDACTED]")
            .field("h", &"[REDACTED]")
            .finish()
    }
}

#[inline]
fn make_j0(nonce: &[u8; GCM_NONCE_LEN]) -> [u8; GCM_BLOCK_LEN] {
    let mut j0 = [0u8; GCM_BLOCK_LEN];
    j0[..GCM_NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

#[inline]
fn inc32(counter: &mut [u8; GCM_BLOCK_LEN]) {
    let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..].copy_from_slice(&c.wrapping_add(1).to_be_bytes());
}

fn ghash_update(mut y: u128, h: u128, data: &[u8]) -> u128 {
    let (blocks, rem) = data.as_chunks::<GCM_BLOCK_LEN>();
    for &block in blocks {
        y = gf128_mul_constant_time(y ^ u128::from_be_bytes(block), h);
    }
    if !rem.is_empty() {
        let mut padded = [0u8; GCM_BLOCK_LEN];
        padded[..rem.len()].copy_from_slice(rem);
        y = gf128_mul_constant_time(y ^ u128::from_be_bytes(padded), h);
    }
    y
}

/// Branchless NIST SP 800-38D Algorithm 1 multiplication in `GF(2^128)`.
///
/// Uses bit-masking (`0u128.wrapping_sub(bit)`) with no secret-dependent
/// branches or table lookups.
#[inline]
fn gf128_mul_constant_time(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    for i in 0..128 {
        let x_bit = (x >> (127 - i)) & 1;
        let x_mask = 0u128.wrapping_sub(x_bit);
        z ^= v & x_mask;

        let lsb = v & 1;
        let r_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (GHASH_R & r_mask);
    }
    z
}

// ============================================================================
// Canonical nonce & AAD helpers
// ============================================================================

/// Builds the unique 96-bit AES-256-GCM nonce for `chunk_index` within a single-use packfile.
#[inline]
#[must_use]
pub const fn chunk_nonce(chunk_index: u32) -> [u8; GCM_NONCE_LEN] {
    let idx = chunk_index.to_le_bytes();
    [0, 0, 0, 0, 0, 0, 0, 0, idx[0], idx[1], idx[2], idx[3]]
}

/// Encodes the canonical domain-separated AES-256-GCM associated data binding
/// `(tenant_id, pack_id, chunk_index)`.
///
/// Layout: `PACK_CHUNK_AAD_DOMAIN || u32_le(tenant_id.len()) || tenant_id || pack_id || u32_le(chunk_index)`.
pub fn encode_chunk_aad(
    tenant_id: &TenantId,
    pack_id: &PackId,
    chunk_index: u32,
) -> Result<Vec<u8>, PackfileError> {
    let tenant_bytes = tenant_id.as_bytes();
    let tenant_len =
        u32::try_from(tenant_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
    let cap = PACK_CHUNK_AAD_DOMAIN
        .len()
        .checked_add(4)
        .and_then(|n| n.checked_add(tenant_bytes.len()))
        .and_then(|n| n.checked_add(PACK_ID_LEN))
        .and_then(|n| n.checked_add(4))
        .ok_or(PackfileError::IntegerOverflow)?;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(PACK_CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(&tenant_len.to_le_bytes());
    aad.extend_from_slice(tenant_bytes);
    aad.extend_from_slice(pack_id.as_bytes());
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    Ok(aad)
}

#[inline]
fn packfile_header_len(tenant_id_len: usize) -> usize {
    PACKFILE_MAGIC.len() + 4 + 4 + tenant_id_len + PACK_ID_LEN + 4 + 4 + 8
}

#[inline]
fn expected_chunk_count(stream_len: u64) -> Result<u32, PackfileError> {
    if stream_len == 0 {
        return Ok(0);
    }
    let chunk_size = PACKFILE_CHUNK_SIZE as u64;
    let count = stream_len.div_ceil(chunk_size);
    u32::try_from(count).map_err(|_| PackfileError::InvalidChunkLayout)
}

fn compute_chunk_range(
    offset: u64,
    encoded_extent_len: usize,
) -> Result<(u32, u32), PackfileError> {
    if encoded_extent_len == 0 {
        return Err(PackfileError::ExtentOutOfBounds);
    }
    let end = offset
        .checked_add(encoded_extent_len as u64)
        .ok_or(PackfileError::IntegerOverflow)?;
    let chunk_size = PACKFILE_CHUNK_SIZE as u64;
    let start_chunk =
        u32::try_from(offset / chunk_size).map_err(|_| PackfileError::IntegerOverflow)?;
    let last_chunk =
        u32::try_from((end - 1) / chunk_size).map_err(|_| PackfileError::IntegerOverflow)?;
    let count = last_chunk
        .checked_sub(start_chunk)
        .and_then(|d| d.checked_add(1))
        .ok_or(PackfileError::IntegerOverflow)?;
    Ok((start_chunk, count))
}

fn validate_compression_pair(
    compression: CompressionKind,
    raw_len: u32,
    compressed_len: u32,
) -> Result<(), PackfileError> {
    if raw_len as usize > PACKFILE_MAX_EXTENT_BYTES {
        return Err(PackfileError::ExtentTooLarge);
    }
    match compression {
        CompressionKind::None => {
            if compressed_len != raw_len {
                return Err(PackfileError::InvalidExtentHeader);
            }
        }
        CompressionKind::Lz4 => {
            if compressed_len == 0 || compressed_len >= raw_len {
                return Err(PackfileError::InvalidExtentHeader);
            }
        }
    }
    Ok(())
}

// ============================================================================
// Packfile writer
// ============================================================================

/// Metadata returned when an extent is appended to a [`PackfileWriter`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct WrittenExtent {
    /// Packfile holding this extent.
    pub pack_id: PackId,
    /// Byte offset of the extent's 9-byte header inside the decrypted plaintext stream.
    pub offset: u64,
    /// Stored payload length (equals `raw_len` when uncompressed, `< raw_len` when LZ4).
    pub compressed_len: u32,
    /// Uncompressed extent byte length.
    pub raw_len: u32,
    /// Codec applied to the extent payload.
    pub compression: CompressionKind,
    /// First encrypted chunk index covering this extent.
    pub chunk_start: u32,
    /// Number of consecutive encrypted chunks covering this extent.
    pub chunk_count: u32,
    /// Full `BLAKE3-256` digest of the raw uncompressed extent bytes.
    pub blake3_256: [u8; DIGEST_256_LEN],
}

impl WrittenExtent {
    /// Returns the half-open encrypted chunk index range covering this extent.
    #[inline]
    #[must_use]
    pub const fn chunk_range(&self) -> Range<u32> {
        self.chunk_start..(self.chunk_start + self.chunk_count)
    }

    /// Converts this metadata into a [`PackIndexEntry`].
    #[inline]
    #[must_use]
    pub const fn to_index_entry(&self) -> PackIndexEntry {
        PackIndexEntry {
            pack_id: self.pack_id,
            offset: self.offset,
            compressed_len: self.compressed_len,
            raw_len: self.raw_len,
            compression: self.compression,
            chunk_start: self.chunk_start,
            chunk_count: self.chunk_count,
            blake3_256: self.blake3_256,
        }
    }
}

/// Sealed packfile bytes and summary returned by [`PackfileWriter::finish`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackfileSealResult {
    /// Complete wire-encoded encrypted packfile (`<= PACKFILE_MAX_BYTES`).
    pub bytes: Vec<u8>,
    /// Single tenant owning this packfile.
    pub tenant_id: TenantId,
    /// Single-use random pack ID used to seal this packfile.
    pub pack_id: PackId,
    /// Total number of encrypted 64 KiB chunks.
    pub chunk_count: u32,
    /// Number of extents written into this packfile.
    pub extent_count: usize,
    /// Total decrypted plaintext stream byte length.
    pub stream_len: u64,
    /// Full `BLAKE3-256` digest of `bytes` (matching `ObjectRef::blake3_256`).
    pub blake3_256: [u8; DIGEST_256_LEN],
}

impl PackfileSealResult {
    /// Builds a validated `ckpt_types::ObjectRef` for the sealed ciphertext bytes.
    pub fn object_ref(&self, key: impl Into<String>) -> Result<ObjectRef, PackfileError> {
        let len = u64::try_from(self.bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        let obj = ObjectRef {
            key: key.into(),
            len,
            blake3_256: self.blake3_256,
        };
        obj.validate()
            .map_err(|_| PackfileError::InvalidObjectRef)?;
        Ok(obj)
    }

    /// Builds a [`PackIndexPack`] entry describing this sealed packfile.
    pub fn index_pack(&self, key: impl Into<String>) -> Result<PackIndexPack, PackfileError> {
        Ok(PackIndexPack {
            pack_id: self.pack_id,
            object_ref: self.object_ref(key)?,
            stream_len: self.stream_len,
            chunk_count: self.chunk_count,
        })
    }
}

/// Streaming single-tenant packfile writer enforcing the 16 MiB cap and single-use [`PackId`].
///
/// Consumes `self` in [`Self::finish`] so the same writer instance can never
/// encrypt twice under the same `(pack_key, nonce)` pair. Peak plaintext memory
/// inside the writer is bounded to one 64 KiB chunk.
pub struct PackfileWriter {
    tenant_id: TenantId,
    pack_id: PackId,
    // Kept for zeroization on drop alongside the expanded cipher schedule.
    _pack_key: PackKey,
    cipher: Aes256Gcm,
    sealed_chunks: Vec<u8>,
    staging: ZeroizingBuf,
    chunks_sealed: u32,
    stream_len: u64,
    extent_count: usize,
    header_len: usize,
}

impl PackfileWriter {
    /// Creates a new packfile writer for `tenant_id` using a single-use `pack_id`.
    ///
    /// Derives a unique per-packfile AES-256 key via [`derive_pack_key`]. Rejects
    /// zero `pack_id` and all-zero `tenant_dek`.
    pub fn new(
        tenant_id: TenantId,
        pack_id: PackId,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
    ) -> Result<Self, PackfileError> {
        let header_len = packfile_header_len(tenant_id.as_bytes().len());
        if header_len + PACKFILE_FOOTER_LEN > PACKFILE_MAX_BYTES {
            return Err(PackfileError::InvalidTenantId);
        }
        let pack_key = derive_pack_key(tenant_dek, &tenant_id, &pack_id)?;
        let cipher = Aes256Gcm::from_pack_key(&pack_key);

        Ok(Self {
            tenant_id,
            pack_id,
            _pack_key: pack_key,
            cipher,
            sealed_chunks: Vec::new(),
            staging: ZeroizingBuf::with_capacity(PACKFILE_CHUNK_SIZE),
            chunks_sealed: 0,
            stream_len: 0,
            extent_count: 0,
            header_len,
        })
    }

    /// Returns the single tenant bound to this packfile.
    #[inline]
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Returns the single-use random pack ID bound to this packfile.
    #[inline]
    #[must_use]
    pub const fn pack_id(&self) -> PackId {
        self.pack_id
    }

    /// Returns the number of extents appended so far.
    #[inline]
    #[must_use]
    pub const fn extent_count(&self) -> usize {
        self.extent_count
    }

    /// Returns the total plaintext stream length appended so far.
    #[inline]
    #[must_use]
    pub const fn stream_len(&self) -> u64 {
        self.stream_len
    }

    /// Returns the number of chunks that would exist if finished right now.
    #[inline]
    #[must_use]
    pub fn chunk_count(&self) -> u32 {
        expected_chunk_count(self.stream_len).unwrap_or(self.chunks_sealed)
    }

    /// Returns the projected total wire size if finished right now.
    #[must_use]
    pub fn current_wire_len(&self) -> usize {
        self.projected_wire_len(self.stream_len)
            .unwrap_or(PACKFILE_MAX_BYTES)
    }

    /// Returns the remaining wire-byte headroom before hitting [`PACKFILE_MAX_BYTES`].
    #[must_use]
    pub fn remaining_wire_bytes(&self) -> usize {
        PACKFILE_MAX_BYTES.saturating_sub(self.current_wire_len())
    }

    /// Appends an extent, compressing with LZ4 when it strictly shrinks the payload.
    ///
    /// On [`PackfileError::PackfileFull`], writer state is completely unchanged so
    /// the caller can call [`Self::finish`] and start a new packfile.
    pub fn append_extent(&mut self, data: &[u8]) -> Result<WrittenExtent, PackfileError> {
        self.append_extent_with_compression(data, true)
    }

    /// Appends an extent with explicit control over whether LZ4 compression is attempted.
    ///
    /// On [`PackfileError::PackfileFull`], writer state is completely unchanged.
    pub fn append_extent_with_compression(
        &mut self,
        data: &[u8],
        try_lz4: bool,
    ) -> Result<WrittenExtent, PackfileError> {
        if data.len() > PACKFILE_MAX_EXTENT_BYTES {
            return Err(PackfileError::ExtentTooLarge);
        }
        let raw_len = u32::try_from(data.len()).map_err(|_| PackfileError::ExtentTooLarge)?;

        let (compression, compressed_buf) = if try_lz4 && !data.is_empty() {
            let max_out = lz4_flex::block::get_maximum_output_size(data.len());
            let mut scratch = ZeroizingBuf::new(vec![0u8; max_out]);
            match lz4_flex::block::compress_into(data, &mut scratch) {
                Ok(comp_len) if comp_len > 0 && comp_len < data.len() => {
                    scratch.truncate(comp_len);
                    (CompressionKind::Lz4, Some(scratch))
                }
                _ => (CompressionKind::None, None),
            }
        } else {
            (CompressionKind::None, None)
        };

        let payload: &[u8] = match &compressed_buf {
            Some(buf) => buf.as_slice(),
            None => data,
        };
        let compressed_len =
            u32::try_from(payload.len()).map_err(|_| PackfileError::ExtentTooLarge)?;
        let encoded_extent_len = EXTENT_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(PackfileError::IntegerOverflow)?;

        let new_stream_len = self
            .stream_len
            .checked_add(encoded_extent_len as u64)
            .ok_or(PackfileError::IntegerOverflow)?;
        let projected_wire = self.projected_wire_len(new_stream_len)?;
        if projected_wire > PACKFILE_MAX_BYTES {
            return Err(PackfileError::PackfileFull);
        }

        let offset = self.stream_len;
        let (chunk_start, chunk_count) = compute_chunk_range(offset, encoded_extent_len)?;
        let blake3_256 = *blake3::hash(data).as_bytes();

        let mut hdr = [0u8; EXTENT_HEADER_LEN];
        hdr[0] = compression.as_byte();
        hdr[1..5].copy_from_slice(&raw_len.to_le_bytes());
        hdr[5..9].copy_from_slice(&compressed_len.to_le_bytes());

        self.push_plaintext_bytes(&hdr)?;
        self.push_plaintext_bytes(payload)?;

        self.stream_len = new_stream_len;
        self.extent_count = self
            .extent_count
            .checked_add(1)
            .ok_or(PackfileError::IntegerOverflow)?;

        Ok(WrittenExtent {
            pack_id: self.pack_id,
            offset,
            compressed_len,
            raw_len,
            compression,
            chunk_start,
            chunk_count,
            blake3_256,
        })
    }

    /// Finalizes the packfile, seals any trailing partial chunk, appends the
    /// `BLAKE3-256` footer, and consumes `self` to enforce single-use [`PackId`].
    pub fn finish(mut self) -> Result<PackfileSealResult, PackfileError> {
        if !self.staging.is_empty() {
            self.seal_staging_chunk()?;
        }

        let chunk_count = expected_chunk_count(self.stream_len)?;
        debug_assert_eq!(self.chunks_sealed, chunk_count);

        let total_len = self
            .header_len
            .checked_add(self.sealed_chunks.len())
            .and_then(|n| n.checked_add(PACKFILE_FOOTER_LEN))
            .ok_or(PackfileError::IntegerOverflow)?;
        if total_len > PACKFILE_MAX_BYTES {
            return Err(PackfileError::PackfileFull);
        }

        let mut bytes = Vec::with_capacity(total_len);
        encode_packfile_header(
            &mut bytes,
            &self.tenant_id,
            &self.pack_id,
            chunk_count,
            self.stream_len,
        )?;
        bytes.extend_from_slice(&self.sealed_chunks);
        let digest = *blake3::hash(&bytes).as_bytes();
        bytes.extend_from_slice(&PACKFILE_FOOTER_MAGIC);
        bytes.extend_from_slice(&digest);

        let blake3_256 = *blake3::hash(&bytes).as_bytes();
        Ok(PackfileSealResult {
            bytes,
            tenant_id: self.tenant_id.clone(),
            pack_id: self.pack_id,
            chunk_count,
            extent_count: self.extent_count,
            stream_len: self.stream_len,
            blake3_256,
        })
    }

    fn projected_wire_len(&self, stream_len: u64) -> Result<usize, PackfileError> {
        let chunks = expected_chunk_count(stream_len)? as usize;
        let chunk_overhead = chunks
            .checked_mul(PACKFILE_CHUNK_OVERHEAD)
            .ok_or(PackfileError::IntegerOverflow)?;
        let stream_usize = usize::try_from(stream_len).map_err(|_| PackfileError::PackfileFull)?;
        self.header_len
            .checked_add(chunk_overhead)
            .and_then(|n| n.checked_add(stream_usize))
            .and_then(|n| n.checked_add(PACKFILE_FOOTER_LEN))
            .ok_or(PackfileError::IntegerOverflow)
    }

    fn push_plaintext_bytes(&mut self, mut src: &[u8]) -> Result<(), PackfileError> {
        while !src.is_empty() {
            let space = PACKFILE_CHUNK_SIZE - self.staging.len();
            let take = src.len().min(space);
            self.staging.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.staging.len() == PACKFILE_CHUNK_SIZE {
                self.seal_staging_chunk()?;
            }
        }
        Ok(())
    }

    fn seal_staging_chunk(&mut self) -> Result<(), PackfileError> {
        let chunk_index = self.chunks_sealed;
        let plain_len =
            u32::try_from(self.staging.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        if plain_len == 0 || plain_len as usize > PACKFILE_CHUNK_SIZE {
            return Err(PackfileError::InvalidChunkLayout);
        }

        let nonce = chunk_nonce(chunk_index);
        let aad = encode_chunk_aad(&self.tenant_id, &self.pack_id, chunk_index)?;
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad, &mut self.staging)?;

        self.sealed_chunks
            .extend_from_slice(&chunk_index.to_le_bytes());
        self.sealed_chunks
            .extend_from_slice(&plain_len.to_le_bytes());
        self.sealed_chunks.extend_from_slice(&self.staging);
        self.sealed_chunks.extend_from_slice(&tag);

        self.staging.zeroize_and_clear();
        self.chunks_sealed = self
            .chunks_sealed
            .checked_add(1)
            .ok_or(PackfileError::IntegerOverflow)?;
        Ok(())
    }
}

impl fmt::Debug for PackfileWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackfileWriter")
            .field("tenant_id", &self.tenant_id)
            .field("pack_id", &self.pack_id)
            .field("chunks_sealed", &self.chunks_sealed)
            .field("stream_len", &self.stream_len)
            .field("extent_count", &self.extent_count)
            .finish_non_exhaustive()
    }
}

fn encode_packfile_header(
    out: &mut Vec<u8>,
    tenant_id: &TenantId,
    pack_id: &PackId,
    chunk_count: u32,
    stream_len: u64,
) -> Result<(), PackfileError> {
    let tenant_bytes = tenant_id.as_bytes();
    let tenant_len =
        u32::try_from(tenant_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
    out.extend_from_slice(&PACKFILE_MAGIC);
    out.extend_from_slice(&PACKFILE_VERSION.to_le_bytes());
    out.extend_from_slice(&tenant_len.to_le_bytes());
    out.extend_from_slice(tenant_bytes);
    out.extend_from_slice(pack_id.as_bytes());
    out.extend_from_slice(&(PACKFILE_CHUNK_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&chunk_count.to_le_bytes());
    out.extend_from_slice(&stream_len.to_le_bytes());
    Ok(())
}

// ============================================================================
// Packfile reader
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct ChunkSpan {
    ct_start: usize,
    ct_end: usize,
    tag_start: usize,
}

/// Verified zero-copy reader over an encoded single-tenant packfile.
///
/// Validates header, tenant match, bounds, chunk layout, and footer `BLAKE3-256`
/// checksum on [`Self::open`]. Each chunk is decrypted and AES-256-GCM
/// authenticated with canonical AAD `(tenant_id, pack_id, chunk_index)` when read
/// or verified.
pub struct PackfileReader<'a> {
    bytes: &'a [u8],
    tenant_id: TenantId,
    pack_id: PackId,
    _pack_key: PackKey,
    cipher: Aes256Gcm,
    stream_len: u64,
    chunks: Vec<ChunkSpan>,
}

impl<'a> PackfileReader<'a> {
    /// Opens `bytes` and verifies `len` and `BLAKE3-256` against `expected_ref`
    /// before parsing any header fields.
    pub fn open_verified(
        bytes: &'a [u8],
        expected_tenant: &TenantId,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
        expected_ref: &ObjectRef,
    ) -> Result<Self, PackfileError> {
        expected_ref
            .validate()
            .map_err(|_| PackfileError::InvalidObjectRef)?;
        if bytes.len() as u64 != expected_ref.len {
            return Err(PackfileError::ChecksumMismatch);
        }
        let actual = *blake3::hash(bytes).as_bytes();
        if !ct_eq(&actual, &expected_ref.blake3_256) {
            return Err(PackfileError::ChecksumMismatch);
        }
        Self::open(bytes, expected_tenant, tenant_dek)
    }

    /// Opens and structurally validates a packfile for `expected_tenant`.
    pub fn open(
        bytes: &'a [u8],
        expected_tenant: &TenantId,
        tenant_dek: &[u8; PACKFILE_DEK_LEN],
    ) -> Result<Self, PackfileError> {
        if bytes.len() > PACKFILE_MAX_BYTES {
            return Err(PackfileError::PackfileFull);
        }
        if bytes.len() < PACKFILE_FOOTER_LEN {
            return Err(PackfileError::Truncated);
        }

        let footer_offset = bytes.len() - PACKFILE_FOOTER_LEN;
        let body = &bytes[..footer_offset];
        let footer = &bytes[footer_offset..];
        if footer[..8] != PACKFILE_FOOTER_MAGIC {
            return Err(PackfileError::InvalidMagic);
        }
        let actual_digest = *blake3::hash(body).as_bytes();
        if !ct_eq(&actual_digest, &footer[8..]) {
            return Err(PackfileError::ChecksumMismatch);
        }

        let mut reader = Reader::new(body);
        let magic = reader.read_array::<8>()?;
        if magic != PACKFILE_MAGIC {
            return Err(PackfileError::InvalidMagic);
        }
        let version = reader.read_u32_le()?;
        if version != PACKFILE_VERSION {
            return Err(PackfileError::UnsupportedVersion(version));
        }

        let tenant_id_len = reader.read_u32_le()? as usize;
        if tenant_id_len == 0 || tenant_id_len > MAX_TENANT_ID_LEN {
            return Err(PackfileError::InvalidTenantId);
        }
        let tenant_str = core::str::from_utf8(reader.take(tenant_id_len)?)
            .map_err(|_| PackfileError::InvalidUtf8)?;
        let tenant_id = TenantId::new(tenant_str)?;
        if &tenant_id != expected_tenant {
            return Err(PackfileError::TenantMismatch);
        }

        let pack_id = PackId::new(reader.read_array::<PACK_ID_LEN>()?)?;
        let chunk_size = reader.read_u32_le()?;
        if chunk_size as usize != PACKFILE_CHUNK_SIZE {
            return Err(PackfileError::InvalidChunkSize(chunk_size));
        }
        let chunk_count = reader.read_u32_le()?;
        let stream_len = reader.read_u64_le()?;
        let expected_chunks = expected_chunk_count(stream_len)?;
        if chunk_count != expected_chunks {
            return Err(PackfileError::InvalidChunkLayout);
        }

        let mut chunks = Vec::with_capacity(
            (chunk_count as usize).min(reader.remaining() / (PACKFILE_CHUNK_OVERHEAD + 1)),
        );
        let mut seen_plain: u64 = 0;

        for expected_idx in 0..chunk_count {
            let chunk_idx = reader.read_u32_le()?;
            if chunk_idx != expected_idx {
                return Err(PackfileError::ChunkOrderMismatch {
                    expected: expected_idx,
                    found: chunk_idx,
                });
            }
            let plain_len = reader.read_u32_le()? as usize;
            let expected_len = if expected_idx + 1 < chunk_count {
                PACKFILE_CHUNK_SIZE
            } else {
                usize::try_from(stream_len - seen_plain)
                    .map_err(|_| PackfileError::InvalidChunkLayout)?
            };
            if plain_len == 0 || plain_len != expected_len || plain_len > PACKFILE_CHUNK_SIZE {
                return Err(PackfileError::InvalidChunkLayout);
            }

            let ct_start = reader.pos;
            let _ = reader.take(plain_len)?;
            let ct_end = reader.pos;
            let tag_start = reader.pos;
            let _ = reader.take(GCM_TAG_LEN)?;

            chunks.push(ChunkSpan {
                ct_start,
                ct_end,
                tag_start,
            });
            seen_plain = seen_plain
                .checked_add(plain_len as u64)
                .ok_or(PackfileError::IntegerOverflow)?;
        }

        if seen_plain != stream_len {
            return Err(PackfileError::InvalidChunkLayout);
        }
        if reader.remaining() != 0 {
            return Err(PackfileError::TrailingBytes);
        }

        let pack_key = derive_pack_key(tenant_dek, &tenant_id, &pack_id)?;
        let cipher = Aes256Gcm::from_pack_key(&pack_key);

        Ok(Self {
            bytes,
            tenant_id,
            pack_id,
            _pack_key: pack_key,
            cipher,
            stream_len,
            chunks,
        })
    }

    /// Returns the authenticated tenant ID from the packfile header.
    #[inline]
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Returns the single-use pack ID from the packfile header.
    #[inline]
    #[must_use]
    pub const fn pack_id(&self) -> PackId {
        self.pack_id
    }

    /// Returns the number of encrypted chunks in this packfile.
    #[inline]
    #[must_use]
    pub fn chunk_count(&self) -> u32 {
        self.chunks.len() as u32
    }

    /// Returns the total decrypted plaintext stream byte length.
    #[inline]
    #[must_use]
    pub const fn stream_len(&self) -> u64 {
        self.stream_len
    }

    /// Eagerly decrypts and authenticates every chunk in order without retaining plaintext.
    pub fn verify_all_chunks(&self) -> Result<(), PackfileError> {
        let mut buf = ZeroizingBuf::with_capacity(PACKFILE_CHUNK_SIZE);
        for idx in 0..self.chunk_count() {
            self.decrypt_chunk_into(idx, &mut buf)?;
        }
        Ok(())
    }

    /// Reads, authenticates, decompresses, and verifies a single extent described by `entry`.
    ///
    /// Decrypts only the chunk(s) in `entry.chunk_range()`.
    pub fn read_extent(&self, entry: &PackIndexEntry) -> Result<Vec<u8>, PackfileError> {
        if entry.pack_id != self.pack_id {
            return Err(PackfileError::PackIdMismatch);
        }
        validate_compression_pair(entry.compression, entry.raw_len, entry.compressed_len)?;

        let encoded_len = EXTENT_HEADER_LEN
            .checked_add(entry.compressed_len as usize)
            .ok_or(PackfileError::IntegerOverflow)?;
        let end = entry
            .offset
            .checked_add(encoded_len as u64)
            .ok_or(PackfileError::IntegerOverflow)?;
        if end > self.stream_len {
            return Err(PackfileError::ExtentOutOfBounds);
        }

        let (expected_start, expected_count) = compute_chunk_range(entry.offset, encoded_len)?;
        if entry.chunk_start != expected_start || entry.chunk_count != expected_count {
            return Err(PackfileError::ExtentOutOfBounds);
        }
        let chunk_end = expected_start
            .checked_add(expected_count)
            .ok_or(PackfileError::IntegerOverflow)?;
        if chunk_end > self.chunk_count() {
            return Err(PackfileError::ExtentOutOfBounds);
        }

        let mut extent_buf = ZeroizingBuf::with_capacity(encoded_len);
        let mut chunk_buf = ZeroizingBuf::with_capacity(PACKFILE_CHUNK_SIZE);
        let chunk_size = PACKFILE_CHUNK_SIZE as u64;

        for idx in expected_start..chunk_end {
            self.decrypt_chunk_into(idx, &mut chunk_buf)?;
            let chunk_base = u64::from(idx) * chunk_size;
            let copy_start = entry.offset.max(chunk_base) - chunk_base;
            let copy_end = end.min(chunk_base + chunk_buf.len() as u64) - chunk_base;
            extent_buf.extend_from_slice(&chunk_buf[copy_start as usize..copy_end as usize]);
        }

        if extent_buf.len() != encoded_len {
            return Err(PackfileError::InvalidExtentHeader);
        }

        let comp = CompressionKind::from_byte(extent_buf[0])?;
        let raw_len =
            u32::from_le_bytes([extent_buf[1], extent_buf[2], extent_buf[3], extent_buf[4]]);
        let stored_len =
            u32::from_le_bytes([extent_buf[5], extent_buf[6], extent_buf[7], extent_buf[8]]);
        if comp != entry.compression
            || raw_len != entry.raw_len
            || stored_len != entry.compressed_len
        {
            return Err(PackfileError::InvalidExtentHeader);
        }

        let payload = &extent_buf[EXTENT_HEADER_LEN..];
        let mut plaintext =
            ZeroizingBuf::new(decompress_extent_bounded(comp, payload, raw_len as usize)?);

        let actual_digest = *blake3::hash(&plaintext).as_bytes();
        if !ct_eq(&actual_digest, &entry.blake3_256) {
            plaintext.zeroize_and_clear();
            return Err(PackfileError::ExtentChecksumMismatch);
        }

        Ok(plaintext.take())
    }

    /// Decrypts and authenticates every chunk in order, returning every decoded extent.
    ///
    /// Rejects truncated extent records or trailing garbage in the plaintext stream.
    pub fn read_all_extents(&self) -> Result<Vec<Vec<u8>>, PackfileError> {
        let stream_usize =
            usize::try_from(self.stream_len).map_err(|_| PackfileError::IntegerOverflow)?;
        let mut stream = ZeroizingBuf::with_capacity(stream_usize);
        let mut chunk_buf = ZeroizingBuf::with_capacity(PACKFILE_CHUNK_SIZE);
        for idx in 0..self.chunk_count() {
            self.decrypt_chunk_into(idx, &mut chunk_buf)?;
            stream.extend_from_slice(&chunk_buf);
        }

        let mut extents = Vec::new();
        let mut reader = Reader::new(&stream);
        while reader.remaining() > 0 {
            let comp = CompressionKind::from_byte(reader.read_u8()?)?;
            let raw_len = reader.read_u32_le()?;
            let stored_len = reader.read_u32_le()?;
            validate_compression_pair(comp, raw_len, stored_len)?;
            let payload = reader.take(stored_len as usize)?;
            extents.push(decompress_extent_bounded(comp, payload, raw_len as usize)?);
        }
        Ok(extents)
    }

    fn decrypt_chunk_into(
        &self,
        chunk_index: u32,
        out: &mut ZeroizingBuf,
    ) -> Result<(), PackfileError> {
        let span = self
            .chunks
            .get(chunk_index as usize)
            .ok_or(PackfileError::InvalidChunkLayout)?;
        let ct = &self.bytes[span.ct_start..span.ct_end];
        let mut tag = [0u8; GCM_TAG_LEN];
        tag.copy_from_slice(&self.bytes[span.tag_start..span.tag_start + GCM_TAG_LEN]);

        out.zeroize_and_clear();
        out.extend_from_slice(ct);

        let nonce = chunk_nonce(chunk_index);
        let aad = encode_chunk_aad(&self.tenant_id, &self.pack_id, chunk_index)?;
        self.cipher
            .decrypt_in_place_detached(&nonce, &aad, out, &tag)
    }
}

impl fmt::Debug for PackfileReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackfileReader")
            .field("tenant_id", &self.tenant_id)
            .field("pack_id", &self.pack_id)
            .field("chunk_count", &self.chunks.len())
            .field("stream_len", &self.stream_len)
            .finish_non_exhaustive()
    }
}

fn decompress_extent_bounded(
    compression: CompressionKind,
    payload: &[u8],
    raw_len: usize,
) -> Result<Vec<u8>, PackfileError> {
    if raw_len > PACKFILE_MAX_EXTENT_BYTES {
        return Err(PackfileError::ExtentTooLarge);
    }
    match compression {
        CompressionKind::None => {
            if payload.len() != raw_len {
                return Err(PackfileError::DecompressedLengthMismatch {
                    expected: raw_len,
                    found: payload.len(),
                });
            }
            Ok(payload.to_vec())
        }
        CompressionKind::Lz4 => {
            let mut out = ZeroizingBuf::new(vec![0u8; raw_len]);
            let decoded_len = lz4_flex::block::decompress_into(payload, &mut out)
                .map_err(|_| PackfileError::CompressionFailed)?;
            if decoded_len != raw_len {
                return Err(PackfileError::DecompressedLengthMismatch {
                    expected: raw_len,
                    found: decoded_len,
                });
            }
            Ok(out.take())
        }
    }
}

// ============================================================================
// Pack index object
// ============================================================================

/// Packfile summary recorded in a [`PackIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackIndexPack {
    /// Single-use random pack identifier (unique within the index).
    pub pack_id: PackId,
    /// Content-addressed `ckpt-types` reference to the encrypted packfile object.
    pub object_ref: ObjectRef,
    /// Total decrypted plaintext stream byte length inside the packfile.
    pub stream_len: u64,
    /// Total number of encrypted chunks inside the packfile.
    pub chunk_count: u32,
}

impl PackIndexPack {
    fn validate(&self) -> Result<(), PackfileError> {
        if self.pack_id.is_zero() {
            return Err(PackfileError::InvalidPackId);
        }
        self.object_ref
            .validate()
            .map_err(|_| PackfileError::InvalidObjectRef)?;
        if self.object_ref.len > PACKFILE_MAX_BYTES as u64 {
            return Err(PackfileError::PackfileFull);
        }
        let expected_chunks = expected_chunk_count(self.stream_len)?;
        if self.chunk_count != expected_chunks {
            return Err(PackfileError::InvalidChunkLayout);
        }
        Ok(())
    }
}

/// Extent location and integrity entry recorded in a [`PackIndex`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PackIndexEntry {
    /// Packfile holding this extent.
    pub pack_id: PackId,
    /// Byte offset of the extent's 9-byte header inside the packfile's plaintext stream.
    pub offset: u64,
    /// Stored payload byte length (`== raw_len` when uncompressed, `< raw_len` when LZ4).
    pub compressed_len: u32,
    /// Uncompressed extent byte length.
    pub raw_len: u32,
    /// Compression codec applied to the payload.
    pub compression: CompressionKind,
    /// First encrypted chunk index covering this extent.
    pub chunk_start: u32,
    /// Number of consecutive encrypted chunks covering this extent.
    pub chunk_count: u32,
    /// Full `BLAKE3-256` digest of the raw uncompressed extent bytes.
    pub blake3_256: [u8; DIGEST_256_LEN],
}

impl PackIndexEntry {
    /// Returns the half-open encrypted chunk index range covering this extent.
    #[inline]
    #[must_use]
    pub const fn chunk_range(&self) -> Range<u32> {
        self.chunk_start..(self.chunk_start + self.chunk_count)
    }

    fn encoded_span(&self) -> Result<(u64, u64), PackfileError> {
        validate_compression_pair(self.compression, self.raw_len, self.compressed_len)?;
        let total = EXTENT_HEADER_LEN
            .checked_add(self.compressed_len as usize)
            .ok_or(PackfileError::IntegerOverflow)?;
        let end = self
            .offset
            .checked_add(total as u64)
            .ok_or(PackfileError::IntegerOverflow)?;
        Ok((self.offset, end))
    }

    fn validate_against(&self, pack: &PackIndexPack) -> Result<(u64, u64), PackfileError> {
        if self.pack_id != pack.pack_id {
            return Err(PackfileError::PackIdMismatch);
        }
        let (start, end) = self.encoded_span()?;
        if end > pack.stream_len {
            return Err(PackfileError::ExtentOutOfBounds);
        }
        let total = usize::try_from(end - start).map_err(|_| PackfileError::IntegerOverflow)?;
        let (expected_start, expected_count) = compute_chunk_range(start, total)?;
        if self.chunk_start != expected_start || self.chunk_count != expected_count {
            return Err(PackfileError::ExtentOutOfBounds);
        }
        let chunk_end = expected_start
            .checked_add(expected_count)
            .ok_or(PackfileError::IntegerOverflow)?;
        if chunk_end > pack.chunk_count {
            return Err(PackfileError::ExtentOutOfBounds);
        }
        Ok((start, end))
    }
}

/// Canonical single-tenant index object mapping [`ExtentKey`]s to packfile extents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackIndex {
    tenant_id: TenantId,
    packs: BTreeMap<PackId, PackIndexPack>,
    entries: BTreeMap<ExtentKey, PackIndexEntry>,
    object_keys: BTreeSet<String>,
    pack_spans: BTreeMap<PackId, BTreeMap<u64, u64>>,
}

impl PackIndex {
    /// Creates an empty index for a single tenant.
    #[must_use]
    pub fn new(tenant_id: TenantId) -> Self {
        Self {
            tenant_id,
            packs: BTreeMap::new(),
            entries: BTreeMap::new(),
            object_keys: BTreeSet::new(),
            pack_spans: BTreeMap::new(),
        }
    }

    /// Returns the single tenant owning every pack and extent in this index.
    #[inline]
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Returns all registered pack summaries keyed by [`PackId`].
    #[inline]
    #[must_use]
    pub fn packs(&self) -> &BTreeMap<PackId, PackIndexPack> {
        &self.packs
    }

    /// Returns all extent entries keyed by [`ExtentKey`].
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<ExtentKey, PackIndexEntry> {
        &self.entries
    }

    /// Looks up a pack summary by [`PackId`].
    #[inline]
    #[must_use]
    pub fn get_pack(&self, pack_id: &PackId) -> Option<&PackIndexPack> {
        self.packs.get(pack_id)
    }

    /// Looks up an extent entry by [`ExtentKey`].
    #[inline]
    #[must_use]
    pub fn get_entry(&self, key: &ExtentKey) -> Option<&PackIndexEntry> {
        self.entries.get(key)
    }

    /// Registers a sealed packfile in this index.
    ///
    /// Rejects zero or duplicate `pack_id`, duplicate object keys, invalid
    /// `ObjectRef`, oversized packfiles, mismatched `chunk_count`, or exceeding
    /// `ckpt_types::MAX_PACKS`.
    pub fn add_pack(&mut self, pack: PackIndexPack) -> Result<(), PackfileError> {
        if self.packs.len() >= MAX_PACKS {
            return Err(PackfileError::TooManyPacks(self.packs.len() + 1));
        }
        pack.validate()?;
        if self.packs.contains_key(&pack.pack_id) {
            return Err(PackfileError::DuplicatePackId);
        }
        if self.object_keys.contains(&pack.object_ref.key) {
            return Err(PackfileError::DuplicateObjectKey);
        }
        let pack_id = pack.pack_id;
        self.object_keys.insert(pack.object_ref.key.clone());
        self.pack_spans.insert(pack_id, BTreeMap::new());
        self.packs.insert(pack_id, pack);
        Ok(())
    }

    /// Inserts an extent entry using metadata returned by [`PackfileWriter::append_extent`].
    pub fn add_written_extent(
        &mut self,
        key: ExtentKey,
        written: &WrittenExtent,
    ) -> Result<(), PackfileError> {
        self.insert_entry(key, written.to_index_entry())
    }

    /// Inserts an extent entry after checking pack membership, bounds, chunk range,
    /// key uniqueness, and non-overlapping spans within the packfile.
    pub fn insert_entry(
        &mut self,
        key: ExtentKey,
        entry: PackIndexEntry,
    ) -> Result<(), PackfileError> {
        if self.entries.len() >= MAX_INDEX_ENTRIES {
            return Err(PackfileError::TooManyEntries(self.entries.len() + 1));
        }
        if self.entries.contains_key(&key) {
            return Err(PackfileError::DuplicateExtentKey);
        }
        let pack = self
            .packs
            .get(&entry.pack_id)
            .ok_or(PackfileError::UnknownPackId)?;
        let (start, end) = entry.validate_against(pack)?;

        let spans = self.pack_spans.entry(entry.pack_id).or_default();
        if let Some((_, &prev_end)) = spans.range(..=start).next_back() {
            if prev_end > start {
                return Err(PackfileError::OverlappingExtentSpan);
            }
        }
        if let Some((&next_start, _)) = spans.range(start..).next() {
            if end > next_start {
                return Err(PackfileError::OverlappingExtentSpan);
            }
        }

        spans.insert(start, end);
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Re-validates all invariants of this index.
    pub fn validate(&self) -> Result<(), PackfileError> {
        if self.packs.len() > MAX_PACKS {
            return Err(PackfileError::TooManyPacks(self.packs.len()));
        }
        if self.entries.len() > MAX_INDEX_ENTRIES {
            return Err(PackfileError::TooManyEntries(self.entries.len()));
        }

        let mut seen_keys = BTreeSet::new();
        let mut spans_by_pack: BTreeMap<PackId, Vec<(u64, u64)>> = BTreeMap::new();

        for (id, pack) in &self.packs {
            if *id != pack.pack_id {
                return Err(PackfileError::PackIdMismatch);
            }
            pack.validate()?;
            if !seen_keys.insert(&pack.object_ref.key) {
                return Err(PackfileError::DuplicateObjectKey);
            }
            spans_by_pack.insert(*id, Vec::new());
        }

        for entry in self.entries.values() {
            let pack = self
                .packs
                .get(&entry.pack_id)
                .ok_or(PackfileError::UnknownPackId)?;
            let span = entry.validate_against(pack)?;
            spans_by_pack
                .get_mut(&entry.pack_id)
                .ok_or(PackfileError::UnknownPackId)?
                .push(span);
        }

        for spans in spans_by_pack.values_mut() {
            spans.sort_unstable();
            for pair in spans.windows(2) {
                if pair[0].1 > pair[1].0 {
                    return Err(PackfileError::OverlappingExtentSpan);
                }
            }
        }
        Ok(())
    }

    /// Encodes this index into its canonical deterministic little-endian byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, PackfileError> {
        self.validate()?;

        let tenant_bytes = self.tenant_id.as_bytes();
        let tenant_len =
            u32::try_from(tenant_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        let pack_count =
            u32::try_from(self.packs.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        let entry_count =
            u32::try_from(self.entries.len()).map_err(|_| PackfileError::IntegerOverflow)?;

        let mut out = Vec::new();
        out.extend_from_slice(&PACK_INDEX_MAGIC);
        out.extend_from_slice(&PACK_INDEX_VERSION.to_le_bytes());
        out.extend_from_slice(&tenant_len.to_le_bytes());
        out.extend_from_slice(tenant_bytes);
        out.extend_from_slice(&pack_count.to_le_bytes());

        for pack in self.packs.values() {
            let key_bytes = pack.object_ref.key.as_bytes();
            let key_len =
                u32::try_from(key_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
            out.extend_from_slice(pack.pack_id.as_bytes());
            out.extend_from_slice(&key_len.to_le_bytes());
            out.extend_from_slice(key_bytes);
            out.extend_from_slice(&pack.object_ref.len.to_le_bytes());
            out.extend_from_slice(&pack.object_ref.blake3_256);
            out.extend_from_slice(&pack.stream_len.to_le_bytes());
            out.extend_from_slice(&pack.chunk_count.to_le_bytes());
        }

        out.extend_from_slice(&entry_count.to_le_bytes());
        for (key, entry) in &self.entries {
            let key_bytes = key.as_bytes();
            let key_len =
                u32::try_from(key_bytes.len()).map_err(|_| PackfileError::IntegerOverflow)?;
            out.extend_from_slice(&key_len.to_le_bytes());
            out.extend_from_slice(key_bytes);
            out.extend_from_slice(entry.pack_id.as_bytes());
            out.extend_from_slice(&entry.offset.to_le_bytes());
            out.extend_from_slice(&entry.compressed_len.to_le_bytes());
            out.extend_from_slice(&entry.raw_len.to_le_bytes());
            out.push(entry.compression.as_byte());
            out.extend_from_slice(&entry.chunk_start.to_le_bytes());
            out.extend_from_slice(&entry.chunk_count.to_le_bytes());
            out.extend_from_slice(&entry.blake3_256);
        }

        let digest = *blake3::hash(&out).as_bytes();
        out.extend_from_slice(&PACK_INDEX_FOOTER_MAGIC);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Encodes this index and builds its content-addressed `ckpt_types::ObjectRef`.
    pub fn encode_with_ref(
        &self,
        key: impl Into<String>,
    ) -> Result<(Vec<u8>, ObjectRef), PackfileError> {
        let encoded = self.encode()?;
        let len = u64::try_from(encoded.len()).map_err(|_| PackfileError::IntegerOverflow)?;
        let obj = ObjectRef {
            key: key.into(),
            len,
            blake3_256: *blake3::hash(&encoded).as_bytes(),
        };
        obj.validate()
            .map_err(|_| PackfileError::InvalidObjectRef)?;
        Ok((encoded, obj))
    }

    /// Strictly decodes a [`PackIndex`] and verifies all invariants and `expected_tenant`.
    pub fn decode(bytes: &[u8], expected_tenant: &TenantId) -> Result<Self, PackfileError> {
        if bytes.len() < PACKFILE_FOOTER_LEN {
            return Err(PackfileError::Truncated);
        }

        let footer_offset = bytes.len() - PACKFILE_FOOTER_LEN;
        let body = &bytes[..footer_offset];
        let footer = &bytes[footer_offset..];
        if footer[..8] != PACK_INDEX_FOOTER_MAGIC {
            return Err(PackfileError::InvalidMagic);
        }
        let actual_digest = *blake3::hash(body).as_bytes();
        if !ct_eq(&actual_digest, &footer[8..]) {
            return Err(PackfileError::ChecksumMismatch);
        }

        let mut reader = Reader::new(body);
        let magic = reader.read_array::<8>()?;
        if magic != PACK_INDEX_MAGIC {
            return Err(PackfileError::InvalidMagic);
        }
        let version = reader.read_u32_le()?;
        if version != PACK_INDEX_VERSION {
            return Err(PackfileError::UnsupportedVersion(version));
        }

        let tenant_id_len = reader.read_u32_le()? as usize;
        if tenant_id_len == 0 || tenant_id_len > MAX_TENANT_ID_LEN {
            return Err(PackfileError::InvalidTenantId);
        }
        let tenant_str = core::str::from_utf8(reader.take(tenant_id_len)?)
            .map_err(|_| PackfileError::InvalidUtf8)?;
        let tenant_id = TenantId::new(tenant_str)?;
        if &tenant_id != expected_tenant {
            return Err(PackfileError::TenantMismatch);
        }

        let mut index = Self::new(tenant_id);

        let pack_count = reader.read_u32_le()? as usize;
        if pack_count > MAX_PACKS {
            return Err(PackfileError::TooManyPacks(pack_count));
        }
        let max_possible_packs = reader.remaining() / MIN_INDEX_PACK_WIRE_LEN;
        if pack_count > max_possible_packs {
            return Err(PackfileError::Truncated);
        }

        let mut prev_pack_id: Option<PackId> = None;
        for _ in 0..pack_count {
            let pack_id = PackId::new(reader.read_array::<PACK_ID_LEN>()?)?;
            if let Some(prev) = prev_pack_id {
                if pack_id == prev {
                    return Err(PackfileError::DuplicatePackId);
                }
                if pack_id < prev {
                    return Err(PackfileError::NonCanonicalOrder);
                }
            }
            prev_pack_id = Some(pack_id);

            let key_len = reader.read_u32_le()? as usize;
            if key_len == 0 || key_len > MAX_OBJECT_KEY_LEN {
                return Err(PackfileError::InvalidObjectRef);
            }
            let key_str = core::str::from_utf8(reader.take(key_len)?)
                .map_err(|_| PackfileError::InvalidUtf8)?;
            let len = reader.read_u64_le()?;
            let blake3_256 = reader.read_array::<DIGEST_256_LEN>()?;
            let stream_len = reader.read_u64_le()?;
            let chunk_count = reader.read_u32_le()?;

            index.add_pack(PackIndexPack {
                pack_id,
                object_ref: ObjectRef {
                    key: String::from(key_str),
                    len,
                    blake3_256,
                },
                stream_len,
                chunk_count,
            })?;
        }

        let entry_count = reader.read_u32_le()? as usize;
        if entry_count > MAX_INDEX_ENTRIES {
            return Err(PackfileError::TooManyEntries(entry_count));
        }
        let max_possible_entries = reader.remaining() / MIN_INDEX_ENTRY_WIRE_LEN;
        if entry_count > max_possible_entries {
            return Err(PackfileError::Truncated);
        }

        let mut prev_key: Option<ExtentKey> = None;
        for _ in 0..entry_count {
            let key_len = reader.read_u32_le()? as usize;
            if key_len == 0 || key_len > MAX_EXTENT_KEY_LEN {
                return Err(PackfileError::InvalidExtentKey);
            }
            let key_str = core::str::from_utf8(reader.take(key_len)?)
                .map_err(|_| PackfileError::InvalidUtf8)?;
            let key = ExtentKey::new(key_str)?;
            if let Some(prev) = &prev_key {
                if &key == prev {
                    return Err(PackfileError::DuplicateExtentKey);
                }
                if &key < prev {
                    return Err(PackfileError::NonCanonicalOrder);
                }
            }
            prev_key = Some(key.clone());

            let pack_id = PackId::new(reader.read_array::<PACK_ID_LEN>()?)?;
            let offset = reader.read_u64_le()?;
            let compressed_len = reader.read_u32_le()?;
            let raw_len = reader.read_u32_le()?;
            let compression = CompressionKind::from_byte(reader.read_u8()?)?;
            let chunk_start = reader.read_u32_le()?;
            let chunk_count = reader.read_u32_le()?;
            let blake3_256 = reader.read_array::<DIGEST_256_LEN>()?;

            index.insert_entry(
                key,
                PackIndexEntry {
                    pack_id,
                    offset,
                    compressed_len,
                    raw_len,
                    compression,
                    chunk_start,
                    chunk_count,
                    blake3_256,
                },
            )?;
        }

        if reader.remaining() != 0 {
            return Err(PackfileError::TrailingBytes);
        }
        Ok(index)
    }
}

// ============================================================================
// Internal helpers
// ============================================================================

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

#[inline]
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

/// Zeroizing heap byte buffer (`zeroize` is built without the `alloc` feature).
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    #[inline]
    fn new(buf: Vec<u8>) -> Self {
        Self(buf)
    }

    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    #[inline]
    fn zeroize_and_clear(&mut self) {
        self.0.as_mut_slice().zeroize();
        self.0.clear();
    }

    #[inline]
    fn take(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl core::ops::Deref for ZeroizingBuf {
    type Target = Vec<u8>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for ZeroizingBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PackfileError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(PackfileError::IntegerOverflow)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(PackfileError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, PackfileError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, PackfileError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, PackfileError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], PackfileError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = hex_nibble(bytes[i]);
            let lo = hex_nibble(bytes[i + 1]);
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char: {b}"),
        }
    }

    fn sample_dek(seed: u8) -> [u8; PACKFILE_DEK_LEN] {
        let mut dek = [0u8; PACKFILE_DEK_LEN];
        for (i, b) in dek.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(7).wrapping_add(1));
        }
        dek
    }

    fn sample_pack_id(seed: u8) -> PackId {
        let mut id = [0u8; PACK_ID_LEN];
        for (i, b) in id.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_add(1);
        }
        PackId::new(id).expect("nonzero pack id")
    }

    fn incompressible_data(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xff) as u8);
        }
        out
    }

    // ------------------------------------------------------------------------
    // RFC 5869 HKDF-SHA256 test vectors (Cases 1, 2, 3)
    // ------------------------------------------------------------------------

    #[test]
    fn hkdf_sha256_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex_decode("000102030405060708090a0b0c");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9");
        let expected_prk =
            hex_decode("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let expected_okm = hex_decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(&prk[..], expected_prk.as_slice());

        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm).expect("expand");
        assert_eq!(&okm[..], expected_okm.as_slice());
    }

    #[test]
    fn hkdf_sha256_rfc5869_case_2_long_inputs() {
        let ikm: Vec<u8> = (0x00u8..0x50).collect();
        let salt: Vec<u8> = (0x60u8..0xb0).collect();
        let info: Vec<u8> = (0xb0u8..=0xff).collect();
        let expected_prk =
            hex_decode("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244");
        let expected_okm = hex_decode(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87",
        );

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(&prk[..], expected_prk.as_slice());

        let mut okm = [0u8; 82];
        hkdf_expand(&prk, &info, &mut okm).expect("expand");
        assert_eq!(&okm[..], expected_okm.as_slice());
    }

    #[test]
    fn hkdf_sha256_rfc5869_case_3_empty_salt_info() {
        let ikm = [0x0bu8; 22];
        let expected_prk =
            hex_decode("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
        let expected_okm = hex_decode(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        );

        let prk = hkdf_extract(&[], &ikm);
        assert_eq!(&prk[..], expected_prk.as_slice());

        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &[], &mut okm).expect("expand");
        assert_eq!(&okm[..], expected_okm.as_slice());

        let mut empty = [];
        assert_eq!(hkdf_expand(&prk, &[], &mut empty), Ok(()));
        let mut too_long = vec![0u8; HKDF_SHA256_MAX_LEN + 1];
        assert_eq!(
            hkdf_expand(&prk, &[], &mut too_long),
            Err(PackfileError::HkdfLengthTooLarge)
        );
    }

    #[test]
    fn derive_pack_key_domain_separation_and_validation() {
        let dek_a = sample_dek(1);
        let dek_b = sample_dek(2);
        let tenant_a = TenantId::new("tenant-a").unwrap();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let pack_1 = sample_pack_id(1);
        let pack_2 = sample_pack_id(2);

        let k_a1 = derive_pack_key(&dek_a, &tenant_a, &pack_1).unwrap();
        let k_a1_dup = derive_pack_key(&dek_a, &tenant_a, &pack_1).unwrap();
        let k_a2 = derive_pack_key(&dek_a, &tenant_a, &pack_2).unwrap();
        let k_b1 = derive_pack_key(&dek_a, &tenant_b, &pack_1).unwrap();
        let k_dek_b = derive_pack_key(&dek_b, &tenant_a, &pack_1).unwrap();

        assert_eq!(k_a1.as_bytes(), k_a1_dup.as_bytes());
        assert_ne!(k_a1.as_bytes(), k_a2.as_bytes());
        assert_ne!(k_a1.as_bytes(), k_b1.as_bytes());
        assert_ne!(k_a1.as_bytes(), k_dek_b.as_bytes());

        assert_eq!(format!("{k_a1:?}"), "PackKey(\"[REDACTED]\")");
        assert_eq!(
            derive_pack_key(&[0u8; PACKFILE_DEK_LEN], &tenant_a, &pack_1).unwrap_err(),
            PackfileError::DegenerateKey
        );
        assert_eq!(
            derive_pack_key(&dek_a, &tenant_a, &PackId([0u8; PACK_ID_LEN])).unwrap_err(),
            PackfileError::InvalidPackId
        );
    }

    // ------------------------------------------------------------------------
    // NIST SP 800-38D AES-256-GCM test vectors (Cases 13-16 + AAD-only)
    // ------------------------------------------------------------------------

    #[test]
    fn aes256_gcm_nist_sp800_38d_vectors() {
        // Test Case 13: zero key, zero IV, empty plaintext, empty AAD
        let gcm0 = Aes256Gcm::new(&[0u8; 32]);
        let iv0 = [0u8; 12];
        let sealed13 = gcm0.seal(&iv0, &[], &[]).unwrap();
        assert_eq!(sealed13, hex_decode("530f8afbc74536b9a963b4f1c4cb738b"));
        assert_eq!(gcm0.open(&iv0, &[], &sealed13).unwrap(), Vec::<u8>::new());

        // Test Case 14: zero key, zero IV, 16 zero plaintext bytes, empty AAD
        let pt14 = [0u8; 16];
        let sealed14 = gcm0.seal(&iv0, &[], &pt14).unwrap();
        assert_eq!(
            &sealed14[..16],
            hex_decode("cea7403d4d606b6e074ec5d3baf39d18").as_slice()
        );
        assert_eq!(
            &sealed14[16..],
            hex_decode("d0d1c8a799996bf0265b98b5d48ab919").as_slice()
        );
        assert_eq!(gcm0.open(&iv0, &[], &sealed14).unwrap(), pt14);

        // Test Case 15: 64-byte plaintext, empty AAD
        let k15: [u8; 32] =
            hex_decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let iv15: [u8; 12] = hex_decode("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt15 = hex_decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b391aafd255",
        );
        let gcm15 = Aes256Gcm::new(&k15);
        let sealed15 = gcm15.seal(&iv15, &[], &pt15).unwrap();
        assert_eq!(
            &sealed15[..64],
            hex_decode(
                "522dc1f099567d07f47f37a32a84427d\
                 643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838\
                 c5f61e6393ba7a0abcc9f662898015ad"
            )
            .as_slice()
        );
        assert_eq!(
            &sealed15[64..],
            hex_decode("b094dac5d93471bdec1a502270e3cc6c").as_slice()
        );
        assert_eq!(gcm15.open(&iv15, &[], &sealed15).unwrap(), pt15);

        // Test Case 16: non-block-aligned 60-byte plaintext + 20-byte AAD
        let pt16 = hex_decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
        );
        let aad16 = hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let sealed16 = gcm15.seal(&iv15, &aad16, &pt16).unwrap();
        assert_eq!(
            &sealed16[..60],
            hex_decode(
                "522dc1f099567d07f47f37a32a84427d\
                 643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838\
                 c5f61e6393ba7a0abcc9f662"
            )
            .as_slice()
        );
        assert_eq!(
            &sealed16[60..],
            hex_decode("76fc6ece0f4e1768cddf8853bb2d551b").as_slice()
        );
        assert_eq!(gcm15.open(&iv15, &aad16, &sealed16).unwrap(), pt16);

        // Empty plaintext + non-empty AAD
        let sealed_aad_only = gcm15.seal(&iv15, &aad16, &[]).unwrap();
        assert_eq!(
            sealed_aad_only,
            hex_decode("9f6be07603c0b0bd1272854063e9c9ba")
        );
        assert_eq!(
            gcm15.open(&iv15, &aad16, &sealed_aad_only).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn aes256_gcm_rejects_tamper_aad_nonce_tag_and_zeroizes() {
        let key = sample_dek(9);
        let nonce = chunk_nonce(7);
        let aad = b"tenant-a|pack-1|7";
        let plaintext = b"confidential agent snapshot extent bytes";
        let gcm = Aes256Gcm::new(&key);
        let mut buf = plaintext.to_vec();
        let tag = gcm
            .encrypt_in_place_detached(&nonce, aad, &mut buf)
            .unwrap();

        // Tampered ciphertext zeroizes output buffer.
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x01;
        assert_eq!(
            gcm.decrypt_in_place_detached(&nonce, aad, &mut bad_ct, &tag),
            Err(PackfileError::AuthFailed)
        );
        assert!(bad_ct.iter().all(|&b| b == 0));

        // Wrong tag zeroizes output buffer.
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        let mut ct_copy = buf.clone();
        assert_eq!(
            gcm.decrypt_in_place_detached(&nonce, aad, &mut ct_copy, &bad_tag),
            Err(PackfileError::AuthFailed)
        );
        assert!(ct_copy.iter().all(|&b| b == 0));

        // Wrong AAD zeroizes output buffer.
        let mut ct_copy = buf.clone();
        assert_eq!(
            gcm.decrypt_in_place_detached(&nonce, b"tenant-b|pack-1|7", &mut ct_copy, &tag),
            Err(PackfileError::AuthFailed)
        );
        assert!(ct_copy.iter().all(|&b| b == 0));

        // Wrong nonce zeroizes output buffer.
        let mut ct_copy = buf.clone();
        assert_eq!(
            gcm.decrypt_in_place_detached(&chunk_nonce(8), aad, &mut ct_copy, &tag),
            Err(PackfileError::AuthFailed)
        );
        assert!(ct_copy.iter().all(|&b| b == 0));

        // Short ciphertext rejected.
        assert_eq!(
            gcm.open(&nonce, aad, &[0u8; GCM_TAG_LEN - 1]),
            Err(PackfileError::InvalidCiphertextLength)
        );
    }

    // ------------------------------------------------------------------------
    // Packfile writer / reader & security properties
    // ------------------------------------------------------------------------

    #[test]
    fn packfile_round_trip_compressible_incompressible_empty_and_multichunk() {
        let tenant = TenantId::new("tenant-alpha").unwrap();
        let pack_id = sample_pack_id(0x10);
        let dek = sample_dek(0x22);

        let compressible = vec![b'A'; 100_000];
        let incompressible = incompressible_data(80_000, 0xdead_beef_cafe_babe);
        let empty: Vec<u8> = Vec::new();
        let tail = b"final small extent".to_vec();

        let mut writer = PackfileWriter::new(tenant.clone(), pack_id, &dek).unwrap();
        let e0 = writer.append_extent(&compressible).unwrap();
        assert_eq!(e0.compression, CompressionKind::Lz4);
        assert!(e0.compressed_len < e0.raw_len);

        let e1 = writer.append_extent(&incompressible).unwrap();
        assert_eq!(e1.compression, CompressionKind::None);
        assert_eq!(e1.compressed_len, e1.raw_len);
        assert!(e1.chunk_count >= 2, "must span multiple 64 KiB chunks");

        let e2 = writer.append_extent(&empty).unwrap();
        assert_eq!(e2.raw_len, 0);
        assert_eq!(e2.compressed_len, 0);

        let e3 = writer.append_extent(&tail).unwrap();
        let sealed = writer.finish().unwrap();
        assert!(sealed.bytes.len() <= PACKFILE_MAX_BYTES);
        assert!(sealed.chunk_count >= 2);
        assert_eq!(sealed.extent_count, 4);

        let obj_ref = sealed.object_ref("tenant-alpha/pack/0001").unwrap();
        let reader = PackfileReader::open_verified(&sealed.bytes, &tenant, &dek, &obj_ref).unwrap();
        assert_eq!(reader.tenant_id(), &tenant);
        assert_eq!(reader.pack_id(), pack_id);
        assert_eq!(reader.chunk_count(), sealed.chunk_count);
        reader.verify_all_chunks().unwrap();

        assert_eq!(
            reader.read_extent(&e0.to_index_entry()).unwrap(),
            compressible
        );
        assert_eq!(
            reader.read_extent(&e1.to_index_entry()).unwrap(),
            incompressible
        );
        assert_eq!(reader.read_extent(&e2.to_index_entry()).unwrap(), empty);
        assert_eq!(reader.read_extent(&e3.to_index_entry()).unwrap(), tail);
        assert_eq!(
            reader.read_all_extents().unwrap(),
            vec![compressible, incompressible, empty, tail]
        );
    }

    #[test]
    fn packfile_empty_round_trip() {
        let tenant = TenantId::new("tenant-empty").unwrap();
        let pack_id = sample_pack_id(0x40);
        let dek = sample_dek(0x55);

        let writer = PackfileWriter::new(tenant.clone(), pack_id, &dek).unwrap();
        let sealed = writer.finish().unwrap();
        assert_eq!(sealed.chunk_count, 0);
        assert_eq!(sealed.stream_len, 0);
        assert_eq!(sealed.extent_count, 0);

        let reader = PackfileReader::open(&sealed.bytes, &tenant, &dek).unwrap();
        reader.verify_all_chunks().unwrap();
        assert!(reader.read_all_extents().unwrap().is_empty());
    }

    #[test]
    fn packfile_enforces_16mib_bound_without_mutating_writer() {
        let tenant = TenantId::new("tenant-big").unwrap();
        let pack_id = sample_pack_id(0x70);
        let dek = sample_dek(0x88);

        let mut writer = PackfileWriter::new(tenant.clone(), pack_id, &dek).unwrap();
        // Fill close to 16 MiB with incompressible 1 MiB chunks.
        let one_mib = incompressible_data(1024 * 1024, 0x1234_5678_9abc_def0);
        let mut count = 0usize;
        loop {
            match writer.append_extent_with_compression(&one_mib, false) {
                Ok(_) => count += 1,
                Err(PackfileError::PackfileFull) => break,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(count, 15);
        assert_eq!(writer.extent_count(), 15);
        let stream_before = writer.stream_len();

        // Attempting to append an oversized extent fails atomically.
        assert_eq!(
            writer.append_extent_with_compression(&one_mib, false),
            Err(PackfileError::PackfileFull)
        );
        assert_eq!(writer.stream_len(), stream_before);
        assert_eq!(writer.extent_count(), 15);

        // Writer can still cleanly finish within PACKFILE_MAX_BYTES.
        let sealed = writer.finish().unwrap();
        assert!(sealed.bytes.len() <= PACKFILE_MAX_BYTES);
        assert_eq!(sealed.extent_count, 15);
    }

    #[test]
    fn packfile_rejects_cross_tenant_wrong_key_reorder_truncation_trailing_and_tamper() {
        let tenant_a = TenantId::new("tenant-a").unwrap();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let pack_id = sample_pack_id(0x30);
        let dek_a = sample_dek(0x31);
        let dek_b = sample_dek(0x32);

        let mut writer = PackfileWriter::new(tenant_a.clone(), pack_id, &dek_a).unwrap();
        let e0 = writer
            .append_extent(&incompressible_data(PACKFILE_CHUNK_SIZE + 512, 99))
            .unwrap();
        let sealed = writer.finish().unwrap();
        assert_eq!(sealed.chunk_count, 2);

        // Cross-tenant read rejected.
        assert_eq!(
            PackfileReader::open(&sealed.bytes, &tenant_b, &dek_a).unwrap_err(),
            PackfileError::TenantMismatch
        );

        // Wrong tenant DEK fails GCM auth.
        let wrong_key_reader = PackfileReader::open(&sealed.bytes, &tenant_a, &dek_b).unwrap();
        assert_eq!(
            wrong_key_reader.verify_all_chunks(),
            Err(PackfileError::AuthFailed)
        );

        // Truncation at footer boundary.
        assert_eq!(
            PackfileReader::open(&sealed.bytes[..sealed.bytes.len() - 1], &tenant_a, &dek_a)
                .unwrap_err(),
            PackfileError::InvalidMagic
        );
        assert_eq!(
            PackfileReader::open(&sealed.bytes[..10], &tenant_a, &dek_a).unwrap_err(),
            PackfileError::Truncated
        );

        // Trailing garbage rejected.
        let mut trailing = sealed.bytes.clone();
        trailing.push(0x42);
        assert_eq!(
            PackfileReader::open(&trailing, &tenant_a, &dek_a).unwrap_err(),
            PackfileError::InvalidMagic
        );

        // Bad ObjectRef digest rejected.
        let mut bad_ref = sealed.object_ref("p").unwrap();
        bad_ref.blake3_256[0] ^= 1;
        assert_eq!(
            PackfileReader::open_verified(&sealed.bytes, &tenant_a, &dek_a, &bad_ref).unwrap_err(),
            PackfileError::ChecksumMismatch
        );

        // Swapped chunk payloads (with recomputed footer BLAKE3 so GCM catches it!).
        let hdr_len = packfile_header_len(tenant_a.as_bytes().len());
        let c0_end = hdr_len + PACKFILE_CHUNK_OVERHEAD + PACKFILE_CHUNK_SIZE;
        let mut swapped = sealed.bytes.clone();
        let footer_off = swapped.len() - PACKFILE_FOOTER_LEN;
        let c1_len = footer_off - c0_end - PACKFILE_CHUNK_OVERHEAD;
        // Swap first bytes of chunk 0 ciphertext and chunk 1 ciphertext.
        let c0_ct = hdr_len + 8;
        let c1_ct = c0_end + 8;
        assert!(c1_len > 0);
        swapped.swap(c0_ct, c1_ct);
        let new_digest = *blake3::hash(&swapped[..footer_off]).as_bytes();
        swapped[footer_off + 8..].copy_from_slice(&new_digest);
        let swapped_reader = PackfileReader::open(&swapped, &tenant_a, &dek_a).unwrap();
        assert_eq!(
            swapped_reader.verify_all_chunks(),
            Err(PackfileError::AuthFailed)
        );

        // Chunk order index tampered (with recomputed footer BLAKE3).
        let mut bad_idx = sealed.bytes.clone();
        bad_idx[hdr_len..hdr_len + 4].copy_from_slice(&1u32.to_le_bytes());
        let new_digest = *blake3::hash(&bad_idx[..footer_off]).as_bytes();
        bad_idx[footer_off + 8..].copy_from_slice(&new_digest);
        assert_eq!(
            PackfileReader::open(&bad_idx, &tenant_a, &dek_a).unwrap_err(),
            PackfileError::ChunkOrderMismatch {
                expected: 0,
                found: 1
            }
        );

        // Tampered header tenant_id with recomputed footer BLAKE3 still fails GCM auth via AAD/HKDF.
        let mut wrong_hdr = sealed.bytes.clone();
        let tid_pos = 8 + 4 + 4;
        wrong_hdr[tid_pos + 7] = b'b';
        let new_digest = *blake3::hash(&wrong_hdr[..footer_off]).as_bytes();
        wrong_hdr[footer_off + 8..].copy_from_slice(&new_digest);
        let cross_reader = PackfileReader::open(&wrong_hdr, &tenant_b, &dek_a).unwrap();
        assert_eq!(
            cross_reader.verify_all_chunks(),
            Err(PackfileError::AuthFailed)
        );

        // Wrong pack_id in entry rejected.
        let valid_reader = PackfileReader::open(&sealed.bytes, &tenant_a, &dek_a).unwrap();
        let mut bad_entry = e0.to_index_entry();
        bad_entry.pack_id = sample_pack_id(0x31);
        assert_eq!(
            valid_reader.read_extent(&bad_entry),
            Err(PackfileError::PackIdMismatch)
        );

        // Wrong extent blake3 digest rejected.
        let mut bad_digest_entry = e0.to_index_entry();
        bad_digest_entry.blake3_256[0] ^= 0xff;
        assert_eq!(
            valid_reader.read_extent(&bad_digest_entry),
            Err(PackfileError::ExtentChecksumMismatch)
        );

        // Wrong chunk_start / chunk_count rejected.
        let mut bad_range = e0.to_index_entry();
        bad_range.chunk_count = 1;
        assert_eq!(
            valid_reader.read_extent(&bad_range),
            Err(PackfileError::ExtentOutOfBounds)
        );
    }

    #[test]
    fn decompress_extent_bounded_rejects_oversized_or_corrupt_lz4() {
        let original = vec![b'Z'; 4096];
        let mut comp = vec![0u8; lz4_flex::block::get_maximum_output_size(original.len())];
        let comp_len = lz4_flex::block::compress_into(&original, &mut comp).unwrap();
        comp.truncate(comp_len);

        // Smaller buffer cap rejects LZ4 expansion bomb.
        assert_eq!(
            decompress_extent_bounded(CompressionKind::Lz4, &comp, 1024),
            Err(PackfileError::CompressionFailed)
        );
        // Larger declared raw_len catches length mismatch.
        assert_eq!(
            decompress_extent_bounded(CompressionKind::Lz4, &comp, 8192),
            Err(PackfileError::DecompressedLengthMismatch {
                expected: 8192,
                found: 4096
            })
        );
        // Exceeding PACKFILE_MAX_EXTENT_BYTES rejected before allocating.
        assert_eq!(
            decompress_extent_bounded(CompressionKind::Lz4, &comp, PACKFILE_MAX_EXTENT_BYTES + 1),
            Err(PackfileError::ExtentTooLarge)
        );
    }

    // ------------------------------------------------------------------------
    // PackIndex & PackIdRegistry
    // ------------------------------------------------------------------------

    #[test]
    fn pack_id_registry_rejects_zero_and_duplicates() {
        let mut reg = PackIdRegistry::new();
        let p1 = sample_pack_id(1);
        assert!(reg.is_empty());
        assert_eq!(
            reg.claim(PackId([0u8; PACK_ID_LEN])),
            Err(PackfileError::InvalidPackId)
        );
        reg.claim(p1).unwrap();
        assert!(reg.contains(&p1));
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.claim(p1), Err(PackfileError::DuplicatePackId));
    }

    #[test]
    fn pack_index_round_trip_and_validation() {
        let tenant = TenantId::new("tenant-idx").unwrap();
        let other_tenant = TenantId::new("tenant-other").unwrap();
        let dek = sample_dek(0x44);

        let p1_id = sample_pack_id(1);
        let p2_id = sample_pack_id(2);

        let mut w1 = PackfileWriter::new(tenant.clone(), p1_id, &dek).unwrap();
        let e1 = w1.append_extent(&vec![b'x'; 8192]).unwrap();
        let e2 = w1.append_extent(&incompressible_data(1024, 7)).unwrap();
        let s1 = w1.finish().unwrap();

        let mut w2 = PackfileWriter::new(tenant.clone(), p2_id, &dek).unwrap();
        let e3 = w2.append_extent(b"second pack extent").unwrap();
        let s2 = w2.finish().unwrap();

        let mut idx = PackIndex::new(tenant.clone());
        idx.add_pack(s1.index_pack("tenant-idx/pack/1").unwrap())
            .unwrap();
        idx.add_pack(s2.index_pack("tenant-idx/pack/2").unwrap())
            .unwrap();

        let k1 = ExtentKey::new("lineage/1/obj/1/blk/0").unwrap();
        let k2 = ExtentKey::new("lineage/1/obj/1/blk/1").unwrap();
        let k3 = ExtentKey::new("lineage/2/obj/5/blk/0").unwrap();
        idx.add_written_extent(k1.clone(), &e1).unwrap();
        idx.add_written_extent(k2.clone(), &e2).unwrap();
        idx.add_written_extent(k3.clone(), &e3).unwrap();

        // Duplicate pack ID rejected.
        assert_eq!(
            idx.add_pack(s1.index_pack("tenant-idx/pack/1b").unwrap()),
            Err(PackfileError::DuplicatePackId)
        );
        // Duplicate object key rejected.
        let mut dup_key_pack = s1.index_pack("tenant-idx/pack/1").unwrap();
        dup_key_pack.pack_id = sample_pack_id(9);
        assert_eq!(
            idx.add_pack(dup_key_pack),
            Err(PackfileError::DuplicateObjectKey)
        );
        // Duplicate extent key rejected.
        assert_eq!(
            idx.add_written_extent(k1.clone(), &e2),
            Err(PackfileError::DuplicateExtentKey)
        );
        // Overlapping span rejected.
        let mut overlap = e2.to_index_entry();
        overlap.offset = e1.offset + 1;
        let (cs, cc) = compute_chunk_range(
            overlap.offset,
            EXTENT_HEADER_LEN + overlap.compressed_len as usize,
        )
        .unwrap();
        overlap.chunk_start = cs;
        overlap.chunk_count = cc;
        assert_eq!(
            idx.insert_entry(ExtentKey::new("overlap").unwrap(), overlap),
            Err(PackfileError::OverlappingExtentSpan)
        );
        // Unknown pack ID rejected.
        let mut unknown = e3.to_index_entry();
        unknown.pack_id = sample_pack_id(99);
        assert_eq!(
            idx.insert_entry(ExtentKey::new("unknown").unwrap(), unknown),
            Err(PackfileError::UnknownPackId)
        );

        let (encoded, idx_ref) = idx.encode_with_ref("tenant-idx/idx/0001").unwrap();
        assert_eq!(idx_ref.len, encoded.len() as u64);
        assert_eq!(idx_ref.blake3_256, *blake3::hash(&encoded).as_bytes());

        let decoded = PackIndex::decode(&encoded, &tenant).unwrap();
        assert_eq!(decoded, idx);

        // Cross-tenant index decode rejected.
        assert_eq!(
            PackIndex::decode(&encoded, &other_tenant).unwrap_err(),
            PackfileError::TenantMismatch
        );

        // Checksum tamper rejected.
        let mut tampered = encoded.clone();
        tampered[20] ^= 1;
        assert_eq!(
            PackIndex::decode(&tampered, &tenant).unwrap_err(),
            PackfileError::ChecksumMismatch
        );

        // Truncation rejected.
        assert_eq!(
            PackIndex::decode(&encoded[..encoded.len() - 1], &tenant).unwrap_err(),
            PackfileError::InvalidMagic
        );

        // Trailing byte rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            PackIndex::decode(&trailing, &tenant).unwrap_err(),
            PackfileError::InvalidMagic
        );

        // End-to-end lookup and read through decoded index.
        let r1 = PackfileReader::open(&s1.bytes, &tenant, &dek).unwrap();
        let r2 = PackfileReader::open(&s2.bytes, &tenant, &dek).unwrap();
        assert_eq!(
            r1.read_extent(decoded.get_entry(&k1).unwrap()).unwrap(),
            vec![b'x'; 8192]
        );
        assert_eq!(
            r2.read_extent(decoded.get_entry(&k3).unwrap()).unwrap(),
            b"second pack extent"
        );
    }

    #[test]
    fn packfile_error_display_and_validation_helpers() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PackfileWriter>();
        assert_send_sync::<PackfileReader<'_>>();
        assert_send_sync::<PackIndex>();
        assert_send_sync::<Aes256Gcm>();
        assert_send_sync::<PackKey>();
        assert_send_sync::<PackIdRegistry>();

        assert_eq!(TenantId::new(""), Err(PackfileError::InvalidTenantId));
        assert_eq!(TenantId::new("a\0b"), Err(PackfileError::InvalidTenantId));
        assert_eq!(
            TenantId::new("a".repeat(MAX_TENANT_ID_LEN + 1)),
            Err(PackfileError::InvalidTenantId)
        );
        assert_eq!(ExtentKey::new(""), Err(PackfileError::InvalidExtentKey));
        assert_eq!(ExtentKey::new("k\0v"), Err(PackfileError::InvalidExtentKey));
        assert_eq!(
            ExtentKey::new("k".repeat(MAX_EXTENT_KEY_LEN + 1)),
            Err(PackfileError::InvalidExtentKey)
        );
        assert_eq!(
            CompressionKind::from_byte(2),
            Err(PackfileError::InvalidCompression(2))
        );
        assert_eq!(
            PackId::new([0u8; PACK_ID_LEN]),
            Err(PackfileError::InvalidPackId)
        );
        assert_eq!(
            format!("{:?}", Aes256Gcm::new(&[1u8; 32])),
            "Aes256Gcm { cipher: \"[REDACTED]\", h: \"[REDACTED]\" }"
        );
        assert!(!PackfileError::AuthFailed.to_string().is_empty());
        assert!(!PackfileError::PackfileFull.to_string().is_empty());
    }
}
