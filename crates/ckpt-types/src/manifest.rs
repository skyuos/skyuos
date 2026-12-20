//! Canonical checkpoint manifest types and deterministic binary codec.
//!
//! Defines [`CheckpointManifest`], [`ObjectRef`], [`ManifestId`], and
//! [`ManifestError`] matching `docs/skyuos-design.md` §6.5.
//!
//! # Canonical wire format
//!
//! All multi-byte integers are encoded little-endian with no padding:
//! 1. `magic`: 8 bytes (`SKYUMAN1`)
//! 2. `version`: `u32` (`1`)
//! 3. `lineage_id`: `[u8; 16]`
//! 4. `seq`: `u64` (`0` only when `base` is `None`; `>= 1` when `base` is `Some`; mid-lineage full sends may use `base = None` with `seq >= 1`)
//! 5. `writer_epoch`: `u64`
//! 6. `sender_txg`: `u64`
//! 7. `root_phys_blake3`: `[u8; 16]`
//! 8. `root_logical_blake3`: `[u8; 16]`
//! 9. `base`: `0u8` for `None`, or `1u8` followed by `[u8; 32]` for `Some(id)`
//! 10. `index`: [`ObjectRef`] (`key_len: u32`, `key: [u8; key_len]`, `len: u64`, `blake3_256: [u8; 32]`)
//! 11. `pack_count`: `u32` (`<= MAX_PACKS`)
//! 12. `packs`: `pack_count` repetitions of [`ObjectRef`]

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Magic header identifying a canonical SkyuOS checkpoint manifest (version 1).
pub const MANIFEST_MAGIC: [u8; 8] = *b"SKYUMAN1";

/// Current canonical checkpoint manifest format version.
pub const MANIFEST_VERSION: u32 = 1;

/// Byte length of a lineage identifier.
pub const LINEAGE_ID_LEN: usize = 16;

/// Byte length of a truncated 128-bit BLAKE3 digest.
pub const DIGEST_128_LEN: usize = 16;

/// Byte length of a full 256-bit BLAKE3 digest.
pub const DIGEST_256_LEN: usize = 32;

/// Maximum allowed UTF-8 byte length of an object key in [`ObjectRef`].
pub const MAX_OBJECT_KEY_LEN: usize = 1024;

/// Maximum allowed number of packfile entries in [`CheckpointManifest::packs`].
pub const MAX_PACKS: usize = 4096;

/// Tag byte for `Option::None` in the canonical encoding of `base`.
const BASE_TAG_NONE: u8 = 0;

/// Tag byte for `Option::Some` in the canonical encoding of `base`.
const BASE_TAG_SOME: u8 = 1;

/// Minimum encoded byte length of an [`ObjectRef`] (4-byte len + 1-byte key + 8-byte len + 32-byte digest).
const MIN_OBJECT_REF_WIRE_LEN: usize = 4 + 1 + 8 + DIGEST_256_LEN;

/// Fixed header byte length before the `base` tag.
const FIXED_PREFIX_LEN: usize =
    MANIFEST_MAGIC.len() + 4 + LINEAGE_ID_LEN + 8 + 8 + 8 + DIGEST_128_LEN + DIGEST_128_LEN;

/// Content-addressed identifier for a [`CheckpointManifest`]:
/// `BLAKE3-256` of its canonical binary encoding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ManifestId(pub [u8; DIGEST_256_LEN]);

impl ManifestId {
    /// Returns the raw 32-byte digest.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_256_LEN] {
        &self.0
    }

    /// Wraps a raw 32-byte digest as a `ManifestId`.
    #[inline]
    pub const fn from_bytes(bytes: [u8; DIGEST_256_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<[u8; DIGEST_256_LEN]> for ManifestId {
    #[inline]
    fn from(bytes: [u8; DIGEST_256_LEN]) -> Self {
        Self(bytes)
    }
}

/// Content-addressed reference to an immutable object stored in the object store.
///
/// The digest covers the stored ciphertext bytes (`docs/skyuos-design.md` §6.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObjectRef {
    /// Object store key (non-empty UTF-8, at most [`MAX_OBJECT_KEY_LEN`] bytes, no NUL bytes).
    pub key: String,
    /// Stored object byte length.
    pub len: u64,
    /// Full `BLAKE3-256` digest of the stored ciphertext.
    pub blake3_256: [u8; DIGEST_256_LEN],
}

impl ObjectRef {
    /// Validates that `key` is non-empty, within [`MAX_OBJECT_KEY_LEN`], and free of NUL bytes.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.key.is_empty()
            || self.key.len() > MAX_OBJECT_KEY_LEN
            || self.key.as_bytes().contains(&0)
        {
            return Err(ManifestError::InvalidKey);
        }
        Ok(())
    }

    fn encoded_len(&self) -> Result<usize, ManifestError> {
        4usize
            .checked_add(self.key.len())
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(DIGEST_256_LEN))
            .ok_or(ManifestError::IntegerOverflow)
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ManifestError> {
        self.validate()?;
        let key_len = u32::try_from(self.key.len()).map_err(|_| ManifestError::IntegerOverflow)?;
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.blake3_256);
        Ok(())
    }

    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, ManifestError> {
        let key_len_raw = reader.read_u32_le()?;
        let key_len = usize::try_from(key_len_raw).map_err(|_| ManifestError::IntegerOverflow)?;
        if key_len == 0 || key_len > MAX_OBJECT_KEY_LEN {
            return Err(ManifestError::InvalidKey);
        }
        let key_bytes = reader.take(key_len)?;
        let key_str = core::str::from_utf8(key_bytes).map_err(|_| ManifestError::InvalidUtf8)?;
        let len = reader.read_u64_le()?;
        let blake3_256 = reader.read_array::<DIGEST_256_LEN>()?;
        let obj = Self {
            key: String::from(key_str),
            len,
            blake3_256,
        };
        obj.validate()?;
        Ok(obj)
    }
}

/// Immutable checkpoint manifest describing a published snapshot and every object it needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointManifest {
    /// Single-writer lineage identifier.
    pub lineage_id: [u8; LINEAGE_ID_LEN],
    /// Monotonic sequence number: `base.seq + 1` when `base` is `Some`, `0` only when `base` is `None`.
    pub seq: u64,
    /// Fencing writer epoch returned by `AcquireWriter` or `Fork`.
    pub writer_epoch: u64,
    /// Sender-local TXG; informational only and never used as a base for another pool.
    pub sender_txg: u64,
    /// Sender's physical root digest (`BLAKE3-128`).
    pub root_phys_blake3: [u8; DIGEST_128_LEN],
    /// Placement-independent logical dataset digest (`BLAKE3-128`).
    pub root_logical_blake3: [u8; DIGEST_128_LEN],
    /// Parent manifest identifier, or `None` for a full send.
    pub base: Option<ManifestId>,
    /// Immutable index object mapping stream records to packfile extents.
    pub index: ObjectRef,
    /// Every packfile referenced by the stream.
    pub packs: Vec<ObjectRef>,
}

impl CheckpointManifest {
    /// Encodes this manifest into its canonical deterministic little-endian byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        validate_seq(self.seq, self.base)?;
        if self.packs.len() > MAX_PACKS {
            return Err(ManifestError::TooManyPacks(self.packs.len()));
        }
        self.index.validate()?;
        let mut total_len = FIXED_PREFIX_LEN
            .checked_add(
                1 + if self.base.is_some() {
                    DIGEST_256_LEN
                } else {
                    0
                },
            )
            .and_then(|n| n.checked_add(4))
            .ok_or(ManifestError::IntegerOverflow)?;
        total_len = total_len
            .checked_add(self.index.encoded_len()?)
            .ok_or(ManifestError::IntegerOverflow)?;
        for pack in &self.packs {
            pack.validate()?;
            total_len = total_len
                .checked_add(pack.encoded_len()?)
                .ok_or(ManifestError::IntegerOverflow)?;
        }

        let pack_count =
            u32::try_from(self.packs.len()).map_err(|_| ManifestError::IntegerOverflow)?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&MANIFEST_MAGIC);
        out.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        out.extend_from_slice(&self.lineage_id);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.writer_epoch.to_le_bytes());
        out.extend_from_slice(&self.sender_txg.to_le_bytes());
        out.extend_from_slice(&self.root_phys_blake3);
        out.extend_from_slice(&self.root_logical_blake3);
        match self.base {
            None => out.push(BASE_TAG_NONE),
            Some(id) => {
                out.push(BASE_TAG_SOME);
                out.extend_from_slice(id.as_bytes());
            }
        }
        self.index.encode_into(&mut out)?;
        out.extend_from_slice(&pack_count.to_le_bytes());
        for pack in &self.packs {
            pack.encode_into(&mut out)?;
        }
        Ok(out)
    }

    /// Strictly decodes a canonical little-endian checkpoint manifest from `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut reader = Reader::new(bytes);

        let magic = reader.read_array::<8>()?;
        if magic != MANIFEST_MAGIC {
            return Err(ManifestError::InvalidMagic);
        }
        let version = reader.read_u32_le()?;
        if version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(version));
        }

        let lineage_id = reader.read_array::<LINEAGE_ID_LEN>()?;
        let seq = reader.read_u64_le()?;
        let writer_epoch = reader.read_u64_le()?;
        let sender_txg = reader.read_u64_le()?;
        let root_phys_blake3 = reader.read_array::<DIGEST_128_LEN>()?;
        let root_logical_blake3 = reader.read_array::<DIGEST_128_LEN>()?;

        let base = match reader.read_u8()? {
            BASE_TAG_NONE => None,
            BASE_TAG_SOME => Some(ManifestId::from_bytes(
                reader.read_array::<DIGEST_256_LEN>()?,
            )),
            other => return Err(ManifestError::InvalidTag(other)),
        };
        validate_seq(seq, base)?;

        let index = ObjectRef::decode_from(&mut reader)?;

        let pack_count_raw = reader.read_u32_le()?;
        let pack_count =
            usize::try_from(pack_count_raw).map_err(|_| ManifestError::IntegerOverflow)?;
        if pack_count > MAX_PACKS {
            return Err(ManifestError::TooManyPacks(pack_count));
        }

        let cap = pack_count.min(reader.remaining() / MIN_OBJECT_REF_WIRE_LEN);
        let mut packs = Vec::with_capacity(cap);
        for _ in 0..pack_count {
            packs.push(ObjectRef::decode_from(&mut reader)?);
        }

        if reader.remaining() != 0 {
            return Err(ManifestError::TrailingBytes);
        }

        Ok(Self {
            lineage_id,
            seq,
            writer_epoch,
            sender_txg,
            root_phys_blake3,
            root_logical_blake3,
            base,
            index,
            packs,
        })
    }

    /// Encodes this manifest and computes its [`ManifestId`] over the same buffer.
    pub fn encode_with_id(&self) -> Result<(Vec<u8>, ManifestId), ManifestError> {
        let encoded = self.encode()?;
        let digest = blake3::hash(&encoded);
        Ok((encoded, ManifestId::from_bytes(*digest.as_bytes())))
    }

    /// Computes the [`ManifestId`] as `BLAKE3-256` of [`Self::encode`].
    pub fn manifest_id(&self) -> Result<ManifestId, ManifestError> {
        self.encode_with_id().map(|(_, id)| id)
    }
}

/// Errors produced when validating, encoding, or decoding a [`CheckpointManifest`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// Magic bytes did not match [`MANIFEST_MAGIC`].
    InvalidMagic,
    /// Manifest format version is not supported.
    UnsupportedVersion(u32),
    /// Input ended before the complete manifest could be decoded.
    Truncated,
    /// Input contained unexpected bytes after the end of the manifest.
    TrailingBytes,
    /// Unknown discriminant tag byte for the `base` field.
    InvalidTag(u8),
    /// An object key contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// An object key was empty, exceeded [`MAX_OBJECT_KEY_LEN`], or contained a NUL byte.
    InvalidKey,
    /// `seq` was `0` while `base` was `Some` (`seq == 0` is valid only when `base.is_none()`).
    InvalidSeq,
    /// `packs` count exceeded [`MAX_PACKS`].
    TooManyPacks(usize),
    /// Length or offset arithmetic overflowed.
    IntegerOverflow,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid manifest magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported manifest version: {v}"),
            Self::Truncated => f.write_str("truncated manifest input"),
            Self::TrailingBytes => f.write_str("trailing bytes after manifest"),
            Self::InvalidTag(tag) => write!(f, "invalid base option tag: {tag}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in object key"),
            Self::InvalidKey => f.write_str("invalid object key"),
            Self::InvalidSeq => f.write_str("manifest seq must be nonzero when base is present"),
            Self::TooManyPacks(n) => write!(f, "too many pack entries: {n} (max {MAX_PACKS})"),
            Self::IntegerOverflow => f.write_str("integer overflow in manifest codec"),
        }
    }
}

impl core::error::Error for ManifestError {}

fn validate_seq(seq: u64, base: Option<ManifestId>) -> Result<(), ManifestError> {
    match (base, seq) {
        (None, _) | (Some(_), 1..) => Ok(()),
        (Some(_), 0) => Err(ManifestError::InvalidSeq),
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

    fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ManifestError::IntegerOverflow)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(ManifestError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, ManifestError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, ManifestError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, ManifestError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ManifestError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }
}
