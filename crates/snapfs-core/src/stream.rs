//! SnapFS send/recv stream header and record binary codecs
//! (`docs/skyuos-design.md` §6.3).
//!
//! # Canonical Wire Format
//!
//! All multi-byte integers are encoded little-endian with no padding.
//!
//! ## Header
//!
//! - `magic`: 8 bytes ([`STREAM_MAGIC`], `*b"SKYUST01"`)
//! - `version`: `u32` ([`STREAM_VERSION`], `1`)
//! - `lineage_id`: `[u8; 16]`
//! - `target_root_phys`: `[u8; 16]`
//! - `target_root_logical`: `[u8; 16]`
//! - `base`: `0u8` for a full stream, or `1u8` followed by `manifest_id`
//!   (32 bytes, [`ckpt_types::ManifestId`]) and `root_logical` (16 bytes) for
//!   an incremental stream.
//!
//! ## Records
//!
//! Each record begins with a 1-byte tag:
//!
//! - `1` (`Object`, 64 bytes): `id: u64`, `obj_type: u8` (dataset whitelist:
//!   `MetaDnode | FileData | Directory | Symlink`),
//!   `replace: u8` (`0` or `1`), `nlevels: u8` (`1..=5`), `mode: u32`,
//!   `size: u64`, `uid: u32`, `gid: u32`, `nlink: u32`, `flags: u32`,
//!   `atime_ns: u64`, `mtime_ns: u64`, `ctime_ns: u64`. `generation` and
//!   `used_blocks` are intentionally excluded from the wire format (§6.3).
//! - `2` (`FreeObjects`, 17 bytes): `first: u64`, `count: u64` (`count >= 1`,
//!   `first + count` must not overflow `u64`).
//! - `3` (`Write`, 4113 bytes): `id: u64`, `block_idx: u64`
//!   (`< max_blocks_for_nlevels(STREAM_MAX_NLEVELS)`), `data: [u8; 4096]`
//!   (all-zero payloads are rejected on both encode and decode; sparse holes
//!   must be sent as `Free`).
//! - `4` (`Free`, 25 bytes): `id: u64`, `first_block: u64`, `count: u64`
//!   (`count >= 1`, `first_block + count` must not overflow `u64`).
//! - `5` (`End`, 9 bytes): `record_count: u64` explicit stream terminator
//!   counting the preceding payload records.
//!
//! # Scope & Integrity Model
//!
//! This module implements only the canonical binary framing and per-record
//! validation. Stream-level ordering, duplicate or overlapping record checks,
//! and height-collapse span enforcement live in the sender (`FS24`) and
//! receiver (`FS26`). End-to-end integrity and authenticity rely on `recv`
//! comparing the committed root's `logical_blake3` digest against
//! `target_root_logical` and on packfile AEAD sealing (§§6.3, 6.5, 7.1), not on
//! per-record wire checksums.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::ManifestId;

use crate::codec::is_all_zero_block;
use crate::dnode::{max_blocks_for_nlevels, MAX_NLEVELS};
use crate::types::{ObjectId, BLOCK_SIZE};
use crate::uberblock::ObjectType;

/// Magic header identifying a canonical SnapFS send/recv stream (version 1).
pub const STREAM_MAGIC: [u8; 8] = *b"SKYUST01";

/// Current canonical SnapFS send/recv stream format version.
pub const STREAM_VERSION: u32 = 1;

/// Maximum allowed tree height (`nlevels`) in a [`StreamRecord::Object`].
///
/// Reuses [`crate::dnode::MAX_NLEVELS`] (`5`, covering `64^4 = 16,777,216` blocks).
pub const STREAM_MAX_NLEVELS: u8 = MAX_NLEVELS;

/// Exclusive upper bound on logical `block_idx` accepted in [`StreamRecord::Write`].
const MAX_WRITE_BLOCK_COUNT: u64 = match max_blocks_for_nlevels(STREAM_MAX_NLEVELS) {
    Ok(n) => n,
    Err(_) => panic!("STREAM_MAX_NLEVELS must be valid"),
};

/// Byte length of a full (no-base) [`StreamHeader`] on the wire.
pub const STREAM_FULL_HEADER_LEN: usize = 8 + 4 + 16 + 16 + 16 + 1;

/// Byte length of an incremental [`StreamHeader`] on the wire.
pub const STREAM_INC_HEADER_LEN: usize = STREAM_FULL_HEADER_LEN + 32 + 16;

/// Wire tag byte for [`StreamRecord::Object`].
pub const RECORD_TAG_OBJECT: u8 = 1;

/// Wire tag byte for [`StreamRecord::FreeObjects`].
pub const RECORD_TAG_FREE_OBJECTS: u8 = 2;

/// Wire tag byte for [`StreamRecord::Write`].
pub const RECORD_TAG_WRITE: u8 = 3;

/// Wire tag byte for [`StreamRecord::Free`].
pub const RECORD_TAG_FREE: u8 = 4;

/// Wire tag byte for [`StreamRecord::End`].
pub const RECORD_TAG_END: u8 = 5;

/// Encoded byte length of [`StreamRecord::Object`].
pub const RECORD_LEN_OBJECT: usize = 1 + 8 + 1 + 1 + 1 + 4 + 8 + 4 + 4 + 4 + 4 + 8 + 8 + 8;

/// Encoded byte length of [`StreamRecord::FreeObjects`].
pub const RECORD_LEN_FREE_OBJECTS: usize = 1 + 8 + 8;

/// Encoded byte length of [`StreamRecord::Write`].
pub const RECORD_LEN_WRITE: usize = 1 + 8 + 8 + BLOCK_SIZE;

/// Encoded byte length of [`StreamRecord::Free`].
pub const RECORD_LEN_FREE: usize = 1 + 8 + 8 + 8;

/// Encoded byte length of [`StreamRecord::End`].
pub const RECORD_LEN_END: usize = 1 + 8;

const BASE_TAG_FULL: u8 = 0;
const BASE_TAG_INCREMENTAL: u8 = 1;
const DIGEST_128_LEN: usize = 16;
const DIGEST_256_LEN: usize = 32;
const LINEAGE_ID_LEN: usize = 16;

/// Base checkpoint reference carried by an incremental [`StreamHeader`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct StreamBase {
    /// Content-addressed identifier of the base checkpoint manifest.
    pub manifest_id: ManifestId,
    /// Placement-independent logical digest (`BLAKE3-128`) of the base tree.
    pub root_logical: [u8; DIGEST_128_LEN],
}

/// Header emitted at the start of every SnapFS send/recv stream.
///
/// The stream magic ([`STREAM_MAGIC`]) and format version ([`STREAM_VERSION`])
/// are enforced during encoding and decoding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct StreamHeader {
    /// Single-writer lineage identifier for the target checkpoint.
    pub lineage_id: [u8; LINEAGE_ID_LEN],
    /// Sender's physical root digest (`BLAKE3-128`).
    pub target_root_phys: [u8; DIGEST_128_LEN],
    /// Placement-independent logical digest (`BLAKE3-128`) of the target tree.
    pub target_root_logical: [u8; DIGEST_128_LEN],
    /// Base checkpoint for an incremental stream, or `None` for a full stream.
    pub base: Option<StreamBase>,
}

impl StreamHeader {
    /// Returns the exact encoded wire length of this header in bytes.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        if self.base.is_some() {
            STREAM_INC_HEADER_LEN
        } else {
            STREAM_FULL_HEADER_LEN
        }
    }

    /// Appends the canonical little-endian encoding of this header to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&STREAM_MAGIC);
        out.extend_from_slice(&STREAM_VERSION.to_le_bytes());
        out.extend_from_slice(&self.lineage_id);
        out.extend_from_slice(&self.target_root_phys);
        out.extend_from_slice(&self.target_root_logical);
        match self.base {
            None => out.push(BASE_TAG_FULL),
            Some(base) => {
                out.push(BASE_TAG_INCREMENTAL);
                out.extend_from_slice(base.manifest_id.as_bytes());
                out.extend_from_slice(&base.root_logical);
            }
        }
    }

    /// Encodes this header into a newly allocated canonical byte vector.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Decodes a [`StreamHeader`] from the start of `bytes`, returning the
    /// decoded header and the number of bytes consumed.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), StreamError> {
        let mut reader = Reader::new(bytes);
        let header = Self::decode_from(&mut reader)?;
        Ok((header, reader.pos))
    }

    /// Strictly decodes a [`StreamHeader`] from `bytes`, rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, StreamError> {
        let mut reader = Reader::new(bytes);
        let header = Self::decode_from(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(StreamError::TrailingBytes);
        }
        Ok(header)
    }

    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, StreamError> {
        let magic = reader.read_array::<8>()?;
        if magic != STREAM_MAGIC {
            return Err(StreamError::InvalidMagic);
        }
        let version = reader.read_u32_le()?;
        if version != STREAM_VERSION {
            return Err(StreamError::UnsupportedVersion(version));
        }
        let lineage_id = reader.read_array::<LINEAGE_ID_LEN>()?;
        let target_root_phys = reader.read_array::<DIGEST_128_LEN>()?;
        let target_root_logical = reader.read_array::<DIGEST_128_LEN>()?;
        let base = match reader.read_u8()? {
            BASE_TAG_FULL => None,
            BASE_TAG_INCREMENTAL => {
                let manifest_id = ManifestId::from_bytes(reader.read_array::<DIGEST_256_LEN>()?);
                let root_logical = reader.read_array::<DIGEST_128_LEN>()?;
                Some(StreamBase {
                    manifest_id,
                    root_logical,
                })
            }
            other => return Err(StreamError::InvalidBaseTag(other)),
        };

        Ok(Self {
            lineage_id,
            target_root_phys,
            target_root_logical,
            base,
        })
    }
}

/// A single logical record within a SnapFS send/recv stream.
///
/// Field names and types in [`StreamRecord::Object`] mirror `FS07` `Dnode`
/// verbatim, omitting pool-local `generation` and `used_blocks` (§6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamRecord {
    /// Creates, replaces, or updates an object's dnode metadata (tag `1`).
    Object {
        /// Object identifier within the dataset object set.
        id: ObjectId,
        /// Object type (must not be [`ObjectType::None`]).
        obj_type: ObjectType,
        /// If `true`, free any existing object in this slot before creating it.
        replace: bool,
        /// Canonical tree height (`1..=STREAM_MAX_NLEVELS`).
        nlevels: u8,
        /// POSIX file mode / type bits.
        mode: u32,
        /// Logical size in bytes.
        size: u64,
        /// Owner user ID.
        uid: u32,
        /// Owner group ID.
        gid: u32,
        /// Hard-link count.
        nlink: u32,
        /// Object flags.
        flags: u32,
        /// Last access timestamp in nanoseconds.
        atime_ns: u64,
        /// Last modification timestamp in nanoseconds.
        mtime_ns: u64,
        /// Last metadata change timestamp in nanoseconds.
        ctime_ns: u64,
    },
    /// Frees a contiguous range of object IDs `[first, first + count)` (tag `2`).
    FreeObjects {
        /// First object ID to free.
        first: ObjectId,
        /// Number of consecutive object IDs to free (must be `>= 1` and not overflow `u64`).
        count: u64,
    },
    /// Writes a non-zero 4 KiB data block to an object (tag `3`).
    Write {
        /// Target object identifier.
        id: ObjectId,
        /// Logical 4 KiB block index within the object.
        block_idx: u64,
        /// Uncompressed 4 KiB block payload (must not be all zeros).
        data: Box<[u8; BLOCK_SIZE]>,
    },
    /// Punch/free a contiguous range of logical blocks `[first_block, first_block + count)` (tag `4`).
    Free {
        /// Target object identifier.
        id: ObjectId,
        /// First logical block index to free.
        first_block: u64,
        /// Number of consecutive logical blocks to free (must be `>= 1` and not overflow `u64`).
        count: u64,
    },
    /// Explicit end-of-stream terminator record (tag `5`).
    End {
        /// Exact count of payload records preceding this terminator.
        record_count: u64,
    },
}

impl StreamRecord {
    /// Validates semantic invariants for this record before encoding.
    pub fn validate(&self) -> Result<(), StreamError> {
        match self {
            Self::Object {
                obj_type, nlevels, ..
            } => {
                if !is_dataset_object_type(*obj_type) {
                    return Err(StreamError::InvalidObjectType(*obj_type));
                }
                if *nlevels == 0 || *nlevels > STREAM_MAX_NLEVELS {
                    return Err(StreamError::InvalidNlevels(*nlevels));
                }
                Ok(())
            }
            Self::FreeObjects { first, count } => validate_range(first.0, *count),
            Self::Write {
                block_idx, data, ..
            } => {
                if *block_idx >= MAX_WRITE_BLOCK_COUNT {
                    return Err(StreamError::BlockIndexOutOfRange {
                        block_idx: *block_idx,
                        max_exclusive: MAX_WRITE_BLOCK_COUNT,
                    });
                }
                if is_all_zero_block(data) {
                    return Err(StreamError::AllZeroWrite);
                }
                Ok(())
            }
            Self::Free {
                first_block, count, ..
            } => validate_range(*first_block, *count),
            Self::End { .. } => Ok(()),
        }
    }

    /// Returns the exact encoded wire length of this record in bytes.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Object { .. } => RECORD_LEN_OBJECT,
            Self::FreeObjects { .. } => RECORD_LEN_FREE_OBJECTS,
            Self::Write { .. } => RECORD_LEN_WRITE,
            Self::Free { .. } => RECORD_LEN_FREE,
            Self::End { .. } => RECORD_LEN_END,
        }
    }

    /// Validates and appends the canonical little-endian encoding of this record to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), StreamError> {
        self.validate()?;
        match self {
            Self::Object {
                id,
                obj_type,
                replace,
                nlevels,
                mode,
                size,
                uid,
                gid,
                nlink,
                flags,
                atime_ns,
                mtime_ns,
                ctime_ns,
            } => {
                out.push(RECORD_TAG_OBJECT);
                out.extend_from_slice(&id.0.to_le_bytes());
                out.push(obj_type.as_u8());
                out.push(u8::from(*replace));
                out.push(*nlevels);
                out.extend_from_slice(&mode.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&uid.to_le_bytes());
                out.extend_from_slice(&gid.to_le_bytes());
                out.extend_from_slice(&nlink.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&atime_ns.to_le_bytes());
                out.extend_from_slice(&mtime_ns.to_le_bytes());
                out.extend_from_slice(&ctime_ns.to_le_bytes());
            }
            Self::FreeObjects { first, count } => {
                out.push(RECORD_TAG_FREE_OBJECTS);
                out.extend_from_slice(&first.0.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
            }
            Self::Write {
                id,
                block_idx,
                data,
            } => {
                out.push(RECORD_TAG_WRITE);
                out.extend_from_slice(&id.0.to_le_bytes());
                out.extend_from_slice(&block_idx.to_le_bytes());
                out.extend_from_slice(&**data);
            }
            Self::Free {
                id,
                first_block,
                count,
            } => {
                out.push(RECORD_TAG_FREE);
                out.extend_from_slice(&id.0.to_le_bytes());
                out.extend_from_slice(&first_block.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
            }
            Self::End { record_count } => {
                out.push(RECORD_TAG_END);
                out.extend_from_slice(&record_count.to_le_bytes());
            }
        }
        Ok(())
    }

    /// Validates and encodes this record into a newly allocated byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, StreamError> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decodes a single [`StreamRecord`] from the start of `bytes`, returning
    /// the decoded record and the number of bytes consumed.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), StreamError> {
        let mut reader = Reader::new(bytes);
        let record = Self::decode_from(&mut reader)?;
        Ok((record, reader.pos))
    }

    /// Strictly decodes a single [`StreamRecord`] from `bytes`, rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, StreamError> {
        let mut reader = Reader::new(bytes);
        let record = Self::decode_from(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(StreamError::TrailingBytes);
        }
        Ok(record)
    }

    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, StreamError> {
        let tag = reader.read_u8()?;
        match tag {
            RECORD_TAG_OBJECT => {
                let id = ObjectId::new(reader.read_u64_le()?);
                let raw_type = reader.read_u8()?;
                let obj_type = ObjectType::from_u8(raw_type)
                    .ok_or(StreamError::UnknownObjectType(raw_type))?;
                if !is_dataset_object_type(obj_type) {
                    return Err(StreamError::InvalidObjectType(obj_type));
                }
                let replace = match reader.read_u8()? {
                    0 => false,
                    1 => true,
                    other => return Err(StreamError::InvalidBool(other)),
                };
                let nlevels = reader.read_u8()?;
                if nlevels == 0 || nlevels > STREAM_MAX_NLEVELS {
                    return Err(StreamError::InvalidNlevels(nlevels));
                }
                let mode = reader.read_u32_le()?;
                let size = reader.read_u64_le()?;
                let uid = reader.read_u32_le()?;
                let gid = reader.read_u32_le()?;
                let nlink = reader.read_u32_le()?;
                let flags = reader.read_u32_le()?;
                let atime_ns = reader.read_u64_le()?;
                let mtime_ns = reader.read_u64_le()?;
                let ctime_ns = reader.read_u64_le()?;
                Ok(Self::Object {
                    id,
                    obj_type,
                    replace,
                    nlevels,
                    mode,
                    size,
                    uid,
                    gid,
                    nlink,
                    flags,
                    atime_ns,
                    mtime_ns,
                    ctime_ns,
                })
            }
            RECORD_TAG_FREE_OBJECTS => {
                let first = ObjectId::new(reader.read_u64_le()?);
                let count = reader.read_u64_le()?;
                validate_range(first.0, count)?;
                Ok(Self::FreeObjects { first, count })
            }
            RECORD_TAG_WRITE => {
                let id = ObjectId::new(reader.read_u64_le()?);
                let block_idx = reader.read_u64_le()?;
                if block_idx >= MAX_WRITE_BLOCK_COUNT {
                    return Err(StreamError::BlockIndexOutOfRange {
                        block_idx,
                        max_exclusive: MAX_WRITE_BLOCK_COUNT,
                    });
                }
                let data_slice = reader.take(BLOCK_SIZE)?;
                let data_arr: &[u8; BLOCK_SIZE] =
                    data_slice.try_into().map_err(|_| StreamError::Truncated)?;
                if is_all_zero_block(data_arr) {
                    return Err(StreamError::AllZeroWrite);
                }
                let mut buf = Vec::with_capacity(BLOCK_SIZE);
                buf.extend_from_slice(data_slice);
                let data: Box<[u8; BLOCK_SIZE]> = buf
                    .into_boxed_slice()
                    .try_into()
                    .map_err(|_| StreamError::Truncated)?;
                Ok(Self::Write {
                    id,
                    block_idx,
                    data,
                })
            }
            RECORD_TAG_FREE => {
                let id = ObjectId::new(reader.read_u64_le()?);
                let first_block = reader.read_u64_le()?;
                let count = reader.read_u64_le()?;
                validate_range(first_block, count)?;
                Ok(Self::Free {
                    id,
                    first_block,
                    count,
                })
            }
            RECORD_TAG_END => {
                let record_count = reader.read_u64_le()?;
                Ok(Self::End { record_count })
            }
            other => Err(StreamError::InvalidRecordTag(other)),
        }
    }
}

/// Errors produced when validating, encoding, or decoding a SnapFS send/recv stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum StreamError {
    /// Magic bytes did not match [`STREAM_MAGIC`].
    InvalidMagic,
    /// Stream format version is not supported.
    UnsupportedVersion(u32),
    /// Unknown discriminant tag byte for the header `base` field (`0` or `1`).
    InvalidBaseTag(u8),
    /// Unknown record tag byte (`1..=5`).
    InvalidRecordTag(u8),
    /// Boolean wire byte was neither `0` nor `1`.
    InvalidBool(u8),
    /// Object type byte did not match any known [`ObjectType`] tag.
    UnknownObjectType(u8),
    /// Object record used a non-dataset [`ObjectType`] (`None`, `AllocTree`, `Deadlist`, or `ObjSetRoot`).
    InvalidObjectType(ObjectType),
    /// Object record `nlevels` was outside `1..=STREAM_MAX_NLEVELS` (`1..=5`).
    InvalidNlevels(u8),
    /// `Write` record `block_idx` exceeded the maximum addressable block index.
    BlockIndexOutOfRange {
        /// Out-of-range logical block index from the `Write` record.
        block_idx: u64,
        /// Exclusive upper bound (`max_blocks_for_nlevels(STREAM_MAX_NLEVELS)`).
        max_exclusive: u64,
    },
    /// `FreeObjects` or `Free` record had `count == 0`.
    ZeroCount,
    /// Range arithmetic (`first + count` or buffer length) overflowed.
    IntegerOverflow,
    /// `Write` record payload was all zeros (holes must be encoded as `Free`).
    AllZeroWrite,
    /// Input ended before the expected header or record bytes were complete.
    Truncated,
    /// Input contained unexpected trailing bytes after a header, record, or `End`.
    TrailingBytes,
    /// Stream ended on a record boundary without a terminating [`StreamRecord::End`].
    MissingEndRecord,
    /// [`StreamRecord::End`] appeared in the payload slice passed to [`encode_stream`].
    UnexpectedEndRecord,
    /// [`StreamRecord::End::record_count`] did not equal the preceding record count.
    RecordCountMismatch {
        /// Count stored in the terminating `End` record.
        expected: u64,
        /// Actual number of payload records decoded before `End`.
        actual: u64,
    },
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid stream magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported stream version: {v}"),
            Self::InvalidBaseTag(tag) => write!(f, "invalid stream header base tag: {tag}"),
            Self::InvalidRecordTag(tag) => write!(f, "invalid stream record tag: {tag}"),
            Self::InvalidBool(b) => write!(f, "invalid boolean byte in stream record: {b}"),
            Self::UnknownObjectType(tag) => write!(f, "unknown stream object type tag: {tag}"),
            Self::InvalidObjectType(ty) => write!(f, "invalid stream object type: {ty:?}"),
            Self::InvalidNlevels(n) => {
                write!(
                    f,
                    "invalid object nlevels {n} (expected 1..={STREAM_MAX_NLEVELS})"
                )
            }
            Self::BlockIndexOutOfRange {
                block_idx,
                max_exclusive,
            } => write!(
                f,
                "write block_idx {block_idx} out of range (expected < {max_exclusive})"
            ),
            Self::ZeroCount => f.write_str("free record count must be at least 1"),
            Self::IntegerOverflow => f.write_str("integer overflow in stream codec"),
            Self::AllZeroWrite => f.write_str("all-zero Write payload rejected; use Free"),
            Self::Truncated => f.write_str("truncated stream input"),
            Self::TrailingBytes => f.write_str("trailing bytes in stream input"),
            Self::MissingEndRecord => f.write_str("stream missing terminating End record"),
            Self::UnexpectedEndRecord => {
                f.write_str("payload slice passed to encode_stream must not contain End")
            }
            Self::RecordCountMismatch { expected, actual } => write!(
                f,
                "stream End record count mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl core::error::Error for StreamError {}

/// Encodes a [`StreamHeader`] into its canonical little-endian byte vector.
#[inline]
pub fn encode_header(header: &StreamHeader) -> Vec<u8> {
    header.encode()
}

/// Strictly decodes a [`StreamHeader`] from `bytes`, rejecting trailing bytes.
#[inline]
pub fn decode_header(bytes: &[u8]) -> Result<StreamHeader, StreamError> {
    StreamHeader::decode(bytes)
}

/// Validates and encodes a single [`StreamRecord`] into its canonical byte vector.
#[inline]
pub fn encode_record(record: &StreamRecord) -> Result<Vec<u8>, StreamError> {
    record.encode()
}

/// Strictly decodes a single [`StreamRecord`] from `bytes`, rejecting trailing bytes.
#[inline]
pub fn decode_record(bytes: &[u8]) -> Result<StreamRecord, StreamError> {
    StreamRecord::decode(bytes)
}

/// Encodes a complete SnapFS send/recv stream consisting of `header`, every
/// payload record in `records`, and an automatically appended
/// [`StreamRecord::End`] terminator.
///
/// Rejects [`StreamRecord::End`] inside `records` with
/// [`StreamError::UnexpectedEndRecord`].
pub fn encode_stream(
    header: &StreamHeader,
    records: &[StreamRecord],
) -> Result<Vec<u8>, StreamError> {
    let mut total_len = header
        .encoded_len()
        .checked_add(RECORD_LEN_END)
        .ok_or(StreamError::IntegerOverflow)?;
    for record in records {
        if matches!(record, StreamRecord::End { .. }) {
            return Err(StreamError::UnexpectedEndRecord);
        }
        record.validate()?;
        total_len = total_len
            .checked_add(record.encoded_len())
            .ok_or(StreamError::IntegerOverflow)?;
    }

    let record_count = u64::try_from(records.len()).map_err(|_| StreamError::IntegerOverflow)?;

    let mut out = Vec::with_capacity(total_len);
    header.encode_into(&mut out);
    for record in records {
        record.encode_into(&mut out)?;
    }
    StreamRecord::End { record_count }.encode_into(&mut out)?;
    Ok(out)
}

/// Strictly decodes a complete SnapFS send/recv stream into its header and
/// payload records (excluding the terminating [`StreamRecord::End`]).
///
/// Fails if the stream ends without `End` ([`StreamError::MissingEndRecord`]),
/// is truncated mid-header or mid-record ([`StreamError::Truncated`]), has a
/// mismatched `End.record_count` ([`StreamError::RecordCountMismatch`]), or
/// contains trailing bytes after `End` ([`StreamError::TrailingBytes`]).
pub fn decode_stream(bytes: &[u8]) -> Result<(StreamHeader, Vec<StreamRecord>), StreamError> {
    let mut reader = Reader::new(bytes);
    let header = StreamHeader::decode_from(&mut reader)?;
    let mut records = Vec::new();

    loop {
        if reader.remaining() == 0 {
            return Err(StreamError::MissingEndRecord);
        }
        match StreamRecord::decode_from(&mut reader)? {
            StreamRecord::End { record_count } => {
                let actual =
                    u64::try_from(records.len()).map_err(|_| StreamError::IntegerOverflow)?;
                if record_count != actual {
                    return Err(StreamError::RecordCountMismatch {
                        expected: record_count,
                        actual,
                    });
                }
                if reader.remaining() != 0 {
                    return Err(StreamError::TrailingBytes);
                }
                return Ok((header, records));
            }
            record => records.push(record),
        }
    }
}

#[inline]
const fn is_dataset_object_type(obj_type: ObjectType) -> bool {
    matches!(
        obj_type,
        ObjectType::MetaDnode | ObjectType::FileData | ObjectType::Directory | ObjectType::Symlink
    )
}

fn validate_range(first: u64, count: u64) -> Result<(), StreamError> {
    if count == 0 {
        return Err(StreamError::ZeroCount);
    }
    if first.checked_add(count).is_none() {
        return Err(StreamError::IntegerOverflow);
    }
    Ok(())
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

    fn take(&mut self, n: usize) -> Result<&'a [u8], StreamError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(StreamError::IntegerOverflow)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(StreamError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, StreamError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, StreamError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, StreamError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], StreamError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use core::fmt;

    use super::*;

    fn sample_full_header() -> StreamHeader {
        StreamHeader {
            lineage_id: [0x11; 16],
            target_root_phys: [0x22; 16],
            target_root_logical: [0x33; 16],
            base: None,
        }
    }

    fn sample_inc_header() -> StreamHeader {
        StreamHeader {
            lineage_id: [0x44; 16],
            target_root_phys: [0x55; 16],
            target_root_logical: [0x66; 16],
            base: Some(StreamBase {
                manifest_id: ManifestId::from_bytes([0x77; 32]),
                root_logical: [0x88; 16],
            }),
        }
    }

    fn sample_object_record() -> StreamRecord {
        StreamRecord::Object {
            id: ObjectId::new(42),
            obj_type: ObjectType::FileData,
            replace: true,
            nlevels: 3,
            mode: 0o100644,
            size: 0x0102_0304_0506_0708,
            uid: 1000,
            gid: 1001,
            nlink: 2,
            flags: 0xDEAD_BEEF,
            atime_ns: 111,
            mtime_ns: 222,
            ctime_ns: 333,
        }
    }

    fn sample_write_record(byte: u8) -> StreamRecord {
        let mut buf = vec![0u8; BLOCK_SIZE];
        buf[BLOCK_SIZE - 1] = byte;
        let data: Box<[u8; BLOCK_SIZE]> = buf.into_boxed_slice().try_into().unwrap();
        StreamRecord::Write {
            id: ObjectId::new(7),
            block_idx: 19,
            data,
        }
    }

    fn zero_write_record() -> StreamRecord {
        let buf = vec![0u8; BLOCK_SIZE];
        let data: Box<[u8; BLOCK_SIZE]> = buf.into_boxed_slice().try_into().unwrap();
        StreamRecord::Write {
            id: ObjectId::new(7),
            block_idx: 0,
            data,
        }
    }

    #[test]
    fn header_full_and_incremental_round_trip_and_wire_layout() {
        let full = sample_full_header();
        let full_bytes = encode_header(&full);
        assert_eq!(full_bytes.len(), STREAM_FULL_HEADER_LEN);
        assert_eq!(&full_bytes[0..8], &STREAM_MAGIC);
        assert_eq!(&full_bytes[8..12], &STREAM_VERSION.to_le_bytes());
        assert_eq!(&full_bytes[12..28], &[0x11; 16]);
        assert_eq!(&full_bytes[28..44], &[0x22; 16]);
        assert_eq!(&full_bytes[44..60], &[0x33; 16]);
        assert_eq!(full_bytes[60], BASE_TAG_FULL);
        assert_eq!(decode_header(&full_bytes), Ok(full));

        let inc = sample_inc_header();
        let inc_bytes = encode_header(&inc);
        assert_eq!(inc_bytes.len(), STREAM_INC_HEADER_LEN);
        assert_eq!(&inc_bytes[0..8], &STREAM_MAGIC);
        assert_eq!(&inc_bytes[8..12], &STREAM_VERSION.to_le_bytes());
        assert_eq!(&inc_bytes[12..28], &[0x44; 16]);
        assert_eq!(&inc_bytes[28..44], &[0x55; 16]);
        assert_eq!(&inc_bytes[44..60], &[0x66; 16]);
        assert_eq!(inc_bytes[60], BASE_TAG_INCREMENTAL);
        assert_eq!(&inc_bytes[61..93], &[0x77; 32]);
        assert_eq!(&inc_bytes[93..109], &[0x88; 16]);
        assert_eq!(decode_header(&inc_bytes), Ok(inc));

        let (decoded, consumed) = StreamHeader::decode_prefix(&inc_bytes).unwrap();
        assert_eq!(decoded, inc);
        assert_eq!(consumed, STREAM_INC_HEADER_LEN);
    }

    #[test]
    fn all_five_record_types_round_trip_and_wire_layout() {
        let obj = sample_object_record();
        let obj_bytes = encode_record(&obj).unwrap();
        assert_eq!(obj_bytes.len(), RECORD_LEN_OBJECT);
        assert_eq!(obj_bytes[0], RECORD_TAG_OBJECT);
        assert_eq!(&obj_bytes[1..9], &42u64.to_le_bytes());
        assert_eq!(obj_bytes[9], ObjectType::FileData.as_u8());
        assert_eq!(obj_bytes[10], 1);
        assert_eq!(obj_bytes[11], 3);
        assert_eq!(&obj_bytes[12..16], &0o100644u32.to_le_bytes());
        assert_eq!(&obj_bytes[16..24], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&obj_bytes[24..28], &1000u32.to_le_bytes());
        assert_eq!(&obj_bytes[28..32], &1001u32.to_le_bytes());
        assert_eq!(&obj_bytes[32..36], &2u32.to_le_bytes());
        assert_eq!(&obj_bytes[36..40], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(&obj_bytes[40..48], &111u64.to_le_bytes());
        assert_eq!(&obj_bytes[48..56], &222u64.to_le_bytes());
        assert_eq!(&obj_bytes[56..64], &333u64.to_le_bytes());
        assert_eq!(decode_record(&obj_bytes), Ok(obj));

        // Ensure replace = false round-trips too.
        let mut obj_false = sample_object_record();
        if let StreamRecord::Object { replace, .. } = &mut obj_false {
            *replace = false;
        }
        let bytes = encode_record(&obj_false).unwrap();
        assert_eq!(bytes[10], 0);
        assert_eq!(decode_record(&bytes), Ok(obj_false));

        let free_objs = StreamRecord::FreeObjects {
            first: ObjectId::new(10),
            count: 5,
        };
        let bytes = encode_record(&free_objs).unwrap();
        assert_eq!(bytes.len(), RECORD_LEN_FREE_OBJECTS);
        assert_eq!(bytes[0], RECORD_TAG_FREE_OBJECTS);
        assert_eq!(decode_record(&bytes), Ok(free_objs));

        let write = sample_write_record(0xA5);
        let bytes = encode_record(&write).unwrap();
        assert_eq!(bytes.len(), RECORD_LEN_WRITE);
        assert_eq!(bytes[0], RECORD_TAG_WRITE);
        assert_eq!(&bytes[1..9], &7u64.to_le_bytes());
        assert_eq!(&bytes[9..17], &19u64.to_le_bytes());
        assert_eq!(bytes[bytes.len() - 1], 0xA5);
        assert_eq!(decode_record(&bytes), Ok(write));

        let free = StreamRecord::Free {
            id: ObjectId::new(7),
            first_block: 100,
            count: 16,
        };
        let bytes = encode_record(&free).unwrap();
        assert_eq!(bytes.len(), RECORD_LEN_FREE);
        assert_eq!(bytes[0], RECORD_TAG_FREE);
        assert_eq!(decode_record(&bytes), Ok(free));

        let end = StreamRecord::End { record_count: 123 };
        let bytes = encode_record(&end).unwrap();
        assert_eq!(bytes.len(), RECORD_LEN_END);
        assert_eq!(bytes[0], RECORD_TAG_END);
        assert_eq!(decode_record(&bytes), Ok(end.clone()));

        let (decoded_end, consumed) = StreamRecord::decode_prefix(&bytes).unwrap();
        assert_eq!(decoded_end, end);
        assert_eq!(consumed, RECORD_LEN_END);
    }

    #[test]
    fn stream_encode_decode_full_and_empty_and_incremental() {
        let header = sample_full_header();
        let empty = encode_stream(&header, &[]).unwrap();
        assert_eq!(empty.len(), STREAM_FULL_HEADER_LEN + RECORD_LEN_END);
        assert_eq!(decode_stream(&empty), Ok((header, vec![])));

        let inc = sample_inc_header();
        let records = vec![
            sample_object_record(),
            StreamRecord::FreeObjects {
                first: ObjectId::new(u64::MAX - 1),
                count: 1,
            },
            sample_write_record(0x5A),
            StreamRecord::Free {
                id: ObjectId::new(42),
                first_block: u64::MAX - 4,
                count: 4,
            },
        ];
        let encoded = encode_stream(&inc, &records).unwrap();
        assert_eq!(decode_stream(&encoded), Ok((inc, records)));
    }

    #[test]
    fn reject_bad_header_fields_and_trailing_bytes() {
        let mut bad_magic = encode_header(&sample_full_header());
        bad_magic[0] = b'X';
        assert_eq!(decode_header(&bad_magic), Err(StreamError::InvalidMagic));

        let mut bad_ver = encode_header(&sample_full_header());
        bad_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            decode_header(&bad_ver),
            Err(StreamError::UnsupportedVersion(2))
        );

        let mut bad_base = encode_header(&sample_full_header());
        bad_base[60] = 2;
        assert_eq!(
            decode_header(&bad_base),
            Err(StreamError::InvalidBaseTag(2))
        );

        let mut trailing = encode_header(&sample_full_header());
        trailing.push(0);
        assert_eq!(decode_header(&trailing), Err(StreamError::TrailingBytes));
    }

    #[test]
    fn reject_invalid_record_tags_bool_obj_type_nlevels_ranges_and_zero_write() {
        for bad_tag in [0u8, 6u8, 255u8] {
            assert_eq!(
                decode_record(&[bad_tag]),
                Err(StreamError::InvalidRecordTag(bad_tag))
            );
        }

        // Trailing bytes on single record decode
        let mut trailing = encode_record(&StreamRecord::End { record_count: 0 }).unwrap();
        trailing.push(0);
        assert_eq!(decode_record(&trailing), Err(StreamError::TrailingBytes));

        // Invalid replace bool byte
        let mut bad_bool = encode_record(&sample_object_record()).unwrap();
        bad_bool[10] = 2;
        assert_eq!(decode_record(&bad_bool), Err(StreamError::InvalidBool(2)));

        // Unknown object type
        let mut unknown_ty = encode_record(&sample_object_record()).unwrap();
        unknown_ty[9] = 99;
        assert_eq!(
            decode_record(&unknown_ty),
            Err(StreamError::UnknownObjectType(99))
        );

        // ObjectType::None rejected on encode and decode
        let none_obj = StreamRecord::Object {
            obj_type: ObjectType::None,
            id: ObjectId::new(1),
            replace: false,
            nlevels: 1,
            mode: 0,
            size: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        };
        assert_eq!(
            encode_record(&none_obj),
            Err(StreamError::InvalidObjectType(ObjectType::None))
        );
        let mut none_wire = encode_record(&sample_object_record()).unwrap();
        none_wire[9] = ObjectType::None.as_u8();
        assert_eq!(
            decode_record(&none_wire),
            Err(StreamError::InvalidObjectType(ObjectType::None))
        );

        // Invalid nlevels (0 and 6) rejected on encode and decode; 1 and 5 accepted
        for valid_n in [1u8, 5u8] {
            let mut obj = sample_object_record();
            if let StreamRecord::Object { nlevels, .. } = &mut obj {
                *nlevels = valid_n;
            }
            let enc = encode_record(&obj).unwrap();
            assert_eq!(decode_record(&enc), Ok(obj));
        }
        for bad_n in [0u8, 6u8, 255u8] {
            let mut obj = sample_object_record();
            if let StreamRecord::Object { nlevels, .. } = &mut obj {
                *nlevels = bad_n;
            }
            assert_eq!(encode_record(&obj), Err(StreamError::InvalidNlevels(bad_n)));
            let mut wire = encode_record(&sample_object_record()).unwrap();
            wire[11] = bad_n;
            assert_eq!(
                decode_record(&wire),
                Err(StreamError::InvalidNlevels(bad_n))
            );
        }

        // Zero count and overflow on FreeObjects and Free
        let zero_fo = StreamRecord::FreeObjects {
            first: ObjectId::new(1),
            count: 0,
        };
        assert_eq!(encode_record(&zero_fo), Err(StreamError::ZeroCount));
        let mut zero_fo_wire = encode_record(&StreamRecord::FreeObjects {
            first: ObjectId::new(1),
            count: 1,
        })
        .unwrap();
        zero_fo_wire[9..17].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_record(&zero_fo_wire), Err(StreamError::ZeroCount));

        let ovf_fo = StreamRecord::FreeObjects {
            first: ObjectId::new(u64::MAX),
            count: 1,
        };
        assert_eq!(encode_record(&ovf_fo), Err(StreamError::IntegerOverflow));
        let mut ovf_fo_wire = encode_record(&StreamRecord::FreeObjects {
            first: ObjectId::new(u64::MAX - 1),
            count: 1,
        })
        .unwrap();
        ovf_fo_wire[9..17].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            decode_record(&ovf_fo_wire),
            Err(StreamError::IntegerOverflow)
        );

        let zero_free = StreamRecord::Free {
            id: ObjectId::new(1),
            first_block: 5,
            count: 0,
        };
        assert_eq!(encode_record(&zero_free), Err(StreamError::ZeroCount));
        let mut zero_free_wire = encode_record(&StreamRecord::Free {
            id: ObjectId::new(1),
            first_block: 5,
            count: 1,
        })
        .unwrap();
        zero_free_wire[17..25].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_record(&zero_free_wire), Err(StreamError::ZeroCount));

        let ovf_free = StreamRecord::Free {
            id: ObjectId::new(1),
            first_block: u64::MAX - 1,
            count: 2,
        };
        assert_eq!(encode_record(&ovf_free), Err(StreamError::IntegerOverflow));
        let mut ovf_free_wire = encode_record(&StreamRecord::Free {
            id: ObjectId::new(1),
            first_block: u64::MAX - 1,
            count: 1,
        })
        .unwrap();
        ovf_free_wire[17..25].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            decode_record(&ovf_free_wire),
            Err(StreamError::IntegerOverflow)
        );

        // All-zero Write payload rejected on encode and decode
        assert_eq!(
            encode_record(&zero_write_record()),
            Err(StreamError::AllZeroWrite)
        );
        let mut zero_write_wire = encode_record(&sample_write_record(1)).unwrap();
        zero_write_wire[17..].fill(0);
        assert_eq!(
            decode_record(&zero_write_wire),
            Err(StreamError::AllZeroWrite)
        );
    }

    #[test]
    fn reject_missing_end_unexpected_end_mismatched_count_and_trailing_bytes() {
        let header = sample_full_header();
        let records = vec![
            sample_object_record(),
            StreamRecord::Free {
                id: ObjectId::new(42),
                first_block: 0,
                count: 1,
            },
        ];

        // Passing End inside payload slice to encode_stream
        let mut with_end = records.clone();
        with_end.push(StreamRecord::End { record_count: 2 });
        assert_eq!(
            encode_stream(&header, &with_end),
            Err(StreamError::UnexpectedEndRecord)
        );

        // Missing End record
        let full = encode_stream(&header, &records).unwrap();
        let without_end = &full[..full.len() - RECORD_LEN_END];
        assert_eq!(
            decode_stream(without_end),
            Err(StreamError::MissingEndRecord)
        );

        // Mismatched End.record_count
        let mut bad_count = full.clone();
        let count_off = bad_count.len() - 8;
        bad_count[count_off..].copy_from_slice(&99u64.to_le_bytes());
        assert_eq!(
            decode_stream(&bad_count),
            Err(StreamError::RecordCountMismatch {
                expected: 99,
                actual: 2,
            })
        );

        // Trailing bytes after End
        let mut trailing = full;
        trailing.push(0xEE);
        assert_eq!(decode_stream(&trailing), Err(StreamError::TrailingBytes));
    }

    #[test]
    fn reject_truncated_headers_records_and_streams() {
        let full_hdr = encode_header(&sample_full_header());
        for len in 0..full_hdr.len() {
            assert_eq!(decode_header(&full_hdr[..len]), Err(StreamError::Truncated));
        }
        let inc_hdr = encode_header(&sample_inc_header());
        for len in 0..inc_hdr.len() {
            assert_eq!(decode_header(&inc_hdr[..len]), Err(StreamError::Truncated));
        }

        let single_records = [
            sample_object_record(),
            StreamRecord::FreeObjects {
                first: ObjectId::new(1),
                count: 2,
            },
            sample_write_record(0x7F),
            StreamRecord::Free {
                id: ObjectId::new(1),
                first_block: 0,
                count: 3,
            },
            StreamRecord::End { record_count: 1 },
        ];
        for rec in &single_records {
            let bytes = encode_record(rec).unwrap();
            for len in 0..bytes.len() {
                assert_eq!(decode_record(&bytes[..len]), Err(StreamError::Truncated));
            }
        }

        let stream_bytes = encode_stream(&sample_inc_header(), &[sample_object_record()]).unwrap();
        let end_boundary = stream_bytes.len() - RECORD_LEN_END;
        for len in 0..stream_bytes.len() {
            let expected = if len == STREAM_INC_HEADER_LEN || len == end_boundary {
                StreamError::MissingEndRecord
            } else {
                StreamError::Truncated
            };
            assert_eq!(
                decode_stream(&stream_bytes[..len]),
                Err(expected),
                "stream truncated at {len}/{}",
                stream_bytes.len()
            );
        }
    }

    #[test]
    fn stream_error_display_and_error_trait() {
        fn assert_error<E: core::error::Error>(_: E) {}

        let errs = [
            StreamError::InvalidMagic,
            StreamError::UnsupportedVersion(9),
            StreamError::InvalidBaseTag(7),
            StreamError::InvalidRecordTag(8),
            StreamError::InvalidBool(3),
            StreamError::UnknownObjectType(42),
            StreamError::InvalidObjectType(ObjectType::None),
            StreamError::InvalidNlevels(0),
            StreamError::BlockIndexOutOfRange {
                block_idx: MAX_WRITE_BLOCK_COUNT,
                max_exclusive: MAX_WRITE_BLOCK_COUNT,
            },
            StreamError::ZeroCount,
            StreamError::IntegerOverflow,
            StreamError::AllZeroWrite,
            StreamError::Truncated,
            StreamError::TrailingBytes,
            StreamError::MissingEndRecord,
            StreamError::UnexpectedEndRecord,
            StreamError::RecordCountMismatch {
                expected: 5,
                actual: 4,
            },
        ];
        for err in errs {
            assert_error(err);
            let mut s = String::new();
            fmt::write(&mut s, format_args!("{err}")).unwrap();
            assert!(!s.is_empty());
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let mut nibbles = Vec::with_capacity(s.len());
        for b in s.bytes() {
            let n = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                b' ' | b'\n' | b'\r' | b'\t' | b'_' => continue,
                _ => panic!("invalid hex byte: {b}"),
            };
            nibbles.push(n);
        }
        assert_eq!(nibbles.len() % 2, 0, "hex string must have even length");
        nibbles
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| (c[0] << 4) | c[1])
            .collect()
    }

    #[test]
    fn golden_vectors_headers_and_all_records() {
        // Full StreamHeader (61 B)
        let full = StreamHeader {
            lineage_id: [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            target_root_phys: [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ],
            target_root_logical: [
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f,
            ],
            base: None,
        };
        let full_hex = hex_decode(
            "534b595553543031 \
             01000000 \
             000102030405060708090a0b0c0d0e0f \
             101112131415161718191a1b1c1d1e1f \
             202122232425262728292a2b2c2d2e2f \
             00",
        );
        assert_eq!(full_hex.len(), STREAM_FULL_HEADER_LEN);
        assert_eq!(encode_header(&full), full_hex);
        assert_eq!(decode_header(&full_hex), Ok(full));

        // Incremental StreamHeader (109 B)
        let inc = StreamHeader {
            lineage_id: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf,
            ],
            target_root_phys: [
                0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
                0xbe, 0xbf,
            ],
            target_root_logical: [
                0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
                0xce, 0xcf,
            ],
            base: Some(StreamBase {
                manifest_id: ManifestId::from_bytes([
                    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc,
                    0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9,
                    0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
                ]),
                root_logical: [
                    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc,
                    0xfd, 0xfe, 0xff,
                ],
            }),
        };
        let inc_hex = hex_decode(
            "534b595553543031 \
             01000000 \
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf \
             b0b1b2b3b4b5b6b7b8b9babbbcbdbebf \
             c0c1c2c3c4c5c6c7c8c9cacbcccdcecf \
             01 \
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef \
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        );
        assert_eq!(inc_hex.len(), STREAM_INC_HEADER_LEN);
        assert_eq!(encode_header(&inc), inc_hex);
        assert_eq!(decode_header(&inc_hex), Ok(inc));

        // Object (64 B)
        let obj = StreamRecord::Object {
            id: ObjectId::new(0x0102_0304_0506_0708),
            obj_type: ObjectType::Directory,
            replace: true,
            nlevels: 4,
            mode: 0x1112_1314,
            size: 0x2122_2324_2526_2728,
            uid: 0x3132_3334,
            gid: 0x4142_4344,
            nlink: 0x5152_5354,
            flags: 0x6162_6364,
            atime_ns: 0x7172_7374_7576_7778,
            mtime_ns: 0x8182_8384_8586_8788,
            ctime_ns: 0x9192_9394_9596_9798,
        };
        let obj_hex = hex_decode(
            "01 \
             0807060504030201 \
             03 01 04 \
             14131211 \
             2827262524232221 \
             34333231 \
             44434241 \
             54535251 \
             64636261 \
             7877767574737271 \
             8887868584838281 \
             9897969594939291",
        );
        assert_eq!(obj_hex.len(), RECORD_LEN_OBJECT);
        assert_eq!(encode_record(&obj).unwrap(), obj_hex);
        assert_eq!(decode_record(&obj_hex), Ok(obj));

        // FreeObjects (17 B)
        let free_objs = StreamRecord::FreeObjects {
            first: ObjectId::new(0x0102_0304_0506_0708),
            count: 0x1112_1314_1516_1718,
        };
        let free_objs_hex = hex_decode("02 0807060504030201 1817161514131211");
        assert_eq!(free_objs_hex.len(), RECORD_LEN_FREE_OBJECTS);
        assert_eq!(encode_record(&free_objs).unwrap(), free_objs_hex);
        assert_eq!(decode_record(&free_objs_hex), Ok(free_objs));

        // Write (4113 B)
        let mut payload = Vec::with_capacity(BLOCK_SIZE);
        for i in 0..BLOCK_SIZE {
            payload.push((i as u8).wrapping_mul(37).wrapping_add(1));
        }
        let data: Box<[u8; BLOCK_SIZE]> = payload.clone().into_boxed_slice().try_into().unwrap();
        let write = StreamRecord::Write {
            id: ObjectId::new(0x0102_0304_0506_0708),
            block_idx: 0x0000_0000_00ab_cdef,
            data,
        };
        let mut write_hex = hex_decode("03 0807060504030201 efcdab0000000000");
        assert_eq!(
            &payload[..16],
            hex_decode("01264b7095badf04294e7398bde2072c").as_slice()
        );
        write_hex.extend_from_slice(&payload);
        assert_eq!(write_hex.len(), RECORD_LEN_WRITE);
        assert_eq!(encode_record(&write).unwrap(), write_hex);
        assert_eq!(decode_record(&write_hex), Ok(write));

        // Free (25 B)
        let free = StreamRecord::Free {
            id: ObjectId::new(0x0102_0304_0506_0708),
            first_block: 0x1112_1314_1516_1718,
            count: 0x2122_2324_2526_2728,
        };
        let free_hex = hex_decode("04 0807060504030201 1817161514131211 2827262524232221");
        assert_eq!(free_hex.len(), RECORD_LEN_FREE);
        assert_eq!(encode_record(&free).unwrap(), free_hex);
        assert_eq!(decode_record(&free_hex), Ok(free));

        // End (9 B)
        let end = StreamRecord::End {
            record_count: 0x0102_0304_0506_0708,
        };
        let end_hex = hex_decode("05 0807060504030201");
        assert_eq!(end_hex.len(), RECORD_LEN_END);
        assert_eq!(encode_record(&end).unwrap(), end_hex);
        assert_eq!(decode_record(&end_hex), Ok(end));
    }

    #[test]
    fn dataset_object_type_whitelist_and_non_dataset_rejection() {
        for allowed in [
            ObjectType::MetaDnode,
            ObjectType::FileData,
            ObjectType::Directory,
            ObjectType::Symlink,
        ] {
            let mut rec = sample_object_record();
            if let StreamRecord::Object { obj_type, .. } = &mut rec {
                *obj_type = allowed;
            }
            let encoded = encode_record(&rec).unwrap();
            assert_eq!(decode_record(&encoded), Ok(rec));
        }

        for rejected in [
            ObjectType::None,
            ObjectType::AllocTree,
            ObjectType::Deadlist,
            ObjectType::ObjSetRoot,
        ] {
            let mut rec = sample_object_record();
            if let StreamRecord::Object { obj_type, .. } = &mut rec {
                *obj_type = rejected;
            }
            assert_eq!(
                encode_record(&rec),
                Err(StreamError::InvalidObjectType(rejected))
            );
            let mut wire = encode_record(&sample_object_record()).unwrap();
            wire[9] = rejected.as_u8();
            assert_eq!(
                decode_record(&wire),
                Err(StreamError::InvalidObjectType(rejected))
            );
        }
    }

    #[test]
    fn write_block_idx_bounds_match_max_nlevels() {
        assert_eq!(STREAM_MAX_NLEVELS, MAX_NLEVELS);
        assert_eq!(
            MAX_WRITE_BLOCK_COUNT,
            max_blocks_for_nlevels(STREAM_MAX_NLEVELS).unwrap()
        );
        assert_eq!(MAX_WRITE_BLOCK_COUNT, 16_777_216);

        let mut max_valid = sample_write_record(0x42);
        if let StreamRecord::Write { block_idx, .. } = &mut max_valid {
            *block_idx = MAX_WRITE_BLOCK_COUNT - 1;
        }
        let encoded = encode_record(&max_valid).unwrap();
        assert_eq!(decode_record(&encoded), Ok(max_valid));

        for bad_idx in [MAX_WRITE_BLOCK_COUNT, MAX_WRITE_BLOCK_COUNT + 1, u64::MAX] {
            let mut rec = sample_write_record(0x42);
            if let StreamRecord::Write { block_idx, .. } = &mut rec {
                *block_idx = bad_idx;
            }
            assert_eq!(
                encode_record(&rec),
                Err(StreamError::BlockIndexOutOfRange {
                    block_idx: bad_idx,
                    max_exclusive: MAX_WRITE_BLOCK_COUNT,
                })
            );
            let mut wire = encode_record(&sample_write_record(0x42)).unwrap();
            wire[9..17].copy_from_slice(&bad_idx.to_le_bytes());
            assert_eq!(
                decode_record(&wire),
                Err(StreamError::BlockIndexOutOfRange {
                    block_idx: bad_idx,
                    max_exclusive: MAX_WRITE_BLOCK_COUNT,
                })
            );
        }
    }

    #[test]
    fn object_record_fields_align_with_dnode() {
        use crate::blkptr::BlkPtr;
        use crate::dnode::Dnode;

        let dnode = Dnode {
            obj_type: ObjectType::Symlink,
            nlevels: STREAM_MAX_NLEVELS,
            mode: 0o120777,
            size: 128,
            generation: 9999,
            uid: 500,
            gid: 501,
            nlink: 1,
            flags: 0x1234_5678,
            atime_ns: 1_000_000_001,
            mtime_ns: 2_000_000_002,
            ctime_ns: 3_000_000_003,
            root_bp: BlkPtr::hole(),
            used_blocks: 77,
        };
        let mut dnode_buf = [0u8; crate::dnode::DNODE_LEN];
        dnode.encode(&mut dnode_buf).unwrap();
        let dnode_rt = Dnode::decode(&dnode_buf).unwrap();

        let rec = StreamRecord::Object {
            id: ObjectId::new(12),
            obj_type: dnode_rt.obj_type,
            replace: false,
            nlevels: dnode_rt.nlevels,
            mode: dnode_rt.mode,
            size: dnode_rt.size,
            uid: dnode_rt.uid,
            gid: dnode_rt.gid,
            nlink: dnode_rt.nlink,
            flags: dnode_rt.flags,
            atime_ns: dnode_rt.atime_ns,
            mtime_ns: dnode_rt.mtime_ns,
            ctime_ns: dnode_rt.ctime_ns,
        };
        let wire = encode_record(&rec).unwrap();
        assert_eq!(wire.len(), RECORD_LEN_OBJECT);
        let decoded = decode_record(&wire).unwrap();
        assert_eq!(decoded, rec);
        match decoded {
            StreamRecord::Object {
                obj_type,
                nlevels,
                mode,
                size,
                uid,
                gid,
                nlink,
                flags,
                atime_ns,
                mtime_ns,
                ctime_ns,
                ..
            } => {
                assert_eq!(obj_type, dnode.obj_type);
                assert_eq!(nlevels, dnode.nlevels);
                assert_eq!(mode, dnode.mode);
                assert_eq!(size, dnode.size);
                assert_eq!(uid, dnode.uid);
                assert_eq!(gid, dnode.gid);
                assert_eq!(nlink, dnode.nlink);
                assert_eq!(flags, dnode.flags);
                assert_eq!(atime_ns, dnode.atime_ns);
                assert_eq!(mtime_ns, dnode.mtime_ns);
                assert_eq!(ctime_ns, dnode.ctime_ns);
            }
            _ => unreachable!(),
        }
    }
}
