//! Intent-log operation codecs, 64–256 KiB extent coalescing, and group-commit
//! helpers backing [`crate::fs::FsOps::fsync`] (`docs/skyuos-design.md` §§6.4,
//! 6.6, 7.1).
//!
//! ## Payload Wire Format (Little-Endian)
//!
//! Every [`IntentOp`] encodes into a self-identifying, strictly validated byte
//! payload carried inside a keyed BLAKE3-128 [`crate::intent_log::LogRecord`]:
//!
//! | Variant | `LogRecordKind` | Tag | Layout |
//! | :--- | :--- | :--- | :--- |
//! | [`IntentOp::Write`] | `Write` (`1`) | `1` | `handle(16) \| offset(8) \| now_ns(8) \| data_len(4) \| data` |
//! | [`IntentOp::Truncate`] | `Truncate` (`2`) | `2` | `handle(16) \| new_size(8) \| now_ns(8)` |
//! | [`IntentOp::Create`] | `Create` (`3`) | `3` | `is_dir(1) \| reserved(2) \| parent(16) \| expected(16) \| meta(24) \| name_len(2) \| name` |
//! | [`IntentOp::Unlink`] | `Unlink` (`4`) | `4` | `is_rmdir(1) \| reserved(2) \| parent(16) \| now_ns(8) \| name_len(2) \| name` |
//! | [`IntentOp::Rename`] | `Rename` (`5`) | `5` | `reserved(2) \| src_dir(16) \| dst_dir(16) \| now_ns(8) \| src_len(2) \| dst_len(2) \| src \| dst` |
//! | [`IntentOp::SetAttr`] | `SetAttr` (`6`) | `6` | `mask(1) \| reserved(2) \| handle(16) \| mode(4) \| uid(4) \| gid(4) \| flags(4) \| atime(8) \| mtime(8) \| ctime(8)` |
//! | [`IntentOp::Symlink`] | `Symlink` (`9`) | `7` | `reserved(3) \| parent(16) \| expected(16) \| meta(24) \| name_len(2) \| target_len(2) \| name \| target` |
//! | [`IntentOp::Link`] | `Link` (`10`) | `8` | `reserved(3) \| handle(16) \| parent(16) \| now_ns(8) \| name_len(2) \| name` |
//!
//! Decoders reject tag/kind mismatches, nonzero reserved bytes, invalid boolean
//! flags, invalid directory entry names, invalid symbolic link targets, unset `SetAttr` fields carrying nonzero
//! bytes, truncation, and trailing garbage.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::dir::{self, MAX_DIR_NAME_LEN};
use crate::fs::{validate_symlink_target, CreateAttrs, SetAttr};
use crate::intent_log::{LogRecordKind, LOG_RECORD_HEADER_LEN};
use crate::objset::ObjHandle;
use crate::types::ObjectId;

/// Lower end of the design-target extent coalescing range (`64 KiB`, §7.1).
pub const COALESCE_MIN_EXTENT_BYTES: usize = 64 * 1024;

/// Default upper bound for coalesced write extents (`256 KiB`, §7.1).
pub const COALESCE_MAX_EXTENT_BYTES: usize = 256 * 1024;

/// Fixed payload header size preceding inline write bytes in [`IntentOp::Write`].
pub const WRITE_OP_HEADER_LEN: usize = 37;

const OP_TAG_WRITE: u8 = 1;
const OP_TAG_TRUNCATE: u8 = 2;
const OP_TAG_CREATE: u8 = 3;
const OP_TAG_UNLINK: u8 = 4;
const OP_TAG_RENAME: u8 = 5;
const OP_TAG_SETATTR: u8 = 6;
const OP_TAG_SYMLINK: u8 = 7;
const OP_TAG_LINK: u8 = 8;

const TRUNCATE_OP_LEN: usize = 33;
const CREATE_OP_HEADER_LEN: usize = 62;
const UNLINK_OP_HEADER_LEN: usize = 30;
const RENAME_OP_HEADER_LEN: usize = 47;
const SETATTR_OP_LEN: usize = 60;
pub(crate) const SYMLINK_OP_HEADER_LEN: usize = 64;
const LINK_OP_HEADER_LEN: usize = 46;

const SETATTR_MODE: u8 = 1 << 0;
const SETATTR_UID: u8 = 1 << 1;
const SETATTR_GID: u8 = 1 << 2;
const SETATTR_FLAGS: u8 = 1 << 3;
const SETATTR_ATIME: u8 = 1 << 4;
const SETATTR_MTIME: u8 = 1 << 5;
const SETATTR_CTIME: u8 = 1 << 6;
const SETATTR_ALL_BITS: u8 = 0x7F;

/// Logical filesystem mutation recorded in the circular intent log for
/// group-commit `fsync` and crash recovery replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentOp {
    /// Inline file-data write extent.
    Write {
        /// Target regular file handle.
        handle: ObjHandle,
        /// Byte offset within the file.
        offset: u64,
        /// Written bytes (non-empty).
        data: Vec<u8>,
        /// Modification/metadata timestamp in nanoseconds.
        now_ns: u64,
    },
    /// File size truncation or extension.
    Truncate {
        /// Target regular file handle.
        handle: ObjHandle,
        /// New logical file size in bytes.
        new_size: u64,
        /// Modification/metadata timestamp in nanoseconds.
        now_ns: u64,
    },
    /// Regular file or empty subdirectory creation.
    Create {
        /// Parent directory handle.
        parent: ObjHandle,
        /// Entry name bytes.
        name: Vec<u8>,
        /// `true` for `mkdir`, `false` for `create`.
        is_dir: bool,
        /// Creation metadata attributes.
        meta: CreateAttrs,
        /// Deterministic handle allocated during the original operation,
        /// verified on replay.
        expected_handle: ObjHandle,
    },
    /// Entry removal (`unlink` or `rmdir`).
    Unlink {
        /// Parent directory handle.
        parent: ObjHandle,
        /// Entry name bytes.
        name: Vec<u8>,
        /// `true` for `rmdir`, `false` for `unlink`.
        is_rmdir: bool,
        /// Timestamp in nanoseconds.
        now_ns: u64,
    },
    /// Atomic same-directory or cross-directory rename.
    Rename {
        /// Source parent directory handle.
        src_dir: ObjHandle,
        /// Source entry name bytes.
        src_name: Vec<u8>,
        /// Destination parent directory handle.
        dst_dir: ObjHandle,
        /// Destination entry name bytes.
        dst_name: Vec<u8>,
        /// Timestamp in nanoseconds.
        now_ns: u64,
    },
    /// Partial metadata attribute update (`setattr`).
    SetAttr {
        /// Target object handle.
        handle: ObjHandle,
        /// Updated metadata fields.
        attr: SetAttr,
    },
    /// Symbolic link creation.
    Symlink {
        /// Parent directory handle.
        parent: ObjHandle,
        /// Entry name bytes.
        name: Vec<u8>,
        /// Path the link points to.
        target: Vec<u8>,
        /// Creation metadata attributes.
        meta: CreateAttrs,
        /// Deterministic handle allocated during the original operation,
        /// verified on replay.
        expected_handle: ObjHandle,
    },
    /// Additional name for an existing object (hard link).
    Link {
        /// Object that gets the name.
        handle: ObjHandle,
        /// Parent directory handle.
        parent: ObjHandle,
        /// Entry name bytes.
        name: Vec<u8>,
        /// Timestamp in nanoseconds.
        now_ns: u64,
    },
}

impl IntentOp {
    /// Returns the matching [`LogRecordKind`] tag for this operation.
    #[inline]
    pub const fn record_kind(&self) -> LogRecordKind {
        match self {
            Self::Write { .. } => LogRecordKind::Write,
            Self::Truncate { .. } => LogRecordKind::Truncate,
            Self::Create { .. } => LogRecordKind::Create,
            Self::Unlink { .. } => LogRecordKind::Unlink,
            Self::Rename { .. } => LogRecordKind::Rename,
            Self::SetAttr { .. } => LogRecordKind::SetAttr,
            Self::Symlink { .. } => LogRecordKind::Symlink,
            Self::Link { .. } => LogRecordKind::Link,
        }
    }
}

/// Errors produced when encoding or decoding an [`IntentOp`] payload.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentOpCodecError {
    /// Payload was empty or shorter than required.
    Truncated,
    /// Payload contained trailing bytes past the decoded operation.
    TrailingBytes,
    /// Payload tag byte did not match a known operation or did not match the
    /// enclosing [`LogRecordKind`].
    KindTagMismatch {
        /// Encoded tag byte inside the payload.
        tag: u8,
        /// Record kind from the enclosing intent-log header.
        kind: LogRecordKind,
    },
    /// Reserved bytes were nonzero.
    NonZeroReserved,
    /// Boolean byte was not `0` or `1`.
    InvalidBool(u8),
    /// `SetAttr` bitmask had undefined bits set.
    InvalidSetAttrMask(u8),
    /// An unset `SetAttr` field carried nonzero bytes.
    NonZeroUnsetField,
    /// Entry name was empty, too long, or failed POSIX component validation.
    InvalidName,
    /// Symbolic link target was empty, too long, or contained a NUL byte.
    InvalidTarget,
    /// Payload field length overflowed `u16` or `u32`.
    LengthOverflow,
}

impl fmt::Display for IntentOpCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("intent-log operation payload is truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes in intent-log operation payload"),
            Self::KindTagMismatch { tag, kind } => {
                write!(
                    f,
                    "intent-log payload tag {tag} does not match record kind {kind:?}"
                )
            }
            Self::NonZeroReserved => f.write_str("nonzero reserved bytes in intent-log payload"),
            Self::InvalidBool(b) => write!(f, "invalid boolean byte in intent-log payload: {b}"),
            Self::InvalidSetAttrMask(m) => {
                write!(f, "invalid SetAttr mask in intent-log payload: {m:#x}")
            }
            Self::NonZeroUnsetField => {
                f.write_str("nonzero bytes in unset SetAttr field in intent-log payload")
            }
            Self::InvalidName => f.write_str("invalid entry name in intent-log payload"),
            Self::InvalidTarget => {
                f.write_str("invalid symbolic link target in intent-log payload")
            }
            Self::LengthOverflow => f.write_str("intent-log payload length overflow"),
        }
    }
}

impl core::error::Error for IntentOpCodecError {}

/// Computes the effective write-coalescing data-byte ceiling for a ring whose
/// half-ring record limit is `max_log_record_bytes`.
///
/// On the default 8 MiB ring (4 MiB half-ring), this returns `configured_max`
/// (default [`COALESCE_MAX_EXTENT_BYTES`], 256 KiB). On tiny test rings, it
/// clamps to the largest write payload that fits inside half the ring so
/// coalescing never artificially forces an unnecessary large-write bypass.
#[inline]
pub const fn effective_coalesce_max_bytes(
    configured_max: usize,
    max_log_record_bytes: usize,
) -> usize {
    let overhead = LOG_RECORD_HEADER_LEN + WRITE_OP_HEADER_LEN;
    let ring_max_data = max_log_record_bytes.saturating_sub(overhead);
    if configured_max < ring_max_data {
        configured_max
    } else {
        ring_max_data
    }
}

/// Coalesces adjacent or overlapping [`IntentOp::Write`] entries targeting the
/// same [`ObjHandle`] into extents up to `max_extent_bytes`, preserving exact
/// chronological overwrite order and never reordering across different handles
/// or metadata operations.
///
/// Single oversized writes (already larger than `max_extent_bytes`) are kept
/// intact so `FS17` large-write bypass can route them through a full TXG commit.
/// Empty writes are dropped.
pub fn coalesce_intent_ops(ops: &[IntentOp], max_extent_bytes: usize) -> Vec<IntentOp> {
    let mut out: Vec<IntentOp> = Vec::with_capacity(ops.len());
    let cap = max_extent_bytes.max(1);

    for op in ops {
        match op {
            IntentOp::Write {
                handle,
                offset,
                data,
                now_ns,
            } => {
                if data.is_empty() {
                    continue;
                }
                let Some(cur_end) = offset.checked_add(data.len() as u64) else {
                    out.push(op.clone());
                    continue;
                };

                let mut merged = false;
                if let Some(IntentOp::Write {
                    handle: prev_handle,
                    offset: prev_offset,
                    data: prev_data,
                    now_ns: prev_now_ns,
                }) = out.last_mut()
                {
                    if *prev_handle == *handle {
                        if let Some(prev_end) = prev_offset.checked_add(prev_data.len() as u64) {
                            let touches_or_overlaps =
                                *offset <= prev_end && *prev_offset <= cur_end;
                            if touches_or_overlaps {
                                let merged_start = (*prev_offset).min(*offset);
                                let merged_end = prev_end.max(cur_end);
                                let merged_len_u64 = merged_end - merged_start;
                                if let Ok(merged_len) = usize::try_from(merged_len_u64) {
                                    if merged_len <= cap {
                                        if *offset == prev_end {
                                            // Fast path: strictly contiguous forward append.
                                            prev_data.extend_from_slice(data);
                                        } else {
                                            let mut combined = vec![0u8; merged_len];
                                            let p_off = (*prev_offset - merged_start) as usize;
                                            let c_off = (*offset - merged_start) as usize;
                                            combined[p_off..p_off + prev_data.len()]
                                                .copy_from_slice(prev_data);
                                            combined[c_off..c_off + data.len()]
                                                .copy_from_slice(data);
                                            *prev_data = combined;
                                            *prev_offset = merged_start;
                                        }
                                        *prev_now_ns = *now_ns;
                                        merged = true;
                                    }
                                }
                            }
                        }
                    }
                }

                if !merged {
                    out.push(op.clone());
                }
            }
            other => out.push(other.clone()),
        }
    }

    out
}

#[inline]
fn push_handle(buf: &mut Vec<u8>, h: ObjHandle) {
    buf.extend_from_slice(&h.id.get().to_le_bytes());
    buf.extend_from_slice(&h.generation.to_le_bytes());
}

fn read_handle(src: &[u8]) -> Result<ObjHandle, IntentOpCodecError> {
    if src.len() < 16 {
        return Err(IntentOpCodecError::Truncated);
    }
    let id = u64::from_le_bytes(src[0..8].try_into().unwrap());
    let generation = u64::from_le_bytes(src[8..16].try_into().unwrap());
    Ok(ObjHandle::new(ObjectId::new(id), generation))
}

fn read_u16(src: &[u8]) -> Result<u16, IntentOpCodecError> {
    if src.len() < 2 {
        return Err(IntentOpCodecError::Truncated);
    }
    Ok(u16::from_le_bytes([src[0], src[1]]))
}

fn read_u32(src: &[u8]) -> Result<u32, IntentOpCodecError> {
    if src.len() < 4 {
        return Err(IntentOpCodecError::Truncated);
    }
    Ok(u32::from_le_bytes([src[0], src[1], src[2], src[3]]))
}

fn read_u64(src: &[u8]) -> Result<u64, IntentOpCodecError> {
    if src.len() < 8 {
        return Err(IntentOpCodecError::Truncated);
    }
    Ok(u64::from_le_bytes(src[0..8].try_into().unwrap()))
}

fn read_bool(b: u8) -> Result<bool, IntentOpCodecError> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(IntentOpCodecError::InvalidBool(other)),
    }
}

fn validate_name(name: &[u8]) -> Result<(), IntentOpCodecError> {
    if name.is_empty() || name.len() > MAX_DIR_NAME_LEN {
        return Err(IntentOpCodecError::InvalidName);
    }
    dir::validate_entry_name(name).map_err(|_| IntentOpCodecError::InvalidName)
}

fn validate_target(target: &[u8]) -> Result<(), IntentOpCodecError> {
    validate_symlink_target(target).map_err(|_| IntentOpCodecError::InvalidTarget)
}

fn push_meta(buf: &mut Vec<u8>, meta: &CreateAttrs) {
    buf.extend_from_slice(&meta.mode.to_le_bytes());
    buf.extend_from_slice(&meta.uid.to_le_bytes());
    buf.extend_from_slice(&meta.gid.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&meta.now_ns.to_le_bytes());
}

/// Reads the 24 bytes written by [`push_meta`].
fn read_meta(src: &[u8]) -> Result<CreateAttrs, IntentOpCodecError> {
    if src[12..16] != [0u8; 4] {
        return Err(IntentOpCodecError::NonZeroReserved);
    }
    Ok(CreateAttrs::new(
        read_u32(&src[0..4])?,
        read_u32(&src[4..8])?,
        read_u32(&src[8..12])?,
        read_u64(&src[16..24])?,
    ))
}

/// Returns the variable-length part of `payload` after checking that it is
/// exactly `tail_len` bytes long.
fn exact_tail(
    payload: &[u8],
    header_len: usize,
    tail_len: usize,
) -> Result<&[u8], IntentOpCodecError> {
    let tail = &payload[header_len..];
    match tail.len() {
        len if len < tail_len => Err(IntentOpCodecError::Truncated),
        len if len > tail_len => Err(IntentOpCodecError::TrailingBytes),
        _ => Ok(tail),
    }
}

/// Encodes `op` into its canonical little-endian payload bytes.
pub fn encode_intent_op(op: &IntentOp) -> Result<Vec<u8>, IntentOpCodecError> {
    let mut buf = Vec::new();
    match op {
        IntentOp::Write {
            handle,
            offset,
            data,
            now_ns,
        } => {
            let data_len =
                u32::try_from(data.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            buf.reserve(WRITE_OP_HEADER_LEN + data.len());
            buf.push(OP_TAG_WRITE);
            push_handle(&mut buf, *handle);
            buf.extend_from_slice(&offset.to_le_bytes());
            buf.extend_from_slice(&now_ns.to_le_bytes());
            buf.extend_from_slice(&data_len.to_le_bytes());
            buf.extend_from_slice(data);
        }
        IntentOp::Truncate {
            handle,
            new_size,
            now_ns,
        } => {
            buf.reserve(TRUNCATE_OP_LEN);
            buf.push(OP_TAG_TRUNCATE);
            push_handle(&mut buf, *handle);
            buf.extend_from_slice(&new_size.to_le_bytes());
            buf.extend_from_slice(&now_ns.to_le_bytes());
        }
        IntentOp::Create {
            parent,
            name,
            is_dir,
            meta,
            expected_handle,
        } => {
            validate_name(name)?;
            let name_len =
                u16::try_from(name.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            buf.reserve(CREATE_OP_HEADER_LEN + name.len());
            buf.push(OP_TAG_CREATE);
            buf.push(u8::from(*is_dir));
            buf.extend_from_slice(&[0u8; 2]);
            push_handle(&mut buf, *parent);
            push_handle(&mut buf, *expected_handle);
            push_meta(&mut buf, meta);
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(name);
        }
        IntentOp::Unlink {
            parent,
            name,
            is_rmdir,
            now_ns,
        } => {
            validate_name(name)?;
            let name_len =
                u16::try_from(name.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            buf.reserve(UNLINK_OP_HEADER_LEN + name.len());
            buf.push(OP_TAG_UNLINK);
            buf.push(u8::from(*is_rmdir));
            buf.extend_from_slice(&[0u8; 2]);
            push_handle(&mut buf, *parent);
            buf.extend_from_slice(&now_ns.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(name);
        }
        IntentOp::Rename {
            src_dir,
            src_name,
            dst_dir,
            dst_name,
            now_ns,
        } => {
            validate_name(src_name)?;
            validate_name(dst_name)?;
            let src_len =
                u16::try_from(src_name.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            let dst_len =
                u16::try_from(dst_name.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            buf.reserve(RENAME_OP_HEADER_LEN + src_name.len() + dst_name.len());
            buf.push(OP_TAG_RENAME);
            buf.extend_from_slice(&[0u8; 2]);
            push_handle(&mut buf, *src_dir);
            push_handle(&mut buf, *dst_dir);
            buf.extend_from_slice(&now_ns.to_le_bytes());
            buf.extend_from_slice(&src_len.to_le_bytes());
            buf.extend_from_slice(&dst_len.to_le_bytes());
            buf.extend_from_slice(src_name);
            buf.extend_from_slice(dst_name);
        }
        IntentOp::Symlink {
            parent,
            name,
            target,
            meta,
            expected_handle,
        } => {
            validate_name(name)?;
            validate_target(target)?;
            buf.reserve(SYMLINK_OP_HEADER_LEN + name.len() + target.len());
            buf.push(OP_TAG_SYMLINK);
            buf.extend_from_slice(&[0u8; 3]);
            push_handle(&mut buf, *parent);
            push_handle(&mut buf, *expected_handle);
            push_meta(&mut buf, meta);
            for part in [name, target] {
                let len =
                    u16::try_from(part.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
                buf.extend_from_slice(&len.to_le_bytes());
            }
            buf.extend_from_slice(name);
            buf.extend_from_slice(target);
        }
        IntentOp::Link {
            handle,
            parent,
            name,
            now_ns,
        } => {
            validate_name(name)?;
            let name_len =
                u16::try_from(name.len()).map_err(|_| IntentOpCodecError::LengthOverflow)?;
            buf.reserve(LINK_OP_HEADER_LEN + name.len());
            buf.push(OP_TAG_LINK);
            buf.extend_from_slice(&[0u8; 3]);
            push_handle(&mut buf, *handle);
            push_handle(&mut buf, *parent);
            buf.extend_from_slice(&now_ns.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(name);
        }
        IntentOp::SetAttr { handle, attr } => {
            let mut mask = 0u8;
            if attr.mode.is_some() {
                mask |= SETATTR_MODE;
            }
            if attr.uid.is_some() {
                mask |= SETATTR_UID;
            }
            if attr.gid.is_some() {
                mask |= SETATTR_GID;
            }
            if attr.flags.is_some() {
                mask |= SETATTR_FLAGS;
            }
            if attr.atime_ns.is_some() {
                mask |= SETATTR_ATIME;
            }
            if attr.mtime_ns.is_some() {
                mask |= SETATTR_MTIME;
            }
            if attr.ctime_ns.is_some() {
                mask |= SETATTR_CTIME;
            }
            buf.reserve(SETATTR_OP_LEN);
            buf.push(OP_TAG_SETATTR);
            buf.push(mask);
            buf.extend_from_slice(&[0u8; 2]);
            push_handle(&mut buf, *handle);
            buf.extend_from_slice(&attr.mode.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.uid.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.gid.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.flags.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.atime_ns.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.mtime_ns.unwrap_or(0).to_le_bytes());
            buf.extend_from_slice(&attr.ctime_ns.unwrap_or(0).to_le_bytes());
        }
    }
    Ok(buf)
}

/// Decodes and strictly validates an [`IntentOp`] from a verified intent-log
/// record's `(kind, payload)`.
pub fn decode_intent_op(
    kind: LogRecordKind,
    payload: &[u8],
) -> Result<IntentOp, IntentOpCodecError> {
    let Some(&tag) = payload.first() else {
        return Err(IntentOpCodecError::Truncated);
    };
    let expected_tag = match kind {
        LogRecordKind::Write => OP_TAG_WRITE,
        LogRecordKind::Truncate => OP_TAG_TRUNCATE,
        LogRecordKind::Create => OP_TAG_CREATE,
        LogRecordKind::Unlink => OP_TAG_UNLINK,
        LogRecordKind::Rename => OP_TAG_RENAME,
        LogRecordKind::SetAttr => OP_TAG_SETATTR,
        LogRecordKind::Symlink => OP_TAG_SYMLINK,
        LogRecordKind::Link => OP_TAG_LINK,
        LogRecordKind::PunchHole | LogRecordKind::Raw => {
            return Err(IntentOpCodecError::KindTagMismatch { tag, kind })
        }
    };
    if tag != expected_tag {
        return Err(IntentOpCodecError::KindTagMismatch { tag, kind });
    }

    match tag {
        OP_TAG_WRITE => {
            if payload.len() < WRITE_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            let handle = read_handle(&payload[1..17])?;
            let offset = read_u64(&payload[17..25])?;
            let now_ns = read_u64(&payload[25..33])?;
            let data_len = read_u32(&payload[33..37])? as usize;
            let expected_len = WRITE_OP_HEADER_LEN
                .checked_add(data_len)
                .ok_or(IntentOpCodecError::LengthOverflow)?;
            if payload.len() < expected_len {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload.len() != expected_len {
                return Err(IntentOpCodecError::TrailingBytes);
            }
            Ok(IntentOp::Write {
                handle,
                offset,
                data: payload[WRITE_OP_HEADER_LEN..].to_vec(),
                now_ns,
            })
        }
        OP_TAG_TRUNCATE => {
            if payload.len() < TRUNCATE_OP_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload.len() != TRUNCATE_OP_LEN {
                return Err(IntentOpCodecError::TrailingBytes);
            }
            let handle = read_handle(&payload[1..17])?;
            let new_size = read_u64(&payload[17..25])?;
            let now_ns = read_u64(&payload[25..33])?;
            Ok(IntentOp::Truncate {
                handle,
                new_size,
                now_ns,
            })
        }
        OP_TAG_CREATE => {
            if payload.len() < CREATE_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            let is_dir = read_bool(payload[1])?;
            if payload[2..4] != [0u8; 2] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let parent = read_handle(&payload[4..20])?;
            let expected_handle = read_handle(&payload[20..36])?;
            let meta = read_meta(&payload[36..60])?;
            let name_len = read_u16(&payload[60..62])? as usize;
            let name = exact_tail(payload, CREATE_OP_HEADER_LEN, name_len)?;
            validate_name(name)?;
            Ok(IntentOp::Create {
                parent,
                name: name.to_vec(),
                is_dir,
                meta,
                expected_handle,
            })
        }
        OP_TAG_UNLINK => {
            if payload.len() < UNLINK_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            let is_rmdir = read_bool(payload[1])?;
            if payload[2..4] != [0u8; 2] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let parent = read_handle(&payload[4..20])?;
            let now_ns = read_u64(&payload[20..28])?;
            let name_len = read_u16(&payload[28..30])? as usize;
            let expected_len = UNLINK_OP_HEADER_LEN
                .checked_add(name_len)
                .ok_or(IntentOpCodecError::LengthOverflow)?;
            if payload.len() < expected_len {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload.len() != expected_len {
                return Err(IntentOpCodecError::TrailingBytes);
            }
            let name = &payload[UNLINK_OP_HEADER_LEN..];
            validate_name(name)?;
            Ok(IntentOp::Unlink {
                parent,
                name: name.to_vec(),
                is_rmdir,
                now_ns,
            })
        }
        OP_TAG_RENAME => {
            if payload.len() < RENAME_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload[1..3] != [0u8; 2] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let src_dir = read_handle(&payload[3..19])?;
            let dst_dir = read_handle(&payload[19..35])?;
            let now_ns = read_u64(&payload[35..43])?;
            let src_len = read_u16(&payload[43..45])? as usize;
            let dst_len = read_u16(&payload[45..47])? as usize;
            let expected_len = RENAME_OP_HEADER_LEN
                .checked_add(src_len)
                .and_then(|n| n.checked_add(dst_len))
                .ok_or(IntentOpCodecError::LengthOverflow)?;
            if payload.len() < expected_len {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload.len() != expected_len {
                return Err(IntentOpCodecError::TrailingBytes);
            }
            let src_name = &payload[RENAME_OP_HEADER_LEN..RENAME_OP_HEADER_LEN + src_len];
            let dst_name = &payload[RENAME_OP_HEADER_LEN + src_len..];
            validate_name(src_name)?;
            validate_name(dst_name)?;
            Ok(IntentOp::Rename {
                src_dir,
                src_name: src_name.to_vec(),
                dst_dir,
                dst_name: dst_name.to_vec(),
                now_ns,
            })
        }
        OP_TAG_SYMLINK => {
            if payload.len() < SYMLINK_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload[1..4] != [0u8; 3] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let parent = read_handle(&payload[4..20])?;
            let expected_handle = read_handle(&payload[20..36])?;
            let meta = read_meta(&payload[36..60])?;
            let name_len = read_u16(&payload[60..62])? as usize;
            let target_len = read_u16(&payload[62..64])? as usize;
            let tail = exact_tail(payload, SYMLINK_OP_HEADER_LEN, name_len + target_len)?;
            let (name, target) = tail.split_at(name_len);
            validate_name(name)?;
            validate_target(target)?;
            Ok(IntentOp::Symlink {
                parent,
                name: name.to_vec(),
                target: target.to_vec(),
                meta,
                expected_handle,
            })
        }
        OP_TAG_LINK => {
            if payload.len() < LINK_OP_HEADER_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload[1..4] != [0u8; 3] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let name_len = read_u16(&payload[44..46])? as usize;
            let name = exact_tail(payload, LINK_OP_HEADER_LEN, name_len)?;
            validate_name(name)?;
            Ok(IntentOp::Link {
                handle: read_handle(&payload[4..20])?,
                parent: read_handle(&payload[20..36])?,
                name: name.to_vec(),
                now_ns: read_u64(&payload[36..44])?,
            })
        }
        OP_TAG_SETATTR => {
            if payload.len() < SETATTR_OP_LEN {
                return Err(IntentOpCodecError::Truncated);
            }
            if payload.len() != SETATTR_OP_LEN {
                return Err(IntentOpCodecError::TrailingBytes);
            }
            let mask = payload[1];
            if mask & !SETATTR_ALL_BITS != 0 {
                return Err(IntentOpCodecError::InvalidSetAttrMask(mask));
            }
            if payload[2..4] != [0u8; 2] {
                return Err(IntentOpCodecError::NonZeroReserved);
            }
            let handle = read_handle(&payload[4..20])?;
            let raw_mode = read_u32(&payload[20..24])?;
            let raw_uid = read_u32(&payload[24..28])?;
            let raw_gid = read_u32(&payload[28..32])?;
            let raw_flags = read_u32(&payload[32..36])?;
            let raw_atime = read_u64(&payload[36..44])?;
            let raw_mtime = read_u64(&payload[44..52])?;
            let raw_ctime = read_u64(&payload[52..60])?;

            let mode = if mask & SETATTR_MODE != 0 {
                Some(raw_mode)
            } else if raw_mode == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let uid = if mask & SETATTR_UID != 0 {
                Some(raw_uid)
            } else if raw_uid == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let gid = if mask & SETATTR_GID != 0 {
                Some(raw_gid)
            } else if raw_gid == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let flags = if mask & SETATTR_FLAGS != 0 {
                Some(raw_flags)
            } else if raw_flags == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let atime_ns = if mask & SETATTR_ATIME != 0 {
                Some(raw_atime)
            } else if raw_atime == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let mtime_ns = if mask & SETATTR_MTIME != 0 {
                Some(raw_mtime)
            } else if raw_mtime == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };
            let ctime_ns = if mask & SETATTR_CTIME != 0 {
                Some(raw_ctime)
            } else if raw_ctime == 0 {
                None
            } else {
                return Err(IntentOpCodecError::NonZeroUnsetField);
            };

            Ok(IntentOp::SetAttr {
                handle,
                attr: SetAttr {
                    mode,
                    uid,
                    gid,
                    flags,
                    atime_ns,
                    mtime_ns,
                    ctime_ns,
                },
            })
        }
        _ => Err(IntentOpCodecError::KindTagMismatch { tag, kind }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn h(id: u64, gen: u64) -> ObjHandle {
        ObjHandle::new(ObjectId::new(id), gen)
    }

    #[test]
    fn intent_op_codec_round_trips_all_variants() {
        let cases = [
            IntentOp::Write {
                handle: h(2, 5),
                offset: 4096,
                data: b"hello coalesced log".to_vec(),
                now_ns: 1001,
            },
            IntentOp::Truncate {
                handle: h(2, 5),
                new_size: 12345,
                now_ns: 1002,
            },
            IntentOp::Create {
                parent: h(1, 1),
                name: b"file.txt".to_vec(),
                is_dir: false,
                meta: CreateAttrs::new(0o100_644, 1000, 1001, 1003),
                expected_handle: h(3, 6),
            },
            IntentOp::Create {
                parent: h(1, 1),
                name: b"subdir".to_vec(),
                is_dir: true,
                meta: CreateAttrs::new(0o040_755, 0, 0, 1004),
                expected_handle: h(4, 7),
            },
            IntentOp::Unlink {
                parent: h(1, 1),
                name: b"old.txt".to_vec(),
                is_rmdir: false,
                now_ns: 1005,
            },
            IntentOp::Unlink {
                parent: h(1, 1),
                name: b"olddir".to_vec(),
                is_rmdir: true,
                now_ns: 1006,
            },
            IntentOp::Rename {
                src_dir: h(1, 1),
                src_name: b"a".to_vec(),
                dst_dir: h(4, 7),
                dst_name: b"b".to_vec(),
                now_ns: 1007,
            },
            IntentOp::SetAttr {
                handle: h(2, 5),
                attr: SetAttr {
                    mode: Some(0o100_600),
                    uid: None,
                    gid: Some(42),
                    flags: Some(9),
                    atime_ns: None,
                    mtime_ns: Some(2000),
                    ctime_ns: Some(2001),
                },
            },
            IntentOp::Symlink {
                parent: h(1, 1),
                name: b"link".to_vec(),
                target: b"../some where/file".to_vec(),
                meta: CreateAttrs::new(0o120_777, 1000, 1001, 1008),
                expected_handle: h(5, 8),
            },
            IntentOp::Link {
                handle: h(2, 5),
                parent: h(4, 7),
                name: b"other name".to_vec(),
                now_ns: 1009,
            },
        ];

        for op in &cases {
            let encoded = encode_intent_op(op).unwrap();
            let decoded = decode_intent_op(op.record_kind(), &encoded).unwrap();
            assert_eq!(&decoded, op);

            // Every cut and every extra byte is noticed.
            for len in 0..encoded.len() {
                assert_eq!(
                    decode_intent_op(op.record_kind(), &encoded[..len]),
                    Err(IntentOpCodecError::Truncated)
                );
            }
            let longer = [&encoded[..], &[0]].concat();
            assert_eq!(
                decode_intent_op(op.record_kind(), &longer),
                Err(IntentOpCodecError::TrailingBytes)
            );
        }
    }

    #[test]
    fn intent_op_codec_rejects_malformed_payloads() {
        let write = IntentOp::Write {
            handle: h(2, 2),
            offset: 0,
            data: b"abc".to_vec(),
            now_ns: 10,
        };
        let enc = encode_intent_op(&write).unwrap();
        assert_eq!(
            decode_intent_op(LogRecordKind::Write, &[]),
            Err(IntentOpCodecError::Truncated)
        );
        assert_eq!(
            decode_intent_op(LogRecordKind::Truncate, &enc),
            Err(IntentOpCodecError::KindTagMismatch {
                tag: OP_TAG_WRITE,
                kind: LogRecordKind::Truncate,
            })
        );
        assert_eq!(
            decode_intent_op(LogRecordKind::Write, &enc[..enc.len() - 1]),
            Err(IntentOpCodecError::Truncated)
        );
        let mut trailing = enc.clone();
        trailing.push(0);
        assert_eq!(
            decode_intent_op(LogRecordKind::Write, &trailing),
            Err(IntentOpCodecError::TrailingBytes)
        );
        assert_eq!(
            decode_intent_op(LogRecordKind::Raw, &enc),
            Err(IntentOpCodecError::KindTagMismatch {
                tag: OP_TAG_WRITE,
                kind: LogRecordKind::Raw,
            })
        );

        let create = IntentOp::Create {
            parent: h(1, 1),
            name: b"ok".to_vec(),
            is_dir: false,
            meta: CreateAttrs::new(0o100_644, 0, 0, 1),
            expected_handle: h(2, 2),
        };
        let mut bad_create = encode_intent_op(&create).unwrap();
        bad_create[1] = 2;
        assert_eq!(
            decode_intent_op(LogRecordKind::Create, &bad_create),
            Err(IntentOpCodecError::InvalidBool(2))
        );
        bad_create[1] = 0;
        bad_create[2] = 1;
        assert_eq!(
            decode_intent_op(LogRecordKind::Create, &bad_create),
            Err(IntentOpCodecError::NonZeroReserved)
        );

        let setattr = IntentOp::SetAttr {
            handle: h(2, 2),
            attr: SetAttr {
                mode: Some(0o644),
                ..SetAttr::default()
            },
        };
        let mut bad_sa = encode_intent_op(&setattr).unwrap();
        bad_sa[1] |= 0x80;
        assert_eq!(
            decode_intent_op(LogRecordKind::SetAttr, &bad_sa),
            Err(IntentOpCodecError::InvalidSetAttrMask(0x81))
        );
        bad_sa[1] = SETATTR_MODE;
        bad_sa[24] = 1; // uid unset but nonzero
        assert_eq!(
            decode_intent_op(LogRecordKind::SetAttr, &bad_sa),
            Err(IntentOpCodecError::NonZeroUnsetField)
        );

        let symlink = IntentOp::Symlink {
            parent: h(1, 1),
            name: b"l".to_vec(),
            target: b"t".to_vec(),
            meta: CreateAttrs::new(0o120_777, 0, 0, 1),
            expected_handle: h(2, 2),
        };
        let link = IntentOp::Link {
            handle: h(2, 2),
            parent: h(1, 1),
            name: b"l".to_vec(),
            now_ns: 1,
        };
        for op in [&symlink, &link] {
            let mut bad = encode_intent_op(op).unwrap();
            bad[3] = 1;
            let kind = op.record_kind();
            assert_eq!(
                decode_intent_op(kind, &bad),
                Err(IntentOpCodecError::NonZeroReserved)
            );
        }
        let mut bad_target = encode_intent_op(&symlink).unwrap();
        *bad_target.last_mut().unwrap() = 0;
        assert_eq!(
            decode_intent_op(LogRecordKind::Symlink, &bad_target),
            Err(IntentOpCodecError::InvalidTarget)
        );

        // Display smoke check.
        assert!(!format!("{}", IntentOpCodecError::InvalidName).is_empty());
    }

    #[test]
    fn coalesce_merges_64k_to_256k_and_preserves_overlaps_and_barriers() {
        // 100 sequential 4 KiB writes (400 KiB total) -> [256 KiB, 144 KiB].
        let mut seq = Vec::new();
        for i in 0..100u64 {
            seq.push(IntentOp::Write {
                handle: h(2, 2),
                offset: i * 4096,
                data: vec![i as u8; 4096],
                now_ns: 100 + i,
            });
        }
        let coalesced = coalesce_intent_ops(&seq, COALESCE_MAX_EXTENT_BYTES);
        assert_eq!(coalesced.len(), 2);
        match (&coalesced[0], &coalesced[1]) {
            (
                IntentOp::Write {
                    offset: o0,
                    data: d0,
                    now_ns: t0,
                    ..
                },
                IntentOp::Write {
                    offset: o1,
                    data: d1,
                    now_ns: t1,
                    ..
                },
            ) => {
                assert_eq!(*o0, 0);
                assert_eq!(d0.len(), COALESCE_MAX_EXTENT_BYTES);
                assert_eq!(*t0, 163);
                assert_eq!(*o1, COALESCE_MAX_EXTENT_BYTES as u64);
                assert_eq!(d1.len(), 36 * 4096);
                assert_eq!(*t1, 199);
                assert_eq!(d0[0], 0);
                assert_eq!(d0[63 * 4096], 63);
                assert_eq!(d1[0], 64);
                assert_eq!(d1[35 * 4096], 99);
            }
            _ => panic!("expected two coalesced Write ops"),
        }

        // Overlapping + reverse-adjacent writes preserve exact chronological overwrite order.
        let overlaps = [
            IntentOp::Write {
                handle: h(2, 2),
                offset: 2,
                data: b"BBBBBBBB".to_vec(), // [2..10)
                now_ns: 1,
            },
            IntentOp::Write {
                handle: h(2, 2),
                offset: 0,
                data: b"AAAA".to_vec(), // [0..4) overwrites [2..4)
                now_ns: 2,
            },
            IntentOp::Write {
                handle: h(2, 2),
                offset: 6,
                data: b"CC".to_vec(), // [6..8)
                now_ns: 3,
            },
        ];
        let merged = coalesce_intent_ops(&overlaps, COALESCE_MAX_EXTENT_BYTES);
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0],
            IntentOp::Write {
                handle: h(2, 2),
                offset: 0,
                data: b"AAAABBCCBB".to_vec(),
                now_ns: 3,
            }
        );

        // Intervening metadata op prevents coalescing across barrier; empty writes dropped.
        let barrier = [
            IntentOp::Write {
                handle: h(2, 2),
                offset: 0,
                data: b"1111".to_vec(),
                now_ns: 1,
            },
            IntentOp::Write {
                handle: h(2, 2),
                offset: 4,
                data: Vec::new(),
                now_ns: 2,
            },
            IntentOp::Truncate {
                handle: h(2, 2),
                new_size: 2,
                now_ns: 3,
            },
            IntentOp::Write {
                handle: h(2, 2),
                offset: 2,
                data: b"2222".to_vec(),
                now_ns: 4,
            },
        ];
        let after_barrier = coalesce_intent_ops(&barrier, COALESCE_MAX_EXTENT_BYTES);
        assert_eq!(after_barrier.len(), 3);
        assert!(matches!(after_barrier[0], IntentOp::Write { .. }));
        assert!(matches!(after_barrier[1], IntentOp::Truncate { .. }));
        assert!(matches!(after_barrier[2], IntentOp::Write { .. }));

        // Disjoint writes on same handle are NOT merged (no hole zero-fill clobbering).
        let disjoint = [
            IntentOp::Write {
                handle: h(2, 2),
                offset: 0,
                data: b"aa".to_vec(),
                now_ns: 1,
            },
            IntentOp::Write {
                handle: h(2, 2),
                offset: 10,
                data: b"bb".to_vec(),
                now_ns: 2,
            },
        ];
        assert_eq!(
            coalesce_intent_ops(&disjoint, COALESCE_MAX_EXTENT_BYTES).len(),
            2
        );

        // Effective cap clamps to half-ring minus overhead on tiny rings.
        assert_eq!(
            effective_coalesce_max_bytes(COALESCE_MAX_EXTENT_BYTES, 4 * 1024 * 1024),
            COALESCE_MAX_EXTENT_BYTES
        );
        assert_eq!(
            effective_coalesce_max_bytes(COALESCE_MAX_EXTENT_BYTES, 16 * 1024),
            16 * 1024 - LOG_RECORD_HEADER_LEN - WRITE_OP_HEADER_LEN
        );
    }
}
