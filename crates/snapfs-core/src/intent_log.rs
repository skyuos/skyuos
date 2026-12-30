//! Circular intent-log record format, keyed BLAKE3-128 MAC, per-session
//! `log_key` commitment, group append, and large-write bypass
//! (`docs/skyuos-design.md` §6.4).
//!
//! ## On-Disk Record Format
//!
//! Every intent-log record starts on a 4 KiB block boundary inside the circular
//! ring `[layout.log_start(), layout.log_end())` and occupies
//! `len_blocks = ceil((64 + payload_len) / 4096)` contiguous ring blocks
//! (wrapping modulo `layout.log_blocks()`). Trailing bytes in the final block
//! past `64 + payload_len` must be zero.
//!
//! Fixed 64-byte little-endian header:
//!
//! | Offset | Size | Field | Encoding |
//! | :--- | :--- | :--- | :--- |
//! | 0 | 8 | `magic` | `*b"SKYUIL01"` |
//! | 8 | 2 | `version` | `u16` LE (`1`) |
//! | 10 | 1 | `kind` | `u8` ([`LogRecordKind`]) |
//! | 11 | 1 | `flags` | `u8` (must be `0`) |
//! | 12 | 4 | `payload_len` | `u32` LE |
//! | 16 | 8 | `seq` | `u64` LE (monotonic sequence number) |
//! | 24 | 8 | `txg` | `u64` LE (`>= 1`) |
//! | 32 | 8 | `start_block` | `u64` LE (ring-relative offset `< log_num_blocks`) |
//! | 40 | 4 | `len_blocks` | `u32` LE (`ceil((64 + payload_len) / 4096)`) |
//! | 44 | 4 | `reserved` | zero |
//! | 48 | 16 | `mac` | keyed BLAKE3-128 under `log_key` |
//!
//! The 128-bit MAC is the first 16 bytes of
//! `blake3::Hasher::new_keyed(&log_key)` over
//! [`DOMAIN_INTENT_LOG`] || `header[0..48]` || `payload[0..payload_len]`,
//! binding each record to its `seq`, `start_block`, header metadata, and
//! inline payload. MAC verification is constant-time and all-zero keys are
//! always rejected.
//!
//! ## Session Key & Durability Contract
//!
//! - [`IntentLogWriter::new`] starts with `key_committed = false` and refuses
//!   every append with [`IntentLogError::LogKeyNotCommitted`] until
//!   [`IntentLogWriter::rotate_and_commit_log_key`] durably commits a non-zero
//!   256-bit `log_key` in the uberblock via [`Pool::commit_txg`]
//!   (`tree blocks -> FLUSH -> uberblock -> FLUSH`).
//! - Records whose encoded size (`64 + payload_len`) strictly exceeds half the
//!   ring (`ring_bytes / 2`) return [`AppendOutcome::BypassRequired`] without
//!   writing to the ring or advancing `seq` / `write_head_block`.
//! - Group appends enforce no overwrite at or past the durable watermark
//!   ([`IntentLogError::LogRingFull`]), write the packed group in ring order
//!   (single [`BlockIo::write_blocks`] when contiguous, tail then head when
//!   wrapping), and issue a single [`BlockIo::flush`]. Any write or flush error
//!   immediately latches [`VolumeState::Failed`] on the [`Pool`] and writer so
//!   no partial or unflushed record is ever acknowledged.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::block_io::BlockIo;
use crate::txg::{Pool, TxgError, VolumeState};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::{PoolLayout, Uberblock};

/// Magic bytes identifying a SnapFS intent-log record header.
pub const LOG_RECORD_MAGIC: [u8; 8] = *b"SKYUIL01";

/// On-disk intent-log record header version.
pub const LOG_RECORD_VERSION: u16 = 1;

/// Fixed byte length of the intent-log record header (including the 16-byte MAC).
pub const LOG_RECORD_HEADER_LEN: usize = 64;

/// Byte length of the header prefix covered before the payload and MAC field.
pub const LOG_HEADER_MAC_PREFIX_LEN: usize = 48;

/// Length in bytes of the keyed BLAKE3-128 record MAC.
pub const LOG_MAC_LEN: usize = 16;

/// Length in bytes of the per-session 256-bit intent-log MAC key.
pub const LOG_KEY_LEN: usize = 32;

/// Domain separation tag mixed into every keyed BLAKE3-128 intent-log MAC.
pub const DOMAIN_INTENT_LOG: &[u8] = b"snapfs/intent-log/v1\0";

const HDR_MAGIC_RANGE: core::ops::Range<usize> = 0..8;
const HDR_VERSION_RANGE: core::ops::Range<usize> = 8..10;
const HDR_KIND_OFFSET: usize = 10;
const HDR_FLAGS_OFFSET: usize = 11;
const HDR_PAYLOAD_LEN_RANGE: core::ops::Range<usize> = 12..16;
const HDR_SEQ_RANGE: core::ops::Range<usize> = 16..24;
const HDR_TXG_RANGE: core::ops::Range<usize> = 24..32;
const HDR_START_BLOCK_RANGE: core::ops::Range<usize> = 32..40;
const HDR_LEN_BLOCKS_RANGE: core::ops::Range<usize> = 40..44;
const HDR_RESERVED_RANGE: core::ops::Range<usize> = 44..48;
const HDR_MAC_RANGE: core::ops::Range<usize> = 48..64;

/// Intent-log record operation kind tag stored at header byte offset 10.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LogRecordKind {
    /// Inline file-data write extent (`1`).
    Write = 1,
    /// Object truncate or size update (`2`).
    Truncate = 2,
    /// Object or directory entry creation (`3`).
    Create = 3,
    /// Directory entry unlink or object removal (`4`).
    Unlink = 4,
    /// Directory entry rename (`5`).
    Rename = 5,
    /// Object attribute update (`6`).
    SetAttr = 6,
    /// Sparse hole punch (`7`).
    PunchHole = 7,
    /// Generic caller-defined payload (`8`).
    Raw = 8,
    /// Symbolic link creation (`9`).
    Symlink = 9,
    /// Additional directory entry for an existing object (`10`).
    Link = 10,
}

impl LogRecordKind {
    /// Converts a raw byte tag into a [`LogRecordKind`], returning `None` if unknown.
    #[inline]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::Write),
            2 => Some(Self::Truncate),
            3 => Some(Self::Create),
            4 => Some(Self::Unlink),
            5 => Some(Self::Rename),
            6 => Some(Self::SetAttr),
            7 => Some(Self::PunchHole),
            8 => Some(Self::Raw),
            9 => Some(Self::Symlink),
            10 => Some(Self::Link),
            _ => None,
        }
    }

    /// Returns the raw on-disk byte tag for this record kind.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Errors produced by intent-log encoding, decoding, key management, and append.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentLogError {
    /// Volume permanently entered [`VolumeState::Failed`] after a prior write or flush error.
    VolumeFailed,
    /// Supplied `log_key` was all zeros.
    ZeroLogKey,
    /// Attempted to append before a non-zero `log_key` was durably committed in an uberblock.
    LogKeyNotCommitted,
    /// Record magic did not equal [`LOG_RECORD_MAGIC`].
    BadMagic([u8; 8]),
    /// Record version did not equal [`LOG_RECORD_VERSION`].
    UnsupportedVersion(u16),
    /// Record kind tag was unknown.
    UnknownKind(u8),
    /// Record header contained nonzero undefined flag bits.
    InvalidFlags(u8),
    /// Record header reserved bytes (`[44..48]`) were nonzero.
    InvalidReservedBytes,
    /// Record TXG was `0`.
    InvalidTxg(Txg),
    /// Record TXG did not match the pool's open `curr_txg`.
    TxgMismatch {
        /// TXG supplied by the caller.
        found: Txg,
        /// Open transaction group on the pool (`pool.curr_txg()`).
        expected: Txg,
    },
    /// Decoded `len_blocks` did not match `ceil((64 + payload_len) / 4096)`.
    InvalidLenBlocks {
        /// Encoded block count read from the header.
        len_blocks: u32,
        /// Expected block count derived from `payload_len`.
        expected: u32,
    },
    /// Record payload or encoded size overflowed `u32` or `usize`.
    RecordTooLarge,
    /// Input buffer was shorter than required for the header or block-aligned record.
    TruncatedRecord,
    /// Input buffer contained trailing bytes past the decoded record.
    TrailingBytes,
    /// Trailing padding bytes in the record's final block were nonzero.
    NonZeroPadding,
    /// Record header `start_block` did not match the expected ring-relative offset.
    StartBlockMismatch {
        /// Offset recorded inside the header.
        found: u64,
        /// Expected ring-relative offset.
        expected: u64,
    },
    /// Keyed BLAKE3-128 MAC verification failed.
    MacMismatch,
    /// Output buffer supplied to `encode_record_into` was too small.
    BufferTooSmall {
        /// Required block-aligned byte length.
        needed: usize,
        /// Available slice length.
        available: usize,
    },
    /// Ring head or layout did not match the pool or `BlockIo` device capacity.
    LayoutMismatch,
    /// Ring-relative block offset was not strictly less than `layout.log_blocks()`.
    InvalidLogHeadBlock {
        /// Ring-relative offset.
        head: u64,
        /// Intent log length in 4 KiB blocks.
        log_blocks: u64,
    },
    /// Appending the group would overwrite ring space at or past the durable watermark.
    ///
    /// Callers should force a TXG commit (`FS11` / §6.4 / §6.6) and retry.
    LogRingFull {
        /// Blocks required for the group append.
        needed_blocks: u64,
        /// Reusable blocks currently available below the durable watermark.
        free_blocks: u64,
    },
    /// Sequence number counter would overflow `u64`.
    SeqOverflow,
    /// Attempted to rotate `log_key` while uncheckpointed records remain in the ring.
    UncheckpointedRecords,
    /// Durable watermark update did not match a tracked uncheckpointed record boundary.
    InvalidWatermark {
        /// Watermark sequence number received from the uberblock.
        seq: u64,
        /// Watermark head block received from the uberblock.
        head_block: u64,
    },
    /// Underlying [`BlockIo`] error during ring write or flush.
    Io(BlockIoError),
    /// Error returned by [`Pool`] during key rotation or commit.
    Txg(TxgError),
}

impl fmt::Display for IntentLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VolumeFailed => f.write_str("volume is permanently failed"),
            Self::ZeroLogKey => f.write_str("intent-log key must not be all zeros"),
            Self::LogKeyNotCommitted => {
                f.write_str("intent-log key has not been durably committed in an uberblock")
            }
            Self::BadMagic(magic) => write!(f, "bad intent-log record magic: {magic:?}"),
            Self::UnsupportedVersion(ver) => {
                write!(f, "unsupported intent-log record version: {ver}")
            }
            Self::UnknownKind(kind) => write!(f, "unknown intent-log record kind: {kind}"),
            Self::InvalidFlags(flags) => {
                write!(f, "invalid intent-log record flags: {flags:#x}")
            }
            Self::InvalidReservedBytes => {
                f.write_str("nonzero reserved bytes in intent-log record header")
            }
            Self::InvalidTxg(txg) => {
                write!(f, "invalid intent-log record txg: {}", txg.get())
            }
            Self::TxgMismatch { found, expected } => write!(
                f,
                "intent-log record txg {} does not match pool curr_txg {}",
                found.get(),
                expected.get()
            ),
            Self::InvalidLenBlocks {
                len_blocks,
                expected,
            } => write!(
                f,
                "intent-log record len_blocks {len_blocks} does not match expected {expected}"
            ),
            Self::RecordTooLarge => f.write_str("intent-log record size overflow"),
            Self::TruncatedRecord => f.write_str("intent-log record buffer is truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes after intent-log record"),
            Self::NonZeroPadding => {
                f.write_str("nonzero trailing padding in intent-log record block")
            }
            Self::StartBlockMismatch { found, expected } => write!(
                f,
                "intent-log start_block mismatch: found {found}, expected {expected}"
            ),
            Self::MacMismatch => f.write_str("intent-log record keyed BLAKE3-128 MAC mismatch"),
            Self::BufferTooSmall { needed, available } => write!(
                f,
                "intent-log encode buffer too small: need {needed} bytes, have {available}"
            ),
            Self::LayoutMismatch => {
                f.write_str("intent-log layout does not match pool or device capacity")
            }
            Self::InvalidLogHeadBlock { head, log_blocks } => write!(
                f,
                "intent-log head block {head} out of range for log_blocks {log_blocks}"
            ),
            Self::LogRingFull {
                needed_blocks,
                free_blocks,
            } => write!(
                f,
                "intent-log ring full: need {needed_blocks} blocks, only {free_blocks} free"
            ),
            Self::SeqOverflow => f.write_str("intent-log sequence number overflowed u64"),
            Self::UncheckpointedRecords => {
                f.write_str("cannot rotate intent-log key while uncheckpointed records remain")
            }
            Self::InvalidWatermark { seq, head_block } => write!(
                f,
                "intent-log watermark (seq={seq}, head={head_block}) does not match record boundary"
            ),
            Self::Io(err) => write!(f, "intent-log block I/O error: {err}"),
            Self::Txg(err) => write!(f, "intent-log TXG error: {err}"),
        }
    }
}

impl core::error::Error for IntentLogError {}

impl From<BlockIoError> for IntentLogError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<TxgError> for IntentLogError {
    #[inline]
    fn from(err: TxgError) -> Self {
        Self::Txg(err)
    }
}

/// Decoded fixed-size 64-byte intent-log record header.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogRecordHeader {
    /// On-disk format version (always [`LOG_RECORD_VERSION`]).
    pub version: u16,
    /// Record operation kind.
    pub kind: LogRecordKind,
    /// Header flags (currently always `0`).
    pub flags: u8,
    /// Inline payload length in bytes.
    pub payload_len: u32,
    /// Monotonic 64-bit sequence number.
    pub seq: u64,
    /// Transaction group owning this record (`>= 1`).
    pub txg: Txg,
    /// Ring-relative starting block offset (`< log_num_blocks`).
    pub start_block: u64,
    /// Total 4 KiB blocks occupied by this record (`ceil((64 + payload_len) / 4096)`).
    pub len_blocks: u32,
    /// Keyed BLAKE3-128 MAC covering domain tag, header prefix `[0..48]`, and payload.
    pub mac: [u8; LOG_MAC_LEN],
}

/// Fully decoded and MAC-verified intent-log record.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogRecord {
    /// Monotonic 64-bit sequence number.
    pub seq: u64,
    /// Transaction group owning this record (`>= 1`).
    pub txg: Txg,
    /// Ring-relative starting block offset.
    pub start_block: u64,
    /// Record operation kind.
    pub kind: LogRecordKind,
    /// Header flags (currently always `0`).
    pub flags: u8,
    /// Inline payload bytes.
    pub payload: Vec<u8>,
}

/// A single record request passed to [`IntentLogWriter::append_group`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LogAppendEntry<'a> {
    /// Operation kind tag.
    pub kind: LogRecordKind,
    /// Header flags (must be `0`).
    pub flags: u8,
    /// Inline payload bytes.
    pub payload: &'a [u8],
}

impl<'a> LogAppendEntry<'a> {
    /// Constructs a new intent-log append entry with `flags = 0`.
    #[inline]
    pub const fn new(kind: LogRecordKind, payload: &'a [u8]) -> Self {
        Self {
            kind,
            flags: 0,
            payload,
        }
    }
}

/// Placement metadata for one durably appended record in a group.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct AppendedRecordMeta {
    /// Assigned monotonic sequence number.
    pub seq: u64,
    /// Ring-relative starting block offset (`< layout.log_blocks()`).
    pub start_block: u64,
    /// Number of 4 KiB ring blocks occupied by the record.
    pub len_blocks: u64,
}

/// Summary returned when [`IntentLogWriter::append_group`] durably flushes a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAppendSummary {
    /// First sequence number assigned in this group.
    pub first_seq: u64,
    /// Last sequence number assigned in this group (inclusive).
    pub last_seq: u64,
    /// Ring-relative starting block offset of the first record.
    pub start_block: u64,
    /// Total 4 KiB ring blocks written and flushed for this group.
    pub total_blocks: u64,
    /// `true` if the group wrapped across the end of the ring into `log_start()`.
    pub wrapped: bool,
    /// Per-record `(seq, start_block, len_blocks)` metadata in sequence order.
    pub records: Vec<AppendedRecordMeta>,
}

/// Outcome of [`IntentLogWriter::append_group`] or [`IntentLogWriter::append_one`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    /// Empty input slice; no I/O performed and no sequence number consumed.
    Empty,
    /// All records were packed, written, and durably flushed.
    Appended(GroupAppendSummary),
    /// At least one record's encoded size (`64 + payload_len`) strictly exceeded
    /// half the ring (`ring_bytes / 2`).
    ///
    /// Nothing was written to the ring and neither `seq` nor `write_head_block`
    /// was modified; the caller must commit through a normal TXG instead (§6.4).
    BypassRequired {
        /// Zero-based index of the first oversized entry in the group.
        entry_index: usize,
        /// Unpadded encoded size (`64 + payload_len`) in bytes.
        encoded_len: usize,
        /// Maximum allowed encoded record size (`ring_bytes / 2`).
        max_log_record_len: usize,
    },
}

/// Returns `true` if `key` consists solely of zero bytes.
#[inline]
pub fn is_zero_key(key: &[u8; LOG_KEY_LEN]) -> bool {
    let mut acc = 0u8;
    for &b in key {
        acc |= b;
    }
    acc == 0
}

/// Constant-time equality comparison for 16-byte MAC tags.
#[inline]
fn ct_eq_16(a: &[u8; LOG_MAC_LEN], b: &[u8; LOG_MAC_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..LOG_MAC_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Returns the unpadded encoded byte length (`LOG_RECORD_HEADER_LEN + payload_len`).
pub fn encoded_record_len(payload_len: usize) -> Result<usize, IntentLogError> {
    if u32::try_from(payload_len).is_err() {
        return Err(IntentLogError::RecordTooLarge);
    }
    LOG_RECORD_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(IntentLogError::RecordTooLarge)
}

/// Returns the number of 4 KiB blocks occupied by a record with `payload_len` bytes.
pub fn record_len_blocks(payload_len: usize) -> Result<u32, IntentLogError> {
    let total = encoded_record_len(payload_len)?;
    let blocks = total.div_ceil(BLOCK_SIZE);
    u32::try_from(blocks).map_err(|_| IntentLogError::RecordTooLarge)
}

/// Computes the keyed BLAKE3-128 MAC over [`DOMAIN_INTENT_LOG`], the 48-byte
/// header prefix, and `payload`.
///
/// Rejects an all-zero `log_key` with [`IntentLogError::ZeroLogKey`].
pub fn compute_record_mac(
    log_key: &[u8; LOG_KEY_LEN],
    header_prefix: &[u8; LOG_HEADER_MAC_PREFIX_LEN],
    payload: &[u8],
) -> Result<[u8; LOG_MAC_LEN], IntentLogError> {
    if is_zero_key(log_key) {
        return Err(IntentLogError::ZeroLogKey);
    }
    let mut hasher = blake3::Hasher::new_keyed(log_key);
    hasher.update(DOMAIN_INTENT_LOG);
    hasher.update(header_prefix);
    hasher.update(payload);
    let full = hasher.finalize();
    let mut mac = [0u8; LOG_MAC_LEN];
    mac.copy_from_slice(&full.as_bytes()[..LOG_MAC_LEN]);
    Ok(mac)
}

/// Encodes a single intent-log record into `out` (zero-padded to a full 4 KiB
/// block multiple) and returns the total number of bytes written.
#[allow(clippy::too_many_arguments)]
pub fn encode_record_into(
    log_key: &[u8; LOG_KEY_LEN],
    seq: u64,
    txg: Txg,
    start_block: u64,
    kind: LogRecordKind,
    flags: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, IntentLogError> {
    if is_zero_key(log_key) {
        return Err(IntentLogError::ZeroLogKey);
    }
    if flags != 0 {
        return Err(IntentLogError::InvalidFlags(flags));
    }
    if txg.get() == 0 {
        return Err(IntentLogError::InvalidTxg(txg));
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| IntentLogError::RecordTooLarge)?;
    let len_blocks = record_len_blocks(payload.len())?;
    let padded_len = (len_blocks as usize)
        .checked_mul(BLOCK_SIZE)
        .ok_or(IntentLogError::RecordTooLarge)?;
    if out.len() < padded_len {
        return Err(IntentLogError::BufferTooSmall {
            needed: padded_len,
            available: out.len(),
        });
    }

    let mut prefix = [0u8; LOG_HEADER_MAC_PREFIX_LEN];
    prefix[HDR_MAGIC_RANGE].copy_from_slice(&LOG_RECORD_MAGIC);
    prefix[HDR_VERSION_RANGE].copy_from_slice(&LOG_RECORD_VERSION.to_le_bytes());
    prefix[HDR_KIND_OFFSET] = kind.as_u8();
    prefix[HDR_FLAGS_OFFSET] = flags;
    prefix[HDR_PAYLOAD_LEN_RANGE].copy_from_slice(&payload_len.to_le_bytes());
    prefix[HDR_SEQ_RANGE].copy_from_slice(&seq.to_le_bytes());
    prefix[HDR_TXG_RANGE].copy_from_slice(&txg.get().to_le_bytes());
    prefix[HDR_START_BLOCK_RANGE].copy_from_slice(&start_block.to_le_bytes());
    prefix[HDR_LEN_BLOCKS_RANGE].copy_from_slice(&len_blocks.to_le_bytes());
    prefix[HDR_RESERVED_RANGE].fill(0);

    let mac = compute_record_mac(log_key, &prefix, payload)?;

    let payload_end = LOG_RECORD_HEADER_LEN + payload.len();
    out[..LOG_HEADER_MAC_PREFIX_LEN].copy_from_slice(&prefix);
    out[HDR_MAC_RANGE].copy_from_slice(&mac);
    out[LOG_RECORD_HEADER_LEN..payload_end].copy_from_slice(payload);
    out[payload_end..padded_len].fill(0);
    Ok(padded_len)
}

/// Allocates and returns a block-aligned, zero-padded encoded intent-log record.
pub fn encode_record(
    log_key: &[u8; LOG_KEY_LEN],
    seq: u64,
    txg: Txg,
    start_block: u64,
    kind: LogRecordKind,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, IntentLogError> {
    let len_blocks = record_len_blocks(payload.len())?;
    let padded_len = (len_blocks as usize)
        .checked_mul(BLOCK_SIZE)
        .ok_or(IntentLogError::RecordTooLarge)?;
    let mut buf = vec![0u8; padded_len];
    encode_record_into(
        log_key,
        seq,
        txg,
        start_block,
        kind,
        flags,
        payload,
        &mut buf,
    )?;
    Ok(buf)
}

/// Parses and validates a 64-byte [`LogRecordHeader`] from the prefix of `src`.
///
/// This validates structure only; callers must verify the keyed BLAKE3-128 MAC
/// via [`decode_record_prefix`] or [`decode_record`] before trusting any field.
pub fn decode_record_header(src: &[u8]) -> Result<LogRecordHeader, IntentLogError> {
    if src.len() < LOG_RECORD_HEADER_LEN {
        return Err(IntentLogError::TruncatedRecord);
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&src[HDR_MAGIC_RANGE]);
    if magic != LOG_RECORD_MAGIC {
        return Err(IntentLogError::BadMagic(magic));
    }
    let version = u16::from_le_bytes([src[8], src[9]]);
    if version != LOG_RECORD_VERSION {
        return Err(IntentLogError::UnsupportedVersion(version));
    }
    let kind_raw = src[HDR_KIND_OFFSET];
    let kind = LogRecordKind::from_u8(kind_raw).ok_or(IntentLogError::UnknownKind(kind_raw))?;
    let flags = src[HDR_FLAGS_OFFSET];
    if flags != 0 {
        return Err(IntentLogError::InvalidFlags(flags));
    }
    if src[HDR_RESERVED_RANGE] != [0u8; 4] {
        return Err(IntentLogError::InvalidReservedBytes);
    }
    let payload_len = u32::from_le_bytes([src[12], src[13], src[14], src[15]]);
    let seq = u64::from_le_bytes([
        src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
    ]);
    let txg = Txg::new(u64::from_le_bytes([
        src[24], src[25], src[26], src[27], src[28], src[29], src[30], src[31],
    ]));
    if txg.get() == 0 {
        return Err(IntentLogError::InvalidTxg(txg));
    }
    let start_block = u64::from_le_bytes([
        src[32], src[33], src[34], src[35], src[36], src[37], src[38], src[39],
    ]);
    let len_blocks = u32::from_le_bytes([src[40], src[41], src[42], src[43]]);
    let expected_blocks = record_len_blocks(payload_len as usize)?;
    if len_blocks != expected_blocks {
        return Err(IntentLogError::InvalidLenBlocks {
            len_blocks,
            expected: expected_blocks,
        });
    }
    let mut mac = [0u8; LOG_MAC_LEN];
    mac.copy_from_slice(&src[HDR_MAC_RANGE]);
    Ok(LogRecordHeader {
        version,
        kind,
        flags,
        payload_len,
        seq,
        txg,
        start_block,
        len_blocks,
        mac,
    })
}

/// Decodes and MAC-verifies one block-aligned intent-log record from the prefix
/// of `src`, returning `(record, consumed_bytes)`.
///
/// Rejects all-zero keys, invalid headers, unexpected `start_block`, truncated
/// buffers, constant-time MAC mismatches, and nonzero trailing block padding.
pub fn decode_record_prefix(
    log_key: &[u8; LOG_KEY_LEN],
    expected_start_block: Option<u64>,
    src: &[u8],
) -> Result<(LogRecord, usize), IntentLogError> {
    if is_zero_key(log_key) {
        return Err(IntentLogError::ZeroLogKey);
    }
    let header = decode_record_header(src)?;
    if let Some(expected) = expected_start_block {
        if header.start_block != expected {
            return Err(IntentLogError::StartBlockMismatch {
                found: header.start_block,
                expected,
            });
        }
    }
    let padded_len = (header.len_blocks as usize)
        .checked_mul(BLOCK_SIZE)
        .ok_or(IntentLogError::RecordTooLarge)?;
    if src.len() < padded_len {
        return Err(IntentLogError::TruncatedRecord);
    }
    let payload_end = LOG_RECORD_HEADER_LEN + header.payload_len as usize;
    let payload_slice = &src[LOG_RECORD_HEADER_LEN..payload_end];

    let mut prefix = [0u8; LOG_HEADER_MAC_PREFIX_LEN];
    prefix.copy_from_slice(&src[..LOG_HEADER_MAC_PREFIX_LEN]);
    let computed_mac = compute_record_mac(log_key, &prefix, payload_slice)?;
    if !ct_eq_16(&computed_mac, &header.mac) {
        return Err(IntentLogError::MacMismatch);
    }
    if src[payload_end..padded_len].iter().any(|&b| b != 0) {
        return Err(IntentLogError::NonZeroPadding);
    }

    Ok((
        LogRecord {
            seq: header.seq,
            txg: header.txg,
            start_block: header.start_block,
            kind: header.kind,
            flags: header.flags,
            payload: payload_slice.to_vec(),
        },
        padded_len,
    ))
}

/// Decodes and MAC-verifies a single exact-sized block-aligned intent-log record.
///
/// Rejects trailing bytes beyond `len_blocks * BLOCK_SIZE`.
pub fn decode_record(
    log_key: &[u8; LOG_KEY_LEN],
    expected_start_block: Option<u64>,
    src: &[u8],
) -> Result<LogRecord, IntentLogError> {
    let (record, consumed) = decode_record_prefix(log_key, expected_start_block, src)?;
    if consumed != src.len() {
        return Err(IntentLogError::TrailingBytes);
    }
    Ok(record)
}

/// Circular intent-log writer enforcing per-session key commitment, monotonic
/// contiguous sequence numbers, durable-watermark ring protection, single-flush
/// group appends, large-write bypass, and fail-volume-on-error.
pub struct IntentLogWriter {
    layout: PoolLayout,
    log_key: [u8; LOG_KEY_LEN],
    key_committed: bool,
    failed: bool,
    watermark_seq: u64,
    watermark_head_block: u64,
    write_head_block: u64,
    next_seq: u64,
    used_blocks: u64,
    in_flight: VecDeque<AppendedRecordMeta>,
}

impl fmt::Debug for IntentLogWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntentLogWriter")
            .field("layout", &self.layout)
            .field("key_committed", &self.key_committed)
            .field("failed", &self.failed)
            .field("watermark_seq", &self.watermark_seq)
            .field("watermark_head_block", &self.watermark_head_block)
            .field("write_head_block", &self.write_head_block)
            .field("next_seq", &self.next_seq)
            .field("used_blocks", &self.used_blocks)
            .field("in_flight_len", &self.in_flight.len())
            .finish()
    }
}

impl IntentLogWriter {
    /// Creates a new writer positioned at `(start_seq, start_head_block)` with
    /// **no** committed `log_key`.
    ///
    /// Appends are rejected with [`IntentLogError::LogKeyNotCommitted`] until
    /// [`Self::rotate_and_commit_log_key`] durably commits a non-zero key in
    /// the uberblock.
    pub fn new(
        layout: PoolLayout,
        start_seq: u64,
        start_head_block: u64,
    ) -> Result<Self, IntentLogError> {
        if start_head_block >= layout.log_blocks() {
            return Err(IntentLogError::InvalidLogHeadBlock {
                head: start_head_block,
                log_blocks: layout.log_blocks(),
            });
        }
        Ok(Self {
            layout,
            log_key: [0u8; LOG_KEY_LEN],
            key_committed: false,
            failed: false,
            watermark_seq: start_seq,
            watermark_head_block: start_head_block,
            write_head_block: start_head_block,
            next_seq: start_seq,
            used_blocks: 0,
            in_flight: VecDeque::new(),
        })
    }

    /// Returns the pool layout governing this intent-log ring.
    #[inline]
    pub const fn layout(&self) -> &PoolLayout {
        &self.layout
    }

    /// Returns `true` if a non-zero `log_key` has been durably committed for this session.
    #[inline]
    pub const fn is_key_committed(&self) -> bool {
        self.key_committed
    }

    /// Returns the next monotonic sequence number to be assigned on append.
    #[inline]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the durable replay watermark sequence number ($W_d$).
    #[inline]
    pub const fn watermark_seq(&self) -> u64 {
        self.watermark_seq
    }

    /// Returns the ring-relative block offset where record $W_d$ begins.
    #[inline]
    pub const fn watermark_head_block(&self) -> u64 {
        self.watermark_head_block
    }

    /// Returns the ring-relative block offset where the next record will be written.
    #[inline]
    pub const fn write_head_block(&self) -> u64 {
        self.write_head_block
    }

    /// Returns the number of ring blocks occupied by uncheckpointed records.
    #[inline]
    pub const fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    /// Returns the number of reusable ring blocks strictly below the durable watermark.
    #[inline]
    pub const fn free_blocks(&self) -> u64 {
        self.layout.log_blocks().saturating_sub(self.used_blocks)
    }

    /// Initializes a writer positioned after replayed uncheckpointed records so
    /// their ring slots remain protected from reuse until a TXG commit advances
    /// the durable watermark past them.
    ///
    /// Starts with `key_committed = false` so callers must checkpoint the
    /// replayed records and commit a fresh session `log_key` via
    /// [`Self::rotate_and_commit_log_key`] before appending new records (§6.4).
    pub fn from_replayed_records(
        layout: PoolLayout,
        watermark_seq: u64,
        watermark_head_block: u64,
        records: &[AppendedRecordMeta],
    ) -> Result<Self, IntentLogError> {
        let log_blocks = layout.log_blocks();
        if watermark_head_block >= log_blocks {
            return Err(IntentLogError::InvalidLogHeadBlock {
                head: watermark_head_block,
                log_blocks,
            });
        }
        let mut cursor_block = watermark_head_block;
        let mut next_seq = watermark_seq;
        let mut used_blocks = 0u64;
        let mut in_flight = VecDeque::with_capacity(records.len());
        for meta in records {
            if meta.seq != next_seq {
                return Err(IntentLogError::InvalidWatermark {
                    seq: meta.seq,
                    head_block: meta.start_block,
                });
            }
            if meta.start_block != cursor_block {
                return Err(IntentLogError::StartBlockMismatch {
                    found: meta.start_block,
                    expected: cursor_block,
                });
            }
            if meta.len_blocks == 0 {
                return Err(IntentLogError::InvalidLenBlocks {
                    len_blocks: 0,
                    expected: 1,
                });
            }
            used_blocks = used_blocks
                .checked_add(meta.len_blocks)
                .filter(|&u| u <= log_blocks)
                .ok_or(IntentLogError::LogRingFull {
                    needed_blocks: meta.len_blocks,
                    free_blocks: log_blocks.saturating_sub(used_blocks),
                })?;
            next_seq = next_seq.checked_add(1).ok_or(IntentLogError::SeqOverflow)?;
            cursor_block = (cursor_block + meta.len_blocks) % log_blocks;
            in_flight.push_back(*meta);
        }
        Ok(Self {
            layout,
            log_key: [0u8; LOG_KEY_LEN],
            key_committed: false,
            failed: false,
            watermark_seq,
            watermark_head_block,
            write_head_block: cursor_block,
            next_seq,
            used_blocks,
            in_flight,
        })
    }

    /// Returns `true` if ring slot `slot` is strictly below the durable watermark
    /// and may be safely overwritten by a future append.
    pub fn is_slot_reusable(&self, slot: u64) -> Result<bool, IntentLogError> {
        let log_blocks = self.layout.log_blocks();
        if slot >= log_blocks {
            return Err(IntentLogError::InvalidLogHeadBlock {
                head: slot,
                log_blocks,
            });
        }
        if self.used_blocks == 0 {
            return Ok(true);
        }
        if self.used_blocks >= log_blocks {
            return Ok(false);
        }
        let wm = self.watermark_head_block;
        let dist = if slot >= wm {
            slot - wm
        } else {
            log_blocks - (wm - slot)
        };
        Ok(dist >= self.used_blocks)
    }

    /// Verifies that every ring slot in `[start_block, start_block + len_blocks)`
    /// (wrapping modulo `layout.log_blocks()`) lies strictly below the durable
    /// watermark and may be safely reused.
    pub fn check_range_reusable(
        &self,
        start_block: u64,
        len_blocks: u64,
    ) -> Result<(), IntentLogError> {
        let log_blocks = self.layout.log_blocks();
        if start_block >= log_blocks {
            return Err(IntentLogError::InvalidLogHeadBlock {
                head: start_block,
                log_blocks,
            });
        }
        if len_blocks == 0 {
            return Ok(());
        }
        let free_blocks = self.free_blocks();
        if len_blocks > free_blocks {
            return Err(IntentLogError::LogRingFull {
                needed_blocks: len_blocks,
                free_blocks,
            });
        }
        if self.used_blocks == 0 {
            return Ok(());
        }
        let wm = self.watermark_head_block;
        let start_dist = if start_block >= wm {
            start_block - wm
        } else {
            log_blocks - (wm - start_block)
        };
        let end_dist = start_dist.checked_add(len_blocks);
        if start_dist < self.used_blocks || end_dist.is_none_or(|e| e > log_blocks) {
            return Err(IntentLogError::LogRingFull {
                needed_blocks: len_blocks,
                free_blocks,
            });
        }
        Ok(())
    }

    /// Returns `true` if uncheckpointed records exist at or above `watermark_seq`.
    #[inline]
    pub fn has_uncheckpointed_records(&self) -> bool {
        self.used_blocks > 0 || !self.in_flight.is_empty()
    }

    /// Returns the maximum unpadded encoded record size allowed in the ring
    /// (`ring_bytes / 2`).
    #[inline]
    pub const fn max_log_record_bytes(&self) -> Option<usize> {
        let b = self.layout.log_blocks();
        if b > usize::MAX as u64 {
            return None;
        }
        match (b as usize).checked_mul(BLOCK_SIZE) {
            Some(ring_bytes) => Some(ring_bytes / 2),
            None => None,
        }
    }

    /// Zeroes and flushes every block in the intent-log ring when no
    /// uncheckpointed records remain (`!has_uncheckpointed_records()`).
    ///
    /// Never overwrites any slot at or above the durable watermark. On any
    /// write or flush failure, permanently latches [`VolumeState::Failed`] on
    /// both `pool` and `self`.
    pub fn zero_free_ring(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
    ) -> Result<(), IntentLogError> {
        self.ensure_healthy(pool)?;
        if pool.layout() != &self.layout {
            return Err(IntentLogError::LayoutMismatch);
        }
        if io.num_blocks() != self.layout.total_blocks() {
            return Err(IntentLogError::LayoutMismatch);
        }
        if self.has_uncheckpointed_records() {
            return Err(IntentLogError::UncheckpointedRecords);
        }

        const ZERO_CHUNK_BLOCKS: usize = 16;
        let log_blocks = self.layout.log_blocks();
        let chunk_blocks = (log_blocks as usize).min(ZERO_CHUNK_BLOCKS);
        let zero_buf = vec![0u8; chunk_blocks * BLOCK_SIZE];
        let log_start = self.layout.log_start().get();
        let mut offset = 0u64;
        while offset < log_blocks {
            let count = (log_blocks - offset).min(chunk_blocks as u64);
            let bytes = (count as usize) * BLOCK_SIZE;
            if let Err(io_err) =
                io.write_blocks(BlockId::new(log_start + offset), &zero_buf[..bytes])
            {
                self.latch_failed(pool);
                return Err(IntentLogError::Io(io_err));
            }
            offset += count;
        }
        if let Err(io_err) = io.flush() {
            self.latch_failed(pool);
            return Err(IntentLogError::Io(io_err));
        }
        Ok(())
    }

    /// Zeroes and flushes the free intent-log ring, rotates to `new_key`, and
    /// durably commits it into the pool's uberblock
    /// (`ring zero -> FLUSH -> tree blocks -> FLUSH -> uberblock -> FLUSH`)
    /// before enabling appends.
    ///
    /// Rejects all-zero keys and refuses rotation while uncheckpointed records
    /// remain in the ring (to avoid invalidating or erasing unapplied records
    /// under the old key).
    pub fn rotate_and_commit_log_key(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        new_key: [u8; LOG_KEY_LEN],
        timestamp_ns: u64,
        try_lz4: bool,
    ) -> Result<Uberblock, IntentLogError> {
        self.ensure_healthy(pool)?;
        if pool.layout() != &self.layout {
            return Err(IntentLogError::LayoutMismatch);
        }
        if io.num_blocks() != self.layout.total_blocks() {
            return Err(IntentLogError::LayoutMismatch);
        }
        if is_zero_key(&new_key) {
            return Err(IntentLogError::ZeroLogKey);
        }
        if self.has_uncheckpointed_records() {
            return Err(IntentLogError::UncheckpointedRecords);
        }

        // Invalidate the current session key before attempting the commit so a
        // failed commit can never leave appends enabled under an uncommitted key.
        self.key_committed = false;

        // Zero every free ring slot and flush before committing the new session
        // key so stale records from an earlier session can never appear at the
        // tail of the new session's log and cause a false `MacMismatch` during
        // clean replay (§6.4). Safe because `has_uncheckpointed_records()` is
        // guaranteed `false` above.
        self.zero_free_ring(pool, io)?;

        if let Err(err) = pool.set_log_key(new_key) {
            if pool.state() == VolumeState::Failed {
                self.failed = true;
            }
            return Err(IntentLogError::Txg(err));
        }
        if let Err(err) = pool.set_log_state(self.next_seq, self.write_head_block) {
            if pool.state() == VolumeState::Failed {
                self.failed = true;
            }
            return Err(IntentLogError::Txg(err));
        }

        let res = match pool.commit_txg(io, timestamp_ns, try_lz4, true) {
            Ok(r) => r,
            Err(err) => {
                if pool.state() == VolumeState::Failed {
                    self.failed = true;
                }
                return Err(IntentLogError::Txg(err));
            }
        };

        let ub = res.uberblock.ok_or(IntentLogError::LogKeyNotCommitted)?;
        if ub.log_key != new_key {
            return Err(IntentLogError::LogKeyNotCommitted);
        }

        self.log_key = new_key;
        self.key_committed = true;
        self.watermark_seq = ub.log_replay_from;
        self.watermark_head_block = ub.log_head_block;
        self.next_seq = ub.log_replay_from;
        self.write_head_block = ub.log_head_block;
        self.used_blocks = 0;
        self.in_flight.clear();
        Ok(ub)
    }

    /// Updates `pool`'s pending uberblock log cursor to the current head so the
    /// next [`Pool::commit_txg`] checkpoints all currently appended log records.
    ///
    /// Call [`Self::confirm_checkpoint`] only after `pool.commit_txg` succeeds.
    pub fn prepare_checkpoint(&self, pool: &mut Pool) -> Result<(), IntentLogError> {
        self.ensure_healthy(pool)?;
        if pool.layout() != &self.layout {
            return Err(IntentLogError::LayoutMismatch);
        }
        pool.set_log_state(self.next_seq, self.write_head_block)?;
        Ok(())
    }

    /// Advances the durable replay watermark after a TXG commit succeeds,
    /// reclaiming only ring blocks strictly below `ub.log_replay_from`.
    pub fn confirm_checkpoint(&mut self, ub: &Uberblock) -> Result<(), IntentLogError> {
        if self.failed {
            return Err(IntentLogError::VolumeFailed);
        }
        if ub.log_num_blocks != self.layout.log_blocks()
            || ub.total_blocks != self.layout.total_blocks()
        {
            return Err(IntentLogError::LayoutMismatch);
        }
        if ub.log_head_block >= self.layout.log_blocks() {
            return Err(IntentLogError::InvalidLogHeadBlock {
                head: ub.log_head_block,
                log_blocks: self.layout.log_blocks(),
            });
        }

        let target_seq = ub.log_replay_from;
        let target_head = ub.log_head_block;

        // No-op if the watermark did not move.
        if target_seq == self.watermark_seq && target_head == self.watermark_head_block {
            return Ok(());
        }
        // Full checkpoint catching up to next_seq at write_head_block.
        if target_seq == self.next_seq && target_head == self.write_head_block {
            self.watermark_seq = target_seq;
            self.watermark_head_block = target_head;
            self.used_blocks = 0;
            self.in_flight.clear();
            return Ok(());
        }

        // Partial checkpoint: must land on an exact tracked record boundary.
        let mut reclaim_count = 0usize;
        let mut reclaim_blocks = 0u64;
        let mut found = false;
        for (idx, meta) in self.in_flight.iter().enumerate() {
            if meta.seq == target_seq && meta.start_block == target_head {
                reclaim_count = idx;
                found = true;
                break;
            }
            reclaim_blocks = reclaim_blocks.saturating_add(meta.len_blocks);
        }
        if !found {
            return Err(IntentLogError::InvalidWatermark {
                seq: target_seq,
                head_block: target_head,
            });
        }

        for _ in 0..reclaim_count {
            self.in_flight.pop_front();
        }
        self.watermark_seq = target_seq;
        self.watermark_head_block = target_head;
        self.used_blocks = self.used_blocks.saturating_sub(reclaim_blocks);
        Ok(())
    }

    /// Convenience helper appending a single record via [`Self::append_group`].
    pub fn append_one(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        txg: Txg,
        kind: LogRecordKind,
        flags: u8,
        payload: &[u8],
    ) -> Result<AppendOutcome, IntentLogError> {
        let entry = LogAppendEntry {
            kind,
            flags,
            payload,
        };
        self.append_group(pool, io, txg, core::slice::from_ref(&entry))
    }

    /// Packs and durably appends a contiguous group of records into the circular
    /// intent-log ring with a single [`BlockIo::flush`] covering the group.
    ///
    /// - Refuses appends before a non-zero `log_key` is durably committed.
    /// - Requires `txg == pool.curr_txg()` (rejecting zero, stale, or future
    ///   TXGs before any I/O so every authenticated record is bound to the open
    ///   transaction that owns it).
    /// - Returns [`AppendOutcome::BypassRequired`] without modifying ring state
    ///   if any record's encoded size (`64 + payload_len`) exceeds `ring_bytes / 2`.
    /// - Returns [`IntentLogError::LogRingFull`] without modifying ring state if
    ///   the group would overwrite any block at or past the durable watermark.
    /// - On any write or flush failure, permanently latches
    ///   [`VolumeState::Failed`] on both `pool` and `self` so no partial or
    ///   unflushed record is acknowledged.
    pub fn append_group(
        &mut self,
        pool: &mut Pool,
        io: &mut impl BlockIo,
        txg: Txg,
        entries: &[LogAppendEntry<'_>],
    ) -> Result<AppendOutcome, IntentLogError> {
        self.ensure_healthy(pool)?;
        if pool.layout() != &self.layout {
            return Err(IntentLogError::LayoutMismatch);
        }
        if io.num_blocks() != self.layout.total_blocks() {
            return Err(IntentLogError::LayoutMismatch);
        }
        if !self.key_committed || is_zero_key(&self.log_key) {
            return Err(IntentLogError::LogKeyNotCommitted);
        }
        if pool
            .last_uberblock()
            .is_none_or(|ub| ub.log_key != self.log_key)
        {
            return Err(IntentLogError::LogKeyNotCommitted);
        }
        if entries.is_empty() {
            return Ok(AppendOutcome::Empty);
        }
        if txg.get() == 0 {
            return Err(IntentLogError::InvalidTxg(txg));
        }
        let expected_txg = pool.curr_txg();
        if txg != expected_txg {
            return Err(IntentLogError::TxgMismatch {
                found: txg,
                expected: expected_txg,
            });
        }

        let log_blocks = self.layout.log_blocks();
        let max_log_record_len = self
            .max_log_record_bytes()
            .ok_or(IntentLogError::RecordTooLarge)?;

        // Pre-validate every entry, check large-write bypass, and compute total
        // group block count before touching I/O or writer state.
        let mut total_blocks = 0u64;
        for (idx, entry) in entries.iter().enumerate() {
            if entry.flags != 0 {
                return Err(IntentLogError::InvalidFlags(entry.flags));
            }
            let enc_len = encoded_record_len(entry.payload.len())?;
            if enc_len > max_log_record_len {
                return Ok(AppendOutcome::BypassRequired {
                    entry_index: idx,
                    encoded_len: enc_len,
                    max_log_record_len,
                });
            }
            let rec_blocks = u64::from(record_len_blocks(entry.payload.len())?);
            if rec_blocks > log_blocks {
                return Ok(AppendOutcome::BypassRequired {
                    entry_index: idx,
                    encoded_len: enc_len,
                    max_log_record_len,
                });
            }
            total_blocks = total_blocks
                .checked_add(rec_blocks)
                .ok_or(IntentLogError::RecordTooLarge)?;
        }

        let group_len = entries.len() as u64;
        let new_next_seq = self
            .next_seq
            .checked_add(group_len)
            .ok_or(IntentLogError::SeqOverflow)?;

        // Strictly refuse overwriting any block at or past the durable watermark.
        self.check_range_reusable(self.write_head_block, total_blocks)?;

        let total_bytes = usize::try_from(total_blocks)
            .ok()
            .and_then(|b| b.checked_mul(BLOCK_SIZE))
            .ok_or(IntentLogError::RecordTooLarge)?;

        let mut buf = vec![0u8; total_bytes];
        let mut records = Vec::with_capacity(entries.len());
        let orig_head = self.write_head_block;
        let first_seq = self.next_seq;
        let mut rel_blocks = 0u64;
        let mut byte_cursor = 0usize;

        for (idx, entry) in entries.iter().enumerate() {
            let seq = first_seq + idx as u64;
            let start_block = (orig_head + rel_blocks) % log_blocks;
            let written = encode_record_into(
                &self.log_key,
                seq,
                txg,
                start_block,
                entry.kind,
                entry.flags,
                entry.payload,
                &mut buf[byte_cursor..],
            )?;
            let len_blocks = (written / BLOCK_SIZE) as u64;
            records.push(AppendedRecordMeta {
                seq,
                start_block,
                len_blocks,
            });
            byte_cursor += written;
            rel_blocks += len_blocks;
        }

        // Write contiguous ring blocks (tail first, then wrapped prefix from
        // log_start() when crossing log_end()), followed by one covering FLUSH.
        let tail_avail = log_blocks - orig_head;
        let first_chunk_blocks = tail_avail.min(total_blocks);
        let first_chunk_bytes = first_chunk_blocks as usize * BLOCK_SIZE;
        let first_abs = BlockId::new(self.layout.log_start().get() + orig_head);

        if let Err(io_err) = io.write_blocks(first_abs, &buf[..first_chunk_bytes]) {
            self.latch_failed(pool);
            return Err(IntentLogError::Io(io_err));
        }
        let wrapped = first_chunk_blocks < total_blocks;
        if wrapped {
            if let Err(io_err) = io.write_blocks(self.layout.log_start(), &buf[first_chunk_bytes..])
            {
                self.latch_failed(pool);
                return Err(IntentLogError::Io(io_err));
            }
        }
        if let Err(io_err) = io.flush() {
            self.latch_failed(pool);
            return Err(IntentLogError::Io(io_err));
        }

        // Advance state strictly after writes and flush have succeeded.
        self.write_head_block = (orig_head + total_blocks) % log_blocks;
        self.used_blocks += total_blocks;
        self.next_seq = new_next_seq;
        for meta in &records {
            self.in_flight.push_back(*meta);
        }

        Ok(AppendOutcome::Appended(GroupAppendSummary {
            first_seq,
            last_seq: new_next_seq - 1,
            start_block: orig_head,
            total_blocks,
            wrapped,
            records,
        }))
    }

    #[inline]
    fn ensure_healthy(&self, pool: &Pool) -> Result<(), IntentLogError> {
        if self.failed || pool.state() == VolumeState::Failed {
            Err(IntentLogError::VolumeFailed)
        } else {
            Ok(())
        }
    }

    #[inline]
    fn latch_failed(&mut self, pool: &mut Pool) {
        self.failed = true;
        pool.fail_volume();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_io::validate_block_range;
    use crate::uberblock::{open_newest_uberblock, UBERBLOCK_RING_SLOTS};

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum IoOp {
        Write { start: BlockId, blocks: usize },
        Flush,
    }

    struct RecordingFaultIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(BlockId, [u8; BLOCK_SIZE])>,
        ops: Vec<IoOp>,
        write_count: usize,
        flush_count: usize,
        fail_write_at: Option<usize>,
        fail_flush_at: Option<usize>,
    }

    impl RecordingFaultIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                durable: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                pending: Vec::new(),
                ops: Vec::new(),
                write_count: 0,
                flush_count: 0,
                fail_write_at: None,
                fail_flush_at: None,
            }
        }

        fn clear_log(&mut self) {
            self.ops.clear();
            self.write_count = 0;
            self.flush_count = 0;
            self.fail_write_at = None;
            self.fail_flush_at = None;
        }

        fn read_ring_record_bytes(
            &self,
            layout: PoolLayout,
            start_block: u64,
            len_blocks: u64,
        ) -> Vec<u8> {
            let mut out = Vec::with_capacity(len_blocks as usize * BLOCK_SIZE);
            for i in 0..len_blocks {
                let ring_off = (start_block + i) % layout.log_blocks();
                let abs = (layout.log_start().get() + ring_off) as usize;
                out.extend_from_slice(&self.durable[abs]);
            }
            out
        }

        fn read_visible(&self, block: BlockId) -> [u8; BLOCK_SIZE] {
            for &(b, ref data) in self.pending.iter().rev() {
                if b == block {
                    return *data;
                }
            }
            self.durable[block.get() as usize]
        }
    }

    impl BlockIo for RecordingFaultIo {
        fn num_blocks(&self) -> u64 {
            self.durable.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let blk = BlockId::new(start.get() + i as u64);
                let data = self.read_visible(blk);
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&data);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let idx = self.write_count;
            self.write_count += 1;
            self.ops.push(IoOp::Write {
                start,
                blocks: count,
            });
            if self.fail_write_at == Some(idx) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let blk = BlockId::new(start.get() + i as u64);
                let mut data = [0u8; BLOCK_SIZE];
                data.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
                self.pending.push((blk, data));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            let idx = self.flush_count;
            self.flush_count += 1;
            self.ops.push(IoOp::Flush);
            if self.fail_flush_at == Some(idx) {
                return Err(BlockIoError::IoError);
            }
            for (blk, data) in self.pending.drain(..) {
                self.durable[blk.get() as usize] = data;
            }
            Ok(())
        }
    }

    fn tiny_ring_layout() -> PoolLayout {
        // 32 primary UB + 8 log blocks (32 KiB, half = 16 KiB) + 128 data + 32 mirror UB.
        PoolLayout::new(200, 8).unwrap()
    }

    fn test_key(seed: u8) -> [u8; LOG_KEY_LEN] {
        let mut key = [0u8; LOG_KEY_LEN];
        for (i, b) in key.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        key
    }

    fn pattern_payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(17)))
            .collect()
    }

    #[test]
    fn record_round_trip_and_keyed_blake3_128_vector() {
        let key = test_key(0x21);
        let payload = pattern_payload(500, 0xA3);
        let encoded =
            encode_record(&key, 42, Txg::new(7), 3, LogRecordKind::Write, 0, &payload).unwrap();
        assert_eq!(encoded.len(), BLOCK_SIZE);

        // Cross-check MAC against standalone `blake3::keyed_hash`.
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(DOMAIN_INTENT_LOG);
        mac_input.extend_from_slice(&encoded[..LOG_HEADER_MAC_PREFIX_LEN]);
        mac_input.extend_from_slice(&payload);
        let expected_hash = blake3::keyed_hash(&key, &mac_input);
        assert_eq!(
            &encoded[HDR_MAC_RANGE],
            &expected_hash.as_bytes()[..LOG_MAC_LEN]
        );

        let decoded = decode_record(&key, Some(3), &encoded).unwrap();
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.txg, Txg::new(7));
        assert_eq!(decoded.start_block, 3);
        assert_eq!(decoded.kind, LogRecordKind::Write);
        assert_eq!(decoded.flags, 0);
        assert_eq!(decoded.payload, payload);

        // Multi-block record spanning exactly 2 blocks.
        let large_payload = pattern_payload(BLOCK_SIZE, 0x55);
        let encoded2 = encode_record(
            &key,
            43,
            Txg::new(8),
            5,
            LogRecordKind::Create,
            0,
            &large_payload,
        )
        .unwrap();
        assert_eq!(encoded2.len(), 2 * BLOCK_SIZE);
        let decoded2 = decode_record(&key, Some(5), &encoded2).unwrap();
        assert_eq!(decoded2.payload, large_payload);
    }

    #[test]
    fn record_rejects_tampering_bad_headers_truncation_and_zero_key() {
        let key = test_key(0x44);
        let payload = b"hello intent log";
        let encoded =
            encode_record(&key, 10, Txg::new(3), 2, LogRecordKind::Rename, 0, payload).unwrap();

        // Zero key rejected on encode, MAC, and decode.
        assert_eq!(
            encode_record(
                &[0; LOG_KEY_LEN],
                10,
                Txg::new(3),
                2,
                LogRecordKind::Rename,
                0,
                payload,
            ),
            Err(IntentLogError::ZeroLogKey)
        );
        assert_eq!(
            decode_record(&[0; LOG_KEY_LEN], Some(2), &encoded),
            Err(IntentLogError::ZeroLogKey)
        );

        // Wrong key rejected.
        let mut wrong_key = key;
        wrong_key[31] ^= 0x01;
        assert_eq!(
            decode_record(&wrong_key, Some(2), &encoded),
            Err(IntentLogError::MacMismatch)
        );

        // Start-block mismatch rejected.
        assert_eq!(
            decode_record(&key, Some(4), &encoded),
            Err(IntentLogError::StartBlockMismatch {
                found: 2,
                expected: 4,
            })
        );

        // Flip every byte of header prefix/MAC and payload.
        for idx in 16..LOG_RECORD_HEADER_LEN + payload.len() {
            let mut tampered = encoded.clone();
            tampered[idx] ^= 0x80;
            let err = decode_record(&key, Some(2), &tampered).unwrap_err();
            assert!(
                matches!(
                    err,
                    IntentLogError::MacMismatch
                        | IntentLogError::InvalidReservedBytes
                        | IntentLogError::InvalidTxg(_)
                        | IntentLogError::InvalidLenBlocks { .. }
                        | IntentLogError::StartBlockMismatch { .. }
                ),
                "unexpected error at byte {idx}: {err:?}"
            );
        }

        // Bad magic, version, kind, flags, reserved, len_blocks, txg=0.
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert!(matches!(
            decode_record(&key, Some(2), &bad_magic),
            Err(IntentLogError::BadMagic(_))
        ));
        let mut bad_ver = encoded.clone();
        bad_ver[8] = 2;
        assert_eq!(
            decode_record(&key, Some(2), &bad_ver),
            Err(IntentLogError::UnsupportedVersion(2))
        );
        let mut bad_kind = encoded.clone();
        bad_kind[HDR_KIND_OFFSET] = 99;
        assert_eq!(
            decode_record(&key, Some(2), &bad_kind),
            Err(IntentLogError::UnknownKind(99))
        );
        let mut bad_flags = encoded.clone();
        bad_flags[HDR_FLAGS_OFFSET] = 1;
        assert_eq!(
            decode_record(&key, Some(2), &bad_flags),
            Err(IntentLogError::InvalidFlags(1))
        );
        let mut bad_res = encoded.clone();
        bad_res[44] = 1;
        assert_eq!(
            decode_record(&key, Some(2), &bad_res),
            Err(IntentLogError::InvalidReservedBytes)
        );
        let mut bad_len_blocks = encoded.clone();
        bad_len_blocks[HDR_LEN_BLOCKS_RANGE].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            decode_record(&key, Some(2), &bad_len_blocks),
            Err(IntentLogError::InvalidLenBlocks {
                len_blocks: 2,
                expected: 1,
            })
        );
        let mut bad_txg = encoded.clone();
        bad_txg[HDR_TXG_RANGE].fill(0);
        assert_eq!(
            decode_record(&key, Some(2), &bad_txg),
            Err(IntentLogError::InvalidTxg(Txg::ZERO))
        );

        // Truncated header / truncated block / trailing bytes / nonzero padding.
        assert_eq!(
            decode_record(&key, Some(2), &encoded[..10]),
            Err(IntentLogError::TruncatedRecord)
        );
        assert_eq!(
            decode_record(&key, Some(2), &encoded[..BLOCK_SIZE - 1]),
            Err(IntentLogError::TruncatedRecord)
        );
        let mut with_extra = encoded.clone();
        with_extra.push(0);
        assert_eq!(
            decode_record(&key, Some(2), &with_extra),
            Err(IntentLogError::TrailingBytes)
        );
        let mut dirty_pad = encoded;
        dirty_pad[BLOCK_SIZE - 1] = 0xAA;
        assert_eq!(
            decode_record(&key, Some(2), &dirty_pad),
            Err(IntentLogError::NonZeroPadding)
        );
    }

    #[test]
    fn refuses_append_until_log_key_is_durably_committed() {
        let layout = tiny_ring_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 0, 0).unwrap();

        // Refuses before any key commit.
        assert!(!writer.is_key_committed());
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::new(1),
                LogRecordKind::Write,
                0,
                b"a"
            ),
            Err(IntentLogError::LogKeyNotCommitted)
        );
        assert_eq!(io.write_count, 0);
        assert_eq!(io.flush_count, 0);

        // Refuses zero key rotation.
        assert_eq!(
            writer.rotate_and_commit_log_key(&mut pool, &mut io, [0; LOG_KEY_LEN], 100, false),
            Err(IntentLogError::ZeroLogKey)
        );
        assert!(!writer.is_key_committed());

        // Committing a non-zero key persists it in the uberblock before allowing appends.
        let key = test_key(0x77);
        io.clear_log();
        let ub = writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 200, false)
            .unwrap();
        assert!(writer.is_key_committed());
        assert_eq!(ub.log_key, key);
        assert!(io.flush_count >= 2);
        let (reopened, _) = open_newest_uberblock(&mut io, layout, None)
            .unwrap()
            .unwrap();
        assert_eq!(reopened.log_key, key);
        assert_eq!(reopened.log_replay_from, 0);
        assert_eq!(reopened.log_head_block, 0);

        // First record now succeeds and verifies under the committed key.
        io.clear_log();
        let out = writer
            .append_one(
                &mut pool,
                &mut io,
                Txg::new(2),
                LogRecordKind::Write,
                0,
                b"durable",
            )
            .unwrap();
        let AppendOutcome::Appended(summary) = out else {
            panic!("expected Appended");
        };
        assert_eq!(summary.first_seq, 0);
        assert_eq!(summary.last_seq, 0);
        assert_eq!(summary.total_blocks, 1);
        assert!(!summary.wrapped);
        assert_eq!(io.write_count, 1);
        assert_eq!(io.flush_count, 1);
    }

    #[test]
    fn group_append_packs_wraps_and_refuses_overwrite_past_watermark() {
        let layout = tiny_ring_layout(); // 8 blocks: [32..40)
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let key = test_key(0x91);
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 100, 0).unwrap();
        writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 1_000, false)
            .unwrap();

        // Append group of 3 records (1 + 2 + 2 = 5 blocks) at head 0 -> single write + single flush.
        let p0 = pattern_payload(128, 1);
        let p1 = pattern_payload(BLOCK_SIZE + 50, 2);
        let p2 = pattern_payload(BLOCK_SIZE + 200, 3);
        let entries = [
            LogAppendEntry::new(LogRecordKind::Write, &p0),
            LogAppendEntry::new(LogRecordKind::Write, &p1),
            LogAppendEntry::new(LogRecordKind::SetAttr, &p2),
        ];
        io.clear_log();
        let AppendOutcome::Appended(g1) = writer
            .append_group(&mut pool, &mut io, Txg::new(2), &entries)
            .unwrap()
        else {
            panic!("expected Appended");
        };
        assert_eq!(g1.first_seq, 100);
        assert_eq!(g1.last_seq, 102);
        assert_eq!(g1.start_block, 0);
        assert_eq!(g1.total_blocks, 5);
        assert!(!g1.wrapped);
        assert_eq!(
            io.ops,
            vec![
                IoOp::Write {
                    start: BlockId::new(UBERBLOCK_RING_SLOTS),
                    blocks: 5,
                },
                IoOp::Flush,
            ]
        );
        assert_eq!(writer.write_head_block(), 5);
        assert_eq!(writer.used_blocks(), 5);
        assert_eq!(writer.free_blocks(), 3);
        assert_eq!(writer.next_seq(), 103);

        // Flushing the log alone does NOT make slots reusable.
        // Trying to append 4 blocks fails with LogRingFull without changing state.
        let p_four = pattern_payload(3 * BLOCK_SIZE + 100, 4);
        io.clear_log();
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::new(2),
                LogRecordKind::Write,
                0,
                &p_four,
            ),
            Err(IntentLogError::LogRingFull {
                needed_blocks: 4,
                free_blocks: 3,
            })
        );
        assert_eq!(io.write_count, 0);
        assert_eq!(io.flush_count, 0);
        assert_eq!(writer.next_seq(), 103);
        assert_eq!(writer.write_head_block(), 5);

        // Checkpoint records 100..=101 (advancing watermark to seq=102, head=3, reclaiming 3 blocks).
        // Now ring holds only record 102 (blocks 3..5), so 6 blocks (5, 6, 7, 0, 1, 2) are free.
        pool.set_log_state(102, 3).unwrap();
        let ckpt_res = pool.commit_txg(&mut io, 2_000, false, true).unwrap();
        writer
            .confirm_checkpoint(ckpt_res.uberblock.as_ref().unwrap())
            .unwrap();
        assert_eq!(writer.watermark_seq(), 102);
        assert_eq!(writer.watermark_head_block(), 3);
        assert_eq!(writer.used_blocks(), 2);
        assert_eq!(writer.free_blocks(), 6);

        // Append a 5-block group starting at block 5: wraps [5..8) + [0..2) with ONE flush!
        let p3 = pattern_payload(2 * BLOCK_SIZE + 10, 5); // 3 blocks
        let p4 = pattern_payload(BLOCK_SIZE + 10, 6); // 2 blocks
        let wrap_entries = [
            LogAppendEntry::new(LogRecordKind::Write, &p3),
            LogAppendEntry::new(LogRecordKind::Truncate, &p4),
        ];
        io.clear_log();
        let AppendOutcome::Appended(g2) = writer
            .append_group(&mut pool, &mut io, Txg::new(3), &wrap_entries)
            .unwrap()
        else {
            panic!("expected Appended");
        };
        assert_eq!(g2.first_seq, 103);
        assert_eq!(g2.last_seq, 104);
        assert_eq!(g2.start_block, 5);
        assert_eq!(g2.total_blocks, 5);
        assert!(g2.wrapped);
        assert_eq!(
            io.ops,
            vec![
                IoOp::Write {
                    start: BlockId::new(UBERBLOCK_RING_SLOTS + 5),
                    blocks: 3,
                },
                IoOp::Write {
                    start: BlockId::new(UBERBLOCK_RING_SLOTS),
                    blocks: 2,
                },
                IoOp::Flush,
            ]
        );
        assert_eq!(writer.write_head_block(), 2);
        assert_eq!(writer.used_blocks(), 7);
        assert_eq!(writer.free_blocks(), 1);

        // Verify wrapped record 103 (blocks 5,6,7) and record 104 (blocks 0,1) decode identically.
        let raw_103 = io.read_ring_record_bytes(layout, 5, 3);
        let rec_103 = decode_record(&key, Some(5), &raw_103).unwrap();
        assert_eq!(rec_103.seq, 103);
        assert_eq!(rec_103.payload, p3);

        let raw_104 = io.read_ring_record_bytes(layout, 0, 2);
        let rec_104 = decode_record(&key, Some(0), &raw_104).unwrap();
        assert_eq!(rec_104.seq, 104);
        assert_eq!(rec_104.payload, p4);

        // Attempting to append 2 blocks must fail without overwriting watermark block 3.
        let raw_102_before = io.read_ring_record_bytes(layout, 3, 2);
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::new(3),
                LogRecordKind::Write,
                0,
                &p1,
            ),
            Err(IntentLogError::LogRingFull {
                needed_blocks: 2,
                free_blocks: 1,
            })
        );
        assert_eq!(io.read_ring_record_bytes(layout, 3, 2), raw_102_before);
        assert_eq!(writer.next_seq(), 105);
    }

    #[test]
    fn bypass_boundary_at_exactly_half_the_ring_vs_plus_one() {
        let layout = tiny_ring_layout(); // 8 blocks = 32,768 B; half = 16,384 B.
        let half_ring = (layout.log_blocks() as usize * BLOCK_SIZE) / 2;
        assert_eq!(half_ring, 16_384);

        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let key = test_key(0x5A);
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 0, 0).unwrap();
        writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 100, false)
            .unwrap();

        // Encoded size == half_ring + 1 -> BypassRequired, zero I/O, untouched head/seq.
        let over_payload = pattern_payload(half_ring - LOG_RECORD_HEADER_LEN + 1, 0xCC);
        io.clear_log();
        let bypass = writer
            .append_one(
                &mut pool,
                &mut io,
                Txg::new(2),
                LogRecordKind::Write,
                0,
                &over_payload,
            )
            .unwrap();
        assert_eq!(
            bypass,
            AppendOutcome::BypassRequired {
                entry_index: 0,
                encoded_len: half_ring + 1,
                max_log_record_len: half_ring,
            }
        );
        assert_eq!(io.write_count, 0);
        assert_eq!(io.flush_count, 0);
        assert_eq!(writer.next_seq(), 0);
        assert_eq!(writer.write_head_block(), 0);
        assert_eq!(writer.used_blocks(), 0);

        // Group containing one small record and one oversized record bypasses the whole group.
        let small = pattern_payload(64, 0x11);
        let group = [
            LogAppendEntry::new(LogRecordKind::Write, &small),
            LogAppendEntry::new(LogRecordKind::Write, &over_payload),
        ];
        io.clear_log();
        assert_eq!(
            writer.append_group(&mut pool, &mut io, Txg::new(2), &group),
            Ok(AppendOutcome::BypassRequired {
                entry_index: 1,
                encoded_len: half_ring + 1,
                max_log_record_len: half_ring,
            })
        );
        assert_eq!(io.write_count, 0);
        assert_eq!(writer.next_seq(), 0);

        // Encoded size == exactly half_ring -> accepted into the ring (4 blocks).
        let exact_payload = pattern_payload(half_ring - LOG_RECORD_HEADER_LEN, 0xDD);
        io.clear_log();
        let AppendOutcome::Appended(summary) = writer
            .append_one(
                &mut pool,
                &mut io,
                Txg::new(2),
                LogRecordKind::Write,
                0,
                &exact_payload,
            )
            .unwrap()
        else {
            panic!("exact half-ring record must be accepted");
        };
        assert_eq!(summary.first_seq, 0);
        assert_eq!(summary.total_blocks, 4);
        assert_eq!(writer.next_seq(), 1);
        assert_eq!(writer.write_head_block(), 4);
        let raw = io.read_ring_record_bytes(layout, 0, 4);
        let decoded = decode_record(&key, Some(0), &raw).unwrap();
        assert_eq!(decoded.payload, exact_payload);
    }

    #[test]
    fn write_or_flush_failure_latches_volume_failed() {
        for mode in ["first_write", "wrap_write", "flush"] {
            let layout = tiny_ring_layout();
            let mut io = RecordingFaultIo::new(layout.total_blocks());
            let key = test_key(0x33);
            let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
            let mut writer = IntentLogWriter::new(layout, 0, 6).unwrap();
            writer
                .rotate_and_commit_log_key(&mut pool, &mut io, key, 100, false)
                .unwrap();

            // 3-block record at head 6 wraps [6..8) + [0..1).
            let payload = pattern_payload(2 * BLOCK_SIZE + 32, 0x7E);
            io.clear_log();
            match mode {
                "first_write" => io.fail_write_at = Some(0),
                "wrap_write" => io.fail_write_at = Some(1),
                "flush" => io.fail_flush_at = Some(0),
                _ => unreachable!(),
            }
            assert_eq!(
                writer.append_one(
                    &mut pool,
                    &mut io,
                    Txg::new(2),
                    LogRecordKind::Write,
                    0,
                    &payload,
                ),
                Err(IntentLogError::Io(BlockIoError::IoError))
            );
            assert_eq!(pool.state(), VolumeState::Failed);
            assert_eq!(writer.next_seq(), 0);
            assert_eq!(writer.write_head_block(), 6);
            assert_eq!(writer.used_blocks(), 0);

            // Subsequent appends and commits are permanently refused.
            io.clear_log();
            assert_eq!(
                writer.append_one(
                    &mut pool,
                    &mut io,
                    Txg::new(2),
                    LogRecordKind::Write,
                    0,
                    b"after fail",
                ),
                Err(IntentLogError::VolumeFailed)
            );
            assert_eq!(
                pool.commit_txg(&mut io, 200, false, true),
                Err(TxgError::VolumeFailed)
            );
        }
    }

    #[test]
    fn failed_key_rotation_leaves_key_uncommitted_and_empty_group_is_noop() {
        let layout = tiny_ring_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let key = test_key(0x66);
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 0, 0).unwrap();

        // Failing the ring-zero flush latches VolumeState::Failed with Io(_).
        io.fail_flush_at = Some(0);
        let err = writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 100, false)
            .unwrap_err();
        assert!(matches!(err, IntentLogError::Io(BlockIoError::IoError)));
        assert!(!writer.is_key_committed());
        assert_eq!(pool.state(), VolumeState::Failed);

        // Failing the TXG barrier flush after ring-zero flush latches Failed with Txg(_).
        let mut io_txg = RecordingFaultIo::new(layout.total_blocks());
        let mut pool_txg = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer_txg = IntentLogWriter::new(layout, 0, 0).unwrap();
        io_txg.fail_flush_at = Some(1);
        let err_txg = writer_txg
            .rotate_and_commit_log_key(&mut pool_txg, &mut io_txg, key, 100, false)
            .unwrap_err();
        assert!(matches!(err_txg, IntentLogError::Txg(_)));
        assert!(!writer_txg.is_key_committed());
        assert_eq!(pool_txg.state(), VolumeState::Failed);

        // Fresh pool: empty group returns AppendOutcome::Empty without I/O.
        let mut io2 = RecordingFaultIo::new(layout.total_blocks());
        let mut pool2 = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer2 = IntentLogWriter::new(layout, 0, 0).unwrap();
        writer2
            .rotate_and_commit_log_key(&mut pool2, &mut io2, key, 100, false)
            .unwrap();
        io2.clear_log();
        assert_eq!(
            writer2.append_group(&mut pool2, &mut io2, Txg::new(2), &[]),
            Ok(AppendOutcome::Empty)
        );
        assert_eq!(io2.write_count, 0);
        assert_eq!(io2.flush_count, 0);
        assert_eq!(writer2.next_seq(), 0);
    }

    #[test]
    fn rotate_key_refuses_while_uncheckpointed_and_commits_cleanly_after_checkpoint() {
        let layout = tiny_ring_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let key1 = test_key(0x10);
        let key2 = test_key(0x80);
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 5, 0).unwrap();
        writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key1, 100, false)
            .unwrap();

        writer
            .append_one(
                &mut pool,
                &mut io,
                Txg::new(2),
                LogRecordKind::Write,
                0,
                b"rec5",
            )
            .unwrap();
        let raw_rec5 = io.read_ring_record_bytes(layout, 0, 1);

        // Uncheckpointed record blocks key rotation.
        assert_eq!(
            writer.rotate_and_commit_log_key(&mut pool, &mut io, key2, 200, false),
            Err(IntentLogError::UncheckpointedRecords)
        );

        // Checkpoint and confirm, then rotate to key2.
        writer.prepare_checkpoint(&mut pool).unwrap();
        let res = pool.commit_txg(&mut io, 300, false, true).unwrap();
        writer
            .confirm_checkpoint(res.uberblock.as_ref().unwrap())
            .unwrap();
        assert_eq!(writer.used_blocks(), 0);
        assert_eq!(writer.watermark_seq(), 6);
        assert_eq!(writer.watermark_head_block(), 1);

        let ub2 = writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key2, 400, false)
            .unwrap();
        assert_eq!(ub2.log_key, key2);
        assert_eq!(ub2.log_replay_from, 6);
        assert_eq!(ub2.log_head_block, 1);

        // Old session record fails MAC verification under new key2.
        assert_eq!(
            decode_record(&key2, Some(0), &raw_rec5),
            Err(IntentLogError::MacMismatch)
        );
    }

    #[test]
    fn rejects_stale_future_and_zero_txg_without_mutating_state() {
        let layout = tiny_ring_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let key = test_key(0x2A);
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, 10, 0).unwrap();
        writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 100, false)
            .unwrap();
        assert_eq!(pool.committed_txg(), Txg::new(1));
        assert_eq!(pool.curr_txg(), Txg::new(2));

        let ring_before = io.read_ring_record_bytes(layout, 0, layout.log_blocks());
        io.clear_log();

        // Zero TXG rejected.
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::ZERO,
                LogRecordKind::Write,
                0,
                b"zero"
            ),
            Err(IntentLogError::InvalidTxg(Txg::ZERO))
        );
        // Stale TXG (curr_txg - 1 == committed_txg) rejected.
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::new(1),
                LogRecordKind::Write,
                0,
                b"stale"
            ),
            Err(IntentLogError::TxgMismatch {
                found: Txg::new(1),
                expected: Txg::new(2),
            })
        );
        // Future TXG (curr_txg + 1) rejected.
        assert_eq!(
            writer.append_one(
                &mut pool,
                &mut io,
                Txg::new(3),
                LogRecordKind::Write,
                0,
                b"future"
            ),
            Err(IntentLogError::TxgMismatch {
                found: Txg::new(3),
                expected: Txg::new(2),
            })
        );

        assert_eq!(io.write_count, 0);
        assert_eq!(io.flush_count, 0);
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(writer.next_seq(), 10);
        assert_eq!(writer.write_head_block(), 0);
        assert_eq!(writer.used_blocks(), 0);
        assert_eq!(
            io.read_ring_record_bytes(layout, 0, layout.log_blocks()),
            ring_before
        );

        // Exact pool.curr_txg() succeeds.
        let curr_txg = pool.curr_txg();
        let AppendOutcome::Appended(summary) = writer
            .append_one(&mut pool, &mut io, curr_txg, LogRecordKind::Write, 0, b"ok")
            .unwrap()
        else {
            panic!("expected Appended for matching pool.curr_txg()");
        };
        assert_eq!(summary.first_seq, 10);
        assert_eq!(writer.next_seq(), 11);
        assert_eq!(writer.used_blocks(), 1);
    }

    #[test]
    fn error_display_and_std_error_smoke() {
        let errs = [
            IntentLogError::VolumeFailed,
            IntentLogError::ZeroLogKey,
            IntentLogError::LogKeyNotCommitted,
            IntentLogError::BadMagic(*b"BADMAGIC"),
            IntentLogError::UnsupportedVersion(9),
            IntentLogError::UnknownKind(42),
            IntentLogError::InvalidFlags(0x80),
            IntentLogError::InvalidReservedBytes,
            IntentLogError::InvalidTxg(Txg::ZERO),
            IntentLogError::TxgMismatch {
                found: Txg::new(1),
                expected: Txg::new(2),
            },
            IntentLogError::InvalidLenBlocks {
                len_blocks: 3,
                expected: 1,
            },
            IntentLogError::RecordTooLarge,
            IntentLogError::TruncatedRecord,
            IntentLogError::TrailingBytes,
            IntentLogError::NonZeroPadding,
            IntentLogError::StartBlockMismatch {
                found: 1,
                expected: 2,
            },
            IntentLogError::MacMismatch,
            IntentLogError::BufferTooSmall {
                needed: 4096,
                available: 128,
            },
            IntentLogError::LayoutMismatch,
            IntentLogError::InvalidLogHeadBlock {
                head: 8,
                log_blocks: 8,
            },
            IntentLogError::LogRingFull {
                needed_blocks: 4,
                free_blocks: 2,
            },
            IntentLogError::SeqOverflow,
            IntentLogError::UncheckpointedRecords,
            IntentLogError::InvalidWatermark {
                seq: 7,
                head_block: 3,
            },
            IntentLogError::Io(BlockIoError::IoError),
            IntentLogError::Txg(TxgError::VolumeFailed),
        ];
        for err in errs {
            let _: &dyn core::error::Error = &err;
            assert!(!alloc::format!("{err}").is_empty());
        }
    }
}
