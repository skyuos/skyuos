//! Circular intent-log recovery replay with contiguous sequence verification,
//! keyed BLAKE3-128 MAC checks, TXG lower-bound enforcement, ring wrap-around,
//! and durable-watermark slot-reuse integration (`docs/skyuos-design.md` §6.4).
//!
//! ## Replay Contract
//!
//! 1. Validates `ub` (`txg >= 1`, layout matching `layout` and `io.num_blocks()`,
//!    non-zero `log_key`, `log_head_block < layout.log_blocks()`) before issuing
//!    any [`BlockIo`] read.
//! 2. Walks sequentially from `(ub.log_replay_from, ub.log_head_block)` modulo
//!    `layout.log_blocks()`, stopping after at most `layout.log_blocks()` blocks
//!    so replay can never loop around the circular ring.
//! 3. Distinguishes a benign unwritten all-zero tail
//!    ([`ReplayStopReason::EndOfLog`]) or full ring
//!    ([`ReplayStopReason::RingExhausted`]) from genuine anomalies:
//!    - [`ReplayStopReason::MacMismatch`] — forged or old-session record failing
//!      the constant-time keyed BLAKE3-128 MAC under `ub.log_key`.
//!    - [`ReplayStopReason::SeqGap`] — validly authenticated record whose `seq`
//!      does not equal the next contiguous sequence number.
//!    - [`ReplayStopReason::StaleTxg`] — validly authenticated record whose `txg`
//!      is strictly below `replay_from_txg` or regresses below the previous
//!      replayed record's TXG.
//!    - [`ReplayStopReason::CorruptRecord`] — non-zero block failing header,
//!      ring-bounds/half-ring-size, `start_block`, or trailing-padding checks.
//! 4. Propagates any underlying [`BlockIoError`] immediately as
//!    `Err(IntentLogError::Io(err))` rather than masking I/O failures as an
//!    end-of-log condition.

use alloc::vec::Vec;

use crate::block_io::BlockIo;
use crate::codec::is_all_zero_block;
use crate::intent_log::{
    decode_record_header, decode_record_prefix, encoded_record_len, is_zero_key,
    AppendedRecordMeta, IntentLogError, IntentLogWriter, LogRecord,
};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::{PoolLayout, Uberblock};

/// Reason intent-log replay stopped at `(ReplayResult::next_seq, ReplayResult::head_block)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReplayStopReason {
    /// Encountered an unwritten all-zero block at the tail of the log.
    EndOfLog,
    /// Replayed every block in the circular intent log without error or empty tail.
    RingExhausted,
    /// Keyed BLAKE3-128 MAC verification failed under `uberblock.log_key`.
    MacMismatch {
        /// Ring-relative block offset of the rejected record.
        block: u64,
        /// Unauthenticated sequence number read from the record header.
        seq: u64,
    },
    /// Validly authenticated record had a non-contiguous sequence number.
    SeqGap {
        /// Ring-relative block offset of the gapped record.
        block: u64,
        /// Next contiguous sequence number expected by replay.
        expected: u64,
        /// Sequence number recorded in the header.
        found: u64,
    },
    /// Validly authenticated record had a TXG strictly below the allowed floor.
    StaleTxg {
        /// Ring-relative block offset of the stale record.
        block: u64,
        /// TXG recorded in the header.
        found: Txg,
        /// Minimum allowed TXG at this point in replay.
        min_txg: Txg,
    },
    /// Non-zero block failed header, length, `start_block`, or padding validation.
    CorruptRecord {
        /// Ring-relative block offset where corruption was detected.
        block: u64,
        /// Specific structural validation failure.
        error: IntentLogError,
    },
}

impl ReplayStopReason {
    /// Returns `true` when replay terminated cleanly at the unwritten tail or
    /// after consuming every block in the ring.
    #[inline]
    pub const fn is_clean(&self) -> bool {
        matches!(self, Self::EndOfLog | Self::RingExhausted)
    }
}

/// Structured result of replaying the circular intent log from an [`Uberblock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayResult {
    /// Ordered, contiguous, MAC-verified records starting at `watermark_seq`.
    pub records: Vec<LogRecord>,
    /// Starting durable watermark sequence number (`uberblock.log_replay_from`).
    pub watermark_seq: u64,
    /// Starting ring-relative block offset (`uberblock.log_head_block`).
    pub watermark_head_block: u64,
    /// Next expected sequence number immediately after the last valid replayed record.
    pub next_seq: u64,
    /// Ring-relative block offset immediately after the last valid replayed record
    /// (modulo `layout.log_blocks()`).
    pub head_block: u64,
    /// Total 4 KiB ring blocks occupied by `records`.
    pub replayed_blocks: u64,
    /// Reason replay terminated at `(next_seq, head_block)`.
    pub stop_reason: ReplayStopReason,
}

impl ReplayResult {
    /// Returns `true` if replay stopped cleanly at an unwritten tail or full ring.
    #[inline]
    pub const fn is_clean(&self) -> bool {
        self.stop_reason.is_clean()
    }

    /// Returns `true` if no valid records were replayed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the number of valid replayed records.
    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Extracts placement metadata (`seq`, `start_block`, `len_blocks`) for each
    /// valid replayed record in sequence order.
    pub fn record_metas(&self) -> Result<Vec<AppendedRecordMeta>, IntentLogError> {
        let mut metas = Vec::with_capacity(self.records.len());
        for rec in &self.records {
            let len_blocks = u64::from(crate::intent_log::record_len_blocks(rec.payload.len())?);
            metas.push(AppendedRecordMeta {
                seq: rec.seq,
                start_block: rec.start_block,
                len_blocks,
            });
        }
        Ok(metas)
    }

    /// Builds an [`IntentLogWriter`] tracking every uncheckpointed replayed
    /// record so its ring slots cannot be reused until a TXG commit advances
    /// the durable watermark past them.
    pub fn into_writer(&self, layout: PoolLayout) -> Result<IntentLogWriter, IntentLogError> {
        let metas = self.record_metas()?;
        IntentLogWriter::from_replayed_records(
            layout,
            self.watermark_seq,
            self.watermark_head_block,
            &metas,
        )
    }
}

/// Reads `block_count` contiguous ring blocks starting at ring-relative
/// `start_block`, wrapping across `layout.log_end()` back to `layout.log_start()`.
fn read_ring_blocks(
    io: &mut impl BlockIo,
    layout: &PoolLayout,
    start_block: u64,
    block_count: u64,
    out: &mut [u8],
) -> Result<(), BlockIoError> {
    let log_blocks = layout.log_blocks();
    let tail_avail = log_blocks - start_block;
    let first_chunk_blocks = tail_avail.min(block_count);
    let first_chunk_bytes = first_chunk_blocks as usize * BLOCK_SIZE;
    let first_abs = BlockId::new(layout.log_start().get() + start_block);
    io.read_blocks(first_abs, &mut out[..first_chunk_bytes])?;
    if first_chunk_blocks < block_count {
        io.read_blocks(layout.log_start(), &mut out[first_chunk_bytes..])?;
    }
    Ok(())
}

/// Replays the circular intent log starting at `ub.log_head_block` and
/// `ub.log_replay_from` under `ub.log_key`, enforcing non-decreasing TXGs (`>= 1`).
///
/// Use [`replay_intent_log_from_txg`] when the caller knows a stricter minimum
/// TXG (`replay_from_txg > 1`) for the first uncheckpointed record.
pub fn replay_intent_log(
    io: &mut impl BlockIo,
    layout: &PoolLayout,
    ub: &Uberblock,
) -> Result<ReplayResult, IntentLogError> {
    replay_intent_log_from_txg(io, layout, ub, Txg::new(1))
}

/// Replays the circular intent log starting at `ub.log_head_block` and
/// `ub.log_replay_from` under `ub.log_key`, rejecting any record whose TXG is
/// strictly below `replay_from_txg` or regresses below the prior record's TXG.
pub fn replay_intent_log_from_txg(
    io: &mut impl BlockIo,
    layout: &PoolLayout,
    ub: &Uberblock,
    replay_from_txg: Txg,
) -> Result<ReplayResult, IntentLogError> {
    if ub.txg.get() == 0 {
        return Err(IntentLogError::InvalidTxg(ub.txg));
    }
    if replay_from_txg.get() == 0 {
        return Err(IntentLogError::InvalidTxg(replay_from_txg));
    }
    let ub_layout = ub.layout().map_err(|_| IntentLogError::LayoutMismatch)?;
    if ub_layout != *layout || io.num_blocks() != layout.total_blocks() {
        return Err(IntentLogError::LayoutMismatch);
    }
    if is_zero_key(&ub.log_key) {
        return Err(IntentLogError::ZeroLogKey);
    }
    let log_blocks = layout.log_blocks();
    if ub.log_head_block >= log_blocks {
        return Err(IntentLogError::InvalidLogHeadBlock {
            head: ub.log_head_block,
            log_blocks,
        });
    }

    let max_log_record_len = log_blocks
        .checked_mul(BLOCK_SIZE as u64)
        .map(|ring_bytes| ring_bytes / 2)
        .ok_or(IntentLogError::RecordTooLarge)?;

    let mut records = Vec::new();
    let mut cursor_block = ub.log_head_block;
    let mut expected_seq = ub.log_replay_from;
    let mut replayed_blocks = 0u64;
    let mut effective_min_txg = replay_from_txg;
    let mut first_block = [0u8; BLOCK_SIZE];
    let mut rec_buf = Vec::new();

    let stop_reason = loop {
        if replayed_blocks == log_blocks {
            break ReplayStopReason::RingExhausted;
        }
        let remaining_blocks = log_blocks - replayed_blocks;
        read_ring_blocks(io, layout, cursor_block, 1, &mut first_block)?;
        if is_all_zero_block(&first_block) {
            break ReplayStopReason::EndOfLog;
        }

        let header = match decode_record_header(&first_block) {
            Ok(h) => h,
            Err(error) => {
                break ReplayStopReason::CorruptRecord {
                    block: cursor_block,
                    error,
                };
            }
        };

        let len_blocks_u64 = u64::from(header.len_blocks);
        let enc_len = match encoded_record_len(header.payload_len as usize) {
            Ok(l) => l as u64,
            Err(error) => {
                break ReplayStopReason::CorruptRecord {
                    block: cursor_block,
                    error,
                };
            }
        };
        if len_blocks_u64 == 0 || len_blocks_u64 > remaining_blocks || enc_len > max_log_record_len
        {
            break ReplayStopReason::CorruptRecord {
                block: cursor_block,
                error: IntentLogError::RecordTooLarge,
            };
        }

        let rec_bytes = (len_blocks_u64 as usize)
            .checked_mul(BLOCK_SIZE)
            .ok_or(IntentLogError::RecordTooLarge)?;
        rec_buf.resize(rec_bytes, 0);
        rec_buf[..BLOCK_SIZE].copy_from_slice(&first_block);
        if len_blocks_u64 > 1 {
            let next_block = (cursor_block + 1) % log_blocks;
            read_ring_blocks(
                io,
                layout,
                next_block,
                len_blocks_u64 - 1,
                &mut rec_buf[BLOCK_SIZE..rec_bytes],
            )?;
        }

        // Verify the keyed BLAKE3-128 MAC before trusting header metadata so
        // forged or old-session records always report `MacMismatch` instead of
        // leaking into sequence or TXG checks.
        let (record, _consumed) = match decode_record_prefix(&ub.log_key, None, &rec_buf) {
            Ok(pair) => pair,
            Err(IntentLogError::MacMismatch) => {
                break ReplayStopReason::MacMismatch {
                    block: cursor_block,
                    seq: header.seq,
                };
            }
            Err(error) => {
                break ReplayStopReason::CorruptRecord {
                    block: cursor_block,
                    error,
                };
            }
        };

        if record.start_block != cursor_block {
            break ReplayStopReason::CorruptRecord {
                block: cursor_block,
                error: IntentLogError::StartBlockMismatch {
                    found: record.start_block,
                    expected: cursor_block,
                },
            };
        }
        if record.seq != expected_seq {
            break ReplayStopReason::SeqGap {
                block: cursor_block,
                expected: expected_seq,
                found: record.seq,
            };
        }
        if record.txg < effective_min_txg {
            break ReplayStopReason::StaleTxg {
                block: cursor_block,
                found: record.txg,
                min_txg: effective_min_txg,
            };
        }
        let Some(next_seq) = expected_seq.checked_add(1) else {
            break ReplayStopReason::CorruptRecord {
                block: cursor_block,
                error: IntentLogError::SeqOverflow,
            };
        };

        effective_min_txg = record.txg;
        cursor_block = (cursor_block + len_blocks_u64) % log_blocks;
        replayed_blocks += len_blocks_u64;
        expected_seq = next_seq;
        records.push(record);
    };

    Ok(ReplayResult {
        records,
        watermark_seq: ub.log_replay_from,
        watermark_head_block: ub.log_head_block,
        next_seq: expected_seq,
        head_block: cursor_block,
        replayed_blocks,
        stop_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    use crate::block_io::validate_block_range;
    use crate::intent_log::{
        encode_record, AppendOutcome, LogAppendEntry, LogRecordKind, LOG_KEY_LEN,
        LOG_RECORD_HEADER_LEN,
    };
    use crate::txg::Pool;

    struct MemRingIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        read_count: usize,
        fail_read_at: Option<usize>,
    }

    impl MemRingIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                read_count: 0,
                fail_read_at: None,
            }
        }

        fn write_raw_ring_record(&mut self, layout: &PoolLayout, start_block: u64, bytes: &[u8]) {
            assert_eq!(bytes.len() % BLOCK_SIZE, 0);
            let count = bytes.len() / BLOCK_SIZE;
            for i in 0..count {
                let ring_off = (start_block + i as u64) % layout.log_blocks();
                let abs = (layout.log_start().get() + ring_off) as usize;
                self.blocks[abs].copy_from_slice(&bytes[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
        }

        fn clear_ring_block(&mut self, layout: &PoolLayout, ring_off: u64) {
            let abs = (layout.log_start().get() + ring_off) as usize;
            self.blocks[abs].fill(0);
        }

        fn corrupt_ring_byte(&mut self, layout: &PoolLayout, ring_off: u64, byte_off: usize) {
            let abs = (layout.log_start().get() + ring_off) as usize;
            self.blocks[abs][byte_off] ^= 0x5A;
        }
    }

    impl BlockIo for MemRingIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let idx = self.read_count;
            self.read_count += 1;
            if self.fail_read_at == Some(idx) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let abs = (start.get() as usize) + i;
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&self.blocks[abs]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let abs = (start.get() as usize) + i;
                self.blocks[abs].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    fn tiny_layout() -> PoolLayout {
        // 8 log blocks (32 KiB, half = 16 KiB).
        PoolLayout::new(200, 8).unwrap()
    }

    fn key(seed: u8) -> [u8; LOG_KEY_LEN] {
        let mut k = [0u8; LOG_KEY_LEN];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        k
    }

    fn payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(13)))
            .collect()
    }

    fn setup_pool_and_writer(
        layout: PoolLayout,
        k: [u8; LOG_KEY_LEN],
        start_seq: u64,
        start_head: u64,
    ) -> (MemRingIo, Pool, IntentLogWriter, Uberblock) {
        let mut io = MemRingIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0; LOG_KEY_LEN], 16).unwrap();
        let mut writer = IntentLogWriter::new(layout, start_seq, start_head).unwrap();
        let ub = writer
            .rotate_and_commit_log_key(&mut pool, &mut io, k, 1000, false)
            .unwrap();
        (io, pool, writer, ub)
    }

    #[test]
    fn clean_replay_empty_single_and_multi_record_groups() {
        let layout = tiny_layout();
        let k = key(0x11);
        let (mut io, mut pool, mut writer, ub) = setup_pool_and_writer(layout, k, 10, 0);

        // Empty unwritten log stops cleanly with EndOfLog.
        let empty = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert!(empty.is_clean());
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.stop_reason, ReplayStopReason::EndOfLog);
        assert_eq!(empty.next_seq, 10);
        assert_eq!(empty.head_block, 0);
        assert_eq!(empty.replayed_blocks, 0);

        // Single record append & replay.
        let p0 = payload(100, 1);
        let txg = pool.curr_txg();
        assert!(matches!(
            writer
                .append_one(&mut pool, &mut io, txg, LogRecordKind::Write, 0, &p0)
                .unwrap(),
            AppendOutcome::Appended(_)
        ));
        let single = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(single.stop_reason, ReplayStopReason::EndOfLog);
        assert_eq!(single.len(), 1);
        assert_eq!(single.records[0].seq, 10);
        assert_eq!(single.records[0].txg, txg);
        assert_eq!(single.records[0].start_block, 0);
        assert_eq!(single.records[0].payload, p0);
        assert_eq!(single.next_seq, 11);
        assert_eq!(single.head_block, 1);
        assert_eq!(single.replayed_blocks, 1);

        // Multi-record group append (2 + 1 = 3 blocks) -> total 4 blocks.
        let p1 = payload(BLOCK_SIZE + 12, 2);
        let p2 = payload(64, 3);
        let group = [
            LogAppendEntry::new(LogRecordKind::Create, &p1),
            LogAppendEntry::new(LogRecordKind::SetAttr, &p2),
        ];
        assert!(matches!(
            writer
                .append_group(&mut pool, &mut io, txg, &group)
                .unwrap(),
            AppendOutcome::Appended(_)
        ));

        let multi = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(multi.stop_reason, ReplayStopReason::EndOfLog);
        assert_eq!(multi.len(), 3);
        assert_eq!(multi.records[0].payload, p0);
        assert_eq!(multi.records[1].payload, p1);
        assert_eq!(multi.records[1].start_block, 1);
        assert_eq!(multi.records[2].payload, p2);
        assert_eq!(multi.records[2].start_block, 3);
        assert_eq!(multi.next_seq, 13);
        assert_eq!(multi.head_block, 4);
        assert_eq!(multi.replayed_blocks, 4);
    }

    #[test]
    fn replay_wraps_around_tiny_ring_and_stops_on_full_ring() {
        let layout = tiny_layout(); // 8 blocks
        let k = key(0x22);
        let (mut io, mut pool, mut writer, ub0) = setup_pool_and_writer(layout, k, 100, 0);
        assert_eq!(ub0.log_head_block, 0);

        // Fill blocks 0..5 with 3 records (1 + 2 + 2 = 5 blocks).
        let p0 = payload(50, 10);
        let p1 = payload(BLOCK_SIZE + 10, 11);
        let p2 = payload(BLOCK_SIZE + 20, 12);
        let txg2 = pool.curr_txg();
        writer
            .append_group(
                &mut pool,
                &mut io,
                txg2,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, &p0),
                    LogAppendEntry::new(LogRecordKind::Write, &p1),
                    LogAppendEntry::new(LogRecordKind::Rename, &p2),
                ],
            )
            .unwrap();

        // Partial checkpoint through seq 101 -> watermark moves to (seq=102, head=3).
        pool.set_log_state(102, 3).unwrap();
        let ckpt = pool.commit_txg(&mut io, 2000, false, true).unwrap();
        let ub_ckpt = ckpt.uberblock.unwrap();
        writer.confirm_checkpoint(&ub_ckpt).unwrap();

        // Append a group wrapping across [5..8) -> [0..2) plus a 1-block record at slot 2
        // so the entire 8-block ring [3..8) + [0..3) is full!
        let p3 = payload(2 * BLOCK_SIZE + 5, 13); // 3 blocks at [5, 6, 7]
        let p4 = payload(BLOCK_SIZE + 5, 14); // 2 blocks at [0, 1]
        let p5 = payload(40, 15); // 1 block at [2]
        let txg3 = pool.curr_txg();
        let AppendOutcome::Appended(g) = writer
            .append_group(
                &mut pool,
                &mut io,
                txg3,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, &p3),
                    LogAppendEntry::new(LogRecordKind::Truncate, &p4),
                    LogAppendEntry::new(LogRecordKind::Unlink, &p5),
                ],
            )
            .unwrap()
        else {
            panic!("expected Appended");
        };
        assert!(g.wrapped);
        assert_eq!(writer.used_blocks(), 8);
        assert_eq!(writer.free_blocks(), 0);

        // Replay from ub_ckpt (seq=102, head=3, ub.txg=3 while record 102 has txg=2).
        let replayed = replay_intent_log(&mut io, &layout, &ub_ckpt).unwrap();
        assert_eq!(replayed.stop_reason, ReplayStopReason::RingExhausted);
        assert!(replayed.is_clean());
        assert_eq!(replayed.len(), 4);
        assert_eq!(
            replayed.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![102, 103, 104, 105]
        );
        assert_eq!(replayed.records[0].payload, p2);
        assert_eq!(replayed.records[1].payload, p3);
        assert_eq!(replayed.records[2].payload, p4);
        assert_eq!(replayed.records[3].payload, p5);
        assert_eq!(replayed.next_seq, 106);
        assert_eq!(replayed.head_block, 3);
        assert_eq!(replayed.replayed_blocks, 8);

        // Replaying a SINGLE multi-block record that itself wraps across slot 7 -> slot 0.
        let mut io2 = MemRingIo::new(layout.total_blocks());
        let mut ub_wrap = ub0.clone();
        ub_wrap.log_replay_from = 7;
        ub_wrap.log_head_block = 7;
        let p_wrap = payload(BLOCK_SIZE + 32, 99);
        let enc_wrap =
            encode_record(&k, 7, Txg::new(2), 7, LogRecordKind::Write, 0, &p_wrap).unwrap();
        assert_eq!(enc_wrap.len(), 2 * BLOCK_SIZE);
        io2.write_raw_ring_record(&layout, 7, &enc_wrap);
        let res_wrap = replay_intent_log(&mut io2, &layout, &ub_wrap).unwrap();
        assert_eq!(res_wrap.stop_reason, ReplayStopReason::EndOfLog);
        assert_eq!(res_wrap.len(), 1);
        assert_eq!(res_wrap.records[0].start_block, 7);
        assert_eq!(res_wrap.records[0].payload, p_wrap);
        assert_eq!(res_wrap.next_seq, 8);
        assert_eq!(res_wrap.head_block, 1);
        assert_eq!(res_wrap.replayed_blocks, 2);
    }

    #[test]
    fn forged_mac_stops_replay_without_applying_forged_or_subsequent_records() {
        let layout = tiny_layout();
        let k = key(0x33);
        let (mut io, mut pool, mut writer, ub) = setup_pool_and_writer(layout, k, 20, 0);
        let txg = pool.curr_txg();
        writer
            .append_group(
                &mut pool,
                &mut io,
                txg,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, b"valid-20"),
                    LogAppendEntry::new(LogRecordKind::Write, b"forged-21"),
                    LogAppendEntry::new(LogRecordKind::Write, b"valid-22"),
                ],
            )
            .unwrap();

        // Tamper with payload of record 21 at slot 1.
        io.corrupt_ring_byte(&layout, 1, LOG_RECORD_HEADER_LEN + 2);

        let res = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert!(!res.is_clean());
        assert_eq!(
            res.stop_reason,
            ReplayStopReason::MacMismatch { block: 1, seq: 21 }
        );
        assert_eq!(res.len(), 1);
        assert_eq!(res.records[0].seq, 20);
        assert_eq!(res.records[0].payload, b"valid-20");
        assert_eq!(res.next_seq, 21);
        assert_eq!(res.head_block, 1);
        assert_eq!(res.replayed_blocks, 1);

        // Crafted record planted with wrong key (e.g. inline user data spoofing header).
        let mut io2 = MemRingIo::new(layout.total_blocks());
        let attacker_key = key(0xFE);
        let forged = encode_record(
            &attacker_key,
            20,
            Txg::new(2),
            0,
            LogRecordKind::Write,
            0,
            b"spoof",
        )
        .unwrap();
        io2.write_raw_ring_record(&layout, 0, &forged);
        let res2 = replay_intent_log(&mut io2, &layout, &ub).unwrap();
        assert_eq!(
            res2.stop_reason,
            ReplayStopReason::MacMismatch { block: 0, seq: 20 }
        );
        assert!(res2.is_empty());
    }

    #[test]
    fn gapped_sequence_number_stops_replay() {
        let layout = tiny_layout();
        let k = key(0x44);
        let (mut io, _pool, _writer, ub) = setup_pool_and_writer(layout, k, 50, 0);

        let r50 = encode_record(&k, 50, Txg::new(2), 0, LogRecordKind::Write, 0, b"fifty").unwrap();
        // Gap: seq 51 missing; validly MAC'd seq 52 sits at slot 1!
        let r52 = encode_record(
            &k,
            52,
            Txg::new(2),
            1,
            LogRecordKind::Write,
            0,
            b"fifty-two",
        )
        .unwrap();
        io.write_raw_ring_record(&layout, 0, &r50);
        io.write_raw_ring_record(&layout, 1, &r52);

        let res = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert!(!res.is_clean());
        assert_eq!(
            res.stop_reason,
            ReplayStopReason::SeqGap {
                block: 1,
                expected: 51,
                found: 52,
            }
        );
        assert_eq!(res.len(), 1);
        assert_eq!(res.records[0].seq, 50);
        assert_eq!(res.next_seq, 51);
        assert_eq!(res.head_block, 1);
    }

    #[test]
    fn stale_old_session_record_and_stale_txg_and_corrupt_records_rejected() {
        let layout = tiny_layout();
        let old_key = key(0x55);
        let new_key = key(0xAA);
        let (mut io, _pool, _writer, mut ub) = setup_pool_and_writer(layout, new_key, 30, 2);

        // Old-session record at log_head_block=2 signed with old_key.
        let old_rec = encode_record(
            &old_key,
            30,
            Txg::new(2),
            2,
            LogRecordKind::Write,
            0,
            b"old-session",
        )
        .unwrap();
        io.write_raw_ring_record(&layout, 2, &old_rec);

        let res_old = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert!(!res_old.is_clean());
        assert_eq!(
            res_old.stop_reason,
            ReplayStopReason::MacMismatch { block: 2, seq: 30 }
        );
        assert!(res_old.is_empty());

        // Stale TXG < replay_from_txg rejected cleanly.
        let r_stale_txg = encode_record(
            &new_key,
            30,
            Txg::new(2),
            2,
            LogRecordKind::Write,
            0,
            b"txg2",
        )
        .unwrap();
        io.write_raw_ring_record(&layout, 2, &r_stale_txg);
        let res_stale_txg = replay_intent_log_from_txg(&mut io, &layout, &ub, Txg::new(3)).unwrap();
        assert_eq!(
            res_stale_txg.stop_reason,
            ReplayStopReason::StaleTxg {
                block: 2,
                found: Txg::new(2),
                min_txg: Txg::new(3),
            }
        );
        assert!(res_stale_txg.is_empty());

        // Regressing TXG across consecutive records rejected.
        let r30 = encode_record(
            &new_key,
            30,
            Txg::new(5),
            2,
            LogRecordKind::Write,
            0,
            b"txg5",
        )
        .unwrap();
        let r31 = encode_record(
            &new_key,
            31,
            Txg::new(4),
            3,
            LogRecordKind::Write,
            0,
            b"txg4",
        )
        .unwrap();
        io.write_raw_ring_record(&layout, 2, &r30);
        io.write_raw_ring_record(&layout, 3, &r31);
        let res_regress = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(
            res_regress.stop_reason,
            ReplayStopReason::StaleTxg {
                block: 3,
                found: Txg::new(4),
                min_txg: Txg::new(5),
            }
        );
        assert_eq!(res_regress.len(), 1);

        // Misplaced validly-MAC'd record (start_block != cursor_block).
        let r_wrong_slot = encode_record(
            &new_key,
            30,
            Txg::new(5),
            0, // claims slot 0, planted at slot 2
            LogRecordKind::Write,
            0,
            b"moved",
        )
        .unwrap();
        io.clear_ring_block(&layout, 3);
        io.write_raw_ring_record(&layout, 2, &r_wrong_slot);
        let res_moved = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(
            res_moved.stop_reason,
            ReplayStopReason::CorruptRecord {
                block: 2,
                error: IntentLogError::StartBlockMismatch {
                    found: 0,
                    expected: 2,
                },
            }
        );

        // Non-zero garbage tail block reports CorruptRecord (not EndOfLog).
        io.clear_ring_block(&layout, 2);
        io.corrupt_ring_byte(&layout, 2, 0);
        let res_garbage = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert!(matches!(
            res_garbage.stop_reason,
            ReplayStopReason::CorruptRecord { block: 2, .. }
        ));

        // Corrupted len_blocks > remaining / half-ring rejected without OOM.
        let mut r_bad_len =
            encode_record(&new_key, 30, Txg::new(5), 2, LogRecordKind::Write, 0, b"ok").unwrap();
        let huge_payload = (6 * BLOCK_SIZE) as u32;
        r_bad_len[12..16].copy_from_slice(&huge_payload.to_le_bytes());
        r_bad_len[40..44].copy_from_slice(&7u32.to_le_bytes());
        io.write_raw_ring_record(&layout, 2, &r_bad_len);
        let res_len = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(
            res_len.stop_reason,
            ReplayStopReason::CorruptRecord {
                block: 2,
                error: IntentLogError::RecordTooLarge,
            }
        );

        // Zero log key rejected before any I/O.
        ub.log_key = [0; LOG_KEY_LEN];
        io.read_count = 0;
        assert_eq!(
            replay_intent_log(&mut io, &layout, &ub),
            Err(IntentLogError::ZeroLogKey)
        );
        assert_eq!(io.read_count, 0);
    }

    #[test]
    fn slot_reuse_refused_at_or_above_watermark_and_allowed_after_advance() {
        let layout = tiny_layout(); // 8 blocks
        let k = key(0x77);
        let (mut io, mut pool, mut writer, ub) = setup_pool_and_writer(layout, k, 1, 3);
        let txg = pool.curr_txg();

        // Append 2 records occupying [3, 4] and [5, 6] (wrapped head moves to 7).
        let p_a = payload(BLOCK_SIZE + 10, 1); // 2 blocks: slots 3, 4
        let p_b = payload(BLOCK_SIZE + 20, 2); // 2 blocks: slots 5, 6
        writer
            .append_group(
                &mut pool,
                &mut io,
                txg,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, &p_a),
                    LogAppendEntry::new(LogRecordKind::Write, &p_b),
                ],
            )
            .unwrap();

        // Replay and rebuild writer from recovered records to confirm protection persists.
        let replay = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(replay.len(), 2);
        let mut recovered = replay.into_writer(layout).unwrap();
        assert!(!recovered.is_key_committed());
        assert_eq!(recovered.watermark_seq(), 1);
        assert_eq!(recovered.watermark_head_block(), 3);
        assert_eq!(recovered.write_head_block(), 7);
        assert_eq!(recovered.used_blocks(), 4);
        assert_eq!(recovered.free_blocks(), 4);

        // Slots 3, 4, 5, 6 are at/above durable watermark -> NOT reusable.
        for occupied in 3..=6 {
            assert!(!recovered.is_slot_reusable(occupied).unwrap());
        }
        // Slots 7, 0, 1, 2 are strictly below durable watermark -> reusable.
        for free in [7, 0, 1, 2] {
            assert!(recovered.is_slot_reusable(free).unwrap());
        }
        // Range overlapping watermark slot 3 fails with LogRingFull.
        assert_eq!(
            recovered.check_range_reusable(2, 2),
            Err(IntentLogError::LogRingFull {
                needed_blocks: 2,
                free_blocks: 4,
            })
        );
        // Wrapped range [7, 0, 1, 2] is strictly free -> Ok.
        assert_eq!(recovered.check_range_reusable(7, 4), Ok(()));
        // Out-of-bounds slot rejected cleanly.
        assert_eq!(
            recovered.is_slot_reusable(8),
            Err(IntentLogError::InvalidLogHeadBlock {
                head: 8,
                log_blocks: 8,
            })
        );

        // Advance durable watermark past record 1 (slots 3, 4 now reusable).
        pool.set_log_state(2, 5).unwrap();
        let ckpt = pool.commit_txg(&mut io, 2000, false, true).unwrap();
        recovered
            .confirm_checkpoint(ckpt.uberblock.as_ref().unwrap())
            .unwrap();
        assert!(recovered.is_slot_reusable(3).unwrap());
        assert!(recovered.is_slot_reusable(4).unwrap());
        assert!(!recovered.is_slot_reusable(5).unwrap());
        assert!(!recovered.is_slot_reusable(6).unwrap());
        assert_eq!(recovered.check_range_reusable(7, 6), Ok(()));
    }

    #[test]
    fn io_error_and_precondition_errors_propagate() {
        let layout = tiny_layout();
        let k = key(0x88);
        let (mut io, _pool, _writer, mut ub) = setup_pool_and_writer(layout, k, 0, 0);

        // Read error on first block propagates immediately.
        io.read_count = 0;
        io.fail_read_at = Some(0);
        assert_eq!(
            replay_intent_log(&mut io, &layout, &ub),
            Err(IntentLogError::Io(BlockIoError::IoError))
        );

        // Read error on continuation block of a multi-block record propagates immediately.
        let p_two = payload(BLOCK_SIZE + 5, 7);
        let enc = encode_record(&k, 0, Txg::new(2), 0, LogRecordKind::Write, 0, &p_two).unwrap();
        io.write_raw_ring_record(&layout, 0, &enc);
        io.read_count = 0;
        io.fail_read_at = Some(1);
        assert_eq!(
            replay_intent_log(&mut io, &layout, &ub),
            Err(IntentLogError::Io(BlockIoError::IoError))
        );

        // Layout mismatch and invalid head block rejected before I/O.
        io.fail_read_at = None;
        io.read_count = 0;
        let other_layout = PoolLayout::new(208, 8).unwrap();
        assert_eq!(
            replay_intent_log(&mut io, &other_layout, &ub),
            Err(IntentLogError::LayoutMismatch)
        );
        ub.log_head_block = layout.log_blocks();
        assert_eq!(
            replay_intent_log(&mut io, &layout, &ub),
            Err(IntentLogError::InvalidLogHeadBlock {
                head: 8,
                log_blocks: 8,
            })
        );
        assert_eq!(io.read_count, 0);

        // Zero replay_from_txg rejected.
        ub.log_head_block = 0;
        assert_eq!(
            replay_intent_log_from_txg(&mut io, &layout, &ub, Txg::ZERO),
            Err(IntentLogError::InvalidTxg(Txg::ZERO))
        );
    }

    #[test]
    fn key_rotation_clears_stale_records_for_clean_wrapping_replay() {
        let layout = tiny_layout(); // 8 blocks: [0..8)
        let key_a = key(0x19);
        let key_b = key(0x91);
        let (mut io, mut pool, mut writer, _ub_a) = setup_pool_and_writer(layout, key_a, 1, 0);

        // Pre-fill 6 blocks under key A: records 1..=6 occupy slots [0..6),
        // leaving only slots [6, 7] empty.
        let txg_a = pool.curr_txg();
        let a_entries = [
            LogAppendEntry::new(LogRecordKind::Write, b"a1"),
            LogAppendEntry::new(LogRecordKind::Write, b"a2"),
            LogAppendEntry::new(LogRecordKind::Write, b"a3"),
            LogAppendEntry::new(LogRecordKind::Write, b"a4"),
            LogAppendEntry::new(LogRecordKind::Write, b"a5"),
            LogAppendEntry::new(LogRecordKind::Write, b"a6"),
        ];
        writer
            .append_group(&mut pool, &mut io, txg_a, &a_entries)
            .unwrap();
        assert_eq!(writer.write_head_block(), 6);

        // Checkpoint all key A records and rotate to key B (starting at slot 6).
        writer.prepare_checkpoint(&mut pool).unwrap();
        let ckpt = pool.commit_txg(&mut io, 2000, false, true).unwrap();
        writer
            .confirm_checkpoint(ckpt.uberblock.as_ref().unwrap())
            .unwrap();
        let ub_b = writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key_b, 3000, false)
            .unwrap();
        assert_eq!(ub_b.log_key, key_b);
        assert_eq!(ub_b.log_replay_from, 7);
        assert_eq!(ub_b.log_head_block, 6);

        // Append a short wrapping prefix under key B (slots 6, 7, 0 — stopping
        // well before old A slots 1..=5).
        let txg_b = pool.curr_txg();
        let b_entries = [
            LogAppendEntry::new(LogRecordKind::Write, b"b7"),
            LogAppendEntry::new(LogRecordKind::Write, b"b8"),
            LogAppendEntry::new(LogRecordKind::Write, b"b9"),
        ];
        let AppendOutcome::Appended(gb) = writer
            .append_group(&mut pool, &mut io, txg_b, &b_entries)
            .unwrap()
        else {
            panic!("expected Appended");
        };
        assert!(gb.wrapped);
        assert_eq!(writer.write_head_block(), 1);

        // Replay must accept B's wrapping prefix and terminate cleanly at slot 1
        // with EndOfLog (never hitting a stale key A record).
        let replayed = replay_intent_log(&mut io, &layout, &ub_b).unwrap();
        assert!(replayed.is_clean());
        assert_eq!(replayed.stop_reason, ReplayStopReason::EndOfLog);
        assert_eq!(
            replayed.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![7, 8, 9]
        );
        assert_eq!(replayed.records[0].payload, b"b7");
        assert_eq!(replayed.records[1].payload, b"b8");
        assert_eq!(replayed.records[2].payload, b"b9");
        assert_eq!(replayed.next_seq, 10);
        assert_eq!(replayed.head_block, 1);
        assert_eq!(replayed.replayed_blocks, 3);
    }
}
