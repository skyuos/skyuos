//! Reads that go on while their caller does something else.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::blkptr::BlkPtr;
use crate::block_io::BlockIo;
use crate::cache::{BlockCache, BlockProvenance};
use crate::codec::decode_from_io_block;
use crate::types::{BlockId, BLOCK_SIZE};

/// The blocks that the device reads in the background, and how to verify each of them.
#[derive(Debug, Default)]
pub(crate) struct BackgroundReads {
    reading: BTreeMap<BlockId, BlkPtr>,
    /// What [`Self::take_finished`] returns next.
    finished: Vec<BlockId>,
}

impl BackgroundReads {
    /// Starts to read the blocks of `missing`, which is in the order of the device. Returns those
    /// that are being read now, because of this or an earlier call. The others found no place.
    pub fn start<D: BlockIo>(&mut self, io: &mut D, missing: &[BlkPtr]) -> Vec<BlockId> {
        let (mut reading, mut new) = (Vec::new(), Vec::new());
        for &bp in missing {
            if self.is_reading(bp.offset_blocks) {
                reading.push(bp.offset_blocks);
            } else {
                new.push(bp);
            }
        }
        let follows = |a: &BlkPtr, b: &BlkPtr| a.offset_blocks.get() + 1 == b.offset_blocks.get();
        for mut run in new.chunk_by(follows) {
            while let Some(first) = run.first() {
                let count = io.start_read(first.offset_blocks, run.len());
                if count == 0 {
                    return reading;
                }
                let (started, rest) = run.split_at(count);
                for bp in started {
                    self.reading.insert(bp.offset_blocks, *bp);
                    reading.push(bp.offset_blocks);
                }
                run = rest;
            }
        }
        reading
    }

    /// Puts the blocks that the device has read since the last call into `cache`.
    ///
    /// One that it could not read, or that is not what its pointer says, is not in the cache then.
    /// Who reads it next finds out why.
    pub fn finish<D: BlockIo>(&mut self, io: &mut D, cache: &mut BlockCache) {
        if self.reading.is_empty() {
            return;
        }
        let mut out = None;
        io.finish_reads(&mut |block, stored| {
            self.finished.push(block);
            let (Some(bp), Ok(stored)) = (self.reading.remove(&block), stored) else {
                return;
            };
            let out = out.get_or_insert_with(|| Box::new([0; BLOCK_SIZE]));
            if decode_from_io_block(stored, &bp, out).is_ok() {
                let provenance = BlockProvenance::from_blkptr(&bp);
                let _ = cache.insert_verified(block, out, provenance, None);
            }
        });
    }

    /// Returns the blocks that the device has read, or tried to, since the last call.
    pub fn take_finished(&mut self) -> Vec<BlockId> {
        core::mem::take(&mut self.finished)
    }

    /// Asks the device for an event when it has read more. Returns `true` if it has already.
    pub fn watch<D: BlockIo>(&self, io: &mut D) -> bool {
        !self.finished.is_empty() || (!self.reading.is_empty() && io.watch_reads())
    }

    pub fn is_reading(&self, block: BlockId) -> bool {
        self.reading.contains_key(&block)
    }
}
