//! Sans-I/O single-device CoW Merkle filesystem (`SnapFS`) core.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod blkptr;
pub mod block_io;
pub mod cache;
pub mod machine;
pub mod types;
pub mod uberblock;

pub use blkptr::{
    BlkPtr, BlkPtrError, Compression, BLKPTRS_PER_INDIRECT, BLKPTR_LEN, FLAG_COMPRESSION_MASK,
    FLAG_LEVEL_MASK, FLAG_LEVEL_SHIFT, FLAG_OBJ_TYPE_SHIFT, FLAG_RESERVED_MASK, MAX_LEVEL,
    MAX_PHYS_LEN_SECTORS,
};
pub use block_io::{validate_block_range, BlockIo, ReadRequest, WriteRequest};
pub use cache::{BlockCache, CacheError, CacheStats, DirtyKeys, EvictedEntry};
pub use machine::{
    EffectBatch, Effects, FsEffect, FsEvent, MachineState, SnapFsMachine, MAX_EFFECTS,
};
pub use types::{BlockId, BlockIoError, ObjectId, Txg, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
pub use uberblock::{
    open_newest_uberblock, write_uberblock_slot, ObjectType, PoolLayout, SnapshotError,
    SnapshotSlot, Uberblock, UberblockError, DEFAULT_LOG_BLOCKS, MAX_SNAPSHOTS, MIN_DATA_BLOCKS,
    MIN_LOG_BLOCKS, SNAPSHOT_NAME_MAX, SNAPSHOT_SLOT_LEN, UBERBLOCK_CHECKSUM_LEN,
    UBERBLOCK_CHECKSUM_OFFSET, UBERBLOCK_MAGIC, UBERBLOCK_RING_SLOTS, UBERBLOCK_VERSION,
};
