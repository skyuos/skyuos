//! Sans-I/O single-device CoW Merkle filesystem (`SnapFS`) core.

#![no_std]
#![forbid(unsafe_code)]

pub mod block_io;
pub mod machine;
pub mod types;

pub use block_io::{validate_block_range, BlockIo, ReadRequest, WriteRequest};
pub use machine::{
    EffectBatch, Effects, FsEffect, FsEvent, MachineState, SnapFsMachine, MAX_EFFECTS,
};
pub use types::{BlockId, BlockIoError, ObjectId, Txg, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
