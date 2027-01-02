//! Sans-I/O single-device CoW Merkle filesystem (`SnapFS`) core.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod alloc_tree;
mod background;
pub mod base_record;
pub mod blkptr;
pub mod block_io;
pub mod cache;
pub mod checkpoint;
pub mod codec;
pub mod cow;
pub mod dir;
mod dir_parents;
pub mod dnode;
pub mod fs;
pub mod fsync;
pub mod holds;
pub mod intent_log;
pub mod intent_log_replay;
pub mod machine;
pub mod objset;
pub mod recv;
pub mod release;
pub mod send;
pub mod send_inc;
pub mod snapshot;
pub mod stream;
pub mod tree;
pub mod txg;
pub mod types;
pub mod uberblock;
mod unlinked;

pub use alloc_tree::{
    decode_alloc_leaf, encode_alloc_leaf, total_tree_blocks, AllocError, Extent, PoolAllocator,
    ALLOC_LEAF_HEADER_LEN, ALLOC_LEAF_MAGIC, ALLOC_LEAF_VERSION, EXTENT_ENTRY_LEN,
    MAX_ALLOC_TREE_LEVEL, MAX_EXTENTS_PER_LEAF,
};
pub use base_record::{
    recv_bytes_with_base, recv_bytes_with_base_and_tracker, recv_stream_with_base,
    recv_stream_with_base_and_tracker, send_incremental_with_base, AgentBaseState, BaseRecord,
    BaseRecordError, BaseRecordTable, BaseRecvError, BaseSendError, LineageId,
};

pub use blkptr::{
    BlkPtr, BlkPtrError, Compression, BLKPTRS_PER_INDIRECT, BLKPTR_LEN, FLAG_COMPRESSION_MASK,
    FLAG_LEVEL_MASK, FLAG_LEVEL_SHIFT, FLAG_OBJ_TYPE_SHIFT, FLAG_RESERVED_MASK, MAX_LEVEL,
    MAX_PHYS_LEN_SECTORS,
};
pub use block_io::{validate_block_range, BlockIo, ReadDone, ReadRequest, WriteRequest};
pub use cache::{BlockCache, BlockProvenance, CacheError, CacheStats, DirtyKeys, EvictedEntry};
pub use checkpoint::{
    boot_hold_id_seed, boot_hold_id_seed_with_nonce, decode_g2p_slot, encode_g2p_ack_slot,
    encode_g2p_revoke_slot, encode_g2p_slot, g2p_free_slots, g2p_ring_is_full, p2g_ring_is_full,
    read_g2p_slot, read_p2g_slot, write_g2p_slot, write_p2g_slot, CheckpointAck, CheckpointError,
    CheckpointStep, DoorbellResult, G2pRecord, RingRead, SnapReleaseApplied,
};
pub use codec::{
    decode_block, decode_from_io_block, encode_data_block, encode_indirect_block,
    encode_indirect_block_into, is_all_zero_block, logical_blake3_leaf, logical_blake3_ptr_entries,
    logical_blake3_with_domain, phys_blake3_128, CodecError, EncodedBlock, DOMAIN_DNODE_BLOCK,
    DOMAIN_LEAF, DOMAIN_OBJSET_ROOT, DOMAIN_PTR_BLOCK, LOGICAL_PTR_PROJECTION_LEN, LZ4_LEN_PREFIX,
    MAX_LZ4_COMPRESSED_BYTES, MAX_LZ4_STORED_BYTES,
};
pub use cow::{
    canonical_nlevels, cow_punch_hole, cow_truncate, cow_write_block, cow_write_blocks,
    BlockAllocError, BlockAllocator, CowCommit, CowCtx, CowError, CowFailure,
};
pub use dir::{
    create, decode_dir_entries, encode_dir_entries, is_empty, lookup, readdir, rename, rmdir,
    unlink, validate_entry_name, DirCommit, DirEntry, DirEntryKind, DirError, DirFailure,
    ReaddirPage, RenameCommit, UnlinkCommit, DIR_ENTRY_HEADER_LEN, DIR_HEADER_LEN, DIR_MAGIC,
    DIR_VERSION, MAX_DIR_NAME_LEN,
};
pub use dnode::{
    decode_dnode_block, encode_dnode_block, logical_blake3_dnode_block, max_blocks_for_nlevels,
    Dnode, DnodeError, DNODES_PER_BLOCK, DNODE_LEN, LOGICAL_DNODE_PROJECTION_LEN, MAX_NLEVELS,
};
pub use fs::{
    CreateAttrs, FileAttr, FilePlace, FsError, FsOps, HeapCheck, NameChange, SetAttr, SnapFs,
    DEFAULT_ROOT_MODE, EXIT_NAMES, MAX_BACKGROUND_BLOCKS, MAX_FILE_SIZE, MAX_PATH_LEN,
    MAX_PENDING_LOG_BYTES, MAX_SYMLINK_DEPTH, MAX_UNCOMMITTED_TXG_BYTES, RECLAIM_STEP_BLOCKS,
};
pub use fsync::{
    coalesce_intent_ops, decode_intent_op, effective_coalesce_max_bytes, encode_intent_op,
    IntentOp, IntentOpCodecError, COALESCE_MAX_EXTENT_BYTES, COALESCE_MIN_EXTENT_BYTES,
    WRITE_OP_HEADER_LEN,
};
pub use holds::{
    default_hold_reserve_blocks, AllocRequirement, HoldError, HoldReleaseSummary, RevokeReport,
    SendHold, SendHoldTable, SnapRevoke, SnapRevokeReason, DEFAULT_HOLD_RESERVE_DIVISOR,
    MAX_SEND_HOLDS, SNAP_REVOKE_LEN, SNAP_REVOKE_TAG,
};
pub use intent_log::{
    compute_record_mac, decode_record as decode_log_record,
    decode_record_header as decode_log_record_header,
    decode_record_prefix as decode_log_record_prefix, encode_record as encode_log_record,
    encode_record_into as encode_log_record_into, encoded_record_len, is_zero_key,
    record_len_blocks, AppendOutcome, AppendedRecordMeta, GroupAppendSummary, IntentLogError,
    IntentLogWriter, LogAppendEntry, LogRecord, LogRecordHeader, LogRecordKind, DOMAIN_INTENT_LOG,
    LOG_HEADER_MAC_PREFIX_LEN, LOG_KEY_LEN, LOG_MAC_LEN, LOG_RECORD_HEADER_LEN, LOG_RECORD_MAGIC,
    LOG_RECORD_VERSION,
};
pub use intent_log_replay::{
    replay_intent_log, replay_intent_log_from_txg, ReplayResult, ReplayStopReason,
};
pub use machine::{
    EffectBatch, Effects, FsEffect, FsEvent, MachineState, SnapFsMachine, MAX_EFFECTS,
};
pub use objset::{
    ObjHandle, ObjSet, ObjSetCommit, ObjSetError, ObjSetFailure, ObjSetRoot, MAX_META_DNODE_BLOCKS,
    MAX_META_DNODE_BYTES, MAX_OBJECT_COUNT, OBJSET_ROOT_CHECKSUM_LEN, OBJSET_ROOT_CHECKSUM_OFFSET,
    OBJSET_ROOT_LEN, OBJSET_ROOT_MAGIC, OBJSET_ROOT_VERSION,
};
pub use recv::{
    recv_bytes, recv_bytes_with_tracker, recv_stream, recv_stream_with_tracker, RecvError,
    RecvOptions, RecvSummary,
};
pub use release::{
    HoldDecision, HoldHook, NoHoldHook, ReleaseError, ReleaseOutcome, ReleaseTracker, SnapshotGate,
};
pub use send::{send_full, EncodeSinkError, EncodedStreamSink, SendError, SendSummary, StreamSink};
pub use send_inc::{
    send_incremental, send_incremental_from_base_record_with_next_gen,
    send_incremental_from_base_with_next_gen,
};
pub use snapshot::{
    append_to_deadlist, decode_deadlist_leaf, encode_deadlist_leaf, find_snapshot_by_id,
    find_snapshot_by_name, latest_snapshot_index, load_deadlist, load_deadlist_with_nodes,
    persist_deadlist, AppendDeadlistResult, DeadlistError, DeleteSnapshotResult, LoadedDeadlist,
    PersistDeadlistResult, DEADLIST_ENTRY_LEN, DEADLIST_LEAF_HEADER_LEN, DEADLIST_LEAF_MAGIC,
    DEADLIST_LEAF_VERSION, MAX_DEADLIST_ENTRIES, MAX_DEADLIST_ENTRIES_PER_LEAF,
    MAX_DEADLIST_LEAVES, MAX_DEADLIST_TREE_LEVEL,
};
pub use stream::{
    decode_header, decode_record, decode_stream, encode_header, encode_record, encode_stream,
    StreamBase, StreamError, StreamHeader, StreamRecord, RECORD_LEN_END, RECORD_LEN_FREE,
    RECORD_LEN_FREE_OBJECTS, RECORD_LEN_OBJECT, RECORD_LEN_WRITE, RECORD_TAG_END, RECORD_TAG_FREE,
    RECORD_TAG_FREE_OBJECTS, RECORD_TAG_OBJECT, RECORD_TAG_WRITE, STREAM_FULL_HEADER_LEN,
    STREAM_INC_HEADER_LEN, STREAM_MAGIC, STREAM_MAX_NLEVELS, STREAM_VERSION,
};
pub use tree::{
    prefetch_object_blocks, read_object_block, read_verified_block, TreeError, MAX_PREFETCH_BLOCKS,
};
pub use txg::{Pool, TxgCommitResult, TxgError, VolumeState};
pub use types::{BlockId, BlockIoError, ObjectId, Txg, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
pub use uberblock::{
    open_newest_uberblock, write_uberblock_slot, ObjectType, PoolLayout, SnapshotError,
    SnapshotSlot, Uberblock, UberblockError, DEFAULT_LOG_BLOCKS, MAX_SNAPSHOTS, MIN_DATA_BLOCKS,
    MIN_LOG_BLOCKS, SNAPSHOT_NAME_MAX, SNAPSHOT_SLOT_LEN, UBERBLOCK_CHECKSUM_LEN,
    UBERBLOCK_CHECKSUM_OFFSET, UBERBLOCK_MAGIC, UBERBLOCK_RING_SLOTS, UBERBLOCK_VERSION,
};
