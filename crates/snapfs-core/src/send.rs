//! Full root-based SnapFS stream sender (`docs/skyuos-design.md` §6.3).
//!
//! [`send_full`] streams an entire dataset object set starting strictly from an
//! `ObjSetRoot` [`BlkPtr`]:
//!
//! - **Never reads the uberblock ring:** every non-hole pointer (root,
//!   meta-dnode indirect/leaf, and user-object indirect/leaf) is validated to
//!   lie inside `[layout.data_start(), layout.data_end())` before any cache
//!   lookup or [`BlockIo`] read.
//! - **Verifies `phys_blake3` on every read:** all block loads go through
//!   [`read_verified_block`], which enforces `phys_blake3` on cache misses and
//!   [`BlockProvenance`](crate::BlockProvenance) matching on warm cache hits.
//! - **Canonical, placement-independent record stream:** emits a full
//!   [`StreamHeader`] (`base: None`, `target_root_phys`, `target_root_logical`
//!   verified against [`ObjSetRoot::logical_blake3`]), the meta-dnode
//!   [`StreamRecord::Object`] (`ObjectId::META_DNODE`, `replace: false`), each
//!   live user object in strictly ascending [`ObjectId`] order (`replace: true`)
//!   followed by its non-hole [`StreamRecord::Write`] blocks in strictly
//!   ascending `block_idx` order (skipping sparse holes), and finally
//!   [`StreamRecord::End`] with the exact payload record count.
//! - **Bounded stack and heap usage:** iterative fan-out-64 traversal stores
//!   per-level buffers on the heap (at most `MAX_NLEVELS - 1 = 4` indirect blocks
//!   per active tree) and reuses a single `Box<[u8; BLOCK_SIZE]>` payload buffer
//!   across all `Write` records so Partition 0 (`CK05`) never buffers the whole
//!   volume in RAM.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::cache::BlockCache;
use crate::codec::is_all_zero_block;
use crate::dnode::{Dnode, DnodeError, DNODES_PER_BLOCK, DNODE_LEN};
use crate::objset::{ObjSetError, ObjSetRoot};
use crate::stream::{StreamError, StreamHeader, StreamRecord, RECORD_LEN_WRITE};
use crate::tree::{read_verified_block, TreeError};
use crate::types::{BlockId, ObjectId, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout};

/// Streaming consumer for headers and records emitted by [`send_full`].
///
/// Partition 0 (`CK05`) implements this trait to pack records directly into
/// packfiles without buffering the entire dataset stream in memory.
pub trait StreamSink {
    /// Error type returned if consuming the header or a record fails.
    type Error;

    /// Receives the canonical [`StreamHeader`] before any record is emitted.
    fn on_header(&mut self, header: &StreamHeader) -> Result<(), Self::Error>;

    /// Receives one validated payload record or the terminating
    /// [`StreamRecord::End`].
    fn on_record(&mut self, record: &StreamRecord) -> Result<(), Self::Error>;
}

/// Error returned by [`EncodedStreamSink`] when encoding or forwarding bytes fails.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncodeSinkError<E> {
    /// Canonical record encoding failed validation.
    Encode(StreamError),
    /// Downstream byte writer callback returned an error.
    Write(E),
}

impl<E: fmt::Display> fmt::Display for EncodeSinkError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(err) => write!(f, "stream encode error: {err}"),
            Self::Write(err) => write!(f, "stream write error: {err}"),
        }
    }
}

impl<E: core::error::Error> core::error::Error for EncodeSinkError<E> {}

impl<E> From<StreamError> for EncodeSinkError<E> {
    #[inline]
    fn from(err: StreamError) -> Self {
        Self::Encode(err)
    }
}

/// Adapts a byte-slice writer callback into a [`StreamSink`] using a single
/// reusable encoding buffer (`RECORD_LEN_WRITE` = 4,113 bytes).
pub struct EncodedStreamSink<F> {
    buf: Vec<u8>,
    write: F,
}

impl<F> EncodedStreamSink<F> {
    /// Creates a new streaming encoder sink forwarding canonical bytes to `write`.
    #[inline]
    pub fn new(write: F) -> Self {
        Self {
            buf: Vec::with_capacity(RECORD_LEN_WRITE),
            write,
        }
    }

    /// Consumes this sink and returns the underlying writer callback.
    #[inline]
    pub fn into_inner(self) -> F {
        self.write
    }
}

impl<E, F> StreamSink for EncodedStreamSink<F>
where
    F: FnMut(&[u8]) -> Result<(), E>,
{
    type Error = EncodeSinkError<E>;

    fn on_header(&mut self, header: &StreamHeader) -> Result<(), Self::Error> {
        self.buf.clear();
        header.encode_into(&mut self.buf);
        (self.write)(&self.buf).map_err(EncodeSinkError::Write)
    }

    fn on_record(&mut self, record: &StreamRecord) -> Result<(), Self::Error> {
        self.buf.clear();
        record.encode_into(&mut self.buf)?;
        (self.write)(&self.buf).map_err(EncodeSinkError::Write)
    }
}

/// Summary returned by [`send_full`] after streaming an entire dataset.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SendSummary {
    /// Stream header emitted to the sink.
    pub header: StreamHeader,
    /// Sender-local root `birth_txg` (`Txg::ZERO` for an empty hole root).
    ///
    /// Note that `FS23` [`StreamHeader`] intentionally omits `sender_txg`;
    /// callers record this in `CheckpointManifest::sender_txg` (§6.5).
    pub sender_txg: Txg,
    /// Dataset root directory object ID from the verified [`ObjSetRoot`].
    pub root_dir_id: ObjectId,
    /// Number of payload records emitted (excluding the terminating
    /// [`StreamRecord::End`]).
    pub record_count: u64,
    /// Number of live user objects emitted (excluding the meta-dnode `OBJECT`).
    pub object_count: u64,
    /// Number of non-hole `WRITE` data blocks emitted across all user objects.
    pub write_count: u64,
    /// Sender `ObjSetRoot::next_generation` of the verified target root.
    ///
    /// Recorded by `streamer.rs` / callers into `BaseRecord::next_generation`
    /// so target-only incremental sends (`§6.3`) classify new/reused slots
    /// without an extra post-send root read.
    pub target_next_generation: u64,
}

/// Errors returned by [`send_full`] when verifying or streaming an object set.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SendError<E> {
    /// Non-hole block pointer addressed a block outside `[data_start, data_end)`.
    OutOfDataRegion(BlockId),
    /// Non-hole `ObjSetRoot` pointer had `level != 0`.
    UnexpectedRootLevel {
        /// Expected level (`0`).
        expected: u8,
        /// Actual level stored in `root_bp`.
        found: u8,
    },
    /// Non-hole `ObjSetRoot` pointer had `obj_type != ObjectType::ObjSetRoot`.
    UnexpectedRootObjectType {
        /// Expected object type (`ObjSetRoot`).
        expected: ObjectType,
        /// Actual raw object type byte stored in `root_bp`.
        found: u8,
    },
    /// `ObjSetRoot::logical_blake3` did not match `root_bp.logical_blake3`.
    LogicalDigestMismatch,
    /// Hole pointer (`offset_blocks == 0`) contained nonzero metadata or digests.
    NonCanonicalHole,
    /// Empty tree (`root_bp.is_hole()`) had `nlevels != 1`.
    NonCanonicalEmptyHeight {
        /// Invalid `nlevels` recorded on the empty dnode.
        nlevels: u8,
    },
    /// Non-hole indirect block contained 64 hole child pointers.
    AllHoleIndirect {
        /// Tree level of the all-hole indirect block.
        level: u8,
        /// Physical block ID of the all-hole indirect block.
        block: BlockId,
    },
    /// Root indirect block (`nlevels >= 2`) had no non-hole children outside
    /// slot `0`, violating canonical tree height (§6.1).
    NonCanonicalHeight {
        /// Reported `nlevels` of the dnode.
        nlevels: u8,
        /// Physical block ID of the root indirect block.
        block: BlockId,
    },
    /// Non-hole leaf block decoded to all-zero bytes (must be a sparse hole).
    AllZeroLeaf {
        /// Object ID containing the all-zero leaf block.
        id: ObjectId,
        /// Logical block index of the all-zero leaf block.
        block_idx: u64,
    },
    /// Non-hole leaf block index lay at or beyond `ceil(dnode.size / BLOCK_SIZE)`.
    BlockPastEof {
        /// Object ID containing the out-of-range leaf block.
        id: ObjectId,
        /// Logical block index of the leaf block.
        block_idx: u64,
        /// Reported byte size of the dnode.
        size: u64,
    },
    /// Reserved meta-dnode slot `0` in block `0` was not canonical [`Dnode::free()`].
    NonFreeMetaDnodeSlot,
    /// Live dnode in the meta-dnode used a non-user object type.
    InvalidUserObjectType {
        /// Object ID carrying the invalid object type.
        id: ObjectId,
        /// Object type found in the dnode.
        obj_type: ObjectType,
    },
    /// Base TXG exceeded target root `birth_txg` (or base root `birth_txg` exceeded `base_txg`).
    BirthTxgRegression {
        /// Earlier TXG bound that should have been `<= later`.
        earlier: Txg,
        /// Later TXG bound that violated monotonicity.
        later: Txg,
    },
    /// Record counter, block index, or object ID arithmetic overflowed `u64`.
    IntegerOverflow,
    /// Embedded [`BlkPtr`] validation or decoding error.
    BlkPtr(BlkPtrError),
    /// [`Dnode`] validation or decoding error.
    Dnode(DnodeError),
    /// [`ObjSetRoot`] validation, decoding, or logical digest error.
    ObjSet(ObjSetError),
    /// Verified tree read or traversal invariant error (including
    /// `phys_blake3` digest mismatch, wrong level/type, and
    /// `child.birth_txg > parent.birth_txg`).
    Tree(TreeError),
    /// Stream record validation error.
    Stream(StreamError),
    /// Caller-supplied [`StreamSink`] returned an error.
    Sink(E),
}

impl<E: fmt::Display> fmt::Display for SendError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfDataRegion(block) => {
                write!(f, "BlkPtr offset {} is outside data region", block.get())
            }
            Self::UnexpectedRootLevel { expected, found } => write!(
                f,
                "ObjSetRoot BlkPtr level mismatch: expected {expected}, found {found}"
            ),
            Self::UnexpectedRootObjectType { expected, found } => write!(
                f,
                "ObjSetRoot BlkPtr obj_type mismatch: expected {expected:?}, found {found}"
            ),
            Self::LogicalDigestMismatch => f.write_str("ObjSetRoot logical digest mismatch"),
            Self::NonCanonicalHole => f.write_str("non-canonical hole BlkPtr encountered"),
            Self::NonCanonicalEmptyHeight { nlevels } => write!(
                f,
                "empty dnode must have canonical nlevels == 1, found {nlevels}"
            ),
            Self::AllHoleIndirect { level, block } => write!(
                f,
                "all-hole indirect block at level {level} (block {})",
                block.get()
            ),
            Self::NonCanonicalHeight { nlevels, block } => write!(
                f,
                "non-canonical tree height nlevels={nlevels} at root block {}",
                block.get()
            ),
            Self::AllZeroLeaf { id, block_idx } => write!(
                f,
                "non-hole all-zero leaf in object {} block {block_idx}",
                id.get()
            ),
            Self::BlockPastEof {
                id,
                block_idx,
                size,
            } => write!(
                f,
                "non-hole leaf block {block_idx} past EOF in object {} (size {size})",
                id.get()
            ),
            Self::NonFreeMetaDnodeSlot => {
                f.write_str("meta-dnode slot 0 in block 0 must be canonical free")
            }
            Self::InvalidUserObjectType { id, obj_type } => write!(
                f,
                "object {} has non-user object type {obj_type:?}",
                id.get()
            ),
            Self::BirthTxgRegression { earlier, later } => write!(
                f,
                "birth TXG regression: expected {} <= {}",
                earlier.get(),
                later.get()
            ),
            Self::IntegerOverflow => f.write_str("integer overflow during full send"),
            Self::BlkPtr(err) => write!(f, "send BlkPtr error: {err}"),
            Self::Dnode(err) => write!(f, "send dnode error: {err}"),
            Self::ObjSet(err) => write!(f, "send ObjSet error: {err}"),
            Self::Tree(err) => write!(f, "send tree error: {err}"),
            Self::Stream(err) => write!(f, "send stream error: {err}"),
            Self::Sink(err) => write!(f, "send sink error: {err}"),
        }
    }
}

impl<E: core::error::Error> core::error::Error for SendError<E> {}

impl<E> From<BlkPtrError> for SendError<E> {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl<E> From<DnodeError> for SendError<E> {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl<E> From<ObjSetError> for SendError<E> {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

impl<E> From<TreeError> for SendError<E> {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl<E> From<StreamError> for SendError<E> {
    #[inline]
    fn from(err: StreamError) -> Self {
        Self::Stream(err)
    }
}

/// Streams a complete SnapFS object set starting strictly from `root_bp`,
/// verifying `phys_blake3` on every block read and never reading either
/// uberblock ring.
///
/// A canonical hole `root_bp` streams an empty [`ObjSetRoot`] with
/// `target_root_phys = [0; 16]`, `target_root_logical = ObjSetRoot::empty().logical_blake3()`,
/// and `sender_txg = Txg::ZERO`. Non-hole `root_bp` values must lie inside
/// `[layout.data_start(), layout.data_end())`, have `level == 0`, have
/// `obj_type == ObjectType::ObjSetRoot`, pass `phys_blake3` verification, decode
/// cleanly via [`ObjSetRoot::decode`], and match `root_bp.logical_blake3`.
pub fn send_full<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    root_bp: &BlkPtr,
    lineage_id: [u8; 16],
    sink: &mut S,
) -> Result<SendSummary, SendError<S::Error>> {
    let mut scratch = alloc_block_box();

    let (root, target_root_phys, target_root_logical) = if root_bp.is_hole() {
        if *root_bp != BlkPtr::hole() {
            return Err(SendError::NonCanonicalHole);
        }
        let empty = ObjSetRoot::empty();
        let logical = empty.logical_blake3()?;
        (empty, [0u8; 16], logical)
    } else {
        let mut bp_bytes = [0u8; BLKPTR_LEN];
        root_bp.encode(&mut bp_bytes)?;
        if !layout.is_data_block(root_bp.offset_blocks) {
            return Err(SendError::OutOfDataRegion(root_bp.offset_blocks));
        }
        if root_bp.level != 0 {
            return Err(SendError::UnexpectedRootLevel {
                expected: 0,
                found: root_bp.level,
            });
        }
        if root_bp.obj_type != ObjectType::ObjSetRoot.as_u8() {
            return Err(SendError::UnexpectedRootObjectType {
                expected: ObjectType::ObjSetRoot,
                found: root_bp.obj_type,
            });
        }

        let mut root_plain = alloc_block_box();
        read_verified_block(io, cache, layout, root_bp, &mut root_plain, &mut scratch)?;
        let decoded = ObjSetRoot::decode(&root_plain)?;
        let logical = decoded.logical_blake3()?;
        if logical != root_bp.logical_blake3 {
            return Err(SendError::LogicalDigestMismatch);
        }
        (decoded, root_bp.phys_blake3, logical)
    };

    let header = StreamHeader {
        lineage_id,
        target_root_phys,
        target_root_logical,
        base: None,
    };
    sink.on_header(&header).map_err(SendError::Sink)?;

    let meta_record = dnode_to_object_record(ObjectId::META_DNODE, &root.meta_dnode, false);
    meta_record.validate()?;
    sink.on_record(&meta_record).map_err(SendError::Sink)?;

    let mut record_count: u64 = 1;
    let mut object_count: u64 = 0;
    let mut write_count: u64 = 0;

    if !root.meta_dnode.root_bp.is_hole() {
        let mut meta_plain = alloc_block_box();
        let mut obj_leaf_buf = alloc_block_box();
        let mut meta_stack = Vec::new();
        let mut meta_free_bufs = Vec::new();
        let mut obj_stack = Vec::new();
        let mut obj_free_bufs = Vec::new();
        let mut reusable_write = StreamRecord::Write {
            id: ObjectId::META_DNODE,
            block_idx: 0,
            data: alloc_block_box(),
        };

        let mut meta_walker = TreeWalker {
            io,
            cache,
            layout,
            scratch: &mut scratch,
            stack: &mut meta_stack,
            free_bufs: &mut meta_free_bufs,
        };

        meta_walker.visit_non_hole_blocks(
            ObjectId::META_DNODE,
            &root.meta_dnode,
            root_bp.birth_txg,
            &mut meta_plain,
            |io, cache, layout, scratch, meta_block_idx, meta_leaf_txg, meta_bytes| {
                let base_id = meta_block_idx
                    .checked_mul(DNODES_PER_BLOCK as u64)
                    .ok_or(SendError::IntegerOverflow)?;

                for slot_idx in 0..DNODES_PER_BLOCK {
                    let raw_id = base_id
                        .checked_add(slot_idx as u64)
                        .ok_or(SendError::IntegerOverflow)?;
                    let obj_id = ObjectId::new(raw_id);
                    let off = slot_idx * DNODE_LEN;
                    let dnode = Dnode::decode_from_slice(&meta_bytes[off..off + DNODE_LEN])?;

                    if obj_id.is_meta_dnode() {
                        if !dnode.is_free() {
                            return Err(SendError::NonFreeMetaDnodeSlot);
                        }
                        continue;
                    }
                    if dnode.is_free() {
                        continue;
                    }
                    if !is_user_object_type(dnode.obj_type) {
                        return Err(SendError::InvalidUserObjectType {
                            id: obj_id,
                            obj_type: dnode.obj_type,
                        });
                    }

                    let obj_record = dnode_to_object_record(obj_id, &dnode, true);
                    obj_record.validate()?;
                    sink.on_record(&obj_record).map_err(SendError::Sink)?;
                    record_count = record_count
                        .checked_add(1)
                        .ok_or(SendError::IntegerOverflow)?;
                    object_count = object_count
                        .checked_add(1)
                        .ok_or(SendError::IntegerOverflow)?;

                    let mut obj_walker = TreeWalker {
                        io,
                        cache,
                        layout,
                        scratch,
                        stack: &mut obj_stack,
                        free_bufs: &mut obj_free_bufs,
                    };
                    obj_walker.visit_non_hole_blocks(
                        obj_id,
                        &dnode,
                        meta_leaf_txg,
                        &mut obj_leaf_buf,
                        |_io, _cache, _layout, _scratch, block_idx, _leaf_txg, leaf_buf| {
                            let StreamRecord::Write {
                                id: write_id,
                                block_idx: write_block_idx,
                                data: write_data,
                            } = &mut reusable_write
                            else {
                                unreachable!("reusable_write is always StreamRecord::Write");
                            };
                            *write_id = obj_id;
                            *write_block_idx = block_idx;
                            core::mem::swap(leaf_buf, write_data);
                            let emit_res = reusable_write
                                .validate()
                                .map_err(SendError::from)
                                .and_then(|()| {
                                    sink.on_record(&reusable_write).map_err(SendError::Sink)
                                });
                            if let StreamRecord::Write {
                                data: write_data, ..
                            } = &mut reusable_write
                            {
                                core::mem::swap(leaf_buf, write_data);
                            }
                            emit_res?;
                            record_count = record_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;
                            write_count = write_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;
                            Ok(())
                        },
                    )?;
                }
                Ok(())
            },
        )?;
    } else if root.meta_dnode.root_bp != BlkPtr::hole() {
        return Err(SendError::NonCanonicalHole);
    }

    let end_record = StreamRecord::End { record_count };
    sink.on_record(&end_record).map_err(SendError::Sink)?;

    Ok(SendSummary {
        header,
        sender_txg: root_bp.birth_txg,
        root_dir_id: root.root_dir_id,
        record_count,
        object_count,
        write_count,
        target_next_generation: root.next_generation,
    })
}

pub(crate) struct IndirectCursor {
    pub(crate) buf: Box<[u8; BLOCK_SIZE]>,
    pub(crate) level: u8,
    pub(crate) base_block: u64,
    pub(crate) next_slot: usize,
}

pub(crate) struct TreeWalker<'a, D: BlockIo> {
    pub(crate) io: &'a mut D,
    pub(crate) cache: &'a mut BlockCache,
    pub(crate) layout: &'a PoolLayout,
    pub(crate) scratch: &'a mut [u8; BLOCK_SIZE],
    pub(crate) stack: &'a mut Vec<IndirectCursor>,
    pub(crate) free_bufs: &'a mut Vec<Box<[u8; BLOCK_SIZE]>>,
}

impl<D: BlockIo> TreeWalker<'_, D> {
    fn alloc_buf(&mut self) -> Box<[u8; BLOCK_SIZE]> {
        self.free_bufs.pop().unwrap_or_else(alloc_block_box)
    }

    fn recycle_buf(&mut self, buf: Box<[u8; BLOCK_SIZE]>) {
        self.free_bufs.push(buf);
    }

    pub(crate) fn visit_non_hole_blocks<E, F>(
        &mut self,
        obj_id: ObjectId,
        dnode: &Dnode,
        root_parent_txg: Txg,
        leaf_buf: &mut Box<[u8; BLOCK_SIZE]>,
        mut on_leaf: F,
    ) -> Result<(), SendError<E>>
    where
        F: FnMut(
            &mut D,
            &mut BlockCache,
            &PoolLayout,
            &mut [u8; BLOCK_SIZE],
            u64,
            Txg,
            &mut Box<[u8; BLOCK_SIZE]>,
        ) -> Result<(), SendError<E>>,
    {
        dnode.validate()?;
        if dnode.root_bp.is_hole() {
            if dnode.root_bp != BlkPtr::hole() {
                return Err(SendError::NonCanonicalHole);
            }
            if dnode.nlevels != 1 {
                return Err(SendError::NonCanonicalEmptyHeight {
                    nlevels: dnode.nlevels,
                });
            }
            return Ok(());
        }

        let expected_type = dnode.obj_type.as_u8();
        let max_blocks_for_size = dnode.size.div_ceil(BLOCK_SIZE as u64);

        let is_non_hole = validate_child_bp(
            self.layout,
            &dnode.root_bp,
            dnode.nlevels - 1,
            expected_type,
            root_parent_txg,
        )?;
        debug_assert!(is_non_hole);

        if dnode.nlevels == 1 {
            if max_blocks_for_size == 0 {
                return Err(SendError::BlockPastEof {
                    id: obj_id,
                    block_idx: 0,
                    size: dnode.size,
                });
            }
            read_verified_block(
                self.io,
                self.cache,
                self.layout,
                &dnode.root_bp,
                leaf_buf,
                self.scratch,
            )?;
            if is_all_zero_block(leaf_buf) {
                return Err(SendError::AllZeroLeaf {
                    id: obj_id,
                    block_idx: 0,
                });
            }
            return on_leaf(
                self.io,
                self.cache,
                self.layout,
                self.scratch,
                0,
                dnode.root_bp.birth_txg,
                leaf_buf,
            );
        }

        // Clear any leftover frames from an earlier error (defensive).
        while let Some(frame) = self.stack.pop() {
            self.recycle_buf(frame.buf);
        }

        let root_cursor =
            self.load_indirect_cursor(&dnode.root_bp, dnode.nlevels - 1, expected_type, 0, true)?;
        self.stack.push(root_cursor);

        let result = loop {
            let next = match self.stack.last_mut() {
                None => break Ok(()),
                Some(frame) => {
                    let mut chosen = None;
                    while frame.next_slot < BLKPTRS_PER_INDIRECT {
                        let slot_idx = frame.next_slot;
                        frame.next_slot += 1;
                        let child_bp = decode_slot(&frame.buf, slot_idx)?;
                        if !child_bp.is_hole() {
                            let child_level = frame.level - 1;
                            let stride = 1u64 << (6 * child_level as u32);
                            let offset = (slot_idx as u64)
                                .checked_mul(stride)
                                .ok_or(SendError::IntegerOverflow)?;
                            let child_base = frame
                                .base_block
                                .checked_add(offset)
                                .ok_or(SendError::IntegerOverflow)?;
                            chosen = Some((child_bp, child_level, child_base));
                            break;
                        }
                    }
                    chosen
                }
            };

            let Some((child_bp, child_level, child_base)) = next else {
                if let Some(frame) = self.stack.pop() {
                    self.recycle_buf(frame.buf);
                }
                continue;
            };

            if child_level == 0 {
                if child_base >= max_blocks_for_size {
                    break Err(SendError::BlockPastEof {
                        id: obj_id,
                        block_idx: child_base,
                        size: dnode.size,
                    });
                }
                if let Err(err) = read_verified_block(
                    self.io,
                    self.cache,
                    self.layout,
                    &child_bp,
                    leaf_buf,
                    self.scratch,
                ) {
                    break Err(err.into());
                }
                if is_all_zero_block(leaf_buf) {
                    break Err(SendError::AllZeroLeaf {
                        id: obj_id,
                        block_idx: child_base,
                    });
                }
                if let Err(err) = on_leaf(
                    self.io,
                    self.cache,
                    self.layout,
                    self.scratch,
                    child_base,
                    child_bp.birth_txg,
                    leaf_buf,
                ) {
                    break Err(err);
                }
            } else {
                match self.load_indirect_cursor(
                    &child_bp,
                    child_level,
                    expected_type,
                    child_base,
                    false,
                ) {
                    Ok(cursor) => self.stack.push(cursor),
                    Err(err) => break Err(err),
                }
            }
        };

        while let Some(frame) = self.stack.pop() {
            self.recycle_buf(frame.buf);
        }
        result
    }

    fn load_indirect_cursor<E>(
        &mut self,
        bp: &BlkPtr,
        level: u8,
        expected_type: u8,
        base_block: u64,
        is_root: bool,
    ) -> Result<IndirectCursor, SendError<E>> {
        let mut buf = self.alloc_buf();
        if let Err(err) =
            read_verified_block(self.io, self.cache, self.layout, bp, &mut buf, self.scratch)
        {
            self.recycle_buf(buf);
            return Err(err.into());
        }

        let mut non_hole_count = 0usize;
        let mut any_upper_non_hole = false;
        let child_level = level - 1;
        for slot_idx in 0..BLKPTRS_PER_INDIRECT {
            let child_bp = match decode_slot(&buf, slot_idx) {
                Ok(c) => c,
                Err(err) => {
                    self.recycle_buf(buf);
                    return Err(err);
                }
            };
            let is_non_hole = match validate_child_bp(
                self.layout,
                &child_bp,
                child_level,
                expected_type,
                bp.birth_txg,
            ) {
                Ok(v) => v,
                Err(err) => {
                    self.recycle_buf(buf);
                    return Err(err);
                }
            };
            if is_non_hole {
                non_hole_count += 1;
                if slot_idx >= 1 {
                    any_upper_non_hole = true;
                }
            }
        }

        if non_hole_count == 0 {
            self.recycle_buf(buf);
            return Err(SendError::AllHoleIndirect {
                level,
                block: bp.offset_blocks,
            });
        }
        if is_root && !any_upper_non_hole {
            self.recycle_buf(buf);
            return Err(SendError::NonCanonicalHeight {
                nlevels: level + 1,
                block: bp.offset_blocks,
            });
        }

        Ok(IndirectCursor {
            buf,
            level,
            base_block,
            next_slot: 0,
        })
    }
}

pub(crate) fn validate_child_bp<E>(
    layout: &PoolLayout,
    bp: &BlkPtr,
    expected_level: u8,
    expected_type: u8,
    parent_txg: Txg,
) -> Result<bool, SendError<E>> {
    if bp.is_hole() {
        if *bp != BlkPtr::hole() {
            return Err(SendError::NonCanonicalHole);
        }
        return Ok(false);
    }

    let mut tmp = [0u8; BLKPTR_LEN];
    bp.encode(&mut tmp)?;
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(SendError::OutOfDataRegion(bp.offset_blocks));
    }
    if bp.level != expected_level {
        return Err(SendError::Tree(TreeError::UnexpectedLevel {
            expected: expected_level,
            found: bp.level,
        }));
    }
    if bp.obj_type != expected_type {
        return Err(SendError::Tree(TreeError::UnexpectedObjectType {
            expected: expected_type,
            found: bp.obj_type,
        }));
    }
    if bp.birth_txg > parent_txg {
        return Err(SendError::Tree(TreeError::ChildBirthTxgAfterParent {
            parent: parent_txg,
            child: bp.birth_txg,
        }));
    }
    Ok(true)
}

#[inline]
pub(crate) fn decode_slot<E>(
    indirect: &[u8; BLOCK_SIZE],
    slot_idx: usize,
) -> Result<BlkPtr, SendError<E>> {
    let off = slot_idx * BLKPTR_LEN;
    let slice: &[u8; BLKPTR_LEN] = indirect[off..off + BLKPTR_LEN]
        .try_into()
        .expect("BLOCK_SIZE is an exact multiple of BLKPTR_LEN");
    Ok(BlkPtr::decode(slice)?)
}

#[inline]
pub(crate) const fn is_user_object_type(obj_type: ObjectType) -> bool {
    matches!(
        obj_type,
        ObjectType::FileData | ObjectType::Directory | ObjectType::Symlink
    )
}

#[inline]
pub(crate) fn dnode_to_object_record(id: ObjectId, dnode: &Dnode, replace: bool) -> StreamRecord {
    StreamRecord::Object {
        id,
        obj_type: dnode.obj_type,
        replace,
        nlevels: dnode.nlevels,
        mode: dnode.mode,
        size: dnode.size,
        uid: dnode.uid,
        gid: dnode.gid,
        nlink: dnode.nlink,
        flags: dnode.flags,
        atime_ns: dnode.atime_ns,
        mtime_ns: dnode.mtime_ns,
        ctime_ns: dnode.ctime_ns,
    }
}

#[inline]
pub(crate) fn alloc_block_box() -> Box<[u8; BLOCK_SIZE]> {
    vec![0u8; BLOCK_SIZE]
        .into_boxed_slice()
        .try_into()
        .expect("vec length equals BLOCK_SIZE")
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::convert::Infallible;
    use core::fmt::Write as _;

    use super::*;
    use crate::blkptr::Compression;
    use crate::block_io::validate_block_range;
    use crate::codec::{
        encode_data_block, encode_indirect_block, encode_with_logical, CodecError, EncodedBlock,
    };
    use crate::cow::{cow_write_block, BlockAllocError, BlockAllocator, CowCtx};
    use crate::dnode::encode_dnode_block;
    use crate::objset::ObjSet;
    use crate::stream::{decode_stream, STREAM_FULL_HEADER_LEN};
    use crate::tree::read_object_block;
    use crate::types::BlockIoError;
    use crate::uberblock::{write_uberblock_slot, Uberblock, DEFAULT_LOG_BLOCKS};

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        reads: u64,
    }

    impl MemBlockIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                reads: 0,
            }
        }

        fn write_stored(&mut self, block: BlockId, encoded: &EncodedBlock) {
            let io_blk = encoded.io_block().expect("expected stored block");
            self.blocks[block.get() as usize].copy_from_slice(io_blk);
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            self.reads += count as u64;
            let base = start.get() as usize;
            for i in 0..count {
                let dst = &mut buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                dst.copy_from_slice(&self.blocks[base + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                let src = &buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                self.blocks[base + i].copy_from_slice(src);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    /// BlockIo wrapper that forbids reading primary/mirror uberblock rings and intent log.
    struct RingGuardIo<'a> {
        inner: &'a mut MemBlockIo,
        layout: PoolLayout,
        forbidden_reads: u64,
        data_reads: u64,
    }

    impl<'a> RingGuardIo<'a> {
        fn new(inner: &'a mut MemBlockIo, layout: PoolLayout) -> Self {
            Self {
                inner,
                layout,
                forbidden_reads: 0,
                data_reads: 0,
            }
        }
    }

    impl BlockIo for RingGuardIo<'_> {
        fn num_blocks(&self) -> u64 {
            self.inner.num_blocks()
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())?;
            for off in 0..count {
                let blk = BlockId::new(start.get() + off);
                if !self.layout.is_data_block(blk) {
                    self.forbidden_reads += 1;
                    panic!(
                        "send_full attempted forbidden read outside data region at block {}",
                        blk.get()
                    );
                }
            }
            self.data_reads += count;
            self.inner.read_blocks(start, buf)
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            self.inner.write_blocks(start, buf)
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.inner.flush()
        }
    }

    struct BumpAlloc {
        next: u64,
        end: u64,
    }

    impl BumpAlloc {
        fn new(start: BlockId, end: BlockId) -> Self {
            Self {
                next: start.get(),
                end: end.get(),
            }
        }
    }

    impl BlockAllocator for BumpAlloc {
        fn alloc_block(&mut self) -> Result<BlockId, BlockAllocError> {
            if self.next >= self.end {
                return Err(BlockAllocError::NoSpace);
            }
            let id = BlockId::new(self.next);
            self.next += 1;
            Ok(id)
        }
    }

    struct RecordCollector {
        header: Option<StreamHeader>,
        records: Vec<StreamRecord>,
    }

    impl RecordCollector {
        fn new() -> Self {
            Self {
                header: None,
                records: Vec::new(),
            }
        }
    }

    impl StreamSink for RecordCollector {
        type Error = Infallible;

        fn on_header(&mut self, header: &StreamHeader) -> Result<(), Self::Error> {
            assert!(self.header.is_none(), "header emitted twice");
            self.header = Some(*header);
            Ok(())
        }

        fn on_record(&mut self, record: &StreamRecord) -> Result<(), Self::Error> {
            self.records.push(record.clone());
            Ok(())
        }
    }

    struct FailingSink {
        fail_on_header: bool,
        fail_at_record: Option<usize>,
        seen_records: usize,
    }

    impl StreamSink for FailingSink {
        type Error = &'static str;

        fn on_header(&mut self, _header: &StreamHeader) -> Result<(), Self::Error> {
            if self.fail_on_header {
                return Err("header failed");
            }
            Ok(())
        }

        fn on_record(&mut self, _record: &StreamRecord) -> Result<(), Self::Error> {
            let idx = self.seen_records;
            self.seen_records += 1;
            if self.fail_at_record == Some(idx) {
                return Err("record failed");
            }
            Ok(())
        }
    }

    fn make_layout(data_blocks: u64) -> PoolLayout {
        PoolLayout::new(
            32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap()
    }

    fn compressible_block(tag: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [tag; BLOCK_SIZE];
        buf[0] = tag.wrapping_add(1);
        buf[BLOCK_SIZE - 1] = tag.wrapping_add(3);
        buf
    }

    fn incompressible_block(seed: u64) -> [u8; BLOCK_SIZE] {
        let mut out = [0u8; BLOCK_SIZE];
        let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        for chunk in out.as_chunks_mut::<8>().0 {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    fn store_leaf(
        io: &mut MemBlockIo,
        block: BlockId,
        txg: Txg,
        obj_type: ObjectType,
        plain: &[u8; BLOCK_SIZE],
        try_lz4: bool,
    ) -> BlkPtr {
        let encoded = encode_data_block(plain, try_lz4);
        match encoded {
            EncodedBlock::Hole => BlkPtr::hole(),
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } => {
                io.write_stored(block, &encoded);
                BlkPtr {
                    offset_blocks: block,
                    birth_txg: txg,
                    phys_len_sectors,
                    compression,
                    level: 0,
                    obj_type: obj_type.as_u8(),
                    phys_blake3,
                    logical_blake3,
                }
            }
        }
    }

    fn store_indirect(
        io: &mut MemBlockIo,
        block: BlockId,
        txg: Txg,
        level: u8,
        obj_type: ObjectType,
        ptrs: &[BlkPtr; BLKPTRS_PER_INDIRECT],
        try_lz4: bool,
    ) -> BlkPtr {
        let encoded = encode_indirect_block(ptrs, try_lz4).unwrap();
        match encoded {
            EncodedBlock::Hole => BlkPtr::hole(),
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } => {
                io.write_stored(block, &encoded);
                BlkPtr {
                    offset_blocks: block,
                    birth_txg: txg,
                    phys_len_sectors,
                    compression,
                    level,
                    obj_type: obj_type.as_u8(),
                    phys_blake3,
                    logical_blake3,
                }
            }
        }
    }

    fn store_root(
        io: &mut MemBlockIo,
        block: BlockId,
        txg: Txg,
        root: &ObjSetRoot,
        try_lz4: bool,
    ) -> BlkPtr {
        let bytes = root.to_bytes().unwrap();
        let logical = root.logical_blake3().unwrap();
        let encoded = encode_with_logical(&bytes, logical, try_lz4);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_blake3,
            ..
        } = encoded
        else {
            panic!("ObjSetRoot cannot be a hole");
        };
        io.write_stored(block, &encoded);
        BlkPtr {
            offset_blocks: block,
            birth_txg: txg,
            phys_len_sectors,
            compression,
            level: 0,
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            phys_blake3,
            logical_blake3: logical,
        }
    }

    fn store_meta_leaf(
        io: &mut MemBlockIo,
        block: BlockId,
        txg: Txg,
        dnodes: &[Dnode; DNODES_PER_BLOCK],
    ) -> BlkPtr {
        let mut plain = [0u8; BLOCK_SIZE];
        encode_dnode_block(dnodes, &mut plain).unwrap();
        let logical = crate::dnode::logical_blake3_dnode_block(dnodes).unwrap();
        let encoded = encode_with_logical(&plain, logical, false);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_blake3,
            ..
        } = encoded
        else {
            panic!("non-free meta leaf cannot be a hole");
        };
        io.write_stored(block, &encoded);
        BlkPtr {
            offset_blocks: block,
            birth_txg: txg,
            phys_len_sectors,
            compression,
            level: 0,
            obj_type: ObjectType::MetaDnode.as_u8(),
            phys_blake3,
            logical_blake3: logical,
        }
    }

    fn make_simple_dnode(obj_type: ObjectType, size: u64, nlevels: u8, root_bp: BlkPtr) -> Dnode {
        Dnode {
            obj_type,
            nlevels,
            mode: 0o100_644,
            size,
            generation: 1,
            uid: 100,
            gid: 200,
            nlink: 1,
            flags: 0,
            atime_ns: 1,
            mtime_ns: 2,
            ctime_ns: 3,
            root_bp,
            used_blocks: 1,
        }
    }

    fn build_dataset(
        layout: &PoolLayout,
        alloc_start: BlockId,
        base_txg: u64,
        try_lz4: bool,
        churn_generations: usize,
    ) -> (MemBlockIo, BlkPtr, ObjSetRoot, Vec<(ObjectId, Dnode)>) {
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(alloc_start, layout.data_end());
        let mut os = ObjSet::empty();

        // Optional generation/slot churn to prove send_full ignores pool-local generation.
        for i in 0..churn_generations {
            let mut ctx = CowCtx::new(
                layout,
                Txg::new(base_txg + i as u64),
                try_lz4,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            let h = os
                .alloc_object(
                    ObjectType::FileData,
                    0o100_600,
                    0,
                    0,
                    10,
                    ctx.io,
                    ctx.cache,
                    ctx.layout,
                )
                .unwrap();
            let _ = os.free_object(h, &mut ctx).unwrap();
        }

        let txg1 = Txg::new(base_txg + churn_generations as u64);

        // 1. Directory object (root_dir_id).
        let dir_h = os
            .alloc_object(
                ObjectType::Directory,
                0o040_755,
                0,
                0,
                1_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        os.set_root_dir(dir_h, &mut io, &mut cache, layout).unwrap();
        let mut dir_dn = os.get_dnode(dir_h.id, &mut io, &mut cache, layout).unwrap();
        let dir_blk = compressible_block(0xD1);
        {
            let mut ctx = CowCtx::new(layout, txg1, try_lz4, &mut io, &mut cache, &mut alloc);
            let c =
                cow_write_block(&dir_dn, 0, &dir_blk, Some(BLOCK_SIZE as u64), &mut ctx).unwrap();
            dir_dn = c.dnode;
        }
        os.update_dnode(dir_h, dir_dn, &mut io, &mut cache, layout)
            .unwrap();

        // 2. Sparse file with holes across 3 levels (blocks 0, 7, 64 -> nlevels = 3).
        let sparse_h = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                1000,
                1000,
                2_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        let mut sparse_dn = os
            .get_dnode(sparse_h.id, &mut io, &mut cache, layout)
            .unwrap();
        let sparse_size = 65 * BLOCK_SIZE as u64;
        {
            let mut ctx = CowCtx::new(layout, txg1, try_lz4, &mut io, &mut cache, &mut alloc);
            let c0 = cow_write_block(
                &sparse_dn,
                0,
                &compressible_block(0x11),
                Some(sparse_size),
                &mut ctx,
            )
            .unwrap();
            let c7 = cow_write_block(
                &c0.dnode,
                7,
                &incompressible_block(7),
                Some(sparse_size),
                &mut ctx,
            )
            .unwrap();
            let c64 = cow_write_block(
                &c7.dnode,
                64,
                &compressible_block(0x64),
                Some(sparse_size),
                &mut ctx,
            )
            .unwrap();
            sparse_dn = c64.dnode;
        }
        assert_eq!(sparse_dn.nlevels, 3);
        os.update_dnode(sparse_h, sparse_dn, &mut io, &mut cache, layout)
            .unwrap();

        // 3. Dense multi-block file (70 blocks, mix of LZ4-compressible and incompressible).
        let dense_h = os
            .alloc_object(
                ObjectType::FileData,
                0o100_640,
                1001,
                1002,
                3_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        let mut dense_dn = os
            .get_dnode(dense_h.id, &mut io, &mut cache, layout)
            .unwrap();
        let dense_blocks = 70u64;
        let dense_size = dense_blocks * BLOCK_SIZE as u64 - 123;
        {
            let mut ctx = CowCtx::new(
                layout,
                Txg::new(txg1.get() + 1),
                try_lz4,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            for b in 0..dense_blocks {
                let data = if b % 2 == 0 {
                    compressible_block((b as u8).wrapping_add(1))
                } else {
                    incompressible_block(100 + b)
                };
                let c = cow_write_block(&dense_dn, b, &data, Some(dense_size), &mut ctx).unwrap();
                dense_dn = c.dnode;
            }
        }
        assert_eq!(dense_dn.nlevels, 3);
        os.update_dnode(dense_h, dense_dn, &mut io, &mut cache, layout)
            .unwrap();

        // 4. Symlink object (1 block).
        let sym_h = os
            .alloc_object(
                ObjectType::Symlink,
                0o120_777,
                0,
                0,
                4_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        let mut sym_dn = os.get_dnode(sym_h.id, &mut io, &mut cache, layout).unwrap();
        let mut sym_blk = [0u8; BLOCK_SIZE];
        sym_blk[..11].copy_from_slice(b"/etc/target");
        {
            let mut ctx = CowCtx::new(
                layout,
                Txg::new(txg1.get() + 1),
                try_lz4,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            let c = cow_write_block(&sym_dn, 0, &sym_blk, Some(11), &mut ctx).unwrap();
            sym_dn = c.dnode;
        }
        os.update_dnode(sym_h, sym_dn, &mut io, &mut cache, layout)
            .unwrap();

        // 5. Empty file (hole root_bp, nlevels = 1).
        let empty_h = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                1000,
                1000,
                5_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        let empty_dn = os
            .get_dnode(empty_h.id, &mut io, &mut cache, layout)
            .unwrap();

        // 6. Allocated then freed object (must NOT appear in stream).
        let temp_h = os
            .alloc_object(
                ObjectType::FileData,
                0o100_600,
                0,
                0,
                6_000,
                &mut io,
                &mut cache,
                layout,
            )
            .unwrap();
        {
            let mut ctx = CowCtx::new(
                layout,
                Txg::new(txg1.get() + 2),
                try_lz4,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            let _ = os.free_object(temp_h, &mut ctx).unwrap();
        }

        // Flush commit.
        let commit = {
            let mut ctx = CowCtx::new(
                layout,
                Txg::new(txg1.get() + 2),
                try_lz4,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            os.flush(&mut ctx).unwrap()
        };

        let objects = vec![
            (dir_h.id, dir_dn),
            (sparse_h.id, sparse_dn),
            (dense_h.id, dense_dn),
            (sym_h.id, sym_dn),
            (empty_h.id, empty_dn),
        ];

        (io, commit.root_bp, commit.root, objects)
    }

    #[test]
    fn empty_objset_full_send_hole_and_flushed_round_trip() {
        let layout = make_layout(128);
        let lineage = [0xA5; 16];
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();

        // Case 1: canonical hole root_bp.
        let mut wire_hole = Vec::new();
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), Infallible> {
            wire_hole.extend_from_slice(chunk);
            Ok(())
        });
        let hole_summary = send_full(
            &mut io,
            &mut cache,
            &layout,
            &BlkPtr::hole(),
            lineage,
            &mut sink,
        )
        .unwrap();
        assert_eq!(io.reads, 0);
        let empty_logical = ObjSetRoot::empty().logical_blake3().unwrap();
        assert_eq!(hole_summary.header.lineage_id, lineage);
        assert_eq!(hole_summary.header.target_root_phys, [0u8; 16]);
        assert_eq!(hole_summary.header.target_root_logical, empty_logical);
        assert_eq!(hole_summary.header.base, None);
        assert_eq!(hole_summary.sender_txg, Txg::ZERO);
        assert_eq!(hole_summary.root_dir_id, ObjectId::META_DNODE);
        assert_eq!(hole_summary.record_count, 1);
        assert_eq!(hole_summary.object_count, 0);
        assert_eq!(hole_summary.write_count, 0);

        let (hdr, recs) = decode_stream(&wire_hole).unwrap();
        assert_eq!(hdr, hole_summary.header);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            recs[0],
            dnode_to_object_record(ObjectId::META_DNODE, &ObjSetRoot::empty().meta_dnode, false)
        );

        // Case 2: flushed empty ObjSet on disk.
        let mut alloc = BumpAlloc::new(layout.data_start(), layout.data_end());
        let mut os = ObjSet::empty();
        let commit = {
            let mut ctx = CowCtx::new(&layout, Txg::new(7), true, &mut io, &mut cache, &mut alloc);
            os.flush(&mut ctx).unwrap()
        };
        let mut fresh_cache = BlockCache::new(8).unwrap();
        let mut wire_disk = Vec::new();
        let mut disk_sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), Infallible> {
            wire_disk.extend_from_slice(chunk);
            Ok(())
        });
        let disk_summary = send_full(
            &mut io,
            &mut fresh_cache,
            &layout,
            &commit.root_bp,
            lineage,
            &mut disk_sink,
        )
        .unwrap();
        assert_eq!(
            disk_summary.header.target_root_phys,
            commit.root_bp.phys_blake3
        );
        assert_eq!(disk_summary.header.target_root_logical, empty_logical);
        assert_eq!(disk_summary.sender_txg, Txg::new(7));
        assert_eq!(disk_summary.record_count, 1);
        let (_, disk_recs) = decode_stream(&wire_disk).unwrap();
        assert_eq!(disk_recs, recs);
    }

    #[test]
    fn multi_object_full_send_round_trips_and_skips_holes() {
        let layout = make_layout(512);
        let lineage = [0x33; 16];
        let (mut io, root_bp, root, objects) =
            build_dataset(&layout, layout.data_start(), 10, true, 0);
        assert_eq!(objects[0].1.root_bp.compression, Compression::Lz4);

        let mut cache = BlockCache::new(16).unwrap();
        let mut wire = Vec::new();
        let mut max_chunk = 0usize;
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), Infallible> {
            max_chunk = max_chunk.max(chunk.len());
            wire.extend_from_slice(chunk);
            Ok(())
        });
        let summary =
            send_full(&mut io, &mut cache, &layout, &root_bp, lineage, &mut sink).unwrap();

        // Streaming guarantee: each emitted chunk is bounded by RECORD_LEN_WRITE.
        assert!(max_chunk <= RECORD_LEN_WRITE);
        assert_eq!(summary.header.lineage_id, lineage);
        assert_eq!(summary.header.target_root_phys, root_bp.phys_blake3);
        assert_eq!(summary.header.target_root_logical, root_bp.logical_blake3);
        assert_eq!(summary.header.base, None);
        assert_eq!(summary.sender_txg, root_bp.birth_txg);
        assert_eq!(summary.root_dir_id, root.root_dir_id);
        assert_eq!(summary.object_count, objects.len() as u64);
        // Expected writes: dir(1) + sparse(3) + dense(70) + sym(1) + empty(0) = 75.
        assert_eq!(summary.write_count, 75);
        // Expected payload records: meta(1) + objects(5) + writes(75) = 81.
        assert_eq!(summary.record_count, 81);

        let (hdr, recs) = decode_stream(&wire).unwrap();
        assert_eq!(hdr, summary.header);
        assert_eq!(recs.len(), 81);
        assert_eq!(
            recs[0],
            dnode_to_object_record(ObjectId::META_DNODE, &root.meta_dnode, false)
        );

        let mut cursor = 1usize;
        let mut verify_cache = BlockCache::new(16).unwrap();
        let mut prev_id = ObjectId::META_DNODE;
        for (expected_id, expected_dn) in &objects {
            assert!(*expected_id > prev_id);
            prev_id = *expected_id;
            assert_eq!(
                recs[cursor],
                dnode_to_object_record(*expected_id, expected_dn, true)
            );
            cursor += 1;

            let mut prev_blk: Option<u64> = None;
            while cursor < recs.len() {
                let StreamRecord::Write {
                    id,
                    block_idx,
                    data,
                } = &recs[cursor]
                else {
                    break;
                };
                assert_eq!(id, expected_id);
                if let Some(pb) = prev_blk {
                    assert!(*block_idx > pb);
                }
                prev_blk = Some(*block_idx);
                let mut disk_plain = [0u8; BLOCK_SIZE];
                read_object_block(
                    &mut io,
                    &mut verify_cache,
                    &layout,
                    expected_dn,
                    *block_idx,
                    &mut disk_plain,
                )
                .unwrap();
                assert_eq!(**data, disk_plain);
                cursor += 1;
            }
        }
        assert_eq!(cursor, recs.len());
    }

    #[test]
    fn placement_txg_compression_and_generation_independence() {
        let layout = make_layout(1024);
        let lineage = [0x77; 16];

        let (mut io_a, root_a, _, _) = build_dataset(&layout, layout.data_start(), 5, false, 0);
        let (mut io_b, root_b, _, _) = build_dataset(
            &layout,
            BlockId::new(layout.data_start().get() + 250),
            420,
            true,
            4,
        );

        let mut wire_a = Vec::new();
        let mut sink_a = EncodedStreamSink::new(|c: &[u8]| -> Result<(), Infallible> {
            wire_a.extend_from_slice(c);
            Ok(())
        });
        let sum_a = send_full(
            &mut io_a,
            &mut BlockCache::new(16).unwrap(),
            &layout,
            &root_a,
            lineage,
            &mut sink_a,
        )
        .unwrap();

        let mut wire_b = Vec::new();
        let mut sink_b = EncodedStreamSink::new(|c: &[u8]| -> Result<(), Infallible> {
            wire_b.extend_from_slice(c);
            Ok(())
        });
        let sum_b = send_full(
            &mut io_b,
            &mut BlockCache::new(16).unwrap(),
            &layout,
            &root_b,
            lineage,
            &mut sink_b,
        )
        .unwrap();

        assert_ne!(sum_a.header.target_root_phys, sum_b.header.target_root_phys);
        assert_ne!(sum_a.sender_txg, sum_b.sender_txg);
        assert_eq!(
            sum_a.header.target_root_logical,
            sum_b.header.target_root_logical
        );
        // Entire wire stream after the physical header (all records + End) must match byte-for-byte.
        assert_eq!(
            &wire_a[STREAM_FULL_HEADER_LEN..],
            &wire_b[STREAM_FULL_HEADER_LEN..]
        );
        let (_, recs_a) = decode_stream(&wire_a).unwrap();
        let (_, recs_b) = decode_stream(&wire_b).unwrap();
        assert_eq!(recs_a, recs_b);
    }

    #[test]
    fn corrupt_root_meta_indirect_and_data_leaf_fail_checksum() {
        let layout = make_layout(256);
        let base = layout.data_start().get();
        let lineage = [0x55; 16];
        let txg = Txg::new(20);
        let mut io = MemBlockIo::new(layout.total_blocks());

        // Build a user object with nlevels = 2 (leaf at slot 1).
        let leaf_data = compressible_block(0x42);
        let leaf_blk = BlockId::new(base);
        let leaf_bp = store_leaf(
            &mut io,
            leaf_blk,
            txg,
            ObjectType::FileData,
            &leaf_data,
            false,
        );
        let mut obj_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        obj_ptrs[1] = leaf_bp;
        let obj_ind_blk = BlockId::new(base + 1);
        let obj_ind_bp = store_indirect(
            &mut io,
            obj_ind_blk,
            txg,
            1,
            ObjectType::FileData,
            &obj_ptrs,
            false,
        );
        let file_dn = make_simple_dnode(ObjectType::FileData, 2 * BLOCK_SIZE as u64, 2, obj_ind_bp);

        // Place user object in meta-dnode leaf 1 (object ID 16) so meta_dnode has nlevels = 2.
        let mut meta_leaf_dnodes = [Dnode::free(); DNODES_PER_BLOCK];
        meta_leaf_dnodes[0] = file_dn;
        let meta_leaf_blk = BlockId::new(base + 2);
        let meta_leaf_bp = store_meta_leaf(&mut io, meta_leaf_blk, txg, &meta_leaf_dnodes);

        let mut meta_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        meta_ptrs[1] = meta_leaf_bp;
        let meta_ind_blk = BlockId::new(base + 3);
        let meta_ind_bp = store_indirect(
            &mut io,
            meta_ind_blk,
            txg,
            1,
            ObjectType::MetaDnode,
            &meta_ptrs,
            false,
        );

        let root = ObjSetRoot {
            flags: 0,
            root_dir_id: ObjectId::META_DNODE,
            next_object_id: 17,
            next_generation: 2,
            object_count: 1,
            unlinked_count: 0,
            meta_dnode: Dnode {
                obj_type: ObjectType::MetaDnode,
                nlevels: 2,
                mode: 0,
                size: 2 * BLOCK_SIZE as u64,
                generation: 0,
                uid: 0,
                gid: 0,
                nlink: 0,
                flags: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                root_bp: meta_ind_bp,
                used_blocks: 2,
            },
        };
        let root_blk = BlockId::new(base + 4);
        let root_bp = store_root(&mut io, root_blk, txg, &root, false);

        // Sanity check: uncorrupted send succeeds.
        let mut ok_sink = RecordCollector::new();
        let sum = send_full(
            &mut io,
            &mut BlockCache::new(16).unwrap(),
            &layout,
            &root_bp,
            lineage,
            &mut ok_sink,
        )
        .unwrap();
        assert_eq!(sum.object_count, 1);
        assert_eq!(sum.write_count, 1);

        // Flip 1 bit in each layer and verify DigestMismatch.
        for (label, blk) in [
            ("ObjSetRoot", root_blk),
            ("meta-dnode indirect", meta_ind_blk),
            ("meta-dnode leaf", meta_leaf_blk),
            ("user indirect", obj_ind_blk),
            ("user leaf", leaf_blk),
        ] {
            io.blocks[blk.get() as usize][100] ^= 0x01;
            let res = send_full(
                &mut io,
                &mut BlockCache::new(16).unwrap(),
                &layout,
                &root_bp,
                lineage,
                &mut RecordCollector::new(),
            );
            assert_eq!(
                res,
                Err(SendError::Tree(TreeError::Codec(
                    CodecError::DigestMismatch
                ))),
                "expected DigestMismatch for corrupted {label}"
            );
            io.blocks[blk.get() as usize][100] ^= 0x01;
        }

        // Flip 1 bit in ObjSetRoot and recompute phys_blake3 -> caught by ObjSetRoot checksum.
        io.blocks[root_blk.get() as usize][200] ^= 0x01;
        let mut bad_csum_bp = root_bp;
        bad_csum_bp.phys_blake3 =
            crate::codec::phys_blake3_128(&io.blocks[root_blk.get() as usize]);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(16).unwrap(),
                &layout,
                &bad_csum_bp,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::ObjSet(ObjSetError::ChecksumMismatch))
        );
        io.blocks[root_blk.get() as usize][200] ^= 0x01;

        // Valid ObjSetRoot block with wrong root_bp.logical_blake3 -> caught by LogicalDigestMismatch.
        let mut bad_log_bp = root_bp;
        bad_log_bp.logical_blake3[0] ^= 0xFF;
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(16).unwrap(),
                &layout,
                &bad_log_bp,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::LogicalDigestMismatch)
        );
    }

    #[test]
    fn never_reads_uberblock_rings_or_intent_log() {
        let layout = make_layout(512);
        let lineage = [0x12; 16];
        let (mut io, root_bp, _, _) = build_dataset(&layout, layout.data_start(), 50, true, 0);

        // Write a real uberblock to both rings and poison the intent log.
        let ub = Uberblock::new(
            root_bp.birth_txg,
            999,
            layout,
            [0xEE; 32],
            root_bp,
            BlkPtr::hole(),
        );
        write_uberblock_slot(&mut io, layout, &ub).unwrap();
        io.blocks[layout.log_start().get() as usize].fill(0xCC);

        // Full send through RingGuardIo must succeed with zero reads outside data region.
        let mut guarded = RingGuardIo::new(&mut io, layout);
        let mut collector = RecordCollector::new();
        let sum = send_full(
            &mut guarded,
            &mut BlockCache::new(8).unwrap(),
            &layout,
            &root_bp,
            lineage,
            &mut collector,
        )
        .unwrap();
        assert_eq!(guarded.forbidden_reads, 0);
        assert!(guarded.data_reads > 0);
        assert_eq!(sum.object_count, 5);

        // root_bp pointing into primary ring, intent log, mirror ring, or OOB is rejected before I/O.
        for bad_block in [
            BlockId::new(1),
            layout.log_start(),
            layout.mirror_ub_start(),
            BlockId::new(layout.total_blocks()),
        ] {
            let mut bad_bp = root_bp;
            bad_bp.offset_blocks = bad_block;
            let reads_before = guarded.data_reads;
            assert_eq!(
                send_full(
                    &mut guarded,
                    &mut BlockCache::new(8).unwrap(),
                    &layout,
                    &bad_bp,
                    lineage,
                    &mut RecordCollector::new(),
                ),
                Err(SendError::OutOfDataRegion(bad_block))
            );
            assert_eq!(guarded.forbidden_reads, 0);
            assert_eq!(guarded.data_reads, reads_before);
        }
    }

    #[test]
    fn rejects_invalid_pointers_non_canonical_trees_and_propagates_sink_errors() {
        let layout = make_layout(128);
        let base = layout.data_start().get();
        let lineage = [0x99; 16];
        let txg = Txg::new(10);
        let mut io = MemBlockIo::new(layout.total_blocks());

        // 1. Non-canonical hole root_bp.
        let mut bad_hole = BlkPtr::hole();
        bad_hole.birth_txg = Txg::new(1);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bad_hole,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::NonCanonicalHole)
        );

        // 2. Wrong root level / obj_type.
        let mut dummy_root_bp = BlkPtr {
            offset_blocks: BlockId::new(base),
            birth_txg: txg,
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 1,
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            phys_blake3: [0; 16],
            logical_blake3: [0; 16],
        };
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &dummy_root_bp,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::UnexpectedRootLevel {
                expected: 0,
                found: 1
            })
        );
        dummy_root_bp.level = 0;
        dummy_root_bp.obj_type = ObjectType::FileData.as_u8();
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &dummy_root_bp,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::UnexpectedRootObjectType {
                expected: ObjectType::ObjSetRoot,
                found: ObjectType::FileData.as_u8(),
            })
        );

        // Helper to wrap a single meta leaf at block 0 into an ObjSetRoot.
        let wrap_meta_leaf =
            |io: &mut MemBlockIo, dnodes: &[Dnode; DNODES_PER_BLOCK], root_txg: Txg| {
                let meta_bp = store_meta_leaf(io, BlockId::new(base + 10), txg, dnodes);
                let root = ObjSetRoot {
                    flags: 0,
                    root_dir_id: ObjectId::META_DNODE,
                    next_object_id: 2,
                    next_generation: 2,
                    object_count: 1,
                    unlinked_count: 0,
                    meta_dnode: Dnode {
                        obj_type: ObjectType::MetaDnode,
                        nlevels: 1,
                        mode: 0,
                        size: BLOCK_SIZE as u64,
                        generation: 0,
                        uid: 0,
                        gid: 0,
                        nlink: 0,
                        flags: 0,
                        atime_ns: 0,
                        mtime_ns: 0,
                        ctime_ns: 0,
                        root_bp: meta_bp,
                        used_blocks: 1,
                    },
                };
                store_root(io, BlockId::new(base + 11), root_txg, &root, false)
            };

        // 3. Non-free meta-dnode slot 0.
        let mut slot0_busy = [Dnode::free(); DNODES_PER_BLOCK];
        slot0_busy[0] = make_simple_dnode(ObjectType::FileData, 0, 1, BlkPtr::hole());
        let bp_s0 = wrap_meta_leaf(&mut io, &slot0_busy, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_s0,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::NonFreeMetaDnodeSlot)
        );

        // 4. Non-user object type inside meta-dnode.
        let mut bad_user = [Dnode::free(); DNODES_PER_BLOCK];
        bad_user[1] = make_simple_dnode(ObjectType::Deadlist, 0, 1, BlkPtr::hole());
        let bp_bu = wrap_meta_leaf(&mut io, &bad_user, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_bu,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::InvalidUserObjectType {
                id: ObjectId::new(1),
                obj_type: ObjectType::Deadlist,
            })
        );

        // 5. Child birth_txg > parent birth_txg (meta_dnode newer than ObjSetRoot).
        let mut valid_dnodes = [Dnode::free(); DNODES_PER_BLOCK];
        valid_dnodes[1] = make_simple_dnode(ObjectType::FileData, 0, 1, BlkPtr::hole());
        let bp_future = wrap_meta_leaf(&mut io, &valid_dnodes, Txg::new(9));
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_future,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::Tree(TreeError::ChildBirthTxgAfterParent {
                parent: Txg::new(9),
                child: txg,
            }))
        );

        // 6. Non-canonical height: nlevels = 2 with only slot 0 occupied.
        let leaf_bp = store_leaf(
            &mut io,
            BlockId::new(base + 1),
            txg,
            ObjectType::FileData,
            &compressible_block(0x5A),
            false,
        );
        let mut only_slot0 = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        only_slot0[0] = leaf_bp;
        let bad_height_ind_blk = BlockId::new(base + 2);
        let bad_height_ind_bp = store_indirect(
            &mut io,
            bad_height_ind_blk,
            txg,
            1,
            ObjectType::FileData,
            &only_slot0,
            false,
        );
        let mut non_canon_dn = [Dnode::free(); DNODES_PER_BLOCK];
        non_canon_dn[1] = make_simple_dnode(
            ObjectType::FileData,
            BLOCK_SIZE as u64,
            2,
            bad_height_ind_bp,
        );
        let bp_nc = wrap_meta_leaf(&mut io, &non_canon_dn, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_nc,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::NonCanonicalHeight {
                nlevels: 2,
                block: bad_height_ind_blk,
            })
        );

        // 7. All-hole indirect block (hand-encoded with Compression::None).
        let zero_ind = [0u8; BLOCK_SIZE];
        let all_hole_blk = BlockId::new(base + 3);
        let all_hole_log = crate::codec::logical_blake3_ptr_entries(
            crate::codec::DOMAIN_PTR_BLOCK,
            &[BlkPtr::hole(); BLKPTRS_PER_INDIRECT],
        );
        let all_hole_enc = encode_with_logical(&zero_ind, all_hole_log, false);
        io.write_stored(all_hole_blk, &all_hole_enc);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_blake3,
            ..
        } = all_hole_enc
        else {
            unreachable!();
        };
        let all_hole_bp = BlkPtr {
            offset_blocks: all_hole_blk,
            birth_txg: txg,
            phys_len_sectors,
            compression,
            level: 1,
            obj_type: ObjectType::FileData.as_u8(),
            phys_blake3,
            logical_blake3: all_hole_log,
        };
        let mut ah_dn = [Dnode::free(); DNODES_PER_BLOCK];
        ah_dn[1] = make_simple_dnode(ObjectType::FileData, BLOCK_SIZE as u64, 2, all_hole_bp);
        let bp_ah = wrap_meta_leaf(&mut io, &ah_dn, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_ah,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::AllHoleIndirect {
                level: 1,
                block: all_hole_blk,
            })
        );

        // 8. Non-hole all-zero leaf block.
        let zero_leaf_blk = BlockId::new(base + 4);
        let zero_leaf_log = crate::codec::logical_blake3_leaf(&[0u8; BLOCK_SIZE]);
        let zero_leaf_enc = encode_with_logical(&[0u8; BLOCK_SIZE], zero_leaf_log, false);
        io.write_stored(zero_leaf_blk, &zero_leaf_enc);
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_blake3,
            ..
        } = zero_leaf_enc
        else {
            unreachable!();
        };
        let zero_leaf_bp = BlkPtr {
            offset_blocks: zero_leaf_blk,
            birth_txg: txg,
            phys_len_sectors,
            compression,
            level: 0,
            obj_type: ObjectType::FileData.as_u8(),
            phys_blake3,
            logical_blake3: zero_leaf_log,
        };
        let mut zl_dn = [Dnode::free(); DNODES_PER_BLOCK];
        zl_dn[1] = make_simple_dnode(ObjectType::FileData, BLOCK_SIZE as u64, 1, zero_leaf_bp);
        let bp_zl = wrap_meta_leaf(&mut io, &zl_dn, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_zl,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::AllZeroLeaf {
                id: ObjectId::new(1),
                block_idx: 0,
            })
        );

        // 9. Leaf block past EOF.
        let mut eof_dn = [Dnode::free(); DNODES_PER_BLOCK];
        eof_dn[1] = make_simple_dnode(ObjectType::FileData, 0, 1, leaf_bp);
        let bp_eof = wrap_meta_leaf(&mut io, &eof_dn, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_eof,
                lineage,
                &mut RecordCollector::new(),
            ),
            Err(SendError::BlockPastEof {
                id: ObjectId::new(1),
                block_idx: 0,
                size: 0,
            })
        );

        // 10. Sink error propagation (header, meta record, End record).
        let bp_ok = wrap_meta_leaf(&mut io, &valid_dnodes, txg);
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_ok,
                lineage,
                &mut FailingSink {
                    fail_on_header: true,
                    fail_at_record: None,
                    seen_records: 0,
                },
            ),
            Err(SendError::Sink("header failed"))
        );
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_ok,
                lineage,
                &mut FailingSink {
                    fail_on_header: false,
                    fail_at_record: Some(0),
                    seen_records: 0,
                },
            ),
            Err(SendError::Sink("record failed"))
        );
        assert_eq!(
            send_full(
                &mut io,
                &mut BlockCache::new(8).unwrap(),
                &layout,
                &bp_ok,
                lineage,
                &mut FailingSink {
                    fail_on_header: false,
                    fail_at_record: Some(2),
                    seen_records: 0,
                },
            ),
            Err(SendError::Sink("record failed"))
        );

        // 11. Display smoke test.
        let mut s = String::new();
        let err: SendError<&'static str> = SendError::NonCanonicalHole;
        write!(&mut s, "{err}").unwrap();
        assert!(!s.is_empty());
        let enc_err: EncodeSinkError<&'static str> = EncodeSinkError::Write("disk full");
        s.clear();
        write!(&mut s, "{enc_err}").unwrap();
        assert!(!s.is_empty());
    }
}
