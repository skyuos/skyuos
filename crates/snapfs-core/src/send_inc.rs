//! Incremental root-based SnapFS stream sender (`docs/skyuos-design.md` §6.3).
//!
//! [`send_incremental`] streams the delta between a verified base `ObjSetRoot`
//! (at local `base_txg`, identified by `base_manifest_id`) and a verified
//! target `ObjSetRoot` (with `base_root_bp.birth_txg <= base_txg <=
//! target_root_bp.birth_txg`):
//!
//! - **Never reads the uberblock rings or intent log:** every non-hole pointer
//!   (both base and target) is validated to lie inside
//!   `[layout.data_start(), layout.data_end())` before any cache lookup or
//!   [`BlockIo`] read.
//! - **Verifies `phys_blake3` on every read:** all block loads go through
//!   [`read_verified_block`], which enforces `phys_blake3` on cache misses and
//!   [`BlockProvenance`](crate::BlockProvenance) matching on warm cache hits.
//! - **Birth-TXG pruning:** any non-hole subtree (meta-dnode or user-object
//!   indirect block or leaf) whose `bp.birth_txg <= base_txg` is skipped in
//!   `O(1)` with **zero** reads of either the target or base subtree.
//! - **Replace-by-generation:** for every object slot in a rewritten meta-dnode
//!   leaf block:
//!   - Live in base, free in target -> coalesced ascending
//!     [`StreamRecord::FreeObjects`].
//!   - Free in base, live in target, or `generation`/`obj_type` changed ->
//!     [`StreamRecord::Object`] with `replace: true` followed by all non-hole
//!     [`StreamRecord::Write`] blocks of the target object (never reading the
//!     replaced base object).
//!   - Live in both with matching `(generation, obj_type)` -> skipped if
//!     logically identical and rooted at `<= base_txg`; otherwise
//!     [`StreamRecord::Object`] with `replace: false` plus incremental `WRITE`
//!     and coalesced `FREE` records (including `FREE { id, 0, 1 }` when a
//!     dnode's root pointer becomes a hole).
//! - **Meta-dnode `OBJECT`:** always emits the meta-dnode `OBJECT` metadata
//!   (`ObjectId::META_DNODE`, `replace: false`) so `recv` (`FS26`) updates the
//!   meta-dnode height/size and drops objects beyond the new `nlevels` span.
//! - **Bounded stack and heap usage:** iterative fan-out-64 traversal reuses
//!   pooled 4 KiB buffers (`<= 2 * (MAX_NLEVELS - 1)` per active tree) and a
//!   single `Box<[u8; BLOCK_SIZE]>` payload buffer across all `Write` records.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ckpt_types::ManifestId;

use crate::blkptr::{BlkPtr, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::cache::BlockCache;
use crate::codec::is_all_zero_block;
use crate::dnode::{Dnode, DNODES_PER_BLOCK, DNODE_LEN};
use crate::objset::ObjSetRoot;
use crate::send::{
    alloc_block_box, decode_slot, dnode_to_object_record, is_user_object_type, validate_child_bp,
    SendError, SendSummary, StreamSink, TreeWalker,
};
use crate::stream::{StreamBase, StreamHeader, StreamRecord};
use crate::tree::{read_verified_block, TreeError};
use crate::types::{ObjectId, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout};

/// Streams an incremental SnapFS dataset delta from `base_root_bp` (local
/// `base_txg`, identified by `base_manifest_id`) to `target_root_bp`.
///
/// The caller must guarantee the §6.3 ancestry precondition: the sending pool's
/// live dataset passed through `base_root_bp` at local `base_txg` and reached
/// `target_root_bp` by CoW alone. Rejects any `birth_txg` regression
/// (`base_root_bp.birth_txg > base_txg` or `base_txg > target_root_bp.birth_txg`)
/// before performing I/O.
///
/// Never reads either uberblock ring or the intent log, and verifies
/// `phys_blake3` on every block read. Returns the same [`SendSummary`] type as
/// [`send_full`](crate::send_full) with `header.base = Some(...)`.
#[allow(clippy::too_many_arguments)]
pub fn send_incremental<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_root_bp: &BlkPtr,
    base_manifest_id: ManifestId,
    base_txg: Txg,
    target_root_bp: &BlkPtr,
    lineage_id: [u8; 16],
    sink: &mut S,
) -> Result<SendSummary, SendError<S::Error>> {
    // Validate root pointers and TXG monotonicity before any cache lookup or I/O.
    let base_is_non_hole = validate_root_bp(layout, base_root_bp)?;
    let target_is_non_hole = validate_root_bp(layout, target_root_bp)?;

    if base_root_bp.birth_txg > base_txg {
        return Err(SendError::BirthTxgRegression {
            earlier: base_root_bp.birth_txg,
            later: base_txg,
        });
    }
    if base_txg > target_root_bp.birth_txg {
        return Err(SendError::BirthTxgRegression {
            earlier: base_txg,
            later: target_root_bp.birth_txg,
        });
    }

    let mut scratch = alloc_block_box();

    let (base_root, base_phys, base_logical) = load_verified_root(
        io,
        cache,
        layout,
        base_root_bp,
        base_is_non_hole,
        &mut scratch,
    )?;

    let (target_root, target_root_phys, target_root_logical) = if target_root_bp == base_root_bp {
        (base_root, base_phys, base_logical)
    } else {
        load_verified_root(
            io,
            cache,
            layout,
            target_root_bp,
            target_is_non_hole,
            &mut scratch,
        )?
    };

    validate_dnode_root_canonical(&base_root.meta_dnode)?;
    validate_dnode_root_canonical(&target_root.meta_dnode)?;

    let header = StreamHeader {
        lineage_id,
        target_root_phys,
        target_root_logical,
        base: Some(StreamBase {
            manifest_id: base_manifest_id,
            root_logical: base_logical,
        }),
    };
    sink.on_header(&header).map_err(SendError::Sink)?;

    let meta_record = dnode_to_object_record(ObjectId::META_DNODE, &target_root.meta_dnode, false);
    meta_record.validate()?;
    sink.on_record(&meta_record).map_err(SendError::Sink)?;

    let mut record_count: u64 = 1;
    let mut object_count: u64 = 0;
    let mut write_count: u64 = 0;

    if target_root.meta_dnode.root_bp.is_hole() {
        // Meta-dnode collapsed to empty (or was already empty).
        // If base had objects, emit FREEOBJECTS covering block 0 (skipping ObjectId 0).
        // Higher object IDs (>= 16) are dropped by recv via meta-dnode nlevels == 1.
        if !base_root.meta_dnode.root_bp.is_hole() {
            let mut free_objs = FreeObjectsCoalescer::new();
            free_objs.push(1, (DNODES_PER_BLOCK - 1) as u64, sink, &mut record_count)?;
            free_objs.flush(sink, &mut record_count)?;
        }
    } else if target_root.meta_dnode.root_bp.birth_txg <= base_txg {
        // Validate the pruned pointer's invariants without reading the subtree.
        validate_child_bp(
            layout,
            &target_root.meta_dnode.root_bp,
            target_root.meta_dnode.nlevels - 1,
            ObjectType::MetaDnode.as_u8(),
            target_root_bp.birth_txg,
        )?;
    } else {
        let mut target_meta_leaf = alloc_block_box();
        let mut base_meta_leaf = alloc_block_box();
        let mut obj_leaf_buf = alloc_block_box();
        let mut meta_diff_stack = Vec::new();
        let mut meta_free_bufs = Vec::new();
        let mut obj_diff_stack = Vec::new();
        let mut obj_free_bufs = Vec::new();
        let mut obj_full_stack = Vec::new();
        let mut obj_full_free_bufs = Vec::new();
        let mut reusable_write = StreamRecord::Write {
            id: ObjectId::META_DNODE,
            block_idx: 0,
            data: alloc_block_box(),
        };
        let mut free_objs = FreeObjectsCoalescer::new();

        let mut meta_walker = DiffWalker {
            io,
            cache,
            layout,
            base_txg,
            scratch: &mut scratch,
            stack: &mut meta_diff_stack,
            free_bufs: &mut meta_free_bufs,
        };

        meta_walker.diff_trees(
            ObjectId::META_DNODE,
            &base_root.meta_dnode,
            base_root_bp.birth_txg,
            &target_root.meta_dnode,
            target_root_bp.birth_txg,
            &mut target_meta_leaf,
            |io, cache, layout, scratch, event| match event {
                DiffEvent::Hole {
                    child_level,
                    child_base,
                    ..
                } => {
                    let stride = 1u64 << (6 * child_level as u32);
                    let mut first_obj = child_base
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;
                    let mut count_objs = stride
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;
                    if first_obj == 0 {
                        first_obj = 1;
                        count_objs = count_objs
                            .checked_sub(1)
                            .ok_or(SendError::IntegerOverflow)?;
                    }
                    free_objs.push(first_obj, count_objs, sink, &mut record_count)
                }
                DiffEvent::Leaf {
                    block_idx: meta_block_idx,
                    leaf_txg: target_meta_leaf_txg,
                    base_leaf: base_leaf_opt,
                    leaf_buf: target_meta_bytes,
                } => {
                    let has_base_leaf = if let Some((base_bp, _base_parent_txg)) = base_leaf_opt {
                        read_verified_block(
                            io,
                            cache,
                            layout,
                            &base_bp,
                            &mut base_meta_leaf,
                            scratch,
                        )?;
                        true
                    } else {
                        false
                    };
                    let base_meta_leaf_txg =
                        base_leaf_opt.map_or(Txg::ZERO, |(bp, _)| bp.birth_txg);

                    let base_id = meta_block_idx
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;

                    for slot_idx in 0..DNODES_PER_BLOCK {
                        let raw_id = base_id
                            .checked_add(slot_idx as u64)
                            .ok_or(SendError::IntegerOverflow)?;
                        let obj_id = ObjectId::new(raw_id);
                        let off = slot_idx * DNODE_LEN;

                        let target_dnode =
                            Dnode::decode_from_slice(&target_meta_bytes[off..off + DNODE_LEN])?;
                        let base_dnode = if has_base_leaf {
                            Dnode::decode_from_slice(&base_meta_leaf[off..off + DNODE_LEN])?
                        } else {
                            Dnode::free()
                        };

                        if obj_id.is_meta_dnode() {
                            if !target_dnode.is_free() || !base_dnode.is_free() {
                                return Err(SendError::NonFreeMetaDnodeSlot);
                            }
                            continue;
                        }

                        if target_dnode.is_free() {
                            if !base_dnode.is_free() {
                                free_objs.push(obj_id.get(), 1, sink, &mut record_count)?;
                            }
                            continue;
                        }

                        if !is_user_object_type(target_dnode.obj_type) {
                            return Err(SendError::InvalidUserObjectType {
                                id: obj_id,
                                obj_type: target_dnode.obj_type,
                            });
                        }
                        validate_dnode_root_canonical(&target_dnode)?;
                        if !base_dnode.is_free() {
                            validate_dnode_root_canonical(&base_dnode)?;
                        }

                        let is_replace = base_dnode.is_free()
                            || target_dnode.generation != base_dnode.generation
                            || target_dnode.obj_type != base_dnode.obj_type;

                        if is_replace {
                            free_objs.flush(sink, &mut record_count)?;
                            let obj_record = dnode_to_object_record(obj_id, &target_dnode, true);
                            obj_record.validate()?;
                            sink.on_record(&obj_record).map_err(SendError::Sink)?;
                            record_count = record_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;
                            object_count = object_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;

                            let mut full_walker = TreeWalker {
                                io,
                                cache,
                                layout,
                                scratch,
                                stack: &mut obj_full_stack,
                                free_bufs: &mut obj_full_free_bufs,
                            };
                            full_walker.visit_non_hole_blocks(
                                obj_id,
                                &target_dnode,
                                target_meta_leaf_txg,
                                &mut obj_leaf_buf,
                                |_io, _cache, _layout, _scratch, block_idx, _leaf_txg, leaf_buf| {
                                    emit_write_record(
                                        &mut reusable_write,
                                        obj_id,
                                        block_idx,
                                        leaf_buf,
                                        sink,
                                        &mut record_count,
                                        &mut write_count,
                                    )
                                },
                            )?;
                            continue;
                        }

                        // Same (object_id, generation, obj_type).
                        if dnode_logically_equal(&base_dnode, &target_dnode)
                            && (target_dnode.root_bp.is_hole()
                                || target_dnode.root_bp.birth_txg <= base_txg)
                        {
                            // Unchanged sibling in a rewritten meta-dnode leaf block.
                            continue;
                        }

                        free_objs.flush(sink, &mut record_count)?;
                        let obj_record = dnode_to_object_record(obj_id, &target_dnode, false);
                        obj_record.validate()?;
                        sink.on_record(&obj_record).map_err(SendError::Sink)?;
                        record_count = record_count
                            .checked_add(1)
                            .ok_or(SendError::IntegerOverflow)?;
                        object_count = object_count
                            .checked_add(1)
                            .ok_or(SendError::IntegerOverflow)?;

                        if target_dnode.root_bp.is_hole() {
                            // Emit explicit FREE for a dnode root pointer that became a hole.
                            if !base_dnode.root_bp.is_hole() {
                                let mut free_blks = FreeBlocksCoalescer::new(obj_id);
                                free_blks.push(0, 1, sink, &mut record_count)?;
                                free_blks.flush(sink, &mut record_count)?;
                            }
                            continue;
                        }

                        if target_dnode.root_bp.birth_txg <= base_txg {
                            validate_child_bp(
                                layout,
                                &target_dnode.root_bp,
                                target_dnode.nlevels - 1,
                                target_dnode.obj_type.as_u8(),
                                target_meta_leaf_txg,
                            )?;
                            continue;
                        }

                        let mut free_blks = FreeBlocksCoalescer::new(obj_id);
                        let mut obj_walker = DiffWalker {
                            io,
                            cache,
                            layout,
                            base_txg,
                            scratch,
                            stack: &mut obj_diff_stack,
                            free_bufs: &mut obj_free_bufs,
                        };
                        obj_walker.diff_trees(
                            obj_id,
                            &base_dnode,
                            base_meta_leaf_txg,
                            &target_dnode,
                            target_meta_leaf_txg,
                            &mut obj_leaf_buf,
                            |_io, _cache, _layout, _scratch, event| match event {
                                DiffEvent::Hole {
                                    child_level,
                                    child_base,
                                    ..
                                } => {
                                    let stride = 1u64 << (6 * child_level as u32);
                                    free_blks.push(child_base, stride, sink, &mut record_count)
                                }
                                DiffEvent::Leaf {
                                    block_idx,
                                    leaf_buf,
                                    ..
                                } => {
                                    free_blks.flush(sink, &mut record_count)?;
                                    emit_write_record(
                                        &mut reusable_write,
                                        obj_id,
                                        block_idx,
                                        leaf_buf,
                                        sink,
                                        &mut record_count,
                                        &mut write_count,
                                    )
                                }
                            },
                        )?;
                        free_blks.flush(sink, &mut record_count)?;
                    }
                    Ok(())
                }
            },
        )?;

        free_objs.flush(sink, &mut record_count)?;
    }

    let end_record = StreamRecord::End { record_count };
    sink.on_record(&end_record).map_err(SendError::Sink)?;

    Ok(SendSummary {
        header,
        sender_txg: target_root_bp.birth_txg,
        root_dir_id: target_root.root_dir_id,
        record_count,
        object_count,
        write_count,
        target_next_generation: target_root.next_generation,
    })
}

fn validate_root_bp<E>(layout: &PoolLayout, root_bp: &BlkPtr) -> Result<bool, SendError<E>> {
    if root_bp.is_hole() {
        if *root_bp != BlkPtr::hole() {
            return Err(SendError::NonCanonicalHole);
        }
        return Ok(false);
    }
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
    Ok(true)
}

fn load_verified_root<D: BlockIo, E>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    root_bp: &BlkPtr,
    is_non_hole: bool,
    scratch: &mut [u8; BLOCK_SIZE],
) -> Result<(ObjSetRoot, [u8; 16], [u8; 16]), SendError<E>> {
    if !is_non_hole {
        let empty = ObjSetRoot::empty();
        let logical = empty.logical_blake3()?;
        return Ok((empty, [0u8; 16], logical));
    }

    let mut root_plain = alloc_block_box();
    read_verified_block(io, cache, layout, root_bp, &mut root_plain, scratch)?;
    let decoded = ObjSetRoot::decode(&root_plain)?;
    let logical = decoded.logical_blake3()?;
    if logical != root_bp.logical_blake3 {
        return Err(SendError::LogicalDigestMismatch);
    }
    Ok((decoded, root_bp.phys_blake3, logical))
}

#[inline]
fn validate_dnode_root_canonical<E>(dnode: &Dnode) -> Result<(), SendError<E>> {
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
    }
    Ok(())
}

#[inline]
fn dnode_logically_equal(a: &Dnode, b: &Dnode) -> bool {
    a.obj_type == b.obj_type
        && a.nlevels == b.nlevels
        && a.mode == b.mode
        && a.size == b.size
        && a.uid == b.uid
        && a.gid == b.gid
        && a.nlink == b.nlink
        && a.flags == b.flags
        && a.atime_ns == b.atime_ns
        && a.mtime_ns == b.mtime_ns
        && a.ctime_ns == b.ctime_ns
        && a.root_bp == b.root_bp
}

fn emit_write_record<S: StreamSink>(
    reusable_write: &mut StreamRecord,
    obj_id: ObjectId,
    block_idx: u64,
    leaf_buf: &mut Box<[u8; BLOCK_SIZE]>,
    sink: &mut S,
    record_count: &mut u64,
    write_count: &mut u64,
) -> Result<(), SendError<S::Error>> {
    let StreamRecord::Write {
        id: write_id,
        block_idx: write_block_idx,
        data: write_data,
    } = reusable_write
    else {
        unreachable!("reusable_write is always StreamRecord::Write");
    };
    *write_id = obj_id;
    *write_block_idx = block_idx;
    core::mem::swap(leaf_buf, write_data);
    let emit_res = reusable_write
        .validate()
        .map_err(SendError::from)
        .and_then(|()| sink.on_record(reusable_write).map_err(SendError::Sink));
    if let StreamRecord::Write {
        data: write_data, ..
    } = reusable_write
    {
        core::mem::swap(leaf_buf, write_data);
    }
    emit_res?;
    *record_count = record_count
        .checked_add(1)
        .ok_or(SendError::IntegerOverflow)?;
    *write_count = write_count
        .checked_add(1)
        .ok_or(SendError::IntegerOverflow)?;
    Ok(())
}

struct FreeObjectsCoalescer {
    pending: Option<(u64, u64)>,
}

impl FreeObjectsCoalescer {
    const fn new() -> Self {
        Self { pending: None }
    }

    fn push<S: StreamSink>(
        &mut self,
        first: u64,
        count: u64,
        sink: &mut S,
        record_count: &mut u64,
    ) -> Result<(), SendError<S::Error>> {
        if count == 0 {
            return Ok(());
        }
        if let Some((p_first, p_count)) = self.pending {
            if p_first.checked_add(p_count) == Some(first) {
                let new_count = p_count
                    .checked_add(count)
                    .ok_or(SendError::IntegerOverflow)?;
                self.pending = Some((p_first, new_count));
                return Ok(());
            }
            self.flush(sink, record_count)?;
        }
        self.pending = Some((first, count));
        Ok(())
    }

    fn flush<S: StreamSink>(
        &mut self,
        sink: &mut S,
        record_count: &mut u64,
    ) -> Result<(), SendError<S::Error>> {
        if let Some((first, count)) = self.pending.take() {
            let rec = StreamRecord::FreeObjects {
                first: ObjectId::new(first),
                count,
            };
            rec.validate()?;
            sink.on_record(&rec).map_err(SendError::Sink)?;
            *record_count = record_count
                .checked_add(1)
                .ok_or(SendError::IntegerOverflow)?;
        }
        Ok(())
    }
}

struct FreeBlocksCoalescer {
    id: ObjectId,
    pending: Option<(u64, u64)>,
}

impl FreeBlocksCoalescer {
    const fn new(id: ObjectId) -> Self {
        Self { id, pending: None }
    }

    fn push<S: StreamSink>(
        &mut self,
        first_block: u64,
        count: u64,
        sink: &mut S,
        record_count: &mut u64,
    ) -> Result<(), SendError<S::Error>> {
        if count == 0 {
            return Ok(());
        }
        if let Some((p_first, p_count)) = self.pending {
            if p_first.checked_add(p_count) == Some(first_block) {
                let new_count = p_count
                    .checked_add(count)
                    .ok_or(SendError::IntegerOverflow)?;
                self.pending = Some((p_first, new_count));
                return Ok(());
            }
            self.flush(sink, record_count)?;
        }
        self.pending = Some((first_block, count));
        Ok(())
    }

    fn flush<S: StreamSink>(
        &mut self,
        sink: &mut S,
        record_count: &mut u64,
    ) -> Result<(), SendError<S::Error>> {
        if let Some((first_block, count)) = self.pending.take() {
            let rec = StreamRecord::Free {
                id: self.id,
                first_block,
                count,
            };
            rec.validate()?;
            sink.on_record(&rec).map_err(SendError::Sink)?;
            *record_count = record_count
                .checked_add(1)
                .ok_or(SendError::IntegerOverflow)?;
        }
        Ok(())
    }
}

enum DiffEvent<'a> {
    Hole {
        child_level: u8,
        child_base: u64,
    },
    Leaf {
        block_idx: u64,
        leaf_txg: Txg,
        base_leaf: Option<(BlkPtr, Txg)>,
        leaf_buf: &'a mut Box<[u8; BLOCK_SIZE]>,
    },
}

/// Alignment of the base tree against the current target node level.
///
/// Invariant: any pointer held inside [`BaseNode`] has `bp.level <= target_level`.
enum BaseNode {
    None,
    /// Base subtree has strictly lower height than the current target level,
    /// so it resides entirely under slot `0` along the spine.
    Subtree(BlkPtr),
    /// Base indirect block loaded at the exact same level as the target node.
    Indirect {
        buf: Box<[u8; BLOCK_SIZE]>,
        parent_txg: Txg,
    },
}

struct DiffCursor {
    target_buf: Box<[u8; BLOCK_SIZE]>,
    base_node: BaseNode,
    level: u8,
    base_block: u64,
    next_slot: usize,
}

struct DiffWalker<'a, D: BlockIo> {
    io: &'a mut D,
    cache: &'a mut BlockCache,
    layout: &'a PoolLayout,
    base_txg: Txg,
    scratch: &'a mut [u8; BLOCK_SIZE],
    stack: &'a mut Vec<DiffCursor>,
    free_bufs: &'a mut Vec<Box<[u8; BLOCK_SIZE]>>,
}

impl<D: BlockIo> DiffWalker<'_, D> {
    fn alloc_buf(&mut self) -> Box<[u8; BLOCK_SIZE]> {
        self.free_bufs.pop().unwrap_or_else(alloc_block_box)
    }

    fn recycle_buf(&mut self, buf: Box<[u8; BLOCK_SIZE]>) {
        self.free_bufs.push(buf);
    }

    fn recycle_cursor(&mut self, cursor: DiffCursor) {
        self.recycle_buf(cursor.target_buf);
        if let BaseNode::Indirect { buf, .. } = cursor.base_node {
            self.recycle_buf(buf);
        }
    }

    /// Walks `target_dnode` in ascending block order, pruning every non-hole
    /// subtree with `birth_txg <= base_txg` without reading either tree.
    ///
    /// Caller must ensure `target_dnode.root_bp` is non-hole and has
    /// `birth_txg > base_txg`.
    #[allow(clippy::too_many_arguments)]
    fn diff_trees<E, F>(
        &mut self,
        obj_id: ObjectId,
        base_dnode: &Dnode,
        base_root_parent_txg: Txg,
        target_dnode: &Dnode,
        target_root_parent_txg: Txg,
        leaf_buf: &mut Box<[u8; BLOCK_SIZE]>,
        mut on_event: F,
    ) -> Result<(), SendError<E>>
    where
        F: FnMut(
            &mut D,
            &mut BlockCache,
            &PoolLayout,
            &mut [u8; BLOCK_SIZE],
            DiffEvent<'_>,
        ) -> Result<(), SendError<E>>,
    {
        validate_dnode_root_canonical(target_dnode)?;
        debug_assert!(!target_dnode.root_bp.is_hole());
        debug_assert!(target_dnode.root_bp.birth_txg > self.base_txg);

        let expected_type = target_dnode.obj_type.as_u8();
        let target_root_level = target_dnode.nlevels - 1;
        let max_blocks_for_size = target_dnode.size.div_ceil(BLOCK_SIZE as u64);

        validate_child_bp(
            self.layout,
            &target_dnode.root_bp,
            target_root_level,
            expected_type,
            target_root_parent_txg,
        )?;

        let base_root_opt = if base_dnode.root_bp.is_hole() {
            None
        } else {
            validate_child_bp(
                self.layout,
                &base_dnode.root_bp,
                base_dnode.nlevels - 1,
                expected_type,
                base_root_parent_txg,
            )?;
            Some(base_dnode.root_bp)
        };

        // Descend base spine along slot 0 if base had strictly greater height than target.
        let aligned_base =
            self.align_base_to_level(base_root_opt, target_root_level, expected_type)?;

        if target_dnode.nlevels == 1 {
            if max_blocks_for_size == 0 {
                return Err(SendError::BlockPastEof {
                    id: obj_id,
                    block_idx: 0,
                    size: target_dnode.size,
                });
            }
            read_verified_block(
                self.io,
                self.cache,
                self.layout,
                &target_dnode.root_bp,
                leaf_buf,
                self.scratch,
            )?;
            if is_all_zero_block(leaf_buf) {
                return Err(SendError::AllZeroLeaf {
                    id: obj_id,
                    block_idx: 0,
                });
            }
            let base_leaf = aligned_base.map(|bp| (bp, base_root_parent_txg));
            return on_event(
                self.io,
                self.cache,
                self.layout,
                self.scratch,
                DiffEvent::Leaf {
                    block_idx: 0,
                    leaf_txg: target_dnode.root_bp.birth_txg,
                    base_leaf,
                    leaf_buf,
                },
            );
        }

        // Clear any leftover frames defensively.
        while let Some(frame) = self.stack.pop() {
            self.recycle_cursor(frame);
        }

        let target_buf = self.load_target_indirect(
            &target_dnode.root_bp,
            target_root_level,
            expected_type,
            true,
        )?;
        let base_node = match self.prepare_base_node(aligned_base, target_root_level, expected_type)
        {
            Ok(node) => node,
            Err(err) => {
                self.recycle_buf(target_buf);
                return Err(err);
            }
        };

        self.stack.push(DiffCursor {
            target_buf,
            base_node,
            level: target_root_level,
            base_block: 0,
            next_slot: 0,
        });

        let result = loop {
            enum Step {
                Pop,
                Skip,
                Hole {
                    child_level: u8,
                    child_base: u64,
                },
                Leaf {
                    target_child: BlkPtr,
                    base_child: Option<(BlkPtr, Txg)>,
                    child_base: u64,
                },
                Descend {
                    target_child: BlkPtr,
                    base_child: Option<BlkPtr>,
                    child_level: u8,
                    child_base: u64,
                },
            }

            let step = match self.stack.last_mut() {
                None => break Ok(()),
                Some(frame) => {
                    if frame.next_slot >= BLKPTRS_PER_INDIRECT {
                        Step::Pop
                    } else {
                        let slot_idx = frame.next_slot;
                        frame.next_slot += 1;
                        let child_level = frame.level - 1;
                        let stride = 1u64 << (6 * child_level as u32);
                        let child_base = match (slot_idx as u64)
                            .checked_mul(stride)
                            .and_then(|off| frame.base_block.checked_add(off))
                        {
                            Some(b) => b,
                            None => break Err(SendError::IntegerOverflow),
                        };

                        let target_child = match decode_slot(&frame.target_buf, slot_idx) {
                            Ok(bp) => bp,
                            Err(err) => break Err(err),
                        };

                        let (base_child, base_parent_txg) = match &frame.base_node {
                            BaseNode::None => (None, Txg::ZERO),
                            BaseNode::Subtree(bp) => {
                                if slot_idx == 0 {
                                    (Some(*bp), bp.birth_txg)
                                } else {
                                    (None, Txg::ZERO)
                                }
                            }
                            BaseNode::Indirect { buf, parent_txg } => {
                                let c = match decode_slot(buf, slot_idx) {
                                    Ok(bp) => bp,
                                    Err(err) => break Err(err),
                                };
                                if c.is_hole() {
                                    (None, *parent_txg)
                                } else {
                                    (Some(c), *parent_txg)
                                }
                            }
                        };

                        if target_child.is_hole() {
                            if base_child.is_some() {
                                Step::Hole {
                                    child_level,
                                    child_base,
                                }
                            } else {
                                Step::Skip
                            }
                        } else if target_child.birth_txg <= self.base_txg {
                            // Strictly unchanged since base: prune with zero reads.
                            Step::Skip
                        } else if child_level == 0 {
                            Step::Leaf {
                                target_child,
                                base_child: base_child.map(|bp| (bp, base_parent_txg)),
                                child_base,
                            }
                        } else {
                            Step::Descend {
                                target_child,
                                base_child,
                                child_level,
                                child_base,
                            }
                        }
                    }
                }
            };

            match step {
                Step::Pop => {
                    if let Some(frame) = self.stack.pop() {
                        self.recycle_cursor(frame);
                    }
                }
                Step::Skip => {}
                Step::Hole {
                    child_level,
                    child_base,
                } => {
                    if let Err(err) = on_event(
                        self.io,
                        self.cache,
                        self.layout,
                        self.scratch,
                        DiffEvent::Hole {
                            child_level,
                            child_base,
                        },
                    ) {
                        break Err(err);
                    }
                }
                Step::Leaf {
                    target_child,
                    base_child,
                    child_base,
                } => {
                    if child_base >= max_blocks_for_size {
                        break Err(SendError::BlockPastEof {
                            id: obj_id,
                            block_idx: child_base,
                            size: target_dnode.size,
                        });
                    }
                    if let Err(err) = read_verified_block(
                        self.io,
                        self.cache,
                        self.layout,
                        &target_child,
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
                    if let Err(err) = on_event(
                        self.io,
                        self.cache,
                        self.layout,
                        self.scratch,
                        DiffEvent::Leaf {
                            block_idx: child_base,
                            leaf_txg: target_child.birth_txg,
                            base_leaf: base_child,
                            leaf_buf,
                        },
                    ) {
                        break Err(err);
                    }
                }
                Step::Descend {
                    target_child,
                    base_child,
                    child_level,
                    child_base,
                } => {
                    let target_buf = match self.load_target_indirect(
                        &target_child,
                        child_level,
                        expected_type,
                        false,
                    ) {
                        Ok(b) => b,
                        Err(err) => break Err(err),
                    };
                    let base_node =
                        match self.prepare_base_node(base_child, child_level, expected_type) {
                            Ok(n) => n,
                            Err(err) => {
                                self.recycle_buf(target_buf);
                                break Err(err);
                            }
                        };
                    self.stack.push(DiffCursor {
                        target_buf,
                        base_node,
                        level: child_level,
                        base_block: child_base,
                        next_slot: 0,
                    });
                }
            }
        };

        while let Some(frame) = self.stack.pop() {
            self.recycle_cursor(frame);
        }
        result
    }

    fn align_base_to_level<E>(
        &mut self,
        mut cur: Option<BlkPtr>,
        target_level: u8,
        expected_type: u8,
    ) -> Result<Option<BlkPtr>, SendError<E>> {
        while let Some(bp) = cur {
            if bp.level <= target_level {
                break;
            }
            let mut buf = self.alloc_buf();
            if let Err(err) = read_verified_block(
                self.io,
                self.cache,
                self.layout,
                &bp,
                &mut buf,
                self.scratch,
            ) {
                self.recycle_buf(buf);
                return Err(err.into());
            }
            let slot0 = match decode_slot(&buf, 0) {
                Ok(c) => c,
                Err(err) => {
                    self.recycle_buf(buf);
                    return Err(err);
                }
            };
            let is_non_hole = match validate_child_bp(
                self.layout,
                &slot0,
                bp.level - 1,
                expected_type,
                bp.birth_txg,
            ) {
                Ok(v) => v,
                Err(err) => {
                    self.recycle_buf(buf);
                    return Err(err);
                }
            };
            self.recycle_buf(buf);
            cur = if is_non_hole { Some(slot0) } else { None };
        }
        Ok(cur)
    }

    fn prepare_base_node<E>(
        &mut self,
        base_bp: Option<BlkPtr>,
        target_level: u8,
        expected_type: u8,
    ) -> Result<BaseNode, SendError<E>> {
        let Some(bp) = base_bp else {
            return Ok(BaseNode::None);
        };
        if bp.level > target_level {
            return Err(SendError::Tree(TreeError::UnexpectedLevel {
                expected: target_level,
                found: bp.level,
            }));
        }
        if bp.level < target_level {
            return Ok(BaseNode::Subtree(bp));
        }

        let buf = self.load_and_validate_indirect(&bp, target_level, expected_type, false)?;
        Ok(BaseNode::Indirect {
            buf,
            parent_txg: bp.birth_txg,
        })
    }

    fn load_target_indirect<E>(
        &mut self,
        bp: &BlkPtr,
        level: u8,
        expected_type: u8,
        is_root: bool,
    ) -> Result<Box<[u8; BLOCK_SIZE]>, SendError<E>> {
        self.load_and_validate_indirect(bp, level, expected_type, is_root)
    }

    fn load_and_validate_indirect<E>(
        &mut self,
        bp: &BlkPtr,
        level: u8,
        expected_type: u8,
        is_root: bool,
    ) -> Result<Box<[u8; BLOCK_SIZE]>, SendError<E>> {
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

        Ok(buf)
    }
}

/// Target-only incremental sender (`docs/skyuos-design.md` §6.3) using the
/// base root's exact `next_generation` counter so rewritten pre-existing
/// objects emit `replace: false` (preserving receiver `dnode.generation` for
/// directory handles) while newly created or reused slots emit `replace: true`.
///
/// Reads **zero** blocks of the old base tree.
#[allow(clippy::too_many_arguments)]
pub fn send_incremental_from_base_with_next_gen<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_manifest_id: ManifestId,
    base_logical_digest: [u8; 16],
    base_txg: Txg,
    base_next_generation: u64,
    target_root_bp: &BlkPtr,
    lineage_id: [u8; 16],
    sink: &mut S,
) -> Result<SendSummary, SendError<S::Error>> {
    send_incremental_from_base_inner(
        io,
        cache,
        layout,
        base_manifest_id,
        base_logical_digest,
        base_txg,
        base_next_generation,
        target_root_bp,
        lineage_id,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_incremental_from_base_inner<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_manifest_id: ManifestId,
    base_logical_digest: [u8; 16],
    base_txg: Txg,
    base_next_generation: u64,
    target_root_bp: &BlkPtr,
    lineage_id: [u8; 16],
    sink: &mut S,
) -> Result<SendSummary, SendError<S::Error>> {
    // Validate target root pointer and TXG monotonicity before any cache lookup or I/O.
    let target_is_non_hole = validate_root_bp(layout, target_root_bp)?;
    if base_txg > target_root_bp.birth_txg {
        return Err(SendError::BirthTxgRegression {
            earlier: base_txg,
            later: target_root_bp.birth_txg,
        });
    }

    let mut scratch = alloc_block_box();
    let (target_root, target_root_phys, target_root_logical) = load_verified_root(
        io,
        cache,
        layout,
        target_root_bp,
        target_is_non_hole,
        &mut scratch,
    )?;

    validate_dnode_root_canonical(&target_root.meta_dnode)?;

    let header = StreamHeader {
        lineage_id,
        target_root_phys,
        target_root_logical,
        base: Some(StreamBase {
            manifest_id: base_manifest_id,
            root_logical: base_logical_digest,
        }),
    };
    sink.on_header(&header).map_err(SendError::Sink)?;

    let meta_record = dnode_to_object_record(ObjectId::META_DNODE, &target_root.meta_dnode, false);
    meta_record.validate()?;
    sink.on_record(&meta_record).map_err(SendError::Sink)?;

    let mut record_count: u64 = 1;
    let mut object_count: u64 = 0;
    let mut write_count: u64 = 0;

    if target_root.meta_dnode.root_bp.is_hole() {
        // Empty target meta-dnode: emit FREEOBJECTS covering block 0 (skipping ObjectId 0).
        // Higher object IDs (>= 16) are dropped by recv via meta-dnode nlevels == 1.
        let mut free_objs = FreeObjectsCoalescer::new();
        free_objs.push(1, (DNODES_PER_BLOCK - 1) as u64, sink, &mut record_count)?;
        free_objs.flush(sink, &mut record_count)?;
    } else if target_root.meta_dnode.root_bp.birth_txg <= base_txg {
        // Validate the pruned pointer's invariants without reading the subtree.
        validate_child_bp(
            layout,
            &target_root.meta_dnode.root_bp,
            target_root.meta_dnode.nlevels - 1,
            ObjectType::MetaDnode.as_u8(),
            target_root_bp.birth_txg,
        )?;
    } else {
        let mut target_meta_leaf = alloc_block_box();
        let mut obj_leaf_buf = alloc_block_box();
        let mut meta_stack = Vec::new();
        let mut meta_free_bufs = Vec::new();
        let mut obj_stack = Vec::new();
        let mut obj_free_bufs = Vec::new();
        let mut obj_full_stack = Vec::new();
        let mut obj_full_free_bufs = Vec::new();
        let mut reusable_write = StreamRecord::Write {
            id: ObjectId::META_DNODE,
            block_idx: 0,
            data: alloc_block_box(),
        };
        let mut free_objs = FreeObjectsCoalescer::new();

        let mut meta_walker = TargetOnlyWalker {
            io,
            cache,
            layout,
            base_txg,
            scratch: &mut scratch,
            stack: &mut meta_stack,
            free_bufs: &mut meta_free_bufs,
        };

        meta_walker.walk_target_tree(
            ObjectId::META_DNODE,
            &target_root.meta_dnode,
            target_root_bp.birth_txg,
            &mut target_meta_leaf,
            |io, cache, layout, scratch, event| match event {
                TargetEvent::Hole {
                    child_level,
                    child_base,
                } => {
                    let stride = 1u64 << (6 * child_level as u32);
                    let mut first_obj = child_base
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;
                    let mut count_objs = stride
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;
                    if first_obj == 0 {
                        first_obj = 1;
                        count_objs = count_objs
                            .checked_sub(1)
                            .ok_or(SendError::IntegerOverflow)?;
                    }
                    free_objs.push(first_obj, count_objs, sink, &mut record_count)
                }
                TargetEvent::Leaf {
                    block_idx: meta_block_idx,
                    leaf_txg: target_meta_leaf_txg,
                    leaf_buf: target_meta_bytes,
                    ..
                } => {
                    let base_id = meta_block_idx
                        .checked_mul(DNODES_PER_BLOCK as u64)
                        .ok_or(SendError::IntegerOverflow)?;

                    for slot_idx in 0..DNODES_PER_BLOCK {
                        let raw_id = base_id
                            .checked_add(slot_idx as u64)
                            .ok_or(SendError::IntegerOverflow)?;
                        let obj_id = ObjectId::new(raw_id);
                        let off = slot_idx * DNODE_LEN;
                        let target_dnode =
                            Dnode::decode_from_slice(&target_meta_bytes[off..off + DNODE_LEN])?;

                        if obj_id.is_meta_dnode() {
                            if !target_dnode.is_free() {
                                return Err(SendError::NonFreeMetaDnodeSlot);
                            }
                            continue;
                        }

                        if target_dnode.is_free() {
                            free_objs.push(obj_id.get(), 1, sink, &mut record_count)?;
                            continue;
                        }

                        if !is_user_object_type(target_dnode.obj_type) {
                            return Err(SendError::InvalidUserObjectType {
                                id: obj_id,
                                obj_type: target_dnode.obj_type,
                            });
                        }
                        validate_dnode_root_canonical(&target_dnode)?;

                        let is_replace = target_dnode.generation >= base_next_generation;

                        if is_replace {
                            free_objs.flush(sink, &mut record_count)?;
                            let obj_record = dnode_to_object_record(obj_id, &target_dnode, true);
                            obj_record.validate()?;
                            sink.on_record(&obj_record).map_err(SendError::Sink)?;
                            record_count = record_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;
                            object_count = object_count
                                .checked_add(1)
                                .ok_or(SendError::IntegerOverflow)?;

                            if !target_dnode.root_bp.is_hole() {
                                let mut full_walker = TreeWalker {
                                    io,
                                    cache,
                                    layout,
                                    scratch,
                                    stack: &mut obj_full_stack,
                                    free_bufs: &mut obj_full_free_bufs,
                                };
                                full_walker.visit_non_hole_blocks(
                                    obj_id,
                                    &target_dnode,
                                    target_meta_leaf_txg,
                                    &mut obj_leaf_buf,
                                    |_io,
                                     _cache,
                                     _layout,
                                     _scratch,
                                     block_idx,
                                     _leaf_txg,
                                     leaf_buf| {
                                        emit_write_record(
                                            &mut reusable_write,
                                            obj_id,
                                            block_idx,
                                            leaf_buf,
                                            sink,
                                            &mut record_count,
                                            &mut write_count,
                                        )
                                    },
                                )?;
                            }
                            continue;
                        }

                        // Guaranteed pre-existing object: emit replace=false so recv
                        // preserves `dnode.generation`, truncates past `size`, prunes
                        // past `64^(nlevels-1)`, and updates attrs.
                        free_objs.flush(sink, &mut record_count)?;
                        let obj_record = dnode_to_object_record(obj_id, &target_dnode, false);
                        obj_record.validate()?;
                        sink.on_record(&obj_record).map_err(SendError::Sink)?;
                        record_count = record_count
                            .checked_add(1)
                            .ok_or(SendError::IntegerOverflow)?;
                        object_count = object_count
                            .checked_add(1)
                            .ok_or(SendError::IntegerOverflow)?;

                        if target_dnode.root_bp.is_hole() {
                            let mut free_blks = FreeBlocksCoalescer::new(obj_id);
                            free_blks.push(0, 1, sink, &mut record_count)?;
                            free_blks.flush(sink, &mut record_count)?;
                            continue;
                        }

                        if target_dnode.root_bp.birth_txg <= base_txg {
                            validate_child_bp(
                                layout,
                                &target_dnode.root_bp,
                                target_dnode.nlevels - 1,
                                target_dnode.obj_type.as_u8(),
                                target_meta_leaf_txg,
                            )?;
                            continue;
                        }

                        let mut free_blks = FreeBlocksCoalescer::new(obj_id);
                        let mut obj_walker = TargetOnlyWalker {
                            io,
                            cache,
                            layout,
                            base_txg,
                            scratch,
                            stack: &mut obj_stack,
                            free_bufs: &mut obj_free_bufs,
                        };
                        obj_walker.walk_target_tree(
                            obj_id,
                            &target_dnode,
                            target_meta_leaf_txg,
                            &mut obj_leaf_buf,
                            |_io, _cache, _layout, _scratch, event| match event {
                                TargetEvent::Hole {
                                    child_level,
                                    child_base,
                                } => {
                                    let stride = 1u64 << (6 * child_level as u32);
                                    free_blks.push(child_base, stride, sink, &mut record_count)
                                }
                                TargetEvent::Leaf {
                                    block_idx,
                                    leaf_buf,
                                    ..
                                } => {
                                    free_blks.flush(sink, &mut record_count)?;
                                    emit_write_record(
                                        &mut reusable_write,
                                        obj_id,
                                        block_idx,
                                        leaf_buf,
                                        sink,
                                        &mut record_count,
                                        &mut write_count,
                                    )
                                }
                            },
                        )?;
                        free_blks.flush(sink, &mut record_count)?;
                    }
                    Ok(())
                }
            },
        )?;

        free_objs.flush(sink, &mut record_count)?;
    }

    let end_record = StreamRecord::End { record_count };
    sink.on_record(&end_record).map_err(SendError::Sink)?;

    Ok(SendSummary {
        header,
        sender_txg: target_root_bp.birth_txg,
        root_dir_id: target_root.root_dir_id,
        record_count,
        object_count,
        write_count,
        target_next_generation: target_root.next_generation,
    })
}

/// Guarded target-only incremental sender using the base root's exact
/// `next_generation` counter to preserve receiver `dnode.generation` on
/// rewritten pre-existing objects. Reads **zero** blocks of the old base tree.
#[allow(clippy::too_many_arguments)]
pub fn send_incremental_from_base_record_with_next_gen<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_state: &crate::AgentBaseState,
    base_next_generation: u64,
    target_root_bp: &BlkPtr,
    lineage_id: crate::LineageId,
    sink: &mut S,
) -> Result<SendSummary, crate::BaseSendError<S::Error>> {
    send_incremental_from_base_record_inner(
        io,
        cache,
        layout,
        base_state,
        base_next_generation,
        target_root_bp,
        lineage_id,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_incremental_from_base_record_inner<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_state: &crate::AgentBaseState,
    base_next_generation: u64,
    target_root_bp: &BlkPtr,
    lineage_id: crate::LineageId,
    sink: &mut S,
) -> Result<SendSummary, crate::BaseSendError<S::Error>> {
    let record = base_state
        .current()
        .ok_or(crate::BaseSendError::Base(crate::BaseRecordError::NoBase))?;
    if record.lineage_id != lineage_id {
        return Err(crate::BaseSendError::Base(
            crate::BaseRecordError::LineageMismatch {
                expected: record.lineage_id,
                actual: lineage_id,
            },
        ));
    }
    if record.local_txg > target_root_bp.birth_txg {
        return Err(crate::BaseSendError::Base(
            crate::BaseRecordError::TargetTxgRegression {
                local_txg: record.local_txg,
                target_birth_txg: target_root_bp.birth_txg,
            },
        ));
    }
    send_incremental_from_base_inner(
        io,
        cache,
        layout,
        record.manifest_id,
        record.base_logical_digest,
        record.local_txg,
        base_next_generation,
        target_root_bp,
        lineage_id,
        sink,
    )
    .map_err(crate::BaseSendError::Send)
}

enum TargetEvent<'a> {
    Hole {
        child_level: u8,
        child_base: u64,
    },
    Leaf {
        block_idx: u64,
        leaf_buf: &'a mut Box<[u8; BLOCK_SIZE]>,
        leaf_txg: Txg,
    },
}

struct TargetCursor {
    target_buf: Box<[u8; BLOCK_SIZE]>,
    level: u8,
    base_block: u64,
    next_slot: usize,
}

struct TargetOnlyWalker<'a, D: BlockIo> {
    io: &'a mut D,
    cache: &'a mut BlockCache,
    layout: &'a PoolLayout,
    base_txg: Txg,
    scratch: &'a mut [u8; BLOCK_SIZE],
    stack: &'a mut Vec<TargetCursor>,
    free_bufs: &'a mut Vec<Box<[u8; BLOCK_SIZE]>>,
}

impl<D: BlockIo> TargetOnlyWalker<'_, D> {
    fn alloc_buf(&mut self) -> Box<[u8; BLOCK_SIZE]> {
        self.free_bufs.pop().unwrap_or_else(alloc_block_box)
    }

    fn recycle_buf(&mut self, buf: Box<[u8; BLOCK_SIZE]>) {
        self.free_bufs.push(buf);
    }

    fn load_indirect<E>(
        &mut self,
        bp: &BlkPtr,
        level: u8,
        expected_type: u8,
        is_root: bool,
    ) -> Result<Box<[u8; BLOCK_SIZE]>, SendError<E>> {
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

        Ok(buf)
    }

    fn walk_target_tree<E, F>(
        &mut self,
        obj_id: ObjectId,
        target_dnode: &Dnode,
        target_root_parent_txg: Txg,
        leaf_buf: &mut Box<[u8; BLOCK_SIZE]>,
        mut on_event: F,
    ) -> Result<(), SendError<E>>
    where
        F: FnMut(
            &mut D,
            &mut BlockCache,
            &PoolLayout,
            &mut [u8; BLOCK_SIZE],
            TargetEvent<'_>,
        ) -> Result<(), SendError<E>>,
    {
        validate_dnode_root_canonical(target_dnode)?;
        debug_assert!(!target_dnode.root_bp.is_hole());
        debug_assert!(target_dnode.root_bp.birth_txg > self.base_txg);

        let expected_type = target_dnode.obj_type.as_u8();
        let target_root_level = target_dnode.nlevels - 1;
        let max_blocks_for_size = target_dnode.size.div_ceil(BLOCK_SIZE as u64);

        validate_child_bp(
            self.layout,
            &target_dnode.root_bp,
            target_root_level,
            expected_type,
            target_root_parent_txg,
        )?;

        if target_dnode.nlevels == 1 {
            if max_blocks_for_size == 0 {
                return Err(SendError::BlockPastEof {
                    id: obj_id,
                    block_idx: 0,
                    size: target_dnode.size,
                });
            }
            read_verified_block(
                self.io,
                self.cache,
                self.layout,
                &target_dnode.root_bp,
                leaf_buf,
                self.scratch,
            )?;
            if is_all_zero_block(leaf_buf) {
                return Err(SendError::AllZeroLeaf {
                    id: obj_id,
                    block_idx: 0,
                });
            }
            return on_event(
                self.io,
                self.cache,
                self.layout,
                self.scratch,
                TargetEvent::Leaf {
                    block_idx: 0,
                    leaf_txg: target_dnode.root_bp.birth_txg,
                    leaf_buf,
                },
            );
        }

        while let Some(frame) = self.stack.pop() {
            self.recycle_buf(frame.target_buf);
        }

        let target_buf = self.load_indirect(
            &target_dnode.root_bp,
            target_root_level,
            expected_type,
            true,
        )?;
        self.stack.push(TargetCursor {
            target_buf,
            level: target_root_level,
            base_block: 0,
            next_slot: 0,
        });

        let result = loop {
            enum Step {
                Pop,
                Skip,
                Hole {
                    child_level: u8,
                    child_base: u64,
                },
                Leaf {
                    target_child: BlkPtr,
                    child_base: u64,
                },
                Descend {
                    target_child: BlkPtr,
                    child_level: u8,
                    child_base: u64,
                },
            }

            let step = match self.stack.last_mut() {
                None => break Ok(()),
                Some(frame) => {
                    if frame.next_slot >= BLKPTRS_PER_INDIRECT {
                        Step::Pop
                    } else {
                        let slot_idx = frame.next_slot;
                        frame.next_slot += 1;
                        let child_level = frame.level - 1;
                        let stride = 1u64 << (6 * child_level as u32);
                        let child_base = match (slot_idx as u64)
                            .checked_mul(stride)
                            .and_then(|off| frame.base_block.checked_add(off))
                        {
                            Some(b) => b,
                            None => break Err(SendError::IntegerOverflow),
                        };

                        let target_child = match decode_slot(&frame.target_buf, slot_idx) {
                            Ok(bp) => bp,
                            Err(err) => break Err(err),
                        };

                        if target_child.is_hole() {
                            Step::Hole {
                                child_level,
                                child_base,
                            }
                        } else if target_child.birth_txg <= self.base_txg {
                            Step::Skip
                        } else if child_level == 0 {
                            Step::Leaf {
                                target_child,
                                child_base,
                            }
                        } else {
                            Step::Descend {
                                target_child,
                                child_level,
                                child_base,
                            }
                        }
                    }
                }
            };

            match step {
                Step::Pop => {
                    if let Some(frame) = self.stack.pop() {
                        self.recycle_buf(frame.target_buf);
                    }
                }
                Step::Skip => {}
                Step::Hole {
                    child_level,
                    child_base,
                } => {
                    if let Err(err) = on_event(
                        self.io,
                        self.cache,
                        self.layout,
                        self.scratch,
                        TargetEvent::Hole {
                            child_level,
                            child_base,
                        },
                    ) {
                        break Err(err);
                    }
                }
                Step::Leaf {
                    target_child,
                    child_base,
                } => {
                    if child_base >= max_blocks_for_size {
                        break Err(SendError::BlockPastEof {
                            id: obj_id,
                            block_idx: child_base,
                            size: target_dnode.size,
                        });
                    }
                    if let Err(err) = read_verified_block(
                        self.io,
                        self.cache,
                        self.layout,
                        &target_child,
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
                    if let Err(err) = on_event(
                        self.io,
                        self.cache,
                        self.layout,
                        self.scratch,
                        TargetEvent::Leaf {
                            block_idx: child_base,
                            leaf_txg: target_child.birth_txg,
                            leaf_buf,
                        },
                    ) {
                        break Err(err);
                    }
                }
                Step::Descend {
                    target_child,
                    child_level,
                    child_base,
                } => {
                    let target_buf = match self.load_indirect(
                        &target_child,
                        child_level,
                        expected_type,
                        false,
                    ) {
                        Ok(b) => b,
                        Err(err) => break Err(err),
                    };
                    self.stack.push(TargetCursor {
                        target_buf,
                        level: child_level,
                        base_block: child_base,
                        next_slot: 0,
                    });
                }
            }
        };

        while let Some(frame) = self.stack.pop() {
            self.recycle_buf(frame.target_buf);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use core::convert::Infallible;

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::codec::CodecError;
    use crate::cow::{cow_punch_hole, cow_write_block, BlockAllocError, BlockAllocator, CowCtx};
    use crate::objset::{ObjHandle, ObjSet};
    use crate::send::{EncodeSinkError, EncodedStreamSink};
    use crate::stream::decode_stream;
    use crate::types::{BlockId, BlockIoError};
    use crate::uberblock::{write_uberblock_slot, Uberblock, DEFAULT_LOG_BLOCKS};

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        read_blocks: BTreeSet<u64>,
        reads: u64,
    }

    impl MemBlockIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                read_blocks: BTreeSet::new(),
                reads: 0,
            }
        }

        fn reset_read_tracking(&mut self) {
            self.read_blocks.clear();
            self.reads = 0;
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
                self.read_blocks.insert((base + i) as u64);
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

    /// BlockIo wrapper that panics on any read outside the data region
    /// (forbidding primary/mirror uberblock rings and the intent log).
    struct RingGuardIo<'a> {
        inner: &'a mut MemBlockIo,
        layout: PoolLayout,
        data_reads: u64,
    }

    impl<'a> RingGuardIo<'a> {
        fn new(inner: &'a mut MemBlockIo, layout: PoolLayout) -> Self {
            Self {
                inner,
                layout,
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
                assert!(
                    self.layout.is_data_block(blk),
                    "forbidden read of non-data block {}",
                    blk.get()
                );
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
        fn new(layout: &PoolLayout) -> Self {
            Self {
                next: layout.data_start().get(),
                end: layout.data_end().get(),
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

    fn make_layout(data_blocks: u64) -> PoolLayout {
        PoolLayout::new(
            32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap()
    }

    fn pattern_block(seed: u8, tag: u64) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        let tag_bytes = tag.to_le_bytes();
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = seed
                .wrapping_add(tag_bytes[i % 8])
                .wrapping_add((i.wrapping_mul(37) ^ (i >> 5)) as u8);
        }
        buf[0] = buf[0].max(1);
        buf
    }

    fn manifest_id(tag: u8) -> ManifestId {
        ManifestId::from_bytes([tag; 32])
    }

    fn alloc_obj(
        os: &mut ObjSet,
        obj_type: ObjectType,
        mode: u32,
        io: &mut MemBlockIo,
        cache: &mut BlockCache,
        layout: &PoolLayout,
    ) -> ObjHandle {
        os.alloc_object(obj_type, mode, 0, 0, 1000, io, cache, layout)
            .unwrap()
    }

    fn flush_os(
        os: &mut ObjSet,
        io: &mut MemBlockIo,
        cache: &mut BlockCache,
        alloc: &mut BumpAlloc,
        layout: &PoolLayout,
        txg: Txg,
        try_lz4: bool,
    ) -> crate::objset::ObjSetCommit {
        let mut ctx = CowCtx {
            layout,
            curr_txg: txg,
            try_lz4,
            io,
            cache,
            alloc,
        };
        os.flush(&mut ctx).unwrap()
    }

    fn free_obj(
        os: &mut ObjSet,
        handle: ObjHandle,
        io: &mut MemBlockIo,
        cache: &mut BlockCache,
        alloc: &mut BumpAlloc,
        layout: &PoolLayout,
        txg: Txg,
    ) {
        let mut ctx = CowCtx {
            layout,
            curr_txg: txg,
            try_lz4: false,
            io,
            cache,
            alloc,
        };
        os.free_object(handle, &mut ctx).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn write_obj_block(
        io: &mut MemBlockIo,
        cache: &mut BlockCache,
        alloc: &mut BumpAlloc,
        layout: &PoolLayout,
        txg: Txg,
        os: &mut ObjSet,
        handle: ObjHandle,
        block_idx: u64,
        data: &[u8; BLOCK_SIZE],
        try_lz4: bool,
    ) -> Vec<BlkPtr> {
        let dnode = os.get_dnode_checked(handle, io, cache, layout).unwrap();
        let needed_size = (block_idx + 1) * BLOCK_SIZE as u64;
        let new_size = if dnode.size < needed_size {
            Some(needed_size)
        } else {
            None
        };
        let mut ctx = CowCtx {
            layout,
            curr_txg: txg,
            try_lz4,
            io,
            cache,
            alloc,
        };
        let commit = cow_write_block(&dnode, block_idx, data, new_size, &mut ctx).unwrap();
        os.update_dnode(handle, commit.dnode, io, cache, layout)
            .unwrap();
        commit.allocated
    }

    #[allow(clippy::too_many_arguments)]
    fn punch_obj_block(
        io: &mut MemBlockIo,
        cache: &mut BlockCache,
        alloc: &mut BumpAlloc,
        layout: &PoolLayout,
        txg: Txg,
        os: &mut ObjSet,
        handle: ObjHandle,
        block_idx: u64,
    ) {
        let dnode = os.get_dnode_checked(handle, io, cache, layout).unwrap();
        let mut ctx = CowCtx {
            layout,
            curr_txg: txg,
            try_lz4: false,
            io,
            cache,
            alloc,
        };
        let commit = cow_punch_hole(&dnode, block_idx, 1, &mut ctx).unwrap();
        os.update_dnode(handle, commit.dnode, io, cache, layout)
            .unwrap();
    }

    fn poison_rings_and_log(io: &mut MemBlockIo, layout: &PoolLayout) {
        let ub = Uberblock::new(
            Txg::new(1),
            0,
            *layout,
            [0xEE; 32],
            BlkPtr::hole(),
            BlkPtr::hole(),
        );
        write_uberblock_slot(io, *layout, &ub).unwrap();
        io.blocks[layout.log_start().get() as usize].fill(0xDE);
    }

    type IncRunResult = Result<
        (SendSummary, StreamHeader, Vec<StreamRecord>),
        SendError<EncodeSinkError<Infallible>>,
    >;

    fn run_inc(
        io: &mut MemBlockIo,
        layout: &PoolLayout,
        base_root_bp: &BlkPtr,
        base_manifest_id: ManifestId,
        base_txg: Txg,
        target_root_bp: &BlkPtr,
        lineage_id: [u8; 16],
    ) -> IncRunResult {
        let mut cache = BlockCache::new(64).unwrap();
        let mut wire = Vec::new();
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| {
            wire.extend_from_slice(chunk);
            Ok::<(), Infallible>(())
        });
        let mut guarded = RingGuardIo::new(io, *layout);
        let summary = send_incremental(
            &mut guarded,
            &mut cache,
            layout,
            base_root_bp,
            base_manifest_id,
            base_txg,
            target_root_bp,
            lineage_id,
            &mut sink,
        )?;
        let (header, records) =
            decode_stream(&wire).expect("incremental stream must decode cleanly");
        assert_eq!(header, summary.header);
        assert_eq!(records.len() as u64, summary.record_count);
        Ok((summary, header, records))
    }

    #[test]
    fn identical_base_and_target_prunes_all_subtrees_with_zero_data_reads() {
        let layout = make_layout(256);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);
        let lineage = [0xA1; 16];
        let base_mid = manifest_id(0x11);

        // 1. Hole -> Hole.
        let (summary, header, records) = run_inc(
            &mut io,
            &layout,
            &BlkPtr::hole(),
            base_mid,
            Txg::ZERO,
            &BlkPtr::hole(),
            lineage,
        )
        .unwrap();
        assert_eq!(summary.sender_txg, Txg::ZERO);
        assert_eq!(summary.object_count, 0);
        assert_eq!(summary.write_count, 0);
        assert_eq!(
            header.base,
            Some(StreamBase {
                manifest_id: base_mid,
                root_logical: ObjSetRoot::empty().logical_blake3().unwrap(),
            })
        );
        assert_eq!(records.len(), 1);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));

        // 2. Populated multi-block objset -> identical root_bp.
        let mut os = ObjSet::empty();
        let txg = Txg::new(10);
        let f = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let leaf_bps = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg,
            &mut os,
            f,
            0,
            &pattern_block(0x10, 0),
            true,
        );
        let _ = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg,
            &mut os,
            f,
            5,
            &pattern_block(0x10, 5),
            false,
        );
        let c = flush_os(&mut os, &mut io, &mut cache, &mut alloc, &layout, txg, true);

        io.reset_read_tracking();
        let (summary, header, records) = run_inc(
            &mut io, &layout, &c.root_bp, base_mid, txg, &c.root_bp, lineage,
        )
        .unwrap();
        assert_eq!(io.reads, 1, "only the ObjSetRoot block should be read");
        assert!(io.read_blocks.contains(&c.root_bp.offset_blocks.get()));
        assert!(!io.read_blocks.contains(&leaf_bps[0].offset_blocks.get()));
        assert_eq!(summary.sender_txg, txg);
        assert_eq!(summary.object_count, 0);
        assert_eq!(summary.write_count, 0);
        assert_eq!(summary.record_count, 1);
        assert_eq!(header.target_root_phys, c.root_bp.phys_blake3);
        assert_eq!(header.target_root_logical, c.root_bp.logical_blake3);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));
    }

    #[test]
    fn single_block_overwrite_prunes_unchanged_indirect_and_leaf_subtrees() {
        let layout = make_layout(512);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(128).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(10);
        let sibling = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let sib_bps = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            sibling,
            0,
            &pattern_block(0xAA, 1),
            false,
        );

        // 70-block file => nlevels = 3 (L2 root -> L1[0] covering 0..64, L1[1] covering 64..70).
        let big = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let mut leaf_blocks = Vec::new();
        for blk_idx in 0u64..70 {
            let allocs = write_obj_block(
                &mut io,
                &mut cache,
                &mut alloc,
                &layout,
                txg_base,
                &mut os,
                big,
                blk_idx,
                &pattern_block(0x20, blk_idx),
                false,
            );
            // Leaf block is always the first allocation emitted by cow_write_block.
            let leaf_bp = allocs.iter().find(|bp| bp.level == 0).unwrap();
            leaf_blocks.push(leaf_bp.offset_blocks.get());
        }
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );

        // Overwrite only block 10 in TXG 20.
        let txg_target = Txg::new(20);
        let new_blk10 = pattern_block(0x99, 10);
        let new_allocs = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, big, 10, &new_blk10,
            true,
        );
        let new_leaf10 = new_allocs.iter().find(|bp| bp.level == 0).unwrap();
        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_target, true,
        );

        io.reset_read_tracking();
        let (summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x01),
            txg_base,
            &target_c.root_bp,
            [0x55; 16],
        )
        .unwrap();

        // Unchanged sibling object block must NEVER be read.
        assert!(!io.read_blocks.contains(&sib_bps[0].offset_blocks.get()));
        // All 69 untouched leaf blocks (0..9, 11..70) must NEVER be read.
        for (idx, blk) in leaf_blocks.iter().enumerate() {
            assert!(
                !io.read_blocks.contains(blk),
                "untouched leaf {idx} at block {blk} must be pruned without I/O"
            );
        }
        // Only the new leaf 10 should have been read among leaves.
        assert!(io.read_blocks.contains(&new_leaf10.offset_blocks.get()));

        assert_eq!(summary.sender_txg, txg_target);
        assert_eq!(summary.object_count, 1);
        assert_eq!(summary.write_count, 1);
        assert_eq!(records.len(), 3);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));
        assert!(matches!(
            records[1],
            StreamRecord::Object {
                id,
                replace: false,
                nlevels: 3,
                ..
            } if id == big.id
        ));
        match &records[2] {
            StreamRecord::Write {
                id,
                block_idx,
                data,
            } => {
                assert_eq!(*id, big.id);
                assert_eq!(*block_idx, 10);
                assert_eq!(**data, new_blk10);
            }
            other => panic!("expected Write, got {other:?}"),
        }
    }

    #[test]
    fn replace_by_generation_and_new_object_emit_replace_true() {
        let layout = make_layout(256);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(10);
        let _h1 = alloc_obj(
            &mut os,
            ObjectType::Directory,
            0o040_755,
            &mut io,
            &mut cache,
            &layout,
        );
        let _h2 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let h3_old = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        assert_eq!(h3_old.id, ObjectId::new(3));
        let old3_bps = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            h3_old,
            0,
            &pattern_block(0x31, 0),
            false,
        );
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );

        // Free id=3 and realloc id=3 with new generation and different data/type.
        let txg_target = Txg::new(15);
        free_obj(
            &mut os, h3_old, &mut io, &mut cache, &mut alloc, &layout, txg_target,
        );
        let h3_new = alloc_obj(
            &mut os,
            ObjectType::Symlink,
            0o120_777,
            &mut io,
            &mut cache,
            &layout,
        );
        assert_eq!(h3_new.id, ObjectId::new(3));
        assert!(h3_new.generation > h3_old.generation);
        let new3_blk0 = pattern_block(0x77, 0);
        let _ = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, h3_new, 0, &new3_blk0,
            true,
        );
        let h4_new = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let new4_blk0 = pattern_block(0x88, 0);
        let _ = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, h4_new, 0, &new4_blk0,
            false,
        );
        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_target, false,
        );

        io.reset_read_tracking();
        let (summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x02),
            txg_base,
            &target_c.root_bp,
            [0x66; 16],
        )
        .unwrap();

        // Replaced base object's old leaf block must never be read.
        assert!(!io.read_blocks.contains(&old3_bps[0].offset_blocks.get()));

        assert_eq!(summary.object_count, 2);
        assert_eq!(summary.write_count, 2);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));
        assert!(matches!(
            records[1],
            StreamRecord::Object {
                id,
                obj_type: ObjectType::Symlink,
                replace: true,
                ..
            } if id == h3_new.id
        ));
        assert!(matches!(
            &records[2],
            StreamRecord::Write { id, block_idx: 0, data } if *id == h3_new.id && **data == new3_blk0
        ));
        assert!(matches!(
            records[3],
            StreamRecord::Object {
                id,
                obj_type: ObjectType::FileData,
                replace: true,
                ..
            } if id == h4_new.id
        ));
        assert!(matches!(
            &records[4],
            StreamRecord::Write { id, block_idx: 0, data } if *id == h4_new.id && **data == new4_blk0
        ));
    }

    #[test]
    fn freeobjects_coalesces_single_contiguous_and_meta_hole_ranges() {
        let layout = make_layout(256);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(5);
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(alloc_obj(
                &mut os,
                ObjectType::FileData,
                0o100_644,
                &mut io,
                &mut cache,
                &layout,
            ));
        }
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );

        // Delete id=2 (single) and ids=4,5,6 (contiguous range).
        let txg_del = Txg::new(8);
        free_obj(
            &mut os, handles[1], &mut io, &mut cache, &mut alloc, &layout, txg_del,
        );
        for h in &handles[3..6] {
            free_obj(
                &mut os, *h, &mut io, &mut cache, &mut alloc, &layout, txg_del,
            );
        }
        let del_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_del, false,
        );

        let (summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x03),
            txg_base,
            &del_c.root_bp,
            [0x11; 16],
        )
        .unwrap();
        assert_eq!(summary.object_count, 0);
        assert_eq!(summary.write_count, 0);
        assert_eq!(records.len(), 3);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));
        assert_eq!(
            records[1],
            StreamRecord::FreeObjects {
                first: ObjectId::new(2),
                count: 1,
            }
        );
        assert_eq!(
            records[2],
            StreamRecord::FreeObjects {
                first: ObjectId::new(4),
                count: 3,
            }
        );

        // Delete all remaining objects so meta-dnode collapses to empty hole.
        let txg_empty = Txg::new(9);
        for &idx in &[0usize, 2, 6, 7] {
            free_obj(
                &mut os,
                handles[idx],
                &mut io,
                &mut cache,
                &mut alloc,
                &layout,
                txg_empty,
            );
        }
        let empty_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_empty, false,
        );
        assert!(empty_c.root.meta_dnode.root_bp.is_hole());

        let (_s2, _h2, recs2) = run_inc(
            &mut io,
            &layout,
            &del_c.root_bp,
            manifest_id(0x04),
            txg_del,
            &empty_c.root_bp,
            [0x11; 16],
        )
        .unwrap();
        assert_eq!(recs2.len(), 2);
        assert!(matches!(
            recs2[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                nlevels: 1,
                replace: false,
                ..
            }
        ));
        assert_eq!(
            recs2[1],
            StreamRecord::FreeObjects {
                first: ObjectId::new(1),
                count: (DNODES_PER_BLOCK - 1) as u64,
            }
        );
    }

    #[test]
    fn freeobjects_emits_range_when_intermediate_meta_dnode_block_becomes_hole() {
        let layout = make_layout(512);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(10);
        // Allocate ids 1..=33 spanning meta-dnode blocks 0 (1..16), 1 (16..32), and 2 (32..34).
        let mut handles = Vec::new();
        for _ in 0..33 {
            handles.push(alloc_obj(
                &mut os,
                ObjectType::FileData,
                0o100_644,
                &mut io,
                &mut cache,
                &layout,
            ));
        }
        assert_eq!(handles[15].id, ObjectId::new(16));
        assert_eq!(handles[30].id, ObjectId::new(31));
        assert_eq!(handles[31].id, ObjectId::new(32));
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );
        assert_eq!(base_c.root.meta_dnode.nlevels, 2);

        // Free every object in meta-dnode block 1 (ids 16..=31).
        let txg_target = Txg::new(20);
        for h in &handles[15..31] {
            free_obj(
                &mut os, *h, &mut io, &mut cache, &mut alloc, &layout, txg_target,
            );
        }
        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_target, false,
        );
        assert_eq!(target_c.root.meta_dnode.nlevels, 2);

        let (_summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x07),
            txg_base,
            &target_c.root_bp,
            [0x77; 16],
        )
        .unwrap();
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                nlevels: 2,
                replace: false,
                ..
            }
        ));
        assert_eq!(
            records[1],
            StreamRecord::FreeObjects {
                first: ObjectId::new(16),
                count: DNODES_PER_BLOCK as u64,
            }
        );
    }

    #[test]
    fn free_records_for_rewritten_pointer_holes_root_collapse_and_height_changes() {
        let layout = make_layout(512);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(128).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(10);

        // f1: nlevels = 2 with blocks 0, 2, 3, 4, 10, 20.
        let f1 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let mut f1_leaf0 = BlockId::HOLE;
        for blk_idx in [0u64, 2, 3, 4, 10, 20] {
            let a = write_obj_block(
                &mut io,
                &mut cache,
                &mut alloc,
                &layout,
                txg_base,
                &mut os,
                f1,
                blk_idx,
                &pattern_block(0x41, blk_idx),
                false,
            );
            if blk_idx == 0 {
                f1_leaf0 = a.iter().find(|bp| bp.level == 0).unwrap().offset_blocks;
            }
        }

        // f2: nlevels = 1 with single block 0 (will be punched to hole root!).
        let f2 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let _ = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            f2,
            0,
            &pattern_block(0x42, 0),
            false,
        );

        // f3: §6.3 height collapse counterexample (size = 256 KiB, block 0 and block 10).
        let f3 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let f3_leaf0 = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            f3,
            0,
            &pattern_block(0x43, 0),
            false,
        )[0]
        .offset_blocks;
        let _ = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            f3,
            10,
            &pattern_block(0x43, 10),
            false,
        );
        {
            let mut d = os
                .get_dnode_checked(f3, &mut io, &mut cache, &layout)
                .unwrap();
            d.size = 64 * BLOCK_SIZE as u64;
            os.update_dnode(f3, d, &mut io, &mut cache, &layout)
                .unwrap();
        }

        // f4: nlevels = 1 (block 0), will grow to nlevels = 2 with block 5 written and block 0 unchanged.
        let f4 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let f4_leaf0 = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            f4,
            0,
            &pattern_block(0x44, 0),
            false,
        )[0]
        .offset_blocks;

        // f5: nlevels = 1 (block 0), will grow to nlevels = 2 with block 0 punched AND block 5 written.
        let f5 = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        let _ = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            txg_base,
            &mut os,
            f5,
            0,
            &pattern_block(0x45, 0),
            false,
        );

        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );

        // Apply TXG 20 mutations.
        let txg_target = Txg::new(20);
        for blk_idx in [2u64, 3, 4, 10] {
            punch_obj_block(
                &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f1, blk_idx,
            );
        }
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f2, 0,
        );
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f3, 10,
        );
        let f4_blk5 = pattern_block(0x54, 5);
        let _ = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f4, 5, &f4_blk5, false,
        );
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f5, 0,
        );
        let f5_blk5 = pattern_block(0x55, 5);
        let _ = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f5, 5, &f5_blk5, false,
        );

        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_target, false,
        );

        io.reset_read_tracking();
        let (_summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x05),
            txg_base,
            &target_c.root_bp,
            [0x22; 16],
        )
        .unwrap();

        // Unchanged leaf 0 blocks in f1, f3 (collapsed!), and f4 (grown!) must NOT be read.
        assert!(!io.read_blocks.contains(&f1_leaf0.get()));
        assert!(!io.read_blocks.contains(&f3_leaf0.get()));
        assert!(!io.read_blocks.contains(&f4_leaf0.get()));

        assert_eq!(records.len(), 12);
        assert!(matches!(
            records[0],
            StreamRecord::Object {
                id: ObjectId::META_DNODE,
                replace: false,
                ..
            }
        ));
        assert!(matches!(
            records[1],
            StreamRecord::Object { id, replace: false, nlevels: 2, .. } if id == f1.id
        ));
        assert_eq!(
            records[2],
            StreamRecord::Free {
                id: f1.id,
                first_block: 2,
                count: 3,
            }
        );
        assert_eq!(
            records[3],
            StreamRecord::Free {
                id: f1.id,
                first_block: 10,
                count: 1,
            }
        );
        assert!(matches!(
            records[4],
            StreamRecord::Object { id, replace: false, nlevels: 1, .. } if id == f2.id
        ));
        assert_eq!(
            records[5],
            StreamRecord::Free {
                id: f2.id,
                first_block: 0,
                count: 1,
            }
        );
        assert!(matches!(
            records[6],
            StreamRecord::Object {
                id,
                replace: false,
                nlevels: 1,
                size,
                ..
            } if id == f3.id && size == 64 * BLOCK_SIZE as u64
        ));
        assert!(matches!(
            records[7],
            StreamRecord::Object { id, replace: false, nlevels: 2, .. } if id == f4.id
        ));
        assert!(matches!(
            &records[8],
            StreamRecord::Write { id, block_idx: 5, data } if *id == f4.id && **data == f4_blk5
        ));
        assert!(matches!(
            records[9],
            StreamRecord::Object { id, replace: false, nlevels: 2, .. } if id == f5.id
        ));
        assert_eq!(
            records[10],
            StreamRecord::Free {
                id: f5.id,
                first_block: 0,
                count: 1,
            }
        );
        assert!(matches!(
            &records[11],
            StreamRecord::Write { id, block_idx: 5, data } if *id == f5.id && **data == f5_blk5
        ));
    }

    #[test]
    fn free_coalesces_across_indirect_boundary_and_frees_entire_hole_subtree() {
        let layout = make_layout(1024);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(128).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let txg_base = Txg::new(10);
        let f = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        // L1[0]: blocks 0 and 63; L1[1]: block 64; L1[2]: block 128; L1[3]: block 192.
        for blk_idx in [0u64, 63, 64, 128, 192] {
            let _ = write_obj_block(
                &mut io,
                &mut cache,
                &mut alloc,
                &layout,
                txg_base,
                &mut os,
                f,
                blk_idx,
                &pattern_block(0x61, blk_idx),
                false,
            );
        }
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_base, false,
        );

        // Punch 63 & 64 (crosses L1[0]/L1[1] boundary!) and 128 (collapses entire L1[2] subtree!).
        let txg_target = Txg::new(20);
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f, 63,
        );
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f, 64,
        );
        punch_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, txg_target, &mut os, f, 128,
        );
        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, txg_target, false,
        );

        let (_summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x06),
            txg_base,
            &target_c.root_bp,
            [0x33; 16],
        )
        .unwrap();

        // Block 63 (leaf) + entire L1[1] subtree (64..128) + entire L1[2] subtree (128..192)
        // coalesce into ONE FREE { first_block: 63, count: 129 }!
        assert_eq!(records.len(), 3);
        assert!(matches!(
            records[1],
            StreamRecord::Object { id, replace: false, nlevels: 3, .. } if id == f.id
        ));
        assert_eq!(
            records[2],
            StreamRecord::Free {
                id: f.id,
                first_block: 63,
                count: 1 + 64 + 64,
            }
        );
    }

    #[test]
    fn large_txg_corrupt_block_txg_regression_and_ring_guard() {
        let layout = make_layout(256);
        let mut io = MemBlockIo::new(layout.total_blocks());
        poison_rings_and_log(&mut io, &layout);
        let mut cache = BlockCache::new(64).unwrap();
        let mut alloc = BumpAlloc::new(&layout);

        let mut os = ObjSet::empty();
        let base_txg = Txg::new(10_000_000);
        let f = alloc_obj(
            &mut os,
            ObjectType::FileData,
            0o100_644,
            &mut io,
            &mut cache,
            &layout,
        );
        assert_eq!(f.generation, 1);
        let _ = write_obj_block(
            &mut io,
            &mut cache,
            &mut alloc,
            &layout,
            base_txg,
            &mut os,
            f,
            0,
            &pattern_block(0x12, 0),
            false,
        );
        let base_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, base_txg, false,
        );

        let target_txg = Txg::new(10_000_005);
        let new_blk0 = pattern_block(0x34, 0);
        let target_leaf = write_obj_block(
            &mut io, &mut cache, &mut alloc, &layout, target_txg, &mut os, f, 0, &new_blk0, false,
        )[0]
        .offset_blocks;
        let target_c = flush_os(
            &mut os, &mut io, &mut cache, &mut alloc, &layout, target_txg, false,
        );

        // 1. Valid large-TXG incremental send (must be replace: false even though generation 1 << base_txg).
        let (summary, _header, records) = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x09),
            base_txg,
            &target_c.root_bp,
            [0x44; 16],
        )
        .unwrap();
        assert_eq!(summary.sender_txg, target_txg);
        assert!(matches!(
            records[1],
            StreamRecord::Object { id, replace: false, .. } if id == f.id
        ));

        // 2. TXG regression rejected before I/O.
        io.reset_read_tracking();
        let err = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x09),
            Txg::new(10_000_006),
            &target_c.root_bp,
            [0x44; 16],
        )
        .unwrap_err();
        assert_eq!(
            err,
            SendError::BirthTxgRegression {
                earlier: Txg::new(10_000_006),
                later: target_txg,
            }
        );
        assert_eq!(io.reads, 0);

        let err2 = run_inc(
            &mut io,
            &layout,
            &base_c.root_bp,
            manifest_id(0x09),
            Txg::new(9_999_999),
            &target_c.root_bp,
            [0x44; 16],
        )
        .unwrap_err();
        assert_eq!(
            err2,
            SendError::BirthTxgRegression {
                earlier: base_txg,
                later: Txg::new(9_999_999),
            }
        );
        assert_eq!(io.reads, 0);

        // 3. Out-of-data-region pointers (uberblock ring / intent log) rejected before I/O.
        for bad_blk in [
            BlockId::new(1),
            layout.log_start(),
            layout.mirror_ub_start(),
            BlockId::new(layout.total_blocks()),
        ] {
            let mut bad_bp = target_c.root_bp;
            bad_bp.offset_blocks = bad_blk;
            io.reset_read_tracking();
            assert_eq!(
                run_inc(
                    &mut io,
                    &layout,
                    &base_c.root_bp,
                    manifest_id(0x09),
                    base_txg,
                    &bad_bp,
                    [0x44; 16],
                )
                .unwrap_err(),
                SendError::OutOfDataRegion(bad_blk)
            );
            assert_eq!(io.reads, 0);
        }

        // 4. Corrupt target leaf block detected by phys_blake3 verification.
        io.blocks[target_leaf.get() as usize][100] ^= 0x01;
        assert_eq!(
            run_inc(
                &mut io,
                &layout,
                &base_c.root_bp,
                manifest_id(0x09),
                base_txg,
                &target_c.root_bp,
                [0x44; 16],
            )
            .unwrap_err(),
            SendError::Tree(TreeError::Codec(CodecError::DigestMismatch))
        );
        io.blocks[target_leaf.get() as usize][100] ^= 0x01;

        // 5. Corrupt base root block detected by phys_blake3 verification.
        io.blocks[base_c.root_bp.offset_blocks.get() as usize][50] ^= 0x80;
        assert_eq!(
            run_inc(
                &mut io,
                &layout,
                &base_c.root_bp,
                manifest_id(0x09),
                base_txg,
                &target_c.root_bp,
                [0x44; 16],
            )
            .unwrap_err(),
            SendError::Tree(TreeError::Codec(CodecError::DigestMismatch))
        );
    }

    #[test]
    fn target_only_incremental_round_trips_with_base_blocks_zeroed() {
        use crate::base_record::AgentBaseState;
        use crate::recv::{recv_bytes, RecvOptions};
        use crate::txg::Pool;

        fn zero_unshared_base_blocks(
            base_io: &MemBlockIo,
            target_io: &mut MemBlockIo,
            layout: &PoolLayout,
            target_root_bp: &BlkPtr,
            base_txg: Txg,
        ) {
            // Collect all physical blocks reachable from target_root_bp so we only
            // zero blocks that belonged exclusively to the old base tree (simulating
            // reclamation & overwrite after SnapRelease).
            let mut live = BTreeSet::new();
            let mut stack = alloc::vec::Vec::new();
            if !target_root_bp.is_hole() {
                let mut cache = BlockCache::new(32).unwrap();
                let mut scratch = [0u8; BLOCK_SIZE];
                let mut root_buf = [0u8; BLOCK_SIZE];
                read_verified_block(
                    target_io,
                    &mut cache,
                    layout,
                    target_root_bp,
                    &mut root_buf,
                    &mut scratch,
                )
                .unwrap();
                live.insert(target_root_bp.offset_blocks.get());
                let root = ObjSetRoot::decode(&root_buf).unwrap();
                if !root.meta_dnode.root_bp.is_hole() {
                    stack.push((root.meta_dnode.root_bp, true));
                }
                while let Some((bp, is_meta)) = stack.pop() {
                    if !live.insert(bp.offset_blocks.get()) {
                        continue;
                    }
                    let mut buf = [0u8; BLOCK_SIZE];
                    read_verified_block(target_io, &mut cache, layout, &bp, &mut buf, &mut scratch)
                        .unwrap();
                    if bp.level > 0 {
                        for i in 0..BLKPTRS_PER_INDIRECT {
                            let c = decode_slot::<Infallible>(&buf, i).unwrap();
                            if !c.is_hole() {
                                stack.push((c, is_meta));
                            }
                        }
                    } else if is_meta {
                        for slot in 0..DNODES_PER_BLOCK {
                            let off = slot * DNODE_LEN;
                            let d = Dnode::decode_from_slice(&buf[off..off + DNODE_LEN]).unwrap();
                            if !d.is_free() && !d.root_bp.is_hole() {
                                stack.push((d.root_bp, false));
                            }
                        }
                    }
                }
            }
            let _ = base_txg;
            for blk in layout.data_start().get()..layout.data_end().get() {
                if !live.contains(&blk) && base_io.blocks[blk as usize] != [0u8; BLOCK_SIZE] {
                    target_io.blocks[blk as usize] = [0u8; BLOCK_SIZE];
                }
            }
        }

        fn send_target_only_bytes(
            io: &mut MemBlockIo,
            layout: &PoolLayout,
            base_state: &AgentBaseState,
            base_next_gen: u64,
            target_root_bp: &BlkPtr,
            lineage: [u8; 16],
        ) -> (Vec<u8>, SendSummary) {
            let mut cache = BlockCache::new(64).unwrap();
            let mut wire = Vec::new();
            let mut sink = EncodedStreamSink::new(|chunk: &[u8]| {
                wire.extend_from_slice(chunk);
                Ok::<(), Infallible>(())
            });
            let summary = send_incremental_from_base_record_with_next_gen(
                io,
                &mut cache,
                layout,
                base_state,
                base_next_gen,
                target_root_bp,
                lineage,
                &mut sink,
            )
            .unwrap();
            (wire, summary)
        }

        fn send_full_bytes(
            io: &mut MemBlockIo,
            layout: &PoolLayout,
            target_root_bp: &BlkPtr,
            lineage: [u8; 16],
        ) -> (Vec<u8>, SendSummary) {
            let mut cache = BlockCache::new(64).unwrap();
            let mut wire = Vec::new();
            let mut sink = EncodedStreamSink::new(|chunk: &[u8]| {
                wire.extend_from_slice(chunk);
                Ok::<(), Infallible>(())
            });
            let summary =
                crate::send_full(io, &mut cache, layout, target_root_bp, lineage, &mut sink)
                    .unwrap();
            (wire, summary)
        }

        let layout = make_layout(512);
        let lineage = [0xAB; 16];
        let mut src_io = MemBlockIo::new(layout.total_blocks());
        let mut dst_io = MemBlockIo::new(layout.total_blocks());
        let mut src = Pool::new_empty(layout, [0x11; 32], 64).unwrap();
        let mut dst = Pool::new_empty(layout, [0x22; 32], 64).unwrap();
        let mut base_state = AgentBaseState::with_lineage(lineage);

        // Helper: commit src, send target-only incremental from previous base with
        // all unshared old base blocks ZEROED, recv into dst, verify identical logical digest.
        let mut next_mid = 1u8;
        let mut step_verify = |src: &mut Pool,
                               src_io: &mut MemBlockIo,
                               dst: &mut Pool,
                               dst_io: &mut MemBlockIo,
                               base_state: &mut AgentBaseState,
                               base_snapshot: Option<MemBlockIo>,
                               label: &str|
         -> (MemBlockIo, BlkPtr) {
            let c = src.commit_txg(src_io, 1000, false, true).unwrap();
            let target_root = c.uberblock.unwrap().root_bp;
            let mid = manifest_id(next_mid);
            next_mid += 1;

            if let Some(prev_io) = base_snapshot {
                let prev_base = *base_state.current().unwrap();
                let prev_next_gen = prev_base.next_generation.unwrap();
                let mut poisoned = MemBlockIo {
                    blocks: src_io.blocks.clone(),
                    read_blocks: BTreeSet::new(),
                    reads: 0,
                };
                zero_unshared_base_blocks(
                    &prev_io,
                    &mut poisoned,
                    &layout,
                    &target_root,
                    prev_base.local_txg,
                );
                let (bytes, sum) = send_target_only_bytes(
                    &mut poisoned,
                    &layout,
                    base_state,
                    prev_next_gen,
                    &target_root,
                    lineage,
                );
                assert_eq!(
                    sum.header.base.unwrap().manifest_id,
                    prev_base.manifest_id,
                    "{label}"
                );
                let recv_sum = recv_bytes(
                    dst,
                    dst_io,
                    &bytes,
                    RecvOptions::incremental(
                        prev_base.manifest_id,
                        Some(sum.root_dir_id),
                        false,
                        2000,
                    ),
                )
                .unwrap_or_else(|e| panic!("{label}: recv_bytes failed: {e}"));
                assert_eq!(
                    recv_sum.root_logical_blake3, sum.header.target_root_logical,
                    "{label}: logical digest mismatch"
                );
                base_state
                    .set_from_pin_with_next_gen(
                        mid,
                        sum.header.target_root_logical,
                        target_root.birth_txg,
                        lineage,
                        sum.target_next_generation,
                    )
                    .unwrap();
            } else {
                let (bytes, sum) = send_full_bytes(src_io, &layout, &target_root, lineage);
                let recv_sum = recv_bytes(
                    dst,
                    dst_io,
                    &bytes,
                    RecvOptions::full(Some(sum.root_dir_id), false, 2000),
                )
                .unwrap();
                assert_eq!(
                    recv_sum.root_logical_blake3, sum.header.target_root_logical,
                    "{label}"
                );
                base_state
                    .set_from_pin_with_next_gen(
                        mid,
                        sum.header.target_root_logical,
                        target_root.birth_txg,
                        lineage,
                        sum.target_next_generation,
                    )
                    .unwrap();
            }

            // Return snapshot of src_io for next step's poisoning check.
            (
                MemBlockIo {
                    blocks: src_io.blocks.clone(),
                    read_blocks: BTreeSet::new(),
                    reads: 0,
                },
                target_root,
            )
        };

        // 0. Empty -> empty (base_txg == target_txg on hole root).
        let (snap0, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            None,
            "init-empty",
        );

        // 1. Empty -> non-empty: create objects (file A, file B, file C).
        let h_a = src
            .alloc_object(&mut src_io, ObjectType::FileData, 0o644, 0, 0, 100)
            .unwrap();
        let h_b = src
            .alloc_object(&mut src_io, ObjectType::FileData, 0o644, 0, 0, 100)
            .unwrap();
        let h_c = src
            .alloc_object(&mut src_io, ObjectType::FileData, 0o644, 0, 0, 100)
            .unwrap();
        let b0 = pattern_block(0x10, 0);
        let b1 = pattern_block(0x20, 1);
        let b2 = pattern_block(0x30, 2);
        let blk = BLOCK_SIZE as u64;
        src.write_object_block(&mut src_io, h_a, 0, &b0, Some(blk), false)
            .unwrap();
        // Grow h_b to nlevels == 2 (blocks 0 and 10).
        src.write_object_block(&mut src_io, h_b, 0, &b0, Some(blk), false)
            .unwrap();
        src.write_object_block(&mut src_io, h_b, 10, &b1, Some(11 * blk), false)
            .unwrap();
        src.write_object_block(&mut src_io, h_c, 0, &b2, Some(blk), false)
            .unwrap();
        let (snap1, last_root_bp) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap0),
            "empty->nonempty",
        );

        // 2. Unchanged target_txg == base_txg (zero data edits).
        let (same_bytes, same_sum) = send_target_only_bytes(
            &mut src_io,
            &layout,
            &base_state,
            base_state.next_generation().unwrap(),
            &last_root_bp,
            lineage,
        );
        assert_eq!(same_sum.write_count, 0);
        let recv_same = recv_bytes(
            &mut dst,
            &mut dst_io,
            &same_bytes,
            RecvOptions::incremental(
                base_state.manifest_id().unwrap(),
                Some(same_sum.root_dir_id),
                false,
                2001,
            ),
        )
        .unwrap();
        assert_eq!(
            recv_same.root_logical_blake3,
            same_sum.header.target_root_logical
        );

        // 3. Overwrite, setattr-only, punch-hole (indirect hole child -> FREE!), height collapse 2->1, truncate.
        let b0_new = pattern_block(0x40, 0);
        src.write_object_block(&mut src_io, h_a, 0, &b0_new, None, false)
            .unwrap();
        let mut attrs = src.get_dnode_checked(&mut src_io, h_c).unwrap();
        attrs.mode = 0o755;
        attrs.mtime_ns = 9999;
        src.update_dnode_checked(&mut src_io, h_c, attrs).unwrap();
        src.punch_hole(&mut src_io, h_b, 10, 1, false).unwrap(); // 2 -> 1 collapse
        src.truncate_object(&mut src_io, h_b, 2048, false).unwrap();
        let (snap2, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap1),
            "overwrite+setattr+collapse-2->1+truncate",
        );

        // 4. Re-grow 1 -> 2 (block 20) + punch hole in block 0 of h_a (root becomes hole -> FREE(0,1)!).
        let b20 = pattern_block(0x50, 20);
        src.write_object_block(&mut src_io, h_b, 20, &b20, Some(21 * blk), false)
            .unwrap();
        src.punch_hole(&mut src_io, h_a, 0, 1, false).unwrap();
        let (snap3, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap2),
            "regrow-1->2+root-hole",
        );
        // Verify indirect-block hole child (h_b block 10 is zeroed, block 20 is b20).
        let mut read_b = [0u8; BLOCK_SIZE];
        let hb_dnode = {
            let l = *dst.layout();
            let (os, ca) = dst.objset_and_cache_mut();
            os.read_dnode(h_b.id, &mut dst_io, ca, &l).unwrap().unwrap()
        };
        let hb_h = ObjHandle::new(h_b.id, hb_dnode.generation);
        dst.read_object_block(&mut dst_io, hb_h, 10, &mut read_b)
            .unwrap();
        assert!(
            read_b.iter().all(|&b| b == 0),
            "indirect hole block 10 must be zero"
        );
        dst.read_object_block(&mut dst_io, hb_h, 20, &mut read_b)
            .unwrap();
        assert_eq!(read_b, b20, "block 20 must match b20");
        // Verify root-hole FREE (h_a block 0 is zeroed).
        let ha_dnode = {
            let l = *dst.layout();
            let (os, ca) = dst.objset_and_cache_mut();
            os.read_dnode(h_a.id, &mut dst_io, ca, &l).unwrap().unwrap()
        };
        assert!(
            ha_dnode.root_bp.is_hole(),
            "h_a root_bp must be hole after FREE(0,1)"
        );

        // 4b. Re-verify indirect hole FREE directly without collapse (stay at nlevels == 2:
        //     punch block 20 leaving block 0 and block 65 -> block 20 becomes a hole inside
        //     the rewritten indirect block!).
        let b65 = pattern_block(0x77, 65);
        src.write_object_block(&mut src_io, h_b, 65, &b65, Some(66 * blk), false)
            .unwrap();
        let (snap3b, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap3),
            "grow-block-65-for-indirect-hole",
        );
        src.punch_hole(&mut src_io, h_b, 20, 1, false).unwrap();
        let (snap3c, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap3b),
            "indirect-hole-child-FREE",
        );
        let hb_h2 = {
            let l = *dst.layout();
            let (os, ca) = dst.objset_and_cache_mut();
            ObjHandle::new(
                h_b.id,
                os.read_dnode(h_b.id, &mut dst_io, ca, &l)
                    .unwrap()
                    .unwrap()
                    .generation,
            )
        };
        dst.read_object_block(&mut dst_io, hb_h2, 20, &mut read_b)
            .unwrap();
        assert!(
            read_b.iter().all(|&b| b == 0),
            "indirect hole child block 20 must be freed to zero"
        );
        dst.read_object_block(&mut dst_io, hb_h2, 65, &mut read_b)
            .unwrap();
        assert_eq!(read_b, b65, "block 65 must remain intact");

        // 5. Advance 20 empty TXGs so base_txg >> next_generation, then unlink h_c
        //    and reuse its slot with a DIFFERENT ObjectType (FileData -> Directory).
        let mut snap_mid = snap3c;
        for _ in 0..20 {
            let (s, _) = step_verify(
                &mut src,
                &mut src_io,
                &mut dst,
                &mut dst_io,
                &mut base_state,
                Some(snap_mid),
                "empty-txg",
            );
            snap_mid = s;
        }
        src.free_object(&mut src_io, h_c).unwrap();
        let h_c_reused = src
            .alloc_object(&mut src_io, ObjectType::Directory, 0o755, 0, 0, 500)
            .unwrap();
        assert_eq!(h_c_reused.id, h_c.id);
        assert!(h_c_reused.generation > h_c.generation);
        let (snap4, _) = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap_mid),
            "unlink+slot-reuse-type-change-after-empty-txgs",
        );

        // 6. Non-empty -> empty (free all objects).
        src.free_object(&mut src_io, h_a).unwrap();
        src.free_object(&mut src_io, h_b).unwrap();
        src.free_object(&mut src_io, h_c_reused).unwrap();
        let _snap5 = step_verify(
            &mut src,
            &mut src_io,
            &mut dst,
            &mut dst_io,
            &mut base_state,
            Some(snap4),
            "nonempty->empty",
        );

        // Also sanity-check empty base_state error path.
        let mut sink = EncodedStreamSink::new(|_c: &[u8]| Ok::<(), Infallible>(()));
        let err = send_incremental_from_base_record_with_next_gen(
            &mut src_io,
            &mut BlockCache::new(8).unwrap(),
            &layout,
            &AgentBaseState::new(),
            1,
            &last_root_bp,
            lineage,
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            crate::BaseSendError::Base(crate::BaseRecordError::NoBase)
        ));
    }

    #[test]
    fn snapfs_reopen_and_read_transient_create_unlink_and_overwrite() {
        use crate::base_record::AgentBaseState;
        use crate::fs::{CreateAttrs, FsOps, SnapFs};
        use crate::recv::{recv_bytes, RecvOptions};
        use crate::txg::Pool;

        let layout = make_layout(512);
        let lineage = [0xCD; 16];
        let file_attrs = CreateAttrs {
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            now_ns: 100,
        };

        let send_full_wire = |io: &mut MemBlockIo, root_bp: &BlkPtr| {
            let mut cache = BlockCache::new(64).unwrap();
            let mut wire = Vec::new();
            let mut sink = EncodedStreamSink::new(|c: &[u8]| {
                wire.extend_from_slice(c);
                Ok::<(), Infallible>(())
            });
            let sum =
                crate::send_full(io, &mut cache, &layout, root_bp, lineage, &mut sink).unwrap();
            (wire, sum)
        };
        let send_inc_wire =
            |io: &mut MemBlockIo, base: &AgentBaseState, base_next_gen: u64, root_bp: &BlkPtr| {
                let mut cache = BlockCache::new(64).unwrap();
                let mut wire = Vec::new();
                let mut sink = EncodedStreamSink::new(|c: &[u8]| {
                    wire.extend_from_slice(c);
                    Ok::<(), Infallible>(())
                });
                let sum = send_incremental_from_base_record_with_next_gen(
                    io,
                    &mut cache,
                    &layout,
                    base,
                    base_next_gen,
                    root_bp,
                    lineage,
                    &mut sink,
                )
                .unwrap();
                (wire, sum)
            };
        let read_all = |fs: &mut SnapFs<MemBlockIo>, path: &str| -> Vec<u8> {
            let entry = fs.lookup_path(path.as_bytes()).unwrap();
            let st = fs.getattr(entry.handle).unwrap();
            let mut out = vec![0u8; st.size as usize];
            if !out.is_empty() {
                let n = fs.read(entry.handle, 0, &mut out).unwrap();
                out.truncate(n);
            }
            out
        };

        // 1. Create /file and sync -> full send to BOTH dst_full and dst_inc.
        let src_io = MemBlockIo::new(layout.total_blocks());
        let mut src = SnapFs::format(src_io, layout, [0x11; 32], 16, 10, false).unwrap();
        let root = src.root();
        let e_file = src.create(root, b"file", file_attrs).unwrap();
        src.write(e_file, 0, b"hello-v1", 101).unwrap();
        src.sync(102).unwrap();
        let bp0 = src.pool().last_uberblock().unwrap().root_bp;
        let (full0_wire, full0_sum) = send_full_wire(src.io_mut(), &bp0);
        let mut base = AgentBaseState::with_lineage(lineage);
        base.set_from_pin_with_next_gen(
            manifest_id(1),
            full0_sum.header.target_root_logical,
            bp0.birth_txg,
            lineage,
            full0_sum.target_next_generation,
        )
        .unwrap();

        let mut dst_inc_io = MemBlockIo::new(layout.total_blocks());
        let mut dst_inc = Pool::new_empty(layout, [0x22; 32], 64).unwrap();
        let r0 = recv_bytes(
            &mut dst_inc,
            &mut dst_inc_io,
            &full0_wire,
            RecvOptions::full(Some(full0_sum.root_dir_id), false, 200),
        )
        .unwrap();
        assert_eq!(r0.root_logical_blake3, full0_sum.header.target_root_logical);

        // 2. Transient create & unlink /temp (consumes a sender generation unseen on dst!),
        //    create /new, overwrite /file, sync -> target-only inc AND full send.
        let e_tmp = src.create(root, b"temp", file_attrs).unwrap();
        src.write(e_tmp, 0, b"gone", 110).unwrap();
        src.unlink(root, b"temp", 111).unwrap();
        let e_new = src.create(root, b"new", file_attrs).unwrap();
        src.write(e_new, 0, b"brand-new-payload", 112).unwrap();
        src.write(e_file, 0, b"hello-v2-overwritten", 113).unwrap();
        src.sync(114).unwrap();
        let bp1 = src.pool().last_uberblock().unwrap().root_bp;

        // 2a. Target-only incremental send -> recv -> SnapFs::open -> lookup/getattr/read!
        let (inc1_wire, inc1_sum) =
            send_inc_wire(src.io_mut(), &base, base.next_generation().unwrap(), &bp1);
        let r1 = recv_bytes(
            &mut dst_inc,
            &mut dst_inc_io,
            &inc1_wire,
            RecvOptions::incremental(manifest_id(1), Some(inc1_sum.root_dir_id), false, 201),
        )
        .unwrap();
        assert_eq!(r1.root_logical_blake3, inc1_sum.header.target_root_logical);
        let mut reopened_inc = SnapFs::open(
            MemBlockIo {
                blocks: dst_inc_io.blocks.clone(),
                read_blocks: BTreeSet::new(),
                reads: 0,
            },
            layout,
            None,
            16,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(read_all(&mut reopened_inc, "/new"), b"brand-new-payload");
        assert_eq!(
            read_all(&mut reopened_inc, "/file"),
            b"hello-v2-overwritten"
        );
        assert!(reopened_inc.lookup_path(b"/temp").is_err());

        // 2b. Full send of the same transient-gen state -> recv -> SnapFs::open -> read!
        let (full1_wire, full1_sum) = send_full_wire(src.io_mut(), &bp1);
        let mut dst_full_io = MemBlockIo::new(layout.total_blocks());
        let mut dst_full = Pool::new_empty(layout, [0x33; 32], 64).unwrap();
        let rf = recv_bytes(
            &mut dst_full,
            &mut dst_full_io,
            &full1_wire,
            RecvOptions::full(Some(full1_sum.root_dir_id), false, 300),
        )
        .unwrap();
        assert_eq!(rf.root_logical_blake3, full1_sum.header.target_root_logical);
        let mut reopened_full = SnapFs::open(dst_full_io, layout, None, 16, false)
            .unwrap()
            .unwrap();
        assert_eq!(read_all(&mut reopened_full, "/new"), b"brand-new-payload");
        assert_eq!(
            read_all(&mut reopened_full, "/file"),
            b"hello-v2-overwritten"
        );

        // 2c. Plain overwrite of /file -> target-only inc -> recv -> reopen -> read!
        base.set_from_pin_with_next_gen(
            manifest_id(2),
            inc1_sum.header.target_root_logical,
            bp1.birth_txg,
            lineage,
            inc1_sum.target_next_generation,
        )
        .unwrap();
        let e_file2 = src.lookup_path(b"/file").unwrap().handle;
        src.write(e_file2, 0, b"hello-v3-overwritten", 120).unwrap();
        src.sync(121).unwrap();
        let bp2 = src.pool().last_uberblock().unwrap().root_bp;
        let (inc2_wire, inc2_sum) =
            send_inc_wire(src.io_mut(), &base, base.next_generation().unwrap(), &bp2);
        let r2 = recv_bytes(
            &mut dst_inc,
            &mut dst_inc_io,
            &inc2_wire,
            RecvOptions::incremental(manifest_id(2), Some(inc2_sum.root_dir_id), false, 202),
        )
        .unwrap();
        assert_eq!(r2.root_logical_blake3, inc2_sum.header.target_root_logical);
        let mut reopened_inc2 = SnapFs::open(dst_inc_io, layout, None, 16, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            read_all(&mut reopened_inc2, "/file"),
            b"hello-v3-overwritten"
        );
        assert_eq!(read_all(&mut reopened_inc2, "/new"), b"brand-new-payload");
    }
}
