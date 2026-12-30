//! Fixed §6.4 and §9 crash-recovery test sequences (`FS31`).
//!
//! Covers three required fixed sequences against `snapfs-core` and
//! `snapfs-sim`'s [`SimBlockDev`] fault/crash simulator:
//! 1. **Intent-log wrap on a tiny ring (`MIN_LOG_BLOCKS = 4`):** oracle-verified
//!    multi-wrap `fsync` + TXG commit sequences (wrapping ring slot indices,
//!    uberblock ring slots, and session `log_key` epochs), including
//!    create-after-free (`#105`), `Truncate`/`SetAttr`/`Rename`/`Unlink` logged
//!    replay, crash at every recorded write and flush boundary (pre-wrap, exact
//!    wrap slot, post-wrap, epoch rollover, `LogRingFull` checkpoint, and
//!    post-TXG commit) under `DropAll`, `KeepAll`, and seeded `RandomSubset`
//!    (one seed per index for larger spans; exhaustive subset coverage via
//!    seeds for 2-write wrapping groups; no torn-sector write crash images),
//!    plus partial checkpoint wrap without ring zeroing verifying zero stale
//!    pre-wrap replay and clean key-rotation zeroing (no false `MacMismatch`).
//! 2. **Flush ordering:** monotonic durability across `fsync` and TXG commits
//!    under `DropAll`, `KeepAll`, and seeded `RandomSubset` barrier spans
//!    (tightened to require post-tree after barrier #2 on TXG spans), strict
//!    pre-uberblock flush barrier ordering, injected write/flush faults at every
//!    commit index, torn/corrupted newest uberblock fallback (primary, mirror,
//!    both, wrong slot, and `min_txg` rewind rejection), zero orphan/leaked
//!    blocks, and an `fsync` that commits earlier unsynced writes too large for
//!    the log.
//! 3. **Forged and gapped log records:** direct raw-block injection into the
//!    intent-log ring covering (a) forged/bit-flipped payload, MAC, in-place
//!    header-field mutations without re-MACing (`seq`, `txg`, `start_block`,
//!    `kind`), and block-aligned crafted headers planted inside user file data
//!    within the ring, (b) stale `log_key` session records, stale/regressing
//!    `txg`, relocated `start_block`, and replayed old-epoch valid-MAC records
//!    across wrap, (c) gapped `seq` (`k` then `k+2`, contiguous and across wrap
//!    boundary), (d) zeroed mid-sequence records, torn 2-block mid-sequence
//!    records, nonzero trailing padding, and real stale records left at
//!    `log_head_block` (same-key and old-key), and (e) injected ring-write and
//!    flush failures enforcing fail-volume-on-error and contiguous prefixes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use snapfs_core::{
    decode_log_record_header, encode_intent_op, encode_log_record, replay_intent_log,
    replay_intent_log_from_txg, write_uberblock_slot, AppendOutcome, BlockId, BlockIo,
    BlockIoError, CreateAttrs, FileAttr, FsError, FsOps, IntentLogError, IntentLogWriter, IntentOp,
    LogAppendEntry, LogRecordKind, ObjHandle, ObjectType, Pool, PoolLayout, ReplayStopReason,
    SetAttr, SnapFs, Txg, UberblockError, VolumeState, BLOCK_SIZE, LOG_KEY_LEN,
    LOG_RECORD_HEADER_LEN, LOG_RECORD_MAGIC, MAX_PENDING_LOG_BYTES, MIN_LOG_BLOCKS,
    RECLAIM_STEP_BLOCKS, SECTOR_SIZE, UBERBLOCK_CHECKSUM_OFFSET, UBERBLOCK_RING_SLOTS,
    WRITE_OP_HEADER_LEN,
};
use snapfs_sim::{FaultPlan, FaultTarget, OpKind, SeededRng, SimBlockDev, SubsetPolicy};

// ---------------------------------------------------------------------------
// Shared oracle, canonical tree, and raw block inspection helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalNode {
    handle: ObjHandle,
    obj_type: ObjectType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    size: u64,
    data: Vec<u8>,
    entries: Vec<Vec<u8>>,
}

type CanonicalTree = BTreeMap<Vec<u8>, CanonicalNode>;

#[derive(Clone, Debug)]
struct OracleInode {
    handle: ObjHandle,
    obj_type: ObjectType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    data: Vec<u8>,
    entries: BTreeMap<Vec<u8>, ObjHandle>,
}

impl OracleInode {
    fn size(&self) -> u64 {
        match self.obj_type {
            ObjectType::FileData => self.data.len() as u64,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct OracleState {
    root: ObjHandle,
    inodes: BTreeMap<ObjHandle, OracleInode>,
}

impl OracleState {
    fn new_empty(root: ObjHandle, now_ns: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            root,
            OracleInode {
                handle: root,
                obj_type: ObjectType::Directory,
                mode: 0o040_755,
                uid: 0,
                gid: 0,
                nlink: 2,
                flags: 0,
                atime_ns: now_ns,
                mtime_ns: now_ns,
                ctime_ns: now_ns,
                data: Vec::new(),
                entries: BTreeMap::new(),
            },
        );
        Self { root, inodes }
    }

    fn create_entry(
        &mut self,
        parent: ObjHandle,
        name: &[u8],
        obj_type: ObjectType,
        meta: CreateAttrs,
        handle: ObjHandle,
    ) {
        let nlink = if obj_type == ObjectType::Directory {
            2
        } else {
            1
        };
        self.inodes.insert(
            handle,
            OracleInode {
                handle,
                obj_type,
                mode: meta.mode,
                uid: meta.uid,
                gid: meta.gid,
                nlink,
                flags: 0,
                atime_ns: meta.now_ns,
                mtime_ns: meta.now_ns,
                ctime_ns: meta.now_ns,
                data: Vec::new(),
                entries: BTreeMap::new(),
            },
        );
        let p = self.inodes.get_mut(&parent).unwrap();
        assert!(p.entries.insert(name.to_vec(), handle).is_none());
        if obj_type == ObjectType::Directory {
            p.nlink += 1;
        }
        p.mtime_ns = meta.now_ns;
        p.ctime_ns = meta.now_ns;
    }

    fn write(&mut self, handle: ObjHandle, offset: u64, data: &[u8], now_ns: u64) {
        let inode = self.inodes.get_mut(&handle).unwrap();
        let start = offset as usize;
        let end = start + data.len();
        if end > inode.data.len() {
            inode.data.resize(end, 0);
        }
        inode.data[start..end].copy_from_slice(data);
        inode.mtime_ns = now_ns;
        inode.ctime_ns = now_ns;
    }

    fn truncate(&mut self, handle: ObjHandle, new_size: u64, now_ns: u64) {
        let inode = self.inodes.get_mut(&handle).unwrap();
        inode.data.resize(new_size as usize, 0);
        inode.mtime_ns = now_ns;
        inode.ctime_ns = now_ns;
    }

    fn setattr(&mut self, handle: ObjHandle, attr: SetAttr) {
        let inode = self.inodes.get_mut(&handle).unwrap();
        if let Some(v) = attr.mode {
            inode.mode = v;
        }
        if let Some(v) = attr.uid {
            inode.uid = v;
        }
        if let Some(v) = attr.gid {
            inode.gid = v;
        }
        if let Some(v) = attr.flags {
            inode.flags = v;
        }
        if let Some(v) = attr.atime_ns {
            inode.atime_ns = v;
        }
        if let Some(v) = attr.mtime_ns {
            inode.mtime_ns = v;
        }
        if let Some(v) = attr.ctime_ns {
            inode.ctime_ns = v;
        }
    }

    fn unlink(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) {
        let p = self.inodes.get_mut(&parent).unwrap();
        let target = p.entries.remove(name).unwrap();
        p.mtime_ns = now_ns;
        p.ctime_ns = now_ns;
        self.inodes.remove(&target);
    }

    fn rename(
        &mut self,
        src_dir: ObjHandle,
        src_name: &[u8],
        dst_dir: ObjHandle,
        dst_name: &[u8],
        now_ns: u64,
    ) {
        let src_handle = *self
            .inodes
            .get(&src_dir)
            .unwrap()
            .entries
            .get(src_name)
            .unwrap();
        let replaced = self
            .inodes
            .get(&dst_dir)
            .unwrap()
            .entries
            .get(dst_name)
            .copied();
        let moved_dir = self.inodes.get(&src_handle).unwrap().obj_type == ObjectType::Directory;
        let replaced_dir = replaced
            .is_some_and(|h| self.inodes.get(&h).unwrap().obj_type == ObjectType::Directory);

        self.inodes
            .get_mut(&src_dir)
            .unwrap()
            .entries
            .remove(src_name);
        self.inodes
            .get_mut(&dst_dir)
            .unwrap()
            .entries
            .insert(dst_name.to_vec(), src_handle);
        if src_dir == dst_dir {
            let d = self.inodes.get_mut(&src_dir).unwrap();
            if replaced_dir {
                d.nlink -= 1;
            }
            d.mtime_ns = now_ns;
            d.ctime_ns = now_ns;
        } else {
            let s = self.inodes.get_mut(&src_dir).unwrap();
            if moved_dir {
                s.nlink -= 1;
            }
            s.mtime_ns = now_ns;
            s.ctime_ns = now_ns;
            let d = self.inodes.get_mut(&dst_dir).unwrap();
            if moved_dir && !replaced_dir {
                d.nlink += 1;
            } else if !moved_dir && replaced_dir {
                d.nlink -= 1;
            }
            d.mtime_ns = now_ns;
            d.ctime_ns = now_ns;
        }
        if let Some(old) = replaced {
            self.inodes.remove(&old);
        }
    }

    fn canonical_view(&self) -> CanonicalTree {
        let mut out = CanonicalTree::new();
        self.walk_canonical(self.root, b"/", &mut out);
        out
    }

    fn walk_canonical(&self, handle: ObjHandle, path: &[u8], out: &mut CanonicalTree) {
        let inode = self.inodes.get(&handle).unwrap();
        let entries: Vec<Vec<u8>> = if inode.obj_type == ObjectType::Directory {
            inode.entries.keys().cloned().collect()
        } else {
            Vec::new()
        };
        out.insert(
            path.to_vec(),
            CanonicalNode {
                handle: inode.handle,
                obj_type: inode.obj_type,
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                nlink: inode.nlink,
                flags: inode.flags,
                atime_ns: inode.atime_ns,
                mtime_ns: inode.mtime_ns,
                ctime_ns: inode.ctime_ns,
                size: inode.size(),
                data: if inode.obj_type == ObjectType::FileData {
                    inode.data.clone()
                } else {
                    Vec::new()
                },
                entries: entries.clone(),
            },
        );
        for name in entries {
            let child = *inode.entries.get(&name).unwrap();
            let mut child_path = path.to_vec();
            if child_path != b"/" {
                child_path.push(b'/');
            }
            child_path.extend_from_slice(&name);
            self.walk_canonical(child, &child_path, out);
        }
    }
}

#[derive(Clone, Debug)]
struct PosixOracle {
    live: OracleState,
    durable: OracleState,
}

impl PosixOracle {
    fn new(root: ObjHandle, now_ns: u64) -> Self {
        let st = OracleState::new_empty(root, now_ns);
        Self {
            live: st.clone(),
            durable: st,
        }
    }

    fn commit_durable(&mut self) {
        self.durable = self.live.clone();
    }
}

fn read_all_dir_names(fs: &mut SnapFs<SimBlockDev>, dir: ObjHandle) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = fs.readdir(dir, cursor.as_deref(), 4).expect("readdir");
        for e in page.entries {
            names.push(e.name);
        }
        if let Some(next) = page.next_cursor {
            cursor = Some(next);
        } else {
            break;
        }
    }
    names
}

fn read_snapfs_tree(fs: &mut SnapFs<SimBlockDev>) -> CanonicalTree {
    fn walk(fs: &mut SnapFs<SimBlockDev>, handle: ObjHandle, path: &[u8], out: &mut CanonicalTree) {
        let attr: FileAttr = fs.getattr(handle).expect("getattr");
        let (data, entries, child_names) = if attr.obj_type == ObjectType::Directory {
            let names = read_all_dir_names(fs, handle);
            (Vec::new(), names.clone(), names)
        } else {
            let mut buf = vec![0u8; attr.size as usize];
            if !buf.is_empty() {
                let n = fs.read(handle, 0, &mut buf).expect("read");
                assert_eq!(n, buf.len());
            }
            (buf, Vec::new(), Vec::new())
        };
        out.insert(
            path.to_vec(),
            CanonicalNode {
                handle: attr.handle,
                obj_type: attr.obj_type,
                mode: attr.mode,
                uid: attr.uid,
                gid: attr.gid,
                nlink: attr.nlink,
                flags: attr.flags,
                atime_ns: attr.atime_ns,
                mtime_ns: attr.mtime_ns,
                ctime_ns: attr.ctime_ns,
                size: if attr.obj_type == ObjectType::FileData {
                    attr.size
                } else {
                    0
                },
                data,
                entries,
            },
        );
        for name in child_names {
            let entry = fs.lookup_at(handle, &name).expect("lookup_at");
            let mut child_path = path.to_vec();
            if child_path != b"/" {
                child_path.push(b'/');
            }
            child_path.extend_from_slice(&name);
            walk(fs, entry.handle, &child_path, out);
        }
    }

    let root = fs.root();
    let mut out = CanonicalTree::new();
    walk(fs, root, b"/", &mut out);
    out
}

fn make_key(epoch: u64, salt: u64) -> [u8; LOG_KEY_LEN] {
    let mut rng = SeededRng::new(
        epoch
            .wrapping_mul(0xD6E8_FEB8_6659_FD93)
            .wrapping_add(salt ^ 0xA076_1D64_78BD_642F),
    );
    let mut key = [0u8; LOG_KEY_LEN];
    for chunk in key.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    if key.iter().all(|&b| b == 0) {
        key[0] = 1;
    }
    key
}

fn make_payload(rng: &mut SeededRng, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (rng.next_u64() ^ i as u64) as u8)
        .collect()
}

fn assert_allocator_consistent(fs: &SnapFs<SimBlockDev>, layout: PoolLayout, ctx: &str) {
    let alloc = fs.pool().allocator();
    assert_eq!(
        alloc.allocatable_blocks(),
        alloc.on_disk_free_blocks(),
        "{ctx}: reopened pool must have allocatable == on_disk_free"
    );
    assert_eq!(
        fs.pool().used_blocks() + alloc.on_disk_free_blocks(),
        layout.data_blocks(),
        "{ctx}: used + on_disk_free must equal data_blocks"
    );
}

fn assert_pool_allocator_consistent(pool: &Pool, layout: PoolLayout, ctx: &str) {
    let alloc = pool.allocator();
    assert_eq!(
        alloc.allocatable_blocks(),
        alloc.on_disk_free_blocks(),
        "{ctx}: reopened pool must have allocatable == on_disk_free"
    );
    assert_eq!(
        pool.used_blocks() + alloc.on_disk_free_blocks(),
        layout.data_blocks(),
        "{ctx}: used + on_disk_free must equal data_blocks"
    );
}

fn assert_post_recovery_write_sync_healthy(
    image: Vec<u8>,
    layout: PoolLayout,
    try_lz4: bool,
    session_key: [u8; LOG_KEY_LEN],
    expected_base: &CanonicalTree,
    tag: u64,
    ctx: &str,
) {
    let mut fs = SnapFs::open_with_session_key(
        SimBlockDev::open_from_image(image).unwrap(),
        layout,
        None,
        session_key,
        32,
        try_lz4,
        800_000 + tag,
    )
    .unwrap_or_else(|e| panic!("{ctx}: open_with_session_key failed: {e:?}"))
    .expect("valid uberblock on post-recovery mount");
    // Known `FS19` follow-up (tracked in `docs/skyuos-m1-notes.md` `## FS30` / `## FS19`):
    // `IntentLogWriter::rotate_and_commit_log_key` commits a forced TXG without
    // draining the caller's old `alloc_tree` block (`res.freed`, 1 block), so
    // in-memory `allocatable + 1 == on_disk_free` until reopen.
    let alloc = fs.pool().allocator();
    assert!(
        alloc.allocatable_blocks() == alloc.on_disk_free_blocks()
            || alloc.allocatable_blocks() + 1 == alloc.on_disk_free_blocks(),
        "{ctx} (mount): unexpected allocatable ({}) vs on_disk_free ({})",
        alloc.allocatable_blocks(),
        alloc.on_disk_free_blocks()
    );
    assert_eq!(
        fs.pool().used_blocks() + alloc.on_disk_free_blocks(),
        layout.data_blocks(),
        "{ctx} (mount): used + on_disk_free must equal data_blocks"
    );
    assert_eq!(
        read_snapfs_tree(&mut fs),
        *expected_base,
        "{ctx}: tree changed after rotate_log_key"
    );

    let root = fs.root();
    let probe_name = b"__fs31_health__";
    let meta = CreateAttrs::new(0o100_644, 0, 0, 800_010 + tag);
    let h = fs.create(root, probe_name, meta).expect("health create");
    let data1 = format!("fs31-health-fsync-{tag}").into_bytes();
    fs.write(h, 0, &data1, 800_011 + tag).expect("health write");
    fs.fsync(h, 800_012 + tag).expect("health fsync");

    let (_pool, mut dev1) = fs.into_parts();
    dev1.crash_power_loss();
    let mut fs2 = SnapFs::open(dev1, layout, None, 32, try_lz4)
        .expect("reopen after health fsync")
        .expect("valid uberblock");
    assert_allocator_consistent(&fs2, layout, &format!("{ctx} (post-fsync)"));
    let mut got = vec![0u8; data1.len()];
    assert_eq!(fs2.read(h, 0, &mut got).expect("health read"), data1.len());
    assert_eq!(got, data1, "{ctx}: post-recovery fsync lost bytes");

    let data2 = format!("fs31-health-sync-{tag}").into_bytes();
    fs2.write(h, 0, &data2, 800_020 + tag)
        .expect("health write 2");
    fs2.sync(800_021 + tag).expect("health sync");
    let (_pool2, mut dev2) = fs2.into_parts();
    dev2.crash_power_loss();
    let mut fs3 = SnapFs::open(dev2, layout, None, 32, try_lz4)
        .expect("reopen after health sync")
        .expect("valid uberblock");
    assert_allocator_consistent(&fs3, layout, &format!("{ctx} (post-sync)"));
    let mut got2 = vec![0u8; data2.len()];
    assert_eq!(
        fs3.read(h, 0, &mut got2).expect("health read 2"),
        data2.len()
    );
    assert_eq!(got2, data2, "{ctx}: post-recovery sync lost bytes");
}

#[derive(Clone, Debug)]
struct BarrierSpan {
    label: &'static str,
    is_txg_commit: bool,
    start_idx: usize,
    end_idx: usize,
    pre_tree: CanonicalTree,
    post_tree: CanonicalTree,
    allowed_mid_trees: Vec<CanonicalTree>,
}

fn verify_barrier_spans(
    dev: &SimBlockDev,
    layout: PoolLayout,
    spans: &[BarrierSpan],
    try_lz4: bool,
    rng_seed: u64,
    probe_every_flush: bool,
) -> (usize, usize, usize) {
    let total_points = dev.recorder().len();
    assert!(total_points > 0, "expected recorded write/flush boundaries");
    assert_eq!(spans.first().unwrap().start_idx, 0);
    for pair in spans.windows(2) {
        assert_eq!(
            pair[0].end_idx, pair[1].start_idx,
            "gap between {} and {}",
            pair[0].label, pair[1].label
        );
        assert_eq!(
            pair[0].post_tree, pair[1].pre_tree,
            "cross-span discontinuity between {} and {}",
            pair[0].label, pair[1].label
        );
    }
    assert_eq!(spans.last().unwrap().end_idx, total_points);

    let mut drop_count = 0usize;
    let mut keep_count = 0usize;
    let mut subset_count = 0usize;

    for span in spans {
        let flushes_in_span: Vec<usize> = (span.start_idx..span.end_idx)
            .filter(|&i| matches!(dev.recorder().point(i).unwrap().kind, OpKind::Flush))
            .collect();
        // On TXG commit spans (tree -> FLUSH #1 -> UB -> FLUSH #2 [-> zero_free_ring -> FLUSH #3]),
        // the new state MUST be durable strictly from barrier #2 onward (not merely the last flush).
        let durable_flush_idx = if span.is_txg_commit && flushes_in_span.len() >= 2 {
            // `rotate_log_key` issues a `zero_free_ring` flush BEFORE the TXG commit's 2 flushes;
            // `LogRingFull` issues `zero_free_ring` AFTER the TXG commit's 2 flushes.
            if span.label == "epoch_key_rotation" && flushes_in_span.len() >= 3 {
                Some(flushes_in_span[flushes_in_span.len() - 1])
            } else {
                Some(flushes_in_span[1])
            }
        } else {
            flushes_in_span.last().copied()
        };

        for idx in span.start_idx..span.end_idx {
            let point = dev.recorder().point(idx).unwrap();
            let after_final_flush = durable_flush_idx.is_some_and(|f| idx >= f);

            // DropAll: immediate power loss drops all unflushed volatile writes.
            let drop_img = dev
                .image_at_crash_point(idx, SubsetPolicy::DropAll)
                .unwrap();
            let mut drop_fs = SnapFs::open(
                SimBlockDev::open_from_image(drop_img.clone()).unwrap(),
                layout,
                None,
                32,
                try_lz4,
            )
            .unwrap_or_else(|e| panic!("DropAll open failed at idx={idx} ({}): {e:?}", span.label))
            .expect("valid uberblock on DropAll");
            assert_allocator_consistent(
                &drop_fs,
                layout,
                &format!("DropAll idx={idx} {}", span.label),
            );
            let drop_tree = read_snapfs_tree(&mut drop_fs);
            if after_final_flush {
                assert_eq!(
                    drop_tree, span.post_tree,
                    "DropAll lost acknowledged barrier at idx={idx} ({})",
                    span.label
                );
            } else {
                assert!(
                    drop_tree == span.pre_tree || drop_tree == span.post_tree,
                    "DropAll tore state at idx={idx} ({:?}, {})\ndrop_tree={drop_tree:?}\npre_tree={:?}\npost_tree={:?}",
                    point.kind,
                    span.label,
                    span.pre_tree,
                    span.post_tree,
                );
            }
            drop_count += 1;

            // KeepAll: all volatile writes landed before power loss.
            let keep_img = dev
                .image_at_crash_point(idx, SubsetPolicy::KeepAll)
                .unwrap();
            let mut keep_fs = SnapFs::open(
                SimBlockDev::open_from_image(keep_img.clone()).unwrap(),
                layout,
                None,
                32,
                try_lz4,
            )
            .unwrap_or_else(|e| panic!("KeepAll open failed at idx={idx} ({}): {e:?}", span.label))
            .expect("valid uberblock on KeepAll");
            assert_allocator_consistent(
                &keep_fs,
                layout,
                &format!("KeepAll idx={idx} {}", span.label),
            );
            let keep_tree = read_snapfs_tree(&mut keep_fs);
            if after_final_flush {
                assert_eq!(
                    keep_tree, span.post_tree,
                    "KeepAll diverged after final flush at idx={idx} ({})",
                    span.label
                );
            } else if span.is_txg_commit {
                assert!(
                    keep_tree == span.pre_tree || keep_tree == span.post_tree,
                    "KeepAll tore TXG commit at idx={idx} ({:?}, {})",
                    point.kind,
                    span.label
                );
            } else {
                let valid = keep_tree == span.pre_tree
                    || keep_tree == span.post_tree
                    || span.allowed_mid_trees.contains(&keep_tree);
                assert!(
                    valid,
                    "KeepAll produced non-prefix state at idx={idx} ({:?}, {})\nkeep_tree={keep_tree:?}\npre_tree={:?}\npost_tree={:?}\nallowed_mid={:?}",
                    point.kind,
                    span.label,
                    span.pre_tree,
                    span.post_tree,
                    span.allowed_mid_trees,
                );
            }
            keep_count += 1;

            // RandomSubset: seeded subset and reordering of volatile writes.
            let sub_seed = rng_seed ^ ((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let sub_img = dev
                .image_at_crash_point(idx, SubsetPolicy::RandomSubset { seed: sub_seed })
                .unwrap();
            let mut sub_fs = SnapFs::open(
                SimBlockDev::open_from_image(sub_img).unwrap(),
                layout,
                None,
                32,
                try_lz4,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "RandomSubset({sub_seed:#x}) open failed at idx={idx} ({}): {e:?}",
                    span.label
                )
            })
            .expect("valid uberblock on RandomSubset");
            assert_allocator_consistent(
                &sub_fs,
                layout,
                &format!("RandomSubset idx={idx} {}", span.label),
            );
            let sub_tree = read_snapfs_tree(&mut sub_fs);
            if after_final_flush {
                assert_eq!(
                    sub_tree, span.post_tree,
                    "RandomSubset lost acknowledged barrier at idx={idx} ({})",
                    span.label
                );
            } else if span.is_txg_commit {
                assert!(
                    sub_tree == span.pre_tree || sub_tree == span.post_tree,
                    "RandomSubset tore TXG commit at idx={idx} ({:?}, {})",
                    point.kind,
                    span.label
                );
            } else {
                let valid = sub_tree == span.pre_tree
                    || sub_tree == span.post_tree
                    || span.allowed_mid_trees.contains(&sub_tree);
                assert!(
                    valid,
                    "RandomSubset produced invalid state at idx={idx} ({:?}, {})",
                    point.kind, span.label
                );
            }
            subset_count += 1;

            if probe_every_flush && matches!(point.kind, OpKind::Flush) {
                assert_post_recovery_write_sync_healthy(
                    drop_img,
                    layout,
                    try_lz4,
                    make_key(900, idx as u64),
                    &drop_tree,
                    idx as u64,
                    &format!("DropAll health idx={idx} {}", span.label),
                );
            }
        }
    }

    (drop_count, keep_count, subset_count)
}

fn write_raw_ring_bytes(img: &mut [u8], layout: PoolLayout, ring_off: u64, bytes: &[u8]) {
    assert_eq!(bytes.len() % BLOCK_SIZE, 0);
    let count = bytes.len() / BLOCK_SIZE;
    for i in 0..count {
        let slot = (ring_off + i as u64) % layout.log_blocks();
        let abs = (layout.log_start().get() + slot) as usize;
        let dst = abs * BLOCK_SIZE..(abs + 1) * BLOCK_SIZE;
        let src = i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE;
        img[dst].copy_from_slice(&bytes[src]);
    }
}

fn read_raw_ring_block(img: &[u8], layout: PoolLayout, ring_off: u64) -> [u8; BLOCK_SIZE] {
    let slot = ring_off % layout.log_blocks();
    let abs = (layout.log_start().get() + slot) as usize;
    let mut out = [0u8; BLOCK_SIZE];
    out.copy_from_slice(&img[abs * BLOCK_SIZE..(abs + 1) * BLOCK_SIZE]);
    out
}

fn zero_raw_ring_block(img: &mut [u8], layout: PoolLayout, ring_off: u64) {
    let slot = ring_off % layout.log_blocks();
    let abs = (layout.log_start().get() + slot) as usize;
    img[abs * BLOCK_SIZE..(abs + 1) * BLOCK_SIZE].fill(0);
}

fn xor_raw_ring_byte(img: &mut [u8], layout: PoolLayout, ring_off: u64, byte_off: usize, mask: u8) {
    let slot = ring_off % layout.log_blocks();
    let abs = (layout.log_start().get() + slot) as usize;
    img[abs * BLOCK_SIZE + byte_off] ^= mask;
}

fn write_raw_block(img: &mut [u8], block: BlockId, data: &[u8; BLOCK_SIZE]) {
    let abs = block.get() as usize;
    img[abs * BLOCK_SIZE..(abs + 1) * BLOCK_SIZE].copy_from_slice(data);
}

fn read_raw_block(img: &[u8], block: BlockId) -> [u8; BLOCK_SIZE] {
    let abs = block.get() as usize;
    let mut out = [0u8; BLOCK_SIZE];
    out.copy_from_slice(&img[abs * BLOCK_SIZE..(abs + 1) * BLOCK_SIZE]);
    out
}

#[allow(clippy::too_many_arguments)]
fn record_write_op_bytes(
    key: &[u8; LOG_KEY_LEN],
    seq: u64,
    txg: Txg,
    start_block: u64,
    handle: ObjHandle,
    offset: u64,
    data: &[u8],
    now_ns: u64,
) -> Vec<u8> {
    let payload = encode_intent_op(&IntentOp::Write {
        handle,
        offset,
        data: data.to_vec(),
        now_ns,
    })
    .expect("encode IntentOp::Write");
    encode_log_record(
        key,
        seq,
        txg,
        start_block,
        LogRecordKind::Write,
        0,
        &payload,
    )
    .expect("encode log record")
}

// ---------------------------------------------------------------------------
// Sequence 1: Intent-log wrap on a tiny ring (MIN_LOG_BLOCKS = 4)
// ---------------------------------------------------------------------------

#[test]
fn seq1_tiny_ring_min_size_multi_wrap_and_epoch_boundaries() {
    // Smallest valid intent-log ring supported by snapfs-core (4 blocks = 16 KiB,
    // half-ring record limit = 8 KiB).
    assert_eq!(MIN_LOG_BLOCKS, 4);
    assert!(PoolLayout::new(160, MIN_LOG_BLOCKS - 1).is_err());
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).expect("MIN_LOG_BLOCKS layout must be valid");
    let try_lz4 = false;
    let mut clock = 10_000u64;
    let mut epoch = 1u64;
    let mut rng = SeededRng::new(0xF531_0001);

    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs =
        SnapFs::format(dev, layout, make_key(epoch, 0x31), 32, clock, try_lz4).expect("format");
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);

    fs.io_mut().clear_recorder();
    fs.io_mut().set_recording(true);

    let mut spans: Vec<BarrierSpan> = Vec::new();
    let mut saw_epoch_rotation = false;
    let mut wrap_count = 0usize;

    // Create initial directory + two files in the first fsync group (pre-wrap).
    let sub: ObjHandle;
    let f1: ObjHandle;
    let f2: ObjHandle;
    {
        let pre_tree = oracle.durable.canonical_view();
        let start_idx = fs.io().recorder().len();
        let mut mid = Vec::new();

        clock += 10;
        let d_meta = CreateAttrs::new(0o040_755, 0, 0, clock);
        sub = fs.mkdir(root, b"wrapdir", d_meta).unwrap();
        oracle
            .live
            .create_entry(root, b"wrapdir", ObjectType::Directory, d_meta, sub);
        mid.push(oracle.live.canonical_view());

        clock += 10;
        let f_meta = CreateAttrs::new(0o100_644, 1000, 1000, clock);
        f1 = fs.create(sub, b"alpha", f_meta).unwrap();
        oracle
            .live
            .create_entry(sub, b"alpha", ObjectType::FileData, f_meta, f1);
        mid.push(oracle.live.canonical_view());

        clock += 10;
        f2 = fs.create(sub, b"beta", f_meta).unwrap();
        oracle
            .live
            .create_entry(sub, b"beta", ObjectType::FileData, f_meta, f2);
        mid.push(oracle.live.canonical_view());

        clock += 10;
        let res = fs.fsync(f1, clock).unwrap();
        assert!(
            !res.wrote_uberblock,
            "initial 3-entry group fits in 4-block ring"
        );
        let summary = fs.last_fsync_summary().unwrap().clone();
        assert_eq!(summary.start_block, 0);
        assert_eq!(summary.total_blocks, 3);
        assert!(!summary.wrapped);
        assert_eq!(fs.log_writer().write_head_block(), 3);
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "pre_wrap_create_group",
            is_txg_commit: false,
            start_idx,
            end_idx: fs.io().recorder().len(),
            pre_tree,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: mid,
        });
    }

    // Exact wrap slot boundary: write 1 block landing at slot 3 -> next head wraps to 0!
    {
        let pre_tree = oracle.durable.canonical_view();
        let start_idx = fs.io().recorder().len();
        let mut mid = Vec::new();
        clock += 10;
        let payload = make_payload(&mut rng, 1200);
        fs.write(f1, 0, &payload, clock).unwrap();
        oracle.live.write(f1, 0, &payload, clock);
        mid.push(oracle.live.canonical_view());

        clock += 10;
        let res = fs.fsync(f1, clock).unwrap();
        assert!(
            !res.wrote_uberblock,
            "slot 3 write should fit as the 4th block"
        );
        let summary = fs.last_fsync_summary().unwrap().clone();
        assert_eq!(summary.start_block, 3);
        assert_eq!(summary.total_blocks, 1);
        assert_eq!(fs.log_writer().write_head_block(), 0);
        assert_eq!(fs.log_writer().used_blocks(), MIN_LOG_BLOCKS);
        wrap_count += 1;
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "exact_wrap_slot_to_zero",
            is_txg_commit: false,
            start_idx,
            end_idx: fs.io().recorder().len(),
            pre_tree,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: mid,
        });
    }

    // Ring is now completely full (4/4 blocks): next fsync forces a TXG commit + ring zero.
    {
        let pre_tree = oracle.durable.canonical_view();
        let start_idx = fs.io().recorder().len();
        clock += 10;
        let payload = make_payload(&mut rng, 900);
        fs.write(f2, 0, &payload, clock).unwrap();
        oracle.live.write(f2, 0, &payload, clock);

        clock += 10;
        let res = fs.fsync(f2, clock).unwrap();
        assert!(
            res.wrote_uberblock,
            "full 4-block ring must force TXG commit"
        );
        assert_eq!(fs.log_writer().used_blocks(), 0);
        assert_eq!(fs.log_writer().write_head_block(), 0);
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "ring_full_forced_txg_commit",
            is_txg_commit: true,
            start_idx,
            end_idx: fs.io().recorder().len(),
            pre_tree,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: Vec::new(),
        });
    }

    // Drive multiple additional wraps, TXG commits, and a session key (epoch) rollover
    // so both ring slot indices (mod 4) and log epochs wrap repeatedly.
    // Explicitly verify Truncate, SetAttr, Rename, and Unlink all land on logging
    // fsyncs (`!wrote_uberblock`) so intent-log replay exercises every op kind.
    let mut prev_head = fs.log_writer().write_head_block();
    let mut saw_logged_truncate = false;
    let mut saw_logged_setattr = false;
    let mut saw_logged_rename = false;
    let mut saw_logged_unlink = false;
    for iter in 0..10 {
        let pre_tree = oracle.durable.canonical_view();
        let start_idx = fs.io().recorder().len();
        let mut mid = Vec::new();

        clock += 10;
        let write_len = if matches!(iter, 0 | 3 | 8) {
            BLOCK_SIZE + 200
        } else {
            700
        };
        let p = make_payload(&mut rng, write_len);
        fs.write(f1, (iter as u64 % 3) * 256, &p, clock).unwrap();
        oracle.live.write(f1, (iter as u64 % 3) * 256, &p, clock);
        mid.push(oracle.live.canonical_view());

        if iter == 4 {
            // After iter 3's LogRingFull reset (used=0, head=0), write(1)+truncate(1)+setattr(1) = 3 blocks.
            clock += 10;
            fs.truncate(f2, 321, clock).unwrap();
            oracle.live.truncate(f2, 321, clock);
            mid.push(oracle.live.canonical_view());

            clock += 10;
            let attr = SetAttr {
                mode: Some(0o100_600),
                mtime_ns: Some(clock),
                ctime_ns: Some(clock),
                ..SetAttr::default()
            };
            fs.setattr(f1, attr).unwrap();
            oracle.live.setattr(f1, attr);
            mid.push(oracle.live.canonical_view());
        } else if iter == 6 {
            // After iter 5's key rotation (used=0, head=0), write(1)+rename(1) = 2 blocks.
            clock += 10;
            fs.rename(sub, b"beta", root, b"beta_moved", clock).unwrap();
            oracle.live.rename(sub, b"beta", root, b"beta_moved", clock);
            mid.push(oracle.live.canonical_view());
        } else if iter == 7 {
            // used=2 -> write(1)+unlink(1) = 2 blocks, landing cleanly at exact wrap head=0!
            clock += 10;
            fs.unlink(root, b"beta_moved", clock).unwrap();
            oracle.live.unlink(root, b"beta_moved", clock);
            mid.push(oracle.live.canonical_view());
        }

        clock += 10;
        let res = if iter == 5 {
            // Rotate session log_key mid-sequence (epoch rollover).
            epoch += 1;
            saw_epoch_rotation = true;
            let ub = fs.rotate_log_key(make_key(epoch, 0x31), clock).unwrap();
            oracle.commit_durable();
            spans.push(BarrierSpan {
                label: "epoch_key_rotation",
                is_txg_commit: true,
                start_idx,
                end_idx: fs.io().recorder().len(),
                pre_tree,
                post_tree: oracle.durable.canonical_view(),
                allowed_mid_trees: Vec::new(),
            });
            assert_eq!(fs.pool().committed_txg(), ub.txg);
            prev_head = fs.log_writer().write_head_block();
            continue;
        } else if iter == 9 {
            fs.sync(clock).unwrap()
        } else {
            fs.fsync(f1, clock).unwrap()
        };
        if iter == 4 {
            assert!(
                !res.wrote_uberblock,
                "Truncate/SetAttr must log via intent log"
            );
            saw_logged_truncate = true;
            saw_logged_setattr = true;
        } else if iter == 6 {
            assert!(!res.wrote_uberblock, "Rename must log via intent log");
            saw_logged_rename = true;
        } else if iter == 7 {
            assert!(!res.wrote_uberblock, "Unlink must log via intent log");
            saw_logged_unlink = true;
        }
        let cur_head = fs.log_writer().write_head_block();
        if cur_head < prev_head || (cur_head == 0 && prev_head > 0) {
            wrap_count += 1;
        }
        prev_head = cur_head;
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: if res.wrote_uberblock {
                "post_wrap_txg_commit"
            } else {
                "post_wrap_fsync"
            },
            is_txg_commit: res.wrote_uberblock,
            start_idx,
            end_idx: fs.io().recorder().len(),
            pre_tree,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: if res.wrote_uberblock { Vec::new() } else { mid },
        });
    }

    assert!(saw_epoch_rotation);
    assert!(saw_logged_truncate && saw_logged_setattr && saw_logged_rename && saw_logged_unlink);
    assert!(
        wrap_count >= 2,
        "expected multiple ring wraps, saw {wrap_count}"
    );

    let (drops, keeps, subsets) =
        verify_barrier_spans(fs.io(), layout, &spans, try_lz4, 0xF531_CAFE, true);
    assert!(drops > 20 && keeps == drops && subsets == drops);

    // Final crash + reopen + health check.
    let (_pool, mut final_io) = fs.into_parts();
    final_io.crash_power_loss();
    let final_img = final_io.durable_bytes().to_vec();
    let mut reopened = SnapFs::open(final_io, layout, None, 32, try_lz4)
        .unwrap()
        .unwrap();
    assert_eq!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog)
    );
    assert_eq!(
        read_snapfs_tree(&mut reopened),
        oracle.durable.canonical_view()
    );
    assert_allocator_consistent(&reopened, layout, "seq1 final reopen");
    assert_post_recovery_write_sync_healthy(
        final_img,
        layout,
        try_lz4,
        make_key(epoch + 1, 0x31),
        &oracle.durable.canonical_view(),
        100,
        "seq1 final health",
    );
}

#[test]
fn seq1_partial_checkpoint_wrap_without_zeroing_and_uberblock_ring_wrap() {
    // Exercise actual ring-slot wrap across [3 -> 0] on MIN_LOG_BLOCKS = 4 WITHOUT
    // calling zero_free_ring, leaving stale pre-wrap record seq=1 in slot 1.
    // Replay must recover strictly [2, 3, 4] and stop before stale seq=1.
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).unwrap();
    let key1 = make_key(1, 0x1111);
    let key2 = make_key(2, 0x2222);

    let mut io = SimBlockDev::new(layout.total_blocks()).with_recording(true);
    let mut pool = Pool::new_empty(layout, [0u8; LOG_KEY_LEN], 32).unwrap();
    let mut writer = IntentLogWriter::new(layout, 0, 0).unwrap();
    let _ub1 = writer
        .rotate_and_commit_log_key(&mut pool, &mut io, key1, 100, false)
        .unwrap();

    // Fill slots 0, 1, 2 (seq 0, 1, 2).
    let txg2 = pool.curr_txg();
    let AppendOutcome::Appended(g0) = writer
        .append_group(
            &mut pool,
            &mut io,
            txg2,
            &[
                LogAppendEntry::new(LogRecordKind::Write, b"stale-0"),
                LogAppendEntry::new(LogRecordKind::Write, b"stale-1"),
                LogAppendEntry::new(LogRecordKind::Write, b"live-2"),
            ],
        )
        .unwrap()
    else {
        panic!("expected Appended");
    };
    assert!(!g0.wrapped);
    assert_eq!(writer.write_head_block(), 3);

    // Partial checkpoint moving watermark to (seq=2, head=2) WITHOUT zeroing slots 0..2.
    pool.set_log_state(2, 2).unwrap();
    let ckpt = pool.commit_txg(&mut io, 200, false, true).unwrap();
    let ub_ckpt = ckpt.uberblock.unwrap();
    writer.confirm_checkpoint(&ub_ckpt).unwrap();
    assert_eq!(writer.watermark_seq(), 2);
    assert_eq!(writer.watermark_head_block(), 2);
    assert_eq!(writer.used_blocks(), 1);

    // Append wrapping group [seq=3 at slot 3, seq=4 at slot 0] — overwrites stale-0,
    // leaving stale-1 untouched in slot 1!
    let txg3 = pool.curr_txg();
    let wrap_start = io.recorder().len();
    let AppendOutcome::Appended(g1) = writer
        .append_group(
            &mut pool,
            &mut io,
            txg3,
            &[
                LogAppendEntry::new(LogRecordKind::Write, b"live-3-tail"),
                LogAppendEntry::new(LogRecordKind::Write, b"live-4-head"),
            ],
        )
        .unwrap()
    else {
        panic!("expected Appended");
    };
    assert!(g1.wrapped, "group must wrap from slot 3 into slot 0");
    assert_eq!(g1.records[0].start_block, 3);
    assert_eq!(g1.records[1].start_block, 0);
    assert_eq!(writer.write_head_block(), 1);
    assert_eq!(writer.used_blocks(), 3);
    let wrap_end = io.recorder().len();

    // Exhaustively enumerate all 4 subsets ({}, {0}, {1}, {0,1}) and both orders
    // ([0,1], [1,0]) for the 2-write wrapping group append using deterministic seeds
    // matching `SimBlockDev`'s `SplitMix64` subset sampler.
    let mut wrap_policies = vec![SubsetPolicy::DropAll, SubsetPolicy::KeepAll];
    let mut seen_orders: Vec<Vec<usize>> = Vec::new();
    for candidate in 0u64..1024 {
        let mut r = SeededRng::new(candidate);
        let mut kept: Vec<usize> = (0..2).filter(|_| r.next_bool()).collect();
        r.shuffle(&mut kept);
        if !seen_orders.contains(&kept) {
            seen_orders.push(kept);
            wrap_policies.push(SubsetPolicy::RandomSubset { seed: candidate });
            if seen_orders.len() == 5 {
                break;
            }
        }
    }
    assert_eq!(
        seen_orders.len(),
        5,
        "must cover {{}}, {{0}}, {{1}}, [0,1], [1,0]"
    );

    // Crash at every boundary of the wrapping group append (tail write, head write, flush).
    for idx in wrap_start..wrap_end {
        for &policy in &wrap_policies {
            let img = io.image_at_crash_point(idx, policy).unwrap();
            let mut rdev = SimBlockDev::open_from_image(img).unwrap();
            let res = replay_intent_log(&mut rdev, &layout, &ub_ckpt).unwrap();
            let seqs: Vec<u64> = res.records.iter().map(|r| r.seq).collect();
            let valid_prefix = seqs == vec![2] || seqs == vec![2, 3] || seqs == vec![2, 3, 4];
            assert!(
                valid_prefix,
                "idx={idx} {policy:?}: unexpected replayed seqs {seqs:?}"
            );
            // Stale pre-wrap seq 0 or 1 must NEVER be replayed!
            assert!(!seqs.contains(&0) && !seqs.contains(&1));
            if seqs == vec![2, 3, 4] {
                assert_eq!(
                    res.stop_reason,
                    ReplayStopReason::SeqGap {
                        block: 1,
                        expected: 5,
                        found: 1,
                    }
                );
            }
            if matches!(io.recorder().point(idx).unwrap().kind, OpKind::Flush) {
                assert_eq!(seqs, vec![2, 3, 4], "flush lost wrapped group record");
            }
        }
    }

    // Wrap the 32-slot uberblock ring (> 32 TXGs) alongside MIN_LOG_BLOCKS = 4 wraps and
    // an epoch key rotation, verifying full-ring exhaustion and stale-key rejection.
    let mut txg_seen = ub_ckpt.txg.get();
    // Advance full checkpoint to (seq=5, head=1) and rotate to key2 (epoch 2).
    pool.set_log_state(5, 1).unwrap();
    let ckpt2 = pool.commit_txg(&mut io, 300, false, true).unwrap();
    writer
        .confirm_checkpoint(ckpt2.uberblock.as_ref().unwrap())
        .unwrap();
    let mut last_ub = writer
        .rotate_and_commit_log_key(&mut pool, &mut io, key2, 310, false)
        .unwrap();

    // Run 36 TXGs (wrapping the 32-slot uberblock ring completely past TXG 32) while
    // also filling all 4 ring blocks cleanly and checking RingExhausted.
    for round in 0..36u64 {
        let cur_txg = pool.curr_txg();
        let entry = LogAppendEntry::new(LogRecordKind::Write, b"ring-wrap-op");
        let _ = writer
            .append_group(&mut pool, &mut io, cur_txg, &[entry])
            .unwrap();
        writer.prepare_checkpoint(&mut pool).unwrap();
        let c = pool.commit_txg(&mut io, 400 + round, false, true).unwrap();
        last_ub = c.uberblock.unwrap();
        writer.confirm_checkpoint(&last_ub).unwrap();
        assert!(last_ub.txg.get() > txg_seen);
        txg_seen = last_ub.txg.get();
    }
    assert!(
        last_ub.txg.get() > UBERBLOCK_RING_SLOTS + 4,
        "expected full uberblock ring wrap, got txg={}",
        last_ub.txg.get()
    );

    // Fill all 4 blocks starting at last_ub.log_head_block and verify RingExhausted.
    let fill_txg = pool.curr_txg();
    let mut fill_entries = Vec::new();
    for _ in 0..MIN_LOG_BLOCKS {
        fill_entries.push(LogAppendEntry::new(LogRecordKind::Write, b"full"));
    }
    let AppendOutcome::Appended(full_g) = writer
        .append_group(&mut pool, &mut io, fill_txg, &fill_entries)
        .unwrap()
    else {
        panic!("expected Appended filling all 4 slots");
    };
    assert_eq!(full_g.total_blocks, MIN_LOG_BLOCKS);
    assert_eq!(writer.free_blocks(), 0);

    io.crash_power_loss();
    let replay_full = replay_intent_log(&mut io, &layout, &last_ub).unwrap();
    assert_eq!(replay_full.stop_reason, ReplayStopReason::RingExhausted);
    assert_eq!(replay_full.len() as u64, MIN_LOG_BLOCKS);
    assert_eq!(replay_full.replayed_blocks, MIN_LOG_BLOCKS);
    assert_eq!(replay_full.head_block, last_ub.log_head_block);
    // Reopen pool cleanly: on-disk free equals allocatable, with zero leaked blocks.
    let reopened_pool = Pool::open(&mut io, layout, None, 32).unwrap().unwrap();
    assert_pool_allocator_consistent(&reopened_pool, layout, "seq1 uberblock+ring wrap");
    assert_eq!(
        reopened_pool.allocator().on_disk_free_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
}

#[test]
fn seq1_crash_after_ring_full_ub_commit_before_zero_free_ring() {
    // §6.4 edge case: when LogRingFull forces checkpoint_and_sync(now_ns, true),
    // the uberblock advances BEFORE zero_free_ring() runs. Crash right between
    // the uberblock commit's barrier #2 flush and zero_free_ring's flush, and
    // verify zero stale pre-wrap records are replayed.
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).unwrap();
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(7, 0x77), 32, 1000, false).unwrap();
    let root = fs.root();
    let f = fs
        .create(root, b"logfill", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();

    // Fill slots 0..4 (create + 3 separate 1-block fsync writes).
    fs.fsync(f, 1002).unwrap();
    for i in 0..3u64 {
        fs.write(f, 0, format!("gen-{i}").as_bytes(), 1010 + i)
            .unwrap();
        fs.fsync(f, 1020 + i).unwrap();
    }
    assert_eq!(fs.log_writer().used_blocks(), MIN_LOG_BLOCKS);

    // Record the LogRingFull forced checkpoint + zero_free_ring sequence.
    fs.io_mut().clear_recorder();
    fs.io_mut().set_recording(true);
    let final_data = b"gen-after-full-ring";
    fs.write(f, 0, final_data, 1050).unwrap();
    let res = fs.fsync(f, 1051).unwrap();
    assert!(res.wrote_uberblock);

    let expected_tree = read_snapfs_tree(&mut fs);
    let (_pool, dev) = fs.into_parts();
    let total = dev.recorder().len();
    assert!(total >= 4);

    // Check every single boundary across TXG commit AND zero_free_ring!
    for idx in 0..total {
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 0xABCD ^ idx as u64,
            },
        ] {
            let img = dev.image_at_crash_point(idx, policy).unwrap();
            let mut reopened = SnapFs::open(
                SimBlockDev::open_from_image(img.clone()).unwrap(),
                layout,
                None,
                32,
                false,
            )
            .unwrap()
            .unwrap();
            assert_allocator_consistent(
                &reopened,
                layout,
                &format!("ring_full_zero idx={idx} {policy:?}"),
            );
            let got_tree = read_snapfs_tree(&mut reopened);
            let mut buf = vec![0u8; 32];
            let n = reopened.read(f, 0, &mut buf).unwrap();
            let content = &buf[..n];
            // Must be either strictly prior acknowledged gen-2 or new final_data.
            // Never stale gen-0 or gen-1!
            assert!(
                content == b"gen-2" || content == final_data,
                "idx={idx} {policy:?}: stale pre-wrap content replayed: {:?}",
                String::from_utf8_lossy(content)
            );
            if content == final_data {
                assert_eq!(got_tree, expected_tree);
            }
        }
    }
    // Verify post-recovery write+sync health right after the exact boundary where
    // the new uberblock is durable but the ring has not yet been zeroed (last flush - 1).
    let flush_indices: Vec<usize> = (0..total)
        .filter(|&i| matches!(dev.recorder().point(i).unwrap().kind, OpKind::Flush))
        .collect();
    assert!(
        flush_indices.len() >= 3,
        "expected >= 3 flushes (tree, ub, zero_free_ring), got {}",
        flush_indices.len()
    );
    let post_ub_pre_zero_idx = flush_indices[1];
    let img = dev
        .image_at_crash_point(post_ub_pre_zero_idx, SubsetPolicy::DropAll)
        .unwrap();
    let mut reopened = SnapFs::open(
        SimBlockDev::open_from_image(img.clone()).unwrap(),
        layout,
        None,
        32,
        false,
    )
    .unwrap()
    .unwrap();
    // Stale record seq=0 sits at head=0 under the same log_key -> replay stops cleanly
    // with SeqGap (0 stale records applied!).
    assert!(matches!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::SeqGap {
            block: 0,
            expected: 4,
            found: 0,
        })
    ));
    assert_eq!(read_snapfs_tree(&mut reopened), expected_tree);
    assert_post_recovery_write_sync_healthy(
        img,
        layout,
        false,
        make_key(8, 0x77),
        &expected_tree,
        101,
        "post_ub_pre_zero health",
    );
}

#[test]
fn seq1_create_after_free_in_intent_log_preserves_handles_across_crashes() {
    // Regression for #105 / M15:
    // create a, b, c -> unlink a -> sync -> unlink c -> create d -> write d -> fsync(d)
    // with crash replay at every recorded write and flush boundary. Because `CanonicalNode`
    // carries `handle: ObjHandle`, ignoring `expected_handle` during `Create` replay
    // fails loudly against the oracle tree.
    let layout = PoolLayout::new(160, 8).unwrap();
    let mut clock = 30_000u64;
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(15, 0x105), 32, clock, false).unwrap();
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);

    let meta = CreateAttrs::new(0o100_644, 0, 0, clock + 1);
    let a = fs.create(root, b"a", meta).unwrap();
    oracle
        .live
        .create_entry(root, b"a", ObjectType::FileData, meta, a);
    let b = fs.create(root, b"b", meta).unwrap();
    oracle
        .live
        .create_entry(root, b"b", ObjectType::FileData, meta, b);
    let c = fs.create(root, b"c", meta).unwrap();
    oracle
        .live
        .create_entry(root, b"c", ObjectType::FileData, meta, c);
    fs.write(b, 0, b"payload-b", clock + 2).unwrap();
    oracle.live.write(b, 0, b"payload-b", clock + 2);
    fs.unlink(root, b"a", clock + 3).unwrap();
    oracle.live.unlink(root, b"a", clock + 3);
    fs.sync(clock + 4).unwrap();
    oracle.commit_durable();

    fs.io_mut().clear_recorder();
    fs.io_mut().set_recording(true);
    let pre_tree = oracle.durable.canonical_view();
    let mut mid = Vec::new();

    clock += 10;
    fs.unlink(root, b"c", clock).unwrap();
    oracle.live.unlink(root, b"c", clock);
    mid.push(oracle.live.canonical_view());

    clock += 10;
    let d_meta = CreateAttrs::new(0o100_644, 0, 0, clock);
    let d = fs.create(root, b"d", d_meta).unwrap();
    assert_eq!(d.id, a.id, "d must reuse freed slot from a");
    assert_ne!(d.generation, a.generation, "d must bump generation");
    assert_ne!(d.id, c.id, "slot c was freed in the same open TXG after a");
    oracle
        .live
        .create_entry(root, b"d", ObjectType::FileData, d_meta, d);
    mid.push(oracle.live.canonical_view());

    clock += 10;
    fs.write(d, 0, b"payload-d", clock).unwrap();
    oracle.live.write(d, 0, b"payload-d", clock);
    mid.push(oracle.live.canonical_view());

    clock += 10;
    let res = fs.fsync(d, clock).unwrap();
    assert!(!res.wrote_uberblock, "group must log via intent log");
    oracle.commit_durable();
    let span = BarrierSpan {
        label: "create_after_free_fsync",
        is_txg_commit: false,
        start_idx: 0,
        end_idx: fs.io().recorder().len(),
        pre_tree,
        post_tree: oracle.durable.canonical_view(),
        allowed_mid_trees: mid,
    };

    verify_barrier_spans(fs.io(), layout, &[span], false, 0x105_BEEF, true);

    let (_pool, mut final_io) = fs.into_parts();
    final_io.crash_power_loss();
    let mut reopened = SnapFs::open(final_io, layout, None, 32, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_snapfs_tree(&mut reopened),
        oracle.durable.canonical_view()
    );
    let got_d = reopened.lookup_at(root, b"d").unwrap().handle;
    assert_eq!(
        got_d, d,
        "replayed Create must preserve exact expected_handle"
    );
    assert_allocator_consistent(&reopened, layout, "seq1 #105 reopen");
}

#[test]
fn seq1_key_rotation_zeroes_ring_avoiding_false_mac_mismatch() {
    // Kills M31: after committing records under key1, rotate_log_key(key2) MUST
    // zero and flush the free ring so clean reopen reports EndOfLog (never a
    // false MacMismatch on leftover key1 records).
    let layout = PoolLayout::new(160, 8).unwrap();
    let key1 = make_key(40, 0x3131);
    let key2 = make_key(41, 0x3131);

    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, key1, 32, 1000, false).unwrap();
    let root = fs.root();
    let f = fs
        .create(root, b"rot", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(f, 0, b"under-key1", 1002).unwrap();
    let fsync_res = fs.fsync(f, 1003).unwrap();
    assert!(!fsync_res.wrote_uberblock);
    // Confirm the ring actually contains non-zero key1 record bytes before rotation.
    assert_eq!(
        &read_raw_ring_block(fs.io().durable_bytes(), layout, 0)[0..8],
        &LOG_RECORD_MAGIC
    );

    fs.rotate_log_key(key2, 1010).unwrap();
    let (_pool, mut dev) = fs.into_parts();
    dev.crash_power_loss();
    for slot in 0..layout.log_blocks() {
        let blk = read_raw_ring_block(dev.durable_bytes(), layout, slot);
        assert!(
            blk.iter().all(|&b| b == 0),
            "rotate_log_key must zero ring slot {slot}"
        );
    }

    let reopened = SnapFs::open(dev, layout, None, 32, false).unwrap().unwrap();
    assert_eq!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog),
        "clean key rotation must not produce a false MacMismatch"
    );
    assert_allocator_consistent(&reopened, layout, "seq1 key rotation zeroing");
}

// ---------------------------------------------------------------------------
// Sequence 2: Flush ordering & torn uberblock fallback
// ---------------------------------------------------------------------------

#[test]
fn seq2_flush_ordering_monotonic_durability_and_barrier_order() {
    let layout = PoolLayout::new(192, 8).unwrap();
    let try_lz4 = false;
    let mut clock = 20_000u64;
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(1, 0x2222), 32, clock, try_lz4).unwrap();
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);

    let f_meta = CreateAttrs::new(0o100_644, 0, 0, clock + 1);
    let f = fs.create(root, b"mono", f_meta).unwrap();
    oracle
        .live
        .create_entry(root, b"mono", ObjectType::FileData, f_meta, f);
    fs.sync(clock + 2).unwrap();
    oracle.commit_durable();

    // Start recording across a sequence of fsync (contiguous, wrapping), oversized
    // large-write bypass (> half ring = 16 KiB), and explicit sync TXG commits.
    fs.io_mut().clear_recorder();
    fs.io_mut().set_recording(true);
    let mut spans: Vec<BarrierSpan> = Vec::new();

    // Step 0: small fsync (intent log).
    {
        let pre = oracle.durable.canonical_view();
        let s = fs.io().recorder().len();
        clock += 10;
        fs.write(f, 0, b"ack-step-0", clock).unwrap();
        oracle.live.write(f, 0, b"ack-step-0", clock);
        let r = fs.fsync(f, clock + 1).unwrap();
        assert!(!r.wrote_uberblock);
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "fsync_step_0",
            is_txg_commit: false,
            start_idx: s,
            end_idx: fs.io().recorder().len(),
            pre_tree: pre,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: Vec::new(),
        });
    }

    // Step 1: oversized write (> half ring = 16 KiB) forcing TXG commit bypass.
    {
        let pre = oracle.durable.canonical_view();
        let s = fs.io().recorder().len();
        clock += 10;
        let big = vec![0x5Au8; 5 * BLOCK_SIZE]; // 20 KiB > 16 KiB half ring
        fs.write(f, 0, &big, clock).unwrap();
        oracle.live.write(f, 0, &big, clock);
        let r = fs.fsync(f, clock + 1).unwrap();
        assert!(
            r.wrote_uberblock,
            "oversized write must bypass via TXG commit"
        );
        let e = fs.io().recorder().len();

        // Verify strict 4-phase TXG commit ordering:
        // tree writes -> FLUSH -> primary UB -> mirror UB -> FLUSH.
        let flushes: Vec<usize> = (s..e)
            .filter(|&i| matches!(fs.io().recorder().point(i).unwrap().kind, OpKind::Flush))
            .collect();
        assert_eq!(flushes.len(), 2, "TXG commit must issue exactly 2 flushes");
        let f1 = flushes[0];
        let f2 = flushes[1];
        for i in s..f1 {
            if let OpKind::Write { start, block_count } = fs.io().recorder().point(i).unwrap().kind
            {
                assert!(
                    start.get() >= layout.data_start().get()
                        && start.get() + block_count as u64 <= layout.data_end().get(),
                    "pre-barrier-1 write must target data region only: {start:?}+{block_count}"
                );
            }
        }
        let ub_writes: Vec<BlockId> = (f1 + 1..f2)
            .filter_map(|i| match fs.io().recorder().point(i).unwrap().kind {
                OpKind::Write { start, block_count } => {
                    assert_eq!(block_count, 1);
                    Some(start)
                }
                OpKind::Flush => None,
            })
            .collect();
        assert_eq!(
            ub_writes.len(),
            2,
            "expected primary + mirror uberblock writes"
        );
        let committed_txg = fs.pool().committed_txg();
        assert_eq!(ub_writes[0], layout.primary_ub_block(committed_txg));
        assert_eq!(ub_writes[1], layout.mirror_ub_block(committed_txg));

        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "bypass_txg_commit",
            is_txg_commit: true,
            start_idx: s,
            end_idx: e,
            pre_tree: pre,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: Vec::new(),
        });
    }

    // Step 2: subsequent overwrite + sync (TXG commit).
    {
        let pre = oracle.durable.canonical_view();
        let s = fs.io().recorder().len();
        clock += 10;
        fs.write(f, 0, b"ack-step-2-sync", clock).unwrap();
        oracle.live.write(f, 0, b"ack-step-2-sync", clock);
        let r = fs.sync(clock + 1).unwrap();
        assert!(r.wrote_uberblock);
        oracle.commit_durable();
        spans.push(BarrierSpan {
            label: "explicit_sync_commit",
            is_txg_commit: true,
            start_idx: s,
            end_idx: fs.io().recorder().len(),
            pre_tree: pre,
            post_tree: oracle.durable.canonical_view(),
            allowed_mid_trees: Vec::new(),
        });
    }

    let (_pool, dev) = fs.into_parts();
    verify_barrier_spans(&dev, layout, &spans, try_lz4, 0x2222_9999, false);
}

#[test]
fn seq2_fsync_after_oversized_unsynced_writes_is_all_or_nothing() {
    const CHUNK: usize = 64 * 1024;
    let layout = PoolLayout::new(832, 256).unwrap();
    let mut clock = 30_000u64;
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(1, 0x3333), 32, clock, false).unwrap();
    let root = fs.root();
    let mut oracle = PosixOracle::new(root, clock);
    let meta = CreateAttrs::new(0o100_644, 0, 0, clock + 1);
    let [big, small] = [&b"big"[..], b"small"].map(|name| {
        let h = fs.create(root, name, meta).unwrap();
        oracle
            .live
            .create_entry(root, name, ObjectType::FileData, meta, h);
        h
    });
    fs.sync(clock + 2).unwrap();
    oracle.commit_durable();
    let pre = oracle.durable.canonical_view();

    // Unsynced writes past the limit empty the `fsync` queue. Their blocks are
    // still in the volatile cache when recording starts.
    for i in 0..=MAX_PENDING_LOG_BYTES / CHUNK {
        clock += 1;
        let data = vec![i as u8 + 1; CHUNK];
        let off = (i * CHUNK) as u64;
        fs.write(big, off, &data, clock).unwrap();
        oracle.live.write(big, off, &data, clock);
    }
    assert_eq!(fs.pending_log_ops_len(), 0);
    fs.io_mut().clear_recorder();
    fs.io_mut().set_recording(true);

    // The `fsync` of a later small write must bring the big ones with it.
    clock += 1;
    fs.write(small, 0, b"small", clock).unwrap();
    oracle.live.write(small, 0, b"small", clock);
    assert!(fs.fsync(small, clock + 1).unwrap().wrote_uberblock);
    oracle.commit_durable();

    let (_pool, dev) = fs.into_parts();
    let span = BarrierSpan {
        label: "fsync_after_oversized_unsynced_writes",
        is_txg_commit: true,
        start_idx: 0,
        end_idx: dev.recorder().len(),
        pre_tree: pre,
        post_tree: oracle.durable.canonical_view(),
        allowed_mid_trees: Vec::new(),
    };
    verify_barrier_spans(&dev, layout, &[span], false, 0x3333_9999, true);
}

/// Loses power at every write and flush while a file is removed that takes several
/// commits to free, by `unlink`, a replacing `rename` or `truncate`.
#[test]
fn seq2_large_delete_and_truncate_leak_nothing_at_any_crash_point() {
    const BLOCKS: u64 = 4 * RECLAIM_STEP_BLOCKS + 300;
    const SIZE: u64 = BLOCKS * BLOCK_SIZE as u64;
    const CHUNK: usize = 1 << 20;
    let layout = PoolLayout::new(32 + 8 + BLOCKS + 400 + 32, 8).unwrap();
    let meta = |now| CreateAttrs::new(0o100_644, 0, 0, now);
    let open = |image: Vec<u8>| {
        let dev = SimBlockDev::open_from_image(image).unwrap();
        let key = make_key(8, 0x88);
        SnapFs::open_with_session_key(dev, layout, None, key, 32, false, 5_000)
            .unwrap()
            .unwrap()
    };

    // The same volume without the file shows how many blocks must be left.
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, make_key(7, 0x77), 32, 1_000, false).unwrap();
    let big = fs.create_path(b"/big", meta(1_001)).unwrap();
    let other = fs.create_path(b"/other", meta(1_002)).unwrap();
    fs.write(other, 0, b"other", 1_003).unwrap();
    fs.sync(1_004).unwrap();
    let used_without_big = fs.pool().used_blocks();
    let mut chunk = vec![0u8; CHUNK];
    for off in (0..SIZE).step_by(CHUNK) {
        chunk.fill((off / CHUNK as u64) as u8 + 1);
        let len = CHUNK.min((SIZE - off) as usize);
        fs.write(big, off, &chunk[..len], 1_005).unwrap();
    }
    fs.sync(1_006).unwrap();
    let full = fs.into_parts().1.durable_bytes().to_vec();

    type Remove = fn(&mut SnapFs<SimBlockDev>, ObjHandle);
    let cases: [(&str, Remove); 3] = [
        ("unlink", |fs, _| fs.unlink_path(b"/big", 2_000).unwrap()),
        ("rename", |fs, _| {
            fs.rename_path(b"/other", b"/big", 2_000).unwrap()
        }),
        ("truncate", |fs, f| fs.truncate(f, 5_000, 2_000).unwrap()),
    ];
    for (name, remove) in cases {
        let mut fs = open(full.clone());
        let start_txg = fs.pool().committed_txg();
        fs.io_mut().clear_recorder();
        fs.io_mut().set_recording(true);
        remove(&mut fs, big);
        assert!(fs.pool().committed_txg() > start_txg, "{name}: one commit");
        fs.sync(2_001).unwrap();
        let dev = fs.into_parts().1;

        let total = dev.recorder().len();
        let mut partial = 0;
        for idx in 0..total {
            // Dropping and keeping all pending writes differ only before a flush.
            let policy = match idx % 2 {
                0 => SubsetPolicy::DropAll,
                _ => SubsetPolicy::RandomSubset { seed: idx as u64 },
            };
            let ctx = format!("{name} idx={idx} {policy:?}");
            let mut fs = open(dev.image_at_crash_point(idx, policy).unwrap());
            assert_eq!(fs.pool().objset().unlinked_count(), 0, "{ctx}");
            match fs.getattr(big) {
                Ok(attr) => {
                    // Still there, with intact data up to its size.
                    if name != "truncate" {
                        assert_eq!(attr.size, SIZE, "{ctx}");
                    }
                    partial += u32::from(attr.size != SIZE);
                    for off in (0..attr.size).step_by(CHUNK) {
                        let mut first = [0u8; 1];
                        fs.read(big, off, &mut first).unwrap();
                        assert_eq!(first[0], (off / CHUNK as u64) as u8 + 1, "{ctx}");
                    }
                    fs.unlink_path(b"/big", 6_000).unwrap();
                }
                Err(err) => {
                    assert_eq!(err, FsError::NotFound, "{ctx}");
                    assert!(name != "truncate", "{ctx}: file lost");
                }
            }
            fs.sync(6_001).unwrap();
            assert!(fs.pool().used_blocks() <= used_without_big, "{ctx}: leak");
            let entry = [&b"/other"[..], b"/big"]
                .into_iter()
                .find_map(|path| fs.lookup_path(path).ok());
            assert_eq!(entry.expect("the other file").handle, other, "{ctx}");
        }
        assert!(total > 10, "{name}: {total} crash points");
        assert_eq!(partial > 0, name == "truncate", "{name}");
    }
}

#[test]
fn seq2_pre_barrier_faults_and_torn_uberblock_fallback() {
    let layout = PoolLayout::new(160, 8).unwrap();
    let key = make_key(3, 0x3333);

    // Commit TXG 1 (format) and TXG 2 (file v1).
    let base_dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(base_dev, layout, key, 32, 1000, false).unwrap();
    let root = fs.root();
    let f = fs
        .create(root, b"doc", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(f, 0, b"durable-txg-2-payload", 1002).unwrap();
    let c2 = fs.sync(1003).unwrap();
    let ub2 = c2.uberblock.unwrap();
    let tree_txg2 = read_snapfs_tree(&mut fs);
    let (_pool, dev2) = fs.into_parts();
    let img_txg2 = dev2.durable_bytes().to_vec();

    // Rotate key once to obtain the durable pre-TXG3 baseline, then probe TXG 3 commit ops.
    let img_txg2_rotated = {
        let pfs = SnapFs::open_with_session_key(
            SimBlockDev::open_from_image(img_txg2).unwrap(),
            layout,
            None,
            make_key(4, 0x3333),
            32,
            false,
            2000,
        )
        .unwrap()
        .unwrap();
        let (_p, d) = pfs.into_parts();
        d.durable_bytes().to_vec()
    };

    let (write_cnt, flush_cnt, ub3, img_txg3) = {
        let mut qfs = SnapFs::open(
            SimBlockDev::open_from_image(img_txg2_rotated.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        let w0 = qfs.io().write_ops();
        let f0 = qfs.io().flush_ops();
        qfs.write(f, 0, b"candidate-txg-3-payload", 2001).unwrap();
        let c3 = qfs.sync(2002).unwrap();
        let ub3 = c3.uberblock.unwrap();
        let (_p, qdev) = qfs.into_parts();
        (
            qdev.write_ops() - w0,
            qdev.flush_ops() - f0,
            ub3,
            qdev.durable_bytes().to_vec(),
        )
    };
    assert!(write_cnt >= 3 && flush_cnt == 2);

    // Inject write/flush error at EVERY single write and flush index of TXG 3.
    for (target, count) in [
        (FaultTarget::Write, write_cnt),
        (FaultTarget::Flush, flush_cnt),
    ] {
        for fail_idx in 0..count {
            let mut ffs = SnapFs::open(
                SimBlockDev::open_from_image(img_txg2_rotated.clone()).unwrap(),
                layout,
                None,
                32,
                false,
            )
            .unwrap()
            .unwrap();
            let base_op = match target {
                FaultTarget::Write => ffs.io().write_ops(),
                FaultTarget::Flush => ffs.io().flush_ops(),
                FaultTarget::Read => unreachable!(),
            };
            ffs.io_mut().set_fault_plan(FaultPlan::none().with_rule(
                target,
                base_op + fail_idx,
                BlockIoError::IoError,
            ));
            let res = ffs
                .write(f, 0, b"candidate-txg-3-payload", 2001)
                .and_then(|_| ffs.sync(2002));
            assert!(res.is_err(), "expected fault at {target:?} #{fail_idx}");
            assert_eq!(ffs.volume_state(), VolumeState::Failed);
            assert_eq!(
                ffs.write(f, 0, b"after-fail", 2003).unwrap_err(),
                FsError::VolumeFailed
            );

            let (_p, mut crashed) = ffs.into_parts();
            crashed.crash_power_loss();
            crashed.reset_faults();
            let mut reopened = SnapFs::open(crashed, layout, None, 32, false)
                .unwrap()
                .unwrap();
            assert_allocator_consistent(
                &reopened,
                layout,
                &format!("fault {target:?} #{fail_idx}"),
            );
            assert_eq!(read_snapfs_tree(&mut reopened), tree_txg2);
        }
    }

    // Grab the committed tree image for TXG 3 (pre-ub3 base is img_txg2_rotated).
    let txg_pre_ub3 = ub3.txg.get() - 1;
    let tree_txg2_rotated = {
        let mut r = SnapFs::open(
            SimBlockDev::open_from_image(img_txg2_rotated.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        read_snapfs_tree(&mut r)
    };
    let primary_ub3 = layout.primary_ub_block(ub3.txg);
    let mirror_ub3 = layout.mirror_ub_block(ub3.txg);
    let primary_ub3_bytes = read_raw_block(&img_txg3, primary_ub3);
    let mirror_ub3_bytes = read_raw_block(&img_txg3, mirror_ub3);
    let tree_txg3 = {
        let mut r = SnapFs::open(
            SimBlockDev::open_from_image(img_txg3.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        read_snapfs_tree(&mut r)
    };
    assert_ne!(tree_txg2_rotated, tree_txg3);
    assert!(ub2.txg.get() < ub3.txg.get());

    // (a) Torn primary uberblock (first 512B sector of TXG 3) + corrupt mirror -> fallback to TXG 3-1.
    {
        let mut torn = img_txg2_rotated.clone();
        let mut pri_buf = read_raw_block(&torn, primary_ub3);
        pri_buf[..SECTOR_SIZE].copy_from_slice(&primary_ub3_bytes[..SECTOR_SIZE]);
        write_raw_block(&mut torn, primary_ub3, &pri_buf);
        let mut mir_buf = read_raw_block(&torn, mirror_ub3);
        mir_buf[UBERBLOCK_CHECKSUM_OFFSET] ^= 0xFF;
        write_raw_block(&mut torn, mirror_ub3, &mir_buf);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(torn.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(reopened.pool().committed_txg().get(), txg_pre_ub3);
        assert_eq!(read_snapfs_tree(&mut reopened), tree_txg2_rotated);
        assert_allocator_consistent(&reopened, layout, "torn primary + bad mirror fallback");
        assert_post_recovery_write_sync_healthy(
            torn,
            layout,
            false,
            make_key(5, 0x3333),
            &tree_txg2_rotated,
            201,
            "torn primary fallback health",
        );
    }

    // (b) Torn primary TXG 3 with intact mirror TXG 3 -> recovers TXG 3 from mirror.
    {
        let mut img = img_txg3.clone();
        let mut pri_buf = primary_ub3_bytes;
        pri_buf[SECTOR_SIZE..2 * SECTOR_SIZE].fill(0xAA);
        write_raw_block(&mut img, primary_ub3, &pri_buf);
        // Confirm mirror is intact.
        assert_eq!(read_raw_block(&img, mirror_ub3), mirror_ub3_bytes);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(reopened.pool().committed_txg(), ub3.txg);
        assert_eq!(read_snapfs_tree(&mut reopened), tree_txg3);
        assert_allocator_consistent(&reopened, layout, "torn primary mirror recovery");
    }

    // (c) Both primary & mirror TXG 3 corrupted (checksum, magic, reserved, root_bp).
    for (label, off, mask) in [
        ("checksum_flip", UBERBLOCK_CHECKSUM_OFFSET, 0x01u8),
        ("magic_flip", 0, 0x80u8),
        ("reserved_nonzero", 12, 0x01u8),
        ("root_bp_flip", 104, 0x40u8),
    ] {
        let mut img = img_txg3.clone();
        let mut p = read_raw_block(&img, primary_ub3);
        let mut m = read_raw_block(&img, mirror_ub3);
        p[off] ^= mask;
        m[off] ^= mask;
        write_raw_block(&mut img, primary_ub3, &p);
        write_raw_block(&mut img, mirror_ub3, &m);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.pool().committed_txg().get(),
            txg_pre_ub3,
            "{label}: expected fallback to prior valid TXG"
        );
        assert_eq!(
            read_snapfs_tree(&mut reopened),
            tree_txg2_rotated,
            "{label}"
        );
        assert_allocator_consistent(&reopened, layout, label);
    }

    // (d) Valid checksummed uberblock placed in the WRONG ring slot is rejected.
    {
        let mut img = img_txg2_rotated.clone();
        let wrong_slot_pri = layout.primary_ub_block(Txg::new(txg_pre_ub3));
        let wrong_slot_mir = layout.mirror_ub_block(Txg::new(txg_pre_ub3));
        write_raw_block(&mut img, wrong_slot_pri, &primary_ub3_bytes);
        write_raw_block(&mut img, wrong_slot_mir, &mirror_ub3_bytes);
        let reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        // Wrong-slot ub3 is skipped, and overwritten prior slot falls back to ub2.
        assert_eq!(reopened.pool().committed_txg(), ub2.txg);
    }

    // (e) Rewind guard: requesting min_txg = ub3.txg rejects fallback to prior TXG.
    {
        let mut img = img_txg3.clone();
        let mut p = read_raw_block(&img, primary_ub3);
        let mut m = read_raw_block(&img, mirror_ub3);
        p[UBERBLOCK_CHECKSUM_OFFSET] ^= 0xFF;
        m[UBERBLOCK_CHECKSUM_OFFSET] ^= 0xFF;
        write_raw_block(&mut img, primary_ub3, &p);
        write_raw_block(&mut img, mirror_ub3, &m);

        let err = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            Some(ub3.txg),
            32,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                FsError::Txg(snapfs_core::TxgError::Uberblock(
                    UberblockError::RewindRejected { found, min_txg }
                )) if found.get() == txg_pre_ub3 && min_txg == ub3.txg
            ),
            "expected RewindRejected, got {err:?}"
        );
    }

    // (f) Simulated uberblock-without-children (violated Barrier #1): write_uberblock_slot
    // references tree blocks not present on disk -> verified tree read catches DigestMismatch.
    {
        let mut dev = SimBlockDev::open_from_image(img_txg2_rotated.clone()).unwrap();
        write_uberblock_slot(&mut dev, layout, &ub3).unwrap();
        dev.flush().unwrap();
        let img = dev.durable_bytes().to_vec();
        let err = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                FsError::ObjSet(
                    snapfs_core::ObjSetError::Codec(snapfs_core::CodecError::DigestMismatch)
                        | snapfs_core::ObjSetError::Tree(snapfs_core::TreeError::Codec(
                            snapfs_core::CodecError::DigestMismatch
                        ))
                )
            ),
            "expected DigestMismatch for uberblock referencing missing/stale children, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Sequence 3: Forged and gapped intent-log records
// ---------------------------------------------------------------------------

#[test]
fn seq3_forged_payload_header_and_user_data_spoof_rejected() {
    let layout = PoolLayout::new(160, 8).unwrap();
    let session_key = make_key(1, 0x4141);
    let attacker_key = make_key(99, 0xDEAD);

    // Format, create file `victim`, sync base TXG.
    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, session_key, 32, 1000, false).unwrap();
    let root = fs.root();
    let victim = fs
        .create(root, b"victim", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(victim, 0, b"base", 1002).unwrap();
    fs.sync(1003).unwrap();
    let base_tree_pre_spoof = read_snapfs_tree(&mut fs);
    let open_txg = fs.pool().curr_txg();
    let rec0_seq = fs.log_writer().next_seq();

    // P2-3 (§6.4 / §9): Plant a crafted valid-format record header signed with
    // `attacker_key` inside user file data, written via `fsync` so the spoof
    // header lands BLOCK-ALIGNED at byte 0 of intent-log ring slot 1!
    let spoof_payload = encode_intent_op(&IntentOp::Write {
        handle: victim,
        offset: 0,
        data: b"SPOOFED!".to_vec(),
        now_ns: 9999,
    })
    .unwrap();
    let spoof_rec = encode_log_record(
        &attacker_key,
        rec0_seq + 1,
        open_txg,
        1,
        LogRecordKind::Write,
        0,
        &spoof_payload,
    )
    .unwrap();
    assert_eq!(spoof_rec.len(), BLOCK_SIZE);
    let pad_to_block_boundary = BLOCK_SIZE - LOG_RECORD_HEADER_LEN - WRITE_OP_HEADER_LEN;
    let mut user_data_with_spoof = vec![0x42u8; pad_to_block_boundary];
    user_data_with_spoof.extend_from_slice(&spoof_rec);
    fs.write(victim, 64, &user_data_with_spoof, 1004).unwrap();
    let spoof_fsync = fs.fsync(victim, 1005).unwrap();
    assert!(
        !spoof_fsync.wrote_uberblock,
        "spoof write must enter the intent-log ring"
    );
    // Verify the crafted header is literally present block-aligned at ring slot 1!
    assert_eq!(
        read_raw_ring_block(fs.io().durable_bytes(), layout, 1),
        spoof_rec.as_slice(),
        "crafted user-data record header must be block-aligned at ring slot 1"
    );

    // Point `log_head_block` at slot 1 (WITHOUT zeroing) on top of the committed base
    // tree and verify replay rejects the spoofed user-data record with MacMismatch
    // and applies nothing.
    let (_pool_sp, dev_sp) = fs.into_parts();
    let spoof_img = dev_sp.durable_bytes().to_vec();
    {
        let mut pdev = SimBlockDev::open_from_image(spoof_img).unwrap();
        let mut pool = Pool::open(&mut pdev, layout, None, 32).unwrap().unwrap();
        pool.set_log_state(rec0_seq + 1, 1).unwrap();
        pool.commit_txg(&mut pdev, 1006, false, true).unwrap();
        pdev.crash_power_loss();
        let mut reopened = SnapFs::open(pdev, layout, None, 32, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 1,
                seq: rec0_seq + 1,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree_pre_spoof);
        assert_allocator_consistent(&reopened, layout, "seq3 block-aligned user-data spoof");
    }

    // Re-open clean state with fresh key for payload/header/MAC tamper cases (a1..a5).
    let mut fs = SnapFs::format(
        SimBlockDev::new(layout.total_blocks()).with_recording(false),
        layout,
        session_key,
        32,
        1000,
        false,
    )
    .unwrap();
    let root = fs.root();
    let victim = fs
        .create(root, b"victim", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(victim, 0, b"base", 1002).unwrap();
    fs.sync(1003).unwrap();
    let base_tree = read_snapfs_tree(&mut fs);
    let open_txg = fs.pool().curr_txg();
    let rec0_seq = fs.log_writer().next_seq();
    assert_eq!(fs.log_writer().write_head_block(), 0);

    fs.write(victim, 0, b"v0-ok", 1010).unwrap();
    fs.fsync(victim, 1011).unwrap();
    let tree_after_r0 = read_snapfs_tree(&mut fs);
    fs.write(victim, 0, b"v1-target", 1012).unwrap();
    fs.fsync(victim, 1013).unwrap();
    fs.write(victim, 0, b"v2-after", 1014).unwrap();
    fs.fsync(victim, 1015).unwrap();

    let (_pool, dev) = fs.into_parts();
    let clean_img = dev.durable_bytes().to_vec();

    // (a1) Bit-flip payload byte in seq+1 (slot 1): must stop with MacMismatch,
    // keeping v0-ok and never applying v1-target or v2-after.
    {
        let mut img = clean_img.clone();
        xor_raw_ring_byte(&mut img, layout, 1, LOG_RECORD_HEADER_LEN + 10, 0x04);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 1,
                seq: rec0_seq + 1,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), tree_after_r0);
        assert_allocator_consistent(&reopened, layout, "seq3 payload bitflip");
        assert_post_recovery_write_sync_healthy(
            img,
            layout,
            false,
            make_key(2, 0x4141),
            &tree_after_r0,
            301,
            "seq3 payload bitflip health",
        );
    }

    // (a2) Bit-flip MAC byte in header of seq+1 (slot 1).
    {
        let mut img = clean_img.clone();
        xor_raw_ring_byte(&mut img, layout, 1, 48, 0x80);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 1,
                seq: rec0_seq + 1,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), tree_after_r0);
        assert_allocator_consistent(&reopened, layout, "seq3 header mac bitflip");
    }

    // (a3) Plant forged record signed with attacker_key at slot 0 (claiming seq0).
    {
        let mut img = clean_img.clone();
        let forged = record_write_op_bytes(
            &attacker_key,
            rec0_seq,
            open_txg,
            0,
            victim,
            0,
            b"FORGED!",
            9999,
        );
        write_raw_ring_bytes(&mut img, layout, 0, &forged);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 0,
                seq: rec0_seq,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree);
        assert_allocator_consistent(&reopened, layout, "seq3 attacker forged record");
        assert_post_recovery_write_sync_healthy(
            img,
            layout,
            false,
            make_key(3, 0x4141),
            &base_tree,
            302,
            "seq3 forged record health",
        );
    }

    // (a4) Corrupt magic byte in header of slot 1 -> CorruptRecord(BadMagic).
    {
        let mut img = clean_img.clone();
        xor_raw_ring_byte(&mut img, layout, 1, 0, 0xFF);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::CorruptRecord {
                block: 1,
                error: IntentLogError::BadMagic(_),
            })
        ));
        assert_eq!(read_snapfs_tree(&mut reopened), tree_after_r0);
        assert_allocator_consistent(&reopened, layout, "seq3 bad magic");
    }

    // (a5 / P2-5, kills M32): Forge individual header fields IN PLACE without re-MACing
    // on a valid on-ring record (keeping payload & MAC untouched). Every mutation must
    // fail with MacMismatch before seq/txg/start_block/kind checks run.
    for (field, off, mask, exp_seq) in [
        ("kind", 10usize, 0x07u8, rec0_seq + 1), // Write (1) -> Truncate (2) / Raw (8)
        ("seq", 16usize, 0x01u8, (rec0_seq + 1) ^ 1),
        ("txg", 24usize, 0x01u8, rec0_seq + 1),
        ("start_block", 32usize, 0x01u8, rec0_seq + 1),
    ] {
        let mut img = clean_img.clone();
        xor_raw_ring_byte(&mut img, layout, 1, off, mask);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 1,
                seq: exp_seq,
            }),
            "in-place forged header field '{field}' must trigger MacMismatch"
        );
        assert_eq!(read_snapfs_tree(&mut reopened), tree_after_r0);
        assert_allocator_consistent(&reopened, layout, &format!("seq3 forged {field}"));
    }
}

#[test]
fn seq3_stale_epoch_stale_txg_and_relocated_record_rejected() {
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).unwrap();
    let old_key = make_key(10, 0x5151);
    let new_key = make_key(11, 0x5151);

    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, old_key, 32, 1000, false).unwrap();
    let root = fs.root();
    let f = fs
        .create(root, b"epoch", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(f, 0, b"clean-base", 1002).unwrap();
    fs.sync(1003).unwrap();

    // Rotate to new_key (epoch 11). Capture durable ub and tree.
    let ub_new = fs.rotate_log_key(new_key, 1010).unwrap();
    let base_tree = read_snapfs_tree(&mut fs);
    let start_seq = fs.log_writer().next_seq();
    let start_head = fs.log_writer().write_head_block();
    assert_eq!(start_head, 0);
    let cur_txg = fs.pool().curr_txg();
    let (_pool, dev) = fs.into_parts();
    let base_img = dev.durable_bytes().to_vec();

    // (b1) Old-epoch validly MAC'd record signed with old_key left at head slot 0.
    {
        let mut img = base_img.clone();
        let old_rec = record_write_op_bytes(
            &old_key,
            start_seq,
            cur_txg,
            0,
            f,
            0,
            b"OLD-EPOCH-RESURRECT",
            1020,
        );
        write_raw_ring_bytes(&mut img, layout, 0, &old_rec);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 0,
                seq: start_seq,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree);
        assert_allocator_consistent(&reopened, layout, "seq3 old epoch key");
        assert_post_recovery_write_sync_healthy(
            img,
            layout,
            false,
            make_key(12, 0x5151),
            &base_tree,
            310,
            "seq3 old epoch health",
        );
    }

    // (b2) Valid-MAC record with stale TXG < replay_from_txg rejected by replay_intent_log_from_txg.
    {
        let mut img = base_img.clone();
        let stale_txg_rec = record_write_op_bytes(
            &new_key,
            start_seq,
            Txg::new(cur_txg.get().saturating_sub(1).max(1)),
            0,
            f,
            0,
            b"stale-txg",
            1021,
        );
        write_raw_ring_bytes(&mut img, layout, 0, &stale_txg_rec);
        let mut rdev = SimBlockDev::open_from_image(img).unwrap();
        let res = replay_intent_log_from_txg(&mut rdev, &layout, &ub_new, cur_txg).unwrap();
        assert!(res.is_empty());
        assert_eq!(
            res.stop_reason,
            ReplayStopReason::StaleTxg {
                block: 0,
                found: Txg::new(cur_txg.get().saturating_sub(1).max(1)),
                min_txg: cur_txg,
            }
        );
    }

    // (b3) Valid-MAC record with regressing TXG (cur_txg then cur_txg - 1) stops strictly before regression.
    {
        let mut img = base_img.clone();
        let r0 = record_write_op_bytes(&new_key, start_seq, cur_txg, 0, f, 0, b"txg-hi", 1022);
        let r1 = record_write_op_bytes(
            &new_key,
            start_seq + 1,
            Txg::new(cur_txg.get() - 1),
            1,
            f,
            0,
            b"txg-lo-must-not-apply",
            1023,
        );
        write_raw_ring_bytes(&mut img, layout, 0, &r0);
        write_raw_ring_bytes(&mut img, layout, 1, &r1);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::StaleTxg {
                block: 1,
                found: Txg::new(cur_txg.get() - 1),
                min_txg: cur_txg,
            })
        );
        let mut buf = vec![0u8; 32];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"txg-hibase");
        assert_allocator_consistent(&reopened, layout, "seq3 regressing txg");
    }

    // (b4) Valid-MAC record copied to wrong ring slot (start_block != cursor_block).
    {
        let mut img = base_img.clone();
        let r_wrong_slot =
            record_write_op_bytes(&new_key, start_seq, cur_txg, 2, f, 0, b"relocated", 1024);
        write_raw_ring_bytes(&mut img, layout, 0, &r_wrong_slot);
        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::CorruptRecord {
                block: 0,
                error: IntentLogError::StartBlockMismatch {
                    found: 2,
                    expected: 0,
                },
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree);
    }

    // (b5) Valid-MAC record from earlier slot/seq replayed across wrap (slot 0 expects start_seq + 4,
    // finds valid start_seq with start_block == 0).
    {
        let mut img = base_img.clone();
        let mut ub_wrapped = ub_new.clone();
        ub_wrapped.log_replay_from = start_seq + 4;
        ub_wrapped.log_head_block = 0;
        let stale_valid = record_write_op_bytes(
            &new_key,
            start_seq,
            cur_txg,
            0,
            f,
            0,
            b"replayed-across-wrap",
            1025,
        );
        write_raw_ring_bytes(&mut img, layout, 0, &stale_valid);
        let mut rdev = SimBlockDev::open_from_image(img).unwrap();
        let res = replay_intent_log(&mut rdev, &layout, &ub_wrapped).unwrap();
        assert!(res.is_empty());
        assert_eq!(
            res.stop_reason,
            ReplayStopReason::SeqGap {
                block: 0,
                expected: start_seq + 4,
                found: start_seq,
            }
        );
    }
}

#[test]
fn seq3_gapped_seq_and_zeroed_torn_mid_sequence_records() {
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).unwrap();
    let key = make_key(20, 0x6262);

    let dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut fs = SnapFs::format(dev, layout, key, 32, 1000, false).unwrap();
    let root = fs.root();
    let f = fs
        .create(root, b"gapfile", CreateAttrs::new(0o100_644, 0, 0, 1001))
        .unwrap();
    fs.write(f, 0, b"initial", 1002).unwrap();
    fs.sync(1003).unwrap();
    let seq0 = fs.log_writer().next_seq();
    let txg = fs.pool().curr_txg();
    let base_tree = read_snapfs_tree(&mut fs);
    let (_pool, dev) = fs.into_parts();
    let base_img = dev.durable_bytes().to_vec();

    // (c1) Contiguous gap: valid seq0 at slot 0, skip seq0+1, valid seq0+2 at slot 1.
    // Must replay seq0 ONLY and halt strictly with SeqGap before seq0+2.
    {
        let mut img = base_img.clone();
        let r0 = record_write_op_bytes(&key, seq0, txg, 0, f, 0, b"applied-k", 1100);
        let r2 = record_write_op_bytes(&key, seq0 + 2, txg, 1, f, 0, b"must-not-apply-k2", 1101);
        write_raw_ring_bytes(&mut img, layout, 0, &r0);
        write_raw_ring_bytes(&mut img, layout, 1, &r2);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::SeqGap {
                block: 1,
                expected: seq0 + 1,
                found: seq0 + 2,
            })
        );
        let mut buf = vec![0u8; 32];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"applied-k");
        let exp_tree = read_snapfs_tree(&mut reopened);
        assert_allocator_consistent(&reopened, layout, "seq3 gapped contiguous");
        assert_post_recovery_write_sync_healthy(
            img,
            layout,
            false,
            make_key(21, 0x6262),
            &exp_tree,
            320,
            "seq3 gapped contiguous health",
        );
    }

    // (c2) Gap across ring wrap boundary: head=3, valid seq0 at slot 3, gapped seq0+2 at slot 0.
    {
        let mut pdev = SimBlockDev::open_from_image(base_img.clone()).unwrap();
        let mut pool = Pool::open(&mut pdev, layout, None, 32).unwrap().unwrap();
        pool.set_log_state(seq0, 3).unwrap();
        let c = pool.commit_txg(&mut pdev, 1110, false, true).unwrap();
        let wrap_txg = c.uberblock.unwrap().txg.next().unwrap();
        let mut img = pdev.durable_bytes().to_vec();
        let r0 = record_write_op_bytes(&key, seq0, wrap_txg, 3, f, 0, b"wrap-k", 1111);
        let r2 = record_write_op_bytes(&key, seq0 + 2, wrap_txg, 0, f, 0, b"wrap-skip-k2", 1112);
        write_raw_ring_bytes(&mut img, layout, 3, &r0);
        write_raw_ring_bytes(&mut img, layout, 0, &r2);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::SeqGap {
                block: 0,
                expected: seq0 + 1,
                found: seq0 + 2,
            })
        );
        let mut buf = vec![0u8; 32];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"wrap-kl");
        assert_allocator_consistent(&reopened, layout, "seq3 gapped wrap");
    }

    // (d1) Zeroed record mid-sequence: valid seq0 at slot 0, ZERO slot 1, valid seq0+2 at slot 2.
    {
        let mut img = base_img.clone();
        let r0 = record_write_op_bytes(&key, seq0, txg, 0, f, 0, b"before-zero", 1120);
        let r2 = record_write_op_bytes(&key, seq0 + 2, txg, 2, f, 0, b"after-zero-no", 1121);
        write_raw_ring_bytes(&mut img, layout, 0, &r0);
        zero_raw_ring_block(&mut img, layout, 1);
        write_raw_ring_bytes(&mut img, layout, 2, &r2);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::EndOfLog)
        );
        let mut buf = vec![0u8; 32];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"before-zero");
        assert_allocator_consistent(&reopened, layout, "seq3 zeroed hole");
    }

    // (d2) Torn 2-block record mid-sequence (first block written, second block zeroed)
    // followed by a valid record at slot 3.
    {
        let mut img = base_img.clone();
        let r0 = record_write_op_bytes(&key, seq0, txg, 0, f, 0, b"before-torn", 1130);
        let big_data = vec![0x77u8; BLOCK_SIZE + 128]; // spans 2 blocks (slots 1 and 2)
        let r1 = record_write_op_bytes(&key, seq0 + 1, txg, 1, f, 0, &big_data, 1131);
        assert_eq!(r1.len(), 2 * BLOCK_SIZE);
        let r2 = record_write_op_bytes(&key, seq0 + 2, txg, 3, f, 0, b"after-torn-no", 1132);
        write_raw_ring_bytes(&mut img, layout, 0, &r0);
        write_raw_ring_bytes(&mut img, layout, 1, &r1[..BLOCK_SIZE]); // only first block landed!
        zero_raw_ring_block(&mut img, layout, 2);
        write_raw_ring_bytes(&mut img, layout, 3, &r2);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img.clone()).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 1,
                seq: seq0 + 1,
            })
        );
        let mut buf = vec![0u8; 32];
        let n = reopened.read(f, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"before-torn");
        let exp_tree = read_snapfs_tree(&mut reopened);
        assert_allocator_consistent(&reopened, layout, "seq3 torn 2-block record");
        assert_post_recovery_write_sync_healthy(
            img,
            layout,
            false,
            make_key(22, 0x6262),
            &exp_tree,
            321,
            "seq3 torn 2-block health",
        );
    }

    // (d3) Nonzero trailing padding byte past payload_len in record block (header still decodes).
    {
        let mut img = base_img.clone();
        let r0 = record_write_op_bytes(&key, seq0, txg, 0, f, 0, b"pad-check", 1140);
        let hdr = decode_log_record_header(&r0).unwrap();
        let pad_off = LOG_RECORD_HEADER_LEN + hdr.payload_len as usize + 16;
        assert!(pad_off < BLOCK_SIZE);
        write_raw_ring_bytes(&mut img, layout, 0, &r0);
        xor_raw_ring_byte(&mut img, layout, 0, pad_off, 0x01);

        let mut reopened = SnapFs::open(
            SimBlockDev::open_from_image(img).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::CorruptRecord {
                block: 0,
                error: IntentLogError::NonZeroPadding,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree);
        assert_allocator_consistent(&reopened, layout, "seq3 nonzero padding");
    }

    // (d4 / P2-4): §9 crash before the record at `log_head_block` is rewritten —
    // test with a REAL stale record sitting at slot 0 (both same-key and old-key).
    {
        // Same-key stale record (seq0 sits at slot 0 while uberblock expects seq0 + 1).
        let stale_same = record_write_op_bytes(&key, seq0, txg, 0, f, 0, b"stale-same-key", 1150);
        let mut img_same = base_img.clone();
        write_raw_ring_bytes(&mut img_same, layout, 0, &stale_same);
        let mut pdev = SimBlockDev::open_from_image(img_same).unwrap();
        let mut pool = Pool::open(&mut pdev, layout, None, 32).unwrap().unwrap();
        pool.set_log_state(seq0 + 1, 0).unwrap();
        pool.commit_txg(&mut pdev, 1151, false, true).unwrap();
        pdev.crash_power_loss();
        assert_eq!(
            &read_raw_ring_block(pdev.durable_bytes(), layout, 0)[0..8],
            &LOG_RECORD_MAGIC,
            "slot 0 must hold a real stale record before reopen"
        );
        let mut reopened = SnapFs::open(pdev, layout, None, 32, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            reopened.last_replay_stop_reason(),
            Some(ReplayStopReason::SeqGap {
                block: 0,
                expected: seq0 + 1,
                found: seq0,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened), base_tree);
        assert_allocator_consistent(&reopened, layout, "seq3 stale same-key head slot");

        // Old-key stale record sitting at slot 0 claiming expected seq0.
        let old_key = make_key(29, 0x6262);
        let stale_old = record_write_op_bytes(&old_key, seq0, txg, 0, f, 0, b"stale-old-key", 1152);
        let mut img_old = base_img.clone();
        write_raw_ring_bytes(&mut img_old, layout, 0, &stale_old);
        assert_eq!(
            &read_raw_ring_block(&img_old, layout, 0)[0..8],
            &LOG_RECORD_MAGIC,
            "slot 0 must hold a real old-key stale record before reopen"
        );
        let mut reopened_old = SnapFs::open(
            SimBlockDev::open_from_image(img_old).unwrap(),
            layout,
            None,
            32,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            reopened_old.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch {
                block: 0,
                seq: seq0,
            })
        );
        assert_eq!(read_snapfs_tree(&mut reopened_old), base_tree);
        assert_allocator_consistent(&reopened_old, layout, "seq3 stale old-key head slot");
    }
}

#[test]
fn seq3_injected_log_write_and_flush_failures_prevent_seq_gaps() {
    // §6.4 / §9: inject failures on the tail write, wrapped head write, and
    // covering flush of an intent-log append. Every failure must permanently
    // latch VolumeState::Failed and preserve the exact prior contiguous prefix.
    let layout = PoolLayout::new(160, MIN_LOG_BLOCKS).unwrap();
    let key = make_key(30, 0x7373);

    let cases = [
        (FaultTarget::Write, 0usize, "wrap_tail_write"),
        (FaultTarget::Write, 1usize, "wrap_head_write"),
        (FaultTarget::Flush, 0usize, "wrap_covering_flush"),
    ];
    for (target, rel_idx, label) in cases {
        let mut io = SimBlockDev::new(layout.total_blocks()).with_recording(false);
        let mut pool = Pool::new_empty(layout, [0u8; LOG_KEY_LEN], 32).unwrap();
        let mut writer = IntentLogWriter::new(layout, 0, 0).unwrap();
        writer
            .rotate_and_commit_log_key(&mut pool, &mut io, key, 1000, false)
            .unwrap();
        let t2 = pool.curr_txg();
        writer
            .append_group(
                &mut pool,
                &mut io,
                t2,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, b"ack-0"),
                    LogAppendEntry::new(LogRecordKind::Write, b"ack-1"),
                    LogAppendEntry::new(LogRecordKind::Write, b"ack-2"),
                ],
            )
            .unwrap();
        pool.set_log_state(2, 2).unwrap();
        let ck = pool.commit_txg(&mut io, 1010, false, true).unwrap();
        let ub = ck.uberblock.unwrap();
        writer.confirm_checkpoint(&ub).unwrap();

        let base_op = match target {
            FaultTarget::Write => io.write_ops(),
            FaultTarget::Flush => io.flush_ops(),
            FaultTarget::Read => unreachable!(),
        };
        io.set_fault_plan(FaultPlan::none().with_rule(
            target,
            base_op + rel_idx,
            BlockIoError::IoError,
        ));
        let t3 = pool.curr_txg();
        let err = writer
            .append_group(
                &mut pool,
                &mut io,
                t3,
                &[
                    LogAppendEntry::new(LogRecordKind::Write, b"fail-tail-3"),
                    LogAppendEntry::new(LogRecordKind::Write, b"fail-head-4"),
                ],
            )
            .unwrap_err();
        assert!(
            matches!(err, IntentLogError::Io(BlockIoError::IoError)),
            "{label}: {err:?}"
        );
        assert_eq!(
            pool.state(),
            VolumeState::Failed,
            "{label}: pool must latch Failed"
        );
        // No subsequent append may succeed (would risk creating a sequence gap!).
        io.reset_faults();
        assert_eq!(
            writer
                .append_one(
                    &mut pool,
                    &mut io,
                    t3,
                    LogRecordKind::Write,
                    0,
                    b"after-fail"
                )
                .unwrap_err(),
            IntentLogError::VolumeFailed,
            "{label}: writer must refuse appends after failure"
        );

        // Power-loss recovery preserves acknowledged seq=2 with zero sequence gaps.
        io.crash_power_loss();
        let replayed = replay_intent_log(&mut io, &layout, &ub).unwrap();
        assert_eq!(
            replayed.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![2],
            "{label}: lost acknowledged record or leaked partial wrapped write"
        );
        assert_eq!(replayed.records[0].payload, b"ack-2");
        assert_eq!(
            read_raw_ring_block(io.durable_bytes(), layout, 2)[0..8],
            *b"SKYUIL01"
        );
    }
}
