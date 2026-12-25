//! Hardening and mutant-killing regression tests for `snapfs-tools` (`FS28`).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use snapfs_core::{
    cow_write_block, dir, encode_deadlist_leaf, encode_indirect_block, write_uberblock_slot,
    BlkPtr, BlockCache, BlockId, BlockIo, Compression, CowCtx, CreateAttrs, Extent, FsOps, ObjSet,
    ObjectType, PoolAllocator, PoolLayout, SnapshotSlot, Txg, Uberblock, BLKPTRS_PER_INDIRECT,
    BLOCK_SIZE, UBERBLOCK_RING_SLOTS,
};
use snapfs_tools::{
    build_image_from_dir, compare_image_to_dir, mkfs_image, verify_image, BuildImageOptions,
    FileBlockDev, MkfsOptions, ToolsError, VerifyOptions, DEFAULT_LOG_KEY,
};

static HARDENING_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = HARDENING_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("snapfs-hardening-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_snapfs-tools")
}

fn pool_bytes(log_blocks: u64, data_blocks: u64) -> u64 {
    (UBERBLOCK_RING_SLOTS * 2 + log_blocks + data_blocks) * BLOCK_SIZE as u64
}

fn build_one_file_image(
    path: &Path,
    data_blocks: u64,
    file_bytes: &[u8],
    customize: impl FnOnce(
        &mut ObjSet,
        &mut PoolAllocator,
        &mut BlockCache,
        &mut FileBlockDev,
        &PoolLayout,
        snapfs_core::ObjHandle, // root
        snapfs_core::ObjHandle, // file
    ),
) -> PoolLayout {
    let log_blocks = 8u64;
    let total_blocks = UBERBLOCK_RING_SLOTS * 2 + log_blocks + data_blocks;
    let layout = PoolLayout::new(total_blocks, log_blocks).unwrap();
    let mut dev = FileBlockDev::create(path, total_blocks, true).unwrap();
    let mut objset = ObjSet::empty();
    let mut allocator = PoolAllocator::new_empty_pool(&layout);
    let mut cache = BlockCache::new(32).unwrap();
    let txg = Txg::new(1);

    let root = objset
        .alloc_object(
            ObjectType::Directory,
            0o040_755,
            0,
            0,
            0,
            &mut dev,
            &mut cache,
            &layout,
        )
        .unwrap();
    let file = objset
        .alloc_object(
            ObjectType::FileData,
            0o100_644,
            0,
            0,
            0,
            &mut dev,
            &mut cache,
            &layout,
        )
        .unwrap();

    if !file_bytes.is_empty() {
        let mut fd = objset
            .get_dnode_checked(file, &mut dev, &mut cache, &layout)
            .unwrap();
        let mut pos = 0usize;
        let mut blk_idx = 0u64;
        while pos < file_bytes.len() {
            let take = (file_bytes.len() - pos).min(BLOCK_SIZE);
            let mut blk = [0u8; BLOCK_SIZE];
            blk[..take].copy_from_slice(&file_bytes[pos..pos + take]);
            let end_sz = (pos + take) as u64;
            let c = {
                let mut ctx =
                    CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
                cow_write_block(&fd, blk_idx, &blk, Some(end_sz), &mut ctx).unwrap()
            };
            for bp in &c.freed {
                if !bp.is_hole() {
                    allocator
                        .free_immediate(Extent::new(bp.offset_blocks, 1).unwrap())
                        .unwrap();
                }
            }
            fd = c.dnode;
            pos += take;
            blk_idx += 1;
        }
        fd.nlink = 1;
        objset
            .update_dnode(file, fd, &mut dev, &mut cache, &layout)
            .unwrap();
    } else {
        let mut fd = objset
            .get_dnode_checked(file, &mut dev, &mut cache, &layout)
            .unwrap();
        fd.nlink = 1;
        objset
            .update_dnode(file, fd, &mut dev, &mut cache, &layout)
            .unwrap();
    }

    let entry = dir::DirEntry::new(b"f".to_vec(), file, dir::DirEntryKind::FileData).unwrap();
    let dir_bytes = dir::encode_dir_entries(&[entry]).unwrap();
    let mut dir_blk = [0u8; BLOCK_SIZE];
    dir_blk[..dir_bytes.len()].copy_from_slice(&dir_bytes);
    let rd = objset
        .get_dnode_checked(root, &mut dev, &mut cache, &layout)
        .unwrap();
    let rc = {
        let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
        cow_write_block(&rd, 0, &dir_blk, Some(dir_bytes.len() as u64), &mut ctx).unwrap()
    };
    let mut rd = rc.dnode;
    rd.nlink = 2;
    objset
        .update_dnode(root, rd, &mut dev, &mut cache, &layout)
        .unwrap();
    objset
        .set_root_dir(root, &mut dev, &mut cache, &layout)
        .unwrap();

    customize(
        &mut objset,
        &mut allocator,
        &mut cache,
        &mut dev,
        &layout,
        root,
        file,
    );

    let os_commit = {
        let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
        objset.flush(&mut ctx).unwrap()
    };
    for bp in &os_commit.freed {
        if !bp.is_hole() {
            allocator
                .free_immediate(Extent::new(bp.offset_blocks, 1).unwrap())
                .unwrap();
        }
    }
    let (alloc_bp, _) = allocator.persist(&layout, txg, &mut dev).unwrap();
    dev.flush().unwrap();
    let ub = Uberblock::new(txg, 0, layout, DEFAULT_LOG_KEY, os_commit.root_bp, alloc_bp);
    write_uberblock_slot(&mut dev, layout, &ub).unwrap();
    dev.flush().unwrap();
    dev.sync_and_close().unwrap();
    layout
}

#[test]
fn rejects_huge_hole_size_mode_mismatch_and_empty_symlink() {
    let tmp = TempDir::new("bounds");

    // 1. size = 1 << 60 hole-root must fail instantaneously with InvalidObject.
    let huge = tmp.path().join("huge.img");
    build_one_file_image(&huge, 128, &[], |objset, _, cache, dev, layout, _, file| {
        let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
        fd.size = 1u64 << 60;
        objset.update_dnode(file, fd, dev, cache, layout).unwrap();
    });
    assert!(matches!(
        verify_image(&huge, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));

    // 2. Wrong file-type bits in mode (Directory mode on FileData).
    let bad_mode = tmp.path().join("bad_mode.img");
    build_one_file_image(
        &bad_mode,
        128,
        b"hi",
        |objset, _, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            fd.mode = 0o040_644;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&bad_mode, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));

    // 3. Stray high bits outside 0o177777 in mode.
    let stray_mode = tmp.path().join("stray_mode.img");
    build_one_file_image(
        &stray_mode,
        128,
        b"hi",
        |objset, _, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            fd.mode = 0o100_644 | 0x8000_0000;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&stray_mode, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));

    // 4. Empty symlink target rejected cleanly.
    let empty_sym = tmp.path().join("empty_sym.img");
    let layout = PoolLayout::new(UBERBLOCK_RING_SLOTS * 2 + 8 + 128, 8).unwrap();
    {
        let mut dev = FileBlockDev::create(&empty_sym, layout.total_blocks(), true).unwrap();
        let mut objset = ObjSet::empty();
        let mut allocator = PoolAllocator::new_empty_pool(&layout);
        let mut cache = BlockCache::new(32).unwrap();
        let txg = Txg::new(1);
        let root = objset
            .alloc_object(
                ObjectType::Directory,
                0o040_755,
                0,
                0,
                0,
                &mut dev,
                &mut cache,
                &layout,
            )
            .unwrap();
        let sym = objset
            .alloc_object(
                ObjectType::Symlink,
                0o120_777,
                0,
                0,
                0,
                &mut dev,
                &mut cache,
                &layout,
            )
            .unwrap();
        let mut sd = objset
            .get_dnode_checked(sym, &mut dev, &mut cache, &layout)
            .unwrap();
        sd.nlink = 1;
        sd.size = 0;
        objset
            .update_dnode(sym, sd, &mut dev, &mut cache, &layout)
            .unwrap();
        let entry = dir::DirEntry::new(b"s".to_vec(), sym, dir::DirEntryKind::Symlink).unwrap();
        let dir_bytes = dir::encode_dir_entries(&[entry]).unwrap();
        let mut dir_blk = [0u8; BLOCK_SIZE];
        dir_blk[..dir_bytes.len()].copy_from_slice(&dir_bytes);
        let rd = objset
            .get_dnode_checked(root, &mut dev, &mut cache, &layout)
            .unwrap();
        let rc = {
            let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
            cow_write_block(&rd, 0, &dir_blk, Some(dir_bytes.len() as u64), &mut ctx).unwrap()
        };
        let mut rd = rc.dnode;
        rd.nlink = 2;
        objset
            .update_dnode(root, rd, &mut dev, &mut cache, &layout)
            .unwrap();
        objset
            .set_root_dir(root, &mut dev, &mut cache, &layout)
            .unwrap();
        let os_commit = {
            let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
            objset.flush(&mut ctx).unwrap()
        };
        let (alloc_bp, _) = allocator.persist(&layout, txg, &mut dev).unwrap();
        dev.flush().unwrap();
        let ub = Uberblock::new(txg, 0, layout, DEFAULT_LOG_KEY, os_commit.root_bp, alloc_bp);
        write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        dev.flush().unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&empty_sym, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));
}

#[test]
fn verify_rejects_every_structural_defect_variant() {
    let tmp = TempDir::new("mutants");

    // 1. NonCanonicalHeight (nlevels = 2 on a 1-block file).
    let non_canon = tmp.path().join("non_canon.img");
    build_one_file_image(
        &non_canon,
        128,
        b"abc",
        |objset, allocator, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
            ptrs[0] = fd.root_bp;
            let enc = encode_indirect_block(&ptrs, false).unwrap();
            let snapfs_core::EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } = enc
            else {
                panic!("expected Stored indirect block");
            };
            let new_blk = allocator.allocate_one().unwrap();
            dev.write_blocks(new_blk, enc.io_block().unwrap()).unwrap();
            fd.root_bp = BlkPtr {
                offset_blocks: new_blk,
                birth_txg: Txg::new(1),
                phys_len_sectors,
                compression,
                level: 1,
                obj_type: ObjectType::FileData.as_u8(),
                phys_blake3,
                logical_blake3,
            };
            fd.nlevels = 2;
            fd.used_blocks = 2;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&non_canon, &VerifyOptions::default()),
        Err(ToolsError::NonCanonicalHeight {
            nlevels: 2,
            expected: 1,
            ..
        })
    ));

    // 2. UsedBlocksMismatch.
    let used_bad = tmp.path().join("used_bad.img");
    build_one_file_image(
        &used_bad,
        128,
        b"abc",
        |objset, _, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            fd.used_blocks = 9;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&used_bad, &VerifyOptions::default()),
        Err(ToolsError::UsedBlocksMismatch {
            dnode_used: 9,
            actual_used: 1,
            ..
        })
    ));

    // 3. AllHoleIndirect.
    let all_hole = tmp.path().join("all_hole.img");
    build_one_file_image(
        &all_hole,
        128,
        b"abc",
        |objset, allocator, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            let old_leaf = fd.root_bp.offset_blocks;
            allocator
                .free_immediate(Extent::new(old_leaf, 1).unwrap())
                .unwrap();
            let ind_blk = allocator.allocate_one().unwrap();
            let raw = [0u8; BLOCK_SIZE];
            let phys = snapfs_core::phys_blake3_128(&raw);
            let logical = snapfs_core::logical_blake3_ptr_entries(
                snapfs_core::DOMAIN_PTR_BLOCK,
                &[BlkPtr::hole(); BLKPTRS_PER_INDIRECT],
            );
            dev.write_blocks(ind_blk, &raw).unwrap();
            fd.root_bp = BlkPtr {
                offset_blocks: ind_blk,
                birth_txg: Txg::new(1),
                phys_len_sectors: 8,
                compression: Compression::None,
                level: 1,
                obj_type: ObjectType::FileData.as_u8(),
                phys_blake3: phys,
                logical_blake3: logical,
            };
            fd.nlevels = 2;
            fd.used_blocks = 1;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&all_hole, &VerifyOptions::default()),
        Err(ToolsError::AllHoleIndirect { level: 1, .. })
    ));

    // 4. NonZeroTailPadding.
    let tail_bad = tmp.path().join("tail_bad.img");
    build_one_file_image(
        &tail_bad,
        128,
        b"abc",
        |objset, _, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            // Shrink size from 3 to 2 without zeroing byte index 2.
            fd.size = 2;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&tail_bad, &VerifyOptions::default()),
        Err(ToolsError::NonZeroTailPadding { block_idx: 0, .. })
    ));

    // 5. LinkCountMismatch.
    let nlink_bad = tmp.path().join("nlink_bad.img");
    build_one_file_image(
        &nlink_bad,
        128,
        b"abc",
        |objset, _, cache, dev, layout, _, file| {
            let mut fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            fd.nlink = 5;
            objset.update_dnode(file, fd, dev, cache, layout).unwrap();
        },
    );
    assert!(matches!(
        verify_image(&nlink_bad, &VerifyOptions::default()),
        Err(ToolsError::LinkCountMismatch {
            expected: 1,
            found: 5,
            ..
        })
    ));

    // 6. UnreachableObjects (allocated live object not linked in any dir, with
    //    object_count tampered to match reachable count so the orphan check fires).
    let orphan_img = tmp.path().join("orphan.img");
    let orphan_layout = build_one_file_image(
        &orphan_img,
        128,
        b"abc",
        |objset, _, cache, dev, layout, _, _| {
            let _orphan = objset
                .alloc_object(ObjectType::FileData, 0o100_644, 0, 0, 0, dev, cache, layout)
                .unwrap();
        },
    );
    {
        let mut dev = FileBlockDev::open_read_write(&orphan_img).unwrap();
        let mut ub_buf = [0u8; BLOCK_SIZE];
        dev.read_blocks(BlockId::new(1), &mut ub_buf).unwrap();
        let mut ub = Uberblock::decode(&ub_buf).unwrap();
        let mut raw_root = [0u8; BLOCK_SIZE];
        dev.read_blocks(ub.root_bp.offset_blocks, &mut raw_root)
            .unwrap();
        let mut os_root = snapfs_core::ObjSetRoot::decode(&raw_root).unwrap();
        os_root.object_count = 2;
        let new_raw = os_root.to_bytes().unwrap();
        let enc = snapfs_core::encode_data_block(&new_raw, false);
        let snapfs_core::EncodedBlock::Stored { phys_blake3, .. } = enc else {
            panic!("expected Stored ObjSetRoot");
        };
        dev.write_blocks(ub.root_bp.offset_blocks, enc.io_block().unwrap())
            .unwrap();
        ub.root_bp.phys_blake3 = phys_blake3;
        ub.root_bp.logical_blake3 = os_root.logical_blake3().unwrap();
        write_uberblock_slot(&mut dev, orphan_layout, &ub).unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&orphan_img, &VerifyOptions::default()),
        Err(ToolsError::UnreachableObjects { count: 1, .. })
    ));

    // 7. BlockConservationMismatch (leak 1 allocated block not in any tree or free list).
    let leak_img = tmp.path().join("leak.img");
    build_one_file_image(&leak_img, 128, b"abc", |_, allocator, _, _, _, _, _| {
        let _leaked = allocator.allocate_one().unwrap();
    });
    assert!(matches!(
        verify_image(&leak_img, &VerifyOptions::default()),
        Err(ToolsError::BlockConservationMismatch { .. })
    ));

    // 8. DoubleAllocatedBlock (two files pointing to the same leaf block).
    let dup_img = tmp.path().join("dup_blk.img");
    build_one_file_image(
        &dup_img,
        128,
        b"abc",
        |objset, allocator, cache, dev, layout, root, file| {
            let fd = objset.get_dnode_checked(file, dev, cache, layout).unwrap();
            let f2 = objset
                .alloc_object(ObjectType::FileData, 0o100_644, 0, 0, 0, dev, cache, layout)
                .unwrap();
            let mut f2d = objset.get_dnode_checked(f2, dev, cache, layout).unwrap();
            f2d.nlink = 1;
            f2d.size = fd.size;
            f2d.used_blocks = fd.used_blocks;
            f2d.root_bp = fd.root_bp; // aliased physical block!
            objset.update_dnode(f2, f2d, dev, cache, layout).unwrap();

            let e1 = dir::DirEntry::new(b"f".to_vec(), file, dir::DirEntryKind::FileData).unwrap();
            let e2 = dir::DirEntry::new(b"g".to_vec(), f2, dir::DirEntryKind::FileData).unwrap();
            let dbytes = dir::encode_dir_entries(&[e1, e2]).unwrap();
            let mut blk = [0u8; BLOCK_SIZE];
            blk[..dbytes.len()].copy_from_slice(&dbytes);
            let rd = objset.get_dnode_checked(root, dev, cache, layout).unwrap();
            let rc = {
                let mut ctx = CowCtx::new(layout, Txg::new(1), false, dev, cache, allocator);
                cow_write_block(&rd, 0, &blk, Some(dbytes.len() as u64), &mut ctx).unwrap()
            };
            for bp in &rc.freed {
                if !bp.is_hole() {
                    allocator
                        .free_immediate(Extent::new(bp.offset_blocks, 1).unwrap())
                        .unwrap();
                }
            }
            objset
                .update_dnode(root, rc.dnode, dev, cache, layout)
                .unwrap();
        },
    );
    assert!(matches!(
        verify_image(&dup_img, &VerifyOptions::default()),
        Err(ToolsError::DoubleAllocatedBlock { .. })
    ));

    // 9. ObjectCountMismatch (tamper ObjSetRoot::object_count while keeping checksum valid).
    let cnt_img = tmp.path().join("obj_count.img");
    let cnt_layout = build_one_file_image(&cnt_img, 128, b"abc", |_, _, _, _, _, _, _| {});
    {
        let mut dev = FileBlockDev::open_read_write(&cnt_img).unwrap();
        let mut ub_buf = [0u8; BLOCK_SIZE];
        dev.read_blocks(BlockId::new(1), &mut ub_buf).unwrap();
        let mut ub = Uberblock::decode(&ub_buf).unwrap();
        let mut raw_root = [0u8; BLOCK_SIZE];
        dev.read_blocks(ub.root_bp.offset_blocks, &mut raw_root)
            .unwrap();
        let mut os_root =
            snapfs_core::ObjSetRoot::decode(&raw_root).expect("decode uncompressed ObjSetRoot");
        os_root.object_count = 99;
        let new_raw = os_root.to_bytes().unwrap();
        let enc = snapfs_core::encode_data_block(&new_raw, false);
        let snapfs_core::EncodedBlock::Stored { phys_blake3, .. } = enc else {
            panic!("expected Stored ObjSetRoot block");
        };
        dev.write_blocks(ub.root_bp.offset_blocks, enc.io_block().unwrap())
            .unwrap();
        ub.root_bp.phys_blake3 = phys_blake3;
        ub.root_bp.logical_blake3 = os_root.logical_blake3().unwrap();
        write_uberblock_slot(&mut dev, cnt_layout, &ub).unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&cnt_img, &VerifyOptions::default()),
        Err(ToolsError::ObjectCountMismatch {
            header: 99,
            reachable: 2,
        })
    ));
}

#[test]
fn verify_rejects_deadlist_entry_marked_free() {
    let tmp = TempDir::new("dl_free");
    let img = tmp.path().join("dl_free.img");
    let size_bytes = pool_bytes(8, 128);
    let total_blocks = size_bytes / BLOCK_SIZE as u64;
    let layout = PoolLayout::new(total_blocks, 8).unwrap();
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;
    mkfs_image(&img, &opts).unwrap();

    // Create a snapshot and attach a crafted deadlist leaf referencing a free block.
    let mut dev = FileBlockDev::open_read_write(&img).unwrap();
    let mut raw = [0u8; BLOCK_SIZE];
    dev.read_blocks(BlockId::new(1), &mut raw).unwrap();
    let mut ub = Uberblock::decode(&raw).unwrap();
    let mut alloc = PoolAllocator::load_from_disk(&layout, ub.alloc_tree_bp, &mut dev).unwrap();
    // Pick the highest free block so lowest-LBA alloc.persist does not consume it.
    let dl_blk = alloc.allocate_one().unwrap();
    let last_ext = *alloc.allocatable_extents().last().unwrap();
    let free_target = BlockId::new(last_ext.end_block().unwrap().get() - 1);
    assert_ne!(free_target, dl_blk);
    let fake_bp = BlkPtr {
        offset_blocks: free_target,
        birth_txg: Txg::new(1),
        phys_len_sectors: 8,
        compression: Compression::None,
        level: 0,
        obj_type: ObjectType::FileData.as_u8(),
        phys_blake3: [0x11; 16],
        logical_blake3: [0x22; 16],
    };
    let mut dl_raw = [0u8; BLOCK_SIZE];
    encode_deadlist_leaf(&[fake_bp], &mut dl_raw).unwrap();
    dev.write_blocks(dl_blk, &dl_raw).unwrap();
    let dl_bp = BlkPtr {
        offset_blocks: dl_blk,
        birth_txg: Txg::new(1),
        phys_len_sectors: 8,
        compression: Compression::None,
        level: 0,
        obj_type: ObjectType::Deadlist.as_u8(),
        phys_blake3: snapfs_core::phys_blake3_128(&dl_raw),
        logical_blake3: snapfs_core::logical_blake3_leaf(&dl_raw),
    };
    let (new_alloc_bp, _) = alloc.persist(&layout, Txg::new(2), &mut dev).unwrap();
    assert!(alloc.is_on_disk_free(free_target));
    ub.txg = Txg::new(2);
    ub.alloc_tree_bp = new_alloc_bp;
    ub.snapshot_count = 1;
    ub.snapshots[0] = SnapshotSlot::new(1, Txg::new(1), "s1", ub.root_bp, dl_bp).unwrap();
    write_uberblock_slot(&mut dev, layout, &ub).unwrap();
    dev.sync_and_close().unwrap();

    assert!(matches!(
        verify_image(&img, &VerifyOptions::default()),
        Err(ToolsError::BlockOverlapWithFree { .. })
    ));
}

#[test]
fn deep_dir_tree_2050_levels_builds_verifies_and_compares() {
    let tmp = TempDir::new("deep");

    // 1. Host directory tree of 1,000 nested "a" dirs (fits inside Linux PATH_MAX = 4096).
    let src = tmp.path().join("src");
    let mut cur = src.clone();
    let host_depth = 1000usize;
    for _ in 0..host_depth {
        cur.push("a");
    }
    fs::create_dir_all(&cur).unwrap();
    fs::write(cur.join("leaf.txt"), b"bottom of 1000 host dirs").unwrap();

    let host_img = tmp.path().join("deep_host.img");
    let mut opts = BuildImageOptions::new(pool_bytes(8, 2048));
    opts.log_blocks = 8;
    let summary = build_image_from_dir(&src, &host_img, &opts).unwrap();
    assert_eq!(summary.dirs, host_depth as u64 + 1);
    assert_eq!(summary.files, 1);

    let report = compare_image_to_dir(&host_img, &src, &VerifyOptions::default()).unwrap();
    assert_eq!(report.dirs, summary.dirs);
    assert_eq!(report.files, 1);
    assert_eq!(report.logical_digest, summary.logical_digest);

    // 2. SnapFS image with 2,050 nested directories (exceeding Linux PATH_MAX)
    //    verifies iterative walk_namespace_iterative has zero stack recursion.
    let img_2050 = tmp.path().join("deep_2050.img");
    let depth = 2050usize;
    let layout = PoolLayout::new(UBERBLOCK_RING_SLOTS * 2 + 8 + 4096, 8).unwrap();
    {
        let mut dev = FileBlockDev::create(&img_2050, layout.total_blocks(), true).unwrap();
        let mut objset = ObjSet::empty();
        let mut allocator = PoolAllocator::new_empty_pool(&layout);
        let mut cache = BlockCache::new(32).unwrap();
        let txg = Txg::new(1);

        let mut handles = Vec::with_capacity(depth + 1);
        for _ in 0..=depth {
            let h = objset
                .alloc_object(
                    ObjectType::Directory,
                    0o040_755,
                    0,
                    0,
                    0,
                    &mut dev,
                    &mut cache,
                    &layout,
                )
                .unwrap();
            handles.push(h);
        }
        // Link handles[i] -> handles[i + 1] via entry "d".
        for i in 0..depth {
            let entry =
                dir::DirEntry::new(b"d".to_vec(), handles[i + 1], dir::DirEntryKind::Directory)
                    .unwrap();
            let dbytes = dir::encode_dir_entries(&[entry]).unwrap();
            let mut blk = [0u8; BLOCK_SIZE];
            blk[..dbytes.len()].copy_from_slice(&dbytes);
            let dnode = objset
                .get_dnode_checked(handles[i], &mut dev, &mut cache, &layout)
                .unwrap();
            let c = {
                let mut ctx =
                    CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
                cow_write_block(&dnode, 0, &blk, Some(dbytes.len() as u64), &mut ctx).unwrap()
            };
            let mut d = c.dnode;
            d.nlink = 3; // "." + parent + 1 child subdir
            objset
                .update_dnode(handles[i], d, &mut dev, &mut cache, &layout)
                .unwrap();
        }
        let mut last = objset
            .get_dnode_checked(handles[depth], &mut dev, &mut cache, &layout)
            .unwrap();
        last.nlink = 2;
        objset
            .update_dnode(handles[depth], last, &mut dev, &mut cache, &layout)
            .unwrap();
        objset
            .set_root_dir(handles[0], &mut dev, &mut cache, &layout)
            .unwrap();
        let os_commit = {
            let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
            objset.flush(&mut ctx).unwrap()
        };
        for bp in &os_commit.freed {
            if !bp.is_hole() {
                allocator
                    .free_immediate(Extent::new(bp.offset_blocks, 1).unwrap())
                    .unwrap();
            }
        }
        let (alloc_bp, _) = allocator.persist(&layout, txg, &mut dev).unwrap();
        dev.flush().unwrap();
        let ub = Uberblock::new(txg, 0, layout, DEFAULT_LOG_KEY, os_commit.root_bp, alloc_bp);
        write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        dev.flush().unwrap();
        dev.sync_and_close().unwrap();
    }
    let rep_2050 = verify_image(&img_2050, &VerifyOptions::default()).unwrap();
    assert_eq!(rep_2050.dirs, depth as u64 + 1);
    assert_eq!(rep_2050.files, 0);
}

#[test]
fn build_image_rejects_self_ingestion_and_matches_snapfs_logical_digest() {
    let tmp = TempDir::new("self_ingest");
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("sub/a.txt"), b"parity payload\n").unwrap();

    let inside_img = src.join("sub/out.img");
    let size_bytes = pool_bytes(8, 128);
    let mut opts = BuildImageOptions::new(size_bytes);
    opts.log_blocks = 8;
    let err = build_image_from_dir(&src, &inside_img, &opts).unwrap_err();
    assert!(matches!(err, ToolsError::SelfIngestion { .. }), "got {err}");
    assert!(!inside_img.exists());

    // Build equivalent tree with SnapFs and verify pending_log_records reporting on fsync.
    let fs_img = tmp.path().join("fs.img");
    let mut mk = MkfsOptions::new(size_bytes);
    mk.log_blocks = 8;
    mkfs_image(&fs_img, &mk).unwrap();
    let layout = PoolLayout::new(size_bytes / BLOCK_SIZE as u64, 8).unwrap();
    let dev = FileBlockDev::open_read_write(&fs_img).unwrap();
    let mut fs =
        snapfs_core::SnapFs::open_with_session_key(dev, layout, None, [0x77; 32], 32, true, 1_000)
            .unwrap()
            .expect("open SnapFs");
    let sub = fs
        .mkdir(fs.root(), b"sub", CreateAttrs::new(0o040_755, 0, 0, 1_001))
        .unwrap();
    let f = fs
        .create(sub, b"a.txt", CreateAttrs::new(0o100_644, 0, 0, 1_002))
        .unwrap();
    fs.write(f, 0, b"parity payload\n", 1_003).unwrap();
    // Sync commits durable state first.
    fs.sync(1_004).unwrap();
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    // Now compare digest and file stats with build-image.
    let tool_img = tmp.path().join("tool.img");
    let bsum = build_image_from_dir(&src, &tool_img, &opts).unwrap();
    let v_tool = verify_image(&tool_img, &VerifyOptions::default()).unwrap();
    let v_fs = verify_image(&fs_img, &VerifyOptions::default()).unwrap();
    assert_eq!(v_tool.files, v_fs.files);
    assert_eq!(v_tool.dirs, v_fs.dirs);
    assert_eq!(v_tool.total_bytes, v_fs.total_bytes);
    assert_eq!(v_tool.logical_digest, bsum.logical_digest);
    assert!(v_fs.intent_log_clean);
    assert_eq!(v_fs.pending_log_records, 0);

    // Append an fsync-only write and verify report flags pending_log_records > 0.
    let dev = FileBlockDev::open_read_write(&fs_img).unwrap();
    let mut fs =
        snapfs_core::SnapFs::open_with_session_key(dev, layout, None, [0x88; 32], 32, true, 2_000)
            .unwrap()
            .expect("reopen SnapFs");
    let entry = fs.lookup_path(b"/sub/a.txt").unwrap();
    fs.write(entry.handle, 0, b"log-only update", 2_001)
        .unwrap();
    let r = fs.fsync(entry.handle, 2_002).unwrap();
    assert!(!r.wrote_uberblock, "small write must land in intent log");
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    let v_logged = verify_image(&fs_img, &VerifyOptions::default()).unwrap();
    assert!(v_logged.intent_log_clean);
    assert!(v_logged.pending_log_records > 0);
}

#[test]
fn cli_duplicate_flags_end_of_flags_and_broken_stdout() {
    let tmp = TempDir::new("cli_hardening");
    let dash_img = tmp.path().join("-weird.img");

    // Duplicate --size / --log-blocks rejected with exit code 2.
    for args in [
        vec!["mkfs", "a.img", "--size", "1MiB", "--size", "2MiB"],
        vec![
            "mkfs",
            "a.img",
            "--size",
            "1MiB",
            "--log-blocks",
            "8",
            "--log-blocks",
            "8",
        ],
        vec!["verify", "a.img", "--compare", "d1", "--compare", "d2"],
    ] {
        let out = Command::new(bin_path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
    }

    // `--` separator allows image filenames starting with '-'.
    let ok = Command::new(bin_path())
        .args(["mkfs", "--size", "1MiB", "--log-blocks", "8", "--"])
        .arg(&dash_img)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Unwritable stdout returns exit code 1 cleanly (not panic exit 101).
    // Prefer /dev/full for a deterministic write failure (ENOSPC) without racing
    // against closing a pipe's read end before the child writes `--help`.
    let status = match fs::OpenOptions::new().write(true).open("/dev/full") {
        Ok(dev_full) => Command::new(bin_path())
            .args(["--help"])
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .status()
            .unwrap(),
        Err(_) => {
            let mut child = Command::new(bin_path())
                .args(["--help"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdout.take());
            child.wait().unwrap()
        }
    };
    assert_eq!(status.code(), Some(1));
}

#[test]
fn verify_memoizes_diamond_shared_snapshot_indirect_blocks() {
    let tmp = TempDir::new("diamond_snap");
    let img = tmp.path().join("diamond.img");
    let size_bytes = pool_bytes(8, 256);
    let total_blocks = size_bytes / BLOCK_SIZE as u64;
    let layout = PoolLayout::new(total_blocks, 8).unwrap();
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;
    mkfs_image(&img, &opts).unwrap();

    // Create a height-2 file (block 65 non-zero) and take 3 snapshots sharing its
    // indirect & leaf blocks via CoW while modifying only block 0 between snapshots.
    let dev = FileBlockDev::open_read_write(&img).unwrap();
    let mut fs = snapfs_core::SnapFs::open(dev, layout, None, 32, false)
        .unwrap()
        .expect("open SnapFs");
    let fh = fs
        .create(fs.root(), b"big.bin", CreateAttrs::new(0o100_644, 0, 0, 1))
        .unwrap();
    let payload = vec![0x5Au8; BLOCK_SIZE];
    fs.write(fh, 65 * BLOCK_SIZE as u64, &payload, 2).unwrap();
    fs.sync(3).unwrap();
    fs.pool_mut().create_snapshot("s1").unwrap();
    fs.write(fh, 0, &[0x11u8; 64], 4).unwrap();
    fs.sync(5).unwrap();
    fs.pool_mut().create_snapshot("s2").unwrap();
    fs.write(fh, 0, &[0x22u8; 64], 6).unwrap();
    fs.sync(7).unwrap();
    fs.pool_mut().create_snapshot("s3").unwrap();
    fs.write(fh, 0, &[0x33u8; 64], 8).unwrap();
    fs.sync(9).unwrap();
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    let rep = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(rep.snapshot_count, 3);
    assert_eq!(rep.used_blocks + rep.free_blocks, rep.data_blocks);
}

#[test]
fn compare_detects_same_size_content_and_dir_mode_mismatch() {
    let tmp = TempDir::new("cmp_extra");
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("sub/file.txt"), b"AAAA").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(src.join("sub/file.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    }

    let img = tmp.path().join("img.snapfs");
    let mut opts = BuildImageOptions::new(pool_bytes(8, 128));
    opts.log_blocks = 8;
    build_image_from_dir(&src, &img, &opts).unwrap();
    compare_image_to_dir(&img, &src, &VerifyOptions::default()).unwrap();

    // Same-size different content.
    fs::write(src.join("sub/file.txt"), b"AAAB").unwrap();
    assert!(matches!(
        compare_image_to_dir(&img, &src, &VerifyOptions::default()),
        Err(ToolsError::CompareMismatch(_))
    ));
    fs::write(src.join("sub/file.txt"), b"AAAA").unwrap();

    // Directory mode mismatch (0o750 vs 0o755).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            compare_image_to_dir(&img, &src, &VerifyOptions::default()),
            Err(ToolsError::CompareMismatch(_))
        ));
    }
}
