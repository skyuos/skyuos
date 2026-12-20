//! Integration crash-recovery tests for `snapfs_core::recv` using `SimBlockDev`.

#![forbid(unsafe_code)]

use snapfs_core::{
    encode_stream, recv_bytes, recv_stream, send_full, EncodedStreamSink, ObjectType, Pool,
    PoolLayout, RecvError, RecvOptions, StreamHeader, StreamRecord, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
};
use snapfs_sim::{FaultPlan, SimBlockDev, SubsetPolicy};

fn test_layout(data_blocks: u64) -> PoolLayout {
    let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
    PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid layout")
}

fn fill_block(seed: u8) -> Box<[u8; BLOCK_SIZE]> {
    let mut buf = Box::new([0u8; BLOCK_SIZE]);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = seed.wrapping_add((i / 32) as u8).max(1);
    }
    buf
}

#[test]
fn sim_recv_crash_every_boundary_recovers_old_or_new_intact() {
    let layout = test_layout(256);

    // Build target dataset B (object 1 = "new", object 2 = "second").
    let mut sender_dev = SimBlockDev::new(layout.total_blocks());
    let mut sender_pool = Pool::new_empty(layout, [0x22; 32], 32).unwrap();
    let s1 = sender_pool
        .alloc_object(&mut sender_dev, ObjectType::FileData, 0o100_644, 0, 0, 10)
        .unwrap();
    let s2 = sender_pool
        .alloc_object(&mut sender_dev, ObjectType::FileData, 0o100_644, 0, 0, 11)
        .unwrap();
    let new_data = fill_block(0x77);
    let second_data = fill_block(0x88);
    sender_pool
        .write_object_block(
            &mut sender_dev,
            s1,
            0,
            &new_data,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    sender_pool
        .write_object_block(
            &mut sender_dev,
            s2,
            0,
            &second_data,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    sender_pool
        .commit_txg(&mut sender_dev, 20, false, false)
        .unwrap();
    let target_logical = sender_pool.objset().root().logical_blake3().unwrap();

    let mut wire = Vec::new();
    let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
        wire.extend_from_slice(chunk);
        Ok(())
    });
    let root_bp = *sender_pool.objset().root_bp();
    send_full(
        &mut sender_dev,
        sender_pool.cache_mut(),
        &layout,
        &root_bp,
        [0xAB; 16],
        &mut sink,
    )
    .unwrap();

    // Base receiver pool A (TXG 1) has object 1 = "old".
    let mut dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut pool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
    let h1 = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let old_data = fill_block(0x33);
    pool.write_object_block(&mut dev, h1, 0, &old_data, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    pool.commit_txg(&mut dev, 10, false, false).unwrap();
    let old_logical = pool.objset().root().logical_blake3().unwrap();

    // Record every write and flush boundary during full-replace recv.
    dev.clear_recorder();
    dev.set_recording(true);
    let summary = recv_bytes(
        &mut pool,
        &mut dev,
        &wire,
        RecvOptions::full(None, false, 30),
    )
    .unwrap();
    assert_eq!(summary.root_logical_blake3, target_logical);

    // Every DropAll boundary image before the final durable flush must recover
    // to the intact old root (TXG 1) or intact new root (TXG 2).
    let drop_images = dev.enumerate_boundary_images(SubsetPolicy::DropAll);
    assert!(!drop_images.is_empty());
    let mut saw_old = false;
    let mut saw_new = false;
    for img in drop_images {
        let mut crash_dev = SimBlockDev::open_from_image(img).unwrap();
        let mut reopened = Pool::open(&mut crash_dev, layout, None, 32)
            .unwrap()
            .expect("valid uberblock");
        let logical = reopened.objset().root().logical_blake3().unwrap();
        if logical == old_logical {
            assert_eq!(reopened.committed_txg().get(), 1);
            let mut got = [0u8; BLOCK_SIZE];
            reopened
                .read_object_block(&mut crash_dev, h1, 0, &mut got)
                .unwrap();
            assert_eq!(got, *old_data);
            saw_old = true;
        } else {
            assert_eq!(logical, target_logical);
            assert_eq!(reopened.committed_txg().get(), 2);
            let mut got1 = [0u8; BLOCK_SIZE];
            let mut got2 = [0u8; BLOCK_SIZE];
            let r1 = reopened
                .objset()
                .read_dnode(
                    s1.id,
                    &mut crash_dev,
                    &mut snapfs_core::BlockCache::new(8).unwrap(),
                    &layout,
                )
                .unwrap()
                .unwrap();
            let r2 = reopened
                .objset()
                .read_dnode(
                    s2.id,
                    &mut crash_dev,
                    &mut snapfs_core::BlockCache::new(8).unwrap(),
                    &layout,
                )
                .unwrap()
                .unwrap();
            snapfs_core::read_object_block(
                &mut crash_dev,
                &mut snapfs_core::BlockCache::new(8).unwrap(),
                &layout,
                &r1,
                0,
                &mut got1,
            )
            .unwrap();
            snapfs_core::read_object_block(
                &mut crash_dev,
                &mut snapfs_core::BlockCache::new(8).unwrap(),
                &layout,
                &r2,
                0,
                &mut got2,
            )
            .unwrap();
            assert_eq!(got1, *new_data);
            assert_eq!(got2, *second_data);
            saw_new = true;
        }
    }
    assert!(saw_old && saw_new);

    // Every KeepAll write-boundary image must ALSO recover cleanly to old or new root.
    let keep_images = dev.enumerate_write_boundary_images();
    assert!(!keep_images.is_empty());
    for img in keep_images {
        let mut crash_dev = SimBlockDev::open_from_image(img).unwrap();
        let reopened = Pool::open(&mut crash_dev, layout, None, 32)
            .unwrap()
            .expect("valid uberblock");
        let logical = reopened.objset().root().logical_blake3().unwrap();
        assert!(logical == old_logical || logical == target_logical);
    }

    // Explicitly inject flush failure before Barrier #2 (new uberblock NOT durable)
    // and verify power loss recovers cleanly to the old root.
    for fail_flush_idx in [0usize, 1usize] {
        let mut fdev = SimBlockDev::new(layout.total_blocks());
        let mut fpool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
        let fh = fpool
            .alloc_object(&mut fdev, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        fpool
            .write_object_block(&mut fdev, fh, 0, &old_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        fpool.commit_txg(&mut fdev, 10, false, false).unwrap();

        let base_flush_ops = fdev.flush_ops();
        fdev.set_fault_plan(FaultPlan::none().with_rule(
            snapfs_sim::FaultTarget::Flush,
            base_flush_ops + fail_flush_idx,
            snapfs_core::BlockIoError::IoError,
        ));
        let err = recv_bytes(
            &mut fpool,
            &mut fdev,
            &wire,
            RecvOptions::full(None, false, 30),
        )
        .unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(fpool.state(), snapfs_core::VolumeState::Failed);

        fdev.crash_power_loss();
        fdev.reset_faults();
        let mut reopened = Pool::open(&mut fdev, layout, None, 32).unwrap().unwrap();
        assert_eq!(reopened.committed_txg().get(), 1);
        assert_eq!(
            reopened.objset().root().logical_blake3().unwrap(),
            old_logical
        );
        let mut got = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut fdev, fh, 0, &mut got)
            .unwrap();
        assert_eq!(got, *old_data);
    }

    // Replace object then fail digest check on SimBlockDev -> zero flushes, old root intact.
    let mut ddev = SimBlockDev::new(layout.total_blocks());
    let mut dpool = Pool::new_empty(layout, [0x11; 32], 32).unwrap();
    let dh = dpool
        .alloc_object(&mut ddev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    dpool
        .write_object_block(&mut ddev, dh, 0, &old_data, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    dpool.commit_txg(&mut ddev, 10, false, false).unwrap();
    let flushes_before = ddev.flush_ops();

    let bad_header = StreamHeader {
        lineage_id: [0xEE; 16],
        target_root_phys: [0; 16],
        target_root_logical: [0xBA; 16],
        base: None,
    };
    let bad_recs = vec![
        StreamRecord::Object {
            id: dh.id,
            obj_type: ObjectType::FileData,
            replace: true,
            nlevels: 1,
            mode: 0o100_644,
            size: BLOCK_SIZE as u64,
            uid: 0,
            gid: 0,
            nlink: 1,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        },
        StreamRecord::Write {
            id: dh.id,
            block_idx: 0,
            data: new_data,
        },
    ];
    let bad_wire = encode_stream(&bad_header, &bad_recs).unwrap();
    assert!(matches!(
        recv_stream(
            &mut dpool,
            &mut ddev,
            &bad_header,
            &bad_recs,
            RecvOptions::full(None, false, 30)
        ),
        Err(RecvError::TargetDigestMismatch { .. })
    ));
    assert_eq!(ddev.flush_ops(), flushes_before);
    assert!(matches!(
        recv_bytes(
            &mut dpool,
            &mut ddev,
            &bad_wire,
            RecvOptions::full(None, false, 30)
        ),
        Err(RecvError::TargetDigestMismatch { .. })
    ));
    ddev.crash_power_loss();
    let mut reopened = Pool::open(&mut ddev, layout, None, 32).unwrap().unwrap();
    let mut got = [0u8; BLOCK_SIZE];
    reopened
        .read_object_block(&mut ddev, dh, 0, &mut got)
        .unwrap();
    assert_eq!(got, *old_data);
}
