//! Unit and CLI integration tests for `snapfs-tools` (`FS28`).

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, ObjectType, PoolLayout, SnapFs, Txg,
    Uberblock, BLOCK_SIZE, DEFAULT_ROOT_MODE, UBERBLOCK_RING_SLOTS,
};
use snapfs_tools::{
    build_image_from_dir, compare_image_to_dir, mkfs_image, parse_size_bytes, verify_image,
    BuildImageOptions, FileBlockDev, MkfsOptions, ToolsError, VerifyOptions,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory guard using only `std` (zero external crates).
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("snapfs-tools-{label}-{pid}-{seq}"));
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

fn small_pool_bytes(log_blocks: u64, data_blocks: u64) -> u64 {
    (UBERBLOCK_RING_SLOTS * 2 + log_blocks + data_blocks) * BLOCK_SIZE as u64
}

fn deterministic_noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.push((z & 0xff) as u8);
    }
    out
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set_permissions");
}

#[cfg(unix)]
fn create_symlink(target: &Path, link_path: &Path) {
    std::os::unix::fs::symlink(target, link_path).expect("create symlink");
}

fn populate_sample_tree(root: &Path, reverse_order: bool) {
    fs::create_dir_all(root).unwrap();
    #[cfg(unix)]
    set_mode(root, 0o755);

    let sub_a = root.join("alpha");
    let sub_empty = root.join("empty_dir");
    let sub_deep = root.join("zeta/nested/deep");

    let make_dirs = || {
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_empty).unwrap();
        fs::create_dir_all(&sub_deep).unwrap();
        #[cfg(unix)]
        {
            set_mode(&sub_a, 0o700);
            set_mode(&sub_empty, 0o755);
            set_mode(&sub_deep, 0o750);
        }
    };

    let make_files = || {
        // Empty file (0 bytes).
        let empty = root.join("empty.bin");
        fs::write(&empty, []).unwrap();
        #[cfg(unix)]
        set_mode(&empty, 0o644);

        // Compressible text file with custom read-only mode.
        let readme = sub_a.join("readme.txt");
        let text = "SnapFS deterministic image test payload.\n".repeat(120);
        fs::write(&readme, text.as_bytes()).unwrap();
        #[cfg(unix)]
        set_mode(&readme, 0o444);

        // Executable script.
        let script = root.join("run.sh");
        fs::write(&script, b"#!/bin/sh\necho hello\n").unwrap();
        #[cfg(unix)]
        set_mode(&script, 0o755);

        // Sparse all-zero multi-block file (12 KiB).
        let zeros = sub_a.join("zeros.bin");
        fs::write(&zeros, vec![0u8; BLOCK_SIZE * 3]).unwrap();
        #[cfg(unix)]
        set_mode(&zeros, 0o600);

        // Multi-block incompressible file spanning 70 blocks (> 64 fan-out => nlevels = 2).
        let big = sub_deep.join("blob.bin");
        let big_data = deterministic_noise(BLOCK_SIZE * 70 + 137, 0x5A17_F528);
        fs::write(&big, &big_data).unwrap();
        #[cfg(unix)]
        set_mode(&big, 0o640);
    };

    #[cfg(unix)]
    let make_links = || {
        // Relative symlink to a sibling file.
        create_symlink(Path::new("alpha/readme.txt"), &root.join("link_rel"));
        // Dangling relative symlink.
        create_symlink(Path::new("../does/not/exist"), &sub_a.join("link_dangling"));
        // Absolute symlink pointing outside src_dir (must never be followed).
        create_symlink(
            Path::new("/definitely/outside/snapfs/host"),
            &root.join("link_abs"),
        );
        // Symlink to an internal directory (must not be recursed into).
        create_symlink(Path::new("../alpha"), &sub_deep.join("link_dir"));
    };

    if reverse_order {
        make_dirs();
        #[cfg(unix)]
        make_links();
        make_files();
    } else {
        make_dirs();
        make_files();
        #[cfg(unix)]
        make_links();
    }
}

fn flip_byte_in_file(path: &Path, offset: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0x55;
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn parse_size_bytes_valid_and_invalid() {
    assert_eq!(parse_size_bytes("4096").unwrap(), 4096);
    assert_eq!(parse_size_bytes("4096B").unwrap(), 4096);
    assert_eq!(parse_size_bytes("4k").unwrap(), 4096);
    assert_eq!(parse_size_bytes("64KiB").unwrap(), 64 * 1024);
    assert_eq!(parse_size_bytes("2 MiB").unwrap(), 2 * 1024 * 1024);
    assert_eq!(parse_size_bytes("4m").unwrap(), 4 * 1024 * 1024);
    assert_eq!(parse_size_bytes("1GiB").unwrap(), 1024 * 1024 * 1024);
    assert_eq!(parse_size_bytes("1TiB").unwrap(), 1024_u64.pow(4));
    assert_eq!(parse_size_bytes("512KB").unwrap(), 512_000);
    assert_eq!(parse_size_bytes("512MB").unwrap(), 512_000_000);

    for bad in [
        "",
        "   ",
        "0",
        "0MiB",
        "-4096",
        "4095",
        "1KB",
        "10XB",
        "MiB",
        "999999999999999999999999999999",
        "99999999TiB",
    ] {
        assert!(parse_size_bytes(bad).is_err(), "expected error for '{bad}'");
    }
}

#[test]
fn file_block_dev_rw_readonly_and_bounds() {
    let tmp = TempDir::new("dev");
    let img = tmp.path().join("dev.img");

    let mut dev = FileBlockDev::create(&img, 4, false).unwrap();
    assert_eq!(dev.num_blocks(), 4);
    assert_eq!(dev.byte_len(), 4 * BLOCK_SIZE as u64);
    assert!(!dev.is_read_only());

    // Refuse overwrite without force.
    assert!(matches!(
        FileBlockDev::create(&img, 4, false),
        Err(ToolsError::ImageAlreadyExists(_))
    ));

    let mut wbuf = [0u8; BLOCK_SIZE];
    wbuf[0] = 0xAB;
    wbuf[BLOCK_SIZE - 1] = 0xCD;
    dev.write_blocks(BlockId::new(2), &wbuf).unwrap();
    dev.flush().unwrap();

    // Alignment and bounds checks.
    assert_eq!(
        dev.read_blocks(BlockId::new(0), &mut []),
        Err(BlockIoError::InvalidBlockCount)
    );
    assert_eq!(
        dev.write_blocks(BlockId::new(0), &[0u8; 512]),
        Err(BlockIoError::UnalignedLength)
    );
    assert_eq!(
        dev.read_blocks(BlockId::new(4), &mut [0u8; BLOCK_SIZE]),
        Err(BlockIoError::OutOfBounds)
    );
    dev.sync_and_close().unwrap();

    let before = fs::read(&img).unwrap();
    let mut ro = FileBlockDev::open_read_only(&img).unwrap();
    assert!(ro.is_read_only());
    let mut rbuf = [0u8; BLOCK_SIZE];
    ro.read_blocks(BlockId::new(2), &mut rbuf).unwrap();
    assert_eq!(rbuf, wbuf);
    assert_eq!(
        ro.write_blocks(BlockId::new(0), &wbuf),
        Err(BlockIoError::NotSupported)
    );
    ro.flush().unwrap();
    drop(ro);
    assert_eq!(fs::read(&img).unwrap(), before);

    // Reject misaligned file, empty file, and directory.
    let bad = tmp.path().join("bad.img");
    fs::write(&bad, vec![0u8; BLOCK_SIZE + 7]).unwrap();
    assert!(matches!(
        FileBlockDev::open_read_only(&bad),
        Err(ToolsError::MisalignedImageSize { .. })
    ));

    let empty = tmp.path().join("empty.img");
    fs::write(&empty, []).unwrap();
    assert!(matches!(
        FileBlockDev::open_read_only(&empty),
        Err(ToolsError::ImageTooSmall { .. })
    ));

    assert!(matches!(
        FileBlockDev::open_read_only(tmp.path()),
        Err(ToolsError::NotARegularFile(_))
    ));
}

#[test]
fn mkfs_reopen_mutate_verify_and_overwrite_refusal() {
    let tmp = TempDir::new("mkfs");
    let img = tmp.path().join("pool.img");
    let size_bytes = small_pool_bytes(8, 128);
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;

    let summary = mkfs_image(&img, &opts).unwrap();
    assert_eq!(summary.committed_txg, Txg::new(1));
    assert_eq!(summary.log_blocks, 8);
    assert_eq!(summary.data_blocks, 128);
    assert_eq!(summary.used_blocks + summary.free_blocks, 128);

    // Refuses overwrite without --force and leaves bytes untouched.
    let original_bytes = fs::read(&img).unwrap();
    assert!(matches!(
        mkfs_image(&img, &opts),
        Err(ToolsError::ImageAlreadyExists(_))
    ));
    assert_eq!(fs::read(&img).unwrap(), original_bytes);

    // Failed --force with invalid size preserves the existing valid image.
    let mut bad_opts = MkfsOptions::new(BLOCK_SIZE as u64 * 10);
    bad_opts.log_blocks = 8;
    bad_opts.force = true;
    assert!(mkfs_image(&img, &bad_opts).is_err());
    assert_eq!(fs::read(&img).unwrap(), original_bytes);

    // Verify freshly formatted image.
    let report = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(report.files, 0);
    assert_eq!(report.dirs, 1);
    assert_eq!(report.symlinks, 0);
    assert_eq!(report.total_bytes, 0);
    assert_eq!(report.committed_txg, Txg::new(1));
    assert!(report.primary_ub_valid);
    assert!(report.mirror_ub_valid);
    assert_eq!(report.used_blocks + report.free_blocks, report.data_blocks);

    // Reopen via SnapFs, verify root attrs, mutate, sync, and re-verify.
    let layout = PoolLayout::new(size_bytes / BLOCK_SIZE as u64, 8).unwrap();
    let dev = FileBlockDev::open_read_write(&img).unwrap();
    let mut fs = SnapFs::open(dev, layout, None, 32, true)
        .unwrap()
        .expect("formatted image must reopen");
    let root_attr = fs.getattr(fs.root()).unwrap();
    assert_eq!(root_attr.obj_type, ObjectType::Directory);
    assert_eq!(root_attr.mode, DEFAULT_ROOT_MODE);
    assert_eq!(root_attr.nlink, 2);
    assert_eq!(root_attr.size, 0);

    let d = fs
        .mkdir(fs.root(), b"docs", CreateAttrs::new(0o040_755, 0, 0, 100))
        .unwrap();
    let f = fs
        .create(d, b"hello.txt", CreateAttrs::new(0o100_644, 0, 0, 101))
        .unwrap();
    let payload = b"hello from reopened SnapFS image!\n";
    fs.write(f, 0, payload, 102).unwrap();
    fs.sync(103).unwrap();
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    let report2 = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(report2.files, 1);
    assert_eq!(report2.dirs, 2);
    assert_eq!(report2.symlinks, 0);
    assert_eq!(report2.total_bytes, payload.len() as u64);
    assert!(report2.committed_txg > Txg::new(1));
    assert_eq!(
        report2.used_blocks + report2.free_blocks,
        report2.data_blocks
    );

    // Overwrite succeeds with --force.
    opts.force = true;
    let summary2 = mkfs_image(&img, &opts).unwrap();
    assert_eq!(summary2.committed_txg, Txg::new(1));
    let report3 = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(report3.files, 0);
    assert_eq!(report3.dirs, 1);

    // Dangling symlink is refused without --force.
    #[cfg(unix)]
    {
        let dangling = tmp.path().join("dangling.img");
        create_symlink(Path::new("/nonexistent/target"), &dangling);
        opts.force = false;
        assert!(matches!(
            mkfs_image(&dangling, &opts),
            Err(ToolsError::ImageAlreadyExists(_))
        ));
    }
}

#[test]
fn build_image_verify_compare_and_determinism() {
    let tmp = TempDir::new("build");
    let src1 = tmp.path().join("src1");
    let src2 = tmp.path().join("src2");
    populate_sample_tree(&src1, false);
    populate_sample_tree(&src2, true);

    let img1 = tmp.path().join("img1.snapfs");
    let img2 = tmp.path().join("img2.snapfs");
    let size_bytes = small_pool_bytes(8, 512);
    let mut opts = BuildImageOptions::new(size_bytes);
    opts.log_blocks = 8;

    let s1 = build_image_from_dir(&src1, &img1, &opts).unwrap();
    let s2 = build_image_from_dir(&src2, &img2, &opts).unwrap();

    assert_eq!(s1.files, 5);
    assert_eq!(s1.dirs, 6); // root, alpha, empty_dir, zeta, zeta/nested, zeta/nested/deep
    #[cfg(unix)]
    assert_eq!(s1.symlinks, 4);
    assert_eq!(s1.committed_txg, Txg::new(1));
    assert_eq!(s1.used_blocks + s1.free_blocks, s1.data_blocks);

    // Determinism: identical logical digest, objset digest, and exact raw bytes.
    assert_eq!(s1.logical_digest, s2.logical_digest);
    assert_eq!(s1.objset_logical_digest, s2.objset_logical_digest);
    let bytes1 = fs::read(&img1).unwrap();
    let bytes2 = fs::read(&img2).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "two build-image runs must be byte-identical"
    );

    // Verify + compare (and confirm verify never modifies image bytes).
    let report = compare_image_to_dir(&img1, &src1, &VerifyOptions::default()).unwrap();
    assert_eq!(report.logical_digest, s1.logical_digest);
    assert_eq!(report.objset_logical_digest, s1.objset_logical_digest);
    assert_eq!(report.files, s1.files);
    assert_eq!(report.dirs, s1.dirs);
    assert_eq!(report.symlinks, s1.symlinks);
    assert_eq!(report.total_bytes, s1.total_bytes);
    assert!(report.primary_ub_valid);
    assert!(report.mirror_ub_valid);
    assert_eq!(fs::read(&img1).unwrap(), bytes1);

    // Verify image mounts via SnapFs::open and reads back multi-block file verbatim.
    let layout = PoolLayout::new(size_bytes / BLOCK_SIZE as u64, 8).unwrap();
    let dev = FileBlockDev::open_read_only(&img1).unwrap();
    let mut mounted = SnapFs::open(dev, layout, None, 32, true)
        .unwrap()
        .expect("built image must mount in SnapFs::open");
    let entry = mounted.lookup_path(b"/zeta/nested/deep/blob.bin").unwrap();
    let attr = mounted.getattr(entry.handle).unwrap();
    let mut got = vec![0u8; attr.size as usize];
    let n = mounted.read(entry.handle, 0, &mut got).unwrap();
    assert_eq!(n, got.len());
    assert_eq!(got, deterministic_noise(BLOCK_SIZE * 70 + 137, 0x5A17_F528));
    drop(mounted);

    // Compare detects content mismatch.
    let orig_run = fs::read(src2.join("run.sh")).unwrap();
    fs::write(src2.join("run.sh"), b"#!/bin/sh\necho tampered\n").unwrap();
    assert!(matches!(
        compare_image_to_dir(&img1, &src2, &VerifyOptions::default()),
        Err(ToolsError::CompareMismatch(_))
    ));
    fs::write(src2.join("run.sh"), orig_run).unwrap();

    // Compare detects mode mismatch.
    #[cfg(unix)]
    {
        set_mode(&src2.join("run.sh"), 0o644);
        assert!(matches!(
            compare_image_to_dir(&img1, &src2, &VerifyOptions::default()),
            Err(ToolsError::CompareMismatch(_))
        ));
        set_mode(&src2.join("run.sh"), 0o755);

        // Compare detects symlink target mismatch.
        fs::remove_file(src2.join("link_rel")).unwrap();
        create_symlink(Path::new("other/target"), &src2.join("link_rel"));
        assert!(matches!(
            compare_image_to_dir(&img1, &src2, &VerifyOptions::default()),
            Err(ToolsError::CompareMismatch(_))
        ));
        fs::remove_file(src2.join("link_rel")).unwrap();
        create_symlink(Path::new("alpha/readme.txt"), &src2.join("link_rel"));
    }

    // Compare detects extra file.
    fs::write(src2.join("extra.txt"), b"x").unwrap();
    assert!(matches!(
        compare_image_to_dir(&img1, &src2, &VerifyOptions::default()),
        Err(ToolsError::CompareMismatch(_))
    ));
    fs::remove_file(src2.join("extra.txt")).unwrap();

    // Compare detects missing file.
    fs::remove_file(src2.join("empty.bin")).unwrap();
    assert!(matches!(
        compare_image_to_dir(&img1, &src2, &VerifyOptions::default()),
        Err(ToolsError::CompareMismatch(_))
    ));
}

#[test]
fn verify_detects_data_alloc_uberblock_truncation_and_alignment_corruption() {
    let tmp = TempDir::new("corrupt");
    let src = tmp.path().join("src");
    populate_sample_tree(&src, false);
    let img = tmp.path().join("base.img");
    let size_bytes = small_pool_bytes(8, 256);
    let mut opts = BuildImageOptions::new(size_bytes);
    opts.log_blocks = 8;
    let summary = build_image_from_dir(&src, &img, &opts).unwrap();
    let total_blocks = summary.total_blocks;

    // 1. Corrupt a non-zero data block inside the data region.
    let data_corrupt = tmp.path().join("data_corrupt.img");
    fs::copy(&img, &data_corrupt).unwrap();
    let layout = PoolLayout::new(total_blocks, 8).unwrap();
    let raw = fs::read(&data_corrupt).unwrap();
    let mut target_offset = None;
    for blk in layout.data_start().get()..layout.data_end().get() {
        let off = blk as usize * BLOCK_SIZE;
        if raw[off..off + BLOCK_SIZE].iter().any(|&b| b != 0) {
            target_offset = Some(off as u64 + 16);
            break;
        }
    }
    flip_byte_in_file(
        &data_corrupt,
        target_offset.expect("at least one data block"),
    );
    assert!(verify_image(&data_corrupt, &VerifyOptions::default()).is_err());

    // 1b. Corrupt the alloc_tree root block directly.
    let alloc_corrupt = tmp.path().join("alloc_corrupt.img");
    fs::copy(&img, &alloc_corrupt).unwrap();
    let ub_raw = &raw[BLOCK_SIZE..BLOCK_SIZE * 2];
    let ub = Uberblock::decode(ub_raw.try_into().unwrap()).unwrap();
    assert!(!ub.alloc_tree_bp.is_hole());
    flip_byte_in_file(
        &alloc_corrupt,
        ub.alloc_tree_bp.offset_blocks.get() * BLOCK_SIZE as u64 + 8,
    );
    assert!(verify_image(&alloc_corrupt, &VerifyOptions::default()).is_err());

    // 2. Corrupt primary uberblock slot 1 only -> falls back to valid mirror.
    let primary_corrupt = tmp.path().join("primary_corrupt.img");
    fs::copy(&img, &primary_corrupt).unwrap();
    flip_byte_in_file(&primary_corrupt, BLOCK_SIZE as u64 + 10);
    let rep = verify_image(&primary_corrupt, &VerifyOptions::default()).unwrap();
    assert!(!rep.primary_ub_valid);
    assert!(rep.mirror_ub_valid);

    // 3. Corrupt BOTH primary and mirror uberblock slot 1 -> NoValidUberblock.
    let both_corrupt = tmp.path().join("both_corrupt.img");
    fs::copy(&primary_corrupt, &both_corrupt).unwrap();
    let mirror_slot_1 = (total_blocks - UBERBLOCK_RING_SLOTS + 1) * BLOCK_SIZE as u64;
    flip_byte_in_file(&both_corrupt, mirror_slot_1 + 10);
    assert!(matches!(
        verify_image(&both_corrupt, &VerifyOptions::default()),
        Err(ToolsError::NoValidUberblock)
    ));

    // 4. Truncated (misaligned) image.
    let trunc_mis = tmp.path().join("trunc_mis.img");
    fs::copy(&img, &trunc_mis).unwrap();
    let f = OpenOptions::new().write(true).open(&trunc_mis).unwrap();
    f.set_len(size_bytes - 13).unwrap();
    drop(f);
    assert!(matches!(
        verify_image(&trunc_mis, &VerifyOptions::default()),
        Err(ToolsError::MisalignedImageSize { .. })
    ));

    // 5. Truncated (block-aligned) image.
    let trunc_blk = tmp.path().join("trunc_blk.img");
    fs::copy(&img, &trunc_blk).unwrap();
    let f = OpenOptions::new().write(true).open(&trunc_blk).unwrap();
    f.set_len(size_bytes - 40 * BLOCK_SIZE as u64).unwrap();
    drop(f);
    assert!(verify_image(&trunc_blk, &VerifyOptions::default()).is_err());

    // 6. Extended (misaligned) image.
    let extended = tmp.path().join("extended.img");
    fs::copy(&img, &extended).unwrap();
    let mut f = OpenOptions::new().append(true).open(&extended).unwrap();
    f.write_all(&[0x42]).unwrap();
    drop(f);
    assert!(matches!(
        verify_image(&extended, &VerifyOptions::default()),
        Err(ToolsError::MisalignedImageSize { .. })
    ));
}

#[test]
fn build_image_enospc_and_special_file_rejection_clean_up() {
    let tmp = TempDir::new("reject");

    // ENOSPC: image has only 64 data blocks, file needs 100 incompressible blocks.
    let enospc_src = tmp.path().join("enospc_src");
    fs::create_dir_all(&enospc_src).unwrap();
    fs::write(
        enospc_src.join("huge.bin"),
        deterministic_noise(BLOCK_SIZE * 100, 0xDEAD_BEEF),
    )
    .unwrap();
    let enospc_img = tmp.path().join("enospc.img");
    let mut opts = BuildImageOptions::new(small_pool_bytes(4, 64));
    opts.log_blocks = 4;
    let err = build_image_from_dir(&enospc_src, &enospc_img, &opts).unwrap_err();
    assert!(
        matches!(err, ToolsError::Cow(snapfs_core::CowError::NoSpace)),
        "expected NoSpace, got {err}"
    );
    assert!(
        !enospc_img.exists(),
        "partial image must be removed on ENOSPC"
    );

    // Not a directory.
    let not_dir = tmp.path().join("file.txt");
    fs::write(&not_dir, b"hi").unwrap();
    let out_img = tmp.path().join("out.img");
    assert!(matches!(
        build_image_from_dir(&not_dir, &out_img, &opts),
        Err(ToolsError::NotADirectory(_))
    ));
    assert!(!out_img.exists());

    // Special file (FIFO) rejection on Unix.
    #[cfg(unix)]
    {
        let fifo_src = tmp.path().join("fifo_src");
        fs::create_dir_all(&fifo_src).unwrap();
        let fifo_path = fifo_src.join("pipe");
        let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        let fifo_img = tmp.path().join("fifo.img");
        let err = build_image_from_dir(&fifo_src, &fifo_img, &opts).unwrap_err();
        assert!(
            matches!(err, ToolsError::SpecialFile { .. }),
            "expected SpecialFile, got {err}"
        );
        assert!(
            !fifo_img.exists(),
            "partial image must be removed on special file"
        );
    }
}

#[test]
fn verify_handles_images_with_snapshots_and_deadlists() {
    let tmp = TempDir::new("snaps");
    let img = tmp.path().join("snapped.img");
    let size_bytes = small_pool_bytes(8, 256);
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;
    mkfs_image(&img, &opts).unwrap();

    let layout = PoolLayout::new(size_bytes / BLOCK_SIZE as u64, 8).unwrap();
    let dev = FileBlockDev::open_read_write(&img).unwrap();
    let mut fs = SnapFs::open(dev, layout, None, 32, false)
        .unwrap()
        .expect("open SnapFs");
    let fh = fs
        .create(
            fs.root(),
            b"data.bin",
            CreateAttrs::new(0o100_644, 0, 0, 10),
        )
        .unwrap();
    let v1 = deterministic_noise(BLOCK_SIZE * 2, 1);
    fs.write(fh, 0, &v1, 11).unwrap();
    fs.sync(12).unwrap();
    let snap = fs.pool_mut().create_snapshot("s1").unwrap();
    assert_eq!(snap.txg, fs.pool().committed_txg());
    let v2 = deterministic_noise(BLOCK_SIZE * 2, 2);
    fs.write(fh, 0, &v2, 13).unwrap();
    let commit = fs.sync(14).unwrap();
    assert!(commit.wrote_uberblock);
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    let report = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(report.snapshot_count, 1);
    assert_eq!(report.files, 1);
    assert_eq!(report.dirs, 1);
    assert_eq!(report.total_bytes, (BLOCK_SIZE * 2) as u64);
    assert_eq!(report.used_blocks + report.free_blocks, report.data_blocks);
    // Sanity check decoded uberblock matches.
    let mut dev = FileBlockDev::open_read_only(&img).unwrap();
    let mut raw = [0u8; BLOCK_SIZE];
    let slot = report.committed_txg.get() % UBERBLOCK_RING_SLOTS;
    dev.read_blocks(BlockId::new(slot), &mut raw).unwrap();
    assert_eq!(Uberblock::decode(&raw).unwrap().snapshot_count, 1);
}

#[test]
fn cli_help_mkfs_build_verify_and_exit_codes() {
    let tmp = TempDir::new("cli");
    let src = tmp.path().join("src");
    populate_sample_tree(&src, false);
    let mkfs_img = tmp.path().join("mkfs.img");
    let built_img = tmp.path().join("built.img");

    // --help exits 0.
    let out = Command::new(bin_path()).arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("snapfs-tools mkfs"));

    // Usage errors exit with code 2.
    for bad_args in [
        vec![],
        vec!["unknown"],
        vec!["mkfs", "foo.img"],
        vec!["mkfs", "foo.img", "--size", "123"],
        vec!["build-image", "only_one", "--size", "1MiB"],
        vec!["verify"],
        vec!["verify", "a.img", "--nope"],
    ] {
        let out = Command::new(bin_path()).args(&bad_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?}",
            out.status
        );
    }

    // mkfs -> verify -> refuse overwrite -> --force overwrite.
    let out = Command::new(bin_path())
        .args(["mkfs"])
        .arg(&mkfs_img)
        .args(["--size", "2MiB", "--log-blocks", "8"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mkfs stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin_path())
        .args(["verify"])
        .arg(&mkfs_img)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("verify ok"));

    let out = Command::new(bin_path())
        .args(["mkfs"])
        .arg(&mkfs_img)
        .args(["--size", "2MiB", "--log-blocks", "8"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    let out = Command::new(bin_path())
        .args(["mkfs"])
        .arg(&mkfs_img)
        .args(["--size", "2MiB", "--log-blocks", "8", "--force"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // build-image -> verify --compare.
    let build_out = Command::new(bin_path())
        .args(["build-image"])
        .arg(&src)
        .arg(&built_img)
        .args(["--size", "4MiB", "--log-blocks", "8"])
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build-image stderr: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let build_stdout = String::from_utf8_lossy(&build_out.stdout);
    let build_digest = build_stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("logical_digest="))
        .expect("build-image prints logical_digest");

    let verify_out = Command::new(bin_path())
        .args(["verify"])
        .arg(&built_img)
        .args(["--compare"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    let verify_digest = verify_stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("logical_digest="))
        .expect("verify prints logical_digest");
    assert_eq!(build_digest, verify_digest);

    // Wrong --log-blocks exits 1.
    let wrong_log = Command::new(bin_path())
        .args(["verify"])
        .arg(&built_img)
        .args(["--log-blocks", "16"])
        .output()
        .unwrap();
    assert_eq!(wrong_log.status.code(), Some(1));

    // Modified dir causes verify --compare to exit 1.
    fs::write(src.join("new.txt"), b"diff").unwrap();
    let cmp_fail = Command::new(bin_path())
        .args(["verify"])
        .arg(&built_img)
        .args(["--compare"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(cmp_fail.status.code(), Some(1));

    // Corrupt image causes verify to exit 1.
    flip_byte_in_file(
        &built_img,
        (UBERBLOCK_RING_SLOTS + 8) * BLOCK_SIZE as u64 + 12,
    );
    let corrupt_fail = Command::new(bin_path())
        .args(["verify"])
        .arg(&built_img)
        .output()
        .unwrap();
    assert_eq!(corrupt_fail.status.code(), Some(1));
}

#[test]
fn verify_ignores_misplaced_uberblock_and_rejects_split_brain() {
    let tmp = TempDir::new("ub_slot");
    let img = tmp.path().join("base.img");
    let size_bytes = small_pool_bytes(8, 128);
    let total_blocks = size_bytes / BLOCK_SIZE as u64;
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;
    mkfs_image(&img, &opts).unwrap();

    // Decode valid TXG-1 uberblock from slot 1.
    let mut dev = FileBlockDev::open_read_only(&img).unwrap();
    let mut raw = [0u8; BLOCK_SIZE];
    dev.read_blocks(BlockId::new(1), &mut raw).unwrap();
    let base_ub = Uberblock::decode(&raw).unwrap();
    drop(dev);

    // 1. Place a higher-TXG valid-checksum uberblock into the wrong slot (txg=99 % 32 == 3 != 5).
    let misplaced_path = tmp.path().join("misplaced.img");
    fs::copy(&img, &misplaced_path).unwrap();
    let mut forged = base_ub.clone();
    forged.txg = Txg::new(99);
    let mut forged_bytes = [0u8; BLOCK_SIZE];
    forged.encode(&mut forged_bytes).unwrap();
    let mut dev = FileBlockDev::open_read_write(&misplaced_path).unwrap();
    dev.write_blocks(BlockId::new(5), &forged_bytes).unwrap();
    dev.write_blocks(
        BlockId::new(total_blocks - UBERBLOCK_RING_SLOTS + 5),
        &forged_bytes,
    )
    .unwrap();
    dev.sync_and_close().unwrap();

    let rep = verify_image(&misplaced_path, &VerifyOptions::default()).unwrap();
    assert_eq!(rep.committed_txg, Txg::new(1));
    assert!(rep.primary_ub_valid);
    assert!(rep.mirror_ub_valid);

    // 2. Write two differing valid-checksum uberblocks with the same TXG (1) into primary vs mirror slot 1.
    let split_path = tmp.path().join("split.img");
    fs::copy(&img, &split_path).unwrap();
    let mut mirror_diff = base_ub;
    mirror_diff.timestamp_ns = 123_456;
    let mut mirror_bytes = [0u8; BLOCK_SIZE];
    mirror_diff.encode(&mut mirror_bytes).unwrap();
    let mut dev = FileBlockDev::open_read_write(&split_path).unwrap();
    dev.write_blocks(
        BlockId::new(total_blocks - UBERBLOCK_RING_SLOTS + 1),
        &mirror_bytes,
    )
    .unwrap();
    dev.sync_and_close().unwrap();

    assert!(matches!(
        verify_image(&split_path, &VerifyOptions::default()),
        Err(ToolsError::UberblockLayoutMismatch { .. })
    ));
}

#[test]
fn verify_rejects_leaf_past_eof_and_sparse_64gib_dir_or_symlink() {
    use snapfs_core::{
        cow_write_block, dir, write_uberblock_slot, BlockCache, CowCtx, Extent, ObjSet,
        PoolAllocator,
    };
    let tmp = TempDir::new("crafted_dnode");
    let total_blocks = UBERBLOCK_RING_SLOTS * 2 + 8 + 128;
    let layout = PoolLayout::new(total_blocks, 8).unwrap();
    let txg = Txg::new(1);

    // 1. Non-hole leaf block past EOF (`size == 0` with non-hole `root_bp`).
    let eof_img = tmp.path().join("past_eof.img");
    {
        let mut dev = FileBlockDev::create(&eof_img, total_blocks, true).unwrap();
        let mut objset = ObjSet::empty();
        let mut allocator = PoolAllocator::new_empty_pool(&layout);
        let mut cache = BlockCache::new(32).unwrap();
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
        let fd = objset
            .get_dnode_checked(file, &mut dev, &mut cache, &layout)
            .unwrap();
        let data = [0xABu8; BLOCK_SIZE];
        let fc = {
            let mut ctx = CowCtx::new(&layout, txg, false, &mut dev, &mut cache, &mut allocator);
            cow_write_block(&fd, 0, &data, Some(BLOCK_SIZE as u64), &mut ctx).unwrap()
        };
        let mut fd = fc.dnode;
        fd.nlink = 1;
        fd.size = 0; // non-hole leaf block 0 is now past EOF
        objset
            .update_dnode(file, fd, &mut dev, &mut cache, &layout)
            .unwrap();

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
        let ub = Uberblock::new(
            txg,
            0,
            layout,
            snapfs_tools::DEFAULT_LOG_KEY,
            os_commit.root_bp,
            alloc_bp,
        );
        write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        dev.flush().unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&eof_img, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));

    // 2. Crafted sparse 64 GiB directory dnode must fail cleanly without OOM.
    let sparse_dir_img = tmp.path().join("sparse_dir.img");
    {
        let mut dev = FileBlockDev::create(&sparse_dir_img, total_blocks, true).unwrap();
        let mut objset = ObjSet::empty();
        let mut allocator = PoolAllocator::new_empty_pool(&layout);
        let mut cache = BlockCache::new(32).unwrap();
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
        let mut d = objset
            .get_dnode_checked(root, &mut dev, &mut cache, &layout)
            .unwrap();
        d.nlink = 2;
        d.size = 64 * 1024 * 1024 * 1024;
        objset
            .update_dnode(root, d, &mut dev, &mut cache, &layout)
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
        let ub = Uberblock::new(
            txg,
            0,
            layout,
            snapfs_tools::DEFAULT_LOG_KEY,
            os_commit.root_bp,
            alloc_bp,
        );
        write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        dev.flush().unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&sparse_dir_img, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));

    // 3. Crafted sparse 64 GiB symlink dnode must fail cleanly without OOM.
    let sparse_sym_img = tmp.path().join("sparse_sym.img");
    {
        let mut dev = FileBlockDev::create(&sparse_sym_img, total_blocks, true).unwrap();
        let mut objset = ObjSet::empty();
        let mut allocator = PoolAllocator::new_empty_pool(&layout);
        let mut cache = BlockCache::new(32).unwrap();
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
        sd.size = 64 * 1024 * 1024 * 1024;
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
        let ub = Uberblock::new(
            txg,
            0,
            layout,
            snapfs_tools::DEFAULT_LOG_KEY,
            os_commit.root_bp,
            alloc_bp,
        );
        write_uberblock_slot(&mut dev, layout, &ub).unwrap();
        dev.flush().unwrap();
        dev.sync_and_close().unwrap();
    }
    assert!(matches!(
        verify_image(&sparse_sym_img, &VerifyOptions::default()),
        Err(ToolsError::InvalidObject { .. })
    ));
}

#[test]
fn verify_rejects_duplicate_snapshot_deadlist_block() {
    use snapfs_core::{write_uberblock_slot, SnapshotSlot};
    let tmp = TempDir::new("dup_deadlist");
    let img = tmp.path().join("dup_dl.img");
    let size_bytes = small_pool_bytes(8, 256);
    let total_blocks = size_bytes / BLOCK_SIZE as u64;
    let layout = PoolLayout::new(total_blocks, 8).unwrap();
    let mut opts = MkfsOptions::new(size_bytes);
    opts.log_blocks = 8;
    mkfs_image(&img, &opts).unwrap();

    // Create two snapshots where the second snapshot has a real deadlist block.
    let dev = FileBlockDev::open_read_write(&img).unwrap();
    let mut fs = SnapFs::open(dev, layout, None, 32, false)
        .unwrap()
        .expect("open SnapFs");
    let fh = fs
        .create(
            fs.root(),
            b"data.bin",
            CreateAttrs::new(0o100_644, 0, 0, 10),
        )
        .unwrap();
    fs.write(fh, 0, &deterministic_noise(BLOCK_SIZE, 1), 11)
        .unwrap();
    fs.sync(12).unwrap();
    fs.pool_mut().create_snapshot("s1").unwrap();
    fs.write(fh, 0, &deterministic_noise(BLOCK_SIZE, 2), 13)
        .unwrap();
    fs.sync(14).unwrap();
    fs.pool_mut().create_snapshot("s2").unwrap();
    fs.write(fh, 0, &deterministic_noise(BLOCK_SIZE, 3), 15)
        .unwrap();
    fs.sync(16).unwrap();
    let (_, dev) = fs.into_parts();
    dev.sync_and_close().unwrap();

    // Read newest uberblock and copy s2's non-hole deadlist_bp into s1.
    let rep = verify_image(&img, &VerifyOptions::default()).unwrap();
    assert_eq!(rep.snapshot_count, 2);
    let mut dev = FileBlockDev::open_read_write(&img).unwrap();
    let slot = rep.committed_txg.get() % UBERBLOCK_RING_SLOTS;
    let mut raw = [0u8; BLOCK_SIZE];
    dev.read_blocks(BlockId::new(slot), &mut raw).unwrap();
    let mut ub = Uberblock::decode(&raw).unwrap();
    assert!(!ub.snapshots[1].deadlist_bp.is_hole());
    let shared_dl = ub.snapshots[1].deadlist_bp;
    ub.snapshots[0] = SnapshotSlot::new(
        ub.snapshots[0].snap_id,
        ub.snapshots[0].txg,
        ub.snapshots[0].name_str().unwrap(),
        ub.snapshots[0].root_bp,
        shared_dl,
    )
    .unwrap();
    write_uberblock_slot(&mut dev, layout, &ub).unwrap();
    dev.sync_and_close().unwrap();

    assert!(matches!(
        verify_image(&img, &VerifyOptions::default()),
        Err(ToolsError::DoubleAllocatedBlock { .. })
    ));
}
