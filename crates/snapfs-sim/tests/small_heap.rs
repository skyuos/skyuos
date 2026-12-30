//! Runs SnapFS on the agent kernel's heap allocator at its default 4 MiB size,
//! so that using too much memory aborts the test as it would panic the kernel.
//!
//! The device is a file, so that its contents do not use the heap.

#![forbid(unsafe_code)]

use std::fs::File;
use std::os::unix::fs::FileExt;

use ostd_hv::allocator::{BumpFreeListAllocator, DEFAULT_AGENT_HEAP_SIZE};
use snapfs_core::{
    record_len_blocks, BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, ObjHandle, PoolLayout,
    SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS, LOG_KEY_LEN, MAX_PENDING_LOG_BYTES,
    WRITE_OP_HEADER_LEN,
};

#[global_allocator]
static HEAP: BumpFreeListAllocator<DEFAULT_AGENT_HEAP_SIZE> = BumpFreeListAllocator::new();

const TOTAL_BLOCKS: u64 = 40 * 1024;
const CACHE_BLOCKS: usize = 64;

struct FileIo(File);

impl BlockIo for FileIo {
    fn num_blocks(&self) -> u64 {
        TOTAL_BLOCKS
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.0
            .read_exact_at(buf, start.get() * BLOCK_SIZE as u64)
            .map_err(|_| BlockIoError::IoError)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        self.0
            .write_all_at(buf, start.get() * BLOCK_SIZE as u64)
            .map_err(|_| BlockIoError::IoError)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

/// Formats a volume on an unlinked temporary file, with or without a session key.
fn mount(name: &str, session_key: bool) -> SnapFs<FileIo> {
    let path = std::env::temp_dir().join(format!("skyuos-{}-{name}", std::process::id()));
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("create the device file");
    std::fs::remove_file(&path).expect("unlink the device file");
    file.set_len(TOTAL_BLOCKS * BLOCK_SIZE as u64)
        .expect("size the device file");
    let layout = PoolLayout::new(TOTAL_BLOCKS, DEFAULT_LOG_BLOCKS).unwrap();
    let fs = SnapFs::format(
        FileIo(file),
        layout,
        [1; LOG_KEY_LEN],
        CACHE_BLOCKS,
        1,
        false,
    );
    if session_key {
        return fs.unwrap();
    }
    let (_pool, io) = fs.unwrap().into_parts();
    SnapFs::open(io, layout, None, CACHE_BLOCKS, false)
        .unwrap()
        .unwrap()
}

/// Writes `count` chunks of `size` bytes, one every `stride` bytes, then calls
/// `fsync`. Returns whether that committed the TXG rather than using the log.
fn write_then_fsync(fs: &mut SnapFs<FileIo>, count: usize, size: usize, stride: usize) -> bool {
    println!("{count} writes of {size} bytes every {stride} bytes, then fsync");
    let f = fs
        .create_path(b"/f", CreateAttrs::new(0o100_644, 0, 0, 2))
        .unwrap();
    let mut data = vec![0u8; size];
    for i in 0..count {
        data.fill(i as u8 | 1);
        fs.write(f, (i * stride) as u64, &data, 3).unwrap();
    }
    fs.fsync(f, 4).unwrap().wrote_uberblock
}

/// Writes 128 MiB, whose block pointers alone need almost half of the heap, then
/// removes them again by `shrink`. Checks that all of the space is free afterwards.
fn write_then_shrink(name: &str, shrink: impl FnOnce(&mut SnapFs<FileIo>, ObjHandle)) {
    println!("write 128 MiB, then {name}");
    let mut fs = mount("shrink", true);
    let f = fs
        .create_path(b"/f", CreateAttrs::new(0o100_644, 0, 0, 2))
        .unwrap();
    fs.sync(3).unwrap();
    let before = fs.pool().used_blocks();
    let data = vec![7u8; 64 * 1024];
    for i in 0..2048 {
        fs.write(f, i * data.len() as u64, &data, 3).unwrap();
    }
    fs.sync(4).unwrap();
    assert!(fs.pool().used_blocks() > before + 32 * 1024);
    shrink(&mut fs, f);
    fs.sync(6).unwrap();
    assert!(fs.pool().used_blocks() <= before);
}

fn main() {
    // Without a session key nothing is queued. 24 MiB is six times the heap.
    let mut fs = mount("no-key", false);
    assert!(write_then_fsync(&mut fs, 384, 64 * 1024, 64 * 1024));
    drop(fs);

    // With a key, the most that still goes through the log, and one write more.
    // Writes with gaps between them cannot be merged and need the most log space.
    for size in [64 * 1024, BLOCK_SIZE, 16] {
        let log_blocks = record_len_blocks(WRITE_OP_HEADER_LEN + size).unwrap() as usize;
        // The `create` takes one block of the budget.
        let fits = (MAX_PENDING_LOG_BYTES / BLOCK_SIZE - 1) / log_blocks;
        for stride in [size, 2 * size] {
            for (count, commits) in [(fits, false), (fits + 1, true)] {
                let mut fs = mount("key", true);
                assert_eq!(write_then_fsync(&mut fs, count, size, stride), commits);
            }
        }
    }
    write_then_shrink("delete it", |fs, _| fs.unlink_path(b"/f", 5).unwrap());
    write_then_shrink("truncate it", |fs, f| fs.truncate(f, 0, 5).unwrap());

    let used = HEAP.bump_cursor().unwrap();
    println!("ok, using at most {used} of {DEFAULT_AGENT_HEAP_SIZE} heap bytes");
}
