//! Runs SnapFS on the agent kernel's heap allocator at its default 4 MiB size,
//! so that using too much memory aborts the test as it would panic the kernel.
//!
//! The device is a file, so that its contents do not use the heap.

#![forbid(unsafe_code)]

use std::fs::File;
use std::os::unix::fs::FileExt;

use ostd_hv::allocator::{BumpFreeListAllocator, DEFAULT_AGENT_HEAP_SIZE};
use snapfs_core::{
    record_len_blocks, BlockId, BlockIo, BlockIoError, CreateAttrs, FsError, FsOps, ObjHandle,
    PoolLayout, SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS, LOG_KEY_LEN, MAX_PATH_LEN,
    MAX_PENDING_LOG_BYTES, MAX_SYMLINK_DEPTH, WRITE_OP_HEADER_LEN,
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
    let heap_before = HEAP.allocated_bytes().unwrap();
    for i in 0..2048 {
        fs.write(f, i * data.len() as u64, &data, 3).unwrap();
    }
    fs.sync(4).unwrap();
    assert!(fs.pool().used_blocks() > before + 32 * 1024);
    shrink(&mut fs, f);
    fs.sync(6).unwrap();
    assert!(fs.pool().used_blocks() <= before);
    // The lists of blocks that changed are gone.
    let heap_kept = HEAP.allocated_bytes().unwrap() - heap_before;
    assert!(heap_kept < 128 * 1024, "{heap_kept}");
}

/// Fills a volume until fewer blocks are free than `SnapFs` itself ever leaves,
/// then deletes a 23 MiB file, which is freed at once for lack of space.
fn delete_on_a_full_volume() {
    println!("delete 23 MiB on a full volume");
    let mut fs = mount("full", true);
    let new_file = CreateAttrs::new(0o100_644, 0, 0, 2);
    let big = fs.create_path(b"/big", new_file).unwrap();
    let fill = fs.create_path(b"/fill", new_file).unwrap();
    let data = vec![7u8; 64 * 1024];
    for i in 0..368 {
        fs.write(big, i * data.len() as u64, &data, 3).unwrap();
    }
    for i in 0.. {
        if fs.write(fill, i * data.len() as u64, &data, 3).is_err() {
            break;
        }
    }
    fs.sync(4).unwrap();

    let (mut pool, mut io) = fs.into_parts();
    let layout = *pool.layout();
    let mut end = pool.get_dnode_checked(&mut io, fill).unwrap().size / BLOCK_SIZE as u64;
    while pool.allocator().allocatable_blocks() > 12 {
        // Leaves enough for the commit, which gives the replaced blocks back.
        while pool.allocator().allocatable_blocks() > 12 {
            let new_size = Some((end + 1) * BLOCK_SIZE as u64);
            pool.write_object_block(&mut io, fill, end, &[7; BLOCK_SIZE], new_size, false)
                .unwrap();
            end += 1;
        }
        let commit = pool.commit_txg(&mut io, 5, false, false).unwrap();
        pool.drain_deferred_frees(&commit.freed).unwrap();
    }

    let mut fs = SnapFs::open(io, layout, None, CACHE_BLOCKS, false)
        .unwrap()
        .unwrap();
    let before = fs.pool().used_blocks();
    fs.unlink_path(b"/big", 6).unwrap();
    fs.sync(7).unwrap();
    assert!(fs.pool().used_blocks() < before - 368 * 16);
}

/// Follows a chain of as many symbolic links as Linux allows, with targets that have as
/// many names as they can.
fn follow_long_links() {
    println!("follow {MAX_SYMLINK_DEPTH} links of {MAX_PATH_LEN} bytes");
    let mut fs = mount("links", true);
    let root = fs.root();
    for i in 0..MAX_SYMLINK_DEPTH {
        let mut target = format!("{}/", i + 1);
        while target.len() + 2 < MAX_PATH_LEN {
            target.push_str("./");
        }
        let attrs = CreateAttrs::new(0o120_777, 0, 0, 2);
        fs.symlink(root, i.to_string().as_bytes(), target.as_bytes(), attrs)
            .unwrap();
    }
    let last = format!("/{MAX_SYMLINK_DEPTH}");
    let dir = fs
        .mkdir_path(last.as_bytes(), CreateAttrs::new(0o040_755, 0, 0, 2))
        .unwrap();
    assert_eq!(fs.lookup_path(b"/0").unwrap().handle, dir);

    // The way out of SnapFS is a path with all the names that are left.
    for i in 0..MAX_SYMLINK_DEPTH {
        let name = format!("out{i}");
        let mut target = format!("out{}/", i + 1);
        if i + 1 == MAX_SYMLINK_DEPTH {
            target = "/dev/".into();
        }
        while target.len() + 2 < MAX_PATH_LEN {
            target.push_str("x/");
        }
        let attrs = CreateAttrs::new(0o120_777, 0, 0, 2);
        fs.symlink(root, name.as_bytes(), target.as_bytes(), attrs)
            .unwrap();
    }
    let last = format!("/out{}", MAX_SYMLINK_DEPTH - 1);
    let exit = fs.find_exit(root, last.as_bytes(), true).unwrap().unwrap();
    assert!(exit.starts_with(b"/dev/x/x") && exit.len() <= MAX_PATH_LEN);
    for path in [&b"/out0"[..], b"/out38"] {
        let exit = fs.find_exit(root, path, true);
        assert_eq!(exit, Err(FsError::NameTooLong));
    }
}

/// Sets the check that the agent kernel uses.
fn check_heap(fs: &mut SnapFs<FileIo>) {
    fs.set_heap_check(|block, total| HEAP.has_room(block, total));
}

/// Calls `run` while something else fills the heap, except for `free` bytes in each of two blocks.
fn with_full_heap<T>(free: usize, run: impl FnOnce() -> T) -> T {
    let gaps: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::with_capacity(free));
    let mut ballast = Vec::with_capacity(64);
    let mut size = DEFAULT_AGENT_HEAP_SIZE;
    while size >= 4096 {
        // `try_reserve` fails without a panic.
        let mut block: Vec<u8> = Vec::new();
        if block.try_reserve_exact(size).is_ok() {
            ballast.push(block);
        } else {
            size /= 2;
        }
    }
    drop(gaps);
    let result = run();
    drop(ballast);
    result
}

/// Makes `/many` with `count` directories and as many files, and renames in it. Finding out if a
/// directory would move into itself used to collect all entries of the directories on the way.
fn use_a_large_directory(count: usize) {
    let mut fs = mount("many", true);
    check_heap(&mut fs);
    let dir_attrs = CreateAttrs::new(0o040_755, 0, 0, 2);
    let many = fs.mkdir_path(b"/many", dir_attrs).unwrap();
    // Long names make it large without taking a long time. Each one goes to the end.
    let name = |kind: &str, i: usize| format!("{kind}-{i:0200}");
    for i in 0..2 * count {
        if i < count {
            fs.mkdir(many, name("dir", i).as_bytes(), dir_attrs)
                .unwrap();
        } else {
            let attrs = CreateAttrs::new(0o100_644, 0, 0, 2);
            fs.create(many, name("file", i).as_bytes(), attrs).unwrap();
        }
        // As the periodic commit does.
        if i % 500 == 499 {
            fs.sync(3).unwrap();
        }
    }
    let size = fs.getattr(many).unwrap().size;
    println!("{count} directories and files in a directory of {size} bytes");
    let path = |dirs: &[&str]| format!("/many/{}", dirs.join("/"));
    let first = path(&[&name("dir", 0)]);
    let second = path(&[&name("dir", 1)]);
    let inside = path(&[&name("dir", 1), "x"]);
    let too_deep = path(&[&name("dir", 1), "x", "y"]);
    fs.rename_path(first.as_bytes(), inside.as_bytes(), 4)
        .unwrap();
    assert_eq!(fs.lookup_path(first.as_bytes()), Err(FsError::NotFound));
    fs.lookup_path(inside.as_bytes()).unwrap();
    let into_itself = fs.rename_path(second.as_bytes(), too_deep.as_bytes(), 4);
    assert_eq!(into_itself, Err(FsError::InvalidArgument));
    let into_itself = fs.rename_path(b"/many", too_deep.as_bytes(), 4);
    assert_eq!(into_itself, Err(FsError::InvalidArgument));
    fs.rename_path(inside.as_bytes(), b"/x", 4).unwrap();
    fs.sync(5).unwrap();

    // With almost no heap, changes of the directory fail, and it can still be read.
    let (renamed, entries) = with_full_heap(48 * 1024, || {
        let renamed = fs.rename_path(b"/x", b"/many/x", 6);
        let mut entries = 0;
        let mut cursor = None;
        loop {
            let page = fs.readdir(many, cursor.as_deref(), 32).unwrap();
            entries += page.entries.len();
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        (renamed, entries)
    });
    assert_eq!(renamed, Err(FsError::OutOfMemory));
    assert_eq!(entries, 2 * count - 1);
    fs.rename_path(b"/x", b"/many/x", 6).unwrap();
}

/// Makes each kind of change with a full heap, which must fail and change nothing, and goes on
/// afterwards.
fn change_with_a_full_heap() {
    println!("change a volume while the heap is full");
    let mut fs = mount("no-heap", true);
    check_heap(&mut fs);
    let file_attrs = CreateAttrs::new(0o100_644, 0, 0, 2);
    let link_attrs = CreateAttrs::new(0o120_777, 0, 0, 2);
    let root = fs.root();
    let f = fs.create_path(b"/f", file_attrs).unwrap();
    let data = vec![7u8; 8 * BLOCK_SIZE];
    fs.write(f, 0, &data, 3).unwrap();
    let mut read = vec![0; data.len()];
    with_full_heap(48 * 1024, || {
        let full = Err(FsError::OutOfMemory);
        assert_eq!(fs.create(root, b"g", file_attrs), full);
        assert_eq!(fs.mkdir(root, b"g", file_attrs), full);
        assert_eq!(fs.symlink(root, b"g", b"f", link_attrs), full);
        assert_eq!(fs.link(f, root, b"g", 3), Err(FsError::OutOfMemory));
        assert_eq!(fs.rename_path(b"/f", b"/g", 3), Err(FsError::OutOfMemory));
        assert_eq!(fs.write(f, 0, &data[..1], 3), Err(FsError::OutOfMemory));
        assert_eq!(fs.read(f, 0, &mut read), Ok(read.len()));
    });
    assert!(read == data);
    assert_eq!(fs.lookup_path(b"/g"), Err(FsError::NotFound));

    // The failed changes had released all that a commit can. Later changes take some again.
    assert_eq!(fs.releasable_heap(), 0);
    fs.write(f, 0, &data, 4).unwrap();
    assert!(fs.releasable_heap() > data.len());
    fs.release_heap(4).unwrap();
    assert_eq!(fs.releasable_heap(), 0);
    fs.rename_path(b"/f", b"/g", 5).unwrap();
    fs.fsync(f, 5).unwrap();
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
    delete_on_a_full_volume();
    follow_long_links();
    change_with_a_full_heap();
    use_a_large_directory(1_500);

    let used = HEAP.bump_cursor().unwrap();
    println!("ok, using at most {used} of {DEFAULT_AGENT_HEAP_SIZE} heap bytes");
}
