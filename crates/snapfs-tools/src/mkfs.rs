//! SnapFS image formatting (`mkfs`).

use std::path::{Path, PathBuf};

use snapfs_core::{BlockIo, PoolLayout, SnapFs, Txg, BLOCK_SIZE, DEFAULT_LOG_BLOCKS};

use crate::error::ToolsError;
use crate::file_dev::OutputImageGuard;

/// Default deterministic non-zero 256-bit intent-log key for host-built images.
///
/// Using a fixed non-zero key makes `mkfs` and `build-image` reproducible while
/// satisfying `IntentLogWriter`'s requirement that committed `log_key` bytes
/// are not all zero. **Security note:** This key is public and deterministic;
/// guests MUST rotate to a fresh CSPRNG session key (`SnapFs::open_with_session_key`
/// or `SnapFs::rotate_log_key`) before appending any intent-log records on a
/// writable mount, and must never write live logs under `DEFAULT_LOG_KEY`.
pub const DEFAULT_LOG_KEY: [u8; 32] = [
    0x53, 0x4b, 0x59, 0x55, 0x46, 0x53, 0x30, 0x31, 0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15,
    0x24, 0x3f, 0x6a, 0x88, 0x85, 0xa3, 0x08, 0xd3, 0x13, 0x19, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x44,
];

/// Default block-cache capacity (in 4 KiB blocks) for host tool operations.
pub const DEFAULT_CACHE_CAPACITY: usize = 64;

/// Configuration options for [`mkfs_image`].
#[derive(Clone, Debug)]
pub struct MkfsOptions {
    /// Total image size in bytes (must be a multiple of [`BLOCK_SIZE`]).
    pub size_bytes: u64,
    /// Number of 4 KiB intent-log ring blocks (default [`DEFAULT_LOG_BLOCKS`]).
    pub log_blocks: u64,
    /// Overwrite an existing image file when `true`; otherwise fail cleanly.
    pub force: bool,
    /// Non-zero 256-bit intent-log MAC key (default [`DEFAULT_LOG_KEY`]).
    pub log_key: [u8; 32],
    /// Timestamp in nanoseconds recorded on the initial root directory and uberblock.
    pub timestamp_ns: u64,
    /// Attempt LZ4 compression for newly written data blocks.
    pub try_lz4: bool,
    /// Verified block-cache capacity in 4 KiB blocks.
    pub cache_capacity: usize,
}

impl MkfsOptions {
    /// Creates default [`MkfsOptions`] for the given total byte size.
    pub const fn new(size_bytes: u64) -> Self {
        Self {
            size_bytes,
            log_blocks: DEFAULT_LOG_BLOCKS,
            force: false,
            log_key: DEFAULT_LOG_KEY,
            timestamp_ns: 0,
            try_lz4: true,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
        }
    }
}

/// Summary of a freshly formatted SnapFS image returned by [`mkfs_image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MkfsSummary {
    /// Path to the formatted image file.
    pub image_path: PathBuf,
    /// Total 4 KiB blocks in the image.
    pub total_blocks: u64,
    /// Total byte length of the image.
    pub total_bytes: u64,
    /// Intent-log ring length in 4 KiB blocks.
    pub log_blocks: u64,
    /// CoW data region length in 4 KiB blocks.
    pub data_blocks: u64,
    /// Committed transaction group (`Txg(1)`).
    pub committed_txg: Txg,
    /// Live blocks allocated in the data region.
    pub used_blocks: u64,
    /// Free blocks remaining in the data region.
    pub free_blocks: u64,
}

/// Computes and validates a [`PoolLayout`] from byte size and intent-log block count.
pub(crate) fn layout_from_size(size_bytes: u64, log_blocks: u64) -> Result<PoolLayout, ToolsError> {
    if size_bytes == 0 || !size_bytes.is_multiple_of(BLOCK_SIZE as u64) {
        return Err(ToolsError::InvalidSizeSpec(format!(
            "size {size_bytes} bytes must be a non-zero multiple of 4096"
        )));
    }
    let total_blocks = size_bytes / BLOCK_SIZE as u64;
    Ok(PoolLayout::new(total_blocks, log_blocks)?)
}

/// Formats a fresh empty SnapFS image file at `image_path`.
///
/// Refuses to overwrite an existing file unless `opts.force` is `true`. On any
/// error, no partial image is left behind (and when `opts.force` is `true`, any
/// pre-existing image file is preserved untouched because formatting writes to a
/// sibling temporary file and renames only after `sync_all`).
pub fn mkfs_image(
    image_path: impl AsRef<Path>,
    opts: &MkfsOptions,
) -> Result<MkfsSummary, ToolsError> {
    let image_path = image_path.as_ref();
    let layout = layout_from_size(opts.size_bytes, opts.log_blocks)?;
    let (dev, guard) = OutputImageGuard::prepare(image_path, layout.total_blocks(), opts.force)?;

    let fs = SnapFs::format(
        dev,
        layout,
        opts.log_key,
        opts.cache_capacity,
        opts.timestamp_ns,
        opts.try_lz4,
    )?;

    let (pool, dev) = fs.into_parts();
    let committed_txg = pool.committed_txg();
    let free_blocks = pool.allocator().on_disk_free_blocks();
    let used_blocks = pool.used_blocks();
    let total_blocks = dev.num_blocks();

    dev.sync_and_close()?;
    guard.commit()?;

    Ok(MkfsSummary {
        image_path: image_path.to_path_buf(),
        total_blocks,
        total_bytes: total_blocks * BLOCK_SIZE as u64,
        log_blocks: layout.log_blocks(),
        data_blocks: layout.data_blocks(),
        committed_txg,
        used_blocks,
        free_blocks,
    })
}
