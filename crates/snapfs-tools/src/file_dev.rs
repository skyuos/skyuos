//! Host file-backed 4 KiB [`BlockIo`] device and size parsing helpers.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use snapfs_core::{validate_block_range, BlockId, BlockIo, BlockIoError, BLOCK_SIZE};

use crate::error::ToolsError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Parses a byte size specification such as `"4194304"`, `"4MiB"`, `"64KiB"`,
/// `"1GiB"`, `"8M"`, or `"512K"`.
///
/// Binary suffixes (`K`/`KiB`, `M`/`MiB`, `G`/`GiB`, `T`/`TiB`) use powers of
/// `1024`; explicit decimal suffixes (`KB`, `MB`, `GB`, `TB`) use powers of
/// `1000`. The resulting byte count must be non-zero and a multiple of
/// [`BLOCK_SIZE`] (`4096`).
pub fn parse_size_bytes(spec: &str) -> Result<u64, ToolsError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ToolsError::InvalidSizeSpec("empty size string".to_string()));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    if num_part.is_empty() {
        return Err(ToolsError::InvalidSizeSpec(format!(
            "missing numeric value in '{spec}'"
        )));
    }
    let base: u64 = num_part
        .parse()
        .map_err(|_| ToolsError::InvalidSizeSpec(format!("invalid integer in '{spec}'")))?;
    let unit_upper = unit_part.trim().to_ascii_uppercase();
    let multiplier: u64 = match unit_upper.as_str() {
        "" | "B" => 1,
        "K" | "KIB" => 1024,
        "M" | "MIB" => 1024 * 1024,
        "G" | "GIB" => 1024 * 1024 * 1024,
        "T" | "TIB" => 1024_u64 * 1024 * 1024 * 1024,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        other => {
            return Err(ToolsError::InvalidSizeSpec(format!(
                "unknown unit '{other}' in '{spec}'"
            )));
        }
    };
    let bytes = base
        .checked_mul(multiplier)
        .ok_or_else(|| ToolsError::InvalidSizeSpec(format!("size overflows u64: '{spec}'")))?;
    if bytes == 0 {
        return Err(ToolsError::InvalidSizeSpec(
            "size must be greater than zero".to_string(),
        ));
    }
    if !bytes.is_multiple_of(BLOCK_SIZE as u64) {
        return Err(ToolsError::InvalidSizeSpec(format!(
            "size {bytes} bytes is not a multiple of 4096"
        )));
    }
    Ok(bytes)
}

/// Host file-backed 4 KiB block device implementing [`snapfs_core::BlockIo`].
///
/// Supports both read-write mode (for `mkfs` / `build-image`) and strictly
/// read-only mode (for `verify`, which never opens the file for writing and
/// treats [`BlockIo::flush`] as a no-op).
pub struct FileBlockDev {
    file: File,
    total_blocks: u64,
    read_only: bool,
    path: PathBuf,
}

impl FileBlockDev {
    /// Creates a new zero-filled image file sized to `total_blocks` 4 KiB blocks.
    ///
    /// Refuses to overwrite an existing path unless `force` is `true`.
    pub fn create(
        path: impl AsRef<Path>,
        total_blocks: u64,
        force: bool,
    ) -> Result<Self, ToolsError> {
        let path = path.as_ref().to_path_buf();
        if total_blocks == 0 {
            return Err(ToolsError::InvalidSizeSpec(
                "total_blocks must be greater than zero".to_string(),
            ));
        }
        let total_bytes = total_blocks
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(|| ToolsError::InvalidSizeSpec("image size overflows u64".to_string()))?;

        if !force && path.symlink_metadata().is_ok() {
            return Err(ToolsError::ImageAlreadyExists(path));
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if force {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
        let file = opts.open(&path).map_err(|error| ToolsError::IoWithPath {
            path: path.clone(),
            error,
        })?;
        file.set_len(total_bytes)
            .map_err(|error| ToolsError::IoWithPath {
                path: path.clone(),
                error,
            })?;
        file.sync_all().map_err(|error| ToolsError::IoWithPath {
            path: path.clone(),
            error,
        })?;

        Ok(Self {
            file,
            total_blocks,
            read_only: false,
            path,
        })
    }

    /// Opens an existing image file in read-write mode.
    ///
    /// Rejects non-regular files, zero-length files, and sizes not aligned to
    /// [`BLOCK_SIZE`].
    pub fn open_read_write(path: impl AsRef<Path>) -> Result<Self, ToolsError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| ToolsError::IoWithPath {
                path: path.clone(),
                error,
            })?;
        let total_blocks = validate_image_file(&file, &path)?;
        Ok(Self {
            file,
            total_blocks,
            read_only: false,
            path,
        })
    }

    /// Opens an existing image file in strictly read-only mode.
    ///
    /// Rejects non-regular files, zero-length files, and sizes not aligned to
    /// [`BLOCK_SIZE`].
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, ToolsError> {
        let path = path.as_ref().to_path_buf();
        let file =
            OpenOptions::new()
                .read(true)
                .open(&path)
                .map_err(|error| ToolsError::IoWithPath {
                    path: path.clone(),
                    error,
                })?;
        let total_blocks = validate_image_file(&file, &path)?;
        Ok(Self {
            file,
            total_blocks,
            read_only: true,
            path,
        })
    }

    /// Returns the filesystem path backing this device.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if opened in strictly read-only mode.
    #[inline]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the total byte length of the backing image.
    #[inline]
    pub const fn byte_len(&self) -> u64 {
        self.total_blocks * BLOCK_SIZE as u64
    }

    /// Flushes data and metadata to disk (if writable) and closes the file.
    pub fn sync_and_close(self) -> Result<(), ToolsError> {
        if !self.read_only {
            self.file
                .sync_all()
                .map_err(|error| ToolsError::IoWithPath {
                    path: self.path,
                    error,
                })?;
        }
        Ok(())
    }
}

fn validate_image_file(file: &File, path: &Path) -> Result<u64, ToolsError> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ToolsError::NotARegularFile(path.to_path_buf()));
    }
    let len = meta.len();
    if len == 0 {
        return Err(ToolsError::ImageTooSmall {
            path: path.to_path_buf(),
            len,
            min_bytes: BLOCK_SIZE as u64,
        });
    }
    if !len.is_multiple_of(BLOCK_SIZE as u64) {
        return Err(ToolsError::MisalignedImageSize {
            path: path.to_path_buf(),
            len,
        });
    }
    Ok(len / BLOCK_SIZE as u64)
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<(), BlockIoError> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => return Err(BlockIoError::IoError),
            Ok(n) => {
                offset = offset
                    .checked_add(n as u64)
                    .ok_or(BlockIoError::OutOfBounds)?;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(BlockIoError::IoError),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &File, mut offset: u64, mut buf: &[u8]) -> Result<(), BlockIoError> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => return Err(BlockIoError::IoError),
            Ok(n) => {
                offset = offset
                    .checked_add(n as u64)
                    .ok_or(BlockIoError::OutOfBounds)?;
                buf = &buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(BlockIoError::IoError),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<(), BlockIoError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut handle = file;
    handle
        .seek(SeekFrom::Start(offset))
        .map_err(|_| BlockIoError::IoError)?;
    handle.read_exact(buf).map_err(|_| BlockIoError::IoError)
}

#[cfg(not(unix))]
fn write_all_at(file: &File, offset: u64, buf: &[u8]) -> Result<(), BlockIoError> {
    use std::io::{Seek, SeekFrom, Write};
    let mut handle = file;
    handle
        .seek(SeekFrom::Start(offset))
        .map_err(|_| BlockIoError::IoError)?;
    handle.write_all(buf).map_err(|_| BlockIoError::IoError)
}

impl BlockIo for FileBlockDev {
    #[inline]
    fn num_blocks(&self) -> u64 {
        self.total_blocks
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let _count = validate_block_range(self.total_blocks, start, buf.len())?;
        let offset = start.to_byte_offset().ok_or(BlockIoError::OutOfBounds)?;
        read_exact_at(&self.file, offset, buf)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        if self.read_only {
            return Err(BlockIoError::NotSupported);
        }
        let _count = validate_block_range(self.total_blocks, start, buf.len())?;
        let offset = start.to_byte_offset().ok_or(BlockIoError::OutOfBounds)?;
        write_all_at(&self.file, offset, buf)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        if self.read_only {
            return Ok(());
        }
        self.file.sync_all().map_err(|_| BlockIoError::IoError)
    }
}

/// Guard managing creation and cleanup of a newly formatted image file.
///
/// - When `force == false`, creates the target path directly with
///   `create_new(true)` and deletes it on drop unless [`Self::commit`] is called.
/// - When `force == true`, writes to a sibling temporary file and atomically
///   renames it over the target path on [`Self::commit`], removing the temporary
///   file on failure so any pre-existing target image is preserved on error.
pub(crate) struct OutputImageGuard {
    work_path: PathBuf,
    final_path: PathBuf,
    rename_on_commit: bool,
    committed: bool,
}

impl OutputImageGuard {
    pub(crate) fn prepare(
        target: &Path,
        total_blocks: u64,
        force: bool,
    ) -> Result<(FileBlockDev, Self), ToolsError> {
        if !force {
            if target.symlink_metadata().is_ok() {
                return Err(ToolsError::ImageAlreadyExists(target.to_path_buf()));
            }
            let dev = FileBlockDev::create(target, total_blocks, false)?;
            let guard = Self {
                work_path: target.to_path_buf(),
                final_path: target.to_path_buf(),
                rename_on_commit: false,
                committed: false,
            };
            return Ok((dev, guard));
        }

        if let Ok(meta) = target.symlink_metadata() {
            if meta.is_dir() {
                return Err(ToolsError::NotARegularFile(target.to_path_buf()));
            }
        }

        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapfs.img");
        let tmp_path = parent.join(format!(".{file_name}.snapfs-tmp-{pid}-{seq}"));
        let dev = FileBlockDev::create(&tmp_path, total_blocks, false)?;
        let guard = Self {
            work_path: tmp_path,
            final_path: target.to_path_buf(),
            rename_on_commit: true,
            committed: false,
        };
        Ok((dev, guard))
    }

    pub(crate) fn commit(mut self) -> Result<(), ToolsError> {
        if self.rename_on_commit {
            fs::rename(&self.work_path, &self.final_path)?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for OutputImageGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.work_path);
        }
    }
}
