//! Linux file and directory syscalls over [`snapfs_core::FsOps`] (design §5).
//!
//! Translates Linux x86-64 file descriptors, open flags, `AT_FDCWD` path lookup,
//! scatter-gather `iovec` buffers, `stat`/`statx`, packed `linux_dirent64`
//! entries, and `fsync` durability barriers directly onto any `S: FsOps`
//! implementation without coupling `linux-abi` to a concrete `BlockIo` driver.

use alloc::vec::Vec;

use frame_api::{EventMask, VerifiedFrame};
use snapfs_core::{
    CreateAttrs, DirEntryKind, FileAttr, FilePlace, FsError, FsOps, ObjHandle, ObjectType,
    BLOCK_SIZE, MAX_DIR_NAME_LEN, MAX_PATH_LEN, MAX_SYMLINK_DEPTH,
};

use crate::console::{IoVec, IOVEC_SIZE, UIO_MAXIOV};
use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, NameMemory, OfdKind, OpenFileDesc, OpenFlags, O_CLOEXEC, O_CREAT,
    O_DIRECTORY, O_EXCL, O_TRUNC,
};
use crate::misc_syscalls::{resolve_pseudo_path, PseudoPathMatch};
use crate::task::Task;
use crate::user_copy::{
    copy_cstr_from_user, copy_from_user_chunked, copy_to_user_chunked, validate_user_range,
    PREEMPT_COPY_CHUNK,
};

/// Special `dirfd` meaning "resolve relative paths from the current working directory".
pub const AT_FDCWD: i32 = -100;
/// `statx` flag: do not follow trailing symbolic links.
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
/// `unlinkat` flag: remove an empty directory instead of unlinking a file.
pub const AT_REMOVEDIR: u32 = 0x200;
/// `linkat` flag: if the old path names a symbolic link, link to what it leads to.
pub const AT_SYMLINK_FOLLOW: u32 = 0x400;
/// `statx` flag: operate on `dirfd` itself when `path` is empty.
pub const AT_EMPTY_PATH: u32 = 0x1000;

/// `lseek` origin: absolute byte offset from start of file.
pub const SEEK_SET: i32 = 0;
/// `lseek` origin: relative to the current open file description offset.
pub const SEEK_CUR: i32 = 1;
/// `lseek` origin: relative to the current file size.
pub const SEEK_END: i32 = 2;

/// `linux_dirent64::d_type`: unknown entry type.
pub const DT_UNKNOWN: u8 = 0;
/// `linux_dirent64::d_type`: directory.
pub const DT_DIR: u8 = 4;
/// `linux_dirent64::d_type`: regular file.
pub const DT_REG: u8 = 8;
/// Directory entry type: Unix socket.
pub const DT_SOCK: u8 = 12;
/// `linux_dirent64::d_type`: symbolic link.
pub const DT_LNK: u8 = 10;

/// `renameat2` flag: fail with `EEXIST` if the destination already exists.
pub const RENAME_NOREPLACE: u32 = 1;
/// `renameat2` flag: atomically exchange source and destination (unsupported).
pub const RENAME_EXCHANGE: u32 = 2;
/// `renameat2` flag: create a whiteout at the source path (unsupported).
pub const RENAME_WHITEOUT: u32 = 4;

/// POSIX file-type bitmask in `st_mode` / `stx_mode`.
pub const S_IFMT: u32 = 0o170_000;
/// POSIX file-type bit: regular file.
pub const S_IFREG: u32 = 0o100_000;
/// POSIX socket file type bits.
pub const S_IFSOCK: u32 = 0o140_000;
/// POSIX file-type bit: directory.
pub const S_IFDIR: u32 = 0o040_000;
/// POSIX file-type bit: symbolic link.
pub const S_IFLNK: u32 = 0o120_000;

/// `statx` field mask bits (Linux `<linux/stat.h>`).
pub const STATX_TYPE: u32 = 0x0001;
pub const STATX_MODE: u32 = 0x0002;
pub const STATX_NLINK: u32 = 0x0004;
pub const STATX_UID: u32 = 0x0008;
pub const STATX_GID: u32 = 0x0010;
pub const STATX_ATIME: u32 = 0x0020;
pub const STATX_MTIME: u32 = 0x0040;
pub const STATX_CTIME: u32 = 0x0080;
pub const STATX_INO: u32 = 0x0100;
pub const STATX_SIZE: u32 = 0x0200;
pub const STATX_BLOCKS: u32 = 0x0400;
pub const STATX_BASIC_STATS: u32 = 0x07ff;
pub const STATX_BTIME: u32 = 0x0800;

/// Encoded byte size of Linux x86-64 `struct statx`.
pub const STATX_SIZE_BYTES: usize = 256;
/// Encoded byte size of Linux x86-64 `struct stat`.
pub const STAT_SIZE_BYTES: usize = 144;
/// Fixed header size of packed `struct linux_dirent64` before `d_name`.
pub const DIRENT64_HEADER_LEN: usize = 19;

/// Maximum per-iteration kernel scratch buffer size for file read/write loops (64 KiB).
pub const MAX_IO_CHUNK: usize = PREEMPT_COPY_CHUNK;

/// Maximum payload staged atomically for a single `O_APPEND` `write`/`writev` call (16 MiB).
///
/// Larger `O_APPEND` requests perform a short write of at most this many bytes so
/// staging remains bounded while EOF selection and `FsOps::write` stay atomic
/// across cooperative preemption points (design §4.2).
pub const MAX_APPEND_STAGE_BYTES: usize = 16 * 1024 * 1024;

/// Number of entries fetched per `FsOps::readdir` pagination call.
const READDIR_BATCH_SIZE: usize = 32;

/// Nanoseconds per second for timestamp conversions.
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Device minor number reported for the single mounted SnapFS root.
const ROOT_DEV_MAJOR: u32 = 0;
const ROOT_DEV_MINOR: u32 = 1;

/// Linux `AT_NO_AUTOMOUNT` flag (`0x800`, accepted as a no-op since SnapFS has no automounts).
pub const AT_NO_AUTOMOUNT: u32 = 0x800;

/// Supported `statx` flags.
const STATX_VALID_FLAGS: u32 = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;

/// Validates Linux `statx` flags against [`STATX_VALID_FLAGS`].
pub(crate) const fn validate_statx_flags(flags: u32) -> Result<(), Errno> {
    if (flags & !STATX_VALID_FLAGS) != 0 {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}
/// Supported `unlinkat` flags.
const UNLINKAT_VALID_FLAGS: u32 = AT_REMOVEDIR;
/// Supported `renameat2` flags.
const RENAMEAT2_VALID_FLAGS: u32 = RENAME_NOREPLACE;

/// Linux `struct statx_timestamp` (16 bytes, little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StatxTimestamp {
    /// Seconds since the Unix epoch.
    pub tv_sec: i64,
    /// Nanoseconds (`0..1_000_000_000`).
    pub tv_nsec: u32,
    /// Reserved padding (must be zero).
    pub reserved: i32,
}

impl StatxTimestamp {
    /// Converts a nanosecond timestamp into a [`StatxTimestamp`].
    pub const fn from_ns(ns: u64) -> Self {
        Self {
            tv_sec: (ns / NSEC_PER_SEC) as i64,
            tv_nsec: (ns % NSEC_PER_SEC) as u32,
            reserved: 0,
        }
    }

    /// Encodes this timestamp into 16 little-endian bytes.
    pub fn write_le(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..12].copy_from_slice(&self.tv_nsec.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
    }
}

/// Linux `struct statx` (256 bytes, little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
}

impl Statx {
    /// Constructs a [`Statx`] snapshot from SnapFS [`FileAttr`].
    ///
    /// Always reports [`STATX_BASIC_STATS`] (the full set of attributes stored
    /// in a SnapFS dnode); `STATX_BTIME` is intentionally omitted.
    pub const fn from_file_attr(attr: &FileAttr, _requested_mask: u32) -> Self {
        let mode = compose_posix_mode(attr.obj_type, attr.mode);
        let blocks_512 = attr.used_blocks.saturating_mul((BLOCK_SIZE / 512) as u64);
        Self {
            stx_mask: STATX_BASIC_STATS,
            stx_blksize: BLOCK_SIZE as u32,
            stx_attributes: 0,
            stx_nlink: attr.nlink,
            stx_uid: attr.uid,
            stx_gid: attr.gid,
            stx_mode: mode as u16,
            stx_ino: attr.handle.id.get(),
            stx_size: attr.size,
            stx_blocks: blocks_512,
            stx_attributes_mask: 0,
            stx_atime: StatxTimestamp::from_ns(attr.atime_ns),
            stx_btime: StatxTimestamp {
                tv_sec: 0,
                tv_nsec: 0,
                reserved: 0,
            },
            stx_ctime: StatxTimestamp::from_ns(attr.ctime_ns),
            stx_mtime: StatxTimestamp::from_ns(attr.mtime_ns),
            stx_rdev_major: 0,
            stx_rdev_minor: 0,
            stx_dev_major: ROOT_DEV_MAJOR,
            stx_dev_minor: ROOT_DEV_MINOR,
        }
    }

    /// Encodes this [`Statx`] into the exact 256-byte Linux x86-64 wire layout.
    pub fn to_le_bytes(&self) -> [u8; STATX_SIZE_BYTES] {
        let mut out = [0u8; STATX_SIZE_BYTES];
        out[0..4].copy_from_slice(&self.stx_mask.to_le_bytes());
        out[4..8].copy_from_slice(&self.stx_blksize.to_le_bytes());
        out[8..16].copy_from_slice(&self.stx_attributes.to_le_bytes());
        out[16..20].copy_from_slice(&self.stx_nlink.to_le_bytes());
        out[20..24].copy_from_slice(&self.stx_uid.to_le_bytes());
        out[24..28].copy_from_slice(&self.stx_gid.to_le_bytes());
        out[28..30].copy_from_slice(&self.stx_mode.to_le_bytes());
        out[32..40].copy_from_slice(&self.stx_ino.to_le_bytes());
        out[40..48].copy_from_slice(&self.stx_size.to_le_bytes());
        out[48..56].copy_from_slice(&self.stx_blocks.to_le_bytes());
        out[56..64].copy_from_slice(&self.stx_attributes_mask.to_le_bytes());
        self.stx_atime.write_le(&mut out[64..80]);
        self.stx_btime.write_le(&mut out[80..96]);
        self.stx_ctime.write_le(&mut out[96..112]);
        self.stx_mtime.write_le(&mut out[112..128]);
        out[128..132].copy_from_slice(&self.stx_rdev_major.to_le_bytes());
        out[132..136].copy_from_slice(&self.stx_rdev_minor.to_le_bytes());
        out[136..140].copy_from_slice(&self.stx_dev_major.to_le_bytes());
        out[140..144].copy_from_slice(&self.stx_dev_minor.to_le_bytes());
        out
    }
}

/// Linux x86-64 `struct stat` (144 bytes, little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atim_sec: i64,
    pub st_atim_nsec: i64,
    pub st_mtim_sec: i64,
    pub st_mtim_nsec: i64,
    pub st_ctim_sec: i64,
    pub st_ctim_nsec: i64,
}

impl LinuxStat {
    /// Constructs a [`LinuxStat`] snapshot from SnapFS [`FileAttr`].
    pub const fn from_file_attr(attr: &FileAttr) -> Self {
        let mode = compose_posix_mode(attr.obj_type, attr.mode);
        let blocks_512 = attr.used_blocks.saturating_mul((BLOCK_SIZE / 512) as u64);
        let dev = ((ROOT_DEV_MAJOR as u64) << 8) | (ROOT_DEV_MINOR as u64);
        Self {
            st_dev: dev,
            st_ino: attr.handle.id.get(),
            st_nlink: attr.nlink as u64,
            st_mode: mode,
            st_uid: attr.uid,
            st_gid: attr.gid,
            st_rdev: 0,
            st_size: attr.size as i64,
            st_blksize: BLOCK_SIZE as i64,
            st_blocks: blocks_512 as i64,
            st_atim_sec: (attr.atime_ns / NSEC_PER_SEC) as i64,
            st_atim_nsec: (attr.atime_ns % NSEC_PER_SEC) as i64,
            st_mtim_sec: (attr.mtime_ns / NSEC_PER_SEC) as i64,
            st_mtim_nsec: (attr.mtime_ns % NSEC_PER_SEC) as i64,
            st_ctim_sec: (attr.ctime_ns / NSEC_PER_SEC) as i64,
            st_ctim_nsec: (attr.ctime_ns % NSEC_PER_SEC) as i64,
        }
    }

    /// Encodes this [`LinuxStat`] into the exact 144-byte Linux x86-64 wire layout.
    pub fn to_le_bytes(&self) -> [u8; STAT_SIZE_BYTES] {
        let mut out = [0u8; STAT_SIZE_BYTES];
        out[0..8].copy_from_slice(&self.st_dev.to_le_bytes());
        out[8..16].copy_from_slice(&self.st_ino.to_le_bytes());
        out[16..24].copy_from_slice(&self.st_nlink.to_le_bytes());
        out[24..28].copy_from_slice(&self.st_mode.to_le_bytes());
        out[28..32].copy_from_slice(&self.st_uid.to_le_bytes());
        out[32..36].copy_from_slice(&self.st_gid.to_le_bytes());
        // offset 36..40: __pad0 = 0
        out[40..48].copy_from_slice(&self.st_rdev.to_le_bytes());
        out[48..56].copy_from_slice(&self.st_size.to_le_bytes());
        out[56..64].copy_from_slice(&self.st_blksize.to_le_bytes());
        out[64..72].copy_from_slice(&self.st_blocks.to_le_bytes());
        out[72..80].copy_from_slice(&self.st_atim_sec.to_le_bytes());
        out[80..88].copy_from_slice(&self.st_atim_nsec.to_le_bytes());
        out[88..96].copy_from_slice(&self.st_mtim_sec.to_le_bytes());
        out[96..104].copy_from_slice(&self.st_mtim_nsec.to_le_bytes());
        out[104..112].copy_from_slice(&self.st_ctim_sec.to_le_bytes());
        out[112..120].copy_from_slice(&self.st_ctim_nsec.to_le_bytes());
        // offset 120..144: __unused[3] = 0
        out
    }
}

/// Computes the 8-byte-aligned `d_reclen` for a packed `struct linux_dirent64`.
///
/// Layout: 19-byte header + `name_len` bytes + NUL terminator + zero padding to 8 bytes.
pub fn dirent64_reclen(name_len: usize) -> Result<usize, Errno> {
    if name_len == 0 || name_len > MAX_DIR_NAME_LEN {
        return Err(Errno::EINVAL);
    }
    let raw = DIRENT64_HEADER_LEN
        .checked_add(name_len)
        .and_then(|v| v.checked_add(1))
        .ok_or(Errno::EINVAL)?;
    let aligned = raw
        .checked_add(7)
        .map(|v| v & !7usize)
        .ok_or(Errno::EINVAL)?;
    if aligned > u16::MAX as usize {
        return Err(Errno::EINVAL);
    }
    Ok(aligned)
}

/// Encodes one packed `struct linux_dirent64` record into `out` and returns its `d_reclen`.
///
/// Returns [`Errno::EINVAL`] if `name` is empty, exceeds [`MAX_DIR_NAME_LEN`], or if `out` is
/// shorter than [`dirent64_reclen`].
pub fn encode_dirent64(
    d_ino: u64,
    d_off: i64,
    d_type: u8,
    name: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let reclen = dirent64_reclen(name.len())?;
    if out.len() < reclen {
        return Err(Errno::EINVAL);
    }
    out[0..8].copy_from_slice(&d_ino.to_le_bytes());
    out[8..16].copy_from_slice(&d_off.to_le_bytes());
    out[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
    out[18] = d_type;
    let name_end = DIRENT64_HEADER_LEN + name.len();
    out[DIRENT64_HEADER_LEN..name_end].copy_from_slice(name);
    // NUL terminator plus trailing 8-byte alignment padding.
    out[name_end..reclen].fill(0);
    Ok(reclen)
}

/// Maps a SnapFS [`DirEntryKind`] to a Linux `DT_*` directory entry type byte.
pub const fn dir_entry_kind_to_dt(kind: DirEntryKind) -> u8 {
    match kind {
        DirEntryKind::FileData => DT_REG,
        DirEntryKind::Directory => DT_DIR,
        DirEntryKind::Symlink => DT_LNK,
    }
}

/// Returns `true` if `mode` is that of a file that a Unix socket was bound to. On disk, that is a
/// [`ObjectType::FileData`] without data.
pub const fn is_socket_file(obj_type: ObjectType, mode: u32) -> bool {
    matches!(obj_type, ObjectType::FileData) && mode & S_IFMT == S_IFSOCK
}

/// Combines the canonical POSIX file-type bits for `obj_type` with permission bits from `mode`.
pub const fn compose_posix_mode(obj_type: ObjectType, mode: u32) -> u32 {
    let ftype = match obj_type {
        _ if is_socket_file(obj_type, mode) => S_IFSOCK,
        ObjectType::FileData => S_IFREG,
        ObjectType::Directory => S_IFDIR,
        ObjectType::Symlink => S_IFLNK,
        _ => 0,
    };
    ftype | (mode & 0o7777)
}

/// File mode creation mask of the first process.
pub const DEFAULT_UMASK: u32 = 0o022;

/// Per-process / mount-level filesystem context tracking the SnapFS root, current working
/// directory, credentials, `umask`, and parent object IDs for open directory descriptions.
#[derive(Clone, Debug)]
pub struct FsContext {
    root: ObjHandle,
    cwd: ObjHandle,
    uid: u32,
    gid: u32,
    umask: u32,
    /// Counts the names of all open files.
    open_names: NameMemory,
}

impl FsContext {
    /// Creates a new [`FsContext`] mounted on `root` with `cwd = root`, `uid = 0`, `gid = 0`,
    /// and default `umask = 0o022`.
    pub fn new(root: ObjHandle) -> Self {
        Self {
            root,
            cwd: root,
            uid: 0,
            gid: 0,
            umask: DEFAULT_UMASK,
            open_names: NameMemory::default(),
        }
    }

    /// Creates a new [`FsContext`] initialized directly from a mounted [`FsOps`] root.
    pub fn from_fs<S: FsOps>(fs: &S) -> Self {
        Self::new(fs.root())
    }

    /// Returns the mounted SnapFS root directory handle.
    #[inline]
    pub const fn root(&self) -> ObjHandle {
        self.root
    }

    /// Returns the current working directory handle.
    #[inline]
    pub const fn cwd(&self) -> ObjHandle {
        self.cwd
    }

    /// Updates the current working directory handle (used by `chdir` / `fchdir`).
    #[inline]
    pub fn set_cwd(&mut self, cwd: ObjHandle) {
        self.cwd = cwd;
    }

    /// Returns the effective user ID stamped on newly created files and directories.
    #[inline]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Returns the effective group ID stamped on newly created files and directories.
    #[inline]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Sets the effective `(uid, gid)` applied to newly created files and directories.
    #[inline]
    pub fn set_credentials(&mut self, uid: u32, gid: u32) {
        self.uid = uid;
        self.gid = gid;
    }

    /// Returns the active file creation `umask` (`0..=0o777`).
    #[inline]
    pub const fn umask(&self) -> u32 {
        self.umask
    }

    /// Updates the file creation `umask` (masked to `0o777`).
    #[inline]
    pub fn set_umask(&mut self, umask: u32) {
        self.umask = umask & 0o777;
    }
}

struct SplitRelativePath<'a> {
    parent_path: &'a [u8],
    leaf: Option<&'a [u8]>,
    trailing_slash: bool,
}

fn split_parent_and_leaf(path: &[u8]) -> Result<SplitRelativePath<'_>, Errno> {
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    if path.len() > MAX_PATH_LEN {
        return Err(Errno::ENAMETOOLONG);
    }
    if path.contains(&0) {
        return Err(Errno::EINVAL);
    }
    let trailing_slash = path[path.len() - 1] == b'/';
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return Ok(SplitRelativePath {
            parent_path: b"/",
            leaf: None,
            trailing_slash: true,
        });
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let parent_path = if pos == 0 { b"/" } else { &trimmed[..pos] };
            let leaf = &trimmed[pos + 1..];
            if leaf.len() > MAX_DIR_NAME_LEN {
                return Err(Errno::ENAMETOOLONG);
            }
            Ok(SplitRelativePath {
                parent_path,
                leaf: Some(leaf),
                trailing_slash,
            })
        }
        None => {
            if trimmed.len() > MAX_DIR_NAME_LEN {
                return Err(Errno::ENAMETOOLONG);
            }
            Ok(SplitRelativePath {
                parent_path: b".",
                leaf: Some(trimmed),
                trailing_slash,
            })
        }
    }
}

pub(crate) fn resolve_base_dir<S: FsOps>(
    fs: &S,
    fds: &FDTable,
    ctx: &FsContext,
    dirfd: i32,
    path: &[u8],
) -> Result<ObjHandle, Errno> {
    if path.starts_with(b"/") {
        return Ok(fs.root());
    }
    if dirfd == AT_FDCWD {
        return Ok(ctx.cwd());
    }
    let ofd = fds.get(dirfd)?;
    match ofd.kind {
        OfdKind::Dir(handle) => Ok(handle),
        _ => Err(Errno::ENOTDIR),
    }
}

fn copy_path_from_user<F: VerifiedFrame>(
    frame: &F,
    task: &Task,
    path_va: u64,
) -> Result<Vec<u8>, Errno> {
    copy_cstr_from_user(frame.user_space(), task.asid(), path_va, MAX_PATH_LEN)
}

fn drain_preempt_point<F, P>(frame: &mut F, on_preempt_point: &mut P) -> Result<(), Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    frame.set_events_masked(false);
    let events = frame.take_pending_events();
    let res = on_preempt_point(frame, events);
    frame.set_events_masked(true);
    res
}

fn validate_file_readable(fds: &FDTable, fd: i32) -> Result<ObjHandle, Errno> {
    let ofd = fds.get(fd)?;
    match ofd.kind {
        OfdKind::File(handle) => {
            if !ofd.flags().is_readable() {
                return Err(Errno::EBADF);
            }
            Ok(handle)
        }
        OfdKind::Dir(_) => Err(Errno::EISDIR),
        _ => Err(Errno::EBADF),
    }
}

fn validate_file_writable(fds: &FDTable, fd: i32) -> Result<(ObjHandle, bool), Errno> {
    let ofd = fds.get(fd)?;
    match ofd.kind {
        OfdKind::File(handle) => {
            if !ofd.flags().is_writable() {
                return Err(Errno::EBADF);
            }
            Ok((handle, ofd.flags().contains(OpenFlags::APPEND)))
        }
        OfdKind::Dir(_) => Err(Errno::EISDIR),
        _ => Err(Errno::EBADF),
    }
}

/// Handles Linux `openat(dirfd, path_va, flags, mode)` over [`FsOps`].
///
/// Supports `AT_FDCWD`, open directory `dirfd`, `O_RDONLY`/`O_WRONLY`/`O_RDWR`,
/// `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, `O_DIRECTORY`, `O_NONBLOCK`, and
/// `O_CLOEXEC`. Rejects invalid access mode `3` with [`Errno::EINVAL`].
#[allow(clippy::too_many_arguments)]
pub fn sys_openat<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    ctx: &mut FsContext,
    dirfd: i32,
    path_va: u64,
    flags: u32,
    mode: u32,
) -> Result<u64, Errno> {
    let raw_flags = OpenFlags::from_bits_truncate(flags);
    if !raw_flags.is_valid_access_mode() {
        return Err(Errno::EINVAL);
    }

    let path = copy_path_from_user(frame, task, path_va)?;
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    if path.contains(&0) {
        return Err(Errno::EINVAL);
    }

    let base = resolve_base_dir(fs, fds, ctx, dirfd, &path)?;
    let path = collapse_dotdot_at_root(base, ctx.root(), path);
    let has_creat = (flags & O_CREAT) != 0;
    let has_excl = (flags & O_EXCL) != 0;
    let has_trunc = (flags & O_TRUNC) != 0;
    let has_dir = (flags & O_DIRECTORY) != 0;
    let has_nofollow = (flags & crate::misc_syscalls::O_NOFOLLOW) != 0;
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::EMPTY
    };
    let ofd_flags = raw_flags.for_ofd();
    let now_ns = frame.wall_clock_ns();

    // `O_EXCL` fails for any link, wherever it leads.
    let exclusive = has_creat && has_excl;
    if has_nofollow && !exclusive {
        if let Ok(nofollow_entry) = fs.lookup_path_at_nofollow(base, &path) {
            if nofollow_entry.kind == DirEntryKind::Symlink {
                return Err(Errno::ELOOP);
            }
        }
    }

    match fs.lookup_place_at(base, &path, !exclusive) {
        Ok((entry, place)) => {
            if exclusive {
                return Err(Errno::EEXIST);
            }
            match entry.kind {
                DirEntryKind::Directory => {
                    if ofd_flags.is_writable() || has_trunc {
                        return Err(Errno::EISDIR);
                    }
                    let ofd = OpenFileDesc::new(OfdKind::Dir(entry.handle), ofd_flags);
                    let fd = fds.alloc(ofd.opened_at(place, &ctx.open_names), fd_flags)?;
                    Ok(fd as u64)
                }
                DirEntryKind::FileData => {
                    if has_dir {
                        return Err(Errno::ENOTDIR);
                    }
                    let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
                    if is_socket_file(attr.obj_type, attr.mode) {
                        return Err(Errno::ENXIO);
                    }
                    if fds.len() >= fds.max_fds() {
                        return Err(Errno::EMFILE);
                    }
                    if has_trunc && ofd_flags.is_writable() {
                        fs.truncate(entry.handle, 0, now_ns).map_err(Errno::from)?;
                    }
                    let ofd = OpenFileDesc::new(OfdKind::File(entry.handle), ofd_flags);
                    let fd = fds.alloc(ofd.opened_at(place, &ctx.open_names), fd_flags)?;
                    Ok(fd as u64)
                }
                DirEntryKind::Symlink => Err(Errno::EINVAL),
            }
        }
        Err(FsError::NotFound) => {
            if !has_creat {
                return Err(Errno::ENOENT);
            }
            if has_dir {
                return Err(Errno::EINVAL);
            }
            if fds.len() >= fds.max_fds() {
                return Err(Errno::EMFILE);
            }
            let file_mode = S_IFREG | (mode & 0o7777 & !ctx.umask());
            let attrs = CreateAttrs::new(file_mode, ctx.uid(), ctx.gid(), now_ns);
            let (place, handle) = create_file_at(fs, base, path, attrs)?;
            let ofd = OpenFileDesc::new(OfdKind::File(handle), ofd_flags);
            let ofd = ofd.opened_at(Some(place.clone()), &ctx.open_names);
            match fds.alloc(ofd, fd_flags) {
                Ok(fd) => Ok(fd as u64),
                Err(err) => {
                    let _ = fs.unlink(place.dir, &place.name, now_ns);
                    Err(err)
                }
            }
        }
        Err(err) => Err(Errno::from(err)),
    }
}

/// Creates the file `path`, which an earlier lookup did not find. If the last name
/// is a symbolic link, creates the file it leads to.
///
/// Returns the new file's name and handle.
fn create_file_at<S: FsOps>(
    fs: &mut S,
    mut base: ObjHandle,
    mut path: Vec<u8>,
    attrs: CreateAttrs,
) -> Result<(FilePlace, ObjHandle), Errno> {
    for _ in 0..=MAX_SYMLINK_DEPTH {
        let split = split_parent_and_leaf(&path)?;
        let leaf = split.leaf.ok_or(Errno::EISDIR)?;
        if split.trailing_slash || leaf == b"." || leaf == b".." {
            return Err(Errno::EISDIR);
        }
        let parent = fs
            .lookup_path_at(base, split.parent_path)
            .map_err(Errno::from)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        if is_pseudo_name(fs, parent.handle, leaf)? {
            // Links into `/dev` and `/proc` are not followed. Don't create a
            // regular file with the name of a device.
            return Err(Errno::ENOENT);
        }
        match fs.create(parent.handle, leaf, attrs) {
            Ok(handle) => {
                let place = FilePlace {
                    dir: parent.handle,
                    name: leaf.to_vec(),
                };
                return Ok((place, handle));
            }
            // The lookup found nothing, so this can only be a link to a missing file.
            Err(FsError::AlreadyExists) => {}
            Err(err) => return Err(Errno::from(err)),
        }
        let link = fs.lookup_at(parent.handle, leaf).map_err(Errno::from)?;
        if link.kind != DirEntryKind::Symlink {
            return Err(Errno::EEXIST);
        }
        base = parent.handle;
        path = fs.readlink(link.handle).map_err(Errno::from)?;
    }
    Err(Errno::ELOOP)
}

/// Returns whether `name` in the SnapFS directory `dir` is the name of a device, or
/// of anything in `/proc`: whether `dir` is a directory that `/dev` or `/proc` hides.
fn is_pseudo_name<S: FsOps>(fs: &mut S, dir: ObjHandle, name: &[u8]) -> Result<bool, Errno> {
    const PSEUDO_DIRS: [&[u8]; 9] = [
        b"/dev",
        b"/dev/pts",
        b"/proc",
        b"/proc/self",
        b"/proc/self/fd",
        b"/proc/sys",
        b"/proc/sys/kernel",
        b"/proc/sys/kernel/random",
        b"/proc/sys/vm",
    ];
    for pseudo_dir in PSEUDO_DIRS {
        let path = [pseudo_dir, b"/", name].concat();
        if !matches!(resolve_pseudo_path(&path), Ok(PseudoPathMatch::Node(_))) {
            continue;
        }
        match fs.lookup_path(pseudo_dir) {
            Ok(entry) if entry.handle == dir => return Ok(true),
            Ok(_) | Err(FsError::NotFound | FsError::NotDirectory) => {}
            Err(err) => return Err(Errno::from(err)),
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn read_range_into_user<F, S, P>(
    frame: &mut F,
    task: &Task,
    fs: &mut S,
    handle: ObjHandle,
    start_offset: u64,
    buf_va: u64,
    len: usize,
    on_preempt_point: &mut P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    validate_user_range(buf_va, len)?;
    if len == 0 {
        return Ok(0);
    }

    let first_chunk = len.min(MAX_IO_CHUNK);
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(first_chunk)
        .map_err(|_| Errno::ENOMEM)?;
    scratch.resize(first_chunk, 0);

    let mut total = 0usize;
    while total < len {
        if total > 0 && drain_preempt_point(frame, on_preempt_point).is_err() {
            return Ok(total as u64);
        }
        let chunk = (len - total).min(MAX_IO_CHUNK);
        let cur_off = match start_offset.checked_add(total as u64) {
            Some(off) => off,
            None => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::EINVAL)
                };
            }
        };

        let n = match fs.read(handle, cur_off, &mut scratch[..chunk]) {
            Ok(n) => n,
            Err(err) => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::from(err))
                };
            }
        };
        if n == 0 {
            break;
        }

        let dst_va = match buf_va.checked_add(total as u64) {
            Some(va) => va,
            None => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::EFAULT)
                };
            }
        };
        if let Err(err) = copy_to_user_chunked(
            frame,
            task.asid(),
            dst_va,
            &scratch[..n],
            &mut *on_preempt_point,
        ) {
            return if total > 0 {
                Ok(total as u64)
            } else {
                Err(err)
            };
        }

        total += n;
        if n < chunk {
            break;
        }
    }

    Ok(total as u64)
}

#[allow(clippy::too_many_arguments)]
fn write_range_from_user<F, S, P>(
    frame: &mut F,
    task: &Task,
    fs: &mut S,
    handle: ObjHandle,
    start_offset: u64,
    buf_va: u64,
    len: usize,
    now_ns: u64,
    on_preempt_point: &mut P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    validate_user_range(buf_va, len)?;
    if len == 0 {
        return Ok(0);
    }

    let first_chunk = len.min(MAX_IO_CHUNK);
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(first_chunk)
        .map_err(|_| Errno::ENOMEM)?;
    scratch.resize(first_chunk, 0);

    let mut total = 0usize;
    while total < len {
        if total > 0 {
            if let Err(_err) = drain_preempt_point(frame, on_preempt_point) {
                return Ok(total as u64);
            }
        }
        let chunk = (len - total).min(MAX_IO_CHUNK);
        let cur_off = match start_offset.checked_add(total as u64) {
            Some(off) => off,
            None => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::EINVAL)
                };
            }
        };
        let src_va = match buf_va.checked_add(total as u64) {
            Some(va) => va,
            None => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::EFAULT)
                };
            }
        };

        if let Err(err) = copy_from_user_chunked(
            frame,
            task.asid(),
            src_va,
            &mut scratch[..chunk],
            &mut *on_preempt_point,
        ) {
            return if total > 0 {
                Ok(total as u64)
            } else {
                Err(err)
            };
        }

        let written = match fs.write(handle, cur_off, &scratch[..chunk], now_ns) {
            Ok(n) => n,
            Err(err) => {
                return if total > 0 {
                    Ok(total as u64)
                } else {
                    Err(Errno::from(err))
                };
            }
        };

        total += written;
        if written < chunk {
            break;
        }
    }

    Ok(total as u64)
}

/// Handles Linux `read(fd, buf_va, len)` for regular files using a no-op preemption callback.
pub fn sys_read_file<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
) -> Result<u64, Errno> {
    sys_read_file_with_preempt(frame, task, fds, fs, fd, buf_va, len, |_, _| Ok(()))
}

/// Handles Linux `read(fd, buf_va, len)` for regular files, advancing the shared OFD offset.
#[allow(clippy::too_many_arguments)]
pub fn sys_read_file_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let handle = validate_file_readable(fds, fd)?;
    let mut offset = fds.get(fd)?.hold_offset()?;
    let start_off = offset.get();
    let n = read_range_into_user(
        frame,
        task,
        fs,
        handle,
        start_off,
        buf_va,
        len,
        &mut on_preempt_point,
    )?;
    offset.set(start_off.saturating_add(n));
    Ok(n)
}

/// Handles Linux `write(fd, buf_va, len)` for regular files using a no-op preemption callback.
pub fn sys_write_file<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
) -> Result<u64, Errno> {
    sys_write_file_with_preempt(frame, task, fds, fs, fd, buf_va, len, |_, _| Ok(()))
}

/// Copies up to `len` bytes from `[buf_va, buf_va + len)` into `staged` in [`MAX_IO_CHUNK`]
/// slices, running `on_preempt_point` between consecutive chunks.
///
/// Returns `Ok(true)` if all `len` bytes were staged, `Ok(false)` if a preemption or user-copy
/// error occurred after at least one byte was already staged (so callers can commit the partial
/// prefix atomically), or `Err(err)` if an error occurred before any byte was staged.
fn stage_from_user_into<F, P>(
    frame: &mut F,
    task: &Task,
    buf_va: u64,
    len: usize,
    staged: &mut Vec<u8>,
    on_preempt_point: &mut P,
) -> Result<bool, Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    if let Err(err) = validate_user_range(buf_va, len) {
        return if staged.is_empty() {
            Err(err)
        } else {
            Ok(false)
        };
    }
    let mut copied = 0usize;
    while copied < len {
        if !staged.is_empty() && drain_preempt_point(frame, on_preempt_point).is_err() {
            return Ok(false);
        }
        let chunk = (len - copied).min(MAX_IO_CHUNK);
        let src_va = match buf_va.checked_add(copied as u64) {
            Some(va) => va,
            None => {
                return if staged.is_empty() {
                    Err(Errno::EFAULT)
                } else {
                    Ok(false)
                };
            }
        };
        let base = staged.len();
        if staged.try_reserve(chunk).is_err() {
            return if staged.is_empty() {
                Err(Errno::ENOMEM)
            } else {
                Ok(false)
            };
        }
        staged.resize(base + chunk, 0);
        if let Err(err) = copy_from_user_chunked(
            frame,
            task.asid(),
            src_va,
            &mut staged[base..base + chunk],
            &mut *on_preempt_point,
        ) {
            staged.truncate(base);
            return if staged.is_empty() {
                Err(err)
            } else {
                Ok(false)
            };
        }
        copied += chunk;
    }
    Ok(true)
}

/// Atomically samples EOF and appends `staged` in a single non-preemptible step.
fn commit_atomic_append<S: FsOps>(
    fs: &mut S,
    fds: &FDTable,
    fd: i32,
    handle: ObjHandle,
    staged: &[u8],
    now_ns: u64,
) -> Result<u64, Errno> {
    if staged.is_empty() {
        return Ok(0);
    }
    let mut offset = fds.get(fd)?.hold_offset()?;
    let start_off = fs.getattr(handle).map_err(Errno::from)?.size;
    let written = fs
        .write(handle, start_off, staged, now_ns)
        .map_err(Errno::from)?;
    if written > 0 {
        offset.set(start_off.saturating_add(written as u64));
    }
    Ok(written as u64)
}

/// Handles Linux `write(fd, buf_va, len)` for regular files, honoring `O_APPEND` atomically and
/// advancing the shared OFD offset.
///
/// For `O_APPEND` writes, up to [`MAX_APPEND_STAGE_BYTES`] bytes are staged across cooperative
/// preemption points before EOF selection and `FsOps::write` execute together without yielding,
/// preventing concurrent `O_APPEND` writers from overwriting each other's chunks.
#[allow(clippy::too_many_arguments)]
pub fn sys_write_file_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let (handle, is_append) = validate_file_writable(fds, fd)?;
    validate_user_range(buf_va, len)?;
    if len == 0 {
        return Ok(0);
    }
    if is_append {
        let to_stage = len.min(MAX_APPEND_STAGE_BYTES);
        let mut staged = Vec::new();
        let _ = stage_from_user_into(
            frame,
            task,
            buf_va,
            to_stage,
            &mut staged,
            &mut on_preempt_point,
        )?;
        return commit_atomic_append(fs, fds, fd, handle, &staged, frame.wall_clock_ns());
    }
    let mut offset = fds.get(fd)?.hold_offset()?;
    let start_off = offset.get();
    let now_ns = frame.wall_clock_ns();
    let written = write_range_from_user(
        frame,
        task,
        fs,
        handle,
        start_off,
        buf_va,
        len,
        now_ns,
        &mut on_preempt_point,
    )?;
    offset.set(start_off.saturating_add(written));
    Ok(written)
}

/// Handles Linux `pread64(fd, buf_va, len, offset)` without modifying the OFD offset.
#[allow(clippy::too_many_arguments)]
pub fn sys_pread64<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    offset: i64,
) -> Result<u64, Errno> {
    sys_pread64_with_preempt(frame, task, fds, fs, fd, buf_va, len, offset, |_, _| Ok(()))
}

/// Like [`sys_pread64`] with a cooperative preemption callback between 64 KiB chunks.
#[allow(clippy::too_many_arguments)]
pub fn sys_pread64_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    offset: i64,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let handle = validate_file_readable(fds, fd)?;
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    read_range_into_user(
        frame,
        task,
        fs,
        handle,
        offset as u64,
        buf_va,
        len,
        &mut on_preempt_point,
    )
}

/// Handles Linux `pwrite64(fd, buf_va, len, offset)` without modifying the OFD offset.
///
/// Follows POSIX semantics: writes strictly at `offset` even when `O_APPEND` is set on the OFD,
/// and never updates the OFD cursor.
#[allow(clippy::too_many_arguments)]
pub fn sys_pwrite64<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    offset: i64,
) -> Result<u64, Errno> {
    sys_pwrite64_with_preempt(frame, task, fds, fs, fd, buf_va, len, offset, |_, _| Ok(()))
}

/// Like [`sys_pwrite64`] with a cooperative preemption callback between 64 KiB chunks.
#[allow(clippy::too_many_arguments)]
pub fn sys_pwrite64_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    len: usize,
    offset: i64,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let (handle, _is_append) = validate_file_writable(fds, fd)?;
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    let now_ns = frame.wall_clock_ns();
    write_range_from_user(
        frame,
        task,
        fs,
        handle,
        offset as u64,
        buf_va,
        len,
        now_ns,
        &mut on_preempt_point,
    )
}

fn copy_and_validate_iovecs<F, P>(
    frame: &mut F,
    task: &Task,
    iov_va: u64,
    iovcnt: i32,
    on_preempt_point: &mut P,
) -> Result<(Vec<IoVec>, u64), Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    if iovcnt < 0 || (iovcnt as usize) > UIO_MAXIOV {
        return Err(Errno::EINVAL);
    }
    let count = iovcnt as usize;
    if count == 0 {
        return Ok((Vec::new(), 0));
    }

    let iov_bytes = count.checked_mul(IOVEC_SIZE).ok_or(Errno::EINVAL)?;
    let mut raw_iovs = Vec::new();
    raw_iovs
        .try_reserve_exact(iov_bytes)
        .map_err(|_| Errno::ENOMEM)?;
    raw_iovs.resize(iov_bytes, 0);
    copy_from_user_chunked(
        frame,
        task.asid(),
        iov_va,
        &mut raw_iovs,
        &mut *on_preempt_point,
    )?;

    let mut iovs = Vec::new();
    iovs.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    let mut total_len: u64 = 0;
    for &entry in raw_iovs.as_chunks::<IOVEC_SIZE>().0 {
        let iov = IoVec::from_le_bytes(entry);
        total_len = total_len.checked_add(iov.iov_len).ok_or(Errno::EINVAL)?;
        if total_len > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        iovs.push(iov);
    }
    Ok((iovs, total_len))
}

/// Handles Linux `readv(fd, iov_va, iovcnt)` for regular files using a no-op preemption callback.
pub fn sys_readv_file<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
) -> Result<u64, Errno> {
    sys_readv_file_with_preempt(frame, task, fds, fs, fd, iov_va, iovcnt, |_, _| Ok(()))
}

/// Handles Linux `readv(fd, iov_va, iovcnt)` for regular files, advancing the shared OFD offset.
#[allow(clippy::too_many_arguments)]
pub fn sys_readv_file_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let handle = validate_file_readable(fds, fd)?;
    let (iovs, total_len) =
        copy_and_validate_iovecs(frame, task, iov_va, iovcnt, &mut on_preempt_point)?;
    if total_len == 0 {
        return Ok(0);
    }

    let mut offset = fds.get(fd)?.hold_offset()?;
    let start_off = offset.get();
    let mut total_read = 0u64;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let Ok(iov_len) = usize::try_from(iov.iov_len) else {
            return if total_read > 0 {
                Ok(total_read)
            } else {
                Err(Errno::EFAULT)
            };
        };
        let cur_off = match start_off.checked_add(total_read) {
            Some(off) => off,
            None => {
                return if total_read > 0 {
                    Ok(total_read)
                } else {
                    Err(Errno::EINVAL)
                };
            }
        };
        match read_range_into_user(
            frame,
            task,
            fs,
            handle,
            cur_off,
            iov.iov_base,
            iov_len,
            &mut on_preempt_point,
        ) {
            Ok(n) => {
                total_read = total_read.saturating_add(n);
                if n < iov.iov_len {
                    break;
                }
            }
            Err(err) => {
                if total_read > 0 {
                    break;
                }
                return Err(err);
            }
        }
    }

    offset.set(start_off.saturating_add(total_read));
    Ok(total_read)
}

/// Handles Linux `writev(fd, iov_va, iovcnt)` for regular files using a no-op preemption callback.
pub fn sys_writev_file<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
) -> Result<u64, Errno> {
    sys_writev_file_with_preempt(frame, task, fds, fs, fd, iov_va, iovcnt, |_, _| Ok(()))
}

/// Handles Linux `writev(fd, iov_va, iovcnt)` for regular files, honoring `O_APPEND` atomically and
/// advancing the shared OFD offset.
///
/// For `O_APPEND` writes, up to [`MAX_APPEND_STAGE_BYTES`] bytes across the vector entries are
/// staged across cooperative preemption points before EOF selection and `FsOps::write` execute
/// together without yielding.
#[allow(clippy::too_many_arguments)]
pub fn sys_writev_file_with_preempt<F, S, P>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    S: FsOps,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let (handle, is_append) = validate_file_writable(fds, fd)?;
    let (iovs, total_len) =
        copy_and_validate_iovecs(frame, task, iov_va, iovcnt, &mut on_preempt_point)?;
    if total_len == 0 {
        return Ok(0);
    }

    if is_append {
        let mut staged = Vec::new();
        for iov in iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let remaining = MAX_APPEND_STAGE_BYTES.saturating_sub(staged.len());
            if remaining == 0 {
                break;
            }
            let iov_len = usize::try_from(iov.iov_len).unwrap_or(usize::MAX);
            let to_stage = iov_len.min(remaining);
            match stage_from_user_into(
                frame,
                task,
                iov.iov_base,
                to_stage,
                &mut staged,
                &mut on_preempt_point,
            ) {
                Ok(true) => {
                    if to_stage < iov_len {
                        break;
                    }
                }
                Ok(false) => break,
                Err(err) => {
                    if !staged.is_empty() {
                        break;
                    }
                    return Err(err);
                }
            }
        }
        return commit_atomic_append(fs, fds, fd, handle, &staged, frame.wall_clock_ns());
    }

    let mut offset = fds.get(fd)?.hold_offset()?;
    let start_off = offset.get();
    let now_ns = frame.wall_clock_ns();
    let mut total_written = 0u64;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let Ok(iov_len) = usize::try_from(iov.iov_len) else {
            return if total_written > 0 {
                Ok(total_written)
            } else {
                Err(Errno::EFAULT)
            };
        };
        let cur_off = match start_off.checked_add(total_written) {
            Some(off) => off,
            None => {
                return if total_written > 0 {
                    Ok(total_written)
                } else {
                    Err(Errno::EINVAL)
                };
            }
        };
        match write_range_from_user(
            frame,
            task,
            fs,
            handle,
            cur_off,
            iov.iov_base,
            iov_len,
            now_ns,
            &mut on_preempt_point,
        ) {
            Ok(n) => {
                total_written = total_written.saturating_add(n);
                if n < iov.iov_len {
                    break;
                }
            }
            Err(err) => {
                if total_written > 0 {
                    break;
                }
                return Err(err);
            }
        }
    }

    offset.set(start_off.saturating_add(total_written));
    Ok(total_written)
}

/// Handles Linux `lseek(fd, offset, whence)` for open SnapFS files and directories.
///
/// Non-seekable descriptors (stdio, pipes, eventfds) return [`Errno::ESPIPE`].
pub fn sys_lseek<S: FsOps>(
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    offset: i64,
    whence: i32,
) -> Result<u64, Errno> {
    let ofd = fds.get(fd)?;
    let (handle, is_dir) = match ofd.kind {
        OfdKind::File(h) => (h, false),
        OfdKind::Dir(h) => (h, true),
        _ => return Err(Errno::ESPIPE),
    };
    let mut position = ofd.hold_offset()?;
    let cur = position.get();

    let new_off: i128 = match whence {
        SEEK_SET => i128::from(offset),
        SEEK_CUR => i128::from(cur) + i128::from(offset),
        SEEK_END => {
            if is_dir {
                return Err(Errno::EINVAL);
            }
            let size = fs.getattr(handle).map_err(Errno::from)?.size;
            i128::from(size) + i128::from(offset)
        }
        _ => return Err(Errno::EINVAL),
    };

    if new_off < 0 || new_off > i128::from(i64::MAX) {
        return Err(Errno::EINVAL);
    }

    let next = new_off as u64;
    position.set(next);
    Ok(next)
}

/// Handles Linux `fstat(fd, stat_va)` for open SnapFS files and directories.
pub fn sys_fstat<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    stat_va: u64,
) -> Result<u64, Errno> {
    let handle = match fds.get(fd)?.kind {
        OfdKind::File(h) | OfdKind::Dir(h) => h,
        _ => return Err(Errno::EINVAL),
    };
    validate_user_range(stat_va, STAT_SIZE_BYTES)?;
    let attr = fs.getattr(handle).map_err(Errno::from)?;
    let raw = LinuxStat::from_file_attr(&attr).to_le_bytes();
    copy_to_user_chunked(frame, task.asid(), stat_va, &raw, |_, _| Ok(()))?;
    Ok(0)
}

/// Handles Linux `statx(dirfd, path_va, flags, mask, statx_va)` over [`FsOps`].
#[allow(clippy::too_many_arguments)]
pub fn sys_statx<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    dirfd: i32,
    path_va: u64,
    flags: u32,
    mask: u32,
    statx_va: u64,
) -> Result<u64, Errno> {
    validate_statx_flags(flags)?;
    validate_user_range(statx_va, STATX_SIZE_BYTES)?;
    let path = copy_path_from_user(frame, task, path_va)?;
    if path.contains(&0) {
        return Err(Errno::EINVAL);
    }

    let handle = if path.is_empty() {
        if (flags & AT_EMPTY_PATH) == 0 {
            return Err(Errno::ENOENT);
        }
        if dirfd == AT_FDCWD {
            ctx.cwd()
        } else {
            match fds.get(dirfd)?.kind {
                OfdKind::File(h) | OfdKind::Dir(h) => h,
                _ => return Err(Errno::EINVAL),
            }
        }
    } else {
        let base = resolve_base_dir(fs, fds, ctx, dirfd, &path)?;
        if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
            fs.lookup_path_at_nofollow(base, &path)
        } else {
            fs.lookup_path_at(base, &path)
        }
        .map_err(Errno::from)?
        .handle
    };

    let attr = fs.getattr(handle).map_err(Errno::from)?;
    let raw = Statx::from_file_attr(&attr, mask).to_le_bytes();
    copy_to_user_chunked(frame, task.asid(), statx_va, &raw, |_, _| Ok(()))?;
    Ok(0)
}

/// Handles Linux `getdents64(fd, buf_va, count)` over [`FsOps::readdir`].
///
/// Emits synthetic `.` (ordinal 0) and `..` (ordinal 1) entries followed by
/// SnapFS's sorted child entries (ordinal `>= 2`), packed with 19-byte headers,
/// NUL-terminated names, and 8-byte alignment. Returns [`Errno::EINVAL`] if
/// the buffer is too small to hold the next entry.
#[allow(clippy::too_many_arguments)]
pub fn sys_getdents64<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    task: &Task,
    fds: &mut FDTable,
    fs: &mut S,
    fd: i32,
    buf_va: u64,
    count: usize,
) -> Result<u64, Errno> {
    let ofd = fds.get(fd)?;
    let dir_handle = match ofd.kind {
        OfdKind::Dir(h) => h,
        _ => return Err(Errno::ENOTDIR),
    };
    let mut offset = ofd.hold_offset()?;
    let start_off = offset.get();
    validate_user_range(buf_va, count)?;

    let mut out = Vec::new();
    let mut next_off = start_off;
    let mut saw_pending = false;

    // Helper closure to try appending one entry; returns false if buffer is full.
    let try_push = |out: &mut Vec<u8>,
                    d_ino: u64,
                    d_off: i64,
                    d_type: u8,
                    name: &[u8]|
     -> Result<bool, Errno> {
        let reclen = dirent64_reclen(name.len())?;
        if out.len().checked_add(reclen).is_none_or(|n| n > count) {
            return Ok(false);
        }
        let start = out.len();
        out.try_reserve(reclen).map_err(|_| Errno::ENOMEM)?;
        out.resize(start + reclen, 0);
        encode_dirent64(d_ino, d_off, d_type, name, &mut out[start..start + reclen])?;
        Ok(true)
    };

    // Synthetic `.` (ordinal 0) and `..` (ordinal 1).
    let mut cur_ord = 0u64;
    let mut full = false;

    if start_off <= cur_ord {
        saw_pending = true;
        if !try_push(&mut out, dir_handle.id.get(), 1, DT_DIR, b".")? {
            full = true;
        } else {
            next_off = 1;
        }
    }
    cur_ord = 1;

    if !full && start_off <= cur_ord {
        saw_pending = true;
        let parent = fs.parent_dir(dir_handle).map_err(Errno::from)?;
        if !try_push(&mut out, parent.id.get(), 2, DT_DIR, b"..")? {
            full = true;
        } else {
            next_off = 2;
        }
    }
    cur_ord = 2;

    if !full {
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = fs
                .readdir(dir_handle, cursor.as_deref(), READDIR_BATCH_SIZE)
                .map_err(Errno::from)?;
            for entry in page.entries {
                if cur_ord >= start_off {
                    saw_pending = true;
                    let entry_next = cur_ord.checked_add(1).ok_or(Errno::EINVAL)?;
                    if entry_next > i64::MAX as u64 {
                        return Err(Errno::EOVERFLOW);
                    }
                    let mut d_type = dir_entry_kind_to_dt(entry.kind);
                    if d_type == DT_REG {
                        let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
                        if is_socket_file(attr.obj_type, attr.mode) {
                            d_type = DT_SOCK;
                        }
                    }
                    if !try_push(
                        &mut out,
                        entry.handle.id.get(),
                        entry_next as i64,
                        d_type,
                        &entry.name,
                    )? {
                        full = true;
                        break;
                    }
                    next_off = entry_next;
                }
                cur_ord = cur_ord.saturating_add(1);
            }
            if full {
                break;
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }

    if out.is_empty() {
        return if saw_pending {
            Err(Errno::EINVAL)
        } else {
            Ok(0)
        };
    }

    copy_to_user_chunked(frame, task.asid(), buf_va, &out, |_, _| Ok(()))?;
    offset.set(next_off);
    Ok(out.len() as u64)
}

/// Handles Linux `fsync(fd)` over [`FsOps::fsync`].
pub fn sys_fsync<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
) -> Result<u64, Errno> {
    let handle = match fds.get(fd)?.kind {
        OfdKind::File(h) | OfdKind::Dir(h) => h,
        _ => return Err(Errno::EINVAL),
    };
    fs.fsync(handle, frame.wall_clock_ns())
        .map_err(Errno::from)?;
    Ok(0)
}

/// Handles Linux `fdatasync(fd)` over [`FsOps::fsync`].
pub fn sys_fdatasync<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
) -> Result<u64, Errno> {
    sys_fsync(frame, fds, fs, fd)
}

/// Collapses leading `..` components when resolving against the root directory `/`
/// (POSIX requires `/..` to denote `/`, while keeping `nodir/..` as `ENOENT`).
fn collapse_dotdot_at_root(base: ObjHandle, root: ObjHandle, path: Vec<u8>) -> Vec<u8> {
    if base != root || (!path.starts_with(b"../") && path != b"..") {
        return path;
    }
    let mut rest: &[u8] = &path;
    while rest == b".." || rest.starts_with(b"../") {
        if rest == b".." {
            return b".".to_vec();
        }
        rest = &rest[3..];
        while rest.starts_with(b"/") {
            rest = &rest[1..];
        }
    }
    if rest.is_empty() {
        b".".to_vec()
    } else {
        rest.to_vec()
    }
}

/// Handles Linux `mkdirat(dirfd, path_va, mode)` over [`FsOps::mkdir`].
#[allow(clippy::too_many_arguments)]
pub fn sys_mkdirat<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    dirfd: i32,
    path_va: u64,
    mode: u32,
) -> Result<u64, Errno> {
    let raw_path = copy_path_from_user(frame, task, path_va)?;
    let base = resolve_base_dir(fs, fds, ctx, dirfd, &raw_path)?;
    let path = collapse_dotdot_at_root(base, ctx.root(), raw_path);
    let split = split_parent_and_leaf(&path)?;
    let leaf = split.leaf.ok_or(Errno::EEXIST)?;
    if leaf == b"." || leaf == b".." {
        return Err(Errno::EEXIST);
    }
    let parent = fs
        .lookup_path_at(base, split.parent_path)
        .map_err(Errno::from)?;
    if parent.kind != DirEntryKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    let dir_mode = S_IFDIR | (mode & 0o7777 & !ctx.umask());
    let attrs = CreateAttrs::new(dir_mode, ctx.uid(), ctx.gid(), frame.wall_clock_ns());
    fs.mkdir(parent.handle, leaf, attrs).map_err(Errno::from)?;
    Ok(0)
}

/// Finds the directory and the name for a new link at `path`.
fn resolve_new_link<'p, S: FsOps>(
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    dirfd: i32,
    path: &'p [u8],
) -> Result<(ObjHandle, &'p [u8]), Errno> {
    let base = resolve_base_dir(fs, fds, ctx, dirfd, path)?;
    resolve_new_name(fs, base, path)
}

/// Finds the directory and the last name of `path`, from the directory `base`.
fn resolve_new_name<'p, S: FsOps>(
    fs: &mut S,
    base: ObjHandle,
    path: &'p [u8],
) -> Result<(ObjHandle, &'p [u8]), Errno> {
    let split = split_parent_and_leaf(path)?;
    let leaf = split.leaf.ok_or(Errno::EEXIST)?;
    if leaf == b"." || leaf == b".." {
        return Err(Errno::EEXIST);
    }
    let parent = fs
        .lookup_path_at(base, split.parent_path)
        .map_err(Errno::from)?;
    if parent.kind != DirEntryKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    if split.trailing_slash {
        // Only `mkdir` can create a name that is written with a slash at the end.
        fs.lookup_at(parent.handle, leaf).map_err(Errno::from)?;
        return Err(Errno::EEXIST);
    }
    Ok((parent.handle, leaf))
}

/// Handles Linux `symlinkat(target, dirfd, path)` over [`FsOps::symlink`].
///
/// `target` is stored as it is: it does not have to exist.
pub fn sys_symlinkat<S: FsOps>(
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    target: &[u8],
    dirfd: i32,
    path: &[u8],
    now_ns: u64,
) -> Result<u64, Errno> {
    if target.is_empty() {
        return Err(Errno::ENOENT);
    }
    let (parent, leaf) = resolve_new_link(fds, fs, ctx, dirfd, path)?;
    // The mode of a symbolic link is always 0777, whatever the umask.
    let attrs = CreateAttrs::new(S_IFLNK | 0o777, ctx.uid(), ctx.gid(), now_ns);
    fs.symlink(parent, leaf, target, attrs)
        .map_err(Errno::from)?;
    Ok(0)
}

/// Creates the file `path` for a Unix socket. `is_bound` is set if the socket has a name already.
/// That is an error, but one that is less important than others.
pub(crate) fn create_socket_file<S: FsOps>(
    fs: &mut S,
    ctx: &FsContext,
    path: &[u8],
    mode: u32,
    is_bound: bool,
    now_ns: u64,
) -> Result<ObjHandle, Errno> {
    let in_use = |err| match err {
        Errno::EEXIST => Errno::EADDRINUSE,
        err => err,
    };
    let base = if path.starts_with(b"/") {
        fs.root()
    } else {
        ctx.cwd()
    };
    let (parent, leaf) = resolve_new_name(fs, base, path).map_err(in_use)?;
    match fs.lookup_at(parent, leaf) {
        Ok(_) => return Err(Errno::EADDRINUSE),
        Err(FsError::NotFound) if is_bound => return Err(Errno::EINVAL),
        Err(FsError::NotFound) => {}
        Err(err) => return Err(Errno::from(err)),
    }
    let mode = S_IFSOCK | (mode & 0o7777 & !ctx.umask());
    let attrs = CreateAttrs::new(mode, ctx.uid(), ctx.gid(), now_ns);
    fs.create(parent, leaf, attrs).map_err(Errno::from)
}

/// Finds the socket file `path`. Returns `None` if that is another kind of file.
pub(crate) fn find_socket_file<S: FsOps>(
    fs: &mut S,
    ctx: &FsContext,
    path: &[u8],
) -> Result<Option<ObjHandle>, Errno> {
    let base = if path.starts_with(b"/") {
        fs.root()
    } else {
        ctx.cwd()
    };
    let entry = fs.lookup_path_at(base, path).map_err(Errno::from)?;
    let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
    Ok(is_socket_file(attr.obj_type, attr.mode).then_some(entry.handle))
}

/// Handles Linux `linkat(olddirfd, oldpath, newdirfd, newpath, flags)` over
/// [`FsOps::link`].
#[allow(clippy::too_many_arguments)]
pub fn sys_linkat<S: FsOps>(
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    olddirfd: i32,
    oldpath: &[u8],
    newdirfd: i32,
    newpath: &[u8],
    flags: u32,
    now_ns: u64,
) -> Result<u64, Errno> {
    if (flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) != 0 {
        return Err(Errno::EINVAL);
    }
    let handle = if oldpath.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        match olddirfd {
            AT_FDCWD => ctx.cwd(),
            fd => match fds.get(fd)?.kind {
                OfdKind::File(handle) | OfdKind::Dir(handle) => handle,
                _ => return Err(Errno::EXDEV),
            },
        }
    } else {
        let base = resolve_base_dir(fs, fds, ctx, olddirfd, oldpath)?;
        let entry = if (flags & AT_SYMLINK_FOLLOW) != 0 {
            fs.lookup_path_at(base, oldpath)
        } else {
            fs.lookup_path_at_nofollow(base, oldpath)
        };
        entry.map_err(Errno::from)?.handle
    };
    let (parent, leaf) = resolve_new_link(fds, fs, ctx, newdirfd, newpath)?;
    fs.link(handle, parent, leaf, now_ns).map_err(Errno::from)?;
    Ok(0)
}

/// Handles Linux `unlinkat(dirfd, path_va, flags)` over [`FsOps::unlink`] / [`FsOps::rmdir`].
#[allow(clippy::too_many_arguments)]
pub fn sys_unlinkat<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    dirfd: i32,
    path_va: u64,
    flags: u32,
) -> Result<u64, Errno> {
    if (flags & !UNLINKAT_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = copy_path_from_user(frame, task, path_va)?;
    let split = split_parent_and_leaf(&path)?;
    let base = resolve_base_dir(fs, fds, ctx, dirfd, &path)?;
    let now_ns = frame.wall_clock_ns();

    if (flags & AT_REMOVEDIR) != 0 {
        let leaf = split.leaf.ok_or(Errno::EINVAL)?;
        if leaf == b"." || leaf == b".." {
            return Err(Errno::EINVAL);
        }
        let parent = fs
            .lookup_path_at(base, split.parent_path)
            .map_err(Errno::from)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        fs.rmdir(parent.handle, leaf, now_ns).map_err(Errno::from)?;
    } else {
        let leaf = split.leaf.ok_or(Errno::EISDIR)?;
        if leaf == b"." || leaf == b".." {
            return Err(Errno::EISDIR);
        }
        let parent = fs
            .lookup_path_at(base, split.parent_path)
            .map_err(Errno::from)?;
        if parent.kind != DirEntryKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        if split.trailing_slash {
            let entry = fs.lookup_at(parent.handle, leaf).map_err(Errno::from)?;
            return if entry.kind == DirEntryKind::Directory {
                Err(Errno::EISDIR)
            } else {
                Err(Errno::ENOTDIR)
            };
        }
        fs.unlink(parent.handle, leaf, now_ns)
            .map_err(Errno::from)?;
    }
    Ok(0)
}

/// Handles Linux `renameat(olddirfd, oldpath_va, newdirfd, newpath_va)` over [`FsOps::rename`].
#[allow(clippy::too_many_arguments)]
pub fn sys_renameat<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    olddirfd: i32,
    oldpath_va: u64,
    newdirfd: i32,
    newpath_va: u64,
) -> Result<u64, Errno> {
    sys_renameat2(
        frame, task, fds, fs, ctx, olddirfd, oldpath_va, newdirfd, newpath_va, 0,
    )
}

/// Handles Linux `renameat2(olddirfd, oldpath_va, newdirfd, newpath_va, flags)` over
/// [`FsOps::rename`]. Supports `flags == 0` and [`RENAME_NOREPLACE`].
#[allow(clippy::too_many_arguments)]
pub fn sys_renameat2<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    task: &Task,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    olddirfd: i32,
    oldpath_va: u64,
    newdirfd: i32,
    newpath_va: u64,
    flags: u32,
) -> Result<u64, Errno> {
    if (flags & !RENAMEAT2_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    let oldpath = copy_path_from_user(frame, task, oldpath_va)?;
    let newpath = copy_path_from_user(frame, task, newpath_va)?;
    let old_base = resolve_base_dir(fs, fds, ctx, olddirfd, &oldpath)?;
    let new_base = resolve_base_dir(fs, fds, ctx, newdirfd, &newpath)?;
    renameat2_with_bases(
        fs,
        old_base,
        &oldpath,
        new_base,
        &newpath,
        flags,
        frame.wall_clock_ns(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn renameat2_with_bases<S: FsOps>(
    fs: &mut S,
    old_base: ObjHandle,
    oldpath: &[u8],
    new_base: ObjHandle,
    newpath: &[u8],
    flags: u32,
    wall_clock_ns: u64,
) -> Result<u64, Errno> {
    if (flags & !RENAMEAT2_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    let old_split = split_parent_and_leaf(oldpath)?;
    let new_split = split_parent_and_leaf(newpath)?;
    let old_leaf = old_split.leaf.ok_or(Errno::EINVAL)?;
    let new_leaf = new_split.leaf.ok_or(Errno::EINVAL)?;
    if old_leaf == b"." || old_leaf == b".." || new_leaf == b"." || new_leaf == b".." {
        return Err(Errno::EINVAL);
    }

    let old_parent = fs
        .lookup_path_at(old_base, old_split.parent_path)
        .map_err(Errno::from)?;
    if old_parent.kind != DirEntryKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    let new_parent = fs
        .lookup_path_at(new_base, new_split.parent_path)
        .map_err(Errno::from)?;
    if new_parent.kind != DirEntryKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    if old_split.trailing_slash || new_split.trailing_slash {
        let src_entry = fs
            .lookup_at(old_parent.handle, old_leaf)
            .map_err(Errno::from)?;
        if src_entry.kind != DirEntryKind::Directory {
            return Err(Errno::ENOTDIR);
        }
    }
    if (flags & RENAME_NOREPLACE) != 0 {
        match fs.lookup_at(new_parent.handle, new_leaf) {
            Ok(_) => return Err(Errno::EEXIST),
            Err(FsError::NotFound) => {}
            Err(err) => return Err(Errno::from(err)),
        }
    }

    fs.rename(
        old_parent.handle,
        old_leaf,
        new_parent.handle,
        new_leaf,
        wall_clock_ns,
    )
    .map_err(Errno::from)?;
    Ok(0)
}

/// Handles Linux `ftruncate(fd, length)` over [`FsOps::truncate`].
pub fn sys_ftruncate<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    length: i64,
) -> Result<u64, Errno> {
    if length < 0 {
        return Err(Errno::EINVAL);
    }
    let ofd = fds.get(fd)?;
    let handle = match ofd.kind {
        OfdKind::File(h) => {
            if !ofd.flags().is_writable() {
                return Err(Errno::EINVAL);
            }
            h
        }
        OfdKind::Dir(_) => return Err(Errno::EISDIR),
        _ => return Err(Errno::EINVAL),
    };
    fs.truncate(handle, length as u64, frame.wall_clock_ns())
        .map_err(Errno::from)?;
    Ok(0)
}

/// Handles Linux `truncate(path_va, length)` over [`FsOps::truncate`].
pub fn sys_truncate<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    task: &Task,
    fs: &mut S,
    ctx: &FsContext,
    path_va: u64,
    length: i64,
) -> Result<u64, Errno> {
    if length < 0 {
        return Err(Errno::EINVAL);
    }
    let path = copy_path_from_user(frame, task, path_va)?;
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let entry = fs.lookup_path_at(ctx.cwd(), &path).map_err(Errno::from)?;
    if entry.kind == DirEntryKind::Directory {
        return Err(Errno::EISDIR);
    }
    let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
    if is_socket_file(attr.obj_type, attr.mode) {
        return Err(Errno::EINVAL);
    }
    fs.truncate(entry.handle, length as u64, frame.wall_clock_ns())
        .map_err(Errno::from)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::Cell;
    use std::format;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{VerifiedFrame, VmSpaceOps};
    use frame_mock::MockFrame;
    use hv_abi::{ProtFlags, UserRegs, PAGE_SIZE};
    use snapfs_core::{BlockId, BlockIo, BlockIoError, PoolLayout, SnapFs};

    use super::*;
    use crate::console::init_stdio_fds;
    use crate::fd_table::{F_SETFL, O_ACCMODE, O_APPEND, O_RDONLY, O_RDWR, O_WRONLY};
    use crate::task::TaskId;

    const TEST_LOG_KEY: [u8; 32] = [0x5Au8; 32];
    const TEST_TOTAL_BLOCKS: u64 = 512;
    const TEST_LOG_BLOCKS: u64 = 8;
    const USER_BASE: u64 = 0x1000_0000;
    const USER_PAGES: u64 = 48; // 192 KiB mapped RW buffer (> 2x MAX_IO_CHUNK)

    #[derive(Clone)]
    struct SharedFaults {
        fail_write: Rc<Cell<bool>>,
        fail_flush: Rc<Cell<bool>>,
        flushes: Rc<Cell<u64>>,
    }

    impl SharedFaults {
        fn new() -> Self {
            Self {
                fail_write: Rc::new(Cell::new(false)),
                fail_flush: Rc::new(Cell::new(false)),
                flushes: Rc::new(Cell::new(0)),
            }
        }
    }

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        faults: SharedFaults,
    }

    impl MemBlockIo {
        fn new(total_blocks: u64, faults: SharedFaults) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                faults,
            }
        }

        fn snapshot(&self) -> Vec<[u8; BLOCK_SIZE]> {
            self.blocks.clone()
        }

        fn from_snapshot(blocks: Vec<[u8; BLOCK_SIZE]>, faults: SharedFaults) -> Self {
            Self { blocks, faults }
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = buf.len() / BLOCK_SIZE;
            for i in 0..count {
                let idx = start.get() as usize + i;
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&self.blocks[idx]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            if self.faults.fail_write.get() {
                return Err(BlockIoError::IoError);
            }
            let count = buf.len() / BLOCK_SIZE;
            for i in 0..count {
                let idx = start.get() as usize + i;
                self.blocks[idx].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            if self.faults.fail_flush.get() {
                return Err(BlockIoError::IoError);
            }
            self.faults.flushes.set(self.faults.flushes.get() + 1);
            Ok(())
        }
    }

    struct Harness {
        frame: MockFrame,
        task: Task,
        fds: FDTable,
        fs: SnapFs<MemBlockIo>,
        ctx: FsContext,
        faults: SharedFaults,
        layout: PoolLayout,
    }

    impl Harness {
        fn new() -> Self {
            let mut frame = MockFrame::default();
            let (ram_base, _) = frame.user_space().untyped_ram_range();
            let asid = 1u16;
            let prot = ProtFlags::READ.union(ProtFlags::WRITE);
            for i in 0..USER_PAGES {
                frame
                    .user_space_mut()
                    .map_untyped(
                        asid,
                        USER_BASE + i * PAGE_SIZE,
                        ram_base + i * PAGE_SIZE,
                        prot,
                    )
                    .unwrap();
            }
            let tid = TaskId::new(1).unwrap();
            let task = Task::new(tid, tid, asid, UserRegs::default()).unwrap();
            let mut fds = FDTable::default();
            init_stdio_fds(&mut fds).unwrap();

            let faults = SharedFaults::new();
            let layout = PoolLayout::new(TEST_TOTAL_BLOCKS, TEST_LOG_BLOCKS).unwrap();
            let io = MemBlockIo::new(TEST_TOTAL_BLOCKS, faults.clone());
            let fs = SnapFs::format(io, layout, TEST_LOG_KEY, 64, 1_000_000_000, false).unwrap();
            let ctx = FsContext::from_fs(&fs);

            Self {
                frame,
                task,
                fds,
                fs,
                ctx,
                faults,
                layout,
            }
        }

        fn put_bytes(&mut self, va: u64, bytes: &[u8]) {
            self.frame
                .user_space_mut()
                .copy_to_user(self.task.asid(), va, bytes)
                .unwrap();
        }

        fn put_cstr(&mut self, va: u64, s: &[u8]) {
            let mut buf = s.to_vec();
            buf.push(0);
            self.put_bytes(va, &buf);
        }

        fn get_bytes(&self, va: u64, len: usize) -> Vec<u8> {
            let mut buf = vec![0u8; len];
            self.frame
                .user_space()
                .copy_from_user(self.task.asid(), va, &mut buf)
                .unwrap();
            buf
        }

        fn write_iovecs(&mut self, va: u64, iovs: &[IoVec]) {
            let mut raw = Vec::with_capacity(iovs.len() * IOVEC_SIZE);
            for iov in iovs {
                raw.extend_from_slice(&iov.to_le_bytes());
            }
            self.put_bytes(va, &raw);
        }
    }

    fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    }

    fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[off..off + 8]);
        u64::from_le_bytes(arr)
    }

    fn read_i64_le(bytes: &[u8], off: usize) -> i64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[off..off + 8]);
        i64::from_le_bytes(arr)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DecodedDirent {
        d_ino: u64,
        d_off: i64,
        d_reclen: u16,
        d_type: u8,
        name: Vec<u8>,
    }

    fn decode_dirents(buf: &[u8]) -> Vec<DecodedDirent> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let d_ino = read_u64_le(buf, pos);
            let d_off = read_i64_le(buf, pos + 8);
            let d_reclen = read_u16_le(buf, pos + 16);
            assert_eq!(d_reclen % 8, 0);
            assert!(usize::from(d_reclen) >= 24);
            let d_type = buf[pos + 18];
            let rec_end = pos + usize::from(d_reclen);
            let name_area = &buf[pos + DIRENT64_HEADER_LEN..rec_end];
            let nul = name_area.iter().position(|&b| b == 0).unwrap();
            let name = name_area[..nul].to_vec();
            assert!(name_area[nul..].iter().all(|&b| b == 0));
            out.push(DecodedDirent {
                d_ino,
                d_off,
                d_reclen,
                d_type,
                name,
            });
            pos = rec_end;
        }
        out
    }

    #[test]
    fn openat_crud_flags_and_cloexec() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let data_va = USER_BASE + 0x1000;
        let read_va = USER_BASE + 0x2000;

        // Invalid access mode 3 -> EINVAL.
        h.put_cstr(path_va, b"/badmode");
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_ACCMODE,
                0o644
            ),
            Err(Errno::EINVAL)
        );

        // Missing file without O_CREAT -> ENOENT.
        h.put_cstr(path_va, b"/hello.txt");
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDONLY,
                0
            ),
            Err(Errno::ENOENT)
        );

        // O_CREAT | O_DIRECTORY on missing path -> EINVAL.
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDONLY | O_CREAT | O_DIRECTORY,
                0o755
            ),
            Err(Errno::EINVAL)
        );

        // Create file with O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC.
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
            0o666,
        )
        .unwrap() as i32;
        assert_eq!(fd, 3);
        assert!(h.fds.get_fd_flags(fd).unwrap().is_cloexec());
        assert_eq!(h.fds.get(fd).unwrap().flags(), OpenFlags::RDWR);

        // Check umask (default 0o022 -> 0o644).
        let OfdKind::File(handle) = h.fds.get(fd).unwrap().kind else {
            panic!("expected OfdKind::File");
        };
        let attr = h.fs.getattr(handle).unwrap();
        assert_eq!(attr.mode, S_IFREG | 0o644);

        // O_CREAT | O_EXCL on existing file -> EEXIST.
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDWR | O_CREAT | O_EXCL,
                0o644
            ),
            Err(Errno::EEXIST)
        );

        // O_DIRECTORY on regular file -> ENOTDIR.
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDONLY | O_DIRECTORY,
                0
            ),
            Err(Errno::ENOTDIR)
        );

        // Write and read back.
        h.put_bytes(data_va, b"skyuos-snapfs");
        assert_eq!(
            sys_write_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                data_va,
                13
            )
            .unwrap(),
            13
        );
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_SET).unwrap(),
            0
        );
        assert_eq!(
            sys_read_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                read_va,
                32
            )
            .unwrap(),
            13
        );
        assert_eq!(h.get_bytes(read_va, 13), b"skyuos-snapfs");

        // Re-open with O_WRONLY | O_TRUNC truncates to 0.
        let fd2 = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_WRONLY | O_TRUNC,
            0,
        )
        .unwrap() as i32;
        assert_eq!(h.fs.getattr(handle).unwrap().size, 0);
        // Reading a write-only fd -> EBADF.
        assert_eq!(
            sys_read_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd2,
                read_va,
                8
            ),
            Err(Errno::EBADF)
        );
        // Writing a read-only fd -> EBADF.
        let fd_ro = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDONLY,
            0,
        )
        .unwrap() as i32;
        assert_eq!(
            sys_write_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd_ro,
                data_va,
                4
            ),
            Err(Errno::EBADF)
        );

        // Opening root directory writable or with O_TRUNC -> EISDIR.
        h.put_cstr(path_va, b"/");
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_WRONLY,
                0
            ),
            Err(Errno::EISDIR)
        );
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDONLY | O_TRUNC,
                0
            ),
            Err(Errno::EISDIR)
        );

        // EMFILE rolls back newly created file.
        let mut small_fds = FDTable::new(1);
        h.put_cstr(path_va, b"/first");
        let _ = sys_openat(
            &mut h.frame,
            &h.task,
            &mut small_fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap();
        h.put_cstr(path_va, b"/should_not_exist");
        assert_eq!(
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut small_fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDWR | O_CREAT,
                0o644
            ),
            Err(Errno::EMFILE)
        );
        assert_eq!(
            h.fs.lookup_path(b"/should_not_exist"),
            Err(FsError::NotFound)
        );

        h.fds.close(fd).unwrap();
        h.fds.close(fd2).unwrap();
        h.fds.close(fd_ro).unwrap();
    }

    #[test]
    fn pread_pwrite_append_and_chunked_preempt() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let data_va = USER_BASE + 0x1000;
        let out_va = USER_BASE + 0x1000 + 24 * PAGE_SIZE;

        h.put_cstr(path_va, b"/data.bin");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;

        // Write 10 bytes advancing cursor to 10.
        h.put_bytes(data_va, b"0123456789");
        assert_eq!(
            sys_write_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                data_va,
                10
            )
            .unwrap(),
            10
        );
        assert_eq!(h.fds.get(fd).unwrap().offset(), 10);

        // pwrite64 at offset 2 does NOT advance cursor.
        h.put_bytes(data_va, b"ABCD");
        assert_eq!(
            sys_pwrite64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, data_va, 4, 2).unwrap(),
            4
        );
        assert_eq!(h.fds.get(fd).unwrap().offset(), 10);

        // pread64 at offset 0 does NOT advance cursor.
        assert_eq!(
            sys_pread64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, out_va, 10, 0).unwrap(),
            10
        );
        assert_eq!(h.get_bytes(out_va, 10), b"01ABCD6789");
        assert_eq!(h.fds.get(fd).unwrap().offset(), 10);

        // Negative offsets -> EINVAL.
        assert_eq!(
            sys_pread64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, out_va, 4, -1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_pwrite64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, data_va, 4, -5),
            Err(Errno::EINVAL)
        );

        // O_APPEND writes at EOF even after seeking to 0, and updates cursor.
        let fd_app = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_APPEND,
            0,
        )
        .unwrap() as i32;
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd_app, 0, SEEK_SET).unwrap(),
            0
        );
        h.put_bytes(data_va, b"XYZ");
        assert_eq!(
            sys_write_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd_app,
                data_va,
                3
            )
            .unwrap(),
            3
        );
        assert_eq!(h.fds.get(fd_app).unwrap().offset(), 13);
        assert_eq!(
            sys_pread64(
                &mut h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                fd_app,
                out_va,
                13,
                0
            )
            .unwrap(),
            13
        );
        assert_eq!(h.get_bytes(out_va, 13), b"01ABCD6789XYZ");

        // Multi-chunk write/read (> MAX_IO_CHUNK = 64 KiB) invokes preemption callback.
        let big_len = MAX_IO_CHUNK + 512;
        let big_payload: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
        h.put_bytes(data_va, &big_payload);
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_SET).unwrap(),
            0
        );
        let write_preempts = Cell::new(0usize);
        assert_eq!(
            sys_write_file_with_preempt(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                data_va,
                big_len,
                |_, _| {
                    write_preempts.set(write_preempts.get() + 1);
                    Ok(())
                }
            )
            .unwrap(),
            big_len as u64
        );
        assert!(write_preempts.get() >= 1);

        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_SET).unwrap(),
            0
        );
        let read_preempts = Cell::new(0usize);
        assert_eq!(
            sys_read_file_with_preempt(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                out_va,
                big_len,
                |_, _| {
                    read_preempts.set(read_preempts.get() + 1);
                    Ok(())
                }
            )
            .unwrap(),
            big_len as u64
        );
        assert!(read_preempts.get() >= 1);
        assert_eq!(h.get_bytes(out_va, big_len), big_payload);

        // Non-seekable stdio descriptor returns ESPIPE.
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, 1, 0, SEEK_SET),
            Err(Errno::ESPIPE)
        );
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, -1, SEEK_SET),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn readv_writev_partial_and_invalid_iovecs() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let iov_va = USER_BASE + 0x1000;
        let b1 = USER_BASE + 0x2000;
        let b2 = USER_BASE + 0x2100;
        let b3 = USER_BASE + 0x2200;
        let unmapped = USER_BASE + USER_PAGES * PAGE_SIZE + 0x1000;

        h.put_cstr(path_va, b"/vec.bin");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;

        // Invalid iovcnt.
        assert_eq!(
            sys_writev_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, -1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_readv_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                iov_va,
                (UIO_MAXIOV + 1) as i32
            ),
            Err(Errno::EINVAL)
        );

        // Total iov_len overflow > i64::MAX -> EINVAL before writing.
        h.write_iovecs(
            iov_va,
            &[IoVec {
                iov_base: b1,
                iov_len: (i64::MAX as u64) + 1,
            }],
        );
        assert_eq!(
            sys_writev_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, 1),
            Err(Errno::EINVAL)
        );

        // Scatter-gather writev with zero-length entry.
        h.put_bytes(b1, b"alpha");
        h.put_bytes(b2, b"-beta");
        h.write_iovecs(
            iov_va,
            &[
                IoVec {
                    iov_base: b1,
                    iov_len: 5,
                },
                IoVec {
                    iov_base: unmapped,
                    iov_len: 0,
                },
                IoVec {
                    iov_base: b2,
                    iov_len: 5,
                },
            ],
        );
        assert_eq!(
            sys_writev_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, 3).unwrap(),
            10
        );

        // Partial writev: first iovec succeeds, second is unmapped -> returns 4.
        h.put_bytes(b3, b"!!!!");
        h.write_iovecs(
            iov_va,
            &[
                IoVec {
                    iov_base: b3,
                    iov_len: 4,
                },
                IoVec {
                    iov_base: unmapped,
                    iov_len: 8,
                },
            ],
        );
        assert_eq!(
            sys_writev_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, 2).unwrap(),
            4
        );
        assert_eq!(h.fds.get(fd).unwrap().offset(), 14);

        // readv round-trip + partial fault after first iovec.
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_SET).unwrap(),
            0
        );
        h.write_iovecs(
            iov_va,
            &[
                IoVec {
                    iov_base: b1,
                    iov_len: 6,
                },
                IoVec {
                    iov_base: b2,
                    iov_len: 8,
                },
            ],
        );
        h.put_bytes(b1, &[0u8; 6]);
        h.put_bytes(b2, &[0u8; 8]);
        assert_eq!(
            sys_readv_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, 2).unwrap(),
            14
        );
        assert_eq!(h.get_bytes(b1, 6), b"alpha-");
        assert_eq!(h.get_bytes(b2, 8), b"beta!!!!");

        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_SET).unwrap(),
            0
        );
        h.write_iovecs(
            iov_va,
            &[
                IoVec {
                    iov_base: b1,
                    iov_len: 5,
                },
                IoVec {
                    iov_base: unmapped,
                    iov_len: 5,
                },
            ],
        );
        assert_eq!(
            sys_readv_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, iov_va, 2).unwrap(),
            5
        );
        assert_eq!(h.fds.get(fd).unwrap().offset(), 5);
    }

    #[test]
    fn statx_and_fstat_wire_layouts() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let data_va = USER_BASE + 0x1000;
        let stat_va = USER_BASE + 0x2000;
        let statx_va = USER_BASE + 0x3000;
        let empty_va = USER_BASE + 0x4000;

        h.put_cstr(path_va, b"/meta.txt");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT,
            0o640,
        )
        .unwrap() as i32;
        h.put_bytes(data_va, &[0x42u8; 5000]);
        assert_eq!(
            sys_write_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                fd,
                data_va,
                5000
            )
            .unwrap(),
            5000
        );

        sys_fstat(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, stat_va).unwrap();
        let raw_stat = h.get_bytes(stat_va, STAT_SIZE_BYTES);
        assert_eq!(read_u32_le(&raw_stat, 24), S_IFREG | 0o640);
        assert_eq!(read_i64_le(&raw_stat, 48), 5000);
        assert_eq!(read_i64_le(&raw_stat, 56), BLOCK_SIZE as i64);
        assert!(read_i64_le(&raw_stat, 64) >= 16); // >= 2 * 4 KiB blocks in 512 B units

        sys_statx(
            &mut h.frame,
            &h.task,
            &h.fds,
            &mut h.fs,
            &h.ctx,
            AT_FDCWD,
            path_va,
            0,
            STATX_BASIC_STATS,
            statx_va,
        )
        .unwrap();
        let raw_stx = h.get_bytes(statx_va, STATX_SIZE_BYTES);
        assert_eq!(read_u32_le(&raw_stx, 0), STATX_BASIC_STATS);
        assert_eq!(read_u32_le(&raw_stx, 4), BLOCK_SIZE as u32);
        assert_eq!(read_u16_le(&raw_stx, 28) as u32, S_IFREG | 0o640);
        assert_eq!(read_u64_le(&raw_stx, 40), 5000);
        assert_eq!(read_u32_le(&raw_stx, 140), ROOT_DEV_MINOR);

        // AT_EMPTY_PATH stats fd directly.
        h.put_cstr(empty_va, b"");
        assert_eq!(
            sys_statx(
                &mut h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                &h.ctx,
                fd,
                empty_va,
                0,
                STATX_BASIC_STATS,
                statx_va
            ),
            Err(Errno::ENOENT)
        );
        sys_statx(
            &mut h.frame,
            &h.task,
            &h.fds,
            &mut h.fs,
            &h.ctx,
            fd,
            empty_va,
            AT_EMPTY_PATH,
            STATX_BASIC_STATS,
            statx_va,
        )
        .unwrap();
        let raw_stx2 = h.get_bytes(statx_va, STATX_SIZE_BYTES);
        assert_eq!(read_u64_le(&raw_stx2, 32), read_u64_le(&raw_stx, 32));
        assert_eq!(read_u64_le(&raw_stx2, 40), 5000);

        // Unmapped statx output -> EFAULT.
        assert_eq!(
            sys_statx(
                &mut h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                &h.ctx,
                fd,
                empty_va,
                AT_EMPTY_PATH,
                STATX_BASIC_STATS,
                USER_BASE + USER_PAGES * PAGE_SIZE
            ),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    fn getdents64_pagination_layout_and_errors() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let buf_va = USER_BASE + 0x1000;
        let unmapped = USER_BASE + USER_PAGES * PAGE_SIZE;

        h.put_cstr(path_va, b"/sub");
        sys_mkdirat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, path_va, 0o755,
        )
        .unwrap();
        let dirfd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDONLY | O_DIRECTORY,
            0,
        )
        .unwrap() as i32;
        let OfdKind::Dir(sub_handle) = h.fds.get(dirfd).unwrap().kind else {
            panic!("expected OfdKind::Dir");
        };

        for name in [b"/sub/alpha".as_slice(), b"/sub/beta", b"/sub/gamma"] {
            h.put_cstr(path_va, name);
            let f = sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                path_va,
                O_RDWR | O_CREAT,
                0o644,
            )
            .unwrap() as i32;
            h.fds.close(f).unwrap();
        }
        h.put_cstr(path_va, b"/sub/nested");
        sys_mkdirat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, path_va, 0o755,
        )
        .unwrap();

        // Buffer too small (23 bytes < min 24) -> EINVAL.
        assert_eq!(
            sys_getdents64(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                dirfd,
                buf_va,
                23
            ),
            Err(Errno::EINVAL)
        );

        // EFAULT does NOT advance directory offset.
        assert_eq!(
            sys_getdents64(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                dirfd,
                unmapped,
                128
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(h.fds.get(dirfd).unwrap().offset(), 0);

        // Paginate with tiny 48-byte buffer (at most 1-2 entries per call).
        let mut all = Vec::new();
        loop {
            let n = sys_getdents64(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                dirfd,
                buf_va,
                48,
            )
            .unwrap() as usize;
            if n == 0 {
                break;
            }
            let chunk = h.get_bytes(buf_va, n);
            all.extend(decode_dirents(&chunk));
        }

        let names: Vec<&[u8]> = all.iter().map(|e| e.name.as_slice()).collect();
        assert_eq!(
            names,
            vec![
                b".".as_slice(),
                b"..".as_slice(),
                b"alpha".as_slice(),
                b"beta".as_slice(),
                b"gamma".as_slice(),
                b"nested".as_slice(),
            ]
        );
        assert_eq!(all[0].d_ino, sub_handle.id.get());
        assert_eq!(all[0].d_type, DT_DIR);
        assert_eq!(all[1].d_ino, h.fs.root().id.get());
        assert_eq!(all[1].d_type, DT_DIR);
        assert_eq!(all[2].d_type, DT_REG);
        assert_eq!(all[5].d_type, DT_DIR);

        // Rewind via lseek(0, SEEK_SET) and read again.
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, dirfd, 0, SEEK_SET).unwrap(),
            0
        );
        let n = sys_getdents64(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            dirfd,
            buf_va,
            512,
        )
        .unwrap() as usize;
        assert_eq!(decode_dirents(&h.get_bytes(buf_va, n)).len(), 6);

        // SEEK_END on directory -> EINVAL.
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, dirfd, 0, SEEK_END),
            Err(Errno::EINVAL)
        );

        // getdents64 on regular file -> ENOTDIR.
        h.put_cstr(path_va, b"/sub/alpha");
        let filefd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDONLY,
            0,
        )
        .unwrap() as i32;
        assert_eq!(
            sys_getdents64(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                filefd,
                buf_va,
                128
            ),
            Err(Errno::ENOTDIR)
        );

        h.fds.close(dirfd).unwrap();
        h.fds.close(filefd).unwrap();
    }

    #[test]
    fn relative_paths_go_above_the_working_directory() {
        let mut h = Harness::new();
        let meta = CreateAttrs::new(0o040_755, 0, 0, 1);
        let old = h.fs.mkdir_path(b"/old", meta).unwrap();
        let new = h.fs.mkdir_path(b"/new", meta).unwrap();
        let cwd = h.fs.mkdir_path(b"/old/cwd", meta).unwrap();
        h.ctx.set_cwd(cwd);

        let open = |h: &mut Harness, path: &[u8], flags: u32| {
            h.put_cstr(USER_BASE, path);
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                USER_BASE,
                flags,
                0o644,
            )
            .map(|fd| fd as i32)
        };
        open(&mut h, b"../../f", O_CREAT | O_EXCL | O_RDWR).unwrap();
        assert!(h.fs.lookup_path(b"/f").is_ok());
        assert_eq!(open(&mut h, b"../f", O_RDONLY), Err(Errno::ENOENT));
        h.put_cstr(USER_BASE, b"../made");
        sys_mkdirat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, USER_BASE, 0o755,
        )
        .unwrap();
        assert!(h.fs.lookup_path(b"/old/made").is_ok());

        // `getdents64` reports the current parent, also after the directory moved.
        let dirfd = open(&mut h, b".", O_RDONLY | O_DIRECTORY).unwrap();
        let dotdot_ino = |h: &mut Harness| {
            sys_lseek(&mut h.fds, &mut h.fs, dirfd, 0, SEEK_SET).unwrap();
            let buf_va = USER_BASE + 512;
            let n = sys_getdents64(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                dirfd,
                buf_va,
                512,
            )
            .unwrap() as usize;
            let entries = decode_dirents(&h.get_bytes(buf_va, n));
            assert_eq!(entries[1].name, b"..");
            entries[1].d_ino
        };
        assert_eq!(dotdot_ino(&mut h), old.id.get());
        h.fs.rename_path(b"/old/cwd", b"/new/cwd", 2).unwrap();
        assert_eq!(dotdot_ino(&mut h), new.id.get());
    }

    #[test]
    fn symlinkat_and_linkat_create_names_and_check_them() {
        let mut h = Harness::new();
        let dir_meta = CreateAttrs::new(0o040_755, 0, 0, 1);
        let dir = h.fs.mkdir_path(b"/d", dir_meta).unwrap();
        let file =
            h.fs.create_path(b"/d/f", CreateAttrs::new(0o100_644, 0, 0, 1))
                .unwrap();
        h.ctx.set_umask(0o077);
        h.ctx.set_cwd(dir);
        let rw = OpenFlags::from_bits_truncate(O_RDWR);
        let dirfd = h
            .fds
            .alloc(OpenFileDesc::new(OfdKind::Dir(dir), rw), FdFlags::EMPTY)
            .unwrap();
        let filefd = h
            .fds
            .alloc(OpenFileDesc::new(OfdKind::File(file), rw), FdFlags::EMPTY)
            .unwrap();

        let symlink = |h: &mut Harness, target: &[u8], dirfd: i32, path: &[u8]| {
            sys_symlinkat(&h.fds, &mut h.fs, &h.ctx, target, dirfd, path, 7)
        };
        assert_eq!(symlink(&mut h, b"f", AT_FDCWD, b"s"), Ok(0));
        assert_eq!(symlink(&mut h, b"missing/", dirfd, b"../broken"), Ok(0));
        let link = h.fs.lookup_path_at_nofollow(dir, b"/d/s").unwrap();
        let attr = h.fs.getattr(link.handle).unwrap();
        assert_eq!(
            compose_posix_mode(attr.obj_type, attr.mode),
            S_IFLNK | 0o777
        );
        assert_eq!((attr.size, attr.nlink, attr.mtime_ns), (1, 1, 7));
        assert_eq!(h.fs.lookup_path(b"/d/s").unwrap().handle, file);
        for (target, path, err) in [
            (b"".as_slice(), b"new".as_slice(), Errno::ENOENT),
            (b"f", b"", Errno::ENOENT),
            (b"f", b"s", Errno::EEXIST),
            (b"f", b"/broken", Errno::EEXIST),
            (b"f", b"/", Errno::EEXIST),
            (b"f", b".", Errno::EEXIST),
            (b"f", b"..", Errno::EEXIST),
            (b"f", b"new/", Errno::ENOENT),
            (b"f", b"f/", Errno::EEXIST),
            (b"f", b"no/new", Errno::ENOENT),
            (b"f", b"f/new", Errno::ENOTDIR),
            (&[b't'; MAX_PATH_LEN], b"new", Errno::ENAMETOOLONG),
        ] {
            let got = symlink(&mut h, target, AT_FDCWD, path);
            assert_eq!(got, Err(err), "{}", path.escape_ascii());
        }
        assert_eq!(symlink(&mut h, b"f", filefd, b"new"), Err(Errno::ENOTDIR));
        assert_eq!(symlink(&mut h, b"f", 99, b"new"), Err(Errno::EBADF));

        let link = |h: &mut Harness, old: (i32, &[u8]), new: (i32, &[u8]), flags: u32| {
            sys_linkat(
                &h.fds, &mut h.fs, &h.ctx, old.0, old.1, new.0, new.1, flags, 9,
            )
        };
        let cwd = AT_FDCWD;
        assert_eq!(link(&mut h, (cwd, b"f"), (dirfd, b"../hard"), 0), Ok(0));
        assert_eq!(h.fs.lookup_path(b"/hard").unwrap().handle, file);
        // A symbolic link gets a second name itself, unless told to follow it.
        assert_eq!(link(&mut h, (cwd, b"s"), (cwd, b"s2"), 0), Ok(0));
        let (s, s2) = (
            h.fs.lookup_path_at_nofollow(dir, b"/d/s").unwrap().handle,
            h.fs.lookup_path_at_nofollow(dir, b"/d/s2").unwrap().handle,
        );
        assert_eq!(s, s2);
        let follow = AT_SYMLINK_FOLLOW;
        assert_eq!(link(&mut h, (cwd, b"s"), (cwd, b"h3"), follow), Ok(0));
        let empty = AT_EMPTY_PATH;
        assert_eq!(link(&mut h, (filefd, b""), (cwd, b"h4"), empty), Ok(0));
        assert_eq!(h.fs.lookup_path(b"/d/h4").unwrap().handle, file);
        assert_eq!(h.fs.getattr(file).unwrap().nlink, 4);
        for (old, new, flags, err) in [
            ((cwd, b"f".as_slice()), b"s".as_slice(), 0, Errno::EEXIST),
            ((cwd, b"f"), b"new/", 0, Errno::ENOENT),
            ((cwd, b"f/"), b"new", 0, Errno::ENOTDIR),
            ((cwd, b"no"), b"new", 0, Errno::ENOENT),
            ((cwd, b"/broken"), b"new", follow, Errno::ENOENT),
            ((cwd, b"."), b"new", 0, Errno::EPERM),
            ((cwd, b"."), b"s", 0, Errno::EEXIST),
            ((cwd, b""), b"new", 0, Errno::ENOENT),
            ((cwd, b""), b"new", empty, Errno::EPERM),
            ((dirfd, b""), b"new", empty, Errno::EPERM),
            ((0, b""), b"new", empty, Errno::EXDEV),
            ((cwd, b"f"), b"new", AT_SYMLINK_NOFOLLOW, Errno::EINVAL),
        ] {
            let got = link(&mut h, old, (cwd, new), flags);
            assert_eq!(got, Err(err), "{}", old.1.escape_ascii());
        }
        assert_eq!(h.fs.getattr(file).unwrap().nlink, 4);
    }

    #[test]
    fn open_creates_the_file_that_a_dangling_link_leads_to() {
        let mut h = Harness::new();
        let dir_meta = CreateAttrs::new(0o040_755, 0, 0, 1);
        h.fs.mkdir_path(b"/d", dir_meta).unwrap();
        h.fs.create_path(b"/file", CreateAttrs::new(0o100_644, 0, 0, 1))
            .unwrap();
        let mut symlink = |target: &[u8], path: &[u8]| {
            sys_symlinkat(&h.fds, &mut h.fs, &h.ctx, target, AT_FDCWD, path, 1).unwrap();
        };
        symlink(b"d/hop", b"/link");
        symlink(b"../made", b"/d/hop");
        symlink(b"beside", b"/d/near");
        symlink(b"no/file", b"/no_dir");
        symlink(b"newdir/", b"/slash");
        symlink(b"/file/x", b"/in_file");
        // Links into directories that `/dev` and `/proc` hide.
        for dir in [b"/dev".as_slice(), b"/proc", b"/proc/sys", b"/proc/sys/vm"] {
            h.fs.mkdir_path(dir, dir_meta).unwrap();
        }
        let mut symlink = |target: &[u8], path: &[u8]| {
            sys_symlinkat(&h.fds, &mut h.fs, &h.ctx, target, AT_FDCWD, path, 1).unwrap();
        };
        let hidden: [(&[u8], &[u8]); 7] = [
            (b"/dev/null", b"/abs"),
            (b"dev/null", b"/rel"),
            (b"../dev/zero", b"/d/up"),
            (b"/dev", b"/devl"),
            (b"/devl/random", b"/two"),
            (b"proc/uptime", b"/up"),
            (b"d/../proc/sys/vm/overcommit_memory", b"/vm"),
        ];
        for (target, path) in hidden {
            symlink(target, path);
        }
        for i in 0..=MAX_SYMLINK_DEPTH {
            let (name, target) = (format!("/c{i}"), format!("c{}", i + 1));
            symlink(target.as_bytes(), name.as_bytes());
        }

        let open = |h: &mut Harness, path: &[u8], flags: u32| {
            h.put_cstr(USER_BASE, path);
            sys_openat(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut h.fs,
                &mut h.ctx,
                AT_FDCWD,
                USER_BASE,
                flags,
                0o644,
            )
        };
        let create = O_CREAT | O_RDWR;
        for (path, flags, err) in [
            (b"/link".as_slice(), O_RDWR, Errno::ENOENT),
            (b"/link", create | O_EXCL, Errno::EEXIST),
            (
                b"/link",
                create | crate::misc_syscalls::O_NOFOLLOW,
                Errno::ELOOP,
            ),
            (b"/no_dir", create, Errno::ENOENT),
            (b"/slash", create, Errno::EISDIR),
            (b"/abs", create, Errno::ENOENT),
            (b"/rel", create, Errno::ENOENT),
            (b"/d/up", create, Errno::ENOENT),
            (b"/devl/null", create, Errno::ENOENT),
            (b"/two", create, Errno::ENOENT),
            (b"/up", create, Errno::ENOENT),
            (b"/vm", create, Errno::ENOENT),
            (b"/c0", create, Errno::ELOOP),
            // `O_EXCL` doesn't follow the link at the end.
            (b"/c0", create | O_EXCL, Errno::EEXIST),
            (b"/rel", create | O_EXCL, Errno::EEXIST),
            (b"/in_file", create | O_EXCL, Errno::EEXIST),
            (
                b"/link",
                create | O_EXCL | crate::misc_syscalls::O_NOFOLLOW,
                Errno::EEXIST,
            ),
        ] {
            let got = open(&mut h, path, flags);
            assert_eq!(got, Err(err), "{}", path.escape_ascii());
        }
        assert!(h.fs.lookup_path(b"/made").is_err());

        let fd = open(&mut h, b"/link", create).unwrap() as i32;
        let made = h.fs.lookup_path(b"/made").unwrap().handle;
        assert_eq!(h.fds.get(fd).unwrap().kind, OfdKind::File(made));
        assert_eq!(h.fs.lookup_path(b"/link").unwrap().handle, made);
        // The target starts at the directory of the link.
        assert!(open(&mut h, b"/d/near", create).is_ok());
        assert!(h.fs.lookup_path(b"/d/beside").is_ok());
        // Other names in `/dev` are in SnapFS.
        assert!(open(&mut h, b"/devl/mine", create).is_ok());
        assert!(h.fs.lookup_path(b"/dev/mine").is_ok());
        // A chain as long as Linux allows.
        assert!(open(&mut h, b"/c1", create).is_ok());
        assert!(open(&mut h, b"/c41", O_RDONLY).is_ok());
    }

    #[test]
    fn dir_ops_rename_truncate_and_fsync_durability() {
        let mut h = Harness::new();
        let p1 = USER_BASE;
        let p2 = USER_BASE + 0x1000;
        let data_va = USER_BASE + 0x2000;
        let out_va = USER_BASE + 0x3000;

        // mkdirat + nested openat via dirfd.
        h.put_cstr(p1, b"/dir");
        sys_mkdirat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, p1, 0o755,
        )
        .unwrap();
        let dirfd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            p1,
            O_RDONLY | O_DIRECTORY,
            0,
        )
        .unwrap() as i32;

        h.put_cstr(p2, b"note.txt");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            dirfd,
            p2,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;
        h.put_bytes(data_va, b"durable-payload");
        sys_write_file(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            fd,
            data_va,
            15,
        )
        .unwrap();

        // ftruncate / truncate.
        sys_ftruncate(&h.frame, &h.fds, &mut h.fs, fd, 7).unwrap();
        assert_eq!(
            sys_lseek(&mut h.fds, &mut h.fs, fd, 0, SEEK_END).unwrap(),
            7
        );
        assert_eq!(
            sys_ftruncate(&h.frame, &h.fds, &mut h.fs, fd, -1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_ftruncate(&h.frame, &h.fds, &mut h.fs, dirfd, 0),
            Err(Errno::EISDIR)
        );

        h.put_cstr(p1, b"/dir/note.txt");
        sys_truncate(&h.frame, &h.task, &mut h.fs, &h.ctx, p1, 10).unwrap();
        assert_eq!(
            sys_pread64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, out_va, 10, 0).unwrap(),
            10
        );
        assert_eq!(h.get_bytes(out_va, 10), b"durable\0\0\0");

        // fsync persists state across crash/reopen; subsequent unsynced writes are lost.
        let flushes_before = h.faults.flushes.get();
        sys_fsync(&h.frame, &h.fds, &mut h.fs, fd).unwrap();
        assert!(h.faults.flushes.get() > flushes_before);

        // Save snapshot right after fsync, then do an unsynced overwrite.
        let durable_blocks = h.fs.io().snapshot();
        h.put_bytes(data_va, b"UNSYNCED!!");
        sys_pwrite64(&mut h.frame, &h.task, &h.fds, &mut h.fs, fd, data_va, 10, 0).unwrap();

        // Reopen from durable snapshot -> sees "durable\0\0\0".
        let mut reopened = SnapFs::open(
            MemBlockIo::from_snapshot(durable_blocks, SharedFaults::new()),
            h.layout,
            None,
            64,
            false,
        )
        .unwrap()
        .unwrap();
        let entry = reopened.lookup_path(b"/dir/note.txt").unwrap();
        let mut check = [0u8; 10];
        assert_eq!(reopened.read(entry.handle, 0, &mut check).unwrap(), 10);
        assert_eq!(&check, b"durable\0\0\0");

        // renameat2(RENAME_NOREPLACE) and regular renameat.
        h.put_cstr(p2, b"/dir/other.txt");
        let fd_other = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            p2,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;
        h.fds.close(fd_other).unwrap();

        assert_eq!(
            sys_renameat2(
                &h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                &h.ctx,
                AT_FDCWD,
                p1,
                AT_FDCWD,
                p2,
                RENAME_NOREPLACE
            ),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            sys_renameat2(
                &h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                &h.ctx,
                AT_FDCWD,
                p1,
                AT_FDCWD,
                p2,
                RENAME_EXCHANGE
            ),
            Err(Errno::EINVAL)
        );
        sys_renameat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, p1, AT_FDCWD, p2,
        )
        .unwrap();

        // Removing non-empty dir -> ENOTEMPTY; after unlink, AT_REMOVEDIR succeeds.
        h.put_cstr(p1, b"/dir");
        assert_eq!(
            sys_unlinkat(
                &h.frame,
                &h.task,
                &h.fds,
                &mut h.fs,
                &h.ctx,
                AT_FDCWD,
                p1,
                AT_REMOVEDIR
            ),
            Err(Errno::ENOTEMPTY)
        );
        assert_eq!(
            sys_unlinkat(&h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, p1, 0),
            Err(Errno::EISDIR)
        );
        sys_unlinkat(
            &h.frame, &h.task, &h.fds, &mut h.fs, &h.ctx, AT_FDCWD, p2, 0,
        )
        .unwrap();
        sys_unlinkat(
            &h.frame,
            &h.task,
            &h.fds,
            &mut h.fs,
            &h.ctx,
            AT_FDCWD,
            p1,
            AT_REMOVEDIR,
        )
        .unwrap();

        // fdatasync on non-file stdio -> EINVAL.
        assert_eq!(
            sys_fdatasync(&h.frame, &h.fds, &mut h.fs, 1),
            Err(Errno::EINVAL)
        );
        h.fds.close(fd).unwrap();
        h.fds.close(dirfd).unwrap();
    }

    #[test]
    fn io_error_propagates_as_eio_and_poisons_volume() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let data_va = USER_BASE + 0x1000;

        h.put_cstr(path_va, b"/ioerr.txt");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;
        h.put_bytes(data_va, b"hello");
        sys_write_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, data_va, 5).unwrap();

        // Inject flush error on fsync -> EIO and volume latched Failed.
        h.faults.fail_flush.set(true);
        assert_eq!(sys_fsync(&h.frame, &h.fds, &mut h.fs, fd), Err(Errno::EIO));
        h.faults.fail_flush.set(false);

        // Subsequent mutations fail with EIO (VolumeFailed).
        assert_eq!(
            sys_write_file(&mut h.frame, &h.task, &mut h.fds, &mut h.fs, fd, data_va, 5),
            Err(Errno::EIO)
        );
        assert_eq!(sys_fsync(&h.frame, &h.fds, &mut h.fs, fd), Err(Errno::EIO));
    }

    #[test]
    fn fs_error_to_errno_mapping_and_dirent_alignment() {
        assert_eq!(Errno::from(FsError::NotFound), Errno::ENOENT);
        assert_eq!(Errno::from(FsError::StaleHandle), Errno::ENOENT);
        assert_eq!(Errno::from(FsError::AlreadyExists), Errno::EEXIST);
        assert_eq!(Errno::from(FsError::NotDirectory), Errno::ENOTDIR);
        assert_eq!(Errno::from(FsError::IsDirectory), Errno::EISDIR);
        assert_eq!(Errno::from(FsError::DirectoryNotEmpty), Errno::ENOTEMPTY);
        assert_eq!(Errno::from(FsError::InvalidArgument), Errno::EINVAL);
        assert_eq!(Errno::from(FsError::NameTooLong), Errno::ENAMETOOLONG);
        assert_eq!(Errno::from(FsError::NoSpace), Errno::ENOSPC);
        assert_eq!(Errno::from(FsError::VolumeFailed), Errno::EIO);
        assert_eq!(Errno::from(FsError::Io(BlockIoError::IoError)), Errno::EIO);

        assert_eq!(dirent64_reclen(1).unwrap(), 24); // 19 + 1 + 1 = 21 -> 24
        assert_eq!(dirent64_reclen(4).unwrap(), 24); // 19 + 4 + 1 = 24 -> 24
        assert_eq!(dirent64_reclen(5).unwrap(), 32); // 19 + 5 + 1 = 25 -> 32
        assert_eq!(dirent64_reclen(0), Err(Errno::EINVAL));
        assert_eq!(dirent64_reclen(MAX_DIR_NAME_LEN + 1), Err(Errno::EINVAL));

        let mut buf = [0xAAu8; 32];
        assert_eq!(
            encode_dirent64(42, 7, DT_REG, b"abcde", &mut buf).unwrap(),
            32
        );
        assert_eq!(read_u64_le(&buf, 0), 42);
        assert_eq!(read_i64_le(&buf, 8), 7);
        assert_eq!(read_u16_le(&buf, 16), 32);
        assert_eq!(buf[18], DT_REG);
        assert_eq!(&buf[19..24], b"abcde");
        assert!(buf[24..32].iter().all(|&b| b == 0));
    }

    struct SharedFs<S>(Rc<core::cell::RefCell<S>>);

    impl<S: FsOps> FsOps for SharedFs<S> {
        fn root(&self) -> ObjHandle {
            self.0.borrow().root()
        }

        fn lookup_at(
            &mut self,
            parent: ObjHandle,
            name: &[u8],
        ) -> Result<snapfs_core::DirEntry, FsError> {
            self.0.borrow_mut().lookup_at(parent, name)
        }

        fn parent_dir(&mut self, dir: ObjHandle) -> Result<ObjHandle, FsError> {
            self.0.borrow_mut().parent_dir(dir)
        }

        fn readlink(&mut self, handle: ObjHandle) -> Result<Vec<u8>, FsError> {
            self.0.borrow_mut().readlink(handle)
        }

        fn getattr(&mut self, handle: ObjHandle) -> Result<FileAttr, FsError> {
            self.0.borrow_mut().getattr(handle)
        }

        fn setattr(
            &mut self,
            handle: ObjHandle,
            attr: snapfs_core::SetAttr,
        ) -> Result<FileAttr, FsError> {
            self.0.borrow_mut().setattr(handle, attr)
        }

        fn read(
            &mut self,
            handle: ObjHandle,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, FsError> {
            self.0.borrow_mut().read(handle, offset, buf)
        }

        fn write(
            &mut self,
            handle: ObjHandle,
            offset: u64,
            data: &[u8],
            now_ns: u64,
        ) -> Result<usize, FsError> {
            self.0.borrow_mut().write(handle, offset, data, now_ns)
        }

        fn truncate(
            &mut self,
            handle: ObjHandle,
            new_size: u64,
            now_ns: u64,
        ) -> Result<(), FsError> {
            self.0.borrow_mut().truncate(handle, new_size, now_ns)
        }

        fn create(
            &mut self,
            parent: ObjHandle,
            name: &[u8],
            meta: CreateAttrs,
        ) -> Result<ObjHandle, FsError> {
            self.0.borrow_mut().create(parent, name, meta)
        }

        fn mkdir(
            &mut self,
            parent: ObjHandle,
            name: &[u8],
            meta: CreateAttrs,
        ) -> Result<ObjHandle, FsError> {
            self.0.borrow_mut().mkdir(parent, name, meta)
        }

        fn symlink(
            &mut self,
            parent: ObjHandle,
            name: &[u8],
            target: &[u8],
            meta: CreateAttrs,
        ) -> Result<ObjHandle, FsError> {
            self.0.borrow_mut().symlink(parent, name, target, meta)
        }

        fn link(
            &mut self,
            handle: ObjHandle,
            parent: ObjHandle,
            name: &[u8],
            now_ns: u64,
        ) -> Result<(), FsError> {
            self.0.borrow_mut().link(handle, parent, name, now_ns)
        }

        fn unlink(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError> {
            self.0.borrow_mut().unlink(parent, name, now_ns)
        }

        fn rmdir(&mut self, parent: ObjHandle, name: &[u8], now_ns: u64) -> Result<(), FsError> {
            self.0.borrow_mut().rmdir(parent, name, now_ns)
        }

        fn rename(
            &mut self,
            src_dir: ObjHandle,
            src_name: &[u8],
            dst_dir: ObjHandle,
            dst_name: &[u8],
            now_ns: u64,
        ) -> Result<(), FsError> {
            self.0
                .borrow_mut()
                .rename(src_dir, src_name, dst_dir, dst_name, now_ns)
        }

        fn readdir(
            &mut self,
            dir: ObjHandle,
            cursor: Option<&[u8]>,
            max_entries: usize,
        ) -> Result<snapfs_core::ReaddirPage, FsError> {
            self.0.borrow_mut().readdir(dir, cursor, max_entries)
        }

        fn fsync(
            &mut self,
            handle: ObjHandle,
            now_ns: u64,
        ) -> Result<snapfs_core::TxgCommitResult, FsError> {
            self.0.borrow_mut().fsync(handle, now_ns)
        }

        fn sync(&mut self, now_ns: u64) -> Result<snapfs_core::TxgCommitResult, FsError> {
            self.0.borrow_mut().sync(now_ns)
        }
    }

    #[test]
    fn o_append_write_and_writev_stay_atomic_across_preemption() {
        let mut h = Harness::new();
        let path_va = USER_BASE;
        let w1_va = USER_BASE + 0x1000; // 18 pages = 72 KiB (> MAX_IO_CHUNK)
        let w2_va = USER_BASE + 0x1000 + 20 * PAGE_SIZE;
        let iov_va = USER_BASE + 0x1000 + 22 * PAGE_SIZE;
        let unmapped = USER_BASE + USER_PAGES * PAGE_SIZE;

        h.put_cstr(path_va, b"/append.log");
        let fd1 = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_RDWR | O_CREAT | O_APPEND,
            0o644,
        )
        .unwrap() as i32;
        let fd2 = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            path_va,
            O_WRONLY | O_APPEND,
            0,
        )
        .unwrap() as i32;
        let OfdKind::File(handle) = h.fds.get(fd1).unwrap().kind else {
            panic!("expected OfdKind::File");
        };

        let len1 = MAX_IO_CHUNK + 4096; // 68 KiB (forces preemption between chunk 1 and chunk 2)
        let payload1 = vec![b'A'; len1];
        let payload2 = b"INTERLEAVED!";
        h.put_bytes(w1_va, &payload1);
        h.put_bytes(w2_va, payload2);

        let shared = Rc::new(core::cell::RefCell::new(h.fs));
        let mut fs_main = SharedFs(Rc::clone(&shared));
        let injected = Cell::new(false);
        let mut fds2 = FDTable::default();
        let fd2_alt = fds2
            .alloc(
                OpenFileDesc::new(OfdKind::File(handle), OpenFlags::WRONLY | OpenFlags::APPEND),
                FdFlags::EMPTY,
            )
            .unwrap();

        // 1. O_APPEND write: another O_APPEND writer runs at the 64 KiB preemption point.
        assert_eq!(
            sys_write_file_with_preempt(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut fs_main,
                fd1,
                w1_va,
                len1,
                |frame, _| {
                    if !injected.replace(true) {
                        let mut fs_inter = SharedFs(Rc::clone(&shared));
                        sys_write_file(
                            frame,
                            &h.task,
                            &mut fds2,
                            &mut fs_inter,
                            fd2_alt,
                            w2_va,
                            payload2.len(),
                        )
                        .unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap(),
            len1 as u64
        );
        assert!(injected.get());

        // Both ranges must survive intact in valid serialization: [payload2][payload1].
        let mut actual = vec![0u8; payload2.len() + len1];
        assert_eq!(
            shared.borrow_mut().read(handle, 0, &mut actual).unwrap(),
            actual.len()
        );
        assert_eq!(&actual[..payload2.len()], payload2);
        assert_eq!(&actual[payload2.len()..], &payload1[..]);
        assert_eq!(h.fds.get(fd1).unwrap().offset(), actual.len() as u64);

        // 2. O_APPEND writev: another O_APPEND writer runs at the preemption point between iovecs.
        let put = |frame: &mut MockFrame, va: u64, bytes: &[u8]| {
            frame
                .user_space_mut()
                .copy_to_user(h.task.asid(), va, bytes)
                .unwrap();
        };
        let put_iovs = |frame: &mut MockFrame, va: u64, iovs: &[IoVec]| {
            let mut raw = Vec::with_capacity(iovs.len() * IOVEC_SIZE);
            for iov in iovs {
                raw.extend_from_slice(&iov.to_le_bytes());
            }
            frame
                .user_space_mut()
                .copy_to_user(h.task.asid(), va, &raw)
                .unwrap();
        };
        let p_vec1 = vec![b'B'; MAX_IO_CHUNK];
        let p_vec2 = vec![b'C'; 2048];
        let p_inter = b"VEC_INTER!";
        put(&mut h.frame, w1_va, &p_vec1);
        put(&mut h.frame, w1_va + MAX_IO_CHUNK as u64, &p_vec2);
        put(&mut h.frame, w2_va, p_inter);
        put_iovs(
            &mut h.frame,
            iov_va,
            &[
                IoVec {
                    iov_base: w1_va,
                    iov_len: p_vec1.len() as u64,
                },
                IoVec {
                    iov_base: w1_va + MAX_IO_CHUNK as u64,
                    iov_len: p_vec2.len() as u64,
                },
            ],
        );

        let base_len = actual.len() as u64;
        injected.set(false);
        assert_eq!(
            sys_writev_file_with_preempt(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut fs_main,
                fd1,
                iov_va,
                2,
                |frame, _| {
                    if !injected.replace(true) {
                        let mut fs_inter = SharedFs(Rc::clone(&shared));
                        sys_write_file(
                            frame,
                            &h.task,
                            &mut fds2,
                            &mut fs_inter,
                            fd2_alt,
                            w2_va,
                            p_inter.len(),
                        )
                        .unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap(),
            (p_vec1.len() + p_vec2.len()) as u64
        );
        assert!(injected.get());

        let mut tail = vec![0u8; p_inter.len() + p_vec1.len() + p_vec2.len()];
        assert_eq!(
            shared
                .borrow_mut()
                .read(handle, base_len, &mut tail)
                .unwrap(),
            tail.len()
        );
        assert_eq!(&tail[..p_inter.len()], p_inter);
        assert_eq!(
            &tail[p_inter.len()..p_inter.len() + p_vec1.len()],
            &p_vec1[..]
        );
        assert_eq!(&tail[p_inter.len() + p_vec1.len()..], &p_vec2[..]);

        // 3. O_APPEND writev where second iovec faults still atomically appends first iovec.
        let before_partial = base_len + tail.len() as u64;
        put(&mut h.frame, w2_va, b"PART");
        put_iovs(
            &mut h.frame,
            iov_va,
            &[
                IoVec {
                    iov_base: w2_va,
                    iov_len: 4,
                },
                IoVec {
                    iov_base: unmapped,
                    iov_len: 8,
                },
            ],
        );
        assert_eq!(
            sys_writev_file(
                &mut h.frame,
                &h.task,
                &mut h.fds,
                &mut fs_main,
                fd2,
                iov_va,
                2
            )
            .unwrap(),
            4
        );
        let mut partial_check = [0u8; 4];
        assert_eq!(
            shared
                .borrow_mut()
                .read(handle, before_partial, &mut partial_check)
                .unwrap(),
            4
        );
        assert_eq!(&partial_check, b"PART");
    }

    /// A call that yields between chunks keeps the shared offset, so a call on the same open file
    /// description from a cloned table (`fork`) is refused and runs again afterwards.
    #[test]
    fn preempted_calls_keep_the_offset_shared_with_a_cloned_table() {
        const LEN_A: usize = MAX_IO_CHUNK + 4096; // Yields once, between its two chunks.
        const LEN_B: usize = LEN_A + 100;
        let sum = (LEN_A + LEN_B) as u64;
        let a_va = USER_BASE + PAGE_SIZE;
        let b_va = a_va + 18 * PAGE_SIZE;
        let (iov_a, iov_b) = (USER_BASE + 40 * PAGE_SIZE, USER_BASE + 41 * PAGE_SIZE);
        let (data_a, data_b) = (vec![b'A'; LEN_A], vec![b'B'; LEN_B]);
        let both = [&data_a[..], &data_b[..]].concat();

        let mut h = Harness::new();
        h.put_cstr(USER_BASE, b"/shared.bin");
        let fd = sys_openat(
            &mut h.frame,
            &h.task,
            &mut h.fds,
            &mut h.fs,
            &mut h.ctx,
            AT_FDCWD,
            USER_BASE,
            O_RDWR | O_CREAT,
            0o644,
        )
        .unwrap() as i32;
        let OfdKind::File(handle) = h.fds.get(fd).unwrap().kind else {
            panic!("expected OfdKind::File");
        };
        // Two-part vectors whose second part is longer than a chunk.
        for (iov_va, base, len) in [(iov_a, a_va, LEN_A), (iov_b, b_va, LEN_B)] {
            let split = 100;
            let mut raw = Vec::new();
            for (iov_base, iov_len) in [(base, split), (base + split, len as u64 - split)] {
                raw.extend_from_slice(&IoVec { iov_base, iov_len }.to_le_bytes());
            }
            h.put_bytes(iov_va, &raw);
        }
        let task = h.task;
        let mut parent = h.fds;
        let mut child = parent.clone();
        let mut frame = h.frame;
        let shared = Rc::new(core::cell::RefCell::new(h.fs));

        #[derive(Clone, Copy, Debug)]
        enum Io {
            Read,
            Readv,
            Write,
            Writev,
        }
        // Runs one transfer of a whole buffer, calling `at_yield` whenever it yields.
        let transfer =
            |io: Io,
             frame: &mut MockFrame,
             fds: &mut FDTable,
             (va, len, iov_va): (u64, usize, u64),
             at_yield: &mut dyn FnMut(&mut MockFrame) -> Result<(), Errno>| {
                let mut fs = SharedFs(Rc::clone(&shared));
                let hook = |frame: &mut MockFrame, _: EventMask| at_yield(frame);
                match io {
                    Io::Read => {
                        sys_read_file_with_preempt(frame, &task, fds, &mut fs, fd, va, len, hook)
                    }
                    Io::Readv => {
                        sys_readv_file_with_preempt(frame, &task, fds, &mut fs, fd, iov_va, 2, hook)
                    }
                    Io::Write => {
                        sys_write_file_with_preempt(frame, &task, fds, &mut fs, fd, va, len, hook)
                    }
                    Io::Writev => sys_writev_file_with_preempt(
                        frame, &task, fds, &mut fs, fd, iov_va, 2, hook,
                    ),
                }
            };
        let seek = |fds: &mut FDTable, offset: i64, whence: i32| {
            sys_lseek(fds, &mut SharedFs(Rc::clone(&shared)), fd, offset, whence)
        };
        let user_bytes = |frame: &MockFrame, va: u64, len: usize| {
            let mut buf = vec![0u8; len];
            frame
                .user_space()
                .copy_from_user(task.asid(), va, &mut buf)
                .unwrap();
            buf
        };
        let (buf_a, buf_b) = ((a_va, LEN_A, iov_a), (b_va, LEN_B, iov_b));

        for first in [Io::Write, Io::Writev, Io::Read, Io::Readv] {
            for second in [Io::Write, Io::Writev, Io::Read, Io::Readv] {
                let is_write = |io| matches!(io, Io::Write | Io::Writev);
                if is_write(first) != is_write(second) {
                    continue;
                }
                let case = format!("{first:?} then {second:?}");
                let (user_a, user_b, file) = if is_write(first) {
                    (&data_a, &data_b, Vec::new())
                } else {
                    (&vec![0u8; LEN_A], &vec![0u8; LEN_B], both.clone())
                };
                for (va, bytes) in [(a_va, user_a), (b_va, user_b)] {
                    frame
                        .user_space_mut()
                        .copy_to_user(task.asid(), va, bytes)
                        .unwrap();
                }
                shared.borrow_mut().truncate(handle, 0, 1).unwrap();
                shared.borrow_mut().write(handle, 0, &file, 1).unwrap();
                assert_eq!(seek(&mut parent, 0, SEEK_SET), Ok(0));

                let mut nested = Vec::new();
                let done = transfer(first, &mut frame, &mut parent, buf_a, &mut |frame| {
                    let io = transfer(second, frame, &mut child, buf_b, &mut |_| Ok(()));
                    nested.push((
                        io,
                        seek(&mut child, 0, SEEK_CUR),
                        seek(&mut child, 5, SEEK_SET),
                    ));
                    Ok(())
                });
                assert_eq!(done, Ok(LEN_A as u64), "{case}");
                let refused = Err(Errno::EAGAIN);
                assert_eq!(nested, [(refused, refused, refused)], "{case}");
                assert_eq!(seek(&mut child, 0, SEEK_CUR), Ok(LEN_A as u64), "{case}");
                assert_eq!(
                    transfer(second, &mut frame, &mut child, buf_b, &mut |_| Ok(())),
                    Ok(LEN_B as u64),
                    "{case}"
                );

                for fds in [&parent, &child] {
                    assert_eq!(fds.get(fd).unwrap().offset(), sum, "{case}");
                }
                let mut stored = vec![0u8; both.len() + 1];
                let n = shared.borrow_mut().read(handle, 0, &mut stored).unwrap();
                assert!(stored[..n] == both[..], "{case}: file contents");
                assert!(user_bytes(&frame, a_va, LEN_A) == data_a, "{case}: first");
                assert!(user_bytes(&frame, b_va, LEN_B) == data_b, "{case}: second");
            }
        }

        // A call that stops early or fails gives the offset back.
        assert_eq!(seek(&mut parent, 0, SEEK_SET), Ok(0));
        let stopped = transfer(Io::Write, &mut frame, &mut parent, buf_a, &mut |_| {
            Err(Errno::EINTR)
        });
        assert_eq!(stopped, Ok(MAX_IO_CHUNK as u64));
        let unmapped = (USER_BASE + USER_PAGES * PAGE_SIZE, 8, 0);
        assert_eq!(
            transfer(
                Io::Write,
                &mut frame,
                &mut parent,
                unmapped,
                &mut |_| Ok(())
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(seek(&mut child, 0, SEEK_CUR), Ok(MAX_IO_CHUNK as u64));

        // Appending picks its offset only when it stores the data, so it needs no retry.
        shared.borrow_mut().truncate(handle, 0, 1).unwrap();
        parent.fcntl(fd, F_SETFL, u64::from(O_APPEND)).unwrap();
        let mut nested = None;
        let done = transfer(Io::Write, &mut frame, &mut parent, buf_a, &mut |frame| {
            nested = Some(transfer(Io::Write, frame, &mut child, buf_b, &mut |_| {
                Ok(())
            }));
            Ok(())
        });
        assert_eq!((done, nested), (Ok(LEN_A as u64), Some(Ok(LEN_B as u64))));
        assert_eq!(shared.borrow_mut().getattr(handle).unwrap().size, sum);
        assert_eq!(child.get(fd).unwrap().offset(), sum);

        // It still waits for a read that holds the offset, and so does reading a directory.
        let dir = shared.borrow().root();
        let dir_fd = parent
            .alloc(
                OpenFileDesc::new(OfdKind::Dir(dir), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let held = [fd, dir_fd].map(|fd| parent.get(fd).unwrap().hold_offset().unwrap());
        assert_eq!(
            transfer(Io::Write, &mut frame, &mut child, buf_b, &mut |_| Ok(())),
            Err(Errno::EAGAIN)
        );
        assert_eq!(shared.borrow_mut().getattr(handle).unwrap().size, sum);
        let mut list = || {
            let mut fs = SharedFs(Rc::clone(&shared));
            sys_getdents64(&mut frame, &task, &mut parent, &mut fs, dir_fd, a_va, 512)
        };
        assert_eq!(list(), Err(Errno::EAGAIN));
        drop(held);
        assert!(list().unwrap() > 0);
    }
}
