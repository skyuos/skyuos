//! Runtime syscall codecs and helpers introduced for `LX31a-runtime-prereqs`.
//!
//! All types and helpers are `#![no_std]`, `#![forbid(unsafe_code)]`, panic-free, and use
//! explicit little-endian byte codecs for Linux x86-64 ABI structures (`pollfd`, `stack_t`,
//! `rusage`, `__user_cap_header_struct`, `__user_cap_data_struct`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use frame_api::{VerifiedFrame, VmSpaceOps};
use hv_abi::USER_VA_LIMIT;
use snapfs_core::{DirEntryKind, FsOps, ObjHandle, ObjectType};

use crate::errno::Errno;
use crate::fd_table::{FDTable, OfdKind, FD_CLOEXEC, F_GETFL, F_SETFD, F_SETFL, O_NONBLOCK};
use crate::file_syscalls::{
    compose_posix_mode, resolve_base_dir, FsContext, LinuxStat, AT_EMPTY_PATH, AT_FDCWD,
    AT_SYMLINK_NOFOLLOW, DEFAULT_UMASK, STAT_SIZE_BYTES,
};
use crate::misc_syscalls::{
    fstat_for_pseudo_node, readlink_pseudo_node, resolve_pseudo_path, ProcSnapshot, PseudoFs,
    PseudoNode, PseudoPathMatch,
};
use crate::process::{Credentials, RUSAGE_SIZE};
use crate::scheduler::NSEC_PER_SEC;
use crate::signals::{SigStack, SS_DISABLE};
use crate::task::TaskId;
use crate::user_copy::{copy_cstr_from_user, validate_user_range};

// --- ioctl constants (Linux x86-64 <asm-generic/ioctls.h>) ---

/// Query terminal attributes (`TCGETS`).
pub const TCGETS: u64 = 0x5401;
/// Query terminal window size (`TIOCGWINSZ`).
pub const TIOCGWINSZ: u64 = 0x5413;
/// Number of bytes that can be read (`FIONREAD`).
pub const FIONREAD: u64 = 0x541b;
/// Enable/disable non-blocking I/O (`FIONBIO`).
pub const FIONBIO: u64 = 0x5421;
/// Clear close-on-exec flag (`FIONCLEX`).
pub const FIONCLEX: u64 = 0x5450;
/// Set close-on-exec flag (`FIOCLEX`).
pub const FIOCLEX: u64 = 0x5451;

// --- madvise constants (Linux <asm-generic/mman-common.h>) ---

/// Default kernel read-ahead/page-cache behavior.
pub const MADV_NORMAL: i32 = 0;
/// Expect random page references.
pub const MADV_RANDOM: i32 = 1;
/// Expect sequential page references.
pub const MADV_SEQUENTIAL: i32 = 2;
/// Expect access in the near future.
pub const MADV_WILLNEED: i32 = 3;
/// Discard anonymous / private pages and zero-fill on next fault.
pub const MADV_DONTNEED: i32 = 4;
/// Pages are no longer needed and may be reclaimed lazily.
pub const MADV_FREE: i32 = 8;

// --- access / faccessat constants ---

/// Test for file existence (`F_OK`).
pub const F_OK: u32 = 0;
/// Test for execute permission (`X_OK`).
pub const X_OK: u32 = 1;
/// Test for write permission (`W_OK`).
pub const W_OK: u32 = 2;
/// Test for read permission (`R_OK`).
pub const R_OK: u32 = 4;
/// Use effective IDs for access checks (`AT_EACCESS`).
pub const AT_EACCESS: u32 = 0x200;

// --- Linux capability ABI constants (`capget`) ---

/// Legacy capability ABI version 1 (1 x 32-bit data struct).
pub const _LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
/// Capability ABI version 2 (2 x 32-bit data structs).
pub const _LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
/// Capability ABI version 3 (2 x 32-bit data structs).
pub const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// Size of `struct __user_cap_header_struct` (8 bytes).
pub const CAP_HEADER_SIZE: usize = 8;
/// Size of `struct __user_cap_data_struct` (12 bytes).
pub const CAP_DATA_SIZE: usize = 12;

// --- prctl constants ---

/// Get process dumpable flag (`PR_GET_DUMPABLE`).
pub const PR_GET_DUMPABLE: u64 = 3;
/// Set process dumpable flag (`PR_SET_DUMPABLE`).
pub const PR_SET_DUMPABLE: u64 = 4;
/// Set calling thread name (`PR_SET_NAME`, up to 15 bytes + NUL).
pub const PR_SET_NAME: u64 = 15;
/// Get calling thread name (`PR_GET_NAME`, 16 bytes NUL-terminated).
pub const PR_GET_NAME: u64 = 16;
/// Set `no_new_privs` attribute (`PR_SET_NO_NEW_PRIVS`).
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
/// Get `no_new_privs` attribute (`PR_GET_NO_NEW_PRIVS`).
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
/// Annotate anonymous VMA name (`PR_SET_VMA`).
pub const PR_SET_VMA: u64 = 0x5356_4d41;
/// Sub-option for `PR_SET_VMA` naming anonymous VMAs (`PR_SET_VMA_ANON_NAME`).
pub const PR_SET_VMA_ANON_NAME: u64 = 0;
/// Maximum task `comm` buffer length including trailing NUL (`TASK_COMM_LEN`).
pub const TASK_COMM_LEN: usize = 16;

// --- sigaltstack constants ---

/// Thread is currently executing on the alternate signal stack (`SS_ONSTACK`).
pub const SS_ONSTACK: i32 = 1;
/// Minimum alternate signal stack size on x86-64 (`MINSIGSTKSZ`).
pub const MINSIGSTKSZ: u64 = 2048;
/// Encoded size of Linux x86-64 `stack_t` (24 bytes).
pub const SIGSTACK_SIZE: usize = 24;

// --- getrusage constants ---

/// Calling process resource usage (`RUSAGE_SELF`).
pub const RUSAGE_SELF: i32 = 0;
/// Terminated child processes resource usage (`RUSAGE_CHILDREN`).
pub const RUSAGE_CHILDREN: i32 = -1;
/// Calling thread resource usage (`RUSAGE_THREAD`).
pub const RUSAGE_THREAD: i32 = 1;

// --- poll / ppoll constants ---

/// Encoded size of Linux `struct pollfd` (8 bytes).
pub const POLLFD_SIZE: usize = 8;
/// Maximum number of descriptors accepted in one `poll` / `ppoll` call.
pub const MAX_POLL_FDS: usize = 1024;
/// Maximum path length for `getcwd` / `chdir` / `newfstatat` / `access` / `readlinkat`.
pub const MAX_RUNTIME_PATH_LEN: usize = 4096;

/// Opaque identifier for a refcounted [`FsInfo`] entry (shared across tasks only via `CLONE_FS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FsInfoId(pub u64);

/// Per-process (or `CLONE_FS`-shared) filesystem working-directory state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsInfo {
    /// Backing SnapFS directory handle used when `pseudo_cwd` is `None`.
    pub cwd_handle: ObjHandle,
    /// Absolute path of the directory, for `getcwd`. In SnapFS this is the path that it had when it
    /// became the current directory, or empty if that was not known, so `getcwd` checks it.
    pub cwd_path: Vec<u8>,
    /// Populated when `chdir` targeted a pseudo-directory (`/dev`, `/proc`, `/proc/self`,
    /// `/proc/self/fd`).
    pub pseudo_cwd: Option<PseudoNode>,
    /// File mode creation mask.
    pub umask: u32,
}

struct FsInfoEntry {
    info: FsInfo,
    refs: usize,
}

/// Refcounted table of [`FsInfo`] instances keyed by [`FsInfoId`].
#[derive(Default)]
pub struct FsInfoTable {
    entries: BTreeMap<FsInfoId, FsInfoEntry>,
    next_id: u64,
}

impl FsInfoTable {
    /// Creates a new table seeded with an initial root [`FsInfo`] entry (refcount 1).
    pub fn new(root_handle: ObjHandle) -> (Self, FsInfoId) {
        let mut table = Self {
            entries: BTreeMap::new(),
            next_id: 2,
        };
        let id = FsInfoId(1);
        table.entries.insert(
            id,
            FsInfoEntry {
                info: FsInfo {
                    cwd_handle: root_handle,
                    cwd_path: vec![b'/'],
                    pseudo_cwd: None,
                    umask: DEFAULT_UMASK,
                },
                refs: 1,
            },
        );
        (table, id)
    }

    /// Clones `src_id` into a brand-new unshared [`FsInfoId`] (refcount 1) for `fork` / non-`CLONE_FS`.
    pub fn clone_entry(&mut self, src_id: FsInfoId) -> FsInfoId {
        let cloned = self
            .entries
            .get(&src_id)
            .map(|e| e.info.clone())
            .expect("FsInfoTable::clone_entry: valid src_id");
        let id = FsInfoId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.entries.insert(
            id,
            FsInfoEntry {
                info: cloned,
                refs: 1,
            },
        );
        id
    }

    /// Increments the reference count on `id` when sharing via `CLONE_FS`.
    pub fn retain(&mut self, id: FsInfoId) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.refs = entry.refs.saturating_add(1);
        }
    }

    /// Decrements the reference count on `id`, freeing the entry when it drops to zero.
    pub fn release(&mut self, id: FsInfoId) {
        let remove = if let Some(entry) = self.entries.get_mut(&id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if remove {
            self.entries.remove(&id);
        }
    }

    /// Returns a shared reference to the [`FsInfo`] for `id`.
    pub fn get(&self, id: FsInfoId) -> Option<&FsInfo> {
        self.entries.get(&id).map(|e| &e.info)
    }

    /// Returns a mutable reference to the [`FsInfo`] for `id`.
    pub fn get_mut(&mut self, id: FsInfoId) -> Option<&mut FsInfo> {
        self.entries.get_mut(&id).map(|e| &mut e.info)
    }
}

/// Decoded Linux `struct pollfd` (8 bytes, little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PollFd {
    /// File descriptor to monitor (negative entries are ignored with `revents = 0`).
    pub fd: i32,
    /// Requested event bitmask (`POLLIN`, `POLLOUT`, ...).
    pub events: i16,
    /// Returned event bitmask populated by the kernel.
    pub revents: i16,
}

impl PollFd {
    /// Decodes a `PollFd` from 8 little-endian bytes.
    pub fn from_le_bytes(src: &[u8; POLLFD_SIZE]) -> Self {
        Self {
            fd: i32::from_le_bytes([src[0], src[1], src[2], src[3]]),
            events: i16::from_le_bytes([src[4], src[5]]),
            revents: i16::from_le_bytes([src[6], src[7]]),
        }
    }

    /// Encodes this `PollFd` into 8 little-endian bytes.
    pub fn to_le_bytes(self) -> [u8; POLLFD_SIZE] {
        let mut out = [0u8; POLLFD_SIZE];
        out[0..4].copy_from_slice(&self.fd.to_le_bytes());
        out[4..6].copy_from_slice(&self.events.to_le_bytes());
        out[6..8].copy_from_slice(&self.revents.to_le_bytes());
        out
    }
}

/// Encodes a [`SigStack`] into Linux x86-64 `stack_t` (24 bytes, LE).
pub fn encode_sigstack(ss: SigStack) -> [u8; SIGSTACK_SIZE] {
    let mut out = [0u8; SIGSTACK_SIZE];
    out[0..8].copy_from_slice(&ss.ss_sp.to_le_bytes());
    out[8..12].copy_from_slice(&ss.ss_flags.to_le_bytes());
    out[16..24].copy_from_slice(&ss.ss_size.to_le_bytes());
    out
}

/// Returns a disabled [`SigStack`] (`ss_flags = SS_DISABLE`).
pub const fn disabled_sigstack() -> SigStack {
    SigStack {
        ss_sp: 0,
        ss_flags: SS_DISABLE,
        _pad: 0,
        ss_size: 0,
    }
}

/// Returns `true` if `rsp` currently lies inside an enabled alternate signal stack `ss`.
pub const fn on_alt_stack(rsp: u64, ss: SigStack) -> bool {
    if (ss.ss_flags & SS_DISABLE) != 0 || ss.ss_sp == 0 || ss.ss_size == 0 {
        return false;
    }
    match ss.ss_sp.checked_add(ss.ss_size) {
        Some(end) => rsp >= ss.ss_sp && rsp < end,
        None => false,
    }
}

/// Decodes a [`SigStack`] from Linux x86-64 `stack_t` (24 bytes, LE).
pub fn decode_sigstack(src: &[u8; SIGSTACK_SIZE]) -> SigStack {
    SigStack {
        ss_sp: u64::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]),
        ss_flags: i32::from_le_bytes([src[8], src[9], src[10], src[11]]),
        _pad: 0,
        ss_size: u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]),
    }
}

/// Validates a new [`SigStack`] value for `sigaltstack(2)`.
pub fn validate_new_sigstack(new_ss: SigStack) -> Result<SigStack, Errno> {
    let known = SS_ONSTACK | SS_DISABLE;
    if (new_ss.ss_flags & !known) != 0 {
        return Err(Errno::EINVAL);
    }
    if (new_ss.ss_flags & SS_DISABLE) != 0 {
        return Ok(disabled_sigstack());
    }
    if new_ss.ss_size < MINSIGSTKSZ {
        return Err(Errno::ENOMEM);
    }
    let end = new_ss
        .ss_sp
        .checked_add(new_ss.ss_size)
        .ok_or(Errno::ENOMEM)?;
    if new_ss.ss_sp == 0 || end > USER_VA_LIMIT {
        return Err(Errno::EINVAL);
    }
    Ok(SigStack {
        ss_sp: new_ss.ss_sp,
        ss_flags: 0,
        _pad: 0,
        ss_size: new_ss.ss_size,
    })
}

/// Thread-group-scoped resource usage accounting (`RUSAGE_SELF` exited threads and
/// `RUSAGE_CHILDREN` reaped children), freed only when the entire thread group is reaped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadGroupRusage {
    /// Accumulated user-mode CPU time of non-leader threads that have exited in this group.
    pub exited_threads_cpu_ns: u64,
    /// Accumulated user-mode CPU time of child processes reaped via `wait4` by any thread in this
    /// group (including those children's own reaped descendants).
    pub reaped_children_cpu_ns: u64,
}

/// Per-task runtime metadata tracked by `AgentKernel` for `LX31a` syscalls (`prctl`,
/// `sigaltstack`, per-process `FsInfo`, `ppoll` pending sigmask restore, and `getrusage` CPU time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRuntimeState {
    /// Thread name (`PR_SET_NAME` / `PR_GET_NAME`), NUL-terminated inside 16 bytes.
    pub comm: [u8; TASK_COMM_LEN],
    /// `PR_SET_NO_NEW_PRIVS` flag (`false` initially).
    pub no_new_privs: bool,
    /// `PR_SET_DUMPABLE` flag (`true` initially).
    pub dumpable: bool,
    /// Alternate signal stack (`sigaltstack`).
    pub alt_stack: SigStack,
    /// Refcounted filesystem working-directory state (`CLONE_FS` shares this ID).
    pub fs_info: FsInfoId,
    /// Original signal mask saved by `ppoll` across `-EINTR` until signal delivery / return.
    pub pending_sigmask_restore: Option<u64>,
    /// Number of the system call that the thread is blocked in.
    pub blocked_syscall: Option<u64>,
    /// Accumulated user-mode execution time in nanoseconds (`getrusage`).
    pub user_cpu_ns: u64,
    /// Normalized executable path updated by `execve` (falls back to `init_cmdline` when `None`).
    pub exe_path: Option<Vec<u8>>,
    /// Stable monotonic context ID identifying this task lifetime for per-task XSAVE slots.
    pub xsave_ctx_id: u64,
    /// Calling parent suspended in `CLONE_VFORK` waiting for this child to `execve` or exit.
    pub vfork_parent: Option<TaskId>,
}

impl Default for TaskRuntimeState {
    fn default() -> Self {
        Self::new(b"init", FsInfoId(1))
    }
}

impl TaskRuntimeState {
    /// Creates a new [`TaskRuntimeState`] initialized with `comm_name` and `fs_info`.
    pub fn new(comm_name: &[u8], fs_info: FsInfoId) -> Self {
        let mut comm = [0u8; TASK_COMM_LEN];
        let n = comm_name.len().min(TASK_COMM_LEN - 1);
        comm[..n].copy_from_slice(&comm_name[..n]);
        Self {
            comm,
            no_new_privs: false,
            dumpable: true,
            alt_stack: disabled_sigstack(),
            fs_info,
            pending_sigmask_restore: None,
            blocked_syscall: None,
            user_cpu_ns: 0,
            exe_path: None,
            xsave_ctx_id: 0,
            vfork_parent: None,
        }
    }

    /// Sets the task `comm` name up to the first NUL byte or 15 bytes.
    pub fn set_comm(&mut self, name: &[u8]) {
        self.comm = [0u8; TASK_COMM_LEN];
        let nul = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let n = nul.min(TASK_COMM_LEN - 1);
        self.comm[..n].copy_from_slice(&name[..n]);
    }

    /// Returns the non-NUL prefix slice of `comm`.
    pub fn comm_bytes(&self) -> &[u8] {
        let end = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(TASK_COMM_LEN);
        &self.comm[..end]
    }
}

/// Validates `madvise` advice code. Returns `Ok(true)` for `MADV_DONTNEED`, `Ok(false)` for
/// hint-only accepted advice values, and `Err(Errno::EINVAL)` for unknown codes.
pub const fn classify_madvise(advice: i32) -> Result<bool, Errno> {
    match advice {
        MADV_DONTNEED => Ok(true),
        MADV_NORMAL
        | MADV_RANDOM
        | MADV_SEQUENTIAL
        | MADV_WILLNEED
        | MADV_FREE
        | 12 // MADV_MERGEABLE
        | 13 // MADV_UNMERGEABLE
        | 14 // MADV_HUGEPAGE
        | 15 // MADV_NOHUGEPAGE
        | 16 // MADV_DONTDUMP
        | 17 => Ok(false), // MADV_DODUMP
        _ => Err(Errno::EINVAL),
    }
}

/// Lexically normalizes an absolute or cwd-relative POSIX pathname (resolving `.` and `..`).
pub fn normalize_posix_path(cwd_abs: &[u8], raw: &[u8]) -> Result<Vec<u8>, Errno> {
    if raw.is_empty() {
        return Err(Errno::ENOENT);
    }
    if raw.contains(&0) {
        return Err(Errno::EINVAL);
    }
    if raw.len() > MAX_RUNTIME_PATH_LEN {
        return Err(Errno::ENAMETOOLONG);
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    let seed = if raw[0] == b'/' { &[][..] } else { cwd_abs };
    for source in [seed, raw] {
        for comp in source.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
    }
    if parts.is_empty() {
        return Ok(vec![b'/']);
    }
    let mut out = Vec::new();
    for part in parts {
        if out.len().saturating_add(1).saturating_add(part.len()) > MAX_RUNTIME_PATH_LEN {
            return Err(Errno::ENAMETOOLONG);
        }
        out.push(b'/');
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Converts a relative path evaluated from a pseudo-directory `cwd_path` (e.g. `/proc` or `/dev`)
/// into an absolute SnapFS path rooted at `/` while preserving un-collapsed intermediate
/// components (such as `nodir/..`) once traversal leaves the pseudo prefix. SnapFS has none of the
/// directories below `/proc`, so names of them that a `..` leaves again are dropped.
pub fn preserve_escape_snapfs_path(cwd_path: &[u8], raw: &[u8]) -> Result<Vec<u8>, Errno> {
    if raw.is_empty() {
        return Err(Errno::ENOENT);
    }
    if raw.contains(&0) {
        return Err(Errno::EINVAL);
    }
    if raw.len() > MAX_RUNTIME_PATH_LEN {
        return Err(Errno::ENAMETOOLONG);
    }
    if raw[0] == b'/' {
        return Ok(raw.to_vec());
    }
    let trailing_slash = raw.len() > 1 && raw.ends_with(b"/");
    let mut prefix: Vec<&[u8]> = cwd_path
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    let mut tail: Vec<&[u8]> = Vec::new();
    let mut escaped = false;
    for comp in raw.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if !escaped {
            match comp {
                b"." => continue,
                b".." => {
                    prefix.pop();
                    if prefix.is_empty() {
                        escaped = true;
                    }
                    continue;
                }
                other if prefix.first() == Some(&b"proc".as_slice()) => prefix.push(other),
                other => {
                    escaped = true;
                    tail.push(other);
                }
            }
        } else {
            tail.push(comp);
        }
    }
    let mut out = Vec::new();
    for part in prefix.into_iter().chain(tail) {
        if out.len().saturating_add(1).saturating_add(part.len()) > MAX_RUNTIME_PATH_LEN {
            return Err(Errno::ENAMETOOLONG);
        }
        out.push(b'/');
        out.extend_from_slice(part);
    }
    if out.is_empty() {
        return Ok(vec![b'/']);
    }
    if trailing_slash && !out.ends_with(b"/") {
        out.push(b'/');
    }
    Ok(out)
}

/// Handles `ioctl(fd, cmd, arg)` for descriptor control (`FIOCLEX`, `FIONCLEX`, `FIONBIO`) and
/// returns [`Errno::ENOTTY`] for terminal/device queries on non-tty descriptors.
pub fn sys_ioctl<F: VerifiedFrame>(
    frame: &F,
    fds: &mut FDTable,
    asid: u16,
    fd: i32,
    cmd: u64,
    arg: u64,
) -> Result<u64, Errno> {
    let _ = fds.get(fd)?;
    match cmd {
        FIOCLEX => {
            fds.fcntl(fd, F_SETFD, u64::from(FD_CLOEXEC))?;
            Ok(0)
        }
        FIONCLEX => {
            fds.fcntl(fd, F_SETFD, 0)?;
            Ok(0)
        }
        FIONBIO => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            validate_user_range(arg, 4)?;
            let mut raw = [0u8; 4];
            frame
                .user_space()
                .copy_from_user(asid, arg, &mut raw)
                .map_err(Errno::from)?;
            let cur = fds.fcntl(fd, F_GETFL, 0)? as u32;
            let next = if i32::from_le_bytes(raw) != 0 {
                cur | O_NONBLOCK
            } else {
                cur & !O_NONBLOCK
            };
            fds.fcntl(fd, F_SETFL, u64::from(next))?;
            Ok(0)
        }
        TCGETS | TIOCGWINSZ => Err(Errno::ENOTTY),
        _ => Err(Errno::ENOTTY),
    }
}

/// Implements `capget(hdrp, datap)` reporting zero Linux capabilities for version 1/2/3 headers.
pub fn sys_capget<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    hdr_va: u64,
    data_va: u64,
    mut ensure_writable: impl FnMut(&mut F, u64, usize) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    if hdr_va == 0 {
        return Err(Errno::EFAULT);
    }
    validate_user_range(hdr_va, CAP_HEADER_SIZE)?;
    let mut hdr = [0u8; CAP_HEADER_SIZE];
    frame
        .user_space()
        .copy_from_user(asid, hdr_va, &mut hdr)
        .map_err(Errno::from)?;
    let version = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let pid = i32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    let data_count = match version {
        _LINUX_CAPABILITY_VERSION_1 => 1usize,
        _LINUX_CAPABILITY_VERSION_2 | _LINUX_CAPABILITY_VERSION_3 => 2usize,
        _ => {
            ensure_writable(frame, hdr_va, 4)?;
            frame
                .user_space_mut()
                .copy_to_user(asid, hdr_va, &_LINUX_CAPABILITY_VERSION_3.to_le_bytes())
                .map_err(Errno::from)?;
            return Err(Errno::EINVAL);
        }
    };
    if data_va != 0 {
        let total = data_count * CAP_DATA_SIZE;
        validate_user_range(data_va, total)?;
        ensure_writable(frame, data_va, total)?;
        let zeros = [0u8; 2 * CAP_DATA_SIZE];
        frame
            .user_space_mut()
            .copy_to_user(asid, data_va, &zeros[..total])
            .map_err(Errno::from)?;
    }
    Ok(0)
}

/// Implements `sched_getaffinity(pid, cpusetsize, mask)` for single-vCPU agent partitions.
#[allow(clippy::too_many_arguments)]
pub fn sys_sched_getaffinity<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    caller_pid: TaskId,
    caller_tgid: TaskId,
    pid: i32,
    cpusetsize: u64,
    mask_va: u64,
    mut ensure_writable: impl FnMut(&mut F, u64, usize) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    if pid != 0 && pid as u32 != caller_pid.get() && pid as u32 != caller_tgid.get() {
        return Err(Errno::ESRCH);
    }
    if cpusetsize < 8 || !cpusetsize.is_multiple_of(8) {
        return Err(Errno::EINVAL);
    }
    let write_len = usize::try_from(cpusetsize.min(128)).map_err(|_| Errno::EINVAL)?;
    validate_user_range(mask_va, write_len)?;
    ensure_writable(frame, mask_va, write_len)?;
    let mut mask = vec![0u8; write_len];
    mask[0] = 0x01; // Single vCPU (CPU 0) online in SkyuOS agent partitions.
    frame
        .user_space_mut()
        .copy_to_user(asid, mask_va, &mask)
        .map_err(Errno::from)?;
    Ok(8)
}

/// Implements `getrusage(who, usage)` with accumulated per-task `user_cpu_ns`.
#[allow(clippy::too_many_arguments)]
pub fn sys_getrusage<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    who: i32,
    usage_va: u64,
    self_ns: u64,
    thread_ns: u64,
    children_ns: u64,
    mut ensure_writable: impl FnMut(&mut F, u64, usize) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    let utime_ns = match who {
        RUSAGE_SELF => self_ns,
        RUSAGE_THREAD => thread_ns,
        RUSAGE_CHILDREN => children_ns,
        _ => return Err(Errno::EINVAL),
    };
    validate_user_range(usage_va, RUSAGE_SIZE)?;
    ensure_writable(frame, usage_va, RUSAGE_SIZE)?;
    let mut buf = [0u8; RUSAGE_SIZE];
    let sec = (utime_ns / NSEC_PER_SEC) as i64;
    let usec = ((utime_ns % NSEC_PER_SEC) / 1000) as i64;
    buf[0..8].copy_from_slice(&sec.to_le_bytes());
    buf[8..16].copy_from_slice(&usec.to_le_bytes());
    frame
        .user_space_mut()
        .copy_to_user(asid, usage_va, &buf)
        .map_err(Errno::from)?;
    Ok(0)
}

/// Checks POSIX `access` / `faccessat` permission bits against `mode`, the caller's credentials and
/// its supplementary `groups`.
#[allow(clippy::too_many_arguments)]
pub fn check_mode_access(
    posix_mode: u32,
    file_uid: u32,
    file_gid: u32,
    creds: Credentials,
    groups: &[u32],
    check_mode: u32,
    use_effective: bool,
    read_only_fs: bool,
) -> Result<(), Errno> {
    if (check_mode & !(R_OK | W_OK | X_OK)) != 0 {
        return Err(Errno::EINVAL);
    }
    if check_mode == F_OK {
        return Ok(());
    }
    if (check_mode & W_OK) != 0 && read_only_fs {
        return Err(Errno::EROFS);
    }
    let uid = if use_effective { creds.euid } else { creds.uid };
    let gid = if use_effective { creds.egid } else { creds.gid };
    if uid == 0 {
        if (check_mode & X_OK) != 0 && (posix_mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        return Ok(());
    }
    let perm = if uid == file_uid {
        (posix_mode >> 6) & 0o7
    } else if gid == file_gid || groups.contains(&file_gid) {
        (posix_mode >> 3) & 0o7
    } else {
        posix_mode & 0o7
    };
    if (check_mode & perm) != check_mode {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// Classification of a pathname resolved against `dirfd`, `cwd_path`, and `pseudo_cwd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedPathKind {
    /// Matched a concrete pseudo-filesystem node (`/proc/...` or `/dev/...`).
    Pseudo(PseudoNode, Vec<u8>),
    /// Stays under `/proc` or `/dev` and does not exist (must never fall through to SnapFS).
    MissingInPseudo,
    /// SnapFS path (absolute when escaping `pseudo_cwd` via `..` so it resolves from root).
    SnapFs(Vec<u8>),
}

/// Classifies `path` against `dirfd`, or against the current directory: `cwd`, with the path
/// `cwd_path`, or `pseudo_cwd`.
///
/// Prevents relative paths under `/proc` from leaking into a stale SnapFS `cwd_handle`, allows
/// real SnapFS paths under `/dev/...` (e.g. `/dev/shm/x`) to resolve from root, preserves
/// trailing-slash `ENOTDIR` on non-directory pseudo nodes, and honors relative `proc/...` or
/// `dev/...` from `/`.
///
/// A `dirfd` that is no directory gives [`ResolvedPathKind::SnapFs`], and [`resolve_base_dir`]
/// then reports it.
#[allow(clippy::too_many_arguments)]
pub fn classify_at_path<S: FsOps>(
    fs: &mut S,
    fds: &FDTable,
    pseudo: &PseudoFs,
    dirfd: i32,
    cwd: ObjHandle,
    cwd_path: &[u8],
    pseudo_cwd: Option<PseudoNode>,
    path: &[u8],
) -> Result<ResolvedPathKind, Errno> {
    const NO_NAMES: &[u8] = b"";
    if path.is_empty() && dirfd == AT_FDCWD {
        return Err(Errno::ENOENT);
    }
    // `path` starts at the directory `pseudo_dir` of `/dev` or `/proc`, or else at `dir`.
    let (dir, pseudo_dir) = if path.starts_with(b"/") {
        (fs.root(), NO_NAMES)
    } else if dirfd == AT_FDCWD {
        match pseudo_cwd {
            Some(_) => (fs.root(), cwd_path),
            None => (cwd, NO_NAMES),
        }
    } else {
        let ofd = fds.get(dirfd)?;
        let pseudo_dir = pseudo.node_for_ofd(ofd).and_then(PseudoNode::dir_path);
        match (ofd.kind, pseudo_dir) {
            (OfdKind::Dir(dir), _) => (dir, NO_NAMES),
            (_, Some(pseudo_dir)) if !path.is_empty() => (fs.root(), pseudo_dir),
            _ => return Ok(ResolvedPathKind::SnapFs(path.to_vec())),
        }
    };
    let from_pseudo_dir = !pseudo_dir.is_empty();
    match abs_path_near_root(fs, dir, pseudo_dir, path)? {
        Some(abs) => classify_abs_path(abs, from_pseudo_dir, path),
        None if from_pseudo_dir => {
            preserve_escape_snapfs_path(pseudo_dir, path).map(ResolvedPathKind::SnapFs)
        }
        None => Ok(ResolvedPathKind::SnapFs(path.to_vec())),
    }
}

/// Classifies the normalized absolute path `abs`, which the caller of the system call wrote as
/// `orig`. A SnapFS path stays as it was written unless it is relative to a pseudo directory.
fn classify_abs_path(
    abs: Vec<u8>,
    from_pseudo_dir: bool,
    orig: &[u8],
) -> Result<ResolvedPathKind, Errno> {
    let mut with_slash = abs.clone();
    if orig.len() > 1 && orig.ends_with(b"/") && !with_slash.ends_with(b"/") {
        with_slash.push(b'/');
    }
    match resolve_pseudo_path(&with_slash)? {
        PseudoPathMatch::Node(node) => Ok(ResolvedPathKind::Pseudo(node, abs)),
        PseudoPathMatch::MissingInPseudo => {
            // `/proc` is pure virtual read-only; unknown paths under `/dev/...` (e.g.
            // `/dev/shm/x`) fall through to SnapFS resolved from root using `abs`.
            if abs == b"/dev" || abs.starts_with(b"/dev/") {
                Ok(ResolvedPathKind::SnapFs(with_slash))
            } else {
                Ok(ResolvedPathKind::MissingInPseudo)
            }
        }
        PseudoPathMatch::NotPseudo if from_pseudo_dir => Ok(ResolvedPathKind::SnapFs(with_slash)),
        PseudoPathMatch::NotPseudo => Ok(ResolvedPathKind::SnapFs(orig.to_vec())),
    }
}

/// Returns the absolute form of `path` if it can lead to `/dev` or `/proc`: if the directory
/// that it goes on from after its last `..` is the root directory, `/dev`, or below `/proc`. The
/// path starts at the SnapFS directory `dir`, behind the names in `pseudo_dir`.
///
/// Looks up each directory that a `..` leaves, as Linux does. So `missing/../dev/null` isn't
/// `/dev/null`, and neither is `link/../dev/null` if the link leads away from the root directory.
///
/// Returns `None` if there is no such directory. Looking up `path` in SnapFS fails for the same
/// reason.
fn abs_path_near_root<S: FsOps>(
    fs: &mut S,
    dir: ObjHandle,
    pseudo_dir: &[u8],
    path: &[u8],
) -> Result<Option<Vec<u8>>, Errno> {
    let root = fs.root();
    // The path so far leads to `names` in the directory `top`.
    let mut top = dir;
    let mut names: Vec<&[u8]> = pseudo_dir
        .split(|&b| b == b'/')
        .filter(|name| !name.is_empty())
        .collect();
    let mut went_up = false;
    for name in path.split(|&b| b == b'/') {
        match name {
            b"" | b"." => continue,
            b".." => went_up = true,
            name => {
                names.push(name);
                continue;
            }
        }
        if !names.is_empty() {
            if let Some(mut abs) = path_near_root(fs, top) {
                push_names(&mut abs, &names);
                match resolve_pseudo_path(&abs) {
                    Ok(PseudoPathMatch::Node(node)) if node.is_dir() => {
                        names.pop();
                        continue;
                    }
                    Ok(PseudoPathMatch::Node(_)) => return Err(Errno::ENOTDIR),
                    Ok(PseudoPathMatch::MissingInPseudo) if abs.starts_with(b"/proc/") => {
                        return Err(Errno::ENOENT);
                    }
                    _ => {}
                }
            }
            let mut below_top = vec![b'.'];
            push_names(&mut below_top, &names);
            match fs.lookup_path_at(top, &below_top) {
                Ok(entry) if entry.kind == DirEntryKind::Directory => top = entry.handle,
                _ => return Ok(None),
            }
            names.clear();
        }
        match fs.parent_dir(top) {
            Ok(parent) => top = parent,
            Err(_) => return Ok(None),
        }
    }

    if top != root && !went_up {
        return Ok(None);
    }
    let Some(mut abs) = path_near_root(fs, top) else {
        return Ok(None);
    };
    push_names(&mut abs, &names);
    if abs.is_empty() {
        abs.push(b'/');
    }
    Ok(Some(abs))
}

/// Returns the path of the SnapFS directory `dir` if it is `/dev`, or nothing if it is `/`.
/// `None` if it is another one.
fn path_near_root<S: FsOps>(fs: &mut S, dir: ObjHandle) -> Option<Vec<u8>> {
    let root = fs.root();
    if dir == root {
        return Some(Vec::new());
    }
    // SnapFS can have a `/dev` as well. It holds what is no device, such as `/dev/shm`.
    let is_dev = fs.parent_dir(dir) == Ok(root) && fs.lookup_at(root, b"dev").ok()?.handle == dir;
    is_dev.then(|| b"/dev".to_vec())
}

fn push_names(path: &mut Vec<u8>, names: &[&[u8]]) {
    for name in names {
        path.push(b'/');
        path.extend_from_slice(name);
    }
}

/// Implements `newfstatat(dirfd, pathname, statbuf, flags)` over `PseudoFs` and `SnapFS`.
#[allow(clippy::too_many_arguments)]
pub fn sys_newfstatat<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    cwd_path: &[u8],
    pseudo_cwd: Option<PseudoNode>,
    pseudo: &PseudoFs,
    snap: &ProcSnapshot<'_>,
    asid: u16,
    dirfd: i32,
    path_va: u64,
    stat_va: u64,
    flags: u32,
    mut ensure_writable: impl FnMut(&mut F, u64, usize) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    let valid_flags = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | crate::file_syscalls::AT_NO_AUTOMOUNT;
    if (flags & !valid_flags) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = copy_cstr_from_user(frame.user_space(), asid, path_va, MAX_RUNTIME_PATH_LEN)?;
    let st = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        if dirfd == AT_FDCWD {
            if let Some(node) = pseudo_cwd {
                fstat_for_pseudo_node(node, Some(snap))
            } else {
                let attr = fs.getattr(ctx.cwd()).map_err(Errno::from)?;
                LinuxStat::from_file_attr(&attr)
            }
        } else {
            let ofd = fds.get(dirfd)?;
            match ofd.kind {
                OfdKind::File(h) | OfdKind::Dir(h) => {
                    let attr = fs.getattr(h).map_err(Errno::from)?;
                    LinuxStat::from_file_attr(&attr)
                }
                OfdKind::Custom(_) => {
                    if let Some(node) = pseudo.node_for_ofd(ofd) {
                        fstat_for_pseudo_node(node, Some(snap))
                    } else {
                        return Err(Errno::EBADF);
                    }
                }
                _ => LinuxStat {
                    st_mode: match ofd.kind {
                        OfdKind::Pipe(_) => 0o010_600,
                        OfdKind::Socket(_) => 0o140_777,
                        OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => 0o020_620,
                        _ => 0o0600,
                    },
                    st_nlink: 1,
                    ..Default::default()
                },
            }
        }
    } else {
        match classify_at_path(
            fs,
            fds,
            pseudo,
            dirfd,
            ctx.cwd(),
            cwd_path,
            pseudo_cwd,
            &path,
        )? {
            ResolvedPathKind::Pseudo(node, _) => fstat_for_pseudo_node(node, Some(snap)),
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::SnapFs(snap_path) => {
                let base = resolve_base_dir(fs, fds, ctx, dirfd, &snap_path)?;
                let entry = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                    fs.lookup_path_at_nofollow(base, &snap_path)
                } else {
                    fs.lookup_path_at(base, &snap_path)
                }
                .map_err(Errno::from)?;
                let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
                LinuxStat::from_file_attr(&attr)
            }
        }
    };
    validate_user_range(stat_va, STAT_SIZE_BYTES)?;
    ensure_writable(frame, stat_va, STAT_SIZE_BYTES)?;
    let encoded = st.to_le_bytes();
    frame
        .user_space_mut()
        .copy_to_user(asid, stat_va, &encoded)
        .map_err(Errno::from)?;
    Ok(0)
}

/// Implements `access` / `faccessat` / `faccessat2`.
#[allow(clippy::too_many_arguments)]
pub fn sys_faccessat<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    cwd_path: &[u8],
    pseudo_cwd: Option<PseudoNode>,
    pseudo: &PseudoFs,
    creds: Credentials,
    groups: &[u32],
    asid: u16,
    dirfd: i32,
    path_va: u64,
    mode: u32,
    flags: u32,
    read_only_fs: bool,
) -> Result<u64, Errno> {
    let valid_flags = AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
    if (flags & !valid_flags) != 0 {
        return Err(Errno::EINVAL);
    }
    if (mode & !(R_OK | W_OK | X_OK)) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = copy_cstr_from_user(frame.user_space(), asid, path_va, MAX_RUNTIME_PATH_LEN)?;
    if path.is_empty() && (flags & AT_EMPTY_PATH) == 0 {
        return Err(Errno::ENOENT);
    }
    let attr = if path.is_empty() {
        if dirfd == AT_FDCWD {
            if let Some(node) = pseudo_cwd {
                let st = fstat_for_pseudo_node(node, None);
                check_mode_access(
                    st.st_mode,
                    st.st_uid,
                    st.st_gid,
                    creds,
                    groups,
                    mode,
                    (flags & AT_EACCESS) != 0,
                    true,
                )?;
                return Ok(0);
            }
            fs.getattr(ctx.cwd()).map_err(Errno::from)?
        } else {
            let ofd = fds.get(dirfd)?;
            match ofd.kind {
                OfdKind::File(h) | OfdKind::Dir(h) => fs.getattr(h).map_err(Errno::from)?,
                OfdKind::Custom(_) => {
                    let Some(node) = pseudo.node_for_ofd(ofd) else {
                        return Err(Errno::EBADF);
                    };
                    let st = fstat_for_pseudo_node(node, None);
                    let ro = read_only_fs
                        || !matches!(
                            node,
                            PseudoNode::DevNull
                                | PseudoNode::DevZero
                                | PseudoNode::DevRandom
                                | PseudoNode::DevUrandom
                        );
                    check_mode_access(
                        st.st_mode,
                        st.st_uid,
                        st.st_gid,
                        creds,
                        groups,
                        mode,
                        (flags & AT_EACCESS) != 0,
                        ro,
                    )?;
                    return Ok(0);
                }
                _ => return Err(Errno::EBADF),
            }
        }
    } else {
        match classify_at_path(
            fs,
            fds,
            pseudo,
            dirfd,
            ctx.cwd(),
            cwd_path,
            pseudo_cwd,
            &path,
        )? {
            ResolvedPathKind::Pseudo(node, _) => {
                let st = fstat_for_pseudo_node(node, None);
                let ro = read_only_fs
                    || !matches!(
                        node,
                        PseudoNode::DevNull
                            | PseudoNode::DevZero
                            | PseudoNode::DevRandom
                            | PseudoNode::DevUrandom
                    );
                check_mode_access(
                    st.st_mode,
                    st.st_uid,
                    st.st_gid,
                    creds,
                    groups,
                    mode,
                    (flags & AT_EACCESS) != 0,
                    ro,
                )?;
                return Ok(0);
            }
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::SnapFs(snap_path) => {
                let base = resolve_base_dir(fs, fds, ctx, dirfd, &snap_path)?;
                let entry = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                    fs.lookup_path_at_nofollow(base, &snap_path)
                } else {
                    fs.lookup_path_at(base, &snap_path)
                }
                .map_err(Errno::from)?;
                fs.getattr(entry.handle).map_err(Errno::from)?
            }
        }
    };
    let posix_mode = compose_posix_mode(attr.obj_type, attr.mode);
    check_mode_access(
        posix_mode,
        attr.uid,
        attr.gid,
        creds,
        groups,
        mode,
        (flags & AT_EACCESS) != 0,
        read_only_fs,
    )?;
    Ok(0)
}

/// Implements `readlink` / `readlinkat` over `PseudoFs` (`/proc/self/exe`, `/proc/self/fd/<n>`)
/// and `SnapFS` (returning symlink target bytes, `EINVAL` for non-symlinks, `ENOENT` if missing).
#[allow(clippy::too_many_arguments)]
pub fn sys_readlinkat<F: VerifiedFrame, S: FsOps>(
    frame: &mut F,
    fds: &FDTable,
    fs: &mut S,
    ctx: &FsContext,
    cwd_path: &[u8],
    pseudo_cwd: Option<PseudoNode>,
    pseudo: &PseudoFs,
    snap: &ProcSnapshot<'_>,
    asid: u16,
    dirfd: i32,
    path_va: u64,
    buf_va: u64,
    buf_len: usize,
    mut ensure_writable: impl FnMut(&mut F, u64, usize) -> Result<(), Errno>,
) -> Result<u64, Errno> {
    if buf_len == 0 {
        return Err(Errno::EINVAL);
    }
    let path = copy_cstr_from_user(frame.user_space(), asid, path_va, MAX_RUNTIME_PATH_LEN)?;
    match classify_at_path(
        fs,
        fds,
        pseudo,
        dirfd,
        ctx.cwd(),
        cwd_path,
        pseudo_cwd,
        &path,
    )? {
        ResolvedPathKind::Pseudo(node, _) => {
            let target = readlink_pseudo_node(node, snap)?;
            let take = target.len().min(buf_len);
            validate_user_range(buf_va, take)?;
            if take > 0 {
                ensure_writable(frame, buf_va, take)?;
                frame
                    .user_space_mut()
                    .copy_to_user(asid, buf_va, &target[..take])
                    .map_err(Errno::from)?;
            }
            Ok(take as u64)
        }
        ResolvedPathKind::MissingInPseudo => Err(Errno::ENOENT),
        ResolvedPathKind::SnapFs(snap_path) => {
            let base = resolve_base_dir(fs, fds, ctx, dirfd, &snap_path)?;
            let entry = fs
                .lookup_path_at_nofollow(base, &snap_path)
                .map_err(Errno::from)?;
            let attr = fs.getattr(entry.handle).map_err(Errno::from)?;
            match attr.obj_type {
                ObjectType::Symlink => {
                    let target = fs.readlink(entry.handle).map_err(Errno::from)?;
                    let take = target.len().min(buf_len);
                    validate_user_range(buf_va, take)?;
                    if take > 0 {
                        ensure_writable(frame, buf_va, take)?;
                        frame
                            .user_space_mut()
                            .copy_to_user(asid, buf_va, &target[..take])
                            .map_err(Errno::from)?;
                    }
                    Ok(take as u64)
                }
                _ => Err(Errno::EINVAL),
            }
        }
    }
}
