//! Advisory file locking (`flock(2)` and POSIX/OFD `fcntl(2)` record locks).
//!
//! Tracks lock ownership by:
//! - [`LockOwner::Ofd`] (`OpenFileDesc::lock_id`, shared across `dup` and `fork`) for `flock` and
//!   `F_OFD_*` locks;
//! - [`LockOwner::Pid`] (thread group ID `tgid`) for POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW` locks.
//!
//! `flock` locks and `fcntl` byte-range locks occupy separate domains (matching Linux), while
//! POSIX and `F_OFD_*` locks conflict with each other when held by different owners.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use snapfs_core::ObjHandle;

use crate::errno::Errno;
use crate::task::TaskId;

/// Lock ownership domain: open file description (`flock` / `F_OFD_*`) or process (`tgid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOwner {
    /// Open file description lock ID (shared across `dup` and `fork`).
    Ofd(u64),
    /// Process thread group ID (`tgid`) for POSIX record locks.
    Pid(TaskId),
}

/// One active advisory lock entry on a file inode (`ObjHandle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileLockEntry {
    /// Lock owner.
    pub owner: LockOwner,
    /// `true` for write/exclusive lock, `false` for read/shared lock.
    pub exclusive: bool,
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Inclusive ending byte offset (`u64::MAX` means to EOF).
    pub end: u64,
    /// `true` for `flock(2)` domain, `false` for `fcntl(2)` POSIX/OFD domain.
    pub is_flock: bool,
}

impl FileLockEntry {
    /// Returns `true` when `self` and `other` conflict on the same file inode.
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.is_flock == other.is_flock
            && self.owner != other.owner
            && (self.exclusive || other.exclusive)
            && self.start <= other.end
            && other.start <= self.end
    }
}

/// Decoded Linux `struct flock` fields passed to `fcntl(F_GETLK/F_SETLK/F_SETLKW/F_OFD_*)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlockArg {
    /// `F_RDLCK` (0), `F_WRLCK` (1), or `F_UNLCK` (2).
    pub l_type: i16,
    /// `SEEK_SET` (0), `SEEK_CUR` (1), or `SEEK_END` (2).
    pub l_whence: i16,
    /// Byte offset relative to `l_whence`.
    pub l_start: i64,
    /// Length in bytes (`0` = through EOF, negative = backward from `l_start`).
    pub l_len: i64,
    /// Holder PID (`0` for `F_UNLCK`, `-1` for `F_OFD_*` locks).
    pub l_pid: i32,
}

impl FlockArg {
    /// Linux `struct flock` size on x86-64 (32 bytes).
    pub const SIZE: usize = 32;

    /// Parses a Linux x86-64 `struct flock` byte buffer.
    pub fn from_le_bytes(b: &[u8; Self::SIZE]) -> Result<Self, Errno> {
        let l_type = i16::from_le_bytes([b[0], b[1]]);
        let l_whence = i16::from_le_bytes([b[2], b[3]]);
        let l_start = i64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let l_len = i64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let l_pid = i32::from_le_bytes([b[24], b[25], b[26], b[27]]);
        if !(0..=2).contains(&l_type) || !(0..=2).contains(&l_whence) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            l_type,
            l_whence,
            l_start,
            l_len,
            l_pid,
        })
    }

    /// Encodes a Linux x86-64 `struct flock` byte buffer.
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.l_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.l_whence.to_le_bytes());
        out[8..16].copy_from_slice(&self.l_start.to_le_bytes());
        out[16..24].copy_from_slice(&self.l_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.l_pid.to_le_bytes());
        out
    }

    /// Resolves `(l_whence, l_start, l_len)` into an inclusive `[start, end]` byte range.
    pub fn resolve_range(&self, cur_offset: u64, file_size: u64) -> Result<(u64, u64), Errno> {
        let base: i128 = match self.l_whence {
            0 => 0,
            1 => i128::from(cur_offset),
            2 => i128::from(file_size),
            _ => return Err(Errno::EINVAL),
        };
        let raw_start = base
            .checked_add(i128::from(self.l_start))
            .ok_or(Errno::EOVERFLOW)?;
        let (start, end) = if self.l_len > 0 {
            let end = raw_start
                .checked_add(i128::from(self.l_len) - 1)
                .ok_or(Errno::EOVERFLOW)?;
            (raw_start, end)
        } else if self.l_len == 0 {
            (raw_start, i128::from(u64::MAX))
        } else {
            let start = raw_start
                .checked_add(i128::from(self.l_len))
                .ok_or(Errno::EOVERFLOW)?;
            let end = raw_start - 1;
            (start, end)
        };
        if start < 0 || start > i128::from(u64::MAX) || end < start {
            return Err(Errno::EINVAL);
        }
        let end_clamped = if end > i128::from(u64::MAX) {
            u64::MAX
        } else {
            end as u64
        };
        Ok((start as u64, end_clamped))
    }
}

/// Converts a conflicting [`FileLockEntry`] back into a Linux `struct flock` descriptor.
pub fn flock_from_conflict(entry: FileLockEntry) -> FlockArg {
    let l_len = if entry.end == u64::MAX {
        0
    } else {
        entry.end.saturating_sub(entry.start).saturating_add(1) as i64
    };
    let l_pid = match entry.owner {
        LockOwner::Pid(pid) => pid.get() as i32,
        LockOwner::Ofd(_) => -1,
    };
    FlockArg {
        l_type: if entry.exclusive { 1 } else { 0 },
        l_whence: 0, // SEEK_SET
        l_start: entry.start as i64,
        l_len,
        l_pid,
    }
}

/// Pending blocking lock waiter registered on a file inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LockWaiter {
    tid: TaskId,
    handle: ObjHandle,
}

/// Per-agent table of active advisory file locks and blocked lock waiters.
#[derive(Clone, Debug)]
pub struct FileLockTable {
    next_ofd_id: u64,
    ofd_refs: BTreeMap<u64, usize>,
    locks: BTreeMap<ObjHandle, Vec<FileLockEntry>>,
    waiters: Vec<LockWaiter>,
}

impl Default for FileLockTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FileLockTable {
    /// Creates an empty advisory file lock table.
    pub const fn new() -> Self {
        Self {
            next_ofd_id: 1,
            ofd_refs: BTreeMap::new(),
            locks: BTreeMap::new(),
            waiters: Vec::new(),
        }
    }

    /// Allocates a globally unique non-zero OFD lock owner ID with refcount `1`.
    pub fn alloc_ofd_id(&mut self) -> u64 {
        let id = self.next_ofd_id;
        self.next_ofd_id = self.next_ofd_id.saturating_add(1).max(1);
        self.ofd_refs.insert(id, 1);
        id
    }

    /// Increments the global refcount for an inherited OFD lock owner ID (e.g. across `fork`).
    pub fn retain_ofd(&mut self, lock_id: u64) {
        if lock_id == 0 {
            return;
        }
        self.ofd_refs
            .entry(lock_id)
            .and_modify(|c| *c = c.saturating_add(1))
            .or_insert(1);
    }

    /// Probes whether `probe` conflicts with any active lock on `handle`.
    pub fn get_conflict(&self, handle: ObjHandle, probe: &FileLockEntry) -> Option<FileLockEntry> {
        self.locks
            .get(&handle)?
            .iter()
            .copied()
            .find(|existing| existing.conflicts_with(probe))
    }

    /// Attempts to acquire or upgrade `req` on `handle`.
    ///
    /// On success returns any waiter TIDs that may now proceed (e.g., on downgrade).
    /// On conflict returns `Err(conflicting_lock)` without mutating existing locks.
    pub fn try_set_lock(
        &mut self,
        handle: ObjHandle,
        req: FileLockEntry,
    ) -> Result<Vec<TaskId>, FileLockEntry> {
        if let Some(conflict) = self.get_conflict(handle, &req) {
            return Err(conflict);
        }
        let entries = self.locks.entry(handle).or_default();
        let mut weakened = false;
        let mut next = Vec::with_capacity(entries.len() + 2);
        for existing in entries.drain(..) {
            if existing.owner == req.owner
                && existing.is_flock == req.is_flock
                && existing.start <= req.end
                && req.start <= existing.end
            {
                if existing.exclusive && !req.exclusive {
                    weakened = true;
                }
                if existing.start < req.start {
                    next.push(FileLockEntry {
                        end: req.start - 1,
                        ..existing
                    });
                }
                if existing.end > req.end {
                    next.push(FileLockEntry {
                        start: req.end + 1,
                        ..existing
                    });
                }
            } else {
                next.push(existing);
            }
        }
        next.push(req);
        *entries = next;
        Ok(if weakened {
            self.drain_waiters_for(handle)
        } else {
            Vec::new()
        })
    }

    /// Unlocks `[start, end]` for `owner` in domain `is_flock` and returns woken waiter TIDs.
    pub fn unlock(
        &mut self,
        handle: ObjHandle,
        owner: LockOwner,
        is_flock: bool,
        start: u64,
        end: u64,
    ) -> Vec<TaskId> {
        let mut removed = false;
        let mut empty = false;
        if let Some(entries) = self.locks.get_mut(&handle) {
            let mut next = Vec::with_capacity(entries.len());
            for existing in entries.drain(..) {
                if existing.owner == owner
                    && existing.is_flock == is_flock
                    && existing.start <= end
                    && start <= existing.end
                {
                    removed = true;
                    if existing.start < start {
                        next.push(FileLockEntry {
                            end: start - 1,
                            ..existing
                        });
                    }
                    if existing.end > end {
                        next.push(FileLockEntry {
                            start: end + 1,
                            ..existing
                        });
                    }
                } else {
                    next.push(existing);
                }
            }
            empty = next.is_empty();
            *entries = next;
        }
        if empty {
            self.locks.remove(&handle);
        }
        if removed {
            self.drain_waiters_for(handle)
        } else {
            Vec::new()
        }
    }

    /// Decrements the global refcount for `lock_id` and releases all OFD-scoped locks (`flock`
    /// and `F_OFD_*`) held by it on `handle` only when the last reference closes.
    pub fn release_ofd(&mut self, handle: ObjHandle, lock_id: u64) -> Vec<TaskId> {
        if lock_id == 0 {
            return Vec::new();
        }
        if let Some(count) = self.ofd_refs.get_mut(&lock_id) {
            if *count > 1 {
                *count -= 1;
                return Vec::new();
            }
            self.ofd_refs.remove(&lock_id);
        }
        let owner = LockOwner::Ofd(lock_id);
        let mut woken = self.unlock(handle, owner, true, 0, u64::MAX);
        woken.extend(self.unlock(handle, owner, false, 0, u64::MAX));
        woken
    }

    /// Releases all POSIX process locks held by `pid` on `handle`.
    pub fn release_pid(&mut self, handle: ObjHandle, pid: TaskId) -> Vec<TaskId> {
        self.unlock(handle, LockOwner::Pid(pid), false, 0, u64::MAX)
    }

    /// Releases all POSIX process locks held by `pid` across every file inode.
    pub fn release_all_pid(&mut self, pid: TaskId) -> Vec<TaskId> {
        let handles: Vec<ObjHandle> = self
            .locks
            .iter()
            .filter_map(|(&h, list)| {
                list.iter()
                    .any(|e| e.owner == LockOwner::Pid(pid))
                    .then_some(h)
            })
            .collect();
        let mut woken = Vec::new();
        for h in handles {
            woken.extend(self.release_pid(h, pid));
        }
        woken
    }

    /// Registers `tid` as waiting for a lock release on `handle`.
    pub fn add_waiter(&mut self, tid: TaskId, handle: ObjHandle) {
        if !self.waiters.iter().any(|w| w.tid == tid) {
            self.waiters.push(LockWaiter { tid, handle });
        }
    }

    /// Removes `tid` from the lock wait queue (e.g. on signal interrupt or exit).
    pub fn remove_waiter(&mut self, tid: TaskId) {
        self.waiters.retain(|w| w.tid != tid);
    }

    fn drain_waiters_for(&mut self, handle: ObjHandle) -> Vec<TaskId> {
        let mut woken = Vec::new();
        let mut keep = Vec::new();
        for w in self.waiters.drain(..) {
            if w.handle == handle {
                woken.push(w.tid);
            } else {
                keep.push(w);
            }
        }
        self.waiters = keep;
        woken
    }
}
