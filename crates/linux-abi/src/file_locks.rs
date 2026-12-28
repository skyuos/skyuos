//! Advisory file locking (`flock(2)` and POSIX/OFD `fcntl(2)` record locks).
//!
//! Tracks lock ownership by:
//! - [`LockOwner::Ofd`] (`OpenFileDesc::lock_id`, refcounted across `dup` and `fork`) for `flock`
//!   and `F_OFD_*` locks;
//! - [`LockOwner::Pid`] (thread group ID `tgid`) for POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW` locks.
//!
//! `flock` locks and `fcntl` byte-range locks occupy separate domains (matching Linux), while
//! POSIX and `F_OFD_*` locks conflict with each other when held by different owners. Total lock
//! records and waiters are strictly bounded by [`MAX_FILE_LOCKS`] and [`MAX_LOCK_WAITERS`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use snapfs_core::ObjHandle;

use crate::errno::Errno;
use crate::task::TaskId;

/// Global upper bound on active advisory lock records across all files.
pub const MAX_FILE_LOCKS: usize = 1024;
/// Global upper bound on concurrently blocked advisory lock waiters.
pub const MAX_LOCK_WAITERS: usize = 64;

/// Lock ownership domain: open file description (`flock` / `F_OFD_*`) or process (`tgid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOwner {
    /// Open file description lock ID (shared and refcounted across `dup` and `fork`).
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

/// Error returned by [`FileLockTable::try_set_lock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetLockError {
    /// A conflicting lock held by another owner blocks the request (table unchanged).
    Conflict(FileLockEntry),
    /// Applying the request would exceed [`MAX_FILE_LOCKS`] (table unchanged).
    NoLocks,
}

/// Error returned by [`FileLockTable::try_set_flock`].
///
/// Carries any waiter TIDs woken because the caller's previous `flock` lock was dropped
/// before evaluating the new mode (matching Linux `flock(2)` conversion semantics).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlockError {
    /// A conflicting lock blocks the new mode; prior lock was already dropped.
    Conflict(FileLockEntry, Vec<TaskId>),
    /// Inserting the new lock would exceed [`MAX_FILE_LOCKS`]; prior lock was already dropped.
    NoLocks(Vec<TaskId>),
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
    req: Option<FileLockEntry>,
}

/// Per-agent table of active advisory file locks and blocked lock waiters.
#[derive(Clone, Debug)]
pub struct FileLockTable {
    next_ofd_id: u64,
    ofd_refs: BTreeMap<u64, usize>,
    locks: BTreeMap<ObjHandle, Vec<FileLockEntry>>,
    total_locks: usize,
    waiters: Vec<LockWaiter>,
}

impl Default for FileLockTable {
    fn default() -> Self {
        Self::new()
    }
}

fn ranges_touch_or_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_end.saturating_add(1) >= b_start && b_end.saturating_add(1) >= a_start
}

impl FileLockTable {
    /// Creates an empty advisory file lock table.
    pub const fn new() -> Self {
        Self {
            next_ofd_id: 1,
            ofd_refs: BTreeMap::new(),
            locks: BTreeMap::new(),
            total_locks: 0,
            waiters: Vec::new(),
        }
    }

    /// Returns the total number of active lock records across all files.
    pub const fn total_locks(&self) -> usize {
        self.total_locks
    }

    /// Returns the number of currently blocked lock waiters.
    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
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

    /// Returns `true` if `lock_id` still has at least one live open file description reference.
    pub fn is_ofd_live(&self, lock_id: u64) -> bool {
        lock_id != 0 && self.ofd_refs.contains_key(&lock_id)
    }

    /// Probes whether `probe` conflicts with any active lock on `handle`.
    pub fn get_conflict(&self, handle: ObjHandle, probe: &FileLockEntry) -> Option<FileLockEntry> {
        self.locks
            .get(&handle)?
            .iter()
            .copied()
            .find(|existing| existing.conflicts_with(probe))
    }

    /// Atomically applies a POSIX/OFD `fcntl` byte-range lock request on `handle`.
    ///
    /// Coalesces overlapping/adjacent entries of the same `(owner, is_flock, exclusive)`.
    /// Leaves state untouched on either conflict or [`MAX_FILE_LOCKS`] exhaustion.
    pub fn try_set_lock(
        &mut self,
        handle: ObjHandle,
        req: FileLockEntry,
    ) -> Result<Vec<TaskId>, SetLockError> {
        if let Some(conflict) = self.get_conflict(handle, &req) {
            return Err(SetLockError::Conflict(conflict));
        }
        let existing_len = self.locks.get(&handle).map_or(0, Vec::len);
        let mut weakened = false;
        let mut merged = req;
        let mut next = Vec::new();
        next.try_reserve(existing_len.saturating_add(2))
            .map_err(|_| SetLockError::NoLocks)?;
        if let Some(entries) = self.locks.get(&handle) {
            for &existing in entries {
                if existing.owner == req.owner && existing.is_flock == req.is_flock {
                    if existing.exclusive == req.exclusive
                        && ranges_touch_or_overlap(
                            existing.start,
                            existing.end,
                            merged.start,
                            merged.end,
                        )
                    {
                        merged.start = merged.start.min(existing.start);
                        merged.end = merged.end.max(existing.end);
                        continue;
                    }
                    if existing.start <= req.end && req.start <= existing.end {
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
                        continue;
                    }
                }
                next.push(existing);
            }
        }
        if next.try_reserve(1).is_err() {
            return Err(SetLockError::NoLocks);
        }
        next.push(merged);
        let new_total = self
            .total_locks
            .saturating_sub(existing_len)
            .saturating_add(next.len());
        if new_total > MAX_FILE_LOCKS {
            return Err(SetLockError::NoLocks);
        }
        self.total_locks = new_total;
        self.locks.insert(handle, next);
        Ok(if weakened {
            self.drain_waiters_for(handle)
        } else {
            Vec::new()
        })
    }

    /// Applies a `flock(2)` lock acquisition or mode conversion on `handle`.
    ///
    /// Matches Linux `flock(2)` semantics:
    /// - Re-acquiring the exact same mode is a no-op.
    /// - Converting `LOCK_SH <-> LOCK_EX` drops the caller's existing `flock` lock and wakes
    ///   eligible waiters *before* checking the new mode (preventing SH->EX deadlocks).
    pub fn try_set_flock(
        &mut self,
        handle: ObjHandle,
        owner: LockOwner,
        exclusive: bool,
    ) -> Result<Vec<TaskId>, FlockError> {
        let already_same = self.locks.get(&handle).is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.owner == owner && e.is_flock && e.exclusive == exclusive)
        });
        if already_same {
            return Ok(Vec::new());
        }
        let dropped_woken = self.unlock_inner(handle, owner, true, 0, u64::MAX);
        let req = FileLockEntry {
            owner,
            exclusive,
            start: 0,
            end: u64::MAX,
            is_flock: true,
        };
        if let Some(conflict) = self.get_conflict(handle, &req) {
            return Err(FlockError::Conflict(conflict, dropped_woken));
        }
        if self.total_locks >= MAX_FILE_LOCKS {
            return Err(FlockError::NoLocks(dropped_woken));
        }
        let entries = self.locks.entry(handle).or_default();
        if entries.try_reserve(1).is_err() {
            return Err(FlockError::NoLocks(dropped_woken));
        }
        entries.push(req);
        self.total_locks += 1;
        Ok(dropped_woken)
    }

    /// Unlocks `[start, end]` for `owner` in domain `is_flock` (checked against [`MAX_FILE_LOCKS`]
    /// when a partial unlock splits an existing lock into two).
    pub fn try_unlock(
        &mut self,
        handle: ObjHandle,
        owner: LockOwner,
        is_flock: bool,
        start: u64,
        end: u64,
    ) -> Result<Vec<TaskId>, Errno> {
        let Some(entries) = self.locks.get(&handle) else {
            return Ok(Vec::new());
        };
        let existing_len = entries.len();
        let mut removed = false;
        let mut next = Vec::new();
        next.try_reserve(existing_len.saturating_add(1))
            .map_err(|_| Errno::ENOLCK)?;
        for &existing in entries {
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
        let new_total = self
            .total_locks
            .saturating_sub(existing_len)
            .saturating_add(next.len());
        if new_total > MAX_FILE_LOCKS {
            return Err(Errno::ENOLCK);
        }
        self.total_locks = new_total;
        if next.is_empty() {
            self.locks.remove(&handle);
        } else {
            self.locks.insert(handle, next);
        }
        Ok(if removed {
            self.drain_waiters_for(handle)
        } else {
            Vec::new()
        })
    }

    /// Unconditionally unlocks `[start, end]` for `owner` in domain `is_flock` (used for close/exit
    /// cleanup and full-file `flock` unlock, which never split locks).
    pub fn unlock(
        &mut self,
        handle: ObjHandle,
        owner: LockOwner,
        is_flock: bool,
        start: u64,
        end: u64,
    ) -> Vec<TaskId> {
        self.unlock_inner(handle, owner, is_flock, start, end)
    }

    fn unlock_inner(
        &mut self,
        handle: ObjHandle,
        owner: LockOwner,
        is_flock: bool,
        start: u64,
        end: u64,
    ) -> Vec<TaskId> {
        let Some(entries) = self.locks.get_mut(&handle) else {
            return Vec::new();
        };
        let existing_len = entries.len();
        let mut removed = false;
        if start == 0 && end == u64::MAX {
            entries.retain(|existing| {
                let drop_it = existing.owner == owner && existing.is_flock == is_flock;
                if drop_it {
                    removed = true;
                }
                !drop_it
            });
            let new_len = entries.len();
            self.total_locks = self
                .total_locks
                .saturating_sub(existing_len)
                .saturating_add(new_len);
            if new_len == 0 {
                self.locks.remove(&handle);
            }
            return if removed {
                self.drain_waiters_for(handle)
            } else {
                Vec::new()
            };
        }
        let mut next = Vec::with_capacity(existing_len);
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
        let new_len = next.len();
        self.total_locks = self
            .total_locks
            .saturating_sub(existing_len)
            .saturating_add(new_len);
        *entries = next;
        if new_len == 0 {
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
        let mut woken = self.unlock_inner(handle, owner, true, 0, u64::MAX);
        woken.extend(self.unlock_inner(handle, owner, false, 0, u64::MAX));
        woken
    }

    /// Releases all POSIX process locks held by `pid` on `handle`.
    pub fn release_pid(&mut self, handle: ObjHandle, pid: TaskId) -> Vec<TaskId> {
        self.unlock_inner(handle, LockOwner::Pid(pid), false, 0, u64::MAX)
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
    pub fn add_waiter(&mut self, tid: TaskId, handle: ObjHandle) -> Result<(), Errno> {
        self.add_waiter_inner(tid, handle, None)
    }

    /// Registers `tid` as waiting for `req` on `handle`, recording the request so POSIX
    /// `F_SETLKW` deadlock detection can traverse the wait-for graph.
    pub fn add_waiter_for_lock(
        &mut self,
        tid: TaskId,
        handle: ObjHandle,
        req: FileLockEntry,
    ) -> Result<(), Errno> {
        self.add_waiter_inner(tid, handle, Some(req))
    }

    fn add_waiter_inner(
        &mut self,
        tid: TaskId,
        handle: ObjHandle,
        req: Option<FileLockEntry>,
    ) -> Result<(), Errno> {
        if let Some(existing) = self.waiters.iter_mut().find(|w| w.tid == tid) {
            existing.handle = handle;
            existing.req = req;
            return Ok(());
        }
        if self.waiters.len() >= MAX_LOCK_WAITERS || self.waiters.try_reserve(1).is_err() {
            return Err(Errno::ENOLCK);
        }
        self.waiters.push(LockWaiter { tid, handle, req });
        Ok(())
    }

    /// Returns `true` if blocking `req` (for POSIX [`LockOwner::Pid`]) on `handle` would form a
    /// wait-for cycle with existing blocked POSIX lock waiters.
    ///
    /// Traversal is strictly bounded by [`MAX_LOCK_WAITERS`] with visited tracking.
    pub fn would_deadlock(&self, handle: ObjHandle, req: &FileLockEntry) -> bool {
        if req.is_flock {
            return false;
        }
        let LockOwner::Pid(waiter_pid) = req.owner else {
            return false;
        };
        let mut queue: Vec<TaskId> = Vec::new();
        let mut visited: Vec<TaskId> = Vec::new();
        let push_holders = |h: ObjHandle,
                            probe: &FileLockEntry,
                            q: &mut Vec<TaskId>,
                            vis: &mut Vec<TaskId>|
         -> bool {
            let Some(entries) = self.locks.get(&h) else {
                return false;
            };
            for existing in entries {
                if !existing.conflicts_with(probe) {
                    continue;
                }
                if let LockOwner::Pid(holder_pid) = existing.owner {
                    if holder_pid == waiter_pid {
                        return true;
                    }
                    if vis.len() < MAX_LOCK_WAITERS && !vis.contains(&holder_pid) {
                        vis.push(holder_pid);
                        q.push(holder_pid);
                    }
                }
            }
            false
        };
        if push_holders(handle, req, &mut queue, &mut visited) {
            return true;
        }
        let mut steps = 0usize;
        while let Some(cur_pid) = queue.pop() {
            if steps >= MAX_LOCK_WAITERS {
                break;
            }
            steps += 1;
            for w in &self.waiters {
                let Some(w_req) = w.req else {
                    continue;
                };
                if w_req.is_flock {
                    continue;
                }
                if w_req.owner == LockOwner::Pid(cur_pid)
                    && push_holders(w.handle, &w_req, &mut queue, &mut visited)
                {
                    return true;
                }
            }
        }
        false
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u32) -> TaskId {
        TaskId::new(n).unwrap()
    }

    fn posix_ex(owner: TaskId) -> FileLockEntry {
        FileLockEntry {
            owner: LockOwner::Pid(owner),
            exclusive: true,
            start: 0,
            end: 9,
            is_flock: false,
        }
    }

    #[test]
    fn deadlock_detection_abba_two_process() {
        let mut tbl = FileLockTable::new();
        let h_a = ObjHandle::new(snapfs_core::ObjectId::new(1), 1);
        let h_b = ObjHandle::new(snapfs_core::ObjectId::new(2), 1);
        let p1 = pid(1);
        let p2 = pid(2);

        tbl.try_set_lock(h_a, posix_ex(p1)).unwrap();
        tbl.try_set_lock(h_b, posix_ex(p2)).unwrap();

        // p1 tries to lock B (held by p2) -> no cycle yet, block p1.
        let p1_want_b = posix_ex(p1);
        assert!(tbl.try_set_lock(h_b, p1_want_b).is_err());
        assert!(!tbl.would_deadlock(h_b, &p1_want_b));
        tbl.add_waiter_for_lock(p1, h_b, p1_want_b).unwrap();

        // p2 tries to lock A (held by p1, who waits on B held by p2) -> EDEADLK!
        let p2_want_a = posix_ex(p2);
        assert!(tbl.try_set_lock(h_a, p2_want_a).is_err());
        assert!(tbl.would_deadlock(h_a, &p2_want_a));
        // Table remains intact (no waiter added for p2).
        assert_eq!(tbl.waiter_count(), 1);
    }

    #[test]
    fn deadlock_detection_three_process_cycle() {
        let mut tbl = FileLockTable::new();
        let h_a = ObjHandle::new(snapfs_core::ObjectId::new(1), 1);
        let h_b = ObjHandle::new(snapfs_core::ObjectId::new(2), 1);
        let h_c = ObjHandle::new(snapfs_core::ObjectId::new(3), 1);
        let p1 = pid(1);
        let p2 = pid(2);
        let p3 = pid(3);

        tbl.try_set_lock(h_a, posix_ex(p1)).unwrap();
        tbl.try_set_lock(h_b, posix_ex(p2)).unwrap();
        tbl.try_set_lock(h_c, posix_ex(p3)).unwrap();

        // p1 waits on B (held by p2).
        let p1_want_b = posix_ex(p1);
        assert!(!tbl.would_deadlock(h_b, &p1_want_b));
        tbl.add_waiter_for_lock(p1, h_b, p1_want_b).unwrap();

        // p2 waits on C (held by p3).
        let p2_want_c = posix_ex(p2);
        assert!(!tbl.would_deadlock(h_c, &p2_want_c));
        tbl.add_waiter_for_lock(p2, h_c, p2_want_c).unwrap();

        // p3 tries to lock A (held by p1 -> p2 -> p3) -> cycle!
        let p3_want_a = posix_ex(p3);
        assert!(tbl.would_deadlock(h_a, &p3_want_a));

        // Unrelated p4 waiting on A is NOT in a cycle.
        let p4 = pid(4);
        let p4_want_a = posix_ex(p4);
        assert!(!tbl.would_deadlock(h_a, &p4_want_a));

        // Unlocking B breaks the cycle once p1 is woken/removed.
        tbl.remove_waiter(p1);
        assert!(!tbl.would_deadlock(h_a, &p3_want_a));
    }
}
