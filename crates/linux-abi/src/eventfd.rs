//! Linux `eventfd2` notification counters with `EFD_SEMAPHORE`, `EFD_NONBLOCK`, `EFD_CLOEXEC`,
//! overflow rejection, and shared [`WaitQueue`] readiness hooks.

use alloc::collections::BTreeMap;

use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, O_CLOEXEC, O_NONBLOCK,
};
use crate::scheduler::Scheduler;
use crate::wait_queue::{
    IoResult, IpcIdAlloc, NoopReadinessHook, ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue,
    WaitQueueId, WaitQueueIdAlloc, WaitQueueKind, WakeSummary, WatcherId,
};

/// `eventfd2` flag: semaphore-like read semantics (decrement by 1 instead of draining to 0).
///
/// Note: numerically equal to `O_WRONLY` (`1`), so callers must never pass raw `eventfd2` flags
/// directly to [`OpenFlags::from_bits_truncate`].
pub const EFD_SEMAPHORE: u32 = 1;
/// `eventfd2` flag: non-blocking I/O mode (equals `O_NONBLOCK`).
pub const EFD_NONBLOCK: u32 = O_NONBLOCK;
/// `eventfd2` flag: set `FD_CLOEXEC` on the newly allocated descriptor (equals `O_CLOEXEC`).
pub const EFD_CLOEXEC: u32 = O_CLOEXEC;

/// Bitmask of valid flags accepted by `eventfd2`.
pub const EVENTFD_VALID_FLAGS: u32 = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;

/// Maximum valid `eventfd` counter value (`u64::MAX - 1`).
pub const EVENTFD_MAX_VALUE: u64 = u64::MAX - 1;

/// Required minimum buffer size in bytes for `eventfd` reads and writes (`size_of::<u64>()`).
pub const EVENTFD_VALUE_SIZE: usize = 8;

/// Decoded flags accepted by `eventfd2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EventFdFlags {
    /// Whether `EFD_SEMAPHORE` read semantics are enabled.
    pub semaphore: bool,
    /// Whether `EFD_NONBLOCK` is set on the open file description.
    pub nonblock: bool,
    /// Whether `EFD_CLOEXEC` (`FD_CLOEXEC`) is set on the descriptor slot.
    pub cloexec: bool,
}

impl EventFdFlags {
    /// Validates and decodes raw `eventfd2` flags, rejecting unknown bits with [`Errno::EINVAL`].
    pub const fn from_raw(flags: u32) -> Result<Self, Errno> {
        if (flags & !EVENTFD_VALID_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            semaphore: (flags & EFD_SEMAPHORE) != 0,
            nonblock: (flags & EFD_NONBLOCK) != 0,
            cloexec: (flags & EFD_CLOEXEC) != 0,
        })
    }

    /// Returns the corresponding [`OpenFlags`] for the open file description (`O_RDWR` plus
    /// optional `O_NONBLOCK`).
    pub const fn open_flags(self) -> OpenFlags {
        if self.nonblock {
            OpenFlags::RDWR.union(OpenFlags::NONBLOCK)
        } else {
            OpenFlags::RDWR
        }
    }

    /// Returns the corresponding per-descriptor [`FdFlags`].
    pub const fn fd_flags(self) -> FdFlags {
        if self.cloexec {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        }
    }
}

/// Validates raw `eventfd2` flags, rejecting any bit outside
/// `EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC` with [`Errno::EINVAL`].
pub const fn validate_eventfd_flags(flags: u32) -> Result<EventFdFlags, Errno> {
    EventFdFlags::from_raw(flags)
}

/// Single Linux `eventfd` counter object backed by a shared [`WaitQueue`].
///
/// Both readable and writable waiters share one [`WaitQueue`] (matching Linux `eventfd`'s
/// `ctx->wqh`).
#[derive(Clone, Debug)]
pub struct EventFd {
    counter: u64,
    semaphore: bool,
    refs: usize,
    wait_queue: WaitQueue,
}

impl EventFd {
    /// Creates a new [`EventFd`] with initial value `initval` and `refs == 1`.
    pub const fn new(initval: u32, semaphore: bool, wait_queue_id: WaitQueueId) -> Self {
        Self {
            counter: initval as u64,
            semaphore,
            refs: 1,
            wait_queue: WaitQueue::new(wait_queue_id),
        }
    }

    /// Returns the current counter value.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns `true` if `EFD_SEMAPHORE` mode is enabled.
    pub const fn is_semaphore(&self) -> bool {
        self.semaphore
    }

    /// Returns the number of live open-file-description references to this `eventfd`.
    pub const fn refs(&self) -> usize {
        self.refs
    }

    /// Increments the reference count (for `fork` or explicit OFD cloning).
    pub fn retain(&mut self) -> Result<(), Errno> {
        self.refs = self.refs.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Decrements the reference count, returning `true` when it reaches `0`.
    pub fn release(&mut self) -> bool {
        if self.refs == 0 {
            return false;
        }
        self.refs -= 1;
        self.refs == 0
    }

    /// Computes current Linux `poll`/`epoll` readiness for this `eventfd`.
    pub const fn readiness(&self) -> PollEvents {
        let mut events = PollEvents::EMPTY;
        if self.counter > 0 {
            events = events.union(PollEvents::READABLE);
        }
        if self.counter < EVENTFD_MAX_VALUE {
            events = events.union(PollEvents::WRITABLE);
        }
        events
    }

    /// Borrows the shared [`WaitQueue`].
    pub const fn wait_queue(&self) -> &WaitQueue {
        &self.wait_queue
    }

    /// Mutably borrows the shared [`WaitQueue`].
    pub fn wait_queue_mut(&mut self) -> &mut WaitQueue {
        &mut self.wait_queue
    }

    /// Reads the counter value without waking waiters.
    ///
    /// - Returns `Err(Errno::EAGAIN)` when `counter == 0`.
    /// - In `EFD_SEMAPHORE` mode, decrements `counter` by `1` and returns `Ok(1)`.
    /// - Otherwise drains `counter` to `0` and returns the previous value.
    pub fn read_u64(&mut self) -> Result<u64, Errno> {
        if self.counter == 0 {
            return Err(Errno::EAGAIN);
        }
        if self.semaphore {
            self.counter -= 1;
            Ok(1)
        } else {
            let val = self.counter;
            self.counter = 0;
            Ok(val)
        }
    }

    /// Reads an 8-byte little-endian counter value into `dst` without waking waiters.
    ///
    /// Buffers shorter than 8 bytes return [`Errno::EINVAL`]. Buffers longer than 8 bytes succeed
    /// and write only the first 8 bytes, returning `Ok(8)`.
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < EVENTFD_VALUE_SIZE {
            return Err(Errno::EINVAL);
        }
        let val = self.read_u64()?;
        dst[..EVENTFD_VALUE_SIZE].copy_from_slice(&val.to_le_bytes());
        Ok(EVENTFD_VALUE_SIZE)
    }

    /// Reads an 8-byte LE value and notifies writable waiters/watchers on [`Self::wait_queue`].
    pub fn read_and_wake(
        &mut self,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.read_and_wake_with_hook(dst, scheduler, &mut hook)
    }

    /// Like [`Self::read_and_wake`], also invoking `hook` when write readiness is reported.
    pub fn read_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), Errno> {
        let n = self.read(dst)?;
        let summary = self
            .wait_queue
            .notify_with_hook(scheduler, PollEvents::WRITABLE, hook);
        Ok((n, summary))
    }

    /// Performs a read for `scheduler`'s currently running task.
    ///
    /// Short buffers always return [`Errno::EINVAL`] without blocking. When `counter == 0`:
    /// - `nonblock == true`: returns `Err(Errno::EAGAIN)`.
    /// - `nonblock == false`: blocks the current task on [`Self::wait_queue`] with
    ///   [`PollEvents::IN`] and returns `Ok((IoResult::Blocked, WakeSummary::empty()))`.
    pub fn read_for_task(
        &mut self,
        dst: &mut [u8],
        nonblock: bool,
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.read_for_task_with_hook(dst, nonblock, scheduler, &mut hook)
    }

    /// Like [`Self::read_for_task`], also invoking `hook` when write readiness is reported.
    pub fn read_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        dst: &mut [u8],
        nonblock: bool,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        match self.read_and_wake_with_hook(dst, scheduler, hook) {
            Ok((n, summary)) => Ok((IoResult::Completed(n), summary)),
            Err(Errno::EAGAIN) if !nonblock => {
                self.wait_queue.wait_current(scheduler, PollEvents::IN)?;
                Ok((IoResult::Blocked, WakeSummary::empty()))
            }
            Err(err) => Err(err),
        }
    }

    /// Adds `val` to the counter without waking waiters.
    ///
    /// - `val == u64::MAX` returns [`Errno::EINVAL`] (forbidden by Linux `eventfd(2)`).
    /// - `counter + val > EVENTFD_MAX_VALUE` returns [`Errno::EAGAIN`].
    /// - `val == 0` succeeds without modifying the counter even when `counter == EVENTFD_MAX_VALUE`.
    pub fn write_u64(&mut self, val: u64) -> Result<(), Errno> {
        if val == u64::MAX {
            return Err(Errno::EINVAL);
        }
        if val > EVENTFD_MAX_VALUE - self.counter {
            return Err(Errno::EAGAIN);
        }
        self.counter += val;
        Ok(())
    }

    /// Parses an 8-byte little-endian `u64` from `src` and adds it to the counter without waking
    /// waiters.
    ///
    /// Buffers shorter than 8 bytes return [`Errno::EINVAL`]. Buffers longer than 8 bytes succeed
    /// and consume the first 8 bytes, returning `Ok(8)`.
    pub fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if src.len() < EVENTFD_VALUE_SIZE {
            return Err(Errno::EINVAL);
        }
        let mut buf = [0u8; EVENTFD_VALUE_SIZE];
        buf.copy_from_slice(&src[..EVENTFD_VALUE_SIZE]);
        self.write_u64(u64::from_le_bytes(buf))?;
        Ok(EVENTFD_VALUE_SIZE)
    }

    /// Writes an 8-byte LE value and, when `val > 0`, notifies readable waiters/watchers on
    /// [`Self::wait_queue`].
    pub fn write_and_wake(
        &mut self,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.write_and_wake_with_hook(src, scheduler, &mut hook)
    }

    /// Like [`Self::write_and_wake`], also invoking `hook` when read readiness is reported.
    pub fn write_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), Errno> {
        let prev = self.counter;
        let n = self.write(src)?;
        let summary = if self.counter > prev {
            self.wait_queue
                .notify_with_hook(scheduler, PollEvents::READABLE, hook)
        } else {
            WakeSummary::empty()
        };
        Ok((n, summary))
    }

    /// Performs a write for `scheduler`'s currently running task.
    ///
    /// Short buffers and `u64::MAX` always return [`Errno::EINVAL`] without blocking. When adding
    /// `val` would exceed [`EVENTFD_MAX_VALUE`]:
    /// - `nonblock == true`: returns `Err(Errno::EAGAIN)`.
    /// - `nonblock == false`: blocks the current task on [`Self::wait_queue`] with
    ///   [`PollEvents::OUT`] and returns `Ok((IoResult::Blocked, WakeSummary::empty()))`.
    pub fn write_for_task(
        &mut self,
        src: &[u8],
        nonblock: bool,
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.write_for_task_with_hook(src, nonblock, scheduler, &mut hook)
    }

    /// Like [`Self::write_for_task`], also invoking `hook` when read readiness is reported.
    pub fn write_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        src: &[u8],
        nonblock: bool,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        match self.write_and_wake_with_hook(src, scheduler, hook) {
            Ok((n, summary)) => Ok((IoResult::Completed(n), summary)),
            Err(Errno::EAGAIN) if !nonblock => {
                self.wait_queue.wait_current(scheduler, PollEvents::OUT)?;
                Ok((IoResult::Blocked, WakeSummary::empty()))
            }
            Err(err) => Err(err),
        }
    }
}

/// Slab of active `eventfd` objects keyed by [`ObjectId`], integrated with [`FDTable`].
#[derive(Clone, Debug)]
pub struct EventFdTable {
    eventfds: BTreeMap<ObjectId, EventFd>,
    object_ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
}

impl Default for EventFdTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EventFdTable {
    /// Creates an empty [`EventFdTable`].
    pub const fn new() -> Self {
        Self {
            eventfds: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::EventFd),
        }
    }

    /// Creates an empty [`EventFdTable`] with explicit starting [`ObjectId`] and [`WaitQueueId`]
    /// counters so multiple [`EventFdTable`] instances can share a single [`FDTable`] or `epoll`
    /// registry without ID overlap.
    pub const fn with_id_offsets(object_start: u64, queue_start: u64) -> Self {
        Self {
            eventfds: BTreeMap::new(),
            object_ids: ObjectIdAlloc::starting_at(object_start),
            queue_ids: WaitQueueIdAlloc::for_kind_starting_at(WaitQueueKind::EventFd, queue_start),
        }
    }

    /// Returns the number of live `eventfd` instances.
    pub fn len(&self) -> usize {
        self.eventfds.len()
    }

    /// Returns `true` if no `eventfd` instances are active.
    pub fn is_empty(&self) -> bool {
        self.eventfds.is_empty()
    }

    /// Borrows an [`EventFd`] by its [`ObjectId`].
    pub fn get(&self, id: ObjectId) -> Option<&EventFd> {
        self.eventfds.get(&id)
    }

    /// Mutably borrows an [`EventFd`] by its [`ObjectId`].
    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut EventFd> {
        self.eventfds.get_mut(&id)
    }

    /// Creates an `eventfd` using an internally allocated [`ObjectId`] and installs it in `fds`.
    ///
    /// Accepts `EFD_SEMAPHORE`, `EFD_NONBLOCK`, and `EFD_CLOEXEC`; rejects unknown bits with
    /// [`Errno::EINVAL`].
    pub fn eventfd2(&mut self, fds: &mut FDTable, initval: u32, flags: u32) -> Result<i32, Errno> {
        let id = self.object_ids.next_id()?;
        self.eventfd2_with_id(fds, id, initval, flags)
    }

    /// Like [`Self::eventfd2`], allocating both the [`ObjectId`] and [`WaitQueueId`] from a
    /// caller-provided shared [`IpcIdAlloc`] bundle.
    pub fn eventfd2_with_alloc(
        &mut self,
        fds: &mut FDTable,
        alloc: &mut IpcIdAlloc,
        initval: u32,
        flags: u32,
    ) -> Result<i32, Errno> {
        let id = alloc.next_object_id()?;
        let qid = alloc.next_queue_id(WaitQueueKind::EventFd)?;
        self.eventfd2_with_ids(fds, id, qid, initval, flags)
    }

    /// Like [`Self::eventfd2`], using an explicit [`ObjectId`].
    pub fn eventfd2_with_id(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        initval: u32,
        flags: u32,
    ) -> Result<i32, Errno> {
        let qid = self.queue_ids.next_id()?;
        self.eventfd2_with_ids(fds, id, qid, initval, flags)
    }

    fn eventfd2_with_ids(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        qid: WaitQueueId,
        initval: u32,
        flags: u32,
    ) -> Result<i32, Errno> {
        let parsed = validate_eventfd_flags(flags)?;
        if self.eventfds.contains_key(&id) {
            return Err(Errno::EEXIST);
        }
        let efd = EventFd::new(initval, parsed.semaphore, qid);
        let ofd = OpenFileDesc::new(OfdKind::EventFd(id), parsed.open_flags());
        let fd = fds.alloc(ofd, parsed.fd_flags())?;
        self.eventfds.insert(id, efd);
        Ok(fd)
    }

    /// Retains the `eventfd` referenced by an [`OpenFileDesc`] duplicated across processes
    /// (e.g. during `fork`).
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::EventFd(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.retain()
    }

    /// Releases the `eventfd` referenced by a fully-closed [`OpenFileDesc`], removing it when its
    /// reference count reaches `0`. Returns `true` if the underlying [`EventFd`] was destroyed.
    pub fn release_ofd(&mut self, ofd: &OpenFileDesc) -> bool {
        let OfdKind::EventFd(id) = ofd.kind else {
            return false;
        };
        let remove = match self.eventfds.get_mut(&id) {
            Some(efd) => efd.release(),
            None => return false,
        };
        if remove {
            self.eventfds.remove(&id);
        }
        remove
    }

    /// Closes `fd` in `fds` and releases the underlying `eventfd` only when the last descriptor
    /// sharing that open file description closes.
    ///
    /// Returns [`Errno::EINVAL`] without closing `fd` if it does not refer to an `eventfd` in this
    /// table.
    pub fn close_fd(&mut self, fds: &mut FDTable, fd: i32) -> Result<bool, Errno> {
        let _ = self.lookup_fd(fds, fd)?;
        let Some(closed_ofd) = fds.close(fd)? else {
            return Ok(false);
        };
        Ok(self.release_ofd(&closed_ofd))
    }

    /// Reads an 8-byte LE value from an `eventfd` descriptor without waking waiters.
    pub fn read_fd(&mut self, fds: &FDTable, fd: i32, dst: &mut [u8]) -> Result<usize, Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.read(dst)
    }

    /// Reads an 8-byte LE value from an `eventfd` descriptor and wakes writable waiters/watchers.
    pub fn read_fd_and_wake(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.read_fd_and_wake_with_hook(fds, fd, dst, scheduler, &mut hook)
    }

    /// Like [`Self::read_fd_and_wake`], also invoking `hook` when write readiness is reported.
    pub fn read_fd_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.read_and_wake_with_hook(dst, scheduler, hook)
    }

    /// Reads from an `eventfd` descriptor respecting the OFD's `O_NONBLOCK` flag and blocking the
    /// currently running task when `counter == 0`.
    pub fn read_fd_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.read_fd_for_task_with_hook(fds, fd, dst, scheduler, &mut hook)
    }

    /// Like [`Self::read_fd_for_task`], also invoking `hook` when write readiness is reported.
    pub fn read_fd_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.read_for_task_with_hook(dst, nonblock, scheduler, hook)
    }

    /// Writes an 8-byte LE value to an `eventfd` descriptor without waking waiters.
    pub fn write_fd(&mut self, fds: &FDTable, fd: i32, src: &[u8]) -> Result<usize, Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.write(src)
    }

    /// Writes an 8-byte LE value to an `eventfd` descriptor and wakes readable waiters/watchers
    /// when the counter increases.
    pub fn write_fd_and_wake(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.write_fd_and_wake_with_hook(fds, fd, src, scheduler, &mut hook)
    }

    /// Like [`Self::write_fd_and_wake`], also invoking `hook` when read readiness is reported.
    pub fn write_fd_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.write_and_wake_with_hook(src, scheduler, hook)
    }

    /// Writes to an `eventfd` descriptor respecting the OFD's `O_NONBLOCK` flag and blocking the
    /// currently running task when adding `val` would overflow [`EVENTFD_MAX_VALUE`].
    pub fn write_fd_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.write_fd_for_task_with_hook(fds, fd, src, scheduler, &mut hook)
    }

    /// Like [`Self::write_fd_for_task`], also invoking `hook` when read readiness is reported.
    pub fn write_fd_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        efd.write_for_task_with_hook(src, nonblock, scheduler, hook)
    }

    /// Returns the current Linux `poll`/`epoll` readiness mask for `eventfd` descriptor `fd`.
    pub fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get(&id).ok_or(Errno::EBADF)?;
        Ok(efd.readiness())
    }

    /// Borrows the shared [`WaitQueue`] for `eventfd` descriptor `fd`.
    pub fn wait_queue_for_fd(&self, fds: &FDTable, fd: i32) -> Result<&WaitQueue, Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get(&id).ok_or(Errno::EBADF)?;
        Ok(efd.wait_queue())
    }

    /// Mutably borrows the shared [`WaitQueue`] for `eventfd` descriptor `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        let (id, _flags) = self.lookup_fd(fds, fd)?;
        let efd = self.eventfds.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(efd.wait_queue_mut())
    }

    /// Attaches an external readiness watcher (such as `LX14` `epoll`) to `fd`'s wait queue.
    pub fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        let queue = self.wait_queue_mut_for_fd(fds, fd)?;
        queue.attach_watcher(watcher_id, interest);
        Ok(queue.id())
    }

    /// Detaches an external readiness watcher from `fd`'s wait queue.
    pub fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        let queue = self.wait_queue_mut_for_fd(fds, fd)?;
        Ok(queue.detach_watcher(watcher_id))
    }

    /// Detaches `watcher_id` from the `eventfd` wait queue identified by `queue_id`, even if the
    /// descriptor slot referencing that `eventfd` has already been closed or reused in `FDTable`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        if queue_id.kind() != WaitQueueKind::EventFd {
            return false;
        }
        for efd in self.eventfds.values_mut() {
            if efd.wait_queue().id() == queue_id {
                return efd.wait_queue_mut().detach_watcher(watcher_id);
            }
        }
        false
    }

    /// Removes `tid` from all eventfd wait queues (e.g. on `EINTR`).
    pub fn remove_waiter(&mut self, tid: crate::task::TaskId) -> bool {
        let mut removed = false;
        for efd in self.eventfds.values_mut() {
            removed |= efd.wait_queue_mut().remove_waiter(tid);
        }
        removed
    }

    /// Returns the total number of tasks currently parked on eventfd wait queues.
    pub fn total_waiters(&self) -> usize {
        self.eventfds
            .values()
            .map(|e| e.wait_queue().waiter_count())
            .sum()
    }

    fn lookup_fd(&self, fds: &FDTable, fd: i32) -> Result<(ObjectId, OpenFlags), Errno> {
        let ofd = fds.get(fd)?;
        let OfdKind::EventFd(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        if !self.eventfds.contains_key(&id) {
            return Err(Errno::EINVAL);
        }
        Ok((id, ofd.flags()))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use frame_mock::MockFrame;
    use hv_abi::UserRegs;

    use super::*;
    use crate::fd_table::{FD_CLOEXEC, F_GETFD, F_GETFL, O_RDWR};
    use crate::pipe::PipeTable;
    use crate::task::{Task, TaskId, TaskState};

    struct RecordingHook {
        events: Vec<(WaitQueueId, PollEvents)>,
    }

    impl ReadinessHook for RecordingHook {
        fn on_ready(&mut self, queue_id: WaitQueueId, events: PollEvents) {
            self.events.push((queue_id, events));
        }
    }

    fn spawn_task(sched: &mut Scheduler, id: u32) -> TaskId {
        let tid = TaskId::new(id).unwrap();
        let task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();
        sched.spawn(task).unwrap()
    }

    #[test]
    fn eventfd2_validates_flags_and_preserves_rdwr_ofd() {
        assert_eq!(EFD_SEMAPHORE, 1);
        assert_eq!(EFD_NONBLOCK, O_NONBLOCK);
        assert_eq!(EFD_CLOEXEC, O_CLOEXEC);

        assert_eq!(validate_eventfd_flags(1 << 31), Err(Errno::EINVAL));
        assert_eq!(validate_eventfd_flags(O_RDWR), Err(Errno::EINVAL));

        let mut fds = FDTable::new(8);
        let mut efds = EventFdTable::new();
        assert_eq!(efds.eventfd2(&mut fds, 0, 0x80), Err(Errno::EINVAL));
        assert!(fds.is_empty());
        assert!(efds.is_empty());

        let fd = efds
            .eventfd2(&mut fds, 5, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC)
            .unwrap();
        assert_eq!(efds.len(), 1);
        assert_eq!(fds.fcntl(fd, F_GETFD, 0), Ok(u64::from(FD_CLOEXEC)));
        // EFD_SEMAPHORE (1) must NOT leak as O_WRONLY!
        assert_eq!(
            fds.fcntl(fd, F_GETFL, 0),
            Ok(u64::from(O_RDWR | O_NONBLOCK))
        );
    }

    #[test]
    fn eventfd_normal_semaphore_overflow_and_buffer_lengths() {
        let mut fds = FDTable::new(8);
        let mut efds = EventFdTable::new();
        let fd = efds.eventfd2(&mut fds, 3, EFD_NONBLOCK).unwrap();

        // Buffers shorter than 8 bytes return EINVAL without modifying counter.
        for len in 0..8 {
            let mut small = [0u8; 7];
            assert_eq!(
                efds.read_fd(&fds, fd, &mut small[..len]),
                Err(Errno::EINVAL)
            );
            assert_eq!(efds.write_fd(&fds, fd, &small[..len]), Err(Errno::EINVAL));
        }

        // Buffers longer than 8 bytes succeed and return 8.
        let mut big = [0xFFu8; 16];
        big[..8].copy_from_slice(&4u64.to_le_bytes());
        assert_eq!(efds.write_fd(&fds, fd, &big), Ok(8));

        let mut out = [0u8; 16];
        assert_eq!(efds.read_fd(&fds, fd, &mut out), Ok(8));
        assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 7);
        // Empty -> EAGAIN and readiness drops READABLE.
        assert_eq!(efds.read_fd(&fds, fd, &mut out), Err(Errno::EAGAIN));
        assert_eq!(efds.readiness_for_fd(&fds, fd), Ok(PollEvents::WRITABLE));

        // Writing u64::MAX is always EINVAL.
        assert_eq!(
            efds.write_fd(&fds, fd, &u64::MAX.to_le_bytes()),
            Err(Errno::EINVAL)
        );
        // Fill to EVENTFD_MAX_VALUE, verify overflow returns EAGAIN, zero write succeeds.
        assert_eq!(
            efds.write_fd(&fds, fd, &EVENTFD_MAX_VALUE.to_le_bytes()),
            Ok(8)
        );
        assert_eq!(efds.readiness_for_fd(&fds, fd), Ok(PollEvents::READABLE));
        assert_eq!(
            efds.write_fd(&fds, fd, &1u64.to_le_bytes()),
            Err(Errno::EAGAIN)
        );
        assert_eq!(efds.write_fd(&fds, fd, &0u64.to_le_bytes()), Ok(8));

        // EFD_SEMAPHORE decrements by 1 per read.
        let sfd = efds
            .eventfd2(&mut fds, 2, EFD_SEMAPHORE | EFD_NONBLOCK)
            .unwrap();
        let mut v = [0u8; 8];
        assert_eq!(efds.read_fd(&fds, sfd, &mut v), Ok(8));
        assert_eq!(u64::from_le_bytes(v), 1);
        assert_eq!(efds.read_fd(&fds, sfd, &mut v), Ok(8));
        assert_eq!(u64::from_le_bytes(v), 1);
        assert_eq!(efds.read_fd(&fds, sfd, &mut v), Err(Errno::EAGAIN));
    }

    #[test]
    fn eventfd_wait_wake_hooks_and_refcounting() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let t_reader = spawn_task(&mut sched, 1);
        let t_writer = spawn_task(&mut sched, 2);

        let mut fds = FDTable::new(8);
        let mut efds = EventFdTable::new();
        let fd = efds.eventfd2(&mut fds, 0, 0).unwrap();
        let dup_fd = fds.dup(fd).unwrap();

        let watcher = WatcherId::new(55);
        let qid = efds
            .attach_watcher(&fds, fd, watcher, PollEvents::IN | PollEvents::OUT)
            .unwrap();
        let mut hook = RecordingHook { events: Vec::new() };

        // Reader blocks when counter == 0.
        assert_eq!(sched.pick_next(&mut frame), Some(t_reader));
        let (res, _) = efds
            .read_fd_for_task_with_hook(&fds, fd, &mut [0u8; 8], &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        assert_eq!(sched.task(t_reader).unwrap().state, TaskState::Blocked);

        // Zero write does NOT wake reader or fire hook.
        assert_eq!(sched.pick_next(&mut frame), Some(t_writer));
        let (res, summary) = efds
            .write_fd_for_task_with_hook(&fds, fd, &0u64.to_le_bytes(), &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(summary.woken_tasks, 0);
        assert!(hook.events.is_empty());

        // Non-zero write wakes reader and notifies watcher/hook.
        let (res, summary) = efds
            .write_fd_for_task_with_hook(
                &fds,
                fd,
                &EVENTFD_MAX_VALUE.to_le_bytes(),
                &mut sched,
                &mut hook,
            )
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(summary.woken_tasks, 1);
        assert_eq!(summary.notifications[0].queue_id, qid);
        assert_eq!(summary.notifications[0].watcher_id, watcher);
        assert_eq!(summary.notifications[0].events, PollEvents::READABLE);
        assert_eq!(sched.task(t_reader).unwrap().state, TaskState::Runnable);

        // Invalid u64::MAX returns EINVAL immediately without blocking even in blocking mode.
        assert_eq!(
            efds.write_fd_for_task(&fds, fd, &u64::MAX.to_le_bytes(), &mut sched),
            Err(Errno::EINVAL)
        );
        // Overflow blocks writer in blocking mode.
        let (res, _) = efds
            .write_fd_for_task(&fds, fd, &1u64.to_le_bytes(), &mut sched)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        assert_eq!(sched.task(t_writer).unwrap().state, TaskState::Blocked);

        // Reader drains counter -> wakes writer and notifies WRITABLE.
        assert_eq!(sched.pick_next(&mut frame), Some(t_reader));
        let mut buf = [0u8; 8];
        let (res, summary) = efds
            .read_fd_for_task_with_hook(&fds, dup_fd, &mut buf, &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(u64::from_le_bytes(buf), EVENTFD_MAX_VALUE);
        assert_eq!(summary.woken_tasks, 1);
        assert_eq!(summary.notifications[0].events, PollEvents::WRITABLE);
        assert_eq!(sched.task(t_writer).unwrap().state, TaskState::Runnable);

        // dup + fork refcounting: object destroyed only when last ref releases.
        let ofd_copy = fds.get(fd).unwrap().clone();
        efds.retain_ofd(&ofd_copy).unwrap();
        assert_eq!(efds.close_fd(&mut fds, fd), Ok(false));
        assert_eq!(efds.close_fd(&mut fds, dup_fd), Ok(false));
        assert_eq!(efds.len(), 1);
        assert!(efds.release_ofd(&ofd_copy));
        assert!(efds.is_empty());
    }

    #[test]
    fn default_constructors_isolate_pipe_and_eventfd_and_queue_ids() {
        let mut fds = FDTable::new(8);
        let mut pipes = PipeTable::new();
        let mut efds = EventFdTable::new();
        let mut sched = Scheduler::default();

        // Both tables start at ObjectId(1), so typed OfdKind and WaitQueueKind must keep them distinct.
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let efd = efds.eventfd2(&mut fds, 1, EFD_NONBLOCK).unwrap();

        assert_eq!(fds.get(rfd).unwrap().kind, OfdKind::Pipe(ObjectId::new(1)));
        assert_eq!(fds.get(wfd).unwrap().kind, OfdKind::Pipe(ObjectId::new(1)));
        assert_eq!(
            fds.get(efd).unwrap().kind,
            OfdKind::EventFd(ObjectId::new(1))
        );

        let r_qid = pipes.wait_queue_for_fd(&fds, rfd).unwrap().id();
        let w_qid = pipes.wait_queue_for_fd(&fds, wfd).unwrap().id();
        let e_qid = efds.wait_queue_for_fd(&fds, efd).unwrap().id();
        assert_eq!(r_qid.kind(), WaitQueueKind::Pipe);
        assert_eq!(w_qid.kind(), WaitQueueKind::Pipe);
        assert_eq!(e_qid.kind(), WaitQueueKind::EventFd);
        assert_ne!(r_qid, e_qid);
        assert_ne!(w_qid, e_qid);
        assert_ne!(r_qid, w_qid);

        let mut buf = [0u8; 8];
        let watcher = WatcherId::new(9);
        // Cross-table operations on eventfd via PipeTable fail without mutating fds or pipe state.
        assert_eq!(pipes.read_fd(&fds, efd, &mut buf), Err(Errno::EINVAL));
        assert_eq!(
            pipes.write_fd(&fds, efd, &1u64.to_le_bytes()),
            Err(crate::pipe::PipeWriteError::from_errno(Errno::EINVAL))
        );
        assert_eq!(pipes.readiness_for_fd(&fds, efd), Err(Errno::EINVAL));
        assert_eq!(
            pipes.attach_watcher(&fds, efd, watcher, PollEvents::IN),
            Err(Errno::EINVAL)
        );
        assert_eq!(pipes.detach_watcher(&fds, efd, watcher), Err(Errno::EINVAL));
        assert_eq!(pipes.retain_ofd(fds.get(efd).unwrap()), Err(Errno::EINVAL));
        assert_eq!(pipes.release_ofd(fds.get(efd).unwrap(), &mut sched), None);
        assert_eq!(
            pipes.close_fd(&mut fds, efd, &mut sched),
            Err(Errno::EINVAL)
        );
        assert!(fds.is_open(efd));

        // Cross-table operations on pipe via EventFdTable fail without mutating fds or eventfd state.
        assert_eq!(efds.read_fd(&fds, rfd, &mut buf), Err(Errno::EINVAL));
        assert_eq!(
            efds.write_fd(&fds, wfd, &1u64.to_le_bytes()),
            Err(Errno::EINVAL)
        );
        assert_eq!(efds.readiness_for_fd(&fds, rfd), Err(Errno::EINVAL));
        assert_eq!(
            efds.attach_watcher(&fds, rfd, watcher, PollEvents::IN),
            Err(Errno::EINVAL)
        );
        assert_eq!(efds.detach_watcher(&fds, rfd, watcher), Err(Errno::EINVAL));
        assert_eq!(efds.retain_ofd(fds.get(rfd).unwrap()), Err(Errno::EINVAL));
        assert!(!efds.release_ofd(fds.get(rfd).unwrap()));
        assert_eq!(efds.close_fd(&mut fds, rfd), Err(Errno::EINVAL));
        assert!(fds.is_open(rfd));

        // Original objects remain fully usable.
        assert_eq!(efds.read_fd(&fds, efd, &mut buf), Ok(8));
        assert_eq!(u64::from_le_bytes(buf), 1);
        assert_eq!(pipes.write_fd(&fds, wfd, b"ok"), Ok(2));
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"ok");
    }

    #[test]
    fn shared_ipc_id_alloc_assigns_unique_object_and_queue_ids() {
        let mut alloc = IpcIdAlloc::new();
        let mut fds = FDTable::new(16);
        let mut pipes_a = PipeTable::new();
        let mut pipes_b = PipeTable::new();
        let mut efds = EventFdTable::new();

        let [r1, w1] = pipes_a
            .pipe2_with_alloc(&mut fds, &mut alloc, O_NONBLOCK)
            .unwrap();
        let [r2, w2] = pipes_b
            .pipe2_with_alloc(&mut fds, &mut alloc, O_NONBLOCK)
            .unwrap();
        let e1 = efds
            .eventfd2_with_alloc(&mut fds, &mut alloc, 7, EFD_NONBLOCK)
            .unwrap();

        let OfdKind::Pipe(p1_id) = fds.get(r1).unwrap().kind else {
            panic!("expected Pipe");
        };
        let OfdKind::Pipe(p2_id) = fds.get(r2).unwrap().kind else {
            panic!("expected Pipe");
        };
        let OfdKind::EventFd(e1_id) = fds.get(e1).unwrap().kind else {
            panic!("expected EventFd");
        };
        assert_eq!((p1_id.get(), p2_id.get(), e1_id.get()), (1, 2, 3));

        let qids = [
            pipes_a.wait_queue_for_fd(&fds, r1).unwrap().id().get(),
            pipes_a.wait_queue_for_fd(&fds, w1).unwrap().id().get(),
            pipes_b.wait_queue_for_fd(&fds, r2).unwrap().id().get(),
            pipes_b.wait_queue_for_fd(&fds, w2).unwrap().id().get(),
            efds.wait_queue_for_fd(&fds, e1).unwrap().id().get(),
        ];
        assert_eq!(qids, [1, 2, 3, 4, 5]);
    }
}
