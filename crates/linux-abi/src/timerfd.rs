//! Linux `timerfd_create`, `timerfd_settime`, and `timerfd_gettime` support with `WaitQueue`
//! readiness hooks, `epoll`/`poll`/`select` integration, and monotonic scheduler wakeup deadlines.

use alloc::collections::BTreeMap;

use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, O_CLOEXEC, O_NONBLOCK,
};
use crate::scheduler::{Scheduler, TimeSpec, CLOCK_MONOTONIC, CLOCK_REALTIME};
use crate::wait_queue::{
    IoResult, IpcIdAlloc, NoopReadinessHook, ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue,
    WaitQueueId, WaitQueueIdAlloc, WaitQueueKind, WakeSummary, WatcherId,
};

/// Linux `CLOCK_BOOTTIME` identifier (`7`, treated identically to `CLOCK_MONOTONIC` here because
/// this microkernel never suspends).
pub const CLOCK_BOOTTIME: i32 = 7;

/// `timerfd_create` flag: non-blocking I/O mode (equals `O_NONBLOCK`).
pub const TFD_NONBLOCK: u32 = O_NONBLOCK;
/// `timerfd_create` flag: set `FD_CLOEXEC` on the newly allocated descriptor (equals `O_CLOEXEC`).
pub const TFD_CLOEXEC: u32 = O_CLOEXEC;
/// Bitmask of valid flags accepted by `timerfd_create`.
pub const TFD_CREATE_VALID_FLAGS: u32 = TFD_NONBLOCK | TFD_CLOEXEC;

/// `timerfd_settime` flag: interpret `new_value.it_value` as an absolute timestamp.
pub const TFD_TIMER_ABSTIME: u32 = 1;
/// Bitmask of valid flags accepted by `timerfd_settime`.
pub const TFD_SETTIME_VALID_FLAGS: u32 = TFD_TIMER_ABSTIME;

/// Required minimum buffer size in bytes for `timerfd` reads (`size_of::<u64>()`).
pub const TIMERFD_VALUE_SIZE: usize = 8;
/// Size in bytes of Linux x86-64 `struct itimerspec` (`it_interval` + `it_value`).
pub const ITIMERSPEC_SIZE: usize = 32;
/// Maximum number of simultaneously live `timerfd` objects.
pub const MAX_TIMERFDS: usize = 256;

/// Linux `struct itimerspec` (`it_interval` followed by `it_value`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ITimerSpec {
    /// Periodic interval (`{0, 0}` for a one-shot timer).
    pub it_interval: TimeSpec,
    /// Initial expiration (`{0, 0}` disarms the timer).
    pub it_value: TimeSpec,
}

impl ITimerSpec {
    /// Zeroed (disarmed) `itimerspec`.
    pub const ZERO: Self = Self {
        it_interval: TimeSpec::ZERO,
        it_value: TimeSpec::ZERO,
    };

    /// Parses a Linux x86-64 `struct itimerspec` (32 bytes, little-endian).
    pub fn from_le_bytes(raw: &[u8; ITIMERSPEC_SIZE]) -> Self {
        let mut iv = [0u8; 16];
        let mut val = [0u8; 16];
        iv.copy_from_slice(&raw[0..16]);
        val.copy_from_slice(&raw[16..32]);
        Self {
            it_interval: TimeSpec::from_le_bytes(iv),
            it_value: TimeSpec::from_le_bytes(val),
        }
    }

    /// Serializes to a Linux x86-64 `struct itimerspec` (32 bytes, little-endian).
    pub fn to_le_bytes(self) -> [u8; ITIMERSPEC_SIZE] {
        let mut out = [0u8; ITIMERSPEC_SIZE];
        out[0..16].copy_from_slice(&self.it_interval.to_le_bytes());
        out[16..32].copy_from_slice(&self.it_value.to_le_bytes());
        out
    }

    /// Validates both `it_interval` and `it_value` fields (`EINVAL` on negative or `>= 1e9` ns).
    pub const fn validate(self) -> Result<(), Errno> {
        if let Err(e) = self.it_interval.validate() {
            return Err(e);
        }
        self.it_value.validate()
    }
}

/// Validates a `timerfd_create` clock ID (`CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`).
pub const fn validate_timerfd_clock(clock_id: i32) -> Result<(), Errno> {
    match clock_id {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => Ok(()),
        _ => Err(Errno::EINVAL),
    }
}

/// Decoded flags accepted by `timerfd_create`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TimerFdFlags {
    /// Whether `TFD_NONBLOCK` is set on the open file description.
    pub nonblock: bool,
    /// Whether `TFD_CLOEXEC` (`FD_CLOEXEC`) is set on the descriptor slot.
    pub cloexec: bool,
}

impl TimerFdFlags {
    /// Validates and decodes raw `timerfd_create` flags.
    pub const fn from_raw(flags: u32) -> Result<Self, Errno> {
        if (flags & !TFD_CREATE_VALID_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            nonblock: (flags & TFD_NONBLOCK) != 0,
            cloexec: (flags & TFD_CLOEXEC) != 0,
        })
    }

    /// Corresponding [`OpenFlags`] for the open file description (`O_RDONLY` + optional
    /// `O_NONBLOCK`).
    pub const fn open_flags(self) -> OpenFlags {
        if self.nonblock {
            OpenFlags::RDONLY.union(OpenFlags::NONBLOCK)
        } else {
            OpenFlags::RDONLY
        }
    }

    /// Corresponding per-descriptor [`FdFlags`].
    pub const fn fd_flags(self) -> FdFlags {
        if self.cloexec {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        }
    }
}

/// One Linux timer: a deadline, an interval, and the expirations that nobody has taken yet.
///
/// `timerfd`, `setitimer` and `timer_create` timers all work this way and differ only in what
/// an expiration does.
///
/// All deadlines are stored in the guest monotonic clock domain (`u64` nanoseconds). For
/// `CLOCK_REALTIME` timers armed with [`TFD_TIMER_ABSTIME`], the target realtime timestamp is
/// converted using the caller's `wall_offset_ns`.
#[derive(Clone, Copy, Debug)]
pub struct IntervalTimer {
    clock_id: i32,
    expirations: u64,
    deadline_ns: Option<u64>,
    interval_ns: u64,
}

impl IntervalTimer {
    /// Creates a new disarmed timer.
    pub const fn new(clock_id: i32) -> Self {
        Self {
            clock_id,
            expirations: 0,
            deadline_ns: None,
            interval_ns: 0,
        }
    }

    /// Returns the number of expirations since the last [`Self::take_expirations`].
    pub const fn expirations(&self) -> u64 {
        self.expirations
    }

    /// Returns the next armed monotonic deadline in nanoseconds, if armed.
    pub const fn deadline_ns(&self) -> Option<u64> {
        self.deadline_ns
    }

    /// Returns the number of expirations since the last call, and starts again from `0`.
    pub fn take_expirations(&mut self) -> u64 {
        core::mem::take(&mut self.expirations)
    }

    /// Advances timer state to `now_ns`, accumulating any missed expirations.
    ///
    /// Returns `true` if one or more new expirations fired during this call.
    pub fn advance(&mut self, now_ns: u64) -> bool {
        let Some(dl) = self.deadline_ns else {
            return false;
        };
        if now_ns < dl {
            return false;
        }
        let elapsed = now_ns - dl;
        if let Some(q) = elapsed.checked_div(self.interval_ns) {
            let ticks = q.saturating_add(1);
            self.expirations = self.expirations.saturating_add(ticks);
            let step = (ticks as u128).saturating_mul(self.interval_ns as u128);
            let next_dl = (dl as u128).saturating_add(step);
            self.deadline_ns = if next_dl > u64::MAX as u128 {
                None
            } else {
                Some(next_dl as u64)
            };
        } else {
            self.expirations = self.expirations.saturating_add(1);
            self.deadline_ns = None;
        }
        true
    }

    /// Returns the remaining time and configured interval as an [`ITimerSpec`] at `now_ns`.
    ///
    /// Performs a read-only snapshot without advancing `expirations` or clearing `deadline_ns`
    /// so pending one-shot wakeups are never dropped before the notifying sweep/read runs.
    pub fn gettime(&self, now_ns: u64) -> ITimerSpec {
        let it_value = match self.deadline_ns {
            None => TimeSpec::ZERO,
            Some(dl) if now_ns < dl => TimeSpec::from_ns(dl - now_ns),
            Some(dl) => {
                if self.interval_ns == 0 {
                    TimeSpec::ZERO
                } else {
                    let elapsed = now_ns - dl;
                    let rem = self.interval_ns - (elapsed % self.interval_ns);
                    TimeSpec::from_ns(rem)
                }
            }
        };
        ITimerSpec {
            it_interval: TimeSpec::from_ns(self.interval_ns),
            it_value,
        }
    }

    /// Arms, re-arms, or disarms the timer according to `new_value` and `flags`, returning the
    /// previous [`ITimerSpec`] (computed before resetting state).
    ///
    /// A deadline that has already passed counts as expirations at once.
    pub fn settime(
        &mut self,
        flags: u32,
        new_value: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
    ) -> Result<ITimerSpec, Errno> {
        if (flags & !TFD_SETTIME_VALID_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        new_value.validate()?;
        let old = self.gettime(now_ns);

        if new_value.it_value.is_zero() {
            *self = Self::new(self.clock_id);
            return Ok(old);
        }

        let interval_ns = new_value.it_interval.to_ns_u128()?.min(i64::MAX as u128) as u64;
        let val_ns = new_value.it_value.to_ns_u128()?;
        let is_abstime = (flags & TFD_TIMER_ABSTIME) != 0;

        // Every settime call resets the unread expiration count (Linux semantics).
        self.expirations = 0;
        self.interval_ns = interval_ns;

        if is_abstime && self.clock_id == CLOCK_REALTIME {
            // Compute missed periods and next deadline strictly in realtime (i128) BEFORE
            // converting to monotonic time so past deadlines never lose expirations or shift phase.
            let now_rt = i128::from(now_ns) + i128::from(wall_offset_ns);
            let target_rt = i128::try_from(val_ns).map_err(|_| Errno::EINVAL)?;
            let to_mono = |rt: i128| -> u64 {
                let mono = (rt - i128::from(wall_offset_ns)).max(0);
                u64::try_from(mono).unwrap_or(u64::MAX)
            };
            if target_rt > now_rt {
                self.deadline_ns = Some(to_mono(target_rt));
                self.advance(now_ns);
            } else if interval_ns == 0 {
                self.expirations = 1;
                self.deadline_ns = None;
            } else {
                let elapsed_rt = (now_rt - target_rt) as u128;
                let interval_u128 = u128::from(interval_ns);
                let missed = (elapsed_rt / interval_u128).saturating_add(1);
                self.expirations = missed.min(u64::MAX as u128) as u64;
                let next_rt = target_rt.saturating_add(
                    i128::try_from(missed.saturating_mul(interval_u128)).unwrap_or(i128::MAX),
                );
                self.deadline_ns = Some(to_mono(next_rt));
            }
            return Ok(old);
        }

        let target_mono: u128 = if is_abstime {
            val_ns
        } else {
            (now_ns as u128).saturating_add(val_ns)
        };
        // A deadline beyond `u64::MAX` ns is ~584 years away.
        let far = target_mono > u64::MAX as u128;
        self.deadline_ns = Some(target_mono.min(u64::MAX as u128) as u64);
        if !far {
            self.advance(now_ns);
        }
        Ok(old)
    }
}

/// Single Linux `timerfd` object backed by a [`WaitQueue`].
#[derive(Clone, Debug)]
pub struct TimerFd {
    timer: IntervalTimer,
    refs: usize,
    wait_queue: WaitQueue,
}

impl TimerFd {
    /// Creates a new disarmed [`TimerFd`] with `refs == 1`.
    pub const fn new(clock_id: i32, wait_queue_id: WaitQueueId) -> Self {
        Self {
            timer: IntervalTimer::new(clock_id),
            refs: 1,
            wait_queue: WaitQueue::new(wait_queue_id),
        }
    }

    /// Returns the clock ID passed to `timerfd_create`.
    pub const fn clock_id(&self) -> i32 {
        self.timer.clock_id
    }

    /// Returns the currently accumulated unread expiration count.
    pub const fn expirations(&self) -> u64 {
        self.timer.expirations
    }

    /// Returns the next armed monotonic deadline in nanoseconds, if armed.
    pub const fn deadline_ns(&self) -> Option<u64> {
        self.timer.deadline_ns
    }

    /// Returns the periodic reload interval in nanoseconds (`0` for one-shot).
    pub const fn interval_ns(&self) -> u64 {
        self.timer.interval_ns
    }

    /// Returns the number of live open-file-description references to this `timerfd`.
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

    /// Computes current Linux `poll`/`epoll` readiness for this `timerfd`.
    pub const fn readiness(&self) -> PollEvents {
        if self.timer.expirations > 0 {
            PollEvents::READABLE
        } else {
            PollEvents::EMPTY
        }
    }

    /// Borrows the [`WaitQueue`].
    pub const fn wait_queue(&self) -> &WaitQueue {
        &self.wait_queue
    }

    /// Mutably borrows the [`WaitQueue`].
    pub fn wait_queue_mut(&mut self) -> &mut WaitQueue {
        &mut self.wait_queue
    }

    /// Advances timer state to `now_ns`; see [`IntervalTimer::advance`].
    pub fn advance(&mut self, now_ns: u64) -> bool {
        self.timer.advance(now_ns)
    }

    /// Returns the remaining time and interval; see [`IntervalTimer::gettime`].
    pub fn gettime(&self, now_ns: u64) -> ITimerSpec {
        self.timer.gettime(now_ns)
    }

    /// Arms, re-arms, or disarms the timer as [`IntervalTimer::settime`] does, and wakes readers
    /// if it has already expired.
    pub fn settime<H: ReadinessHook + ?Sized>(
        &mut self,
        flags: u32,
        new_value: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(ITimerSpec, WakeSummary), Errno> {
        let old = self
            .timer
            .settime(flags, new_value, now_ns, wall_offset_ns)?;
        let summary = if self.timer.expirations > 0 {
            self.wait_queue
                .notify_with_hook(scheduler, PollEvents::READABLE, hook)
        } else {
            WakeSummary::empty()
        };
        Ok((old, summary))
    }

    /// Reads the accumulated expiration count (8-byte LE `u64`), resetting it to `0`.
    pub fn read(&mut self, dst: &mut [u8], now_ns: u64) -> Result<usize, Errno> {
        if dst.len() < TIMERFD_VALUE_SIZE {
            return Err(Errno::EINVAL);
        }
        let _ = self.advance(now_ns);
        let val = self.timer.take_expirations();
        if val == 0 {
            return Err(Errno::EAGAIN);
        }
        dst[..TIMERFD_VALUE_SIZE].copy_from_slice(&val.to_le_bytes());
        Ok(TIMERFD_VALUE_SIZE)
    }

    /// Performs a read for `scheduler`'s currently running task, blocking when no expirations have
    /// fired yet and `nonblock` is `false`.
    pub fn read_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        dst: &mut [u8],
        nonblock: bool,
        now_ns: u64,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let _ = hook;
        match self.read(dst, now_ns) {
            Ok(n) => Ok((IoResult::Completed(n), WakeSummary::empty())),
            Err(Errno::EAGAIN) if !nonblock => {
                self.wait_queue.wait_current(scheduler, PollEvents::IN)?;
                Ok((IoResult::Blocked, WakeSummary::empty()))
            }
            Err(err) => Err(err),
        }
    }
}

/// Slab of active `timerfd` objects keyed by [`ObjectId`], integrated with [`FDTable`].
#[derive(Clone, Debug)]
pub struct TimerFdTable {
    timerfds: BTreeMap<ObjectId, TimerFd>,
    object_ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
}

impl Default for TimerFdTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerFdTable {
    /// Creates an empty [`TimerFdTable`].
    pub const fn new() -> Self {
        Self {
            timerfds: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::TimerFd),
        }
    }

    /// Returns the number of live `timerfd` instances.
    pub fn len(&self) -> usize {
        self.timerfds.len()
    }

    /// Returns `true` if no `timerfd` instances are active.
    pub fn is_empty(&self) -> bool {
        self.timerfds.is_empty()
    }

    /// Borrows a [`TimerFd`] by its [`ObjectId`].
    pub fn get(&self, id: ObjectId) -> Option<&TimerFd> {
        self.timerfds.get(&id)
    }

    /// Mutably borrows a [`TimerFd`] by its [`ObjectId`].
    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut TimerFd> {
        self.timerfds.get_mut(&id)
    }

    /// Returns the earliest armed monotonic deadline across all live `timerfd` objects.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.timerfds
            .values()
            .filter_map(TimerFd::deadline_ns)
            .min()
    }

    /// Fires all due `timerfd` expirations as of `now_ns`, waking blocked readers and notifying
    /// attached `epoll` watchers via `hook`.
    pub fn expire_due_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        now_ns: u64,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> WakeSummary {
        let mut total = WakeSummary::empty();
        for tfd in self.timerfds.values_mut() {
            if tfd.advance(now_ns) {
                let s = tfd
                    .wait_queue
                    .notify_with_hook(scheduler, PollEvents::READABLE, hook);
                total.extend(s);
            }
        }
        total
    }

    /// Convenience wrapper over [`Self::expire_due_with_hook`] with a no-op readiness hook.
    pub fn expire_due(&mut self, now_ns: u64, scheduler: &mut Scheduler) -> WakeSummary {
        let mut hook = NoopReadinessHook;
        self.expire_due_with_hook(now_ns, scheduler, &mut hook)
    }

    /// Creates a new `timerfd` and installs it in `fds`.
    ///
    /// Enforces [`MAX_TIMERFDS`] (returning [`Errno::ENFILE`] when exhausted).
    pub fn timerfd_create(
        &mut self,
        fds: &mut FDTable,
        clock_id: i32,
        flags: u32,
    ) -> Result<i32, Errno> {
        let id = self.object_ids.next_id()?;
        let qid = self.queue_ids.next_id()?;
        self.timerfd_create_with_ids(fds, id, qid, clock_id, flags)
    }

    /// Like [`Self::timerfd_create`], allocating IDs from a shared [`IpcIdAlloc`] bundle.
    pub fn timerfd_create_with_alloc(
        &mut self,
        fds: &mut FDTable,
        alloc: &mut IpcIdAlloc,
        clock_id: i32,
        flags: u32,
    ) -> Result<i32, Errno> {
        let id = alloc.next_object_id()?;
        let qid = alloc.next_queue_id(WaitQueueKind::TimerFd)?;
        self.timerfd_create_with_ids(fds, id, qid, clock_id, flags)
    }

    fn timerfd_create_with_ids(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        qid: WaitQueueId,
        clock_id: i32,
        flags: u32,
    ) -> Result<i32, Errno> {
        validate_timerfd_clock(clock_id)?;
        let parsed = TimerFdFlags::from_raw(flags)?;
        if self.timerfds.len() >= MAX_TIMERFDS {
            return Err(Errno::ENFILE);
        }
        if self.timerfds.contains_key(&id) {
            return Err(Errno::EEXIST);
        }
        let tfd = TimerFd::new(clock_id, qid);
        let ofd = OpenFileDesc::new(OfdKind::TimerFd(id), parsed.open_flags());
        let fd = fds.alloc(ofd, parsed.fd_flags())?;
        self.timerfds.insert(id, tfd);
        Ok(fd)
    }

    /// Arms, re-arms, or disarms `fd` and returns the previous [`ITimerSpec`].
    #[allow(clippy::too_many_arguments)]
    pub fn timerfd_settime_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        flags: u32,
        new_value: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(ITimerSpec, WakeSummary), Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let tfd = self.timerfds.get_mut(&id).ok_or(Errno::EBADF)?;
        tfd.settime(flags, new_value, now_ns, wall_offset_ns, scheduler, hook)
    }

    /// Convenience wrapper over [`Self::timerfd_settime_with_hook`].
    #[allow(clippy::too_many_arguments)]
    pub fn timerfd_settime(
        &mut self,
        fds: &FDTable,
        fd: i32,
        flags: u32,
        new_value: ITimerSpec,
        now_ns: u64,
        wall_offset_ns: i64,
        scheduler: &mut Scheduler,
    ) -> Result<(ITimerSpec, WakeSummary), Errno> {
        let mut hook = NoopReadinessHook;
        self.timerfd_settime_with_hook(
            fds,
            fd,
            flags,
            new_value,
            now_ns,
            wall_offset_ns,
            scheduler,
            &mut hook,
        )
    }

    /// Queries remaining time and interval on `fd`.
    pub fn timerfd_gettime(
        &mut self,
        fds: &FDTable,
        fd: i32,
        now_ns: u64,
    ) -> Result<ITimerSpec, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let tfd = self.timerfds.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(tfd.gettime(now_ns))
    }

    /// Retains the `timerfd` referenced by an [`OpenFileDesc`] duplicated across processes.
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::TimerFd(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let tfd = self.timerfds.get_mut(&id).ok_or(Errno::EBADF)?;
        tfd.retain()
    }

    /// Releases the `timerfd` referenced by a fully-closed [`OpenFileDesc`], destroying it when
    /// its reference count reaches `0`.
    pub fn release_ofd(&mut self, ofd: &OpenFileDesc) -> bool {
        let OfdKind::TimerFd(id) = ofd.kind else {
            return false;
        };
        let remove = match self.timerfds.get_mut(&id) {
            Some(tfd) => tfd.release(),
            None => return false,
        };
        if remove {
            self.timerfds.remove(&id);
        }
        remove
    }

    /// Closes `fd` in `fds` and releases the underlying `timerfd` if it was the last reference.
    pub fn close_fd(&mut self, fds: &mut FDTable, fd: i32) -> Result<bool, Errno> {
        let _ = self.lookup_fd(fds, fd)?;
        let Some(closed_ofd) = fds.close(fd)? else {
            return Ok(false);
        };
        Ok(self.release_ofd(&closed_ofd))
    }

    /// Reads from a `timerfd` descriptor respecting `O_NONBLOCK`.
    pub fn read_fd_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        now_ns: u64,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let tfd = self.timerfds.get_mut(&id).ok_or(Errno::EBADF)?;
        tfd.read_for_task_with_hook(dst, nonblock, now_ns, scheduler, hook)
    }

    /// Returns the current Linux `poll`/`epoll` readiness mask for `timerfd` descriptor `fd`.
    pub fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let tfd = self.timerfds.get(&id).ok_or(Errno::EBADF)?;
        Ok(tfd.readiness())
    }

    /// Borrows the [`WaitQueue`] for `fd`.
    pub fn wait_queue_for_fd(&self, fds: &FDTable, fd: i32) -> Result<&WaitQueue, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        self.timerfds
            .get(&id)
            .map(TimerFd::wait_queue)
            .ok_or(Errno::EBADF)
    }

    /// Mutably borrows the [`WaitQueue`] for `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        self.timerfds
            .get_mut(&id)
            .map(TimerFd::wait_queue_mut)
            .ok_or(Errno::EBADF)
    }

    /// Attaches an external readiness watcher (such as `epoll`) to `fd`'s wait queue.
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

    /// Detaches `watcher_id` from whichever `timerfd` owns `queue_id`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        for tfd in self.timerfds.values_mut() {
            if tfd.wait_queue.id() == queue_id {
                return tfd.wait_queue.detach_watcher(watcher_id);
            }
        }
        false
    }

    /// Removes `tid` from all `timerfd` wait queues (used on signal interrupt or exit).
    pub fn remove_waiter(&mut self, tid: crate::task::TaskId) -> usize {
        let mut removed = 0usize;
        for tfd in self.timerfds.values_mut() {
            if tfd.wait_queue.remove_waiter(tid) {
                removed += 1;
            }
        }
        removed
    }

    fn lookup_fd(&self, fds: &FDTable, fd: i32) -> Result<(ObjectId, OpenFlags), Errno> {
        let ofd = fds.get(fd)?;
        match ofd.kind {
            OfdKind::TimerFd(id) => Ok((id, ofd.flags())),
            _ => Err(Errno::EINVAL),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoll::{EpollEvent, EpollTable, EPOLLIN, EPOLL_CTL_ADD};
    use crate::fd_table::{DEFAULT_MAX_FDS, F_SETFL};
    use crate::task::{Task, TaskId, TaskState};
    use frame_mock::MockFrame;
    use hv_abi::UserRegs;

    fn make_task(id: u32) -> Task {
        let tid = TaskId::new(id).unwrap();
        Task::new(tid, tid, 1, UserRegs::default()).unwrap()
    }

    #[test]
    fn oneshot_periodic_abstime_disarm_old_value_and_bounds() {
        let mut fds = FDTable::new(DEFAULT_MAX_FDS);
        let mut tfds = TimerFdTable::new();
        let mut sched = Scheduler::new(crate::scheduler::DEFAULT_QUANTUM_NS);

        // Reject invalid clock/flags.
        assert_eq!(tfds.timerfd_create(&mut fds, 99, 0), Err(Errno::EINVAL));
        assert_eq!(
            tfds.timerfd_create(&mut fds, CLOCK_MONOTONIC, 1 << 10),
            Err(Errno::EINVAL)
        );

        let fd = tfds
            .timerfd_create(&mut fds, CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)
            .unwrap();
        assert!(fds.get_fd_flags(fd).unwrap().is_cloexec());
        assert_eq!(tfds.next_deadline_ns(), None);

        // Short buffer returns EINVAL.
        let mut short = [0u8; 7];
        assert_eq!(
            tfds.read_fd_for_task_with_hook(
                &fds,
                fd,
                &mut short,
                0,
                &mut sched,
                &mut NoopReadinessHook
            ),
            Err(Errno::EINVAL)
        );

        // Disarmed non-blocking read returns EAGAIN.
        let mut buf = [0u8; 8];
        assert_eq!(
            tfds.read_fd_for_task_with_hook(
                &fds,
                fd,
                &mut buf,
                0,
                &mut sched,
                &mut NoopReadinessHook
            ),
            Err(Errno::EAGAIN)
        );

        // One-shot relative timer at +100ms.
        let spec = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(100_000_000),
        };
        let (old, _) = tfds
            .timerfd_settime(&fds, fd, 0, spec, 10_000_000, 0, &mut sched)
            .unwrap();
        assert_eq!(old, ITimerSpec::ZERO);
        assert_eq!(tfds.next_deadline_ns(), Some(110_000_000));

        // gettime before expiration shows remaining time.
        let cur = tfds.timerfd_gettime(&fds, fd, 60_000_000).unwrap();
        assert_eq!(cur.it_value, TimeSpec::from_ns(50_000_000));
        assert_eq!(cur.it_interval, TimeSpec::ZERO);

        // Expire one-shot timer.
        tfds.expire_due(110_000_000, &mut sched);
        assert_eq!(tfds.next_deadline_ns(), None);
        assert_eq!(
            tfds.readiness_for_fd(&fds, fd).unwrap(),
            PollEvents::READABLE
        );
        let (res, _) = tfds
            .read_fd_for_task_with_hook(
                &fds,
                fd,
                &mut buf,
                110_000_000,
                &mut sched,
                &mut NoopReadinessHook,
            )
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(u64::from_le_bytes(buf), 1);
        assert_eq!(tfds.readiness_for_fd(&fds, fd).unwrap(), PollEvents::EMPTY);

        // Periodic timer: initial +50ms, interval 20ms; check old_value on re-arm & disarm.
        let periodic = ITimerSpec {
            it_interval: TimeSpec::from_ns(20_000_000),
            it_value: TimeSpec::from_ns(50_000_000),
        };
        let _ = tfds
            .timerfd_settime(&fds, fd, 0, periodic, 200_000_000, 0, &mut sched)
            .unwrap();
        // Advance past 3 expirations: 250ms, 270ms, 290ms -> read count == 3, next == 310ms.
        tfds.expire_due(295_000_000, &mut sched);
        assert_eq!(tfds.next_deadline_ns(), Some(310_000_000));
        let (res, _) = tfds
            .read_fd_for_task_with_hook(
                &fds,
                fd,
                &mut buf,
                295_000_000,
                &mut sched,
                &mut NoopReadinessHook,
            )
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(u64::from_le_bytes(buf), 3);

        // Disarm returns remaining time and interval in old_value.
        let (old, _) = tfds
            .timerfd_settime(&fds, fd, 0, ITimerSpec::ZERO, 300_000_000, 0, &mut sched)
            .unwrap();
        assert_eq!(old.it_value, TimeSpec::from_ns(10_000_000));
        assert_eq!(old.it_interval, TimeSpec::from_ns(20_000_000));
        assert_eq!(tfds.next_deadline_ns(), None);

        // TFD_TIMER_ABSTIME on CLOCK_REALTIME with wall_offset_ns.
        let rfd = tfds
            .timerfd_create(&mut fds, CLOCK_REALTIME, TFD_NONBLOCK)
            .unwrap();
        let wall_offset = 1_000_000_000i64;
        let abs_rt = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(1_500_000_000),
        };
        let _ = tfds
            .timerfd_settime(
                &fds,
                rfd,
                TFD_TIMER_ABSTIME,
                abs_rt,
                100_000_000,
                wall_offset,
                &mut sched,
            )
            .unwrap();
        assert_eq!(tfds.next_deadline_ns(), Some(500_000_000));
        // Past abstime fires immediately.
        let past_rt = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(1_050_000_000),
        };
        let _ = tfds
            .timerfd_settime(
                &fds,
                rfd,
                TFD_TIMER_ABSTIME,
                past_rt,
                100_000_000,
                wall_offset,
                &mut sched,
            )
            .unwrap();
        assert_eq!(
            tfds.readiness_for_fd(&fds, rfd).unwrap(),
            PollEvents::READABLE
        );

        // Close cleanup with dup keeps object alive until last fd closes.
        let dup_fd = fds.dup(rfd).unwrap();
        assert!(!tfds.close_fd(&mut fds, rfd).unwrap());
        assert_eq!(tfds.len(), 2);
        assert!(tfds.close_fd(&mut fds, dup_fd).unwrap());
        assert_eq!(tfds.len(), 1);
        assert!(tfds.close_fd(&mut fds, fd).unwrap());
        assert!(tfds.is_empty());
    }

    #[test]
    fn blocking_read_and_epoll_wakeup() {
        let mut frame = MockFrame::default();
        let mut fds = FDTable::new(DEFAULT_MAX_FDS);
        let mut tfds = TimerFdTable::new();
        let mut epolls = EpollTable::new();
        let mut sched = Scheduler::new(crate::scheduler::DEFAULT_QUANTUM_NS);

        let t1 = make_task(1);
        let tid1 = t1.tid;
        sched.spawn(t1).unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(tid1));

        let fd = tfds.timerfd_create(&mut fds, CLOCK_BOOTTIME, 0).unwrap();
        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                fd,
                Some(EpollEvent::new(EPOLLIN, 0x42)),
                &mut tfds,
            )
            .unwrap();

        let spec = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(50_000_000),
        };
        let _ = tfds
            .timerfd_settime(&fds, fd, 0, spec, 0, 0, &mut sched)
            .unwrap();

        // Blocking read parks tid1.
        let mut buf = [0u8; 8];
        let (res, _) = tfds
            .read_fd_for_task_with_hook(&fds, fd, &mut buf, 10_000_000, &mut sched, &mut epolls)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        assert_eq!(sched.task(tid1).unwrap().state, TaskState::Blocked);

        // Calling timerfd_gettime right at/after expiry must NOT clear the pending one-shot
        // deadline or suppress the waiter wakeup performed by expire_due_with_hook.
        let snap = tfds.timerfd_gettime(&fds, fd, 50_000_000).unwrap();
        assert_eq!(snap.it_value, TimeSpec::ZERO);
        assert_eq!(sched.task(tid1).unwrap().state, TaskState::Blocked);

        // Expiration wakes tid1 and notifies epoll.
        let wake = tfds.expire_due_with_hook(50_000_000, &mut sched, &mut epolls);
        assert_eq!(wake.woken_tasks, 1);
        assert_eq!(sched.task(tid1).unwrap().state, TaskState::Runnable);

        let mut events = [EpollEvent::new(0, 0); 4];
        let outcome = epolls
            .epoll_pwait(
                &mut frame,
                &fds,
                &mut sched,
                epfd,
                &mut events,
                4,
                0,
                None,
                &mut tfds,
            )
            .unwrap();
        assert_eq!(outcome, crate::epoll::EpollWaitOutcome::Ready(1));
        assert_eq!(events[0].data, 0x42);
        assert_ne!(events[0].events & EPOLLIN, 0);

        // Switching to O_NONBLOCK via fcntl(F_SETFL) returns EAGAIN after draining.
        let _ = tfds
            .read_fd_for_task_with_hook(&fds, fd, &mut buf, 50_000_000, &mut sched, &mut epolls)
            .unwrap();
        assert_eq!(u64::from_le_bytes(buf), 1);
        fds.fcntl(fd, F_SETFL, u64::from(O_NONBLOCK)).unwrap();
        assert_eq!(
            tfds.read_fd_for_task_with_hook(
                &fds,
                fd,
                &mut buf,
                50_000_000,
                &mut sched,
                &mut epolls,
            ),
            Err(Errno::EAGAIN)
        );
    }

    #[test]
    fn realtime_abstime_past_deadline_preserves_phase_and_missed_count() {
        let mut fds = FDTable::new(DEFAULT_MAX_FDS);
        let mut tfds = TimerFdTable::new();
        let mut sched = Scheduler::new(crate::scheduler::DEFAULT_QUANTUM_NS);
        let fd = tfds
            .timerfd_create(&mut fds, CLOCK_REALTIME, TFD_NONBLOCK)
            .unwrap();

        // wall_offset = 1000, mono_now = 25 (now_rt = 1025), first = 750, interval = 100
        // -> 3 missed expirations (750, 850, 950), next realtime deadline = 1050 (mono = 50).
        let spec = ITimerSpec {
            it_interval: TimeSpec::from_ns(100),
            it_value: TimeSpec::from_ns(750),
        };
        let _ = tfds
            .timerfd_settime(&fds, fd, TFD_TIMER_ABSTIME, spec, 25, 1000, &mut sched)
            .unwrap();
        assert_eq!(tfds.next_deadline_ns(), Some(50));

        let mut buf = [0u8; 8];
        let mut epolls = EpollTable::new();
        let (res, _) = tfds
            .read_fd_for_task_with_hook(&fds, fd, &mut buf, 25, &mut sched, &mut epolls)
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(u64::from_le_bytes(buf), 3);
        let cur = tfds.timerfd_gettime(&fds, fd, 25).unwrap();
        assert_eq!(cur.it_value, TimeSpec::from_ns(25));
        assert_eq!(cur.it_interval, TimeSpec::from_ns(100));
    }

    #[test]
    fn timerfd_table_enforces_max_timerfds() {
        let mut fds = FDTable::new(DEFAULT_MAX_FDS);
        let mut tfds = TimerFdTable::new();
        for _ in 0..MAX_TIMERFDS {
            let _ = tfds.timerfd_create(&mut fds, CLOCK_MONOTONIC, 0).unwrap();
        }
        assert_eq!(
            tfds.timerfd_create(&mut fds, CLOCK_MONOTONIC, 0),
            Err(Errno::ENFILE)
        );
    }
}
