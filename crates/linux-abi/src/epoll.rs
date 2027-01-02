//! Linux `epoll` (`epoll_create1`, `epoll_ctl`, `epoll_pwait`) over shared [`WaitQueue`]s.
//!
//! Supports level-triggered (default), edge-triggered ([`EPOLLET`]), and one-shot
//! ([`EPOLLONESHOT`]) monitoring across [`PipeTable`], [`EventFdTable`], future `LX15` socket
//! tables (via [`EpollSource`]), and bounded acyclic nested `epoll` instances
//! (`MAX_EPOLL_NESTING_DEPTH`).
//!
//! Sequential design, because one vCPU at a time runs the kernel (no `Rc`/`RefCell`/`unsafe`),
//! matching `LX13`'s `WaitQueue`, `PipeTable`, and `EventFdTable`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::ops::Bound;

use frame_api::VerifiedFrame;

use crate::errno::Errno;
use crate::eventfd::EventFdTable;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdId, OfdKind, OpenFileDesc, OpenFlags, O_CLOEXEC,
};
use crate::pipe::PipeTable;
use crate::scheduler::{Scheduler, SleepOutcome, TimeSpec};
use crate::wait_queue::{
    IpcIdAlloc, ObjectIdAlloc, PollEvents, ReadinessHook, ReadyNotification, WaitQueue,
    WaitQueueId, WaitQueueIdAlloc, WaitQueueKind, WakeSummary, WatcherId, POLLERR, POLLHUP, POLLIN,
    POLLOUT, POLLPRI, POLLRDBAND, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};

/// `epoll_create1` flag: set `FD_CLOEXEC` on the new epoll descriptor (equals `O_CLOEXEC`).
pub const EPOLL_CLOEXEC: u32 = O_CLOEXEC;

/// Bitmask of valid flags accepted by `epoll_create1`.
pub const EPOLL_VALID_FLAGS: u32 = EPOLL_CLOEXEC;

/// `epoll_ctl` operation: register a target file descriptor on an epoll instance.
pub const EPOLL_CTL_ADD: i32 = 1;
/// `epoll_ctl` operation: deregister a target file descriptor from an epoll instance.
pub const EPOLL_CTL_DEL: i32 = 2;
/// `epoll_ctl` operation: change the event mask / data / mode of a registered descriptor.
pub const EPOLL_CTL_MOD: i32 = 3;

/// `epoll` event flag: data available to read ([`POLLIN`]).
pub const EPOLLIN: u32 = POLLIN;
/// `epoll` event flag: urgent / out-of-band data available ([`POLLPRI`]).
pub const EPOLLPRI: u32 = POLLPRI;
/// `epoll` event flag: writing will not block ([`POLLOUT`]).
pub const EPOLLOUT: u32 = POLLOUT;
/// `epoll` event flag: error condition (always reported even if omitted from interest).
pub const EPOLLERR: u32 = POLLERR;
/// `epoll` event flag: hangup / peer closed (always reported even if omitted from interest).
pub const EPOLLHUP: u32 = POLLHUP;
/// `epoll` event flag: normal data readable ([`POLLRDNORM`]).
pub const EPOLLRDNORM: u32 = POLLRDNORM;
/// `epoll` event flag: priority band data readable ([`POLLRDBAND`]).
pub const EPOLLRDBAND: u32 = POLLRDBAND;
/// `epoll` event flag: normal data writable ([`POLLWRNORM`]).
pub const EPOLLWRNORM: u32 = POLLWRNORM;
/// `epoll` event flag: priority band data writable ([`POLLWRBAND`]).
pub const EPOLLWRBAND: u32 = POLLWRBAND;
/// `epoll` event flag: peer closed writing half of connection ([`POLLRDHUP`]).
pub const EPOLLRDHUP: u32 = POLLRDHUP;

/// `epoll` control flag: disarm descriptor after delivering one event until `EPOLL_CTL_MOD`.
pub const EPOLLONESHOT: u32 = 1 << 30;
/// `epoll` control flag: edge-triggered notification mode.
pub const EPOLLET: u32 = 1 << 31;

/// Readiness bitmask covering all event bits monitored by `epoll` (excluding `POLLNVAL`).
pub const EPOLL_INTEREST_MASK: u32 = EPOLLIN
    | EPOLLPRI
    | EPOLLOUT
    | EPOLLERR
    | EPOLLHUP
    | EPOLLRDNORM
    | EPOLLRDBAND
    | EPOLLWRNORM
    | EPOLLWRBAND
    | EPOLLRDHUP;

/// Control flags stored on an interest entry rather than matched against wait-queue readiness.
pub const EPOLL_CONTROL_FLAGS: u32 = EPOLLET | EPOLLONESHOT;

/// Condition bits always reported by `epoll` regardless of the caller's interest mask.
pub const EPOLL_ALWAYS_REPORTED: u32 = EPOLLERR | EPOLLHUP;

/// Size in bytes of Linux x86-64 packed `struct epoll_event` (`u32 events` + `u64 data`).
pub const EPOLL_EVENT_SIZE: usize = 12;

/// Maximum `maxevents` accepted by `epoll_pwait`, matching Linux's `EP_MAX_EVENTS`.
pub const MAX_EPOLL_EVENTS: i32 = i32::MAX / (EPOLL_EVENT_SIZE as i32);

/// Maximum allowed nesting depth for `epoll`-watching-`epoll` chains.
///
/// Cycles and chains deeper than this bound are rejected with [`Errno::EINVAL`], guaranteeing
/// termination and deadlock-free readiness propagation (matching Linux `EP_MAX_NESTS`).
pub const MAX_EPOLL_NESTING_DEPTH: usize = 4;

/// Maximum number of `epoll` instances. Linux has such a limit for each user, in
/// `/proc/sys/fs/epoll/max_user_instances` of older versions. An event can wake all of them, and the
/// kernel must have memory for that whenever it happens.
pub const MAX_EPOLL_INSTANCES: usize = 1024;

/// Validates `epoll_create1` flags, rejecting any unknown bit with [`Errno::EINVAL`].
pub const fn validate_epoll_create_flags(flags: u32) -> Result<FdFlags, Errno> {
    if (flags & !EPOLL_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    if (flags & EPOLL_CLOEXEC) != 0 {
        Ok(FdFlags::CLOEXEC)
    } else {
        Ok(FdFlags::EMPTY)
    }
}

/// Safe representation of Linux x86-64 packed `struct epoll_event`.
///
/// Use [`Self::to_le_bytes`] and [`Self::from_le_bytes`] to convert to/from the 12-byte packed
/// ABI layout without `unsafe`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EpollEvent {
    /// Bitmask of `EPOLL*` event and control flags.
    pub events: u32,
    /// Opaque user-supplied token (`epoll_data_t`).
    pub data: u64,
}

impl EpollEvent {
    /// Constructs a new [`EpollEvent`].
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }

    /// Encodes `self` into the 12-byte little-endian packed x86-64 `struct epoll_event` layout.
    pub const fn to_le_bytes(self) -> [u8; EPOLL_EVENT_SIZE] {
        let ev = self.events.to_le_bytes();
        let d = self.data.to_le_bytes();
        [
            ev[0], ev[1], ev[2], ev[3], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }

    /// Decodes an [`EpollEvent`] from the 12-byte little-endian packed x86-64 layout.
    pub const fn from_le_bytes(bytes: [u8; EPOLL_EVENT_SIZE]) -> Self {
        let events = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let data = u64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        Self { events, data }
    }
}

/// Outcome of an [`EpollTable::epoll_pwait`] / [`EpollTable::epoll_pwait_with_signals`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EpollWaitOutcome {
    /// Completed immediately, writing `usize` ready events (`0` on non-blocking poll timeout or
    /// saturated immediate timeout at `u64::MAX`).
    Ready(usize),
    /// No events ready and `timeout_ms < 0`: current task was blocked on the epoll wait queue.
    Blocked,
    /// No events ready and `timeout_ms > 0`: current task was blocked on the epoll wait queue
    /// and registered in [`Scheduler`] to wake at monotonic `deadline_ns`.
    BlockedUntil { deadline_ns: u64 },
}

/// Backing descriptor subsystem queried by [`EpollTable`] for readiness and watcher attachment.
///
/// Implemented for [`PipeTable`], [`EventFdTable`], and composable pairs `(&mut A, &mut B)` so
/// `LX15` can plug in sockets without modifying [`EpollTable`].
pub trait EpollSource {
    /// Returns `true` if this source manages descriptors of `kind`.
    fn owns_kind(&self, kind: OfdKind) -> bool;

    /// Returns the current readiness bitmask for descriptor `fd` in `fds`.
    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno>;

    /// Attaches (or updates) `watcher_id` with `interest` on `fd`'s wait queue.
    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno>;

    /// Detaches `watcher_id` from `fd`'s wait queue.
    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno>;

    /// Detaches `watcher_id` from `queue_id` even if the watched descriptor slot has already been
    /// closed or reused in `FDTable`.
    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool;
}

/// No-op [`EpollSource`] for standalone nested-`epoll` operations and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopEpollSource;

impl EpollSource for NoopEpollSource {
    fn owns_kind(&self, _kind: OfdKind) -> bool {
        false
    }

    fn readiness_for_fd(&self, _fds: &FDTable, _fd: i32) -> Result<PollEvents, Errno> {
        Err(Errno::EPERM)
    }

    fn attach_watcher(
        &mut self,
        _fds: &FDTable,
        _fd: i32,
        _watcher_id: WatcherId,
        _interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        Err(Errno::EPERM)
    }

    fn detach_watcher(
        &mut self,
        _fds: &FDTable,
        _fd: i32,
        _watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        Err(Errno::EPERM)
    }

    fn detach_watcher_by_queue(&mut self, _queue_id: WaitQueueId, _watcher_id: WatcherId) -> bool {
        false
    }
}

impl EpollSource for PipeTable {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        matches!(kind, OfdKind::Pipe(id) if self.get(id).is_some())
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        PipeTable::readiness_for_fd(self, fds, fd)
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        PipeTable::attach_watcher(self, fds, fd, watcher_id, interest)
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        PipeTable::detach_watcher(self, fds, fd, watcher_id)
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        PipeTable::detach_watcher_by_queue(self, queue_id, watcher_id)
    }
}

impl EpollSource for EventFdTable {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        matches!(kind, OfdKind::EventFd(id) if self.get(id).is_some())
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        EventFdTable::readiness_for_fd(self, fds, fd)
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        EventFdTable::attach_watcher(self, fds, fd, watcher_id, interest)
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        EventFdTable::detach_watcher(self, fds, fd, watcher_id)
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        EventFdTable::detach_watcher_by_queue(self, queue_id, watcher_id)
    }
}

impl EpollSource for crate::timerfd::TimerFdTable {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        matches!(kind, OfdKind::TimerFd(id) if self.get(id).is_some())
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        crate::timerfd::TimerFdTable::readiness_for_fd(self, fds, fd)
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        crate::timerfd::TimerFdTable::attach_watcher(self, fds, fd, watcher_id, interest)
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        crate::timerfd::TimerFdTable::detach_watcher(self, fds, fd, watcher_id)
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        crate::timerfd::TimerFdTable::detach_watcher_by_queue(self, queue_id, watcher_id)
    }
}

impl<A: EpollSource + ?Sized, B: EpollSource + ?Sized> EpollSource for (&mut A, &mut B) {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        self.0.owns_kind(kind) || self.1.owns_kind(kind)
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let kind = fds.get(fd)?.kind;
        if self.0.owns_kind(kind) {
            self.0.readiness_for_fd(fds, fd)
        } else if self.1.owns_kind(kind) {
            self.1.readiness_for_fd(fds, fd)
        } else {
            Err(Errno::EPERM)
        }
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        let kind = fds.get(fd)?.kind;
        if self.0.owns_kind(kind) {
            self.0.attach_watcher(fds, fd, watcher_id, interest)
        } else if self.1.owns_kind(kind) {
            self.1.attach_watcher(fds, fd, watcher_id, interest)
        } else {
            Err(Errno::EPERM)
        }
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        let kind = fds.get(fd)?.kind;
        if self.0.owns_kind(kind) {
            self.0.detach_watcher(fds, fd, watcher_id)
        } else if self.1.owns_kind(kind) {
            self.1.detach_watcher(fds, fd, watcher_id)
        } else {
            Err(Errno::EPERM)
        }
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        self.0.detach_watcher_by_queue(queue_id, watcher_id)
            || self.1.detach_watcher_by_queue(queue_id, watcher_id)
    }
}

/// Interest entry registered on an [`EpollInstance`] via `EPOLL_CTL_ADD` / `EPOLL_CTL_MOD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EpollEntry {
    /// Watched descriptor number in the owning process's [`FDTable`].
    pub fd: i32,
    /// Backing [`OfdId`] observed at registration time to detect closed/reused FD numbers.
    pub ofd_id: OfdId,
    /// Backing [`OfdKind`] observed at registration time.
    pub kind: OfdKind,
    /// Shared [`WaitQueueId`] of the watched descriptor.
    pub queue_id: WaitQueueId,
    /// Raw `events` bitmask passed to `ADD`/`MOD` (including `EPOLLET` / `EPOLLONESHOT`).
    pub raw_events: u32,
    /// Parsed event interest bits excluding control flags (`EPOLLET` / `EPOLLONESHOT`).
    pub interest: PollEvents,
    /// Opaque user payload returned in [`EpollEvent::data`].
    pub data: u64,
    /// `true` when [`EPOLLET`] edge-triggered mode is enabled.
    pub edge_triggered: bool,
    /// `true` when [`EPOLLONESHOT`] is enabled.
    pub oneshot: bool,
    /// `true` while armed; cleared after an `EPOLLONESHOT` delivery until `EPOLL_CTL_MOD`.
    pub armed: bool,
    /// `true` while queued in the owning instance's ready list.
    pub in_ready_list: bool,
    /// Readiness bits most recently observed for this entry while armed.
    pub pending_events: PollEvents,
}

impl EpollEntry {
    /// Effective event mask that matches this entry (`interest | EPOLLERR | EPOLLHUP`).
    pub const fn effective_interest(&self) -> PollEvents {
        self.interest.union(PollEvents::ALWAYS_REPORTED)
    }

    fn from_event(
        fd: i32,
        ofd_id: OfdId,
        kind: OfdKind,
        queue_id: WaitQueueId,
        event: EpollEvent,
    ) -> Self {
        Self {
            fd,
            ofd_id,
            kind,
            queue_id,
            raw_events: event.events,
            interest: PollEvents::from_bits_truncate(event.events & EPOLL_INTEREST_MASK),
            data: event.data,
            edge_triggered: (event.events & EPOLLET) != 0,
            oneshot: (event.events & EPOLLONESHOT) != 0,
            armed: true,
            in_ready_list: false,
            pending_events: PollEvents::EMPTY,
        }
    }

    fn update_from_event(&mut self, event: EpollEvent) {
        self.raw_events = event.events;
        self.interest = PollEvents::from_bits_truncate(event.events & EPOLL_INTEREST_MASK);
        self.data = event.data;
        self.edge_triggered = (event.events & EPOLLET) != 0;
        self.oneshot = (event.events & EPOLLONESHOT) != 0;
        self.armed = true;
    }
}

/// Composite registration key matching Linux `epoll`'s `(fd, struct file *)` identity.
type EpollKey = (i32, OfdId);

/// Returns a live descriptor referencing `ofd_id` when its backing [`OfdKind`] still matches
/// `kind` (preventing confusion across closed and reused FD numbers or recycled OFD slots).
fn live_fd_for_ofd(fds: &FDTable, ofd_id: OfdId, kind: OfdKind) -> Option<i32> {
    let ofd = fds.ofd_by_id(ofd_id)?;
    if ofd.kind != kind {
        return None;
    }
    fds.find_fd_for_ofd(ofd_id)
}

/// Single `epoll` instance owning an interest map, ready list, and wait queue.
#[derive(Clone, Debug)]
pub struct EpollInstance {
    id: ObjectId,
    watcher_id: WatcherId,
    refs: usize,
    wait_queue: WaitQueue,
    interests: BTreeMap<EpollKey, EpollEntry>,
    queue_to_fds: BTreeMap<WaitQueueId, Vec<EpollKey>>,
    ready_list: VecDeque<EpollKey>,
}

impl EpollInstance {
    /// Creates a new empty [`EpollInstance`] with `refs == 1`.
    pub const fn new(id: ObjectId, wait_queue_id: WaitQueueId) -> Self {
        Self {
            id,
            watcher_id: WatcherId::new(id.get()),
            refs: 1,
            wait_queue: WaitQueue::new(wait_queue_id),
            interests: BTreeMap::new(),
            queue_to_fds: BTreeMap::new(),
            ready_list: VecDeque::new(),
        }
    }

    /// Returns this instance's backing [`ObjectId`].
    pub const fn id(&self) -> ObjectId {
        self.id
    }

    /// Returns the [`WatcherId`] used by this instance when attaching to watched [`WaitQueue`]s.
    pub const fn watcher_id(&self) -> WatcherId {
        self.watcher_id
    }

    /// Returns the number of live open-file-description references to this instance.
    pub const fn refs(&self) -> usize {
        self.refs
    }

    /// Returns the number of descriptors currently in the interest list.
    pub fn interest_count(&self) -> usize {
        self.interests.len()
    }

    /// Returns the number of descriptors currently queued in the ready list.
    pub fn ready_count(&self) -> usize {
        self.ready_list.len()
    }

    /// Returns the readiness mask of this `epoll` instance when watched by a parent `epoll`.
    pub fn readiness(&self) -> PollEvents {
        if self.ready_list.is_empty() {
            PollEvents::EMPTY
        } else {
            PollEvents::READABLE
        }
    }

    /// Borrows a registered interest entry by watched descriptor number.
    ///
    /// When a closed descriptor number has been reused while an older registration's `dup`
    /// remains live, prefer [`Self::entry_for_ofd`] to disambiguate.
    pub fn entry(&self, fd: i32) -> Option<&EpollEntry> {
        self.interests.values().rfind(|entry| entry.fd == fd)
    }

    /// Borrows a registered interest entry by its exact `(fd, ofd_id)` registration key.
    pub fn entry_for_ofd(&self, fd: i32, ofd_id: OfdId) -> Option<&EpollEntry> {
        self.interests.get(&(fd, ofd_id))
    }

    /// Iterates over all registered interest entries.
    pub fn entries(&self) -> impl Iterator<Item = &EpollEntry> {
        self.interests.values()
    }

    /// Borrows this instance's shared [`WaitQueue`].
    pub const fn wait_queue(&self) -> &WaitQueue {
        &self.wait_queue
    }

    /// Mutably borrows this instance's shared [`WaitQueue`].
    pub fn wait_queue_mut(&mut self) -> &mut WaitQueue {
        &mut self.wait_queue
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

    fn enqueue_ready(&mut self, key: EpollKey, reported: PollEvents) {
        if let Some(entry) = self.interests.get_mut(&key) {
            entry.pending_events |= reported;
            if !entry.in_ready_list {
                entry.in_ready_list = true;
                self.ready_list.push_back(key);
            }
        }
    }

    fn remove_from_ready(&mut self, key: EpollKey) {
        if let Some(entry) = self.interests.get_mut(&key) {
            entry.in_ready_list = false;
            entry.pending_events = PollEvents::EMPTY;
        }
        self.ready_list.retain(|&queued| queued != key);
    }

    fn union_interest_for_queue(&self, queue_id: WaitQueueId) -> PollEvents {
        let Some(keys) = self.queue_to_fds.get(&queue_id) else {
            return PollEvents::EMPTY;
        };
        let mut union = PollEvents::EMPTY;
        for key in keys {
            if let Some(entry) = self.interests.get(key) {
                union |= entry.effective_interest();
            }
        }
        union
    }
}

/// Slab of active `epoll` instances keyed by [`ObjectId`], integrated with [`FDTable`],
/// [`Scheduler`], and [`ReadinessHook`].
///
/// Implements [`ReadinessHook`] directly so callers can pass `&mut epolls` into `LX13`'s
/// `*_with_hook` methods and call [`Self::flush_wakeups`] afterward without borrow conflicts on
/// [`Scheduler`].
#[derive(Clone, Debug)]
pub struct EpollTable {
    instances: BTreeMap<ObjectId, EpollInstance>,
    object_ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
    queue_to_epolls: BTreeMap<WaitQueueId, Vec<ObjectId>>,
    pending_wakeups: Vec<(ObjectId, PollEvents)>,
}

impl Default for EpollTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EpollTable {
    /// Creates an empty [`EpollTable`].
    pub const fn new() -> Self {
        Self {
            instances: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Epoll),
            queue_to_epolls: BTreeMap::new(),
            pending_wakeups: Vec::new(),
        }
    }

    /// Creates an empty [`EpollTable`] with explicit starting [`ObjectId`] and [`WaitQueueId`]
    /// counters so multiple [`EpollTable`] instances can share one [`FDTable`] without ID overlap.
    pub const fn with_id_offsets(object_start: u64, queue_start: u64) -> Self {
        Self {
            instances: BTreeMap::new(),
            object_ids: ObjectIdAlloc::starting_at(object_start),
            queue_ids: WaitQueueIdAlloc::for_kind_starting_at(WaitQueueKind::Epoll, queue_start),
            queue_to_epolls: BTreeMap::new(),
            pending_wakeups: Vec::new(),
        }
    }

    /// Returns the number of live `epoll` instances.
    pub fn len(&self) -> usize {
        self.instances.len()
    }

    /// Returns `true` if no `epoll` instances are active.
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Returns the number of active reverse-index wait queues currently monitored.
    pub fn watched_queue_count(&self) -> usize {
        self.queue_to_epolls.len()
    }

    /// Borrows an [`EpollInstance`] by its [`ObjectId`].
    pub fn get(&self, id: ObjectId) -> Option<&EpollInstance> {
        self.instances.get(&id)
    }

    /// Mutably borrows an [`EpollInstance`] by its [`ObjectId`].
    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut EpollInstance> {
        self.instances.get_mut(&id)
    }

    /// Creates a new `epoll` instance and installs its descriptor in `fds`.
    ///
    /// Accepts [`EPOLL_CLOEXEC`] (`0` or `EPOLL_CLOEXEC`); rejects unknown flags with
    /// [`Errno::EINVAL`].
    pub fn epoll_create1(&mut self, fds: &mut FDTable, flags: u32) -> Result<i32, Errno> {
        let id = self.object_ids.next_id()?;
        self.epoll_create1_with_id(fds, id, flags)
    }

    /// Like [`Self::epoll_create1`], allocating both [`ObjectId`] and [`WaitQueueId`] from a
    /// shared [`IpcIdAlloc`] bundle.
    pub fn epoll_create1_with_alloc(
        &mut self,
        fds: &mut FDTable,
        alloc: &mut IpcIdAlloc,
        flags: u32,
    ) -> Result<i32, Errno> {
        let id = alloc.next_object_id()?;
        let qid = alloc.next_queue_id(WaitQueueKind::Epoll)?;
        self.epoll_create1_with_ids(fds, id, qid, flags)
    }

    /// Like [`Self::epoll_create1`], using an explicit [`ObjectId`].
    pub fn epoll_create1_with_id(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        flags: u32,
    ) -> Result<i32, Errno> {
        let qid = self.queue_ids.next_id()?;
        self.epoll_create1_with_ids(fds, id, qid, flags)
    }

    fn epoll_create1_with_ids(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        qid: WaitQueueId,
        flags: u32,
    ) -> Result<i32, Errno> {
        let fd_flags = validate_epoll_create_flags(flags)?;
        if self.instances.contains_key(&id) {
            return Err(Errno::EEXIST);
        }
        if self.instances.len() >= MAX_EPOLL_INSTANCES {
            return Err(Errno::EMFILE);
        }
        let instance = EpollInstance::new(id, qid);
        let ofd = OpenFileDesc::new(OfdKind::Epoll(id), OpenFlags::RDWR);
        let fd = fds.alloc(ofd, fd_flags)?;
        self.instances.insert(id, instance);
        Ok(fd)
    }

    /// Retains the `epoll` instance referenced by an [`OpenFileDesc`] duplicated across processes
    /// (e.g. during `fork`).
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::Epoll(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let inst = self.instances.get_mut(&id).ok_or(Errno::EBADF)?;
        inst.retain()
    }

    /// Releases the `epoll` instance referenced by a fully-closed [`OpenFileDesc`], detaching all
    /// of its watchers from backing sources and any parent/child nested `epoll` instances when its
    /// reference count reaches `0`.
    ///
    /// Returns `true` if the underlying [`EpollInstance`] was destroyed.
    pub fn release_ofd<S: EpollSource + ?Sized>(
        &mut self,
        ofd: &OpenFileDesc,
        source: &mut S,
    ) -> bool {
        let OfdKind::Epoll(id) = ofd.kind else {
            return false;
        };
        let remove = match self.instances.get_mut(&id) {
            Some(inst) => inst.release(),
            None => return false,
        };
        if remove {
            self.destroy_instance(id, source);
        }
        remove
    }

    /// Closes `fd` in `fds` and destroys the `epoll` instance (detaching all watchers) once the
    /// last descriptor sharing its open file description closes.
    ///
    /// Returns [`Errno::EINVAL`] without closing `fd` if it does not refer to an `epoll` instance
    /// in this table.
    pub fn close_fd<S: EpollSource + ?Sized>(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        source: &mut S,
    ) -> Result<bool, Errno> {
        let _ = self.lookup_fd(fds, fd)?;
        let Some(closed_ofd) = fds.close(fd)? else {
            return Ok(false);
        };
        Ok(self.release_ofd(&closed_ofd, source))
    }

    /// Removes any interest entries matching `(fd, ofd_id)` across all `epoll` instances and
    /// detaches watchers whose last entry on a queue was removed.
    ///
    /// Returns the number of interest entries detached.
    pub fn detach_closed_fd<S: EpollSource + ?Sized>(
        &mut self,
        fd: i32,
        ofd_id: OfdId,
        source: &mut S,
    ) -> usize {
        let key = (fd, ofd_id);
        let mut removed = 0usize;
        let mut from = Bound::Unbounded;
        loop {
            let mut instances = self.instances.range((from, Bound::Unbounded));
            let watching = instances.find(|(_, inst)| inst.interests.contains_key(&key));
            let Some((&ep_id, _)) = watching else {
                return removed;
            };
            if self.remove_entry_from_instance(ep_id, key, None, source) {
                removed += 1;
            }
            from = Bound::Excluded(ep_id);
        }
    }

    /// Removes every interest entry referencing `ofd_id` across all `epoll` instances (even if the
    /// original descriptor number was already reused) and detaches now-unused watchers.
    ///
    /// Returns the number of interest entries detached.
    pub fn detach_closed_ofd<S: EpollSource + ?Sized>(
        &mut self,
        ofd_id: OfdId,
        source: &mut S,
    ) -> usize {
        let mut removed = 0usize;
        // One by one, without a list of them: this has to work when there is no memory for one.
        let mut from = None;
        while let Some((ep_id, key)) = self.next_entry_of(ofd_id, from) {
            if self.remove_entry_from_instance(ep_id, key, None, source) {
                removed += 1;
            }
            from = Some((ep_id, key));
        }
        removed
    }

    /// Returns the next interest entry after `last` that references `ofd_id`. Without `last`, it
    /// starts from the first.
    fn next_entry_of(
        &self,
        ofd_id: OfdId,
        last: Option<(ObjectId, EpollKey)>,
    ) -> Option<(ObjectId, EpollKey)> {
        let first = last.map_or(Bound::Unbounded, |(ep_id, _)| Bound::Included(ep_id));
        let instances = self.instances.range((first, Bound::Unbounded));
        instances.into_iter().find_map(|(&ep_id, inst)| {
            let from = match last {
                Some((last_id, key)) if last_id == ep_id => Bound::Excluded(key),
                _ => Bound::Unbounded,
            };
            let mut entries = inst.interests.range((from, Bound::Unbounded));
            let (&key, _) = entries.find(|(_, entry)| entry.ofd_id == ofd_id)?;
            Some((ep_id, key))
        })
    }

    /// Executes `epoll_ctl(epfd, op, fd, event)`.
    ///
    /// Supported operations: [`EPOLL_CTL_ADD`], [`EPOLL_CTL_MOD`], [`EPOLL_CTL_DEL`].
    ///
    /// Error codes:
    /// - [`Errno::EBADF`] if `epfd` or `fd` is closed/invalid.
    /// - [`Errno::EINVAL`] if `epfd` is not an `epoll` fd, `op` is unknown, `epfd == fd` (or
    ///   `dup` alias self-monitoring), or nested `epoll` would form a cycle or exceed
    ///   [`MAX_EPOLL_NESTING_DEPTH`].
    /// - [`Errno::EFAULT`] if `event` is `None` for `ADD` or `MOD`.
    /// - [`Errno::EEXIST`] on duplicate `ADD` for the same `(fd, ofd_id)`.
    /// - [`Errno::ENOENT`] on `MOD`/`DEL` for an unregistered `(fd, ofd_id)`.
    /// - [`Errno::EPERM`] if `fd` is not supported by `source` (and is not a nested `epoll`).
    pub fn epoll_ctl<S: EpollSource + ?Sized>(
        &mut self,
        fds: &FDTable,
        epfd: i32,
        op: i32,
        fd: i32,
        event: Option<EpollEvent>,
        source: &mut S,
    ) -> Result<(), Errno> {
        let ep_id = self.lookup_fd(fds, epfd)?;
        if !matches!(op, EPOLL_CTL_ADD | EPOLL_CTL_MOD | EPOLL_CTL_DEL) {
            return Err(Errno::EINVAL);
        }

        let target_ofd = fds.get(fd)?;
        let target_ofd_id = fds.ofd_id(fd)?;
        let target_kind = target_ofd.kind;
        let key = (fd, target_ofd_id);

        // Reject self-monitoring on both identical fd numbers and dup()'d aliases.
        if epfd == fd || target_kind == OfdKind::Epoll(ep_id) {
            return Err(Errno::EINVAL);
        }

        match op {
            EPOLL_CTL_DEL => {
                let exists = self
                    .instances
                    .get(&ep_id)
                    .is_some_and(|inst| inst.interests.contains_key(&key));
                if !exists {
                    return Err(Errno::ENOENT);
                }
                self.remove_entry_from_instance(ep_id, key, Some(fds), source);
                Ok(())
            }
            EPOLL_CTL_ADD => {
                let ev = event.ok_or(Errno::EFAULT)?;
                if self
                    .instances
                    .get(&ep_id)
                    .is_some_and(|inst| inst.interests.contains_key(&key))
                {
                    return Err(Errno::EEXIST);
                }
                // Prune any dead entries previously registered under the same numeric `fd` whose
                // OFD has already closed; keep entries whose OFD stays alive via a `dup`.
                let dead_keys: Vec<EpollKey> = self
                    .instances
                    .get(&ep_id)
                    .map(|inst| {
                        inst.interests
                            .iter()
                            .filter(|(&(old_fd, old_ofd), entry)| {
                                old_fd == fd
                                    && old_ofd != target_ofd_id
                                    && live_fd_for_ofd(fds, old_ofd, entry.kind).is_none()
                            })
                            .map(|(&k, _)| k)
                            .collect()
                    })
                    .unwrap_or_default();
                for dead_key in dead_keys {
                    self.remove_entry_from_instance(ep_id, dead_key, Some(fds), source);
                }

                let inst = self.instances.get_mut(&ep_id).ok_or(Errno::EINVAL)?;
                let watcher_id = inst.watcher_id;
                // An event needs no memory then. There may be none when it happens.
                let more = inst.interests.len() + 1 - inst.ready_list.len();
                let reserved = inst.ready_list.try_reserve(more);
                reserved.map_err(|_| Errno::ENOMEM)?;

                let (queue_id, live_ready) = if let OfdKind::Epoll(child_id) = target_kind {
                    if !self.instances.contains_key(&child_id) {
                        return Err(Errno::EINVAL);
                    }
                    if self.would_create_cycle(ep_id, child_id) {
                        return Err(Errno::EINVAL);
                    }
                    let total_depth = self
                        .ancestor_depth(ep_id)
                        .saturating_add(1)
                        .saturating_add(self.descendant_depth(child_id));
                    if total_depth > MAX_EPOLL_NESTING_DEPTH {
                        return Err(Errno::EINVAL);
                    }
                    let child = self.instances.get(&child_id).ok_or(Errno::EINVAL)?;
                    let qid = child.wait_queue.id();
                    let ready = child.readiness();
                    let union = self
                        .instances
                        .get(&ep_id)
                        .map_or(PollEvents::EMPTY, |inst| inst.union_interest_for_queue(qid))
                        | EpollEntry::from_event(fd, target_ofd_id, target_kind, qid, ev)
                            .effective_interest();
                    if let Some(child_mut) = self.instances.get_mut(&child_id) {
                        child_mut.wait_queue.attach_watcher(watcher_id, union);
                    }
                    (qid, ready)
                } else {
                    let ready = source.readiness_for_fd(fds, fd)?;
                    let entry_interest =
                        PollEvents::from_bits_truncate(ev.events & EPOLL_INTEREST_MASK)
                            | PollEvents::ALWAYS_REPORTED;
                    let qid = source.attach_watcher(fds, fd, watcher_id, entry_interest)?;
                    // Re-attach with union interest if another dup'd fd in this epoll shares `qid`.
                    let union = self
                        .instances
                        .get(&ep_id)
                        .map_or(PollEvents::EMPTY, |inst| inst.union_interest_for_queue(qid))
                        | entry_interest;
                    if union != entry_interest {
                        let _ = source.attach_watcher(fds, fd, watcher_id, union);
                    }
                    (qid, ready)
                };

                let entry = EpollEntry::from_event(fd, target_ofd_id, target_kind, queue_id, ev);
                let reported = live_ready & entry.effective_interest();
                let mut became_ready = false;
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    inst.interests.insert(key, entry);
                    let list = inst.queue_to_fds.entry(queue_id).or_default();
                    if !list.contains(&key) {
                        list.push(key);
                    }
                    if !reported.is_empty() {
                        inst.enqueue_ready(key, reported);
                        became_ready = true;
                    }
                }
                self.register_queue_epoll(queue_id, ep_id);
                if became_ready {
                    self.propagate_from_epoll(ep_id, PollEvents::READABLE);
                }
                Ok(())
            }
            EPOLL_CTL_MOD => {
                let ev = event.ok_or(Errno::EFAULT)?;
                let (watcher_id, queue_id, target_kind_saved) = {
                    let inst = self.instances.get(&ep_id).ok_or(Errno::EINVAL)?;
                    let Some(entry) = inst.interests.get(&key) else {
                        return Err(Errno::ENOENT);
                    };
                    (inst.watcher_id, entry.queue_id, entry.kind)
                };

                let live_ready = if let OfdKind::Epoll(child_id) = target_kind_saved {
                    self.instances
                        .get(&child_id)
                        .ok_or(Errno::ENOENT)?
                        .readiness()
                } else {
                    source.readiness_for_fd(fds, fd)?
                };

                let (reported, union) = {
                    let inst = self.instances.get_mut(&ep_id).ok_or(Errno::EINVAL)?;
                    let entry = inst.interests.get_mut(&key).ok_or(Errno::ENOENT)?;
                    entry.update_from_event(ev);
                    let rep = live_ready & entry.effective_interest();
                    let u = inst.union_interest_for_queue(queue_id);
                    (rep, u)
                };

                if let OfdKind::Epoll(child_id) = target_kind_saved {
                    if let Some(child) = self.instances.get_mut(&child_id) {
                        child.wait_queue.attach_watcher(watcher_id, union);
                    }
                } else {
                    let _ = source.attach_watcher(fds, fd, watcher_id, union)?;
                }

                let mut became_ready = false;
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    if !reported.is_empty() {
                        inst.enqueue_ready(key, reported);
                        became_ready = true;
                    } else {
                        inst.remove_from_ready(key);
                    }
                }
                if became_ready {
                    self.propagate_from_epoll(ep_id, PollEvents::READABLE);
                }
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Waits for events on `epfd` without an explicit pending-signal mask.
    ///
    /// Convenience wrapper over [`Self::epoll_pwait_with_signals`] passing `pending_signals = 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn epoll_pwait<F: VerifiedFrame, S: EpollSource + ?Sized>(
        &mut self,
        frame: &mut F,
        fds: &FDTable,
        scheduler: &mut Scheduler,
        epfd: i32,
        events: &mut [EpollEvent],
        maxevents: i32,
        timeout_ms: i32,
        sigmask: Option<u64>,
        source: &mut S,
    ) -> Result<EpollWaitOutcome, Errno> {
        self.epoll_pwait_with_signals(
            frame, fds, scheduler, epfd, events, maxevents, timeout_ms, sigmask, 0, source,
        )
    }

    /// Executes `epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask)` with caller-supplied
    /// `pending_signals` (until `LX11` attaches signal state to [`crate::task::Task`]).
    ///
    /// - Validates `1 <= maxevents <= MAX_EPOLL_EVENTS` and `events.len() >= maxevents`.
    /// - Drains ready entries respecting level-triggered (re-queued at tail while ready),
    ///   edge-triggered (consumed until next readiness notification or `MOD`), and
    ///   [`EPOLLONESHOT`] (disarmed after delivery until `MOD`).
    /// - Auto-detaches any stale entries whose descriptor closed or changed [`OfdId`].
    /// - When nothing is ready:
    ///   - `timeout_ms == 0`: returns `Ok(EpollWaitOutcome::Ready(0))`.
    ///   - Unmasked pending signal (`pending_signals & !sigmask != 0`): returns [`Errno::EINTR`].
    ///   - `timeout_ms > 0`: blocks current task with a monotonic deadline in `scheduler` and on
    ///     the epoll wait queue, returning `Ok(EpollWaitOutcome::BlockedUntil { deadline_ns })`.
    ///   - `timeout_ms < 0`: blocks current task indefinitely on the epoll wait queue, returning
    ///     `Ok(EpollWaitOutcome::Blocked)`.
    #[allow(clippy::too_many_arguments)]
    pub fn epoll_pwait_with_signals<F: VerifiedFrame, S: EpollSource + ?Sized>(
        &mut self,
        frame: &mut F,
        fds: &FDTable,
        scheduler: &mut Scheduler,
        epfd: i32,
        events: &mut [EpollEvent],
        maxevents: i32,
        timeout_ms: i32,
        sigmask: Option<u64>,
        pending_signals: u64,
        source: &mut S,
    ) -> Result<EpollWaitOutcome, Errno> {
        let ep_id = self.lookup_fd(fds, epfd)?;
        if maxevents <= 0 || maxevents > MAX_EPOLL_EVENTS {
            return Err(Errno::EINVAL);
        }
        let max_ev = maxevents as usize;
        if events.len() < max_ev {
            return Err(Errno::EINVAL);
        }

        let emitted = self.drain_ready(ep_id, fds, events, max_ev, source)?;
        if emitted > 0 {
            if let Some(tid) = scheduler.current_id() {
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    inst.wait_queue.remove_waiter(tid);
                }
            }
            return Ok(EpollWaitOutcome::Ready(emitted));
        }

        if timeout_ms == 0 {
            if let Some(tid) = scheduler.current_id() {
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    inst.wait_queue.remove_waiter(tid);
                }
            }
            return Ok(EpollWaitOutcome::Ready(0));
        }

        let effective_pending = match sigmask {
            Some(mask) => pending_signals & !mask,
            None => pending_signals,
        };
        if effective_pending != 0 {
            if let Some(tid) = scheduler.current_id() {
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    inst.wait_queue.remove_waiter(tid);
                }
            }
            return Err(Errno::EINTR);
        }

        if timeout_ms > 0 {
            let tid = scheduler.current_id().ok_or(Errno::ESRCH)?;
            let dur_ns = (timeout_ms as u64).saturating_mul(1_000_000);
            match scheduler.nanosleep(frame, tid, TimeSpec::from_ns(dur_ns))? {
                SleepOutcome::Sleeping { deadline_ns } => {
                    if let Some(inst) = self.instances.get_mut(&ep_id) {
                        inst.wait_queue.add_waiter(tid, PollEvents::IN);
                    }
                    Ok(EpollWaitOutcome::BlockedUntil { deadline_ns })
                }
                SleepOutcome::Immediate => {
                    if let Some(inst) = self.instances.get_mut(&ep_id) {
                        inst.wait_queue.remove_waiter(tid);
                    }
                    Ok(EpollWaitOutcome::Ready(0))
                }
            }
        } else {
            let inst = self.instances.get_mut(&ep_id).ok_or(Errno::EINVAL)?;
            inst.wait_queue.wait_current(scheduler, PollEvents::IN)?;
            Ok(EpollWaitOutcome::Blocked)
        }
    }

    /// Marks matching entries ready on all `epoll` instances watching `queue_id`, propagates to
    /// parent nested `epoll` instances, and immediately wakes any blocked `epoll_pwait` waiters in
    /// `scheduler`.
    pub fn notify_ready(
        &mut self,
        queue_id: WaitQueueId,
        events: PollEvents,
        scheduler: &mut Scheduler,
    ) -> WakeSummary {
        let wake_list = self.mark_queue_ready(queue_id, events);
        self.wake_epoll_list(wake_list, scheduler)
    }

    /// Processes watcher notifications returned inside [`WakeSummary::notifications`] by `LX13`
    /// pipe/eventfd operations, updating ready lists and waking blocked `epoll_pwait` waiters.
    pub fn apply_notifications(
        &mut self,
        notifications: &[ReadyNotification],
        scheduler: &mut Scheduler,
    ) -> WakeSummary {
        let mut wake_list = Vec::new();
        for n in notifications {
            wake_list.extend(self.mark_queue_ready(n.queue_id, n.events));
        }
        self.wake_epoll_list(wake_list, scheduler)
    }

    /// Drains wakeups queued by [`ReadinessHook::on_ready`] and wakes blocked `epoll_pwait`
    /// waiters in `scheduler`.
    pub fn flush_wakeups(&mut self, scheduler: &mut Scheduler) -> WakeSummary {
        let wake_list = core::mem::take(&mut self.pending_wakeups);
        self.wake_epoll_list(wake_list, scheduler)
    }

    /// Returns the current readiness mask for `epoll` descriptor `fd`.
    pub fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let id = self.lookup_fd(fds, fd)?;
        let inst = self.instances.get(&id).ok_or(Errno::EBADF)?;
        Ok(inst.readiness())
    }

    /// Borrows the [`WaitQueue`] for `epoll` descriptor `fd`.
    pub fn wait_queue_for_fd(&self, fds: &FDTable, fd: i32) -> Result<&WaitQueue, Errno> {
        let id = self.lookup_fd(fds, fd)?;
        let inst = self.instances.get(&id).ok_or(Errno::EBADF)?;
        Ok(inst.wait_queue())
    }

    /// Mutably borrows the [`WaitQueue`] for `epoll` descriptor `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        let id = self.lookup_fd(fds, fd)?;
        let inst = self.instances.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(inst.wait_queue_mut())
    }

    /// Attaches an external watcher to `fd`'s epoll wait queue.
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

    /// Detaches an external watcher from `fd`'s epoll wait queue.
    pub fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        let queue = self.wait_queue_mut_for_fd(fds, fd)?;
        Ok(queue.detach_watcher(watcher_id))
    }

    /// Detaches `watcher_id` from an `epoll` wait queue identified by `queue_id`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        if queue_id.kind() != WaitQueueKind::Epoll {
            return false;
        }
        for inst in self.instances.values_mut() {
            if inst.wait_queue.id() == queue_id {
                return inst.wait_queue.detach_watcher(watcher_id);
            }
        }
        false
    }

    /// Removes `tid` from all epoll wait queues (e.g. on `EINTR`).
    pub fn remove_waiter(&mut self, tid: crate::task::TaskId) -> bool {
        let mut removed = false;
        for inst in self.instances.values_mut() {
            removed |= inst.wait_queue.remove_waiter(tid);
        }
        removed
    }

    /// Returns the total number of tasks currently parked on epoll wait queues.
    pub fn total_waiters(&self) -> usize {
        self.instances
            .values()
            .map(|i| i.wait_queue.waiter_count())
            .sum()
    }

    fn drain_ready<S: EpollSource + ?Sized>(
        &mut self,
        ep_id: ObjectId,
        fds: &FDTable,
        events: &mut [EpollEvent],
        max_ev: usize,
        source: &mut S,
    ) -> Result<usize, Errno> {
        // Bound iterations to the initial ready-list length so a level-triggered entry re-queued
        // at the tail is never emitted twice in a single `epoll_pwait` call.
        let mut budget = self
            .instances
            .get(&ep_id)
            .map_or(0, |inst| inst.ready_list.len());
        let mut emitted = 0usize;

        while emitted < max_ev && budget > 0 {
            budget -= 1;
            let Some(key) = self
                .instances
                .get_mut(&ep_id)
                .and_then(|inst| inst.ready_list.pop_front())
            else {
                break;
            };

            let snapshot = {
                let Some(inst) = self.instances.get_mut(&ep_id) else {
                    break;
                };
                let Some(entry) = inst.interests.get_mut(&key) else {
                    continue;
                };
                entry.in_ready_list = false;
                if !entry.armed {
                    continue;
                }
                *entry
            };

            // Keep the interest alive while ANY descriptor still references `snapshot.ofd_id`
            // (matching Linux `epoll`: closing the registered numeric `fd` while a `dup` remains
            // open must continue delivering events under the original registered `data`).
            let Some(live_fd) = live_fd_for_ofd(fds, snapshot.ofd_id, snapshot.kind) else {
                self.remove_entry_from_instance(ep_id, key, Some(fds), source);
                continue;
            };

            let live_ready = if let OfdKind::Epoll(child_id) = snapshot.kind {
                if !self.instances.contains_key(&child_id) {
                    self.remove_entry_from_instance(ep_id, key, Some(fds), source);
                    continue;
                }
                if self.has_live_ready_event(child_id, fds, source, MAX_EPOLL_NESTING_DEPTH) {
                    PollEvents::READABLE
                } else {
                    PollEvents::EMPTY
                }
            } else {
                match source.readiness_for_fd(fds, live_fd) {
                    Ok(ready) => ready,
                    Err(Errno::EBADF) | Err(Errno::EINVAL) => {
                        self.remove_entry_from_instance(ep_id, key, Some(fds), source);
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            };

            let reported = live_ready & snapshot.effective_interest();
            if reported.is_empty() {
                if let Some(entry) = self
                    .instances
                    .get_mut(&ep_id)
                    .and_then(|inst| inst.interests.get_mut(&key))
                {
                    entry.pending_events = PollEvents::EMPTY;
                }
                continue;
            }

            events[emitted] = EpollEvent::new(reported.bits(), snapshot.data);
            emitted += 1;

            if let Some(inst) = self.instances.get_mut(&ep_id) {
                if let Some(entry) = inst.interests.get_mut(&key) {
                    if snapshot.oneshot {
                        entry.armed = false;
                        entry.pending_events = PollEvents::EMPTY;
                    } else if snapshot.edge_triggered {
                        entry.pending_events = PollEvents::EMPTY;
                    } else {
                        entry.pending_events = reported;
                        if !entry.in_ready_list {
                            entry.in_ready_list = true;
                            inst.ready_list.push_back(key);
                        }
                    }
                }
            }
        }

        Ok(emitted)
    }

    fn has_live_ready_event<S: EpollSource + ?Sized>(
        &self,
        ep_id: ObjectId,
        fds: &FDTable,
        source: &S,
        remaining_depth: usize,
    ) -> bool {
        let Some(inst) = self.instances.get(&ep_id) else {
            return false;
        };
        for key in &inst.ready_list {
            let Some(entry) = inst.interests.get(key) else {
                continue;
            };
            if !entry.armed {
                continue;
            }
            let Some(live_fd) = live_fd_for_ofd(fds, entry.ofd_id, entry.kind) else {
                continue;
            };
            let ready = if let OfdKind::Epoll(child_id) = entry.kind {
                if remaining_depth == 0 {
                    false
                } else {
                    self.has_live_ready_event(child_id, fds, source, remaining_depth - 1)
                }
            } else {
                source
                    .readiness_for_fd(fds, live_fd)
                    .is_ok_and(|r| !(r & entry.effective_interest()).is_empty())
            };
            if ready {
                return true;
            }
        }
        false
    }

    fn mark_queue_ready(
        &mut self,
        queue_id: WaitQueueId,
        events: PollEvents,
    ) -> Vec<(ObjectId, PollEvents)> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut wake_list = Vec::new();
        let mut worklist = VecDeque::new();
        let mut visited = BTreeSet::new();
        worklist.push_back((queue_id, events));

        while let Some((qid, ev)) = worklist.pop_front() {
            if ev.is_empty() {
                continue;
            }
            let Some(ep_ids) = self.queue_to_epolls.get(&qid).cloned() else {
                continue;
            };
            for ep_id in ep_ids {
                let mut parent_qid = None;
                let mut became_ready = false;
                if let Some(inst) = self.instances.get_mut(&ep_id) {
                    if let Some(watched_keys) = inst.queue_to_fds.get(&qid).cloned() {
                        for key in watched_keys {
                            let reported = match inst.interests.get(&key) {
                                Some(entry) if entry.armed => ev & entry.effective_interest(),
                                _ => PollEvents::EMPTY,
                            };
                            if !reported.is_empty() {
                                inst.enqueue_ready(key, reported);
                                became_ready = true;
                            }
                        }
                    }
                    if became_ready {
                        parent_qid = Some(inst.wait_queue.id());
                    }
                }
                if became_ready {
                    wake_list.push((ep_id, PollEvents::READABLE));
                    if visited.insert(ep_id) {
                        if let Some(pqid) = parent_qid {
                            worklist.push_back((pqid, PollEvents::READABLE));
                        }
                    }
                }
            }
        }

        wake_list
    }

    fn propagate_from_epoll(&mut self, ep_id: ObjectId, events: PollEvents) {
        let Some(qid) = self.instances.get(&ep_id).map(|inst| inst.wait_queue.id()) else {
            return;
        };
        self.pending_wakeups.push((ep_id, events));
        let woke = self.mark_queue_ready(qid, events);
        self.pending_wakeups.extend(woke);
    }

    fn wake_epoll_list(
        &mut self,
        wake_list: Vec<(ObjectId, PollEvents)>,
        scheduler: &mut Scheduler,
    ) -> WakeSummary {
        let mut combined = WakeSummary::empty();
        let mut seen = BTreeSet::new();
        for (ep_id, ev) in wake_list {
            if !seen.insert(ep_id) {
                continue;
            }
            if let Some(inst) = self.instances.get_mut(&ep_id) {
                let summary = inst.wait_queue.notify(scheduler, ev);
                combined.extend(summary);
            }
        }
        combined
    }

    fn destroy_instance<S: EpollSource + ?Sized>(&mut self, ep_id: ObjectId, source: &mut S) {
        let Some(inst) = self.instances.remove(&ep_id) else {
            return;
        };
        let watcher_id = inst.watcher_id;
        let own_qid = inst.wait_queue.id();

        // Detach this instance's watcher from every queue it monitored.
        for queue_id in inst.queue_to_fds.into_keys() {
            self.unregister_queue_epoll(queue_id, ep_id);
            if queue_id.kind() == WaitQueueKind::Epoll {
                self.detach_watcher_by_queue(queue_id, watcher_id);
            } else {
                source.detach_watcher_by_queue(queue_id, watcher_id);
            }
        }

        // Remove this instance from any parent nested epoll instances monitoring it.
        if let Some(parent_ep_ids) = self.queue_to_epolls.remove(&own_qid) {
            for parent_id in parent_ep_ids {
                let keys_to_remove: Vec<EpollKey> = self
                    .instances
                    .get(&parent_id)
                    .and_then(|parent| parent.queue_to_fds.get(&own_qid).cloned())
                    .unwrap_or_default();
                for key in keys_to_remove {
                    if let Some(parent) = self.instances.get_mut(&parent_id) {
                        parent.remove_from_ready(key);
                        parent.interests.remove(&key);
                    }
                }
                if let Some(parent) = self.instances.get_mut(&parent_id) {
                    parent.queue_to_fds.remove(&own_qid);
                }
            }
        }

        self.pending_wakeups.retain(|(id, _)| *id != ep_id);
    }

    fn remove_entry_from_instance<S: EpollSource + ?Sized>(
        &mut self,
        ep_id: ObjectId,
        key: EpollKey,
        fds: Option<&FDTable>,
        source: &mut S,
    ) -> bool {
        let (watcher_id, queue_id, queue_now_empty, remaining_union, remaining_entry) = {
            let Some(inst) = self.instances.get_mut(&ep_id) else {
                return false;
            };
            let Some(removed) = inst.interests.remove(&key) else {
                return false;
            };
            inst.ready_list.retain(|&queued| queued != key);
            let mut empty = false;
            let mut rem_entry = None;
            if let Some(list) = inst.queue_to_fds.get_mut(&removed.queue_id) {
                list.retain(|&item| item != key);
                if list.is_empty() {
                    inst.queue_to_fds.remove(&removed.queue_id);
                    empty = true;
                } else {
                    rem_entry = list
                        .first()
                        .and_then(|k| inst.interests.get(k))
                        .map(|e| (e.ofd_id, e.kind));
                }
            } else {
                empty = true;
            }
            let union = if empty {
                PollEvents::EMPTY
            } else {
                inst.union_interest_for_queue(removed.queue_id)
            };
            (inst.watcher_id, removed.queue_id, empty, union, rem_entry)
        };

        if queue_now_empty {
            self.unregister_queue_epoll(queue_id, ep_id);
            if queue_id.kind() == WaitQueueKind::Epoll {
                self.detach_watcher_by_queue(queue_id, watcher_id);
            } else {
                source.detach_watcher_by_queue(queue_id, watcher_id);
            }
        } else if queue_id.kind() == WaitQueueKind::Epoll {
            for inst in self.instances.values_mut() {
                if inst.wait_queue.id() == queue_id {
                    inst.wait_queue.attach_watcher(watcher_id, remaining_union);
                    break;
                }
            }
        } else if let (Some(fd_table), Some((rem_ofd, rem_kind))) = (fds, remaining_entry) {
            if let Some(rfd) = live_fd_for_ofd(fd_table, rem_ofd, rem_kind) {
                let _ = source.attach_watcher(fd_table, rfd, watcher_id, remaining_union);
            }
        }

        true
    }

    fn register_queue_epoll(&mut self, queue_id: WaitQueueId, ep_id: ObjectId) {
        let list = self.queue_to_epolls.entry(queue_id).or_default();
        if !list.contains(&ep_id) {
            list.push(ep_id);
        }
    }

    fn unregister_queue_epoll(&mut self, queue_id: WaitQueueId, ep_id: ObjectId) {
        let remove_key = match self.queue_to_epolls.get_mut(&queue_id) {
            Some(list) => {
                list.retain(|&id| id != ep_id);
                list.is_empty()
            }
            None => false,
        };
        if remove_key {
            self.queue_to_epolls.remove(&queue_id);
        }
    }

    fn would_create_cycle(&self, parent_id: ObjectId, child_id: ObjectId) -> bool {
        let mut stack = Vec::new();
        let mut visited = BTreeSet::new();
        stack.push(child_id);
        while let Some(cur) = stack.pop() {
            if cur == parent_id {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(inst) = self.instances.get(&cur) {
                for entry in inst.interests.values() {
                    if let OfdKind::Epoll(next_id) = entry.kind {
                        stack.push(next_id);
                    }
                }
            }
        }
        false
    }

    fn descendant_depth(&self, root_id: ObjectId) -> usize {
        let mut max_depth = 0usize;
        let mut stack = Vec::new();
        let mut best_depth: BTreeMap<ObjectId, usize> = BTreeMap::new();
        stack.push((root_id, 0usize));
        while let Some((cur, depth)) = stack.pop() {
            if best_depth.get(&cur).is_some_and(|&prev| depth <= prev) {
                continue;
            }
            best_depth.insert(cur, depth);
            if depth > max_depth {
                max_depth = depth;
            }
            if let Some(inst) = self.instances.get(&cur) {
                for entry in inst.interests.values() {
                    if let OfdKind::Epoll(next_id) = entry.kind {
                        stack.push((next_id, depth.saturating_add(1)));
                    }
                }
            }
        }
        max_depth
    }

    fn ancestor_depth(&self, node_id: ObjectId) -> usize {
        let mut max_depth = 0usize;
        let mut stack = Vec::new();
        let mut best_depth: BTreeMap<ObjectId, usize> = BTreeMap::new();
        stack.push((node_id, 0usize));
        while let Some((cur, depth)) = stack.pop() {
            if best_depth.get(&cur).is_some_and(|&prev| depth <= prev) {
                continue;
            }
            best_depth.insert(cur, depth);
            if depth > max_depth {
                max_depth = depth;
            }
            let Some(qid) = self.instances.get(&cur).map(|inst| inst.wait_queue.id()) else {
                continue;
            };
            if let Some(parents) = self.queue_to_epolls.get(&qid) {
                for &parent_id in parents {
                    stack.push((parent_id, depth.saturating_add(1)));
                }
            }
        }
        max_depth
    }

    fn lookup_fd(&self, fds: &FDTable, fd: i32) -> Result<ObjectId, Errno> {
        let ofd = fds.get(fd)?;
        let OfdKind::Epoll(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        if !self.instances.contains_key(&id) {
            return Err(Errno::EINVAL);
        }
        Ok(id)
    }
}

impl ReadinessHook for EpollTable {
    fn on_ready(&mut self, queue_id: WaitQueueId, events: PollEvents) {
        let woke = self.mark_queue_ready(queue_id, events);
        self.pending_wakeups.extend(woke);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use frame_mock::MockFrame;
    use hv_abi::UserRegs;

    use super::*;
    use crate::eventfd::{EventFdTable, EFD_NONBLOCK};
    use crate::fd_table::{FD_CLOEXEC, F_GETFD, O_NONBLOCK};
    use crate::pipe::PipeTable;
    use crate::task::{Task, TaskId, TaskState};

    fn spawn_task(sched: &mut Scheduler, id: u32) -> TaskId {
        let tid = TaskId::new(id).unwrap();
        let task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();
        sched.spawn(task).unwrap()
    }

    #[test]
    fn epoll_constants_event_layout_and_create1_flags() {
        assert_eq!(EPOLL_CLOEXEC, O_CLOEXEC);
        assert_eq!(EPOLL_CTL_ADD, 1);
        assert_eq!(EPOLL_CTL_DEL, 2);
        assert_eq!(EPOLL_CTL_MOD, 3);
        assert_eq!(EPOLLIN, 0x0001);
        assert_eq!(EPOLLOUT, 0x0004);
        assert_eq!(EPOLLERR, 0x0008);
        assert_eq!(EPOLLHUP, 0x0010);
        assert_eq!(EPOLLRDHUP, 0x2000);
        assert_eq!(EPOLLONESHOT, 1 << 30);
        assert_eq!(EPOLLET, 1 << 31);
        assert_eq!(EPOLL_EVENT_SIZE, 12);

        let ev = EpollEvent::new(EPOLLIN | EPOLLET, 0x1122_3344_5566_7788);
        let bytes = ev.to_le_bytes();
        assert_eq!(bytes.len(), 12);
        assert_eq!(EpollEvent::from_le_bytes(bytes), ev);

        let mut fds = FDTable::new(16);
        let mut epolls = EpollTable::new();
        assert_eq!(epolls.epoll_create1(&mut fds, 0x1), Err(Errno::EINVAL));
        assert!(fds.is_empty());
        assert!(epolls.is_empty());

        let epfd = epolls.epoll_create1(&mut fds, EPOLL_CLOEXEC).unwrap();
        assert_eq!(fds.fcntl(epfd, F_GETFD, 0), Ok(u64::from(FD_CLOEXEC)));
        let epfd2 = epolls.epoll_create1(&mut fds, 0).unwrap();
        assert_eq!(fds.fcntl(epfd2, F_GETFD, 0), Ok(0));
        assert_eq!(epolls.len(), 2);
    }

    #[test]
    fn epoll_ctl_error_codes_and_self_monitoring() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut efds = EventFdTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let epfd_dup = fds.dup(epfd).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let efd = efds.eventfd2(&mut fds, 0, EFD_NONBLOCK).unwrap();
        let mut out = [EpollEvent::default(); 4];
        let ev = EpollEvent::new(EPOLLIN, 1);

        // Non-epoll epfd -> EINVAL; closed epfd -> EBADF.
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(
                epolls.epoll_ctl(&fds, rfd, EPOLL_CTL_ADD, efd, Some(ev), &mut src),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                epolls.epoll_ctl(&fds, 99, EPOLL_CTL_ADD, rfd, Some(ev), &mut src),
                Err(Errno::EBADF)
            );
            // Closed target fd -> EBADF.
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, 99, Some(ev), &mut src),
                Err(Errno::EBADF)
            );
            // Unknown op -> EINVAL.
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, 99, rfd, Some(ev), &mut src),
                Err(Errno::EINVAL)
            );
            // Self-monitoring (direct and via dup alias) -> EINVAL.
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, epfd, Some(ev), &mut src),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, epfd_dup, Some(ev), &mut src),
                Err(Errno::EINVAL)
            );
            // Missing event on ADD/MOD -> EFAULT.
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, rfd, None, &mut src),
                Err(Errno::EFAULT)
            );
            // MOD / DEL before ADD -> ENOENT.
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_MOD, rfd, Some(ev), &mut src),
                Err(Errno::ENOENT)
            );
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_DEL, rfd, None, &mut src),
                Err(Errno::ENOENT)
            );
            // ADD succeeds; duplicate ADD -> EEXIST.
            epolls
                .epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, rfd, Some(ev), &mut src)
                .unwrap();
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, rfd, Some(ev), &mut src),
                Err(Errno::EEXIST)
            );
            // Invalid maxevents / undersized buffer -> EINVAL.
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, epfd, &mut out, 0, 0, None, &mut src
                ),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, epfd, &mut out, -1, 0, None, &mut src
                ),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame,
                    &fds,
                    &mut sched,
                    epfd,
                    &mut out[..1],
                    2,
                    0,
                    None,
                    &mut src
                ),
                Err(Errno::EINVAL)
            );
            // Non-epoll epfd in epoll_pwait -> EINVAL; closed -> EBADF.
            assert_eq!(
                epolls
                    .epoll_pwait(&mut frame, &fds, &mut sched, wfd, &mut out, 4, 0, None, &mut src),
                Err(Errno::EINVAL)
            );
            assert_eq!(
                epolls
                    .epoll_pwait(&mut frame, &fds, &mut sched, 99, &mut out, 4, 0, None, &mut src),
                Err(Errno::EBADF)
            );
            // Unsupported fd (stdin/custom) -> EPERM.
            let _ = efd;
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_DEL, rfd, None, &mut src),
                Ok(())
            );
            assert_eq!(
                epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_DEL, rfd, None, &mut src),
                Err(Errno::ENOENT)
            );
        }
        let custom = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(1)), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let mut src = (&mut pipes, &mut efds);
        assert_eq!(
            epolls.epoll_ctl(&fds, epfd, EPOLL_CTL_ADD, custom, Some(ev), &mut src),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn epoll_level_triggered_vs_edge_triggered_pipe_and_eventfd() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut efds = EventFdTable::new();
        let mut epolls = EpollTable::new();

        let ep_lt = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_et = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let efd = efds.eventfd2(&mut fds, 0, EFD_NONBLOCK).unwrap();

        {
            let mut src = (&mut pipes, &mut efds);
            epolls
                .epoll_ctl(
                    &fds,
                    ep_lt,
                    EPOLL_CTL_ADD,
                    rfd,
                    Some(EpollEvent::new(EPOLLIN, 10)),
                    &mut src,
                )
                .unwrap();
            epolls
                .epoll_ctl(
                    &fds,
                    ep_lt,
                    EPOLL_CTL_ADD,
                    efd,
                    Some(EpollEvent::new(EPOLLIN, 20)),
                    &mut src,
                )
                .unwrap();
            epolls
                .epoll_ctl(
                    &fds,
                    ep_et,
                    EPOLL_CTL_ADD,
                    rfd,
                    Some(EpollEvent::new(EPOLLIN | EPOLLET, 30)),
                    &mut src,
                )
                .unwrap();
        }

        // Write via ReadinessHook into EpollTable.
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"hello", &mut sched, &mut epolls)
            .unwrap();
        efds.write_fd_and_wake_with_hook(&fds, efd, &3u64.to_le_bytes(), &mut sched, &mut epolls)
            .unwrap();
        epolls.flush_wakeups(&mut sched);

        let mut out = [EpollEvent::default(); 4];
        // LT reports both and keeps reporting while data remains unread.
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_lt, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(2))
            );
            assert_eq!(out[0].data, 10);
            assert_ne!(out[0].events & EPOLLIN, 0);
            assert_eq!(out[1].data, 20);
            assert_ne!(out[1].events & EPOLLIN, 0);

            // Second poll still reports both (level-triggered).
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_lt, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(2))
            );

            // ET reports once, then goes silent even with unread data still in the pipe.
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_et, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(1))
            );
            assert_eq!(out[0].data, 30);
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_et, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(0))
            );
        }

        // Partial read leaves 3 bytes; ET must stay silent until a new write edge fires.
        let mut buf = [0u8; 2];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(2));
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_et, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(0))
            );
            // LT still reports rfd (data remains) and efd.
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_lt, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(2))
            );
        }

        // New write triggers a fresh ET edge.
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"!", &mut sched, &mut epolls)
            .unwrap();
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_et, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(1))
            );
            assert_eq!(out[0].data, 30);
        }

        // Draining both removes LT readiness cleanly.
        let mut rest = [0u8; 16];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut rest), Ok(4));
        assert_eq!(efds.read_fd(&fds, efd, &mut rest), Ok(8));
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(
                epolls.epoll_pwait(
                    &mut frame, &fds, &mut sched, ep_lt, &mut out, 4, 0, None, &mut src
                ),
                Ok(EpollWaitOutcome::Ready(0))
            );
        }
    }

    #[test]
    fn epoll_oneshot_disarms_and_rearms_via_mod() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                rfd,
                Some(EpollEvent::new(EPOLLIN | EPOLLONESHOT, 42)),
                &mut pipes,
            )
            .unwrap();

        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"ab", &mut sched, &mut epolls)
            .unwrap();
        let mut out = [EpollEvent::default(); 2];
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0].data, 42);

        // Even with unread data and new writes, EPOLLONESHOT stays disarmed.
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"cd", &mut sched, &mut epolls)
            .unwrap();
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );

        // Re-arm via EPOLL_CTL_MOD -> immediately sees ready data and disarms again.
        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_MOD,
                rfd,
                Some(EpollEvent::new(EPOLLIN | EPOLLONESHOT, 99)),
                &mut pipes,
            )
            .unwrap();
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0].data, 99);
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
    }

    #[test]
    fn epoll_reports_hup_and_err_on_pipe_close() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let ep_r = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_w = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [r1, w1] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let [r2, w2] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        // Watch r1 with EPOLLIN only; closing w1 must still deliver EPOLLHUP.
        epolls
            .epoll_ctl(
                &fds,
                ep_r,
                EPOLL_CTL_ADD,
                r1,
                Some(EpollEvent::new(EPOLLIN, 1)),
                &mut pipes,
            )
            .unwrap();
        pipes
            .close_fd_with_hook(&mut fds, w1, &mut sched, &mut epolls)
            .unwrap();

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, ep_r, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_ne!(out[0].events & EPOLLHUP, 0);

        // Watch w2 with events=0 (no EPOLLOUT requested); closing r2 must still deliver EPOLLERR.
        epolls
            .epoll_ctl(
                &fds,
                ep_w,
                EPOLL_CTL_ADD,
                w2,
                Some(EpollEvent::new(0, 2)),
                &mut pipes,
            )
            .unwrap();
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, ep_w, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        pipes
            .close_fd_with_hook(&mut fds, r2, &mut sched, &mut epolls)
            .unwrap();
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, ep_w, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0].events, EPOLLERR);
        assert_eq!(out[0].data, 2);
    }

    #[test]
    fn epoll_pwait_blocking_timeout_infinite_wake_and_sigmask_eintr() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let t1 = spawn_task(&mut sched, 1);
        let t2 = spawn_task(&mut sched, 2);

        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                rfd,
                Some(EpollEvent::new(EPOLLIN, 7)),
                &mut pipes,
            )
            .unwrap();

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(sched.pick_next(&mut frame), Some(t1));

        // Pending unmasked signal interrupts blocking wait with EINTR; masked signal does not.
        let sig_bit = 1u64 << 9;
        assert_eq!(
            epolls.epoll_pwait_with_signals(
                &mut frame, &fds, &mut sched, epfd, &mut out, 2, -1, None, sig_bit, &mut pipes
            ),
            Err(Errno::EINTR)
        );
        assert_eq!(
            epolls.epoll_pwait_with_signals(
                &mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, sig_bit, &mut pipes
            ),
            Ok(EpollWaitOutcome::Ready(0))
        );
        // Masked signal allows bounded timeout blocking.
        assert_eq!(
            epolls.epoll_pwait_with_signals(
                &mut frame,
                &fds,
                &mut sched,
                epfd,
                &mut out,
                2,
                50,
                Some(sig_bit),
                sig_bit,
                &mut pipes
            ),
            Ok(EpollWaitOutcome::BlockedUntil {
                deadline_ns: 50_000_000
            })
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);
        assert_eq!(sched.sleeper_count(), 1);

        // I/O before deadline wakes t1 and cancels its sleep timer.
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"wake", &mut sched, &mut epolls)
            .unwrap();
        let woke = epolls.flush_wakeups(&mut sched);
        assert_eq!(woke.woken_tasks, 1);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.sleeper_count(), 0);

        // Drain pipe, then block indefinitely (timeout_ms = -1) on t2 (ahead of t1 in FIFO order)
        // and wake via apply_notifications (without ReadinessHook).
        let mut buf = [0u8; 8];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(4));
        assert_eq!(sched.pick_next(&mut frame), Some(t2));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, -1, None, &mut pipes),
            Ok(EpollWaitOutcome::Blocked)
        );
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);

        // Wake via apply_notifications (without ReadinessHook).
        let (_n, summary) = pipes
            .write_fd_and_wake(&fds, wfd, b"yo", &mut sched)
            .unwrap();
        let woke2 = epolls.apply_notifications(&summary.notifications, &mut sched);
        assert_eq!(woke2.woken_tasks, 1);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);

        // Drain pipe and verify positive timeout expiration wakes waiter and cleans up wait queue.
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(2));
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        let now = frame.monotonic_ns();
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 25, None, &mut pipes),
            Ok(EpollWaitOutcome::BlockedUntil {
                deadline_ns: now + 25_000_000
            })
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);
        frame.advance_ns(25_000_000);
        assert_eq!(sched.wake_expired(frame.monotonic_ns()), 1);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        // Move t2 out so t1 can re-poll and clean up its waiter entry.
        assert_eq!(sched.pick_next(&mut frame), Some(t2));
        sched.yield_current();
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        assert_eq!(
            epolls.wait_queue_for_fd(&fds, epfd).unwrap().waiter_count(),
            0
        );
    }

    #[test]
    fn epoll_maxevents_truncation_preserves_remaining_items() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [r1, w1] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let [r2, w2] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let [r3, w3] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        for (fd, tok) in [(r1, 1), (r2, 2), (r3, 3)] {
            epolls
                .epoll_ctl(
                    &fds,
                    epfd,
                    EPOLL_CTL_ADD,
                    fd,
                    Some(EpollEvent::new(EPOLLIN | EPOLLET, tok)),
                    &mut pipes,
                )
                .unwrap();
        }
        for w in [w1, w2, w3] {
            pipes
                .write_fd_and_wake_with_hook(&fds, w, b"x", &mut sched, &mut epolls)
                .unwrap();
        }

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(2))
        );
        let first_two: Vec<u64> = out.iter().map(|e| e.data).collect();
        assert_eq!(first_two, vec![1, 2]);

        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0].data, 3);

        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
    }

    #[test]
    fn epoll_close_cleanup_and_dup_shared_queue() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut efds = EventFdTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let rfd_dup = fds.dup(rfd).unwrap();
        let efd = efds.eventfd2(&mut fds, 0, EFD_NONBLOCK).unwrap();

        {
            let mut src = (&mut pipes, &mut efds);
            epolls
                .epoll_ctl(
                    &fds,
                    epfd,
                    EPOLL_CTL_ADD,
                    rfd,
                    Some(EpollEvent::new(EPOLLIN, 1)),
                    &mut src,
                )
                .unwrap();
            epolls
                .epoll_ctl(
                    &fds,
                    epfd,
                    EPOLL_CTL_ADD,
                    rfd_dup,
                    Some(EpollEvent::new(EPOLLIN, 2)),
                    &mut src,
                )
                .unwrap();
            epolls
                .epoll_ctl(
                    &fds,
                    epfd,
                    EPOLL_CTL_ADD,
                    efd,
                    Some(EpollEvent::new(EPOLLIN, 3)),
                    &mut src,
                )
                .unwrap();
        }
        assert_eq!(
            pipes.wait_queue_for_fd(&fds, rfd).unwrap().watcher_count(),
            1
        );
        assert_eq!(
            efds.wait_queue_for_fd(&fds, efd).unwrap().watcher_count(),
            1
        );

        // Deleting rfd must NOT detach the watcher because rfd_dup shares the same WaitQueueId.
        {
            let mut src = (&mut pipes, &mut efds);
            epolls
                .epoll_ctl(&fds, epfd, EPOLL_CTL_DEL, rfd, None, &mut src)
                .unwrap();
        }
        assert_eq!(
            pipes
                .wait_queue_for_fd(&fds, rfd_dup)
                .unwrap()
                .watcher_count(),
            1
        );

        // Closing efd and detaching via detach_closed_ofd removes its interest & watcher cleanly.
        let efd_ofd_id = fds.ofd_id(efd).unwrap();
        assert_eq!(efds.close_fd(&mut fds, efd), Ok(true));
        {
            let mut src = (&mut pipes, &mut efds);
            assert_eq!(epolls.detach_closed_ofd(efd_ofd_id, &mut src), 1);
        }

        // Closing the epoll fd itself detaches remaining watchers from pipe with no stale wakeup.
        let mut src = (&mut pipes, &mut efds);
        assert_eq!(epolls.close_fd(&mut fds, epfd, &mut src), Ok(true));
        assert!(epolls.is_empty());
        assert_eq!(epolls.watched_queue_count(), 0);
        assert_eq!(
            pipes
                .wait_queue_for_fd(&fds, rfd_dup)
                .unwrap()
                .watcher_count(),
            0
        );

        // Subsequent write on pipe emits zero notifications (no dangling WatcherId).
        let (_n, summary) = pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"clean", &mut sched, &mut epolls)
            .unwrap();
        assert!(summary.notifications.is_empty());
        assert_eq!(epolls.flush_wakeups(&mut sched).woken_tasks, 0);

        // Re-create epoll and verify stale entry auto-detach on epoll_pwait when fd closes without
        // calling detach_closed_ofd.
        let epfd2 = epolls.epoll_create1(&mut fds, 0).unwrap();
        epolls
            .epoll_ctl(
                &fds,
                epfd2,
                EPOLL_CTL_ADD,
                rfd_dup,
                Some(EpollEvent::new(EPOLLIN, 9)),
                &mut pipes,
            )
            .unwrap();
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"hi", &mut sched, &mut epolls)
            .unwrap();
        // Closing rfd_dup while rfd still shares the OFD must keep delivering events under data=9.
        assert!(fds.close(rfd_dup).unwrap().is_none());
        let mut out = [EpollEvent::default(); 2];
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd2, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0].data, 9);
        assert_ne!(out[0].events & EPOLLIN, 0);

        // Closing the last descriptor (rfd) drops the OFD and auto-detaches on the next epoll_pwait.
        assert!(fds.close(rfd).unwrap().is_some());
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd2, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        assert_eq!(epolls.watched_queue_count(), 0);
    }

    #[test]
    fn epoll_nested_depth_limit_cycle_rejection_and_propagation() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(32);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let ep1 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep2 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep3 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep4 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep5 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep6 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        // Build chain ep1 -> ep2 -> ep3 -> ep4 -> ep5 (4 nesting edges = MAX_EPOLL_NESTING_DEPTH).
        for (parent, child, tok) in [(ep1, ep2, 1), (ep2, ep3, 2), (ep3, ep4, 3), (ep4, ep5, 4)] {
            epolls
                .epoll_ctl(
                    &fds,
                    parent,
                    EPOLL_CTL_ADD,
                    child,
                    Some(EpollEvent::new(EPOLLIN, tok)),
                    &mut pipes,
                )
                .unwrap();
        }
        // Adding ep5 -> ep6 exceeds MAX_EPOLL_NESTING_DEPTH -> EINVAL.
        assert_eq!(
            epolls.epoll_ctl(
                &fds,
                ep5,
                EPOLL_CTL_ADD,
                ep6,
                Some(EpollEvent::new(EPOLLIN, 5)),
                &mut pipes,
            ),
            Err(Errno::EINVAL)
        );
        // Adding ep5 -> ep1 forms a cycle -> EINVAL.
        assert_eq!(
            epolls.epoll_ctl(
                &fds,
                ep5,
                EPOLL_CTL_ADD,
                ep1,
                Some(EpollEvent::new(EPOLLIN, 6)),
                &mut pipes,
            ),
            Err(Errno::EINVAL)
        );

        // Attach pipe to leaf ep5 and verify readiness propagates all the way to root ep1.
        epolls
            .epoll_ctl(
                &fds,
                ep5,
                EPOLL_CTL_ADD,
                rfd,
                Some(EpollEvent::new(EPOLLIN, 55)),
                &mut pipes,
            )
            .unwrap();
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"deep", &mut sched, &mut epolls)
            .unwrap();

        let mut out = [EpollEvent::default(); 2];
        assert_eq!(
            epolls.epoll_pwait(&mut frame, &fds, &mut sched, ep1, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 1));
    }

    #[test]
    fn epoll_dup_survives_closing_registered_fd_and_detaches_on_last_close() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let OfdKind::Epoll(ep_id) = fds.get(epfd).unwrap().kind else {
            panic!("expected epoll OFD");
        };
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let orig_ofd = fds.ofd_id(rfd).unwrap();

        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                rfd,
                Some(EpollEvent::new(EPOLLIN, 0x1234)),
                &mut pipes,
            )
            .unwrap();

        // Duplicate rfd and close the originally registered numeric descriptor slot.
        let rfd_dup = fds.dup(rfd).unwrap();
        assert!(fds.close(rfd).unwrap().is_none());

        // Readiness must still fire under the originally registered data token (0x1234).
        pipes
            .write_fd_and_wake_with_hook(&fds, wfd, b"alive", &mut sched, &mut epolls)
            .unwrap();
        let mut out = [EpollEvent::default(); 4];
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 4, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 0x1234));

        // Reuse the exact numeric fd slot with a brand-new pipe and register it too.
        let [r_reused, w_reused] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        assert_eq!(r_reused, rfd);
        let reused_ofd = fds.ofd_id(r_reused).unwrap();
        assert_ne!(reused_ofd, orig_ofd);

        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                r_reused,
                Some(EpollEvent::new(EPOLLIN, 0x5678)),
                &mut pipes,
            )
            .unwrap();
        pipes
            .write_fd_and_wake_with_hook(&fds, w_reused, b"new", &mut sched, &mut epolls)
            .unwrap();

        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 4, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(2))
        );
        let seen: Vec<u64> = out[..2].iter().map(|e| e.data).collect();
        assert_eq!(seen, vec![0x1234, 0x5678]);

        // Closing the last duplicate (rfd_dup) detaches only the original OFD interest.
        assert!(fds.close(rfd_dup).unwrap().is_some());
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 4, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 0x5678));
        assert!(epolls
            .get(ep_id)
            .unwrap()
            .entry_for_ofd(rfd, orig_ofd)
            .is_none());
        assert!(epolls
            .get(ep_id)
            .unwrap()
            .entry_for_ofd(r_reused, reused_ofd)
            .is_some());

        // Closing the reused pipe detaches its watcher as well.
        assert!(fds.close(r_reused).unwrap().is_some());
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 4, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(0))
        );
        assert_eq!(epolls.watched_queue_count(), 0);
    }

    #[test]
    fn epoll_ctl_add_and_mod_ready_fd_wakes_blocked_waiter() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let t1 = spawn_task(&mut sched, 1);

        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        let epfd = epolls.epoll_create1(&mut fds, 0).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let mut out = [EpollEvent::default(); 2];

        // Make pipe readable before registering it on epfd.
        pipes.write_fd(&fds, wfd, b"ready").unwrap();

        // Block t1 on empty epfd.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, -1, None, &mut pipes),
            Ok(EpollWaitOutcome::Blocked)
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);

        // ADD of already-ready fd must queue a self-wakeup for epfd on flush_wakeups.
        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_ADD,
                rfd,
                Some(EpollEvent::new(EPOLLIN | EPOLLONESHOT, 11)),
                &mut pipes,
            )
            .unwrap();
        let woke_add = epolls.flush_wakeups(&mut sched);
        assert_eq!(woke_add.woken_tasks, 1);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);

        // Drain the one-shot event (disarming rfd) and block t1 again.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, 0, None, &mut pipes),
            Ok(EpollWaitOutcome::Ready(1))
        );
        assert_eq!(out[0], EpollEvent::new(EPOLLIN, 11));
        assert_eq!(
            epolls
                .epoll_pwait(&mut frame, &fds, &mut sched, epfd, &mut out, 2, -1, None, &mut pipes),
            Ok(EpollWaitOutcome::Blocked)
        );
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Blocked);

        // MOD re-arming the still-ready fd must also wake t1 via flush_wakeups.
        epolls
            .epoll_ctl(
                &fds,
                epfd,
                EPOLL_CTL_MOD,
                rfd,
                Some(EpollEvent::new(EPOLLIN | EPOLLONESHOT, 22)),
                &mut pipes,
            )
            .unwrap();
        let woke_mod = epolls.flush_wakeups(&mut sched);
        assert_eq!(woke_mod.woken_tasks, 1);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
    }

    #[test]
    fn epoll_diamond_dag_enforces_max_nesting_depth() {
        let mut fds = FDTable::new(32);
        let mut pipes = PipeTable::new();
        let mut epolls = EpollTable::new();

        // Build a diamond DAG ending at `ep_d` with both a shortcut (length 1: a -> d)
        // and a longer path (length 3: a -> b -> c -> d).
        let ep_a = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_b = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_c = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_d = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_e = epolls.epoll_create1(&mut fds, 0).unwrap();
        let ep_f = epolls.epoll_create1(&mut fds, 0).unwrap();

        for (parent, child, tok) in [
            (ep_a, ep_d, 1),
            (ep_a, ep_b, 2),
            (ep_b, ep_c, 3),
            (ep_c, ep_d, 4),
        ] {
            epolls
                .epoll_ctl(
                    &fds,
                    parent,
                    EPOLL_CTL_ADD,
                    child,
                    Some(EpollEvent::new(EPOLLIN, tok)),
                    &mut pipes,
                )
                .unwrap();
        }
        // Adding ep_d -> ep_e yields max depth 4 (a -> b -> c -> d -> e), which is allowed.
        epolls
            .epoll_ctl(
                &fds,
                ep_d,
                EPOLL_CTL_ADD,
                ep_e,
                Some(EpollEvent::new(EPOLLIN, 5)),
                &mut pipes,
            )
            .unwrap();
        // Adding ep_e -> ep_f yields max depth 5 (> MAX_EPOLL_NESTING_DEPTH) and must fail.
        assert_eq!(
            epolls.epoll_ctl(
                &fds,
                ep_e,
                EPOLL_CTL_ADD,
                ep_f,
                Some(EpollEvent::new(EPOLLIN, 6)),
                &mut pipes,
            ),
            Err(Errno::EINVAL)
        );

        // Also verify descendant_depth finds the longest path in a diamond rooted at `child`.
        let r0 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let r1 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let r2 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let r3 = epolls.epoll_create1(&mut fds, 0).unwrap();
        let top = epolls.epoll_create1(&mut fds, 0).unwrap();
        let super_top = epolls.epoll_create1(&mut fds, 0).unwrap();

        for (parent, child, tok) in [
            (r0, r3, 1), // shortcut (depth 1)
            (r0, r1, 2),
            (r1, r2, 3),
            (r2, r3, 4), // longer path (depth 3)
        ] {
            epolls
                .epoll_ctl(
                    &fds,
                    parent,
                    EPOLL_CTL_ADD,
                    child,
                    Some(EpollEvent::new(EPOLLIN, tok)),
                    &mut pipes,
                )
                .unwrap();
        }
        // top -> r0 gives max depth 4 (allowed); super_top -> top would give depth 5 (EINVAL).
        epolls
            .epoll_ctl(
                &fds,
                top,
                EPOLL_CTL_ADD,
                r0,
                Some(EpollEvent::new(EPOLLIN, 5)),
                &mut pipes,
            )
            .unwrap();
        assert_eq!(
            epolls.epoll_ctl(
                &fds,
                super_top,
                EPOLL_CTL_ADD,
                top,
                Some(EpollEvent::new(EPOLLIN, 6)),
                &mut pipes,
            ),
            Err(Errno::EINVAL)
        );
    }

    /// Two `epoll` instances watch the same file through two descriptors, and another file.
    #[test]
    fn closing_a_watched_file_removes_only_its_entries() {
        let mut fds = FDTable::new(1024);
        let mut epolls = EpollTable::new();
        let mut eventfds = EventFdTable::new();
        let fd = eventfds.eventfd2(&mut fds, 0, 0).unwrap();
        let other = eventfds.eventfd2(&mut fds, 0, 0).unwrap();
        let dup = fds.dup(fd).unwrap();
        let eps = [(); 2].map(|()| epolls.epoll_create1(&mut fds, 0).unwrap());
        for ep in eps {
            for fd in [fd, dup, other] {
                let event = Some(EpollEvent::new(EPOLLIN, fd as u64));
                let added = epolls.epoll_ctl(&fds, ep, EPOLL_CTL_ADD, fd, event, &mut eventfds);
                assert_eq!(added, Ok(()));
            }
        }
        let ofd_id = fds.ofd_id(fd).unwrap();
        assert_eq!(epolls.detach_closed_fd(dup, ofd_id, &mut eventfds), 2);
        assert_eq!(epolls.detach_closed_fd(dup, ofd_id, &mut eventfds), 0);
        assert_eq!(epolls.detach_closed_ofd(ofd_id, &mut eventfds), 2);
        for ep in eps {
            let inst = epolls.get(epolls.lookup_fd(&fds, ep).unwrap()).unwrap();
            assert_eq!(inst.entries().map(|e| e.fd).collect::<Vec<_>>(), [other]);
        }
    }

    /// The kernel may have no memory left when a file becomes ready.
    #[test]
    fn events_need_no_memory_in_the_ready_list() {
        let mut fds = FDTable::new(1024);
        let mut epolls = EpollTable::new();
        let mut eventfds = EventFdTable::new();
        let ep = epolls.epoll_create1(&mut fds, 0).unwrap();
        for count in 1..=100 {
            // Every second one is ready at once.
            let fd = eventfds.eventfd2(&mut fds, count % 2, 0).unwrap();
            let event = Some(EpollEvent::new(EPOLLIN, 0));
            epolls
                .epoll_ctl(&fds, ep, EPOLL_CTL_ADD, fd, event, &mut eventfds)
                .unwrap();
            let inst = epolls.get(epolls.lookup_fd(&fds, ep).unwrap()).unwrap();
            assert_eq!(inst.ready_count(), count.div_ceil(2) as usize);
            assert!(inst.ready_list.capacity() >= inst.interest_count());
        }
    }

    #[test]
    fn number_of_instances_is_limited() {
        let mut epolls = EpollTable::new();
        let mut fds = FDTable::new(2048);
        let mut last = 0;
        for _ in 0..MAX_EPOLL_INSTANCES {
            last = epolls.epoll_create1(&mut fds, 0).unwrap();
        }
        assert_eq!(epolls.epoll_create1(&mut fds, 0), Err(Errno::EMFILE));
        let mut eventfds = EventFdTable::new();
        epolls.close_fd(&mut fds, last, &mut eventfds).unwrap();
        assert!(epolls.epoll_create1(&mut fds, 0).is_ok());
    }
}
