//! Shared wait queues, Linux `poll`/`epoll` readiness bitmasks, and readiness notification hooks.
//!
//! Designed for sequential execution, because one vCPU at a time runs the kernel (no
//! `Rc`/`RefCell`/`unsafe`), so `LX13` (`pipe2`, `eventfd2`), `LX14` (`epoll`), and `LX15`
//! (sockets) can share readiness notifications through integer [`WaitQueueId`] and [`WatcherId`]
//! handles.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use crate::errno::Errno;
use crate::fd_table::ObjectId;
use crate::scheduler::Scheduler;
use crate::task::TaskId;

/// Linux `POLLIN` / `EPOLLIN`: data available to read.
pub const POLLIN: u32 = 0x0001;
/// Linux `POLLPRI` / `EPOLLPRI`: urgent / out-of-band data available.
pub const POLLPRI: u32 = 0x0002;
/// Linux `POLLOUT` / `EPOLLOUT`: write will not block.
pub const POLLOUT: u32 = 0x0004;
/// Linux `POLLERR` / `EPOLLERR`: error condition (always reported).
pub const POLLERR: u32 = 0x0008;
/// Linux `POLLHUP` / `EPOLLHUP`: hang up / peer closed (always reported).
pub const POLLHUP: u32 = 0x0010;
/// Linux `POLLNVAL`: invalid descriptor request.
pub const POLLNVAL: u32 = 0x0020;
/// Linux `POLLRDNORM` / `EPOLLRDNORM`: normal data may be read.
pub const POLLRDNORM: u32 = 0x0040;
/// Linux `POLLRDBAND` / `EPOLLRDBAND`: priority band data may be read.
pub const POLLRDBAND: u32 = 0x0080;
/// Linux `POLLWRNORM` / `EPOLLWRNORM`: normal data may be written.
pub const POLLWRNORM: u32 = 0x0100;
/// Linux `POLLWRBAND` / `EPOLLWRBAND`: priority band data may be written.
pub const POLLWRBAND: u32 = 0x0200;
/// Linux `POLLRDHUP` / `EPOLLRDHUP`: peer closed writing half of connection.
pub const POLLRDHUP: u32 = 0x2000;

/// Bitmask of Linux `poll` / `epoll` readiness events.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PollEvents(u32);

impl PollEvents {
    /// No events set.
    pub const EMPTY: Self = Self(0);
    /// Data available to read ([`POLLIN`]).
    pub const IN: Self = Self(POLLIN);
    /// Urgent data available ([`POLLPRI`]).
    pub const PRI: Self = Self(POLLPRI);
    /// Writing will not block ([`POLLOUT`]).
    pub const OUT: Self = Self(POLLOUT);
    /// Error condition ([`POLLERR`]).
    pub const ERR: Self = Self(POLLERR);
    /// Hangup / peer closed ([`POLLHUP`]).
    pub const HUP: Self = Self(POLLHUP);
    /// Invalid request / descriptor not open ([`POLLNVAL`]).
    pub const NVAL: Self = Self(POLLNVAL);
    /// Normal data readable ([`POLLRDNORM`]).
    pub const RDNORM: Self = Self(POLLRDNORM);
    /// Priority band data readable ([`POLLRDBAND`]).
    pub const RDBAND: Self = Self(POLLRDBAND);
    /// Normal data writable ([`POLLWRNORM`]).
    pub const WRNORM: Self = Self(POLLWRNORM);
    /// Priority band data writable ([`POLLWRBAND`]).
    pub const WRBAND: Self = Self(POLLWRBAND);
    /// Peer shut down write half ([`POLLRDHUP`]).
    pub const RDHUP: Self = Self(POLLRDHUP);

    /// Combined standard readable readiness (`POLLIN | POLLRDNORM`).
    pub const READABLE: Self = Self(POLLIN | POLLRDNORM);
    /// Combined standard writable readiness (`POLLOUT | POLLWRNORM`).
    pub const WRITABLE: Self = Self(POLLOUT | POLLWRNORM);
    /// Condition bits that always wake waiters/watchers regardless of interest mask.
    pub const ALWAYS_REPORTED: Self = Self(POLLERR | POLLHUP);

    /// All readiness bits defined in this module.
    pub const ALL_VALID: Self = Self(
        POLLIN
            | POLLPRI
            | POLLOUT
            | POLLERR
            | POLLHUP
            | POLLNVAL
            | POLLRDNORM
            | POLLRDBAND
            | POLLWRNORM
            | POLLWRBAND
            | POLLRDHUP,
    );

    /// Constructs [`PollEvents`] if no bits outside [`Self::ALL_VALID`] are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_VALID.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs [`PollEvents`], masking off any bits outside [`Self::ALL_VALID`].
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_VALID.0)
    }

    /// Returns the raw `u32` bit representation.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` and `other` share at least one set bit.
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Sets all bits present in `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears all bits present in `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Returns `true` if an interest mask `self` should be woken/notified for `ready`.
    ///
    /// Matches POSIX/Linux `poll`/`epoll`: `POLLERR` and `POLLHUP` always match, and an empty
    /// interest mask acts as a wildcard matching any non-empty readiness mask.
    pub const fn matches(self, ready: Self) -> bool {
        if ready.is_empty() {
            return false;
        }
        self.is_empty() || self.intersects(ready) || ready.intersects(Self::ALWAYS_REPORTED)
    }
}

impl BitOr for PollEvents {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for PollEvents {
    fn bitor_assign(&mut self, rhs: Self) {
        self.insert(rhs);
    }
}

impl BitAnd for PollEvents {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for PollEvents {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Subsystem namespace for a [`WaitQueueId`] so independent tables never collide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WaitQueueKind {
    /// Anonymous pipe read/write wait queue (`LX13`).
    Pipe,
    /// `eventfd` wait queue (`LX13`).
    EventFd,
    /// `timerfd` wait queue (`LX31c`).
    TimerFd,
    /// `inotify` wait queue.
    Inotify,
    /// Pseudo-terminal wait queue.
    Pty,
    /// `AF_UNIX` socket wait queue.
    Unix,
    /// Socket wait queue (`LX15`).
    Socket,
    /// `epoll` instance wait queue (`LX14`).
    Epoll,
    /// Custom or externally assigned wait queue.
    Custom,
}

impl fmt::Display for WaitQueueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pipe => f.write_str("pipe"),
            Self::EventFd => f.write_str("eventfd"),
            Self::TimerFd => f.write_str("timerfd"),
            Self::Inotify => f.write_str("inotify"),
            Self::Pty => f.write_str("pty"),
            Self::Unix => f.write_str("unix"),
            Self::Socket => f.write_str("socket"),
            Self::Epoll => f.write_str("epoll"),
            Self::Custom => f.write_str("custom"),
        }
    }
}

/// Identifier for a shared [`WaitQueue`] attached to an I/O object (pipe, eventfd, socket, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WaitQueueId {
    kind: WaitQueueKind,
    raw: u64,
}

impl WaitQueueId {
    /// Wraps a raw `u64` queue identifier in the [`WaitQueueKind::Custom`] namespace.
    pub const fn new(raw: u64) -> Self {
        Self {
            kind: WaitQueueKind::Custom,
            raw,
        }
    }

    /// Wraps a raw `u64` queue identifier in an explicit [`WaitQueueKind`] namespace.
    pub const fn with_kind(kind: WaitQueueKind, raw: u64) -> Self {
        Self { kind, raw }
    }

    /// Returns the subsystem namespace of this identifier.
    pub const fn kind(self) -> WaitQueueKind {
        self.kind
    }

    /// Returns the underlying `u64` counter value within its namespace.
    pub const fn get(self) -> u64 {
        self.raw
    }
}

impl fmt::Display for WaitQueueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.raw)
    }
}

/// Identifier for an external readiness watcher (such as an `LX14` `epoll` instance) registered
/// on a [`WaitQueue`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatcherId(u64);

impl WatcherId {
    /// Wraps a raw `u64` watcher identifier.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WatcherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic allocator for [`ObjectId`] values shared across descriptor subsystems
/// (`PipeTable`, `EventFdTable`, `EpollTable`, sockets) inside one [`crate::fd_table::FDTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectIdAlloc {
    next: Option<u64>,
}

impl Default for ObjectIdAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectIdAlloc {
    /// Creates an allocator starting at `ObjectId(1)`.
    pub const fn new() -> Self {
        Self { next: Some(1) }
    }

    /// Creates an allocator starting at `start`.
    pub const fn starting_at(start: u64) -> Self {
        Self { next: Some(start) }
    }

    /// Allocates the next unique [`ObjectId`], returning [`Errno::ENOMEM`] on `u64` exhaustion.
    pub fn next_id(&mut self) -> Result<ObjectId, Errno> {
        let id = self.next.ok_or(Errno::ENOMEM)?;
        self.next = id.checked_add(1);
        Ok(ObjectId::new(id))
    }
}

/// Monotonic allocator for [`WaitQueueId`] values tagged with a [`WaitQueueKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitQueueIdAlloc {
    kind: WaitQueueKind,
    next: Option<u64>,
}

impl Default for WaitQueueIdAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitQueueIdAlloc {
    /// Creates an allocator starting at `WaitQueueId::with_kind(WaitQueueKind::Custom, 1)`.
    pub const fn new() -> Self {
        Self::for_kind(WaitQueueKind::Custom)
    }

    /// Creates an allocator for a specific [`WaitQueueKind`] starting at `1`.
    pub const fn for_kind(kind: WaitQueueKind) -> Self {
        Self {
            kind,
            next: Some(1),
        }
    }

    /// Creates an allocator in the [`WaitQueueKind::Custom`] namespace starting at `start`.
    pub const fn starting_at(start: u64) -> Self {
        Self::for_kind_starting_at(WaitQueueKind::Custom, start)
    }

    /// Creates an allocator for `kind` starting at `start`.
    pub const fn for_kind_starting_at(kind: WaitQueueKind, start: u64) -> Self {
        Self {
            kind,
            next: Some(start),
        }
    }

    /// Returns the [`WaitQueueKind`] assigned to allocated IDs.
    pub const fn kind(&self) -> WaitQueueKind {
        self.kind
    }

    /// Allocates the next unique [`WaitQueueId`], returning [`Errno::ENOMEM`] on `u64` exhaustion.
    pub fn next_id(&mut self) -> Result<WaitQueueId, Errno> {
        let id = self.next.ok_or(Errno::ENOMEM)?;
        self.next = id.checked_add(1);
        Ok(WaitQueueId::with_kind(self.kind, id))
    }
}

/// Shared allocator bundle issuing globally unique [`ObjectId`] and [`WaitQueueId`] values
/// across multiple tables (including multiple instances of the same subsystem) sharing one
/// `FDTable` or `epoll` registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcIdAlloc {
    object_ids: ObjectIdAlloc,
    queue_next: Option<u64>,
}

impl Default for IpcIdAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcIdAlloc {
    /// Creates a shared allocator starting both object and wait-queue counters at `1`.
    pub const fn new() -> Self {
        Self {
            object_ids: ObjectIdAlloc::new(),
            queue_next: Some(1),
        }
    }

    /// Creates a shared allocator with explicit starting object and wait-queue counters.
    pub const fn starting_at(object_start: u64, queue_start: u64) -> Self {
        Self {
            object_ids: ObjectIdAlloc::starting_at(object_start),
            queue_next: Some(queue_start),
        }
    }

    /// Allocates the next unique [`ObjectId`], returning [`Errno::ENOMEM`] on `u64` exhaustion.
    pub fn next_object_id(&mut self) -> Result<ObjectId, Errno> {
        self.object_ids.next_id()
    }

    /// Allocates the next unique [`WaitQueueId`] tagged with `kind`, returning [`Errno::ENOMEM`]
    /// on `u64` exhaustion.
    pub fn next_queue_id(&mut self, kind: WaitQueueKind) -> Result<WaitQueueId, Errno> {
        let raw = self.queue_next.ok_or(Errno::ENOMEM)?;
        self.queue_next = raw.checked_add(1);
        Ok(WaitQueueId::with_kind(kind, raw))
    }
}

/// Outcome of a blocking-capable read or write operation integrated with [`Scheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IoResult {
    /// Operation completed immediately, transferring `usize` bytes (`0` indicates EOF for pipe read).
    Completed(usize),
    /// Operation would block and the currently executing task was blocked on the wait queue.
    Blocked,
}

/// A task currently blocked on a [`WaitQueue`] waiting for a mask of [`PollEvents`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Waiter {
    /// Blocked task identifier.
    pub tid: TaskId,
    /// Events of interest (empty matches any non-empty event mask; `ERR`/`HUP` always match).
    pub interest: PollEvents,
}

/// An external readiness watcher (such as an `LX14` `epoll` instance) attached to a [`WaitQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReadyWatcher {
    /// Watcher identifier chosen by the subscriber (`epoll` instance ID, etc.).
    pub id: WatcherId,
    /// Events of interest (`ERR`/`HUP` always match).
    pub interest: PollEvents,
}

/// Readiness notification emitted for a matching attached [`ReadyWatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReadyNotification {
    /// Wait queue whose readiness state changed.
    pub queue_id: WaitQueueId,
    /// Attached watcher whose interest matched `events`.
    pub watcher_id: WatcherId,
    /// Active readiness bitmask reported by the queue owner.
    pub events: PollEvents,
}

/// Summary returned by [`WaitQueue::notify`] and I/O helpers that wake waiters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeSummary {
    /// Number of blocked tasks successfully transitioned back to [`crate::task::TaskState::Runnable`].
    pub woken_tasks: usize,
    /// Notifications for attached [`ReadyWatcher`]s matching the emitted readiness mask.
    pub notifications: Vec<ReadyNotification>,
}

impl WakeSummary {
    /// Empty summary with zero woken tasks and no watcher notifications.
    pub const fn empty() -> Self {
        Self {
            woken_tasks: 0,
            notifications: Vec::new(),
        }
    }

    /// Merges another [`WakeSummary`] into `self`.
    pub fn extend(&mut self, other: Self) {
        self.woken_tasks += other.woken_tasks;
        self.notifications.extend(other.notifications);
    }
}

/// Optional synchronous callback hook invoked when a [`WaitQueue`] reports readiness.
///
/// Allows `LX14` `epoll` or test harnesses to receive direct push notifications alongside the
/// returned [`WakeSummary`].
pub trait ReadinessHook {
    /// Called with the emitting `queue_id` and non-empty current readiness mask `events`.
    fn on_ready(&mut self, queue_id: WaitQueueId, events: PollEvents);
}

/// No-op [`ReadinessHook`] implementation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopReadinessHook;

impl ReadinessHook for NoopReadinessHook {
    fn on_ready(&mut self, _queue_id: WaitQueueId, _events: PollEvents) {}
}

/// Sequential wait queue tracking blocked [`TaskId`] waiters and attached [`ReadyWatcher`]s.
///
/// Waiters are deduplicated by [`TaskId`] and popped in FIFO order when matching events fire.
/// Watchers remain attached until explicitly detached via [`Self::detach_watcher`].
#[derive(Clone, Debug)]
pub struct WaitQueue {
    id: WaitQueueId,
    waiters: VecDeque<Waiter>,
    watchers: Vec<ReadyWatcher>,
    last_events: PollEvents,
}

impl WaitQueue {
    /// Creates an empty [`WaitQueue`] with the given [`WaitQueueId`].
    pub const fn new(id: WaitQueueId) -> Self {
        Self {
            id,
            waiters: VecDeque::new(),
            watchers: Vec::new(),
            last_events: PollEvents::EMPTY,
        }
    }

    /// Returns this queue's [`WaitQueueId`].
    pub const fn id(&self) -> WaitQueueId {
        self.id
    }

    /// Returns the number of currently queued task waiters.
    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    /// Returns the number of currently attached readiness watchers.
    pub fn watcher_count(&self) -> usize {
        self.watchers.len()
    }

    /// Returns the most recent readiness mask passed to [`Self::notify`].
    pub const fn last_events(&self) -> PollEvents {
        self.last_events
    }

    /// Returns `true` if `tid` is currently waiting on this queue.
    pub fn is_waiting(&self, tid: TaskId) -> bool {
        self.waiters.iter().any(|w| w.tid == tid)
    }

    /// Returns `true` if `watcher_id` is currently attached to this queue.
    pub fn has_watcher(&self, watcher_id: WatcherId) -> bool {
        self.watchers.iter().any(|w| w.id == watcher_id)
    }

    /// Iterates over queued waiters in FIFO order.
    pub fn waiters(&self) -> impl Iterator<Item = &Waiter> {
        self.waiters.iter()
    }

    /// Iterates over attached readiness watchers.
    pub fn watchers(&self) -> impl Iterator<Item = &ReadyWatcher> {
        self.watchers.iter()
    }

    /// Enqueues `tid` with `interest`, or updates its interest mask if already waiting.
    pub fn add_waiter(&mut self, tid: TaskId, interest: PollEvents) {
        if let Some(existing) = self.waiters.iter_mut().find(|w| w.tid == tid) {
            existing.interest = interest;
            return;
        }
        self.waiters.push_back(Waiter { tid, interest });
    }

    /// Removes `tid` from this queue, returning `true` if it was present.
    pub fn remove_waiter(&mut self, tid: TaskId) -> bool {
        if let Some(pos) = self.waiters.iter().position(|w| w.tid == tid) {
            self.waiters.remove(pos);
            true
        } else {
            false
        }
    }

    /// Blocks `scheduler`'s currently running task and registers it on this wait queue.
    ///
    /// Returns [`Errno::ESRCH`] if no task is currently executing in `scheduler`.
    pub fn wait_current(
        &mut self,
        scheduler: &mut Scheduler,
        interest: PollEvents,
    ) -> Result<TaskId, Errno> {
        let tid = scheduler.block_current().ok_or(Errno::ESRCH)?;
        self.add_waiter(tid, interest);
        Ok(tid)
    }

    /// Attaches `watcher_id` with `interest`, or updates its interest mask if already attached.
    pub fn attach_watcher(&mut self, watcher_id: WatcherId, interest: PollEvents) {
        if let Some(existing) = self.watchers.iter_mut().find(|w| w.id == watcher_id) {
            existing.interest = interest;
            return;
        }
        self.watchers.push(ReadyWatcher {
            id: watcher_id,
            interest,
        });
    }

    /// Detaches `watcher_id` from this queue, returning `true` if it was present.
    pub fn detach_watcher(&mut self, watcher_id: WatcherId) -> bool {
        if let Some(pos) = self.watchers.iter().position(|w| w.id == watcher_id) {
            self.watchers.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Removes and returns all queued [`TaskId`]s whose interest matches `events`, in FIFO order.
    pub fn take_matching_waiters(&mut self, events: PollEvents) -> Vec<TaskId> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.waiters.len());
        while let Some(waiter) = self.waiters.pop_front() {
            if waiter.interest.matches(events) {
                matched.push(waiter.tid);
            } else {
                remaining.push_back(waiter);
            }
        }
        self.waiters = remaining;
        matched
    }

    /// Collects [`ReadyNotification`]s for all attached watchers matching `events`.
    pub fn matching_watchers(&self, events: PollEvents) -> Vec<ReadyNotification> {
        if events.is_empty() {
            return Vec::new();
        }
        self.watchers
            .iter()
            .filter(|w| w.interest.matches(events))
            .map(|w| ReadyNotification {
                queue_id: self.id,
                watcher_id: w.id,
                events,
            })
            .collect()
    }

    /// Wakes all matching queued waiters in `scheduler`, returning the count transitioned to
    /// [`crate::task::TaskState::Runnable`].
    ///
    /// Tasks that were removed or already entered a terminal state are silently skipped.
    pub fn wake_matching(&mut self, scheduler: &mut Scheduler, events: PollEvents) -> usize {
        let tids = self.take_matching_waiters(events);
        let mut woken = 0usize;
        for tid in tids {
            if scheduler.enqueue(tid).is_ok() {
                woken += 1;
            }
        }
        woken
    }

    /// Wakes every queued waiter unconditionally regardless of interest mask.
    pub fn wake_all(&mut self, scheduler: &mut Scheduler) -> usize {
        let mut woken = 0usize;
        while let Some(waiter) = self.waiters.pop_front() {
            if scheduler.enqueue(waiter.tid).is_ok() {
                woken += 1;
            }
        }
        woken
    }

    /// Records `events`, wakes matching waiters in `scheduler`, and returns matching watcher
    /// notifications.
    pub fn notify(&mut self, scheduler: &mut Scheduler, events: PollEvents) -> WakeSummary {
        self.last_events = events;
        if events.is_empty() {
            return WakeSummary::empty();
        }
        let woken_tasks = self.wake_matching(scheduler, events);
        let notifications = self.matching_watchers(events);
        WakeSummary {
            woken_tasks,
            notifications,
        }
    }

    /// Like [`Self::notify`], also invoking `hook.on_ready(self.id, events)` when `events` is
    /// non-empty.
    pub fn notify_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        scheduler: &mut Scheduler,
        events: PollEvents,
        hook: &mut H,
    ) -> WakeSummary {
        let summary = self.notify(scheduler, events);
        if !events.is_empty() {
            hook.on_ready(self.id, events);
        }
        summary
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
    use crate::task::{Task, TaskState};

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
    fn poll_events_constants_and_matching() {
        assert_eq!(POLLIN, 0x0001);
        assert_eq!(POLLPRI, 0x0002);
        assert_eq!(POLLOUT, 0x0004);
        assert_eq!(POLLERR, 0x0008);
        assert_eq!(POLLHUP, 0x0010);
        assert_eq!(POLLNVAL, 0x0020);
        assert_eq!(POLLRDNORM, 0x0040);
        assert_eq!(POLLRDBAND, 0x0080);
        assert_eq!(POLLWRNORM, 0x0100);
        assert_eq!(POLLWRBAND, 0x0200);
        assert_eq!(POLLRDHUP, 0x2000);

        assert_eq!(PollEvents::from_bits(1 << 31), None);
        assert_eq!(
            PollEvents::from_bits_truncate(POLLIN | (1 << 31)),
            PollEvents::IN
        );

        let mut ev = PollEvents::EMPTY;
        assert!(ev.is_empty());
        ev |= PollEvents::IN;
        assert!(ev.contains(PollEvents::IN));
        assert!(ev.intersects(PollEvents::READABLE));
        ev &= PollEvents::READABLE;
        assert_eq!(ev, PollEvents::IN);
        ev.remove(PollEvents::IN);
        assert!(ev.is_empty());

        assert!(!PollEvents::IN.matches(PollEvents::EMPTY));
        assert!(PollEvents::IN.matches(PollEvents::READABLE));
        assert!(!PollEvents::IN.matches(PollEvents::WRITABLE));
        // ERR and HUP always match regardless of interest mask.
        assert!(PollEvents::IN.matches(PollEvents::HUP));
        assert!(PollEvents::OUT.matches(PollEvents::ERR));
        // Empty interest acts as wildcard.
        assert!(PollEvents::EMPTY.matches(PollEvents::OUT));
    }

    #[test]
    fn wait_queue_waiters_watchers_and_hook() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let t1 = spawn_task(&mut sched, 1);
        let t2 = spawn_task(&mut sched, 2);
        let t3 = spawn_task(&mut sched, 3);

        let mut q = WaitQueue::new(WaitQueueId::new(7));
        assert_eq!(q.id().get(), 7);

        // Block t1 and t2 via wait_current.
        assert_eq!(sched.pick_next(&mut frame), Some(t1));
        assert_eq!(q.wait_current(&mut sched, PollEvents::IN), Ok(t1));
        assert_eq!(sched.pick_next(&mut frame), Some(t2));
        assert_eq!(q.wait_current(&mut sched, PollEvents::OUT), Ok(t2));
        assert_eq!(sched.pick_next(&mut frame), Some(t3));
        assert_eq!(q.wait_current(&mut sched, PollEvents::IN), Ok(t3));
        // Duplicate add updates interest instead of duplicating.
        q.add_waiter(t3, PollEvents::OUT);
        assert_eq!(q.waiter_count(), 3);
        assert!(q.is_waiting(t1));
        assert!(q.is_waiting(t2));
        assert!(q.is_waiting(t3));
        // No current task -> ESRCH.
        assert_eq!(
            q.wait_current(&mut sched, PollEvents::IN),
            Err(Errno::ESRCH)
        );

        let w1 = WatcherId::new(100);
        let w2 = WatcherId::new(200);
        q.attach_watcher(w1, PollEvents::IN);
        q.attach_watcher(w2, PollEvents::OUT);
        // Update w2 interest to IN | OUT.
        q.attach_watcher(w2, PollEvents::IN | PollEvents::OUT);
        assert_eq!(q.watcher_count(), 2);
        assert!(q.has_watcher(w1));

        let mut hook = RecordingHook { events: Vec::new() };
        let summary = q.notify_with_hook(&mut sched, PollEvents::READABLE, &mut hook);
        assert_eq!(summary.woken_tasks, 1);
        assert_eq!(sched.task(t1).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Blocked);
        assert_eq!(sched.task(t3).unwrap().state, TaskState::Blocked);
        assert_eq!(q.waiter_count(), 2);
        assert_eq!(summary.notifications.len(), 2);
        assert_eq!(
            hook.events,
            vec![(WaitQueueId::new(7), PollEvents::READABLE)]
        );
        assert_eq!(q.last_events(), PollEvents::READABLE);

        // Detach w1 and notify HUP (always matches remaining OUT waiters and w2).
        assert!(q.detach_watcher(w1));
        assert!(!q.detach_watcher(w1));
        let hup = q.notify_with_hook(&mut sched, PollEvents::HUP, &mut hook);
        assert_eq!(hup.woken_tasks, 2);
        assert_eq!(hup.notifications.len(), 1);
        assert_eq!(hup.notifications[0].watcher_id, w2);
        assert_eq!(q.waiter_count(), 0);
        assert_eq!(sched.task(t2).unwrap().state, TaskState::Runnable);
        assert_eq!(sched.task(t3).unwrap().state, TaskState::Runnable);
    }

    #[test]
    fn wait_queue_remove_wake_all_and_id_allocators() {
        let mut sched = Scheduler::default();
        let t1 = spawn_task(&mut sched, 10);
        let t2 = spawn_task(&mut sched, 11);
        let mut q = WaitQueue::new(WaitQueueId::new(1));
        q.add_waiter(t1, PollEvents::IN);
        q.add_waiter(t2, PollEvents::OUT);
        assert!(q.remove_waiter(t1));
        assert!(!q.remove_waiter(t1));
        assert_eq!(q.wake_all(&mut sched), 1);
        assert_eq!(q.waiter_count(), 0);

        let mut oalloc = ObjectIdAlloc::starting_at(u64::MAX);
        assert_eq!(oalloc.next_id(), Ok(ObjectId::new(u64::MAX)));
        assert_eq!(oalloc.next_id(), Err(Errno::ENOMEM));

        let mut qalloc = WaitQueueIdAlloc::starting_at(u64::MAX);
        assert_eq!(qalloc.next_id(), Ok(WaitQueueId::new(u64::MAX)));
        assert_eq!(qalloc.next_id(), Err(Errno::ENOMEM));

        let mut ialloc = IpcIdAlloc::starting_at(u64::MAX, u64::MAX);
        assert_eq!(ialloc.next_object_id(), Ok(ObjectId::new(u64::MAX)));
        assert_eq!(ialloc.next_object_id(), Err(Errno::ENOMEM));
        assert_eq!(
            ialloc.next_queue_id(WaitQueueKind::Pipe),
            Ok(WaitQueueId::with_kind(WaitQueueKind::Pipe, u64::MAX))
        );
        assert_eq!(
            ialloc.next_queue_id(WaitQueueKind::EventFd),
            Err(Errno::ENOMEM)
        );
        assert_ne!(
            WaitQueueId::with_kind(WaitQueueKind::Pipe, 1),
            WaitQueueId::with_kind(WaitQueueKind::EventFd, 1)
        );
    }
}
