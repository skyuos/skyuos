//! The objects behind descriptors that report events: `eventfd`, `timerfd`, `inotify` and
//! pseudo-terminals.
//!
//! `poll`, `epoll`, `fork` and `close` treat them alike, so they go through [`EventObjects`]
//! without asking which kind a descriptor is.

use crate::errno::Errno;
use crate::eventfd::EventFdTable;
use crate::fd_table::{FDTable, OfdKind, OpenFileDesc};
use crate::inotify::InotifyTable;
use crate::pty::PtyTable;
use crate::task::TaskId;
use crate::timerfd::TimerFdTable;
use crate::wait_queue::{PollEvents, WaitQueue, WaitQueueId, WatcherId};

/// Every `eventfd`, `timerfd` and `inotify` object, and every pseudo-terminal.
#[derive(Debug, Default)]
pub(crate) struct EventObjects {
    pub eventfds: EventFdTable,
    pub timerfds: TimerFdTable,
    pub inotify: InotifyTable,
    pub ptys: PtyTable,
}

impl EventObjects {
    /// Returns `true` if descriptors of this kind belong here. The other methods fail with
    /// [`Errno::EINVAL`] for all other kinds.
    pub const fn owns_kind(kind: OfdKind) -> bool {
        matches!(
            kind,
            OfdKind::EventFd(_) | OfdKind::TimerFd(_) | OfdKind::Inotify(_) | OfdKind::Pty(_)
        )
    }

    /// Counts one more process that has the open file `ofd`.
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        match ofd.kind {
            OfdKind::EventFd(_) => self.eventfds.retain_ofd(ofd),
            OfdKind::TimerFd(_) => self.timerfds.retain_ofd(ofd),
            OfdKind::Inotify(_) => self.inotify.retain_ofd(ofd),
            OfdKind::Pty(end) => self.ptys.retain(end),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Counts one process less that has the open file `ofd`, and removes the object after the
    /// last one.
    pub fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        match ofd.kind {
            OfdKind::EventFd(_) => {
                self.eventfds.release_ofd(ofd);
            }
            OfdKind::TimerFd(_) => {
                self.timerfds.release_ofd(ofd);
            }
            OfdKind::Inotify(_) => self.inotify.release_ofd(ofd),
            OfdKind::Pty(end) => self.ptys.release(end),
            _ => {}
        }
    }

    /// Returns what `poll` reports for `fd` now.
    pub fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::EventFd(_) => self.eventfds.readiness_for_fd(fds, fd),
            OfdKind::TimerFd(_) => self.timerfds.readiness_for_fd(fds, fd),
            OfdKind::Inotify(id) => self.inotify.readiness(id),
            OfdKind::Pty(end) => self.ptys.readiness(end),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Returns the queue of tasks that wait for `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::EventFd(_) => self.eventfds.wait_queue_mut_for_fd(fds, fd),
            OfdKind::TimerFd(_) => self.timerfds.wait_queue_mut_for_fd(fds, fd),
            OfdKind::Inotify(id) => self.inotify.wait_queue_mut(id),
            OfdKind::Pty(end) => self.ptys.wait_queue_mut(end),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Makes an `epoll` set hear about events of `fd`.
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

    /// Undoes [`Self::attach_watcher`].
    pub fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        let queue = self.wait_queue_mut_for_fd(fds, fd)?;
        Ok(queue.detach_watcher(watcher_id))
    }

    /// Undoes [`Self::attach_watcher`] for a queue whose descriptor is closed.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        self.eventfds.detach_watcher_by_queue(queue_id, watcher_id)
            || self.timerfds.detach_watcher_by_queue(queue_id, watcher_id)
            || self.inotify.detach_watcher_by_queue(queue_id, watcher_id)
            || self.ptys.detach_watcher_by_queue(queue_id, watcher_id)
    }

    /// Makes the task `tid` stop waiting for any of these objects.
    pub fn remove_waiter(&mut self, tid: TaskId) {
        self.eventfds.remove_waiter(tid);
        self.timerfds.remove_waiter(tid);
        self.inotify.remove_waiter(tid);
        self.ptys.remove_waiter(tid);
    }
}
