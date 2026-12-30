//! POSIX/Linux anonymous pipes (`pipe2`) with fixed-size ring buffers, `O_DIRECT` packet mode,
//! end refcounting, EOF/`EPIPE` semantics, and shared [`WaitQueue`] readiness hooks.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, O_CLOEXEC, O_DIRECT, O_NONBLOCK,
};
use crate::scheduler::Scheduler;
use crate::wait_queue::{
    IoResult, IpcIdAlloc, NoopReadinessHook, ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue,
    WaitQueueId, WaitQueueIdAlloc, WaitQueueKind, WakeSummary, WatcherId,
};

/// Default pipe ring-buffer capacity matching Linux's 16-page default (`65_536` bytes).
pub const DEFAULT_PIPE_CAPACITY: usize = 65_536;

/// POSIX/Linux atomic pipe write threshold (`4_096` bytes).
pub const PIPE_BUF: usize = 4_096;

/// Global upper bound on total ring-buffer bytes allocated across all live pipes (1 MiB =
/// 16 × 64 KiB pipes, keeping default usage <= 25% of the smallest 4 MiB agent heap).
pub const MAX_TOTAL_PIPE_BYTES: usize = 1024 * 1024;

/// Bitmask of valid flags accepted by `pipe2`.
pub const PIPE_VALID_FLAGS: u32 = O_CLOEXEC | O_NONBLOCK | O_DIRECT;

/// Validates `pipe2` flags, rejecting any bit outside `O_CLOEXEC | O_NONBLOCK | O_DIRECT` with
/// [`Errno::EINVAL`].
pub const fn validate_pipe_flags(flags: u32) -> Result<OpenFlags, Errno> {
    if (flags & !PIPE_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(OpenFlags::from_bits_truncate(flags))
}

/// Failure details returned by pipe write operations.
///
/// Carries both the Linux [`Errno`] and a `sigpipe` flag indicating whether the caller should
/// raise `SIGPIPE` on the writing task (`LX11` integration).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PipeWriteError {
    /// Linux error number (`EPIPE`, `EAGAIN`, `EBADF`, `EINVAL`, etc.).
    pub errno: Errno,
    /// `true` when all read ends of the pipe are closed (signal `SIGPIPE` unless blocked/ignored).
    pub sigpipe: bool,
}

impl PipeWriteError {
    /// Constructs a broken-pipe error (`Errno::EPIPE`, `sigpipe: true`).
    pub const fn broken_pipe() -> Self {
        Self {
            errno: Errno::EPIPE,
            sigpipe: true,
        }
    }

    /// Constructs a non-blocking retry error (`Errno::EAGAIN`, `sigpipe: false`).
    pub const fn again() -> Self {
        Self {
            errno: Errno::EAGAIN,
            sigpipe: false,
        }
    }

    /// Wraps an arbitrary [`Errno`] with `sigpipe: false`.
    pub const fn from_errno(errno: Errno) -> Self {
        Self {
            errno,
            sigpipe: false,
        }
    }
}

impl From<PipeWriteError> for Errno {
    fn from(err: PipeWriteError) -> Self {
        err.errno
    }
}

impl From<Errno> for PipeWriteError {
    fn from(errno: Errno) -> Self {
        Self::from_errno(errno)
    }
}

impl fmt::Display for PipeWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.sigpipe {
            write!(f, "{} (SIGPIPE)", self.errno)
        } else {
            write!(f, "{}", self.errno)
        }
    }
}

impl core::error::Error for PipeWriteError {}

/// Single anonymous pipe backed by a fixed-capacity ring buffer with separate read/write
/// reference counts and shared [`WaitQueue`]s.
///
/// When `direct` (`O_DIRECT`) is enabled, writes are framed as discrete packets of at most
/// `PIPE_BUF.min(capacity)` bytes and each read consumes at most one packet (truncating any
/// excess bytes when `dst.len() < packet_len`, matching Linux `pipe(2)`).
#[derive(Clone, Debug)]
pub struct Pipe {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    direct: bool,
    packets: VecDeque<usize>,
    read_refs: usize,
    write_refs: usize,
    read_queue: WaitQueue,
    write_queue: WaitQueue,
}

impl Pipe {
    /// Creates a new pipe with [`DEFAULT_PIPE_CAPACITY`] (64 KiB) and one read/write reference each.
    pub fn new(read_queue_id: WaitQueueId, write_queue_id: WaitQueueId, direct: bool) -> Self {
        Self {
            buf: vec![0u8; DEFAULT_PIPE_CAPACITY],
            head: 0,
            len: 0,
            direct,
            packets: VecDeque::new(),
            read_refs: 1,
            write_refs: 1,
            read_queue: WaitQueue::new(read_queue_id),
            write_queue: WaitQueue::new(write_queue_id),
        }
    }

    /// Creates a new pipe with an explicit fixed ring-buffer `capacity`.
    ///
    /// Returns [`Errno::EINVAL`] if `capacity == 0`.
    pub fn with_capacity(
        capacity: usize,
        read_queue_id: WaitQueueId,
        write_queue_id: WaitQueueId,
        direct: bool,
    ) -> Result<Self, Errno> {
        if capacity == 0 {
            return Err(Errno::EINVAL);
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity).map_err(|_| Errno::ENOMEM)?;
        buf.resize(capacity, 0u8);
        let mut packets = VecDeque::new();
        if direct {
            let max_pkts = (capacity / PIPE_BUF).max(16);
            packets
                .try_reserve_exact(max_pkts)
                .map_err(|_| Errno::ENOMEM)?;
        }
        Ok(Self {
            buf,
            head: 0,
            len: 0,
            direct,
            packets,
            read_refs: 1,
            write_refs: 1,
            read_queue: WaitQueue::new(read_queue_id),
            write_queue: WaitQueue::new(write_queue_id),
        })
    }

    /// Returns the fixed capacity of the ring buffer in bytes.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Returns the maximum number of queued packets permitted in `O_DIRECT` mode.
    pub fn max_packets(&self) -> usize {
        (self.buf.len() / PIPE_BUF).max(16)
    }

    /// Returns the number of unread bytes currently buffered.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no unread bytes are currently buffered.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the ring buffer has no free space (or `O_DIRECT` packet slots) left.
    pub fn is_full(&self) -> bool {
        self.len == self.buf.len() || (self.direct && self.packets.len() >= self.max_packets())
    }

    /// Returns the number of free bytes available for writing.
    pub fn available_space(&self) -> usize {
        self.buf.len() - self.len
    }

    /// Returns `true` if the pipe was created in `O_DIRECT` packet mode.
    pub const fn is_direct(&self) -> bool {
        self.direct
    }

    /// Returns the number of live open-file-description references to the read end.
    pub const fn read_refs(&self) -> usize {
        self.read_refs
    }

    /// Returns the number of live open-file-description references to the write end.
    pub const fn write_refs(&self) -> usize {
        self.write_refs
    }

    /// Returns `true` when all write ends are closed and no buffered bytes remain.
    pub const fn is_eof(&self) -> bool {
        self.write_refs == 0 && self.len == 0
    }

    /// Returns `true` when all read ends are closed (subsequent non-empty writes yield `EPIPE`).
    pub const fn is_broken(&self) -> bool {
        self.read_refs == 0
    }

    /// Returns `true` when both read and write ends have zero remaining references.
    pub const fn is_dead(&self) -> bool {
        self.read_refs == 0 && self.write_refs == 0
    }

    /// Returns the number of queued packets in `O_DIRECT` mode (`0` in byte-stream mode).
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    /// Returns the atomic write threshold (`PIPE_BUF.min(capacity)`).
    pub fn atomic_threshold(&self) -> usize {
        PIPE_BUF.min(self.buf.len())
    }

    /// Computes current Linux `poll`/`epoll` readiness for the read end.
    pub fn read_readiness(&self) -> PollEvents {
        let mut events = PollEvents::EMPTY;
        if self.len > 0 {
            events.insert(PollEvents::READABLE);
        }
        if self.write_refs == 0 {
            events.insert(PollEvents::HUP);
        }
        events
    }

    /// Computes current Linux `poll`/`epoll` readiness for the write end.
    pub fn write_readiness(&self) -> PollEvents {
        let mut events = PollEvents::EMPTY;
        if self.available_space() > 0 && (!self.direct || self.packets.len() < self.max_packets()) {
            events.insert(PollEvents::WRITABLE);
        }
        if self.read_refs == 0 {
            events.insert(PollEvents::ERR);
        }
        events
    }

    /// Borrows the read end's shared [`WaitQueue`].
    pub const fn read_queue(&self) -> &WaitQueue {
        &self.read_queue
    }

    /// Mutably borrows the read end's shared [`WaitQueue`].
    pub fn read_queue_mut(&mut self) -> &mut WaitQueue {
        &mut self.read_queue
    }

    /// Borrows the write end's shared [`WaitQueue`].
    pub const fn write_queue(&self) -> &WaitQueue {
        &self.write_queue
    }

    /// Mutably borrows the write end's shared [`WaitQueue`].
    pub fn write_queue_mut(&mut self) -> &mut WaitQueue {
        &mut self.write_queue
    }

    /// Increments the read-end reference count (for `fork` or explicit OFD cloning).
    pub fn retain_read_end(&mut self) -> Result<(), Errno> {
        self.read_refs = self.read_refs.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Increments the write-end reference count (for `fork` or explicit OFD cloning).
    pub fn retain_write_end(&mut self) -> Result<(), Errno> {
        self.write_refs = self.write_refs.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Decrements the read-end reference count.
    ///
    /// Returns `true` if this dropped the last read reference (`1 -> 0`), meaning callers should
    /// notify [`Self::write_queue`] with [`Self::write_readiness`] (which now includes `POLLERR`).
    pub fn close_read_end(&mut self) -> bool {
        if self.read_refs == 0 {
            return false;
        }
        self.read_refs -= 1;
        self.read_refs == 0
    }

    /// Decrements the write-end reference count.
    ///
    /// Returns `true` if this dropped the last write reference (`1 -> 0`), meaning callers should
    /// notify [`Self::read_queue`] with [`Self::read_readiness`] (which now includes `POLLHUP`).
    pub fn close_write_end(&mut self) -> bool {
        if self.write_refs == 0 {
            return false;
        }
        self.write_refs -= 1;
        self.write_refs == 0
    }

    /// Decrements the read-end reference count and, if it reached `0`, wakes blocked writers and
    /// notifies attached watchers with [`Self::write_readiness`].
    pub fn close_read_and_wake(&mut self, scheduler: &mut Scheduler) -> Option<WakeSummary> {
        let mut hook = NoopReadinessHook;
        self.close_read_and_wake_with_hook(scheduler, &mut hook)
    }

    /// Like [`Self::close_read_and_wake`], also invoking `hook` when the last read end closes.
    pub fn close_read_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Option<WakeSummary> {
        if self.close_read_end() {
            let events = self.write_readiness();
            Some(self.write_queue.notify_with_hook(scheduler, events, hook))
        } else {
            None
        }
    }

    /// Decrements the write-end reference count and, if it reached `0`, wakes blocked readers and
    /// notifies attached watchers with [`Self::read_readiness`].
    pub fn close_write_and_wake(&mut self, scheduler: &mut Scheduler) -> Option<WakeSummary> {
        let mut hook = NoopReadinessHook;
        self.close_write_and_wake_with_hook(scheduler, &mut hook)
    }

    /// Like [`Self::close_write_and_wake`], also invoking `hook` when the last write end closes.
    pub fn close_write_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Option<WakeSummary> {
        if self.close_write_end() {
            let events = self.read_readiness();
            Some(self.read_queue.notify_with_hook(scheduler, events, hook))
        } else {
            None
        }
    }

    /// Reads bytes (or one packet in `O_DIRECT` mode) from the ring buffer without waking waiters.
    ///
    /// - Zero-length `dst` returns `Ok(0)` immediately.
    /// - Empty buffer with no live write ends returns `Ok(0)` (EOF).
    /// - Empty buffer with live write ends returns `Err(Errno::EAGAIN)`.
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            return if self.write_refs == 0 {
                Ok(0)
            } else {
                Err(Errno::EAGAIN)
            };
        }

        if self.direct {
            let pkt_len = self.packets.pop_front().ok_or(Errno::EAGAIN)?;
            let to_copy = dst.len().min(pkt_len);
            self.copy_out(self.head, &mut dst[..to_copy]);
            // Discard any unread tail of the packet per Linux `pipe(2)` O_DIRECT semantics.
            self.head = (self.head + pkt_len) % self.buf.len();
            self.len -= pkt_len;
            Ok(to_copy)
        } else {
            let to_copy = dst.len().min(self.len);
            self.copy_out(self.head, &mut dst[..to_copy]);
            self.head = (self.head + to_copy) % self.buf.len();
            self.len -= to_copy;
            Ok(to_copy)
        }
    }

    /// Reads from the pipe and, when bytes are consumed, notifies [`Self::write_queue`].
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
        let prev_len = self.len;
        let read_bytes = self.read(dst)?;
        let summary = if self.len < prev_len {
            let events = self.write_readiness();
            self.write_queue.notify_with_hook(scheduler, events, hook)
        } else {
            WakeSummary::empty()
        };
        Ok((read_bytes, summary))
    }

    /// Performs a read for `scheduler`'s currently running task.
    ///
    /// If the pipe is empty with live write ends:
    /// - `nonblock == true`: returns `Err(Errno::EAGAIN)` leaving the task runnable.
    /// - `nonblock == false`: blocks the current task on [`Self::read_queue`] and returns
    ///   `Ok((IoResult::Blocked, WakeSummary::empty()))`.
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
                self.read_queue.wait_current(scheduler, PollEvents::IN)?;
                Ok((IoResult::Blocked, WakeSummary::empty()))
            }
            Err(err) => Err(err),
        }
    }

    /// Writes bytes (or `O_DIRECT` packets) into the ring buffer without waking waiters.
    ///
    /// - Zero-length `src` returns `Ok(0)` immediately (even if no readers remain, matching Linux).
    /// - Non-empty write when `read_refs == 0` returns [`PipeWriteError::broken_pipe`] (`EPIPE` +
    ///   `sigpipe: true`).
    /// - Writes up to [`Self::atomic_threshold`] bytes are atomic: if fewer free bytes remain,
    ///   returns [`PipeWriteError::again`] (`EAGAIN`).
    /// - Larger byte-stream writes perform a partial write of all available space; larger
    ///   `O_DIRECT` writes emit as many full packets (up to `atomic_threshold`) as fit.
    pub fn write(&mut self, src: &[u8]) -> Result<usize, PipeWriteError> {
        if src.is_empty() {
            return Ok(0);
        }
        if self.read_refs == 0 {
            return Err(PipeWriteError::broken_pipe());
        }

        let atomic = self.atomic_threshold();
        if self.direct {
            let max_pkts = self.max_packets();
            let first_pkt = src.len().min(atomic);
            if self.available_space() < first_pkt || self.packets.len() >= max_pkts {
                return Err(PipeWriteError::again());
            }
            let mut written = 0usize;
            while written < src.len() {
                let pkt_len = (src.len() - written).min(atomic);
                if self.available_space() < pkt_len || self.packets.len() >= max_pkts {
                    break;
                }
                self.copy_in(&src[written..written + pkt_len]);
                self.packets.push_back(pkt_len);
                written += pkt_len;
            }
            Ok(written)
        } else {
            let avail = self.available_space();
            if src.len() <= atomic {
                if avail < src.len() {
                    return Err(PipeWriteError::again());
                }
                self.copy_in(src);
                Ok(src.len())
            } else {
                if avail == 0 {
                    return Err(PipeWriteError::again());
                }
                let to_write = src.len().min(avail);
                self.copy_in(&src[..to_write]);
                Ok(to_write)
            }
        }
    }

    /// Writes to the pipe and, when bytes are appended, notifies [`Self::read_queue`].
    pub fn write_and_wake(
        &mut self,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), PipeWriteError> {
        let mut hook = NoopReadinessHook;
        self.write_and_wake_with_hook(src, scheduler, &mut hook)
    }

    /// Like [`Self::write_and_wake`], also invoking `hook` when read readiness is reported.
    pub fn write_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), PipeWriteError> {
        let written = self.write(src)?;
        let summary = if written > 0 {
            let events = self.read_readiness();
            self.read_queue.notify_with_hook(scheduler, events, hook)
        } else {
            WakeSummary::empty()
        };
        Ok((written, summary))
    }

    /// Performs a write for `scheduler`'s currently running task.
    ///
    /// Broken pipes always return `Err(PipeWriteError::broken_pipe())` immediately without blocking.
    /// When the ring buffer lacks room for the write:
    /// - `nonblock == true`: returns `Err(PipeWriteError::again())` leaving the task runnable.
    /// - `nonblock == false`: blocks the current task on [`Self::write_queue`] and returns
    ///   `Ok((IoResult::Blocked, WakeSummary::empty()))`.
    pub fn write_for_task(
        &mut self,
        src: &[u8],
        nonblock: bool,
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), PipeWriteError> {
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
    ) -> Result<(IoResult, WakeSummary), PipeWriteError> {
        match self.write_and_wake_with_hook(src, scheduler, hook) {
            Ok((n, summary)) => Ok((IoResult::Completed(n), summary)),
            Err(err) if err.errno == Errno::EAGAIN && !nonblock => {
                self.write_queue.wait_current(scheduler, PollEvents::OUT)?;
                Ok((IoResult::Blocked, WakeSummary::empty()))
            }
            Err(err) => Err(err),
        }
    }

    fn copy_in(&mut self, src: &[u8]) {
        let cap = self.buf.len();
        let write_pos = (self.head + self.len) % cap;
        let first = src.len().min(cap - write_pos);
        self.buf[write_pos..write_pos + first].copy_from_slice(&src[..first]);
        let second = src.len() - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&src[first..]);
        }
        self.len += src.len();
    }

    fn copy_out(&self, start: usize, dst: &mut [u8]) {
        let cap = self.buf.len();
        let first = dst.len().min(cap - start);
        dst[..first].copy_from_slice(&self.buf[start..start + first]);
        let second = dst.len() - first;
        if second > 0 {
            dst[first..].copy_from_slice(&self.buf[..second]);
        }
    }
}

/// Slab of active anonymous pipes keyed by [`ObjectId`], integrated with [`FDTable`].
#[derive(Clone, Debug)]
pub struct PipeTable {
    pipes: BTreeMap<ObjectId, Pipe>,
    object_ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
    default_capacity: usize,
    total_bytes: usize,
    max_total_bytes: usize,
}

impl Default for PipeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeTable {
    /// Creates an empty [`PipeTable`] using [`DEFAULT_PIPE_CAPACITY`] (64 KiB) and
    /// [`MAX_TOTAL_PIPE_BYTES`] (1 MiB).
    pub const fn new() -> Self {
        Self {
            pipes: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Pipe),
            default_capacity: DEFAULT_PIPE_CAPACITY,
            total_bytes: 0,
            max_total_bytes: MAX_TOTAL_PIPE_BYTES,
        }
    }

    /// Creates an empty [`PipeTable`] with a custom global pipe ring-buffer byte budget.
    pub const fn with_max_total_bytes(max_total_bytes: usize) -> Self {
        Self {
            pipes: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Pipe),
            default_capacity: DEFAULT_PIPE_CAPACITY,
            total_bytes: 0,
            max_total_bytes,
        }
    }

    /// Creates an empty [`PipeTable`] with a custom default ring-buffer capacity.
    pub const fn with_capacity(default_capacity: usize) -> Result<Self, Errno> {
        if default_capacity == 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            pipes: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Pipe),
            default_capacity,
            total_bytes: 0,
            max_total_bytes: MAX_TOTAL_PIPE_BYTES,
        })
    }

    /// Creates an empty [`PipeTable`] with explicit starting [`ObjectId`] and [`WaitQueueId`]
    /// counters so multiple [`PipeTable`] instances can share a single [`FDTable`] or `epoll`
    /// registry without ID overlap.
    pub const fn with_id_offsets(
        object_start: u64,
        queue_start: u64,
        default_capacity: usize,
    ) -> Result<Self, Errno> {
        if default_capacity == 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            pipes: BTreeMap::new(),
            object_ids: ObjectIdAlloc::starting_at(object_start),
            queue_ids: WaitQueueIdAlloc::for_kind_starting_at(WaitQueueKind::Pipe, queue_start),
            default_capacity,
            total_bytes: 0,
            max_total_bytes: MAX_TOTAL_PIPE_BYTES,
        })
    }

    /// Returns the total ring-buffer bytes currently allocated across all live pipes.
    pub const fn total_allocated_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the number of live pipes still referenced by at least one open end.
    pub fn len(&self) -> usize {
        self.pipes.len()
    }

    /// Returns `true` if no pipes are currently active.
    pub fn is_empty(&self) -> bool {
        self.pipes.is_empty()
    }

    /// Borrows a [`Pipe`] by its [`ObjectId`].
    pub fn get(&self, id: ObjectId) -> Option<&Pipe> {
        self.pipes.get(&id)
    }

    /// Mutably borrows a [`Pipe`] by its [`ObjectId`].
    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut Pipe> {
        self.pipes.get_mut(&id)
    }

    /// Creates a pipe using an internally allocated [`ObjectId`] and installs `[read_fd, write_fd]`
    /// into `fds`.
    ///
    /// Accepts `O_CLOEXEC`, `O_NONBLOCK`, and `O_DIRECT`; rejects any other flag bit with
    /// [`Errno::EINVAL`]. Rolls back cleanly if `fds` cannot fit both descriptors (`EMFILE`).
    pub fn pipe2(&mut self, fds: &mut FDTable, flags: u32) -> Result<[i32; 2], Errno> {
        let id = self.object_ids.next_id()?;
        self.pipe2_with_capacity(fds, id, self.default_capacity, flags)
    }

    /// Like [`Self::pipe2`], allocating both the [`ObjectId`] and both [`WaitQueueId`]s from a
    /// caller-provided shared [`IpcIdAlloc`] bundle.
    pub fn pipe2_with_alloc(
        &mut self,
        fds: &mut FDTable,
        alloc: &mut IpcIdAlloc,
        flags: u32,
    ) -> Result<[i32; 2], Errno> {
        let id = alloc.next_object_id()?;
        let read_qid = alloc.next_queue_id(WaitQueueKind::Pipe)?;
        let write_qid = alloc.next_queue_id(WaitQueueKind::Pipe)?;
        self.pipe2_with_ids(fds, id, read_qid, write_qid, self.default_capacity, flags)
    }

    /// Like [`Self::pipe2`], using an explicit [`ObjectId`].
    pub fn pipe2_with_id(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        flags: u32,
    ) -> Result<[i32; 2], Errno> {
        self.pipe2_with_capacity(fds, id, self.default_capacity, flags)
    }

    /// Like [`Self::pipe2_with_id`], using an explicit ring-buffer `capacity`.
    pub fn pipe2_with_capacity(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        capacity: usize,
        flags: u32,
    ) -> Result<[i32; 2], Errno> {
        let read_qid = self.queue_ids.next_id()?;
        let write_qid = self.queue_ids.next_id()?;
        self.pipe2_with_ids(fds, id, read_qid, write_qid, capacity, flags)
    }

    fn pipe2_with_ids(
        &mut self,
        fds: &mut FDTable,
        id: ObjectId,
        read_qid: WaitQueueId,
        write_qid: WaitQueueId,
        capacity: usize,
        flags: u32,
    ) -> Result<[i32; 2], Errno> {
        let parsed = validate_pipe_flags(flags)?;
        if self.pipes.contains_key(&id) {
            return Err(Errno::EEXIST);
        }
        let direct = parsed.contains(OpenFlags::DIRECT);
        let new_total = self
            .total_bytes
            .checked_add(capacity)
            .filter(|&t| t <= self.max_total_bytes)
            .ok_or(Errno::ENOMEM)?;
        let pipe = Pipe::with_capacity(capacity, read_qid, write_qid, direct)?;

        let fd_flags = if parsed.contains(OpenFlags::CLOEXEC) {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        };
        let status = parsed.status_flags();
        let read_ofd = OpenFileDesc::new(OfdKind::Pipe(id), OpenFlags::RDONLY | status);
        let write_ofd = OpenFileDesc::new(OfdKind::Pipe(id), OpenFlags::WRONLY | status);

        let rfd = fds.alloc(read_ofd, fd_flags)?;
        let wfd = match fds.alloc(write_ofd, fd_flags) {
            Ok(fd) => fd,
            Err(err) => {
                let _ = fds.close(rfd);
                return Err(err);
            }
        };

        self.total_bytes = new_total;
        self.pipes.insert(id, pipe);
        Ok([rfd, wfd])
    }

    /// Retains the corresponding pipe end for an [`OpenFileDesc`] duplicated across processes
    /// (e.g. during `fork`).
    ///
    /// Intra-process `dup`/`dup2`/`dup3` share the same [`OpenFileDesc`] inside [`FDTable`] and
    /// do not need to call this method.
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::Pipe(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        if ofd.flags().is_readable() {
            pipe.retain_read_end()?;
        }
        if ofd.flags().is_writable() {
            if let Err(err) = pipe.retain_write_end() {
                if ofd.flags().is_readable() {
                    let _ = pipe.close_read_end();
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Releases the pipe end owned by a fully-closed [`OpenFileDesc`] (returned by
    /// `FDTable::close`, `dup2_replacing`, `dup3_replacing`, or `close_on_exec`).
    ///
    /// Wakes the peer wait queue if the last reader or writer closed, and removes the pipe once
    /// both `read_refs` and `write_refs` reach `0`.
    pub fn release_ofd(
        &mut self,
        ofd: &OpenFileDesc,
        scheduler: &mut Scheduler,
    ) -> Option<WakeSummary> {
        let mut hook = NoopReadinessHook;
        self.release_ofd_with_hook(ofd, scheduler, &mut hook)
    }

    /// Like [`Self::release_ofd`], also invoking `hook` on last-reader / last-writer transitions.
    pub fn release_ofd_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        ofd: &OpenFileDesc,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Option<WakeSummary> {
        let OfdKind::Pipe(id) = ofd.kind else {
            return None;
        };
        let mut summary = WakeSummary::empty();
        let mut woke_any = false;
        let remove = {
            let pipe = self.pipes.get_mut(&id)?;
            if ofd.flags().is_readable() {
                if let Some(s) = pipe.close_read_and_wake_with_hook(scheduler, hook) {
                    summary.extend(s);
                    woke_any = true;
                }
            }
            if ofd.flags().is_writable() {
                if let Some(s) = pipe.close_write_and_wake_with_hook(scheduler, hook) {
                    summary.extend(s);
                    woke_any = true;
                }
            }
            pipe.is_dead()
        };
        if remove {
            if let Some(removed) = self.pipes.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.capacity());
            }
        }
        woke_any.then_some(summary)
    }

    /// Closes `fd` in `fds` and releases the underlying pipe end only when the last descriptor
    /// sharing that open file description closes.
    ///
    /// Returns [`Errno::EINVAL`] without closing `fd` if it does not refer to a pipe in this table.
    pub fn close_fd(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        scheduler: &mut Scheduler,
    ) -> Result<Option<WakeSummary>, Errno> {
        let mut hook = NoopReadinessHook;
        self.close_fd_with_hook(fds, fd, scheduler, &mut hook)
    }

    /// Like [`Self::close_fd`], also invoking `hook` on last-reader / last-writer transitions.
    pub fn close_fd_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<Option<WakeSummary>, Errno> {
        let _ = self.lookup_fd(fds, fd)?;
        let Some(closed_ofd) = fds.close(fd)? else {
            return Ok(None);
        };
        Ok(self.release_ofd_with_hook(&closed_ofd, scheduler, hook))
    }

    /// Reads from a pipe descriptor without waking waiting writers.
    pub fn read_fd(&mut self, fds: &FDTable, fd: i32, dst: &mut [u8]) -> Result<usize, Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_readable() {
            return Err(Errno::EBADF);
        }
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.read(dst)
    }

    /// Reads from a pipe descriptor and wakes waiting writers if bytes were consumed.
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

    /// Like [`Self::read_fd_and_wake`], also invoking `hook` on write readiness.
    pub fn read_fd_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_readable() {
            return Err(Errno::EBADF);
        }
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.read_and_wake_with_hook(dst, scheduler, hook)
    }

    /// Reads from a pipe descriptor respecting the OFD's `O_NONBLOCK` flag and blocking the
    /// currently running task on the pipe's read wait queue when empty with live writers.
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

    /// Like [`Self::read_fd_for_task`], also invoking `hook` on write readiness.
    pub fn read_fd_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        dst: &mut [u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_readable() {
            return Err(Errno::EBADF);
        }
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.read_for_task_with_hook(dst, nonblock, scheduler, hook)
    }

    /// Writes to a pipe descriptor without waking waiting readers.
    pub fn write_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
    ) -> Result<usize, PipeWriteError> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_writable() {
            return Err(PipeWriteError::from_errno(Errno::EBADF));
        }
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.write(src)
    }

    /// Writes to a pipe descriptor and wakes waiting readers if bytes were appended.
    pub fn write_fd_and_wake(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(usize, WakeSummary), PipeWriteError> {
        let mut hook = NoopReadinessHook;
        self.write_fd_and_wake_with_hook(fds, fd, src, scheduler, &mut hook)
    }

    /// Like [`Self::write_fd_and_wake`], also invoking `hook` on read readiness.
    pub fn write_fd_and_wake_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(usize, WakeSummary), PipeWriteError> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_writable() {
            return Err(PipeWriteError::from_errno(Errno::EBADF));
        }
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.write_and_wake_with_hook(src, scheduler, hook)
    }

    /// Writes to a pipe descriptor respecting the OFD's `O_NONBLOCK` flag and blocking the
    /// currently running task on the pipe's write wait queue when full with live readers.
    pub fn write_fd_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
    ) -> Result<(IoResult, WakeSummary), PipeWriteError> {
        let mut hook = NoopReadinessHook;
        self.write_fd_for_task_with_hook(fds, fd, src, scheduler, &mut hook)
    }

    /// Like [`Self::write_fd_for_task`], also invoking `hook` on read readiness.
    pub fn write_fd_for_task_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        src: &[u8],
        scheduler: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(IoResult, WakeSummary), PipeWriteError> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        if !flags.is_writable() {
            return Err(PipeWriteError::from_errno(Errno::EBADF));
        }
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        pipe.write_for_task_with_hook(src, nonblock, scheduler, hook)
    }

    /// Returns the current Linux `poll`/`epoll` readiness mask for pipe descriptor `fd`.
    pub fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let pipe = self.pipes.get(&id).ok_or(Errno::EBADF)?;
        let mut events = PollEvents::EMPTY;
        if flags.is_readable() {
            events.insert(pipe.read_readiness());
        }
        if flags.is_writable() {
            events.insert(pipe.write_readiness());
        }
        Ok(events)
    }

    /// Borrows the [`WaitQueue`] associated with pipe descriptor `fd`.
    pub fn wait_queue_for_fd(&self, fds: &FDTable, fd: i32) -> Result<&WaitQueue, Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let pipe = self.pipes.get(&id).ok_or(Errno::EBADF)?;
        if flags.is_readable() {
            Ok(pipe.read_queue())
        } else if flags.is_writable() {
            Ok(pipe.write_queue())
        } else {
            Err(Errno::EBADF)
        }
    }

    /// Mutably borrows the [`WaitQueue`] associated with pipe descriptor `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        let (id, flags) = self.lookup_fd(fds, fd)?;
        let pipe = self.pipes.get_mut(&id).ok_or(Errno::EBADF)?;
        if flags.is_readable() {
            Ok(pipe.read_queue_mut())
        } else if flags.is_writable() {
            Ok(pipe.write_queue_mut())
        } else {
            Err(Errno::EBADF)
        }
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

    /// Detaches `watcher_id` from the pipe wait queue identified by `queue_id`, even if the
    /// descriptor slot referencing that pipe end has already been closed or reused in `FDTable`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        if queue_id.kind() != WaitQueueKind::Pipe {
            return false;
        }
        for pipe in self.pipes.values_mut() {
            if pipe.read_queue().id() == queue_id {
                return pipe.read_queue_mut().detach_watcher(watcher_id);
            }
            if pipe.write_queue().id() == queue_id {
                return pipe.write_queue_mut().detach_watcher(watcher_id);
            }
        }
        false
    }

    /// Removes `tid` from all pipe read/write wait queues (e.g. on `EINTR`).
    pub fn remove_waiter(&mut self, tid: crate::task::TaskId) -> bool {
        let mut removed = false;
        for pipe in self.pipes.values_mut() {
            removed |= pipe.read_queue_mut().remove_waiter(tid);
            removed |= pipe.write_queue_mut().remove_waiter(tid);
        }
        removed
    }

    /// Returns the total number of tasks currently parked on pipe wait queues.
    pub fn total_waiters(&self) -> usize {
        self.pipes
            .values()
            .map(|p| p.read_queue().waiter_count() + p.write_queue().waiter_count())
            .sum()
    }

    fn lookup_fd(&self, fds: &FDTable, fd: i32) -> Result<(ObjectId, OpenFlags), Errno> {
        let ofd = fds.get(fd)?;
        let OfdKind::Pipe(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        if !self.pipes.contains_key(&id) {
            return Err(Errno::EINVAL);
        }
        Ok((id, ofd.flags()))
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
    use crate::fd_table::{F_GETFD, F_GETFL, F_SETFL, O_RDONLY, O_WRONLY};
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
    fn pipe2_validates_flags_cloexec_nonblock_and_emfile_rollback() {
        assert_eq!(validate_pipe_flags(0), Ok(OpenFlags::RDONLY));
        assert_eq!(
            validate_pipe_flags(O_CLOEXEC | O_NONBLOCK | O_DIRECT),
            Ok(OpenFlags::CLOEXEC | OpenFlags::NONBLOCK | OpenFlags::DIRECT)
        );
        assert_eq!(validate_pipe_flags(1 << 31), Err(Errno::EINVAL));
        assert_eq!(validate_pipe_flags(O_WRONLY), Err(Errno::EINVAL));

        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        assert_eq!(pipes.pipe2(&mut fds, 1 << 20), Err(Errno::EINVAL));
        assert!(fds.is_empty());
        assert!(pipes.is_empty());

        let [rfd, wfd] = pipes
            .pipe2(&mut fds, O_CLOEXEC | O_NONBLOCK | O_DIRECT)
            .unwrap();
        assert_eq!(pipes.len(), 1);
        assert_eq!(fds.fcntl(rfd, F_GETFD, 0), Ok(u64::from(crate::FD_CLOEXEC)));
        assert_eq!(fds.fcntl(wfd, F_GETFD, 0), Ok(u64::from(crate::FD_CLOEXEC)));
        assert_eq!(
            fds.fcntl(rfd, F_GETFL, 0),
            Ok(u64::from(O_RDONLY | O_NONBLOCK | O_DIRECT))
        );
        assert_eq!(
            fds.fcntl(wfd, F_GETFL, 0),
            Ok(u64::from(O_WRONLY | O_NONBLOCK | O_DIRECT))
        );

        // Wrong access mode returns EBADF.
        let mut buf = [0u8; 8];
        assert_eq!(pipes.read_fd(&fds, wfd, &mut buf), Err(Errno::EBADF));
        assert_eq!(
            pipes.write_fd(&fds, rfd, b"hi"),
            Err(PipeWriteError::from_errno(Errno::EBADF))
        );

        // close_on_exec + release_ofd removes the pipe cleanly.
        let mut sched = Scheduler::default();
        let closed = fds.close_on_exec();
        assert_eq!(closed.len(), 2);
        for ofd in &closed {
            let _ = pipes.release_ofd(ofd, &mut sched);
        }
        assert!(pipes.is_empty());
        assert!(fds.is_empty());

        // EMFILE rollback when only 1 FD slot remains.
        let mut tight = FDTable::new(1);
        assert_eq!(pipes.pipe2(&mut tight, 0), Err(Errno::EMFILE));
        assert!(tight.is_empty());
        assert!(pipes.is_empty());

        // Duplicate ObjectId rejected; zero capacity rejected.
        assert_eq!(PipeTable::with_capacity(0).unwrap_err(), Errno::EINVAL);
        assert_eq!(
            Pipe::with_capacity(0, WaitQueueId::new(1), WaitQueueId::new(2), false).unwrap_err(),
            Errno::EINVAL
        );
        let id = ObjectId::new(42);
        let _ = pipes.pipe2_with_id(&mut fds, id, 0).unwrap();
        assert_eq!(pipes.pipe2_with_id(&mut fds, id, 0), Err(Errno::EEXIST));
    }

    #[test]
    fn pipe_dup_refcounting_eof_epipe_and_fork_simulation() {
        let mut fds = FDTable::new(16);
        let mut pipes = PipeTable::new();
        let mut sched = Scheduler::default();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        // Duplicate both ends via dup.
        let rfd_dup = fds.dup(rfd).unwrap();
        let wfd_dup = fds.dup(wfd).unwrap();
        assert_eq!(pipes.write_fd(&fds, wfd, b"hello"), Ok(5));

        // Closing one write end does NOT cause EOF.
        assert_eq!(pipes.close_fd(&mut fds, wfd, &mut sched), Ok(None));
        assert_eq!(pipes.len(), 1);
        let mut buf = [0u8; 16];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(5));
        assert_eq!(&buf[..5], b"hello");
        // Still one live writer -> EAGAIN, not EOF.
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Err(Errno::EAGAIN));

        // Write more bytes, then close the LAST write end via dup2_replacing.
        assert_eq!(pipes.write_fd(&fds, wfd_dup, b"tail"), Ok(4));
        let (_, evicted) = fds.dup2_replacing(rfd, wfd_dup).unwrap();
        let evicted = evicted.unwrap();
        assert!(pipes.release_ofd(&evicted, &mut sched).is_some());
        // Buffered bytes remain readable before EOF.
        assert_eq!(
            pipes.readiness_for_fd(&fds, rfd),
            Ok(PollEvents::READABLE | PollEvents::HUP)
        );
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(4));
        assert_eq!(&buf[..4], b"tail");
        // Now empty with zero writers -> EOF (Ok(0)).
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(0));
        assert_eq!(pipes.readiness_for_fd(&fds, rfd), Ok(PollEvents::HUP));

        // Pipe is still alive until all three read FDs close.
        assert_eq!(pipes.close_fd(&mut fds, rfd, &mut sched), Ok(None));
        assert_eq!(pipes.close_fd(&mut fds, wfd_dup, &mut sched), Ok(None));
        assert_eq!(pipes.len(), 1);
        let _ = pipes.close_fd(&mut fds, rfd_dup, &mut sched).unwrap();
        assert!(pipes.is_empty());

        // Test EPIPE + sigpipe flag only after LAST read end closes.
        let [r2, w2] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();
        let r2_dup = fds.dup(r2).unwrap();
        // Also simulate a fork retaining an extra read reference.
        let r2_ofd = fds.get(r2).unwrap().clone();
        pipes.retain_ofd(&r2_ofd).unwrap();

        assert_eq!(pipes.close_fd(&mut fds, r2, &mut sched), Ok(None));
        assert_eq!(pipes.write_fd(&fds, w2, b"still-ok"), Ok(8));

        // Close last intra-process read FD -> fork's retained ref still keeps read end alive.
        assert_eq!(pipes.close_fd(&mut fds, r2_dup, &mut sched), Ok(None));
        assert_eq!(pipes.write_fd(&fds, w2, b"fork-ok"), Ok(7));

        // Release fork's read OFD -> now read_refs == 0, writes yield EPIPE + sigpipe.
        assert!(pipes.release_ofd(&r2_ofd, &mut sched).is_some());
        let err = pipes.write_fd(&fds, w2, b"boom").unwrap_err();
        assert_eq!(err.errno, Errno::EPIPE);
        assert!(err.sigpipe);
        assert_eq!(Errno::from(err), Errno::EPIPE);
        // Zero-length write still returns Ok(0) even on a broken pipe.
        assert_eq!(pipes.write_fd(&fds, w2, b""), Ok(0));
        assert_eq!(
            pipes.readiness_for_fd(&fds, w2),
            Ok(PollEvents::WRITABLE | PollEvents::ERR)
        );
        // Closing final write end removes the pipe.
        let _ = pipes.close_fd(&mut fds, w2, &mut sched).unwrap();
        assert!(pipes.is_empty());
    }

    #[test]
    fn pipe_ring_wrap_around_atomic_and_partial_writes() {
        let mut fds = FDTable::new(8);
        let mut pipes = PipeTable::with_capacity(16).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, O_NONBLOCK).unwrap();

        // Fill 12 bytes, read 10 bytes (cursor at 10, len 2).
        assert_eq!(pipes.write_fd(&fds, wfd, b"0123456789ab"), Ok(12));
        let mut out = [0u8; 32];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut out[..10]), Ok(10));
        assert_eq!(&out[..10], b"0123456789");

        // Write 12 bytes wrapping around index 16 -> 8 bytes at [12..16] + [0..4] = 8 bytes.
        assert_eq!(pipes.write_fd(&fds, wfd, b"CDEFGHIJKLMN"), Ok(12));
        // Pipe now holds 14 bytes (2 free). Writing 4 bytes (<= atomic_threshold 16) -> EAGAIN.
        assert_eq!(
            pipes.write_fd(&fds, wfd, b"wxyz"),
            Err(PipeWriteError::again())
        );
        // Writing 20 bytes (> atomic_threshold 16) -> partial write of 2 bytes.
        assert_eq!(pipes.write_fd(&fds, wfd, &[b'Z'; 20]), Ok(2));
        // Now completely full -> EAGAIN for any non-empty write, WRITABLE bit cleared.
        assert_eq!(
            pipes.write_fd(&fds, wfd, &[b'Q'; 20]),
            Err(PipeWriteError::again())
        );
        assert_eq!(pipes.readiness_for_fd(&fds, wfd), Ok(PollEvents::EMPTY));

        // Drain all 16 bytes across wrap-around boundary.
        assert_eq!(pipes.read_fd(&fds, rfd, &mut out), Ok(16));
        assert_eq!(&out[..16], b"abCDEFGHIJKLMNZZ");
        assert_eq!(pipes.read_fd(&fds, rfd, &mut out[..0]), Ok(0));
        assert_eq!(pipes.read_fd(&fds, rfd, &mut out), Err(Errno::EAGAIN));

        // Test true PIPE_BUF (4096) on default 64 KiB pipe.
        let mut def_pipes = PipeTable::new();
        let id = ObjectId::new(999);
        let [dr, dw] = def_pipes.pipe2_with_id(&mut fds, id, O_NONBLOCK).unwrap();
        let big = vec![0xABu8; DEFAULT_PIPE_CAPACITY - 100];
        assert_eq!(def_pipes.write_fd(&fds, dw, &big), Ok(big.len()));
        // 100 bytes free: write of PIPE_BUF fails atomically with EAGAIN.
        assert_eq!(
            def_pipes.write_fd(&fds, dw, &[1u8; PIPE_BUF]),
            Err(PipeWriteError::again())
        );
        // Write of PIPE_BUF + 1 succeeds partially with 100 bytes.
        assert_eq!(def_pipes.write_fd(&fds, dw, &[2u8; PIPE_BUF + 1]), Ok(100));
        let _ = def_pipes.read_fd(&fds, dr, &mut [0u8; 8]).unwrap();
    }

    #[test]
    fn pipe_direct_packet_mode() {
        let mut fds = FDTable::new(8);
        let mut pipes = PipeTable::with_capacity(16).unwrap();
        let id = ObjectId::new(10);
        let [rfd, wfd] = pipes
            .pipe2_with_capacity(&mut fds, id, 16, O_DIRECT | O_NONBLOCK)
            .unwrap();

        assert_eq!(pipes.write_fd(&fds, wfd, b"hello"), Ok(5));
        assert_eq!(pipes.write_fd(&fds, wfd, b"world!"), Ok(6));
        assert_eq!(pipes.get(id).unwrap().packet_count(), 2);

        // Short read returns first 3 bytes and discards remainder of packet 1.
        let mut small = [0u8; 3];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut small), Ok(3));
        assert_eq!(&small, b"hel");

        // Next read receives packet 2 cleanly.
        let mut buf = [0u8; 16];
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(6));
        assert_eq!(&buf[..6], b"world!");
        assert_eq!(pipes.get(id).unwrap().packet_count(), 0);
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Err(Errno::EAGAIN));

        // Write larger than capacity splits at atomic_threshold and stops when next packet won't fit.
        let pkt = vec![0x5Au8; 20];
        assert_eq!(pipes.write_fd(&fds, wfd, &pkt), Ok(16));
        assert_eq!(
            pipes.write_fd(&fds, wfd, b"x"),
            Err(PipeWriteError::again())
        );
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(16));
    }

    #[test]
    fn pipe_blocking_wait_wake_and_epoll_hooks() {
        let mut frame = MockFrame::default();
        let mut sched = Scheduler::default();
        let reader = spawn_task(&mut sched, 1);
        let writer = spawn_task(&mut sched, 2);

        let mut fds = FDTable::new(8);
        let mut pipes = PipeTable::with_capacity(8).unwrap();
        let [rfd, wfd] = pipes.pipe2(&mut fds, 0).unwrap();

        let watcher = WatcherId::new(77);
        let rqid = pipes
            .attach_watcher(&fds, rfd, watcher, PollEvents::IN)
            .unwrap();
        let wqid = pipes
            .attach_watcher(&fds, wfd, watcher, PollEvents::OUT)
            .unwrap();
        assert_ne!(rqid, wqid);

        let mut hook = RecordingHook { events: Vec::new() };

        // Reader runs and blocks on empty pipe.
        assert_eq!(sched.pick_next(&mut frame), Some(reader));
        let (res, _) = pipes
            .read_fd_for_task_with_hook(&fds, rfd, &mut [0u8; 8], &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        assert_eq!(sched.task(reader).unwrap().state, TaskState::Blocked);

        // Writer writes -> wakes reader and notifies watcher/hook.
        assert_eq!(sched.pick_next(&mut frame), Some(writer));
        let (res, summary) = pipes
            .write_fd_for_task_with_hook(&fds, wfd, b"12345678", &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(summary.woken_tasks, 1);
        assert_eq!(summary.notifications.len(), 1);
        assert_eq!(summary.notifications[0].queue_id, rqid);
        assert_eq!(summary.notifications[0].watcher_id, watcher);
        assert!(summary.notifications[0].events.contains(PollEvents::IN));
        assert_eq!(sched.task(reader).unwrap().state, TaskState::Runnable);

        // Pipe is now full -> writer blocks on second write.
        let (res, _) = pipes
            .write_fd_for_task_with_hook(&fds, wfd, b"!", &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        assert_eq!(sched.task(writer).unwrap().state, TaskState::Blocked);

        // Reader drains pipe -> wakes writer and notifies write watcher.
        assert_eq!(sched.pick_next(&mut frame), Some(reader));
        let mut buf = [0u8; 8];
        let (res, summary) = pipes
            .read_fd_for_task_with_hook(&fds, rfd, &mut buf, &mut sched, &mut hook)
            .unwrap();
        assert_eq!(res, IoResult::Completed(8));
        assert_eq!(&buf, b"12345678");
        assert_eq!(summary.woken_tasks, 1);
        assert_eq!(summary.notifications[0].queue_id, wqid);
        assert_eq!(sched.task(writer).unwrap().state, TaskState::Runnable);

        // Reader blocks again; writer closes -> reader wakes with POLLHUP and sees EOF.
        let (res, _) = pipes
            .read_fd_for_task(&fds, rfd, &mut buf, &mut sched)
            .unwrap();
        assert_eq!(res, IoResult::Blocked);
        let close_summary = pipes
            .close_fd_with_hook(&mut fds, wfd, &mut sched, &mut hook)
            .unwrap()
            .unwrap();
        assert_eq!(close_summary.woken_tasks, 1);
        assert_eq!(close_summary.notifications[0].events, PollEvents::HUP);
        assert_eq!(sched.task(reader).unwrap().state, TaskState::Runnable);
        assert_eq!(pipes.read_fd(&fds, rfd, &mut buf), Ok(0));

        // Detach watcher cleanly and test blocking writer woken with POLLERR on last reader close.
        assert!(pipes.detach_watcher(&fds, rfd, watcher).unwrap());
        assert!(!pipes.detach_watcher(&fds, rfd, watcher).unwrap());
        let _ = pipes.close_fd(&mut fds, rfd, &mut sched).unwrap();

        let [r2, w2] = pipes.pipe2(&mut fds, 0).unwrap();
        assert_eq!(sched.pick_next(&mut frame), Some(writer));
        assert_eq!(pipes.write_fd(&fds, w2, b"12345678"), Ok(8));
        let (res, _) = pipes.write_fd_for_task(&fds, w2, b"x", &mut sched).unwrap();
        assert_eq!(res, IoResult::Blocked);
        let err_wake = pipes.close_fd(&mut fds, r2, &mut sched).unwrap().unwrap();
        assert_eq!(err_wake.woken_tasks, 1);
        assert_eq!(sched.task(writer).unwrap().state, TaskState::Runnable);
        // Subsequent write returns EPIPE immediately without blocking.
        let err = pipes
            .write_fd_for_task(&fds, w2, b"x", &mut sched)
            .unwrap_err();
        assert_eq!(err.errno, Errno::EPIPE);
        assert!(err.sigpipe);

        // Toggling O_NONBLOCK via fcntl(F_SETFL) affects pipe read behavior.
        let [r3, _w3] = pipes.pipe2(&mut fds, 0).unwrap();
        fds.fcntl(r3, F_SETFL, u64::from(O_NONBLOCK)).unwrap();
        assert_eq!(
            pipes.read_fd_for_task(&fds, r3, &mut buf, &mut sched),
            Err(Errno::EAGAIN)
        );
    }

    #[test]
    fn pipe_table_enforces_max_total_pipe_bytes() {
        let mut fds = FDTable::new(crate::fd_table::DEFAULT_MAX_FDS);
        let mut pipes = PipeTable::new();
        let mut sched = Scheduler::new(crate::scheduler::DEFAULT_QUANTUM_NS);
        let cap = MAX_TOTAL_PIPE_BYTES / 2;

        let [r1, w1] = pipes
            .pipe2_with_capacity(&mut fds, ObjectId::new(1), cap, 0)
            .unwrap();
        let [r2, w2] = pipes
            .pipe2_with_capacity(&mut fds, ObjectId::new(2), cap, 0)
            .unwrap();
        assert_eq!(pipes.total_allocated_bytes(), MAX_TOTAL_PIPE_BYTES);

        // One more byte exceeds MAX_TOTAL_PIPE_BYTES -> ENOMEM.
        assert_eq!(
            pipes.pipe2_with_capacity(&mut fds, ObjectId::new(3), 1, 0),
            Err(Errno::ENOMEM)
        );
        assert_eq!(pipes.total_allocated_bytes(), MAX_TOTAL_PIPE_BYTES);

        // Closing both ends of pipe 1 releases its capacity.
        let _ = pipes.close_fd(&mut fds, r1, &mut sched).unwrap();
        assert_eq!(pipes.total_allocated_bytes(), MAX_TOTAL_PIPE_BYTES);
        let _ = pipes.close_fd(&mut fds, w1, &mut sched).unwrap();
        assert_eq!(pipes.total_allocated_bytes(), cap);

        // New pipe fits again cleanly.
        let [r3, w3] = pipes
            .pipe2_with_capacity(&mut fds, ObjectId::new(3), cap, 0)
            .unwrap();
        assert_eq!(pipes.total_allocated_bytes(), MAX_TOTAL_PIPE_BYTES);
        let _ = pipes.close_fd(&mut fds, r2, &mut sched).unwrap();
        let _ = pipes.close_fd(&mut fds, w2, &mut sched).unwrap();
        let _ = pipes.close_fd(&mut fds, r3, &mut sched).unwrap();
        let _ = pipes.close_fd(&mut fds, w3, &mut sched).unwrap();
        assert_eq!(pipes.total_allocated_bytes(), 0);
    }

    #[test]
    fn pipe_table_default_1mib_rejects_17th_and_custom_budget_works() {
        let mut fds = FDTable::new(crate::fd_table::DEFAULT_MAX_FDS);
        let mut pipes = PipeTable::new();
        assert_eq!(MAX_TOTAL_PIPE_BYTES, 1024 * 1024);
        for _ in 1..=16u64 {
            assert!(pipes.pipe2(&mut fds, 0).is_ok());
        }
        assert_eq!(pipes.pipe2(&mut fds, 0), Err(Errno::ENOMEM));

        let mut custom = PipeTable::with_max_total_bytes(2 * DEFAULT_PIPE_CAPACITY);
        let mut fds2 = FDTable::new(crate::fd_table::DEFAULT_MAX_FDS);
        assert!(custom.pipe2(&mut fds2, 0).is_ok());
        assert!(custom.pipe2(&mut fds2, 0).is_ok());
        assert_eq!(custom.pipe2(&mut fds2, 0), Err(Errno::ENOMEM));
    }

    #[test]
    fn o_direct_pipe_caps_packet_count_in_write_and_epollout() {
        let mut p = Pipe::with_capacity(
            DEFAULT_PIPE_CAPACITY,
            WaitQueueId::new(1),
            WaitQueueId::new(2),
            true,
        )
        .unwrap();
        assert_eq!(p.max_packets(), 16);
        for _ in 0..16 {
            assert_eq!(p.write(&[0x42]), Ok(1));
        }
        assert_eq!(p.packet_count(), 16);
        assert!(p.is_full());
        assert!(!p.write_readiness().contains(PollEvents::WRITABLE));
        assert_eq!(p.write(&[0x43]), Err(PipeWriteError::again()));

        let mut dst = [0u8; 4];
        assert_eq!(p.read(&mut dst), Ok(1));
        assert_eq!(dst[0], 0x42);
        assert_eq!(p.packet_count(), 15);
        assert!(!p.is_full());
        assert!(p.write_readiness().contains(PollEvents::WRITABLE));
        assert_eq!(p.write(&[0x44]), Ok(1));
        assert_eq!(p.packet_count(), 16);
        assert!(p.is_full());
    }

    #[test]
    fn o_direct_pipe_multi_packet_write_stops_at_packet_cap() {
        let mut p = Pipe::with_capacity(
            DEFAULT_PIPE_CAPACITY,
            WaitQueueId::new(1),
            WaitQueueId::new(2),
            true,
        )
        .unwrap();
        assert_eq!(p.max_packets(), 16);
        for _ in 0..15 {
            assert_eq!(p.write(&[0x11]), Ok(1));
        }
        assert_eq!(p.packet_count(), 15);
        assert!(!p.is_full());

        let payload = alloc::vec![0xABu8; 2 * PIPE_BUF];
        assert_eq!(p.write(&payload), Ok(PIPE_BUF));
        assert_eq!(p.packet_count(), 16);
        assert!(p.is_full());
        assert!(!p.write_readiness().contains(PollEvents::WRITABLE));
        assert_eq!(p.write(&[0xCD]), Err(PipeWriteError::again()));

        let mut single = [0u8; 4];
        for _ in 0..15 {
            assert_eq!(p.read(&mut single), Ok(1));
            assert_eq!(single[0], 0x11);
        }
        let mut pkt = alloc::vec![0u8; PIPE_BUF];
        assert_eq!(p.read(&mut pkt), Ok(PIPE_BUF));
        assert!(pkt.iter().all(|&b| b == 0xAB));
        assert_eq!(p.packet_count(), 0);
    }
}
