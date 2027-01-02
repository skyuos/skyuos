//! Checks that there is room in the kernel heap for a system call or a page fault, and releases some
//! if there isn't. [`crate::heap`] says why.

use super::*;
use crate::epoll::EPOLL_CTL_ADD;
use crate::fd_table::{F_DUPFD, F_DUPFD_CLOEXEC};
use crate::heap::needs_reserve;
use crate::pty::TIOCGPTPEER;
use crate::signals::is_rt_signal;

/// SnapFS has to hold at least this many bytes for a commit to be worth it.
const MIN_RELEASE: usize = 16 * 1024;
/// While the heap is nearly full, a `poll`, `select` or `readv` can have this many files or buffers,
/// divided by the number of threads. It needs memory for each of them while it waits, and all
/// threads can do that at once.
const MOST_WAITS: usize = 4096;

/// The operation of `flock` that releases a lock.
const LOCK_UN: i32 = 8;

/// What [`release_heap`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Released {
    /// The memory of processes that have ended is free now.
    processes: bool,
    /// SnapFS has committed.
    fs: bool,
}

/// Releases heap that is only needed for a while: finishes to take down the address spaces of
/// processes that have ended, and lets SnapFS commit.
fn release_heap<S: VmSpaceOps, B: BlockIo>(
    procs: &mut ProcessTable,
    space: &mut S,
    frame_alloc: &mut FrameAllocator,
    fs: &mut SnapFs<B>,
    now_ns: u64,
) -> Released {
    let pending = procs.pending_teardown_count();
    // An error stays for the main loop, which tries again.
    let _ = procs.drain_teardowns(space, frame_alloc);
    let held = fs.releasable_heap();
    // If the commit fails, SnapFS reports that with the next change.
    let fs = held >= MIN_RELEASE && fs.release_heap(now_ns).is_ok() && fs.releasable_heap() < held;
    Released {
        processes: procs.pending_teardown_count() < pending,
        fs,
    }
}

/// Returns `true` if the heap has `reserve` bytes, and room for the next commit of SnapFS besides.
fn has_reserve<B: BlockIo>(heap: HeapRoom, fs: &SnapFs<B>, reserve: usize) -> bool {
    let (block, bytes) = fs.commit_heap();
    heap.has(block, bytes) && heap.has(0, reserve.saturating_add(bytes))
}

/// Returns `true` if the system call `nr` has changed nothing when it fails with
/// [`Errno::ENOMEM`], and can need more than [`HEAP_RESERVE`]. Only the call itself finds out how
/// much.
pub(super) const fn is_undone_by_enomem(nr: u64) -> bool {
    matches!(
        nr,
        SYS_BRK
            | SYS_CLONE
            | SYS_CLONE3
            | SYS_EXECVE
            | SYS_FORK
            | SYS_MMAP
            | SYS_MPROTECT
            | SYS_MUNMAP
            | SYS_VFORK
    )
}

impl<F: VerifiedFrame, B: BlockIo, E: EntropySource> AgentKernel<F, B, E> {
    /// Like the function [`release_heap`]. Returns `true` if it has released anything.
    fn release_heap(&mut self) -> bool {
        let now_ns = self.frame.wall_clock_ns();
        let released = release_heap(
            &mut self.procs,
            self.frame.user_space_mut(),
            &mut self.frame_alloc,
            &mut self.fs,
            now_ns,
        );
        if released.processes {
            self.release_unused_files();
            self.file_cache.pages_were_unmapped();
        }
        released != Released::default()
    }

    /// Resolves a page fault. If there is not enough memory, it first releases what it can.
    pub(super) fn resolve_fault(
        &mut self,
        task: &mut Task,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<(), Errno> {
        if !has_reserve(self.heap, &self.fs, PAGING_RESERVE) {
            self.release_heap();
        }
        let resolve = |this: &mut Self, task: &mut Task| {
            resolve_fault_with_state(
                this.sched.cpu_count() > 1,
                &mut this.procs,
                &mut this.frame_alloc,
                &mut this.file_cache,
                &mut this.fs,
                &mut this.frame,
                task,
                fault_addr,
                error_code,
            )
        };
        match resolve(self, task) {
            Err(Errno::ENOMEM) if self.release_heap() => resolve(self, task),
            res => res,
        }
    }

    /// Like [`KernelSyscallDispatch::require_heap`] with [`HEAP_RESERVE`], for a call that goes on
    /// after a wait.
    pub(super) fn require_heap_after_wait(&mut self) -> Result<(), Errno> {
        if has_reserve(self.heap, &self.fs, HEAP_RESERVE)
            || (self.release_heap() && has_reserve(self.heap, &self.fs, HEAP_RESERVE))
        {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Like the function [`release_heap`]. Returns `true` if it has released anything.
    pub(super) fn release_heap<F: VerifiedFrame>(&mut self, frame: &mut F) -> bool {
        let now_ns = frame.wall_clock_ns();
        let space = frame.user_space_mut();
        let released = release_heap(self.procs, space, self.frame_alloc, self.fs, now_ns);
        *self.processes_released |= released.processes;
        released != Released::default()
    }

    /// Fails with [`Errno::ENOMEM`] unless the heap has `reserve` bytes, and room for the next
    /// commit of SnapFS besides. Releases heap if it has to.
    pub(super) fn require_heap<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        reserve: usize,
    ) -> Result<(), Errno> {
        if has_reserve(self.heap, self.fs, reserve)
            || (self.release_heap(frame) && has_reserve(self.heap, self.fs, reserve))
        {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }

    /// Returns `true` if a call that waits for `count` things needs [`HEAP_RESERVE`] for that.
    fn is_large_wait(&self, count: usize) -> bool {
        count.saturating_mul(self.procs.task_count()) > MOST_WAITS
    }

    /// For a `poll` or `select` that is about to wait for `files`: fails like [`Self::require_heap`]
    /// if these are many, and the heap has less than [`HEAP_RESERVE`].
    pub(super) fn require_heap_to_poll<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        files: &[PollFd],
    ) -> Result<(), Errno> {
        let count = files.iter().filter(|file| file.fd >= 0).count();
        if self.is_large_wait(count) {
            self.require_heap(frame, HEAP_RESERVE)
        } else {
            Ok(())
        }
    }

    /// Returns the error of a call that may leave the kernel with more memory in use, for when the
    /// heap has less than [`HEAP_RESERVE`]. Returns `None` for calls that work even then.
    pub(super) fn error_without_heap(&self, fd_id: FdTableId, call: &SyscallArgs) -> Option<Errno> {
        let args = call.args;
        let is_realtime = |signal: u64| is_rt_signal(signal as u32);
        match call.nr {
            SYS_WRITE | SYS_WRITEV | SYS_SENDTO | SYS_SENDMSG | SYS_SENDMMSG => {
                let fds = self.procs.fd_table(fd_id).map(|(fds, _)| fds);
                let kind = fds.and_then(|fds| Some(fds.get(args[0] as i32).ok()?.kind));
                let grows = match kind {
                    Some(OfdKind::File(_) | OfdKind::Unix(_) | OfdKind::Custom(_)) => true,
                    Some(OfdKind::Socket(id)) => {
                        let sockets = self.sockets.as_ref();
                        sockets.is_some_and(|sockets| sockets.needs_heap_to_send(id))
                    }
                    // The others have a buffer of a fixed size, or none.
                    _ => false,
                };
                grows.then_some(Errno::ENOMEM)
            }
            SYS_READV => self
                .is_large_wait(args[2] as usize)
                .then_some(Errno::ENOMEM),
            // For locks, `SYS_FCNTL` has to read the arguments first.
            SYS_FCNTL => {
                let is_dup = matches!(args[1] as i32, F_DUPFD | F_DUPFD_CLOEXEC);
                is_dup.then_some(Errno::ENOMEM)
            }
            // This opens the other end of the terminal.
            SYS_IOCTL => (args[1] as u32 == TIOCGPTPEER).then_some(Errno::ENOMEM),
            SYS_FLOCK => (args[1] as i32 & LOCK_UN == 0).then_some(Errno::ENOLCK),
            SYS_EPOLL_CTL => (args[1] as i32 == EPOLL_CTL_ADD).then_some(Errno::ENOMEM),
            // Other signals are only a bit in a mask.
            SYS_KILL | SYS_TKILL => is_realtime(args[1]).then_some(Errno::EAGAIN),
            SYS_TGKILL => is_realtime(args[2]).then_some(Errno::EAGAIN),
            nr => needs_reserve(nr).then_some(Errno::ENOMEM),
        }
    }
}
