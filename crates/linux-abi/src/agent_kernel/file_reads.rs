//! `read`, `readv` and `pread64` on files. Other threads can run while the disk works for them.

use super::*;
use crate::file_syscalls::read_range_into_user;
use crate::inotify::InotifyTable;

/// A read from a file that may have to wait for the disk.
///
/// It keeps the file open. So it doesn't matter if another thread closes the descriptor meanwhile,
/// or opens something else in its place. While it waits, it counts as one more use of the open file,
/// so that this keeps its locks. Whatever ends the wait has to give that use back.
#[derive(Clone, Debug)]
pub(super) struct FileRead {
    pub file: OpenFileDesc,
    pub handle: ObjHandle,
    /// `None` stands for the offset of the open file, which the read then moves.
    offset: Option<u64>,
    buffers: IoBuffers,
    /// What the read still waits for.
    pub blocks: Vec<BlockId>,
}

impl FileRead {
    /// Fails if `file` isn't open for reading.
    pub(super) fn new(
        file: &OpenFileDesc,
        handle: ObjHandle,
        offset: Option<u64>,
        buffers: IoBuffers,
    ) -> Result<Self, Errno> {
        if !file.flags().is_readable() {
            return Err(Errno::EBADF);
        }
        Ok(Self {
            file: file.clone(),
            handle,
            offset,
            buffers,
            blocks: Vec::new(),
        })
    }
}

/// The parts of the kernel that a [`FileRead`] needs.
pub(super) struct FileReader<'a, B: BlockIo> {
    pub procs: &'a mut ProcessTable,
    pub frame_alloc: &'a mut FrameAllocator,
    pub file_cache: &'a mut FilePageCache,
    pub fs: &'a mut SnapFs<B>,
    pub inotify: &'a mut InotifyTable,
    pub task_runtime: &'a mut BTreeMap<TaskId, TaskRuntimeState>,
    pub pending_syscall: &'a mut BTreeMap<TaskId, PendingSyscall>,
}

impl<B: BlockIo> FileReader<'_, B> {
    /// Starts or goes on with `read`. Returns `None` if it has to wait, which it does only if
    /// `may_wait` is set. Otherwise it keeps the kernel while the disk works.
    pub(super) fn run<F: VerifiedFrame>(
        self,
        frame: &mut F,
        task: &mut Task,
        mut read: FileRead,
        may_wait: bool,
    ) -> Result<Option<u64>, Errno> {
        let size = read.buffers.size();
        if size == 0 {
            return Ok(Some(0));
        }
        let now_ns = frame.wall_clock_ns();
        let changed = Some((read.handle, u64::MAX));
        let (shared, space) = (&mut self.file_cache.shared, frame.user_space_mut());
        shared.save(self.procs, space, self.fs, now_ns, changed)?;

        let start = read.offset.unwrap_or_else(|| read.file.offset());
        // The program could change its array of buffers during the wait, so a read keeps them all.
        // If there are too many for that, it doesn't wait.
        let may_wait = may_wait && read.buffers.are_few();
        let blocks = blocks_to_wait_for(self.task_runtime.get_mut(&task.tid), || {
            if may_wait {
                self.fs.start_read(read.handle, start, size as u64)
            } else {
                Vec::new()
            }
        });
        if let Some(blocks) = blocks {
            read.blocks = blocks;
            let pending = PendingSyscall::FileRead(Box::new(read));
            self.pending_syscall.insert(task.tid, pending);
            task.state = TaskState::Blocked;
            return Ok(None);
        }

        let end = self.fs.getattr(read.handle).map_err(Errno::from)?.size;
        let left = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
        let as_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.addr_space;
        let mut memory = UserMemory {
            frame,
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            as_id,
            asid: task.asid(),
        };
        let mut done = 0;
        while done < size.min(left) {
            let chunk = (size.min(left) - done).min(MAX_IO_CHUNK);
            let Some((va, len)) = read.buffers.parts(done, chunk).next() else {
                break;
            };
            let got = memory.make_writable(va, len).and_then(|()| {
                let (frame, fs) = (&mut *memory.frame, &mut *memory.fs);
                let offset = start + done as u64;
                let no_preemption = &mut |_: &mut F, _| Ok(());
                read_range_into_user(frame, task, fs, read.handle, offset, va, len, no_preemption)
            });
            match got {
                Ok(got) => {
                    done += got as usize;
                    if (got as usize) < len {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(err) => return Err(err),
            }
        }
        if done > 0 {
            if read.offset.is_none() {
                read.file.hold_offset()?.set(start + done as u64);
            }
            self.inotify.log_open_file(IN_ACCESS, &read.file);
        }
        Ok(Some(done as u64))
    }
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Reads from the file `handle`, which is open as `fd`, to `buffers`.
    pub(super) fn read_file<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        (fd, handle): (i32, ObjHandle),
        offset: Option<u64>,
        buffers: IoBuffers,
    ) -> Result<SyscallOutcome, Errno> {
        let fd_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.fd_table;
        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
        let file = fds.get(fd)?.clone();
        let read = FileRead::new(&file, handle, offset, buffers)?;
        let reader = FileReader {
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            inotify: &mut self.events.inotify,
            task_runtime: self.task_runtime,
            pending_syscall: self.pending_syscall,
        };
        let count = reader.run(frame, task, read, true)?;
        if count.is_none() {
            self.file_locks.retain_ofd(file.lock_id);
        }
        Ok(count.map_or(SyscallOutcome::Yield(0), SyscallOutcome::Return))
    }
}

impl<F: VerifiedFrame, B: BlockIo, E: EntropySource> AgentKernel<F, B, E> {
    /// Goes on with a read that has waited. It waits again only if there is no signal.
    pub(super) fn resume_file_read(
        &mut self,
        task: &mut Task,
        read: FileRead,
        has_signal: bool,
    ) -> Result<Option<u64>, Errno> {
        let file = read.file.clone();
        let mut latch = EventLatchingFrame {
            inner: &mut self.frame,
            deferred_events: &mut self.deferred_events,
        };
        let reader = FileReader {
            procs: &mut self.procs,
            frame_alloc: &mut self.frame_alloc,
            file_cache: &mut self.file_cache,
            fs: &mut self.fs,
            inotify: &mut self.events.inotify,
            task_runtime: &mut self.task_runtime,
            pending_syscall: &mut self.pending_syscall,
        };
        // As in Linux, signals come after the read.
        let result = reader.run(&mut latch, task, read, !has_signal);
        if !matches!(result, Ok(None)) {
            // The file may have been closed and deleted meanwhile.
            self.end_file_read(&file);
            self.release_unused_files();
        }
        result
    }

    /// Forgets the call that `tid` waits in, because the thread is gone.
    pub(super) fn forget_pending_call(&mut self, tid: TaskId) {
        if let Some(PendingSyscall::FileRead(read)) = self.pending_syscall.remove(&tid) {
            self.end_file_read(&read.file);
        }
    }

    /// Gives back the use of `file` by a read that has waited.
    fn end_file_read(&mut self, file: &OpenFileDesc) {
        let mut hook = KernelOfdHook {
            pseudo_fs: &mut self.pseudo_fs,
            pipes: &mut self.pipes,
            events: &mut self.events,
            epolls: &mut self.epolls,
            sockets: self.sockets.as_mut(),
            sched: &mut self.sched,
            file_locks: &mut self.file_locks,
        };
        hook.release_ofd(file);
    }

    /// Returns the reads that wait for the disk. They still use their files.
    pub(super) fn waiting_file_reads(&self) -> impl Iterator<Item = &FileRead> {
        file_reads_in(&self.pending_syscall)
    }
}

/// Returns the calls that [`AgentKernel::waiting_file_reads`] returns.
pub(super) fn file_reads_in(
    pending: &BTreeMap<TaskId, PendingSyscall>,
) -> impl Iterator<Item = &FileRead> {
    pending.values().filter_map(|pending| match pending {
        PendingSyscall::FileRead(read) => Some(&**read),
        _ => None,
    })
}
