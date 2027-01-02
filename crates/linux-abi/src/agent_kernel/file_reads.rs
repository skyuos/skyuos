//! `read`, `readv` and `pread64` on files. Other threads can run while the disk works for them.

use super::*;
use crate::file_syscalls::read_range_into_user;
use crate::inotify::InotifyTable;

/// A read from a file that may have to wait for the disk.
///
/// It keeps the file open. So it doesn't matter if another thread closes the descriptor meanwhile,
/// or opens something else in its place.
#[derive(Clone, Debug)]
pub(super) struct FileRead {
    file: OpenFileDesc,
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
        let blocks = blocks_to_wait_for(self.task_runtime.get_mut(&task.tid), || {
            if may_wait {
                self.fs.start_read(read.handle, start, size as u64)
            } else {
                Vec::new()
            }
        });
        if let Some(blocks) = blocks {
            read.blocks = blocks;
            read.buffers.keep_few();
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
        memory.reload(&mut read.buffers)?;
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
        let read = FileRead::new(fds.get(fd)?, handle, offset, buffers)?;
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
        Ok(count.map_or(SyscallOutcome::Yield(0), SyscallOutcome::Return))
    }
}
