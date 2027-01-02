//! Calls on the files in `/proc`, and on the devices in `/dev` that need no object of their own.
//!
//! [`crate::proc_files`] knows what the files of a process look like. This finds out what to fill
//! in. Each `read` does so again, so a file is as new as the last call.

use super::path_calls::file_path;
use super::*;
use crate::file_syscalls::{Statx, S_IFLNK};
use crate::misc_syscalls::{render_proc_node, SystemView, PSEUDO_MAX_RENDER_BYTES};
use crate::proc_files::{
    render_maps, MapsPart, ProcTask, ProcessFile, ProcessState, ProcessView, Processes, SignalSets,
    TextWindow,
};
use crate::process::{EndedLeader, ProcessRecord};
use crate::runtime_syscalls::TASK_COMM_LEN;
use crate::signals::{PendingSignals, SIG_DFL, SIG_IGN};

impl Caller<'_> {
    /// The caller, as `/proc/thread-self` shows it.
    pub(super) fn proc_task(&self) -> ProcTask {
        ProcTask {
            tgid: self.tgid,
            tid: Some(self.tid),
        }
    }
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Returns the processes as `caller` sees them.
    pub(super) fn processes(&self, caller: &Caller<'_>) -> Processes<'_> {
        Processes {
            table: self.procs,
            runtimes: self.task_runtime,
            fs_infos: self.fs_infos,
            reader: caller.proc_task(),
        }
    }

    /// Reads from the open file `fd` of `/proc` or `/dev`. That is at `offset`, or else at the
    /// position of the descriptor, which moves then.
    ///
    /// Returns `None` if other tasks should run now, and the call start over after that.
    pub(super) fn read_pseudo<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        (fd, buf_va, len): (i32, u64, usize),
        offset: Option<u64>,
    ) -> Result<Option<u64>, Errno> {
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?.clone();
        let node = self.pseudo_fs.node_for_ofd(&ofd).ok_or(Errno::EBADF)?;
        if !ofd.flags().is_readable() {
            return Err(Errno::EBADF);
        }
        if !node.is_proc() {
            let read = self.read_device(frame, task, caller, (fd, buf_va, len));
            return read.map(Some);
        }
        if node.is_dir() {
            return Err(Errno::EISDIR);
        }
        // Who may read this was checked for the process that the file was opened for.
        if !self.pseudo_fs.has_process(self.procs, &ofd) {
            return Err(Errno::ESRCH);
        }
        if let PseudoNode::Process(target, ProcessFile::Environ | ProcessFile::Maps) = node {
            // If another program runs there now, the reader may not know its memory.
            let now = self.exec_serial(caller, target);
            if now.is_some() && now != self.pseudo_fs.memory(&ofd) {
                return Ok(Some(0));
            }
        }
        validate_user_range(buf_va, len)?;
        let mut position = match offset {
            Some(_) => None,
            None => Some(ofd.hold_offset()?),
        };
        let start = position.as_ref().map(|position| position.get());
        let start = offset.or(start).unwrap_or(0);
        let len = len.min(PSEUDO_MAX_RENDER_BYTES);
        let text = match node {
            PseudoNode::Process(target, ProcessFile::Maps) => {
                let part = self.render_maps(frame, caller, target, &ofd, (start, len))?;
                if part.is_cut && part.text.is_empty() {
                    return Ok(None);
                }
                part.text
            }
            node => {
                let mut text = TextWindow::new(start, len);
                self.render_node(frame, caller, node, &mut text)?;
                text.into_text()
            }
        };
        self.write_user(frame, caller.addr_space, task.asid(), buf_va, &text)?;
        if let Some(position) = &mut position {
            position.set(start.saturating_add(text.len() as u64));
        }
        Ok(Some(text.len() as u64))
    }

    /// Returns the [`VmMapSet::exec_serial`](crate::vm_mappings::VmMapSet::exec_serial) of `target`,
    /// or `None` if it has ended and has no memory any more.
    pub(super) fn exec_serial(&self, caller: &Caller<'_>, target: ProcTask) -> Option<u64> {
        let tid = self.processes(caller).thread_of(target)?;
        let (_, memory, _) = self.procs.addr_space(self.procs.process(tid)?.addr_space)?;
        Some(memory.exec_serial())
    }

    fn read_device<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        (fd, buf_va, len): (i32, u64, usize),
    ) -> Result<u64, Errno> {
        let asid = task.asid();
        let mut done = 0;
        loop {
            let (va, left) = (buf_va.saturating_add(done as u64), len - done);
            let chunk = left.min(PSEUDO_MAX_RENDER_BYTES);
            // `/dev/null` reads nothing, whatever the buffer is.
            let writable = self.ensure_writable(frame, caller.addr_space, asid, va, chunk);
            let table = self.procs.fd_table_mut(caller.fd_table);
            let (fds, _) = table.ok_or(Errno::EBADF)?;
            let read = (self.pseudo_fs).try_read_fd(frame, asid, fds, fd, va, chunk, self.entropy);
            let error = match read {
                Ok(Some(EntropyIoOutcome::Copied(got))) => {
                    done += got as usize;
                    if got < chunk as u64 || done == len {
                        return Ok(done as u64);
                    }
                    continue;
                }
                Ok(Some(EntropyIoOutcome::WouldBlock)) => Errno::EAGAIN,
                Ok(None) => Errno::EBADF,
                Err(error) => writable.err().unwrap_or(error),
            };
            return if done > 0 {
                Ok(done as u64)
            } else {
                Err(error)
            };
        }
    }

    /// Writes to the open file `fd` of `/proc` or `/dev`.
    pub(super) fn write_pseudo<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        (fd, buf_va, len): (i32, u64, usize),
    ) -> Result<u64, Errno> {
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?;
        let node = self.pseudo_fs.node_for_ofd(ofd);
        let Some(PseudoNode::Process(target, ProcessFile::Comm)) = node else {
            let written = self.pseudo_fs.try_write_fd(fds, fd, buf_va, len)?;
            return written.ok_or(Errno::EBADF);
        };
        if !ofd.flags().is_writable() {
            return Err(Errno::EBADF);
        }
        let mut name = [0; TASK_COMM_LEN - 1];
        let name = &mut name[..len.min(TASK_COMM_LEN - 1)];
        self.ensure_readable(frame, caller.addr_space, task.asid(), buf_va, name.len())?;
        copy_from_user_chunked(frame, task.asid(), buf_va, name, |_, _| Ok(()))?;
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        if !self.pseudo_fs.has_process(self.procs, fds.get(fd)?) {
            return Err(Errno::ESRCH);
        }
        // Only the threads of a process may change its names.
        if target.tgid != caller.tgid {
            return Err(Errno::EINVAL);
        }
        let tid = self.processes(caller).thread_of(target);
        let runtime = tid.and_then(|tid| self.task_runtime.get_mut(&tid));
        runtime.ok_or(Errno::ESRCH)?.set_comm(name);
        Ok(len as u64)
    }

    /// Runs `getdents64` for the open directory `fd` of `/proc` or `/dev`.
    pub(super) fn list_pseudo<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        (fd, buf_va, len): (i32, u64, usize),
    ) -> Result<u64, Errno> {
        self.ensure_writable(frame, caller.addr_space, task.asid(), buf_va, len)?;
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?;
        if !self.pseudo_fs.has_process(self.procs, ofd) {
            return Err(Errno::ENOENT);
        }
        let numbers = match self.pseudo_fs.node_for_ofd(ofd) {
            Some(PseudoNode::ProcDir) => {
                let groups = self.procs.thread_groups();
                groups.map(|(tgid, _)| tgid.get()).collect()
            }
            Some(PseudoNode::Process(target, file)) => self.numbers_in(caller, target, file)?,
            _ => Vec::new(),
        };
        let table = self.procs.fd_table_mut(caller.fd_table);
        let (fds, _) = table.ok_or(Errno::EBADF)?;
        let listed = (self.pseudo_fs).try_getdents64_fd(
            frame,
            task.asid(),
            fds,
            fd,
            buf_va,
            len,
            &numbers,
        )?;
        listed.ok_or(Errno::EBADF)
    }

    /// Returns the numbers that are names in the directory `dir` of `target`.
    fn numbers_in(
        &self,
        caller: &Caller<'_>,
        target: ProcTask,
        dir: ProcessFile,
    ) -> Result<Vec<u32>, Errno> {
        let tid = self.processes(caller).thread_of(target);
        let tid = tid.ok_or(Errno::ENOENT)?;
        Ok(match dir {
            ProcessFile::TaskDir => {
                let group = self.procs.thread_group(target.tgid).ok_or(Errno::ENOENT)?;
                let mut threads = group.threads.clone();
                threads.insert(group.leader_tid);
                threads.into_iter().map(TaskId::get).collect()
            }
            ProcessFile::FdDir => {
                let table = self.procs.process(tid).map(|record| record.fd_table);
                let fds = table.and_then(|table| self.procs.fd_table(table));
                let fds = fds.into_iter().flat_map(|(fds, _)| fds.open_fds());
                fds.map(|(fd, _)| fd as u32).collect()
            }
            _ => Vec::new(),
        })
    }

    /// Returns what `statx` reports for `node`. The files of a process belong to its user, or to
    /// root if others may not look at its memory. The permissions of a link to an open file say what
    /// the file is open for.
    pub(super) fn statx_of_node(&self, caller: &Caller<'_>, node: PseudoNode) -> Statx {
        let mut statx = self.pseudo_fs.statx(node);
        if let PseudoNode::Process(target, file) = node {
            let processes = self.processes(caller);
            let is_public = matches!(file, ProcessFile::Dir | ProcessFile::TaskDir);
            if is_public || processes.is_dumpable(target) {
                let creds = processes.creds_of(target).unwrap_or_default();
                statx.stx_uid = creds.euid;
                statx.stx_gid = creds.egid;
            }
            if let PseudoNode::Process(_, ProcessFile::FdLink(fd)) = node {
                if let Some(flags) = self.flags_of_open_file(caller, target, fd) {
                    let read = if flags.is_readable() { 0o500 } else { 0 };
                    let write = if flags.is_writable() { 0o300 } else { 0 };
                    statx.stx_mode = S_IFLNK as u16 | read | write;
                }
            }
        }
        statx
    }

    fn flags_of_open_file(
        &self,
        caller: &Caller<'_>,
        target: ProcTask,
        fd: i32,
    ) -> Option<OpenFlags> {
        let tid = self.processes(caller).thread_of(target)?;
        let (fds, _) = self.procs.fd_table(self.procs.process(tid)?.fd_table)?;
        Some(fds.get(fd).ok()?.flags())
    }

    fn render_node<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        caller: &Caller<'_>,
        node: PseudoNode,
        out: &mut TextWindow,
    ) -> Result<(), Errno> {
        let PseudoNode::Process(target, file) = node else {
            return render_proc_node(node, &self.system_view(frame), out);
        };
        if let ProcessFile::Cmdline | ProcessFile::Environ = file {
            return self.render_strings(frame, caller, target, file, out);
        }
        let view = self.process_view(caller, target).ok_or(Errno::ESRCH)?;
        view.render(file, out);
        Ok(())
    }

    /// Returns the part `range` (start and length) of `maps`, which is open as `ofd`.
    fn render_maps<F: VerifiedFrame>(
        &mut self,
        frame: &F,
        caller: &Caller<'_>,
        target: ProcTask,
        ofd: &OpenFileDesc,
        range: (u64, usize),
    ) -> Result<MapsPart, Errno> {
        let tid = self.processes(caller).thread_of(target);
        let record = self.procs.process(tid.ok_or(Errno::ESRCH)?);
        let space = record.and_then(|record| self.procs.addr_space(record.addr_space));
        let Some((_, memory, _)) = space else {
            // It has ended.
            return Ok(MapsPart::default());
        };
        let last = self.pseudo_fs.maps_position(ofd);
        let find_path = |file, place: &_| file_path(self.fs, file, place);
        // Each path can take many reads from the disk.
        let sched = &*self.sched;
        let is_late = || sched.current_quantum_expired(frame.monotonic_ns());
        let part = render_maps(memory, range, last, find_path, is_late);
        self.pseudo_fs.set_maps_position(ofd, part.end);
        Ok(part)
    }

    fn system_view<F: VerifiedFrame>(&self, frame: &F) -> SystemView<'_> {
        let monotonic_ns = frame.monotonic_ns();
        let threads = self.task_runtime.keys();
        let running = threads.filter(|&&tid| self.may_run(tid)).count();
        SystemView {
            total_mem_bytes: self.frame_alloc.total_pages() as u64 * PAGE_SIZE,
            free_mem_bytes: self.frame_alloc.free_pages() as u64 * PAGE_SIZE,
            available_mem_bytes: self.frame_alloc.available_pages() as u64 * PAGE_SIZE,
            cached_mem_bytes: self.frame_alloc.cached_pages() as u64 * PAGE_SIZE,
            monotonic_ns,
            busy_ns: self.busy_ns,
            boot_ns: frame.wall_clock_ns().saturating_sub(monotonic_ns),
            threads: self.task_runtime.len(),
            running,
            last_id: self.procs.last_id(),
            uts: self.misc.uts(),
            boot_id: self.misc.boot_id(),
        }
    }

    /// Returns `true` if the thread waits for nothing but the processor.
    fn may_run(&self, tid: TaskId) -> bool {
        let task = self.sched.task(tid);
        task.is_some_and(|task| task.state == TaskState::Runnable)
    }

    fn process_view(&self, caller: &Caller<'_>, target: ProcTask) -> Option<ProcessView<'_>> {
        let processes = self.processes(caller);
        let group = self.procs.thread_group(target.tgid)?;
        let tid = processes.thread_of(target)?;
        let record = self.procs.process(tid).filter(|_| !group.zombie);
        let runtime = self.task_runtime.get(&tid);
        let comm = match (&group.ended_leader, runtime) {
            (_, Some(runtime)) => runtime.comm_bytes(),
            (Some(leader), None) => leader.comm_bytes(),
            (None, None) => b"",
        };
        let state = if record.is_none() {
            ProcessState::Zombie
        } else if self.signals.is_task_stopped(target.tgid, tid) {
            ProcessState::Stopped
        } else if tid == caller.tid || self.may_run(tid) {
            ProcessState::Running
        } else {
            ProcessState::Sleeping
        };
        let usage = self.tg_rusage.get(&target.tgid);
        let (cpu_ns, start_ns, exit_signal) = match target.tid {
            Some(tid) if tid != group.leader_tid => (
                self.thread_cpu_ns(tid),
                runtime.map_or(0, |runtime| runtime.start_ns),
                -1,
            ),
            Some(tid) => (
                self.thread_cpu_ns(tid),
                group.start_ns,
                group.exit_signal as i32,
            ),
            None => (
                self.process_cpu_ns(target.tgid),
                group.start_ns,
                group.exit_signal as i32,
            ),
        };
        let memory = record.and_then(|record| self.procs.addr_space(record.addr_space));
        let fds = record.and_then(|record| self.procs.fd_table(record.fd_table));
        let fs_info = runtime.and_then(|runtime| self.fs_infos.get(runtime.fs_info));
        Some(ProcessView {
            id: tid,
            tgid: target.tgid,
            ppid: Some(group.ppid).filter(|&ppid| ppid != target.tgid),
            pgid: group.pgid,
            sid: group.sid,
            comm,
            state,
            creds: processes.creds_of(target).unwrap_or_default(),
            groups: record.map_or(&[], |record| &record.groups),
            umask: fs_info.map(|info| info.umask),
            threads: group.threads.len(),
            terminal: self.terminal_of(target.tgid),
            cpu_ns,
            children_cpu_ns: usage.map_or(0, |usage| usage.reaped_children_cpu_ns),
            start_ns,
            memory: memory.map(|(_, memory, _)| memory),
            fd_slots: fds.map_or(0, |(fds, _)| fds.max_fds()),
            signals: record.map_or(SignalSets::default(), |record| self.signal_sets(record)),
            exit_signal,
            no_new_privs: runtime.is_some_and(|runtime| runtime.no_new_privs),
            shows_addresses: processes.may_inspect(target),
        })
    }

    fn signal_sets(&self, record: &ProcessRecord) -> SignalSets {
        let pending = |signals: Option<&PendingSignals>| {
            signals.map_or(0, |signals| signals.pending_mask().bits())
        };
        let mut sets = SignalSets {
            thread_pending: pending(self.signals.task_pending(record.task.tid)),
            process_pending: pending(self.signals.group_pending(record.task.tgid)),
            blocked: record.sigmask,
            ..SignalSets::default()
        };
        for signal in 1..=64 {
            let action = self.signals.action(record.sighand, signal);
            match action.map_or(SIG_DFL, |action| action.sa_handler) {
                SIG_DFL => {}
                SIG_IGN => sets.ignored |= 1 << (signal - 1),
                _ => sets.caught |= 1 << (signal - 1),
            }
        }
        sets
    }

    /// Writes the arguments or the environment of `target`, which are in its memory.
    fn render_strings<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        caller: &Caller<'_>,
        target: ProcTask,
        file: ProcessFile,
        out: &mut TextWindow,
    ) -> Result<(), Errno> {
        let tid = self.processes(caller).thread_of(target);
        let record = self.procs.process(tid.ok_or(Errno::ESRCH)?);
        let addr_space = record.map(|record| record.addr_space);
        let memory = addr_space.and_then(|id| Some((id, self.procs.addr_space(id)?)));
        let Some((id, (asid, memory, _))) = memory else {
            // It has ended.
            return Ok(());
        };
        let stack = memory.initial_stack();
        let (args, env) = (
            stack.args_start..stack.env_start,
            stack.env_start..stack.env_end,
        );
        if file == ProcessFile::Environ {
            self.render_memory(frame, (id, asid), env, out);
            return Ok(());
        }
        if args.is_empty() {
            return Ok(());
        }
        let mut last = TextWindow::all();
        self.render_memory(frame, (id, asid), args.end - 1..args.end, &mut last);
        if last.into_text() == [0] {
            self.render_memory(frame, (id, asid), args, out);
            return Ok(());
        }
        // The program has written another text over its arguments, which can go on in the
        // environment. Linux shows no more than a page of it, too.
        let mut title = TextWindow::new(0, PAGE_SIZE as usize);
        self.render_memory(frame, (id, asid), args.start..env.end, &mut title);
        let title = title.into_text();
        let text = title.split_inclusive(|&byte| byte == 0).next();
        out.push(text.unwrap_or_default());
        Ok(())
    }

    /// Writes what is at `range` in the memory of a process, up to where it can't be read.
    fn render_memory<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        (addr_space, asid): (AddrSpaceId, u16),
        mut range: core::ops::Range<u64>,
        out: &mut TextWindow,
    ) {
        range.start += out.skip(range.end - range.start);
        while !range.is_empty() && !out.is_full() {
            let page_end = (range.start & !(PAGE_SIZE - 1)) + PAGE_SIZE;
            let end = page_end.min(range.end);
            let mut bytes = vec![0; (end - range.start) as usize];
            let readable = self.ensure_readable(frame, addr_space, asid, range.start, bytes.len());
            let space = frame.user_space();
            if readable.is_err() || space.copy_from_user(asid, range.start, &mut bytes).is_err() {
                return;
            }
            out.push(&bytes);
            range.start = end;
        }
    }
}

impl EndedLeader {
    /// Returns the name of the thread without the NUL bytes at the end.
    fn comm_bytes(&self) -> &[u8] {
        let end = self.comm.iter().position(|&byte| byte == 0);
        &self.comm[..end.unwrap_or(TASK_COMM_LEN)]
    }
}
