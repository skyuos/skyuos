//! The system calls on `AF_UNIX` sockets. [`crate::unix_socket`] has the sockets themselves.

use net_core::SOL_SOCKET;

use super::*;
use crate::file_syscalls::{create_socket_file, find_socket_file};
use crate::socket_syscalls::{
    parse_accept4_flags, parse_socket_type_flags, MSG_DONTWAIT, MSG_PEEK,
};
use crate::unix_socket::{
    control_messages, ControlMessage, HeldFiles, UnixAddress, UnixCred, UnixKind, UnixReceive,
    UnixReceived, UnixSend, UnixTable, UnixTarget, UnixWait, AF_UNSPEC, CMSG_HEADER_SIZE,
    MAX_MESSAGE_FILES, SCM_CREDENTIALS, SCM_RIGHTS,
};

const MSG_OOB: u32 = 0x1;
const MSG_CTRUNC: u32 = 0x8;
const MSG_WAITALL: u32 = 0x100;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

/// `sizeof(struct sockaddr_storage)`.
const MAX_ADDRESS: usize = 128;
/// Most bytes of control messages in a call.
const MAX_CONTROL: usize = 64 * 1024;
/// Most bytes that a call transfers.
const MAX_TRANSFER: usize = 0x7fff_f000;

/// `SIOCINQ`, the same as `FIONREAD`.
const SIOCINQ: u32 = 0x541b;
const SIOCOUTQ: u32 = 0x5411;

/// The buffers of a call that may have to wait.
#[derive(Clone, Debug)]
pub(super) struct IoBuffers {
    /// Address and size of each. Empty while the call waits if there are many.
    parts: Vec<(u64, usize)>,
    /// Address and length of the program's array of them, if it has one.
    array: Option<(u64, usize)>,
    /// Size of all of them together. No call transfers more than [`MAX_TRANSFER`].
    size: usize,
}

impl IoBuffers {
    /// Most buffers that a waiting call keeps.
    const MOST_KEPT: usize = 8;

    fn new(mut parts: Vec<(u64, usize)>, array: Option<(u64, usize)>) -> Self {
        let mut size = 0;
        for (_, len) in &mut parts {
            *len = (*len).min(MAX_TRANSFER - size);
            size += *len;
        }
        Self { parts, array, size }
    }

    pub(super) fn one(va: u64, len: usize) -> Self {
        Self::new(vec![(va, len)], None)
    }

    pub(super) const fn size(&self) -> usize {
        self.size
    }

    #[cfg(test)]
    pub(super) const fn kept(&self) -> usize {
        self.parts.capacity()
    }

    /// Returns address and size of each part that has some of the `len` bytes from `at` on.
    pub(super) fn parts(&self, at: usize, len: usize) -> impl Iterator<Item = (u64, usize)> + '_ {
        let (mut skip, mut left) = (at, len);
        self.parts.iter().filter_map(move |&(va, size)| {
            let skipped = skip.min(size);
            skip -= skipped;
            let len = left.min(size - skipped);
            left -= len;
            (len > 0).then(|| (va.saturating_add(skipped as u64), len))
        })
    }

    /// Prepares for a wait. Many calls can wait at once, so together their buffers could fill the
    /// kernel's memory. If there are more than a few, [`UserMemory::reload`] reads them again.
    pub(super) fn keep_few(&mut self) {
        if !self.are_few() {
            self.parts = Vec::new();
        }
    }

    /// Returns `true` if [`Self::keep_few`] keeps them all.
    pub(super) fn are_few(&self) -> bool {
        self.array.is_none() || self.parts.len() <= Self::MOST_KEPT
    }
}

/// Where a program wants an address, and the pointer to its size.
#[derive(Clone, Copy, Debug)]
struct AddressOut {
    va: u64,
    len_va: u64,
}

/// A call on a socket that may have to wait.
#[derive(Clone, Debug)]
pub(super) struct UnixIo {
    fd: i32,
    id: ObjectId,
    op: UnixOp,
    dont_wait: bool,
    /// When `SO_RCVTIMEO` or `SO_SNDTIMEO` ends the wait.
    deadline_ns: Option<u64>,
}

impl UnixIo {
    fn new(fd: i32, id: ObjectId, op: UnixOp, dont_wait: bool) -> Self {
        Self {
            fd,
            id,
            op,
            dont_wait,
            deadline_ns: None,
        }
    }

    /// Returns `true` if the call runs again after a handler with `SA_RESTART`.
    pub(super) fn restarts_after_handler(&self) -> bool {
        self.deadline_ns.is_none()
    }

    #[cfg(test)]
    pub(super) fn kept_buffers(&self) -> usize {
        match &self.op {
            UnixOp::Send(send) => send.buffers.kept(),
            UnixOp::Receive(receive) => receive.buffers.kept(),
            _ => 0,
        }
    }
}

#[derive(Clone, Debug)]
enum UnixOp {
    Accept {
        address: AddressOut,
        flags: (OpenFlags, FdFlags),
    },
    Connect(UnixTarget),
    Send(SendIo),
    Receive(ReceiveIo),
}

#[derive(Clone, Debug)]
struct SendIo {
    buffers: IoBuffers,
    /// The error is for after the checks that come first.
    target: Option<Result<UnixTarget, Errno>>,
    /// Address and size of the control messages, until the call reads them.
    control: Option<(u64, usize)>,
    /// Who the message claims to be from, if it does.
    cred: Option<UnixCred>,
    /// The files to pass, until the message has them.
    files: Option<HeldFiles>,
    done: usize,
    has_waited: bool,
}

#[derive(Clone, Debug)]
struct ReceiveIo {
    buffers: IoBuffers,
    how: UnixReceive,
    got: UnixReceived,
    out: ReceiveOut,
}

/// What a call stores besides the data.
#[derive(Clone, Copy, Debug)]
enum ReceiveOut {
    Nothing,
    Address(AddressOut),
    Message {
        va: u64,
        header: MsgHdr,
        cloexec: bool,
    },
}

/// Whether a call is done.
enum Progress {
    Done(u64),
    Wait(UnixWait),
}

/// The memory of the calling program.
pub(super) struct UserMemory<'a, F: VerifiedFrame, B: BlockIo> {
    pub frame: &'a mut F,
    pub procs: &'a mut ProcessTable,
    pub frame_alloc: &'a mut FrameAllocator,
    pub file_cache: &'a mut FilePageCache,
    pub fs: &'a mut SnapFs<B>,
    pub as_id: AddrSpaceId,
    pub asid: u16,
}

impl<F: VerifiedFrame, B: BlockIo> UserMemory<'_, F, B> {
    pub(super) fn read(&mut self, va: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        ensure_user_readable_any(
            self.frame,
            self.procs,
            self.frame_alloc,
            self.file_cache,
            self.fs,
            self.as_id,
            self.asid,
            va,
            bytes.len(),
        )?;
        copy_from_user_chunked(self.frame, self.asid, va, bytes, |_, _| Ok(()))
    }

    /// Fails if the program can't write to the `len` bytes at `va`.
    pub(super) fn make_writable(&mut self, va: u64, len: usize) -> Result<(), Errno> {
        ensure_user_writable_any(
            self.frame,
            self.procs,
            self.frame_alloc,
            self.file_cache,
            self.fs,
            self.as_id,
            self.asid,
            va,
            len,
        )
    }

    fn write(&mut self, va: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.make_writable(va, bytes.len())?;
        copy_to_user_chunked(self.frame, self.asid, va, bytes, |_, _| Ok(()))
    }

    /// Reads the array of `count` buffers at `va`.
    pub(super) fn read_buffers(&mut self, va: u64, count: usize) -> Result<IoBuffers, Errno> {
        let mut raw = vec![0; count * IOVEC_SIZE];
        if count > 0 {
            self.read(va, &mut raw)?;
        }
        let parts = raw.as_chunks::<IOVEC_SIZE>().0.iter().map(|raw| {
            let [va, len] = [0, 8].map(|at| {
                let word = raw[at..].first_chunk();
                u64::from_le_bytes(word.copied().unwrap_or_default())
            });
            let len = i64::try_from(len).map_err(|_| Errno::EINVAL)?;
            Ok::<_, Errno>((va, len as usize))
        });
        Ok(IoBuffers::new(
            parts.collect::<Result<_, _>>()?,
            Some((va, count)),
        ))
    }

    /// Reads the buffers again that [`IoBuffers::keep_few`] has dropped. Fails if the program has
    /// changed their size.
    pub(super) fn reload(&mut self, buffers: &mut IoBuffers) -> Result<(), Errno> {
        if let Some((va, count)) = buffers.array.filter(|_| buffers.parts.is_empty()) {
            let size = buffers.size;
            *buffers = self.read_buffers(va, count)?;
            if buffers.size != size {
                return Err(Errno::EFAULT);
            }
        }
        Ok(())
    }

    /// Fills `bytes` from `buffers`, starting at the position `at` in them.
    fn read_at(
        &mut self,
        buffers: &IoBuffers,
        at: usize,
        mut bytes: &mut [u8],
    ) -> Result<(), Errno> {
        for (va, len) in buffers.parts(at, bytes.len()) {
            let (part, rest) = bytes.split_at_mut(len);
            self.read(va, part)?;
            bytes = rest;
        }
        Ok(())
    }

    /// Stores `bytes` in `buffers`, starting at the position `at` in them.
    pub(super) fn write_at(
        &mut self,
        buffers: &IoBuffers,
        at: usize,
        mut bytes: &[u8],
    ) -> Result<(), Errno> {
        for (va, len) in buffers.parts(at, bytes.len()) {
            let (part, rest) = bytes.split_at(len);
            self.write(va, part)?;
            bytes = rest;
        }
        Ok(())
    }

    /// Stores an address, cut to the size that the program gives, and its true size.
    fn write_address(&mut self, out: AddressOut, address: &[u8]) -> Result<(), Errno> {
        if out.va == 0 {
            return Ok(());
        }
        let mut size = [0; 4];
        self.read(out.len_va, &mut size)?;
        let size = usize::try_from(i32::from_le_bytes(size)).map_err(|_| Errno::EINVAL)?;
        self.write(out.va, &address[..size.min(address.len())])?;
        self.write(out.len_va, &(address.len() as u32).to_le_bytes())
    }
}

/// The parts of the kernel that a call on a socket needs.
pub(super) struct UnixKernel<'a, B: BlockIo> {
    pub procs: &'a mut ProcessTable,
    pub frame_alloc: &'a mut FrameAllocator,
    pub file_cache: &'a mut FilePageCache,
    pub fs: &'a mut SnapFs<B>,
    pub hook: KernelOfdHook<'a>,
    pub pending_syscall: &'a mut BTreeMap<TaskId, PendingSyscall>,
}

impl<B: BlockIo> UnixKernel<'_, B> {
    fn table(&mut self) -> &mut UnixTable {
        &mut self.hook.events.unix
    }

    /// Goes on with `io`. Returns `None` if it has to wait. `interrupted` is set if a signal ends
    /// the wait.
    pub(super) fn run<F: VerifiedFrame>(
        mut self,
        frame: &mut F,
        task: &mut Task,
        mut io: UnixIo,
        interrupted: bool,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let (fd_table, _) = self.places(tid)?;
        let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(io.fd)?;
        // Another thread may have closed the file during the wait.
        if ofd.kind != OfdKind::Unix(io.id) {
            return Err(Errno::EBADF);
        }
        let nonblock = io.dont_wait || ofd.flags().contains(OpenFlags::NONBLOCK);
        self.table().remove_waiter(tid);
        let progress = match &mut io.op {
            UnixOp::Accept { address, flags } => {
                self.accept(frame, task, io.id, *address, *flags, nonblock)?
            }
            UnixOp::Connect(target) => {
                let cred = effective_cred(self.procs, tid)?;
                match self.table().connect(io.id, Some(target), cred)? {
                    Some(wait) => Progress::Wait(wait),
                    None => Progress::Done(0),
                }
            }
            UnixOp::Send(send) => self.send(frame, task, io.id, send)?,
            UnixOp::Receive(receive) => {
                receive.how.nonblock = nonblock;
                self.receive(frame, task, io.id, receive)?
            }
        };
        let wait = match progress {
            Progress::Done(result) => return Ok(Some(result)),
            Progress::Wait(wait) => wait,
        };
        let now_ns = frame.monotonic_ns();
        if io.deadline_ns.is_none() && !nonblock {
            let is_send = wait != UnixWait::Input;
            let timeout = self.table().timeout_ns(io.id, is_send)?;
            io.deadline_ns = timeout.map(|timeout| now_ns.saturating_add(timeout));
        }
        let ended = if nonblock || io.deadline_ns.is_some_and(|deadline| deadline <= now_ns) {
            Some(Errno::EAGAIN)
        } else {
            interrupted.then_some(Errno::EINTR)
        };
        if let Some(errno) = ended {
            // It returns what it has done before.
            return match &mut io.op {
                UnixOp::Send(send) if send.done > 0 => Ok(Some(send.done as u64)),
                UnixOp::Receive(receive) if receive.got.done > 0 => {
                    self.finish_receive(frame, task, receive).map(Some)
                }
                _ => Err(errno),
            };
        }
        self.table().add_waiter(io.id, wait, tid)?;
        let sched = &mut *self.hook.sched;
        if let Some(deadline_ns) = io.deadline_ns {
            let left = deadline_ns - now_ns;
            let left = TimeSpec {
                tv_sec: (left / NSEC_PER_SEC) as i64,
                tv_nsec: (left % NSEC_PER_SEC) as i64,
            };
            sched.sleep_timeout(frame, tid, left, Errno::ETIMEDOUT)?;
        } else {
            sched.block_task(tid)?;
        }
        match &mut io.op {
            UnixOp::Send(send) => send.buffers.keep_few(),
            UnixOp::Receive(receive) => receive.buffers.keep_few(),
            UnixOp::Accept { .. } | UnixOp::Connect(_) => {}
        }
        self.pending_syscall
            .insert(tid, PendingSyscall::UnixIo(Box::new(io)));
        task.state = TaskState::Blocked;
        Ok(None)
    }

    fn places(&self, tid: TaskId) -> Result<(FdTableId, AddrSpaceId), Errno> {
        let rec = self.procs.process(tid).ok_or(Errno::ESRCH)?;
        Ok((rec.fd_table, rec.addr_space))
    }

    fn memory<'a, F: VerifiedFrame>(
        &'a mut self,
        frame: &'a mut F,
        task: &Task,
    ) -> Result<UserMemory<'a, F, B>, Errno> {
        let (_, as_id) = self.places(task.tid)?;
        Ok(UserMemory {
            frame,
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            as_id,
            asid: task.asid(),
        })
    }

    fn accept<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        id: ObjectId,
        out: AddressOut,
        flags: (OpenFlags, FdFlags),
        nonblock: bool,
    ) -> Result<Progress, Errno> {
        self.table().check_accept(id)?;
        let (fd_table, _) = self.places(task.tid)?;
        let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        if fds.len() >= fds.max_fds() {
            return Err(Errno::EMFILE);
        }
        let Some(accepted) = self.table().accept(id, nonblock)? else {
            return Ok(Progress::Wait(UnixWait::Input));
        };
        let address = self.table().peer_address(accepted)?;
        let written = self.memory(frame, task)?.write_address(out, &address);
        let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        let added = written.and_then(|()| add_socket(fds, accepted, flags));
        if added.is_err() {
            self.table().release(accepted);
        }
        Ok(Progress::Done(added? as u64))
    }

    fn send<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        id: ObjectId,
        io: &mut SendIo,
    ) -> Result<Progress, Errno> {
        self.table().start_send(id)?;
        let caller = real_cred(self.procs, task.tid)?;
        if let Some(control) = io.control.take() {
            // Only once, because another thread may use the descriptors for other files during a
            // wait.
            let (files, cred) = self.read_control(frame, task, control)?;
            io.cred = cred;
            io.files = self.hold_files(files)?;
        }
        if !self.table().is_stream(id) {
            self.table().name_sender(id)?;
        }
        let loaded = self.memory(frame, task)?.reload(&mut io.buffers);
        let mut files = io.files.as_deref().cloned().unwrap_or_default();
        let mut send = UnixSend {
            len: io.buffers.size(),
            has_address: io.target.is_some(),
            target: None,
            caller,
            cred: io.cred,
            files: &mut files,
            done: io.done,
            has_waited: io.has_waited,
        };
        let sent = loaded.and_then(|()| self.send_message(frame, task, id, io, &mut send));
        let has_waited = send.has_waited;
        io.done = send.done;
        io.has_waited = true;
        if files.is_empty() {
            if let Some(held) = io.files.take() {
                self.table().hand_over_files(&held, has_waited);
            }
        }
        match sent {
            Ok(Some(wait)) => Ok(Progress::Wait(wait)),
            Err(err) if io.done == 0 => Err(err),
            _ => Ok(Progress::Done(io.done as u64)),
        }
    }

    fn send_message<'a, F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        id: ObjectId,
        io: &'a SendIo,
        send: &mut UnixSend<'a>,
    ) -> Result<Option<UnixWait>, Errno> {
        if let Some(wait) = self.table().check_send(id, send)? {
            return Ok(Some(wait));
        }
        send.target = match &io.target {
            Some(target) if self.table().is_datagram(id)? => {
                Some(target.as_ref().map_err(|err| *err)?)
            }
            _ => None,
        };
        let (_, as_id) = self.places(task.tid)?;
        let mut memory = UserMemory {
            frame,
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            as_id,
            asid: task.asid(),
        };
        let table = &mut self.hook.events.unix;
        table.send(id, send, &mut |at, part| {
            memory.read_at(&io.buffers, at, part)
        })
    }

    /// Reads the control messages at the address and with the size `control`.
    fn read_control<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        control: (u64, usize),
    ) -> Result<(Vec<OpenFileDesc>, Option<UnixCred>), Errno> {
        let (mut files, mut cred) = (Vec::new(), None);
        let (va, len) = control;
        if len == 0 {
            return Ok((files, cred));
        }
        if len > MAX_CONTROL {
            return Err(Errno::ENOBUFS);
        }
        let mut raw = vec![0; len];
        self.memory(frame, task)?.read(va, &mut raw)?;
        let (fd_table, _) = self.places(task.tid)?;
        for message in control_messages(&raw) {
            match message? {
                ControlMessage::Files(fds) => {
                    if files.len() + fds.len() > MAX_MESSAGE_FILES {
                        return Err(Errno::EINVAL);
                    }
                    let (table, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
                    for fd in fds {
                        files.push(table.get(fd)?.clone());
                    }
                }
                ControlMessage::Cred(claimed) => {
                    self.check_cred(task, claimed)?;
                    cred = Some(claimed);
                }
            }
        }
        Ok((files, cred))
    }

    /// Checks if a program may send a message as `claimed`.
    fn check_cred(&self, task: &Task, claimed: UnixCred) -> Result<(), Errno> {
        if claimed.uid == u32::MAX || claimed.gid == u32::MAX {
            return Err(Errno::EINVAL);
        }
        let own = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.creds;
        let is_own = claimed.pid == task.tgid.get() as i32
            && [own.uid, own.euid, own.suid].contains(&claimed.uid)
            && [own.gid, own.egid, own.sgid].contains(&claimed.gid);
        if !is_own && own.euid != 0 {
            return Err(Errno::EPERM);
        }
        let pid = u32::try_from(claimed.pid).ok().and_then(TaskId::new);
        let exists = pid.is_some_and(|pid| self.procs.process(pid).is_some());
        exists.then_some(()).ok_or(Errno::ESRCH)
    }

    /// Keeps `files` open for a call that sends them.
    fn hold_files(&mut self, files: Vec<OpenFileDesc>) -> Result<Option<HeldFiles>, Errno> {
        self.table().check_file_room(files.len())?;
        for (count, file) in files.iter().enumerate() {
            if let Err(err) = self.hook.retain_ofd(file) {
                self.release_files(&files[..count]);
                return Err(err);
            }
        }
        Ok((!files.is_empty()).then(|| self.table().hold_files(files)))
    }

    fn release_files(&mut self, files: &[OpenFileDesc]) {
        for file in files {
            self.hook.release_ofd(file);
        }
    }

    fn receive<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        id: ObjectId,
        io: &mut ReceiveIo,
    ) -> Result<Progress, Errno> {
        let (_, as_id) = self.places(task.tid)?;
        let mut memory = UserMemory {
            frame: &mut *frame,
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            as_id,
            asid: task.asid(),
        };
        let loaded = memory.reload(&mut io.buffers);
        let table = &mut self.hook.events.unix;
        let buffers = &io.buffers;
        let mut store = |at, part: &_| memory.write_at(buffers, at, part);
        let received = loaded.and_then(|()| table.receive(id, &io.how, &mut io.got, &mut store));
        match received {
            Ok(true) => Ok(Progress::Wait(UnixWait::Input)),
            Err(err) if io.got.done == 0 => Err(err),
            _ => Ok(Progress::Done(self.finish_receive(frame, task, io)?)),
        }
    }

    /// Stores the address and the control messages of what was received, and returns its length.
    fn finish_receive<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        io: &mut ReceiveIo,
    ) -> Result<u64, Errno> {
        let got = &mut io.got;
        let result = got.full_len.unwrap_or(got.done) as u64;
        let mut files = core::mem::take(&mut got.files);
        let mut most_files = usize::MAX;
        if io.how.peek {
            if !self.table().has_heap_to_copy_files() {
                most_files = 0;
            }
            // The message still has them.
            let mut counted = files.iter().map(|file| self.hook.retain_ofd(file));
            let count = counted.position(|result| result.is_err());
            files.truncate(count.unwrap_or(files.len()));
        }
        let address = got.address.take().unwrap_or_default();
        let stored = match io.out {
            ReceiveOut::Nothing => Ok(()),
            ReceiveOut::Address(out) => {
                let mut memory = self.memory(frame, task)?;
                memory.write_address(out, &address)
            }
            ReceiveOut::Message {
                va,
                header,
                cloexec,
            } => {
                let mut header = header;
                header.msg_flags = if got.is_truncated {
                    MSG_TRUNC as i32
                } else {
                    0
                };
                let cred = got.cred;
                self.store_message(
                    frame,
                    task,
                    va,
                    &mut header,
                    &address,
                    cred,
                    cloexec,
                    &mut files,
                    most_files,
                )
            }
        };
        self.release_files(&files);
        stored?;
        Ok(result)
    }

    /// Stores what `recvmsg` returns besides the data. Takes the files from `files` that the
    /// program gets, which are at most `most_files`.
    #[allow(clippy::too_many_arguments)]
    fn store_message<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        va: u64,
        header: &mut MsgHdr,
        address: &[u8],
        cred: Option<UnixCred>,
        cloexec: bool,
        files: &mut Vec<OpenFileDesc>,
        most_files: usize,
    ) -> Result<(), Errno> {
        let start = header.msg_control;
        let room = if start == 0 { 0 } else { header.msg_controllen };
        let mut room = usize::try_from(room).unwrap_or(usize::MAX);
        let mut at = start;
        let mut is_cut = false;
        if let Some(cred) = cred {
            let mut message = control_header(UnixCred::SIZE, SCM_CREDENTIALS).to_vec();
            message.extend(cred.to_bytes());
            is_cut = room < message.len();
            if room >= CMSG_HEADER_SIZE {
                message.truncate(room);
                let len = (message.len() as u64).to_le_bytes();
                message[..8].copy_from_slice(&len);
                self.memory(frame, task)?.write(at, &message)?;
                let used = room.min(message.len().next_multiple_of(8));
                room -= used;
                at += used as u64;
            }
        }
        if !files.is_empty() {
            let (fd_table, _) = self.places(task.tid)?;
            let fd_flags = if cloexec {
                header.msg_flags |= MSG_CMSG_CLOEXEC as i32;
                FdFlags::CLOEXEC
            } else {
                FdFlags::EMPTY
            };
            let most = (room.saturating_sub(CMSG_HEADER_SIZE) / 4).min(most_files);
            let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
            let count = files.len().min(most).min(fds.max_fds() - fds.len());
            is_cut |= count < files.len();
            if count > 0 {
                let mut message = control_header(4 * count, SCM_RIGHTS).to_vec();
                // Don't give the program files if it can't learn their numbers.
                message.resize(CMSG_HEADER_SIZE + 4 * count, 0);
                self.memory(frame, task)?.write(at, &message)?;
                message.truncate(CMSG_HEADER_SIZE);
                let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
                for file in files.drain(..count) {
                    let fd = fds.alloc(file, fd_flags)?;
                    message.extend(fd.to_le_bytes());
                }
                self.memory(frame, task)?.write(at, &message)?;
                at += room.min(message.len().next_multiple_of(8)) as u64;
            }
        } else if cloexec {
            header.msg_flags |= MSG_CMSG_CLOEXEC as i32;
        }
        if is_cut {
            header.msg_flags |= MSG_CTRUNC as i32;
        }
        header.msg_controllen = at - start;
        let mut memory = self.memory(frame, task)?;
        if header.msg_name != 0 {
            let size = usize::try_from(header.msg_namelen as i32).map_err(|_| Errno::EINVAL)?;
            memory.write(header.msg_name, &address[..size.min(address.len())])?;
            header.msg_namelen = address.len() as u32;
        }
        memory.write(va, &header.to_le_bytes())
    }
}

/// Returns the `struct cmsghdr` of a message with `len` bytes of data.
fn control_header(len: usize, kind: i32) -> [u8; CMSG_HEADER_SIZE] {
    let mut header = [0; CMSG_HEADER_SIZE];
    header[..8].copy_from_slice(&((CMSG_HEADER_SIZE + len) as u64).to_le_bytes());
    header[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
    header[12..].copy_from_slice(&kind.to_le_bytes());
    header
}

/// Adds a descriptor of the socket `id`.
fn add_socket(
    fds: &mut FDTable,
    id: ObjectId,
    (status, flags): (OpenFlags, FdFlags),
) -> Result<i32, Errno> {
    fds.alloc(OpenFileDesc::new(OfdKind::Unix(id), status), flags)
}

/// Who the kernel says a process is in a connection.
fn effective_cred(procs: &ProcessTable, tid: TaskId) -> Result<UnixCred, Errno> {
    let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
    Ok(UnixCred {
        pid: rec.task.tgid.get() as i32,
        uid: rec.creds.euid,
        gid: rec.creds.egid,
    })
}

/// Who the kernel says a process is in a message.
fn real_cred(procs: &ProcessTable, tid: TaskId) -> Result<UnixCred, Errno> {
    let creds = procs.process(tid).ok_or(Errno::ESRCH)?.creds;
    Ok(UnixCred {
        uid: creds.uid,
        gid: creds.gid,
        ..effective_cred(procs, tid)?
    })
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    fn unix_kernel(&mut self) -> UnixKernel<'_, B> {
        UnixKernel {
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            hook: KernelOfdHook {
                pseudo_fs: self.pseudo_fs,
                pipes: self.pipes,
                events: self.events,
                epolls: self.epolls,
                sockets: self.sockets.as_deref_mut(),
                sched: self.sched,
                file_locks: self.file_locks,
            },
            pending_syscall: self.pending_syscall,
        }
    }

    /// Returns the socket that `fd` refers to, if it is an `AF_UNIX` one.
    pub(super) fn unix_socket(
        &self,
        fd_table: FdTableId,
        fd: u64,
    ) -> Result<Option<ObjectId>, Errno> {
        let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        Ok(match fds.get(fd as i32)?.kind {
            OfdKind::Unix(id) => Some(id),
            _ => None,
        })
    }

    fn start_unix_io<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        io: UnixIo,
    ) -> Result<SyscallOutcome, Errno> {
        Ok(match self.unix_kernel().run(frame, task, io, false)? {
            Some(result) => SyscallOutcome::Return(result),
            None => SyscallOutcome::Yield(0),
        })
    }

    /// Runs `read`, `readv`, `write` or `writev`.
    pub(super) fn read_or_write_unix<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        fd: i32,
        id: ObjectId,
        is_read: bool,
        buffers: IoBuffers,
    ) -> Result<SyscallOutcome, Errno> {
        let op = if is_read {
            receive_op(buffers, 0, ReceiveOut::Nothing)
        } else {
            send_op(buffers, None, (0, 0))
        };
        if let UnixOp::Receive(ReceiveIo { how, .. }) = &op {
            if how.size == 0 {
                return Ok(SyscallOutcome::Return(0));
            }
        }
        self.start_unix_io(frame, task, UnixIo::new(fd, id, op, false))
    }

    /// Runs `socket` and `socketpair` for `AF_UNIX`. `pair_va` is where a pair goes.
    pub(super) fn open_unix<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        fd_table: FdTableId,
        sock_type: i32,
        protocol: i32,
        pair_va: Option<u64>,
    ) -> Result<SyscallOutcome, Errno> {
        let (sock_type, status, fd_flags) = parse_socket_type_flags(sock_type)?;
        let flags = (status, fd_flags);
        let kind = UnixKind::from_linux(sock_type, protocol)?;
        let cred = effective_cred(self.procs, task.tid)?;
        let mut kernel = self.unix_kernel();
        let Some(pair_va) = pair_va else {
            let id = kernel.table().create(kind)?;
            let (fds, _) = kernel.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
            let added = add_socket(fds, id, flags);
            if added.is_err() {
                kernel.table().release(id);
            }
            return Ok(SyscallOutcome::Return(added? as u64));
        };
        let (fds, _) = kernel.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        if fds.len() + 2 > fds.max_fds() {
            return Err(Errno::EMFILE);
        }
        kernel.memory(frame, task)?.write(pair_va, &[0; 8])?;
        let pair = kernel.table().create_pair(kind, cred)?;
        let (fds, _) = kernel.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        let mut numbers = Vec::new();
        for id in pair {
            numbers.extend(add_socket(fds, id, flags)?.to_le_bytes());
        }
        kernel.memory(frame, task)?.write(pair_va, &numbers)?;
        Ok(SyscallOutcome::Return(0))
    }

    /// Runs the calls that take any socket on the socket `id`.
    pub(super) fn unix_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        caller: &Caller<'_>,
        id: ObjectId,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        let [fd, a1, a2, a3, a4, a5] = args.args;
        let fd = fd as i32;
        let done = Ok(SyscallOutcome::Return(0));
        match args.nr {
            SYS_BIND => {
                let raw = self.read_unix_address(frame, task, a1, a2)?;
                self.bind_unix(frame, caller, id, UnixAddress::parse(&raw)?)?;
                done
            }
            SYS_LISTEN => {
                let cred = effective_cred(self.procs, task.tid)?;
                self.events.unix.listen(id, a1 as i32, cred)?;
                done
            }
            SYS_CONNECT => {
                let raw = self.read_unix_address(frame, task, a1, a2)?;
                let is_datagram = self.events.unix.is_datagram(id)?;
                let family = raw.first_chunk().map(|&raw| u16::from_le_bytes(raw));
                if is_datagram && family == Some(AF_UNSPEC as u16) {
                    let cred = effective_cred(self.procs, task.tid)?;
                    self.events.unix.connect(id, None, cred)?;
                    return done;
                }
                let address = UnixAddress::parse(&raw)?;
                if address == UnixAddress::Unnamed {
                    return Err(Errno::EINVAL);
                }
                self.events.unix.name_sender(id)?;
                let target = self.find_unix_target(caller, address)?;
                let io = UnixIo::new(fd, id, UnixOp::Connect(target), false);
                self.start_unix_io(frame, task, io)
            }
            SYS_ACCEPT | SYS_ACCEPT4 => {
                let flags = if args.nr == SYS_ACCEPT4 { a3 as u32 } else { 0 };
                let flags = parse_accept4_flags(flags)?;
                let address = AddressOut { va: a1, len_va: a2 };
                let op = UnixOp::Accept { address, flags };
                self.start_unix_io(frame, task, UnixIo::new(fd, id, op, false))
            }
            SYS_SENDTO => {
                let target = if a4 == 0 {
                    None
                } else {
                    let raw = self.read_unix_address(frame, task, a4, a5)?;
                    self.find_receiver(caller, id, &raw)?
                };
                let op = send_op(IoBuffers::one(a1, a2 as usize), target, (0, 0));
                self.start_unix_message(frame, task, fd, id, op, a3 as u32)
            }
            SYS_SENDMSG => {
                let mut raw = [0; MSGHDR_SIZE];
                self.unix_kernel().memory(frame, task)?.read(a1, &mut raw)?;
                let header = MsgHdr::from_le_bytes(raw);
                let mut target = None;
                if header.msg_name != 0 && header.msg_namelen != 0 {
                    let len = u64::from(header.msg_namelen);
                    if (header.msg_namelen as i32) < 0 {
                        return Err(Errno::EINVAL);
                    }
                    let len = len.min(MAX_ADDRESS as u64);
                    let raw = self.read_unix_address(frame, task, header.msg_name, len)?;
                    target = self.find_receiver(caller, id, &raw)?;
                }
                let buffers = self.message_buffers(frame, task, &header)?;
                let control = usize::try_from(header.msg_controllen).unwrap_or(usize::MAX);
                let op = send_op(buffers, target, (header.msg_control, control));
                self.start_unix_message(frame, task, fd, id, op, a2 as u32)
            }
            SYS_RECVFROM => {
                let address = AddressOut { va: a4, len_va: a5 };
                let out = ReceiveOut::Address(address);
                let op = receive_op(IoBuffers::one(a1, a2 as usize), a3 as u32, out);
                self.start_unix_message(frame, task, fd, id, op, a3 as u32)
            }
            SYS_RECVMSG => {
                let flags = a2 as u32;
                let mut raw = [0; MSGHDR_SIZE];
                self.unix_kernel().memory(frame, task)?.read(a1, &mut raw)?;
                let header = MsgHdr::from_le_bytes(raw);
                if header.msg_name != 0 && (header.msg_namelen as i32) < 0 {
                    return Err(Errno::EINVAL);
                }
                let buffers = self.message_buffers(frame, task, &header)?;
                let out = ReceiveOut::Message {
                    va: a1,
                    header,
                    cloexec: flags & MSG_CMSG_CLOEXEC != 0,
                };
                let op = receive_op(buffers, flags, out);
                self.start_unix_message(frame, task, fd, id, op, flags)
            }
            SYS_SHUTDOWN => {
                self.events.unix.shutdown(id, a1 as i32)?;
                done
            }
            SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                let address = if args.nr == SYS_GETSOCKNAME {
                    self.events.unix.address(id)?
                } else {
                    self.events.unix.peer_address(id)?
                };
                if a1 == 0 {
                    return Err(Errno::EFAULT);
                }
                let out = AddressOut { va: a1, len_va: a2 };
                let mut kernel = self.unix_kernel();
                kernel.memory(frame, task)?.write_address(out, &address)?;
                done
            }
            SYS_SETSOCKOPT => {
                if a4 as i32 <= 0 {
                    return Err(Errno::EINVAL);
                }
                if a1 as i32 != SOL_SOCKET {
                    return Err(Errno::EOPNOTSUPP);
                }
                let mut raw = [0; 16];
                let raw = &mut raw[..(a4 as usize).min(16)];
                self.unix_kernel().memory(frame, task)?.read(a3, raw)?;
                self.events.unix.set_option(id, a2 as i32, raw)?;
                done
            }
            SYS_GETSOCKOPT => {
                let mut size = [0; 4];
                self.unix_kernel()
                    .memory(frame, task)?
                    .read(a4, &mut size)?;
                let size = i32::from_le_bytes(size);
                let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
                if a1 as i32 != SOL_SOCKET {
                    return Err(Errno::EOPNOTSUPP);
                }
                let mut value = self.events.unix.option(id, a2 as i32)?;
                value.truncate(size);
                let mut kernel = self.unix_kernel();
                let mut memory = kernel.memory(frame, task)?;
                memory.write(a3, &value)?;
                memory.write(a4, &(value.len() as u32).to_le_bytes())?;
                done
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    /// Starts to send or receive a message with the flags `flags`.
    fn start_unix_message<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        fd: i32,
        id: ObjectId,
        op: UnixOp,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        if flags & MSG_OOB != 0 {
            let is_read = matches!(op, UnixOp::Receive(_));
            return Err(self.events.unix.urgent_data_error(id, is_read)?);
        }
        let io = UnixIo::new(fd, id, op, flags & MSG_DONTWAIT != 0);
        self.start_unix_io(frame, task, io)
    }

    /// Reads the bytes of an address.
    fn read_unix_address<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        va: u64,
        len: u64,
    ) -> Result<Vec<u8>, Errno> {
        let len = usize::try_from(len as i32).map_err(|_| Errno::EINVAL)?;
        if len > MAX_ADDRESS {
            return Err(Errno::EINVAL);
        }
        let mut raw = vec![0; len];
        if len > 0 {
            self.unix_kernel().memory(frame, task)?.read(va, &mut raw)?;
        }
        Ok(raw)
    }

    fn message_buffers<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        header: &MsgHdr,
    ) -> Result<IoBuffers, Errno> {
        if header.msg_iovlen > MAX_MSG_IOV as u64 {
            return Err(Errno::EMSGSIZE);
        }
        let mut kernel = self.unix_kernel();
        let mut memory = kernel.memory(frame, task)?;
        memory.read_buffers(header.msg_iov, header.msg_iovlen as usize)
    }

    /// Reads the buffers of `readv` or `writev`.
    pub(super) fn vector_buffers<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        iov_va: u64,
        iovcnt: i32,
    ) -> Result<IoBuffers, Errno> {
        let count = usize::try_from(iovcnt).ok().filter(|&n| n <= UIO_MAXIOV);
        let count = count.ok_or(Errno::EINVAL)?;
        let mut kernel = self.unix_kernel();
        kernel.memory(frame, task)?.read_buffers(iov_va, count)
    }

    /// Finds who gets a message to the address `raw`. That fails later if there is no such socket.
    fn find_receiver(
        &mut self,
        caller: &Caller<'_>,
        id: ObjectId,
        raw: &[u8],
    ) -> Result<Option<Result<UnixTarget, Errno>>, Errno> {
        if raw.is_empty() {
            return Ok(None);
        }
        if !self.events.unix.is_datagram(id)? {
            // It either ignores the address or fails.
            return Ok(Some(Err(Errno::EINVAL)));
        }
        let address = UnixAddress::parse(raw)?;
        match self.find_unix_target(caller, address) {
            // The call starts over at once.
            Err(Errno::LeavesFs) => Err(Errno::LeavesFs),
            target => Ok(Some(target)),
        }
    }

    /// Finds what `address` stands for.
    fn find_unix_target(
        &mut self,
        caller: &Caller<'_>,
        address: UnixAddress,
    ) -> Result<UnixTarget, Errno> {
        let path = match address {
            UnixAddress::Unnamed => return Err(Errno::EINVAL),
            UnixAddress::Abstract(name) => return Ok(UnixTarget::Abstract(name)),
            UnixAddress::Path(path) => path,
        };
        let path = match self.classify_path(caller, AT_FDCWD, &path, true)? {
            ResolvedPathKind::Pseudo(..)
            | ResolvedPathKind::Descriptor(_)
            | ResolvedPathKind::Program(_) => return Err(Errno::ECONNREFUSED),
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::SnapFs(path) => path,
        };
        let file = find_socket_file(self.fs, self.fs_ctx, &path)?;
        Ok(UnixTarget::File(file.ok_or(Errno::ECONNREFUSED)?))
    }

    fn bind_unix<F: VerifiedFrame>(
        &mut self,
        frame: &F,
        caller: &Caller<'_>,
        id: ObjectId,
        address: UnixAddress,
    ) -> Result<(), Errno> {
        let table = &mut self.events.unix;
        let path = match address {
            UnixAddress::Unnamed => return table.bind_to_any(id),
            UnixAddress::Abstract(name) => return table.bind_abstract(id, name),
            UnixAddress::Path(path) => path,
        };
        self.check_rw()?;
        let place = self.find_name_to_change(
            caller,
            AT_FDCWD,
            &path,
            Errno::EADDRINUSE,
            Errno::EROFS,
            false,
        )?;
        let table = &mut self.events.unix;
        let is_bound = table.is_bound(id)?;
        let (mode, now_ns) = (table.mode(id)?, frame.wall_clock_ns());
        let file = create_socket_file(self.fs, self.fs_ctx, &place, mode, is_bound, now_ns)?;
        table.bind_file(id, file, &path)
    }

    /// Runs an ioctl on the socket `id`.
    pub(super) fn unix_ioctl<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        id: ObjectId,
        cmd: u32,
        arg: u64,
    ) -> Result<SyscallOutcome, Errno> {
        let len = match cmd {
            SIOCINQ => self.events.unix.unread_len(id)?,
            SIOCOUTQ => self.events.unix.unreceived_len(id)?,
            _ => return Err(Errno::ENOTTY),
        };
        let len = i32::try_from(len).unwrap_or(i32::MAX).to_le_bytes();
        self.unix_kernel().memory(frame, task)?.write(arg, &len)?;
        Ok(SyscallOutcome::Return(0))
    }
}

fn send_op(
    buffers: IoBuffers,
    target: Option<Result<UnixTarget, Errno>>,
    control: (u64, usize),
) -> UnixOp {
    UnixOp::Send(SendIo {
        buffers,
        target,
        control: Some(control),
        cred: None,
        files: None,
        done: 0,
        has_waited: false,
    })
}

fn receive_op(buffers: IoBuffers, flags: u32, out: ReceiveOut) -> UnixOp {
    let how = UnixReceive {
        size: buffers.size(),
        peek: flags & MSG_PEEK != 0,
        wait_all: flags & MSG_WAITALL != 0,
        full_len: flags & MSG_TRUNC != 0,
        nonblock: false,
    };
    UnixOp::Receive(ReceiveIo {
        buffers,
        how,
        got: UnixReceived::default(),
        out,
    })
}

impl<F: VerifiedFrame, B: BlockIo, E: EntropySource> AgentKernel<F, B, E> {
    /// Goes on with a call on a socket after the task was woken.
    pub(super) fn resume_unix_io(
        &mut self,
        task: &mut Task,
        io: UnixIo,
        interrupted: bool,
    ) -> Result<Option<u64>, Errno> {
        let mut latch = EventLatchingFrame {
            inner: &mut self.frame,
            deferred_events: &mut self.deferred_events,
        };
        let kernel = UnixKernel {
            procs: &mut self.procs,
            frame_alloc: &mut self.frame_alloc,
            file_cache: &mut self.file_cache,
            fs: &mut self.fs,
            hook: KernelOfdHook {
                pseudo_fs: &mut self.pseudo_fs,
                pipes: &mut self.pipes,
                events: &mut self.events,
                epolls: &mut self.epolls,
                sockets: self.sockets.as_mut(),
                sched: &mut self.sched,
                file_locks: &mut self.file_locks,
            },
            pending_syscall: &mut self.pending_syscall,
        };
        kernel.run(&mut latch, task, io, interrupted)
    }

    /// Closes the files of messages that nobody will receive, and wakes the tasks that the last
    /// calls on sockets allow to go on. Returns `true` if it closed files.
    ///
    /// If one of the files was the last of a terminal, that hangs up here too, because it is
    /// possible that no other call follows.
    pub(super) fn settle_unix_sockets(&mut self) -> bool {
        if self.events.unix.is_settled() {
            return false;
        }
        let mut has_closed = false;
        loop {
            let files = self.events.unix.take_dropped_files();
            if files.is_empty() {
                break;
            }
            has_closed = true;
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut self.pseudo_fs,
                pipes: &mut self.pipes,
                events: &mut self.events,
                epolls: &mut self.epolls,
                sockets: self.sockets.as_mut(),
                sched: &mut self.sched,
                file_locks: &mut self.file_locks,
            };
            for file in files {
                hook.release_ofd(&file);
            }
        }
        self.events.unix.wake(&mut self.sched, &mut self.epolls);
        let _ = self.epolls.flush_wakeups(&mut self.sched);
        if has_closed {
            self.settle_terminals();
        }
        has_closed
    }
}
