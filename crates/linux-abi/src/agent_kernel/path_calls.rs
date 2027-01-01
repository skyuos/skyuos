//! Calls that find a file by its path, or by a descriptor instead of one.
//!
//! A path can leave SnapFS and come back: `/dev` and `/proc` are files that the kernel makes up,
//! links in SnapFS can lead there, and `/proc/self/fd/<n>` is a link to any open file.
//! [`KernelSyscallDispatch::classify_path`] finds out what a path stands for.

use super::*;
use crate::fd_table::O_RDONLY;
use crate::file_syscalls::{
    is_socket_file, new_fd_flags, open_file_at, open_found_file, resolve_base_dir,
    validate_statx_flags, LinuxStat, Statx, AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_SYMLINK_FOLLOW,
    AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, S_IFDIR, S_IFMT, S_IFREG, S_IFSOCK,
};
use crate::misc_syscalls::{default_fd_target, fixed_link_target, O_NOFOLLOW, S_IFCHR};
use crate::runtime_syscalls::{
    check_mode_access, AT_EACCESS, MAX_RUNTIME_PATH_LEN, R_OK, W_OK, X_OK,
};

const S_IFIFO: u32 = 0o010_000;

/// What a call knows about the process that makes it.
pub(super) struct Caller<'a> {
    pub tid: TaskId,
    pub addr_space: AddrSpaceId,
    pub fd_table: FdTableId,
    pub cwd_path: &'a [u8],
    pub pseudo_cwd: Option<PseudoNode>,
}

/// A file that a call is about.
enum FoundFile {
    Node(PseudoNode),
    Descriptor(i32),
    SnapFs(ObjHandle),
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Finds out what `path` stands for. Follows a link at the end only if `follow`.
    pub(super) fn classify_path(
        &mut self,
        caller: &Caller<'_>,
        dirfd: i32,
        path: &[u8],
        follow: bool,
    ) -> Result<ResolvedPathKind, Errno> {
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        let kind = classify_at_path(
            self.fs,
            fds,
            self.pseudo_fs,
            dirfd,
            self.fs_ctx.cwd(),
            caller.cwd_path,
            caller.pseudo_cwd,
            path,
            follow,
        )?;
        Ok(match kind {
            ResolvedPathKind::Pseudo(PseudoNode::ProcSelfExe, _) if follow => {
                ResolvedPathKind::Program(self.program(caller)?)
            }
            kind => kind,
        })
    }

    /// Returns the path in SnapFS of the name `raw`, which a call is to make, change or remove. If the
    /// name is a link, that is the path of the link.
    ///
    /// No call can do that in `/dev` and `/proc`. The error is `pseudo_err` for a file there, and
    /// `missing_err` for a name that isn't there. Only the directory `/dev` itself can be made with
    /// `makes_dir`, if SnapFS has none yet.
    pub(super) fn find_name_to_change(
        &mut self,
        caller: &Caller<'_>,
        dirfd: i32,
        raw: &[u8],
        pseudo_err: Errno,
        missing_err: Errno,
        makes_dir: bool,
    ) -> Result<Vec<u8>, Errno> {
        // A lookup follows a link that has a slash after it, but these calls don't.
        let end = raw.iter().rposition(|&byte| byte != b'/');
        let (name, slashes) = raw.split_at(end.map_or(raw.len(), |last| last + 1));
        match self.classify_path(caller, dirfd, name, false)? {
            ResolvedPathKind::Descriptor(_) | ResolvedPathKind::Program(_) => Err(pseudo_err),
            ResolvedPathKind::Pseudo(node, _) => {
                let root = self.fs_ctx.root();
                if makes_dir
                    && node == PseudoNode::DevDir
                    && self.fs.lookup_path_at(root, b"/dev").is_err()
                {
                    return Ok(b"/dev".to_vec());
                }
                Err(pseudo_err)
            }
            ResolvedPathKind::MissingInPseudo => Err(missing_err),
            ResolvedPathKind::SnapFs(mut path) => {
                if let Some(b"." | b"..") = name.rsplit(|&byte| byte == b'/').next() {
                    // `path` can be without it, but every call refuses such a name.
                    path.extend_from_slice(b"/.");
                }
                if !slashes.is_empty() {
                    path.push(b'/');
                }
                Ok(path)
            }
        }
    }

    /// Returns the program that `caller` runs.
    fn program(&self, caller: &Caller<'_>) -> Result<Program, Errno> {
        let process = self.procs.process(caller.tid).ok_or(Errno::ESRCH)?;
        let space = self.procs.addr_space(process.addr_space);
        let program = space.and_then(|(_, vmas, _)| vmas.program().cloned());
        program.ok_or(Errno::ENOENT)
    }

    /// Finds the file that `path` leads to, and its name. `None` if it is no file of SnapFS.
    pub(super) fn find_snapfs_file(
        &mut self,
        caller: &Caller<'_>,
        dirfd: i32,
        path: &[u8],
        follow: bool,
    ) -> Result<Option<(DirEntry, Option<FilePlace>)>, Errno> {
        let kind = self.classify_path(caller, dirfd, path, follow)?;
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        match kind {
            ResolvedPathKind::Pseudo(..) => Ok(None),
            ResolvedPathKind::MissingInPseudo => Err(Errno::ENOENT),
            ResolvedPathKind::Descriptor(fd) => {
                let ofd = fds.get(fd)?;
                let (handle, kind) = match ofd.kind {
                    OfdKind::File(file) => (file, DirEntryKind::FileData),
                    OfdKind::Dir(dir) => (dir, DirEntryKind::Directory),
                    _ => return Ok(None),
                };
                let place = ofd.place();
                let name = place
                    .as_ref()
                    .map_or(Vec::new(), |place| place.name.clone());
                Ok(Some((DirEntry { name, handle, kind }, place)))
            }
            ResolvedPathKind::Program(Program { file, place }) => {
                let entry = DirEntry {
                    name: place
                        .as_ref()
                        .map_or(Vec::new(), |place| place.name.clone()),
                    handle: file,
                    kind: DirEntryKind::FileData,
                };
                Ok(Some((entry, place)))
            }
            ResolvedPathKind::SnapFs(path) => {
                let base = resolve_base_dir(self.fs, fds, self.fs_ctx, dirfd, &path)?;
                let found = self.fs.lookup_place_at(base, &path, follow);
                Ok(Some(found.map_err(Errno::from)?))
            }
        }
    }

    /// Finds the file to which `linkat` is to give another name.
    pub(super) fn find_file_to_link(
        &mut self,
        caller: &Caller<'_>,
        dirfd: i32,
        path: &[u8],
        flags: u32,
    ) -> Result<ObjHandle, Errno> {
        if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(Errno::EINVAL);
        }
        if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            if dirfd == AT_FDCWD {
                return Ok(self.fs_ctx.cwd());
            }
            let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
            return match fds.get(dirfd)?.kind {
                OfdKind::File(file) | OfdKind::Dir(file) => Ok(file),
                _ => Err(Errno::EXDEV),
            };
        }
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let found = self.find_snapfs_file(caller, dirfd, path, follow)?;
        Ok(found.ok_or(Errno::EXDEV)?.0.handle)
    }

    /// Returns the file in `/dev/pts` that `path` leads to, if it does.
    pub(super) fn find_terminal_node(
        &mut self,
        caller: &Caller<'_>,
        dirfd: i32,
        path: &[u8],
        follow: bool,
    ) -> Result<Option<PseudoNode>, Errno> {
        match self.classify_path(caller, dirfd, path, follow)? {
            ResolvedPathKind::Pseudo(node @ PseudoNode::DevPts(_), _) => Ok(Some(node)),
            ResolvedPathKind::Descriptor(fd) => self.open_terminal_node(caller.fd_table, fd),
            _ => Ok(None),
        }
    }

    /// Finds the file of a call that takes `AT_SYMLINK_NOFOLLOW` and `AT_EMPTY_PATH`.
    fn find_file<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        (dirfd, path_va, flags): (i32, u64, u32),
    ) -> Result<FoundFile, Errno> {
        let path = self.copy_cstr_faulting(
            frame,
            caller.addr_space,
            task.asid(),
            path_va,
            MAX_RUNTIME_PATH_LEN,
        )?;
        if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return Ok(match caller.pseudo_cwd {
                _ if dirfd != AT_FDCWD => FoundFile::Descriptor(dirfd),
                Some(node) => FoundFile::Node(node),
                None => FoundFile::SnapFs(self.fs_ctx.cwd()),
            });
        }
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        match self.classify_path(caller, dirfd, &path, follow)? {
            ResolvedPathKind::Pseudo(node, _) => Ok(FoundFile::Node(node)),
            ResolvedPathKind::MissingInPseudo => Err(Errno::ENOENT),
            ResolvedPathKind::Descriptor(fd) => Ok(FoundFile::Descriptor(fd)),
            ResolvedPathKind::Program(program) => Ok(FoundFile::SnapFs(program.file)),
            ResolvedPathKind::SnapFs(path) => {
                let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
                let base = resolve_base_dir(self.fs, fds, self.fs_ctx, dirfd, &path)?;
                let entry = if follow {
                    self.fs.lookup_path_at(base, &path)
                } else {
                    self.fs.lookup_path_at_nofollow(base, &path)
                };
                Ok(FoundFile::SnapFs(entry.map_err(Errno::from)?.handle))
            }
        }
    }

    /// Returns what `statx` reports for `file`.
    fn statx(&mut self, caller: &Caller<'_>, file: &FoundFile) -> Result<Statx, Errno> {
        let (handle, mode, inode) = match *file {
            FoundFile::Node(node) => return Ok(self.pseudo_fs.statx(node, None)),
            FoundFile::SnapFs(handle) => (Some(handle), 0, 0),
            FoundFile::Descriptor(fd) => {
                let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
                let ofd = fds.get(fd)?;
                if let Some(node) = self.pseudo_fs.node_for_ofd(ofd) {
                    return Ok(self.pseudo_fs.statx(node, None));
                }
                match ofd.kind {
                    OfdKind::File(handle) | OfdKind::Dir(handle) => (Some(handle), 0, 0),
                    OfdKind::Pipe(id) => (None, S_IFIFO | 0o600, id.get()),
                    OfdKind::Socket(id) | OfdKind::Unix(id) => (None, S_IFSOCK | 0o777, id.get()),
                    OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => {
                        (None, S_IFCHR | 0o620, 0)
                    }
                    OfdKind::EventFd(id)
                    | OfdKind::TimerFd(id)
                    | OfdKind::Inotify(id)
                    | OfdKind::Epoll(id) => (None, 0o600, id.get()),
                    OfdKind::Pty(_) | OfdKind::Custom(_) => return Err(Errno::EBADF),
                }
            }
        };
        if let Some(handle) = handle {
            let attr = self.fs.getattr(handle).map_err(Errno::from)?;
            return Ok(Statx::from_file_attr(&attr));
        }
        Ok(Statx {
            stx_mask: STATX_BASIC_STATS,
            stx_blksize: PAGE_SIZE as u32,
            stx_nlink: 1,
            stx_mode: mode as u16,
            stx_ino: inode,
            ..Statx::default()
        })
    }

    /// Runs `stat`, `lstat`, `fstat`, `newfstatat` or `statx`.
    pub(super) fn stat_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        const NEWFSTATAT_FLAGS: u32 = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;
        let [a0, a1, a2, a3, a4, _] = args.args;
        let (place, out_va) = match args.nr {
            SYS_FSTAT => (None, a1),
            SYS_STAT => (Some((AT_FDCWD, a0, 0)), a1),
            SYS_LSTAT => (Some((AT_FDCWD, a0, AT_SYMLINK_NOFOLLOW)), a1),
            SYS_NEWFSTATAT => {
                if a3 as u32 & !NEWFSTATAT_FLAGS != 0 {
                    return Err(Errno::EINVAL);
                }
                (Some((a0 as i32, a1, a3 as u32)), a2)
            }
            _ => {
                validate_statx_flags(a2 as u32)?;
                (Some((a0 as i32, a1, a2 as u32)), a4)
            }
        };
        let file = match place {
            Some(place) => self.find_file(frame, task, caller, place)?,
            None => FoundFile::Descriptor(a0 as i32),
        };
        let statx = self.statx(caller, &file)?;
        let (addr_space, asid) = (caller.addr_space, task.asid());
        if args.nr == SYS_STATX {
            self.write_user(frame, addr_space, asid, out_va, &statx.to_le_bytes())?;
        } else {
            let stat = LinuxStat::from_statx(&statx).to_le_bytes();
            self.write_user(frame, addr_space, asid, out_va, &stat)?;
        }
        Ok(SyscallOutcome::Return(0))
    }

    /// Runs `access`, `faccessat` or `faccessat2`.
    pub(super) fn access_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        const VALID_FLAGS: u32 = AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
        let [a0, a1, a2, a3, ..] = args.args;
        let (dirfd, path_va, mode, flags) = match args.nr {
            SYS_ACCESS => (AT_FDCWD, a0, a1 as u32, 0),
            SYS_FACCESSAT => (a0 as i32, a1, a2 as u32, 0),
            _ => (a0 as i32, a1, a2 as u32, a3 as u32),
        };
        if flags & !VALID_FLAGS != 0 || mode & !(R_OK | W_OK | X_OK) != 0 {
            return Err(Errno::EINVAL);
        }
        let file = self.find_file(frame, task, caller, (dirfd, path_va, flags))?;
        let statx = self.statx(caller, &file)?;
        let posix_mode = u32::from(statx.stx_mode);
        let read_only = match file {
            FoundFile::Node(node) => !node.is_writable(),
            // The files that are left out aren't stored in SnapFS.
            _ => self.read_only && !matches!(posix_mode & S_IFMT, 0 | S_IFIFO | S_IFSOCK | S_IFCHR),
        };
        let process = self.procs.process(task.tid).ok_or(Errno::ESRCH)?;
        check_mode_access(
            posix_mode,
            statx.stx_uid,
            statx.stx_gid,
            process.creds,
            &process.groups,
            mode,
            flags & AT_EACCESS != 0,
            read_only,
        )?;
        Ok(SyscallOutcome::Return(0))
    }

    /// Runs `open`, `openat` or `creat`.
    pub(super) fn open_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        const EXCLUSIVE: u32 = O_CREAT | O_EXCL;
        let [a0, a1, a2, a3, ..] = args.args;
        let (dirfd, path_va, flags, mode) = match args.nr {
            SYS_OPEN => (AT_FDCWD, a0, a1 as u32, a2 as u32),
            SYS_CREAT => (AT_FDCWD, a0, O_CREAT | O_WRONLY | O_TRUNC, a1 as u32),
            _ => (a0 as i32, a1, a2 as u32, a3 as u32),
        };
        let (addr_space, asid) = (caller.addr_space, task.asid());
        let path = self.copy_cstr_faulting(frame, addr_space, asid, path_va, MAX_EXEC_PATH_LEN)?;
        let follow = flags & O_NOFOLLOW == 0 && flags & EXCLUSIVE != EXCLUSIVE;
        let path = match self.classify_path(caller, dirfd, &path, follow)? {
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::Pseudo(node, _) => {
                return self.open_node(task, caller.fd_table, node, flags);
            }
            ResolvedPathKind::Descriptor(fd) => {
                return self.reopen(frame, task, caller.fd_table, fd, flags);
            }
            ResolvedPathKind::Program(program) => {
                return self.open_program(frame, task, caller.fd_table, program, flags);
            }
            ResolvedPathKind::SnapFs(path) => path,
        };
        self.check_open_flags(flags)?;
        let now_ns = frame.wall_clock_ns();
        let (fds, _) = (self.procs.fd_table_mut(caller.fd_table)).ok_or(Errno::EBADF)?;
        let fd = open_file_at(fds, self.fs, self.fs_ctx, dirfd, path, flags, mode, now_ns)?;
        self.finish_open(frame, task, caller.fd_table, fd, flags)
    }

    /// Checks if a file of SnapFS may be opened with `flags`.
    fn check_open_flags(&self, flags: u32) -> Result<(), Errno> {
        if flags & (O_ACCMODE | O_CREAT | O_TRUNC) != 0 {
            self.check_rw()
        } else {
            Ok(())
        }
    }

    fn finish_open<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        fd_table: FdTableId,
        fd: i32,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        fds.get_mut(fd)?.lock_id = self.file_locks.alloc_ofd_id();
        if flags & O_TRUNC != 0 {
            if let Some(file) = self.regular_file(fd_table, fd) {
                let res = self.finish_file_resize(frame, file, 0);
                if res.is_err() {
                    let _ = self.close_fd_dispatch(fd_table, task.tgid, fd);
                }
                res?;
            }
        }
        Ok(SyscallOutcome::Return(fd as u64))
    }

    fn open_node(
        &mut self,
        task: &Task,
        fd_table: FdTableId,
        node: PseudoNode,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        if node.is_terminal() {
            return self.open_terminal(task, fd_table, node, flags);
        }
        let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        let fd = self.pseudo_fs.open_node(fds, node, flags)?;
        Ok(SyscallOutcome::Return(fd as u64))
    }

    /// Opens a program, as `open` does for `/proc/self/exe`.
    fn open_program<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        fd_table: FdTableId,
        program: Program,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        let now_ns = frame.wall_clock_ns();
        if !OpenFlags::from_bits_truncate(flags).is_valid_access_mode() {
            return Err(Errno::EINVAL);
        }
        self.check_open_flags(flags)?;
        let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        let (Program { file, place }, kind) = (program, DirEntryKind::FileData);
        let place = (place, self.fs_ctx.open_names());
        let fd = open_found_file(fds, self.fs, (file, kind), place, flags, now_ns)?;
        self.finish_open(frame, task, fd_table, fd, flags)
    }

    /// Opens the file of `fd` again, as `open` does for `/proc/self/fd/<fd>`. The new descriptor
    /// has its own offset and flags.
    fn reopen<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        fd_table: FdTableId,
        fd: i32,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        let now_ns = frame.wall_clock_ns();
        let open_flags = OpenFlags::from_bits_truncate(flags);
        if !open_flags.is_valid_access_mode() {
            return Err(Errno::EINVAL);
        }
        let read_only = self.check_open_flags(flags);
        let (fds, _) = self.procs.fd_table_mut(fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?;
        if let Some(node) = self.pseudo_fs.node_for_ofd(ofd) {
            return self.open_node(task, fd_table, node, flags);
        }
        let (file, kind) = match ofd.kind {
            OfdKind::File(file) => (file, DirEntryKind::FileData),
            OfdKind::Dir(dir) => (dir, DirEntryKind::Directory),
            _ if flags & O_DIRECTORY != 0 => return Err(Errno::ENOTDIR),
            OfdKind::Pipe(_) | OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => {
                // The console has one kind of descriptor for reading, and others for writing.
                let kind = match (ofd.kind, flags & O_ACCMODE) {
                    (OfdKind::Stdin, O_WRONLY) => OfdKind::Stdout,
                    (OfdKind::Stdout | OfdKind::Stderr, O_RDONLY) => OfdKind::Stdin,
                    (kind, _) => kind,
                };
                let ofd = OpenFileDesc::new(kind, open_flags.for_ofd());
                if let OfdKind::Pipe(_) = ofd.kind {
                    self.pipes.retain_ofd(&ofd)?;
                }
                let new_fd = fds.alloc(ofd.clone(), new_fd_flags(flags));
                if new_fd.is_err() {
                    self.release_ofd(&ofd);
                }
                return Ok(SyscallOutcome::Return(new_fd? as u64));
            }
            _ => return Err(Errno::ENXIO),
        };
        read_only?;
        let place = (ofd.place(), self.fs_ctx.open_names());
        let new_fd = open_found_file(fds, self.fs, (file, kind), place, flags, now_ns)?;
        self.finish_open(frame, task, fd_table, new_fd, flags)
    }

    /// Runs `readlink` or `readlinkat`.
    pub(super) fn readlink_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        let [a0, a1, a2, a3, ..] = args.args;
        let (dirfd, path_va, buf_va, len) = if args.nr == SYS_READLINK {
            (AT_FDCWD, a0, a1, a2)
        } else {
            (a0 as i32, a1, a2, a3)
        };
        let len = usize::try_from(len as i32).map_err(|_| Errno::EINVAL)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let (addr_space, asid) = (caller.addr_space, task.asid());
        let path =
            self.copy_cstr_faulting(frame, addr_space, asid, path_va, MAX_RUNTIME_PATH_LEN)?;
        let kind = self.classify_path(caller, dirfd, &path, false)?;
        let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
        let mut target = match kind {
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::Pseudo(PseudoNode::ProcSelfExe, _) => {
                let Program { file, place } = self.program(caller)?;
                let path = place.and_then(|place| self.file_path(file, &place));
                path.ok_or(Errno::ENOENT)?
            }
            ResolvedPathKind::Program(_) => return Err(Errno::EINVAL),
            ResolvedPathKind::Pseudo(PseudoNode::ProcSelfFdLink(fd), _)
            | ResolvedPathKind::Descriptor(fd) => match self.open_file_path(caller.fd_table, fd)? {
                Some(path) => path,
                None => {
                    let (fds, _) = self.procs.fd_table(caller.fd_table).ok_or(Errno::EBADF)?;
                    default_fd_target(fds.get(fd)?)
                }
            },
            ResolvedPathKind::Pseudo(node, _) => {
                fixed_link_target(node).ok_or(Errno::EINVAL)?.to_vec()
            }
            ResolvedPathKind::SnapFs(path) => {
                let base = resolve_base_dir(self.fs, fds, self.fs_ctx, dirfd, &path)?;
                let entry = self.fs.lookup_path_at_nofollow(base, &path);
                let entry = entry.map_err(Errno::from)?;
                if entry.kind != DirEntryKind::Symlink {
                    return Err(Errno::EINVAL);
                }
                self.fs.readlink(entry.handle).map_err(Errno::from)?
            }
        };
        target.truncate(len);
        self.write_user(frame, addr_space, asid, buf_va, &target)?;
        Ok(SyscallOutcome::Return(target.len() as u64))
    }

    /// Returns the path of the file that is open as `fd`, with ` (deleted)` at the end if that
    /// name is gone. `None` if it is no file of SnapFS.
    pub(super) fn open_file_path(
        &mut self,
        fd_table: FdTableId,
        fd: i32,
    ) -> Result<Option<Vec<u8>>, Errno> {
        let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?;
        let file = match ofd.kind {
            OfdKind::File(file) => file,
            OfdKind::Dir(dir) => match self.fs.dir_path(dir) {
                Ok(path) => return Ok(Some(path)),
                Err(_) => dir,
            },
            _ => return Ok(None),
        };
        let place = ofd.place();
        Ok(place.and_then(|place| self.file_path(file, &place)))
    }

    /// Returns the path of `file`, which was found at `place`, as [`Self::open_file_path`] does.
    fn file_path(&mut self, file: ObjHandle, place: &FilePlace) -> Option<Vec<u8>> {
        let mut path = self.fs.dir_path(place.dir).ok()?;
        if !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(&place.name);
        let found = self.fs.lookup_at(place.dir, &place.name);
        if !found.is_ok_and(|entry| entry.handle == file) {
            path.extend_from_slice(b" (deleted)");
        }
        Some(path)
    }

    /// Finds the program that `execve` of `path` has to load. See [`find_program`].
    pub(super) fn find_program(
        &mut self,
        caller: &Caller<'_>,
        path: &[u8],
        argv: &mut Vec<Vec<u8>>,
    ) -> Result<Program, Errno> {
        let process = self.procs.process(caller.tid).ok_or(Errno::ESRCH)?;
        let (creds, groups) = (process.creds, process.groups.clone());
        let (file, place) = find_program(path, argv, |path| {
            let found = self.find_snapfs_file(caller, AT_FDCWD, path, true)?;
            let (entry, place) = found.ok_or(Errno::EACCES)?;
            let attr = self.fs.getattr(entry.handle)?;
            let mode = u32::from(Statx::from_file_attr(&attr).stx_mode);
            if mode & S_IFMT != S_IFREG {
                return Err(Errno::EACCES);
            }
            check_mode_access(mode, attr.uid, attr.gid, creds, &groups, X_OK, true, false)?;
            let head = read_script_head(self.fs, entry.handle)?;
            Ok(((entry.handle, place), head))
        })?;
        Ok(Program { file, place })
    }

    /// Runs `chdir`.
    pub(super) fn change_dir<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        fs_info_id: FsInfoId,
        path_va: u64,
    ) -> Result<SyscallOutcome, Errno> {
        let (addr_space, asid) = (caller.addr_space, task.asid());
        let path =
            self.copy_cstr_faulting(frame, addr_space, asid, path_va, MAX_RUNTIME_PATH_LEN)?;
        let path = match self.classify_path(caller, AT_FDCWD, &path, true)? {
            ResolvedPathKind::MissingInPseudo => return Err(Errno::ENOENT),
            ResolvedPathKind::Pseudo(node, _) => {
                let path = node.dir_path().ok_or(Errno::ENOTDIR)?;
                self.set_pseudo_cwd(fs_info_id, node, path.to_vec());
                return Ok(SyscallOutcome::Return(0));
            }
            ResolvedPathKind::Descriptor(fd) => {
                return self.change_dir_to_open(caller.fd_table, fs_info_id, fd);
            }
            ResolvedPathKind::Program(_) => return Err(Errno::ENOTDIR),
            ResolvedPathKind::SnapFs(path) => path,
        };
        let cwd = self.fs_ctx.cwd();
        let (entry, real_path) = match self.fs.lookup_real_path(cwd, caller.cwd_path, &path) {
            // The directory may be fine, and only its path too long to keep.
            Err(FsError::NameTooLong) => {
                let entry = self.fs.lookup_path_at(cwd, &path);
                entry.map(|entry| (entry, Vec::new()))
            }
            found => found,
        }
        .map_err(Errno::from)?;
        if entry.kind != DirEntryKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        self.set_cwd(fs_info_id, entry.handle, real_path);
        Ok(SyscallOutcome::Return(0))
    }

    /// Runs `fchdir`.
    pub(super) fn change_dir_to_open(
        &mut self,
        fd_table: FdTableId,
        fs_info_id: FsInfoId,
        fd: i32,
    ) -> Result<SyscallOutcome, Errno> {
        let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
        let ofd = fds.get(fd)?;
        if let OfdKind::Dir(dir) = ofd.kind {
            self.set_cwd(fs_info_id, dir, Vec::new());
        } else {
            let node = self.pseudo_fs.node_for_ofd(ofd).ok_or(Errno::ENOTDIR)?;
            let path = node.dir_path().ok_or(Errno::ENOTDIR)?;
            self.set_pseudo_cwd(fs_info_id, node, path.to_vec());
        }
        Ok(SyscallOutcome::Return(0))
    }

    /// Runs `truncate`.
    pub(super) fn truncate_call<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        caller: &Caller<'_>,
        path_va: u64,
        len: u64,
    ) -> Result<SyscallOutcome, Errno> {
        if (len as i64) < 0 {
            return Err(Errno::EINVAL);
        }
        let (addr_space, asid) = (caller.addr_space, task.asid());
        let path = self.copy_cstr_faulting(frame, addr_space, asid, path_va, MAX_EXEC_PATH_LEN)?;
        let found = self.find_snapfs_file(caller, AT_FDCWD, &path, true)?;
        let Some((entry, place)) = found else {
            let kind = self.classify_path(caller, AT_FDCWD, &path, true)?;
            let ResolvedPathKind::Pseudo(node, _) = kind else {
                return Err(Errno::EINVAL);
            };
            let mode = u32::from(self.pseudo_fs.statx(node, None).stx_mode);
            return Err(match mode & S_IFMT {
                S_IFDIR => Errno::EISDIR,
                S_IFREG => Errno::EROFS,
                _ => Errno::EINVAL,
            });
        };
        if entry.kind == DirEntryKind::Directory {
            return Err(Errno::EISDIR);
        }
        let attr = self.fs.getattr(entry.handle).map_err(Errno::from)?;
        if is_socket_file(attr.obj_type, attr.mode) {
            return Err(Errno::EINVAL);
        }
        self.check_rw()?;
        let old_size = self.prepare_file_resize(frame, entry.handle, len)?;
        let now_ns = frame.wall_clock_ns();
        (self.fs.truncate(entry.handle, len, now_ns)).map_err(Errno::from)?;
        self.finish_file_resize(frame, entry.handle, old_size)?;
        let event = FileEvent::of_entry(IN_MODIFY, &entry, place);
        self.events.inotify.log(event);
        Ok(SyscallOutcome::Return(0))
    }
}
