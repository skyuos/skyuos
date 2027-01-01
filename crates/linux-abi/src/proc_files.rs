//! The files that `/proc` has for each process and each thread, and their text.
//!
//! [`resolve_pseudo_path`](crate::misc_syscalls::resolve_pseudo_path) turns `/proc/<pid>/stat`
//! into a [`ProcTask`] and a [`ProcessFile`]. The kernel then fills in a [`ProcessView`] of that
//! process, and [`ProcessView::render`] writes the text.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use hv_abi::{ProtFlags, PAGE_SIZE};
use snapfs_core::{FilePlace, ObjHandle};

use crate::errno::Errno;
use crate::fd_table::OpenFileDesc;
use crate::file_syscalls::{ROOT_DEV_MAJOR, ROOT_DEV_MINOR, S_IFDIR, S_IFLNK, S_IFREG};
use crate::misc_syscalls::PseudoNode;
use crate::process::{Credentials, FdTableId, ProcessTable};
use crate::pty::slave_device;
use crate::runtime_syscalls::{FsInfo, FsInfoTable, TaskRuntimeState};
use crate::task::TaskId;
use crate::vm_mappings::{MmapFlags, Program, VmMapSet, VmMapping};

/// Clock ticks in a second, as `sysconf(_SC_CLK_TCK)` returns them.
const TICKS_PER_SEC: u64 = 100;
const NS_PER_TICK: u64 = 1_000_000_000 / TICKS_PER_SEC;

/// A process in `/proc`, or one of its threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcTask {
    pub tgid: TaskId,
    /// The thread, for what is in `/proc/<pid>/task`.
    pub tid: Option<TaskId>,
}

impl ProcTask {
    /// The process `tgid` as a whole.
    pub const fn process(tgid: TaskId) -> Self {
        Self { tgid, tid: None }
    }

    /// Returns the path of its directory.
    pub fn path(self) -> Vec<u8> {
        let mut path = TextWindow::all();
        let _ = write!(path, "/proc/{}", self.tgid.get());
        if let Some(tid) = self.tid {
            let _ = write!(path, "/task/{}", tid.get());
        }
        path.into_text()
    }
}

/// A file in the directory of a process or thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProcessFile {
    /// The directory itself
    Dir,
    /// `cmdline`
    Cmdline,
    /// `comm`
    Comm,
    /// `cwd`, a link to the current directory
    Cwd,
    /// `environ`
    Environ,
    /// `exe`, a link to the program
    Exe,
    /// `fd`
    FdDir,
    /// `fd/<n>`, a link to the open file
    FdLink(i32),
    /// `maps`
    Maps,
    /// `mounts`, the file systems that the process sees
    Mounts,
    /// `root`, a link to the root directory
    Root,
    /// `stat`
    Stat,
    /// `statm`
    Statm,
    /// `status`
    Status,
    /// `task`, which only processes have
    TaskDir,
}

impl ProcessFile {
    /// The files with a fixed name.
    pub(crate) const NAMED: [(&'static [u8], Self); 13] = [
        (b"cmdline", Self::Cmdline),
        (b"comm", Self::Comm),
        (b"cwd", Self::Cwd),
        (b"environ", Self::Environ),
        (b"exe", Self::Exe),
        (b"fd", Self::FdDir),
        (b"maps", Self::Maps),
        (b"mounts", Self::Mounts),
        (b"root", Self::Root),
        (b"stat", Self::Stat),
        (b"statm", Self::Statm),
        (b"status", Self::Status),
        (b"task", Self::TaskDir),
    ];

    /// Returns `true` if this is a directory.
    pub const fn is_dir(self) -> bool {
        matches!(self, Self::Dir | Self::FdDir | Self::TaskDir)
    }

    /// Returns `true` if this is a symbolic link.
    pub const fn is_link(self) -> bool {
        matches!(self, Self::Cwd | Self::Exe | Self::FdLink(_) | Self::Root)
    }

    /// Returns `true` if only the owner of the process and root may look at this.
    pub const fn is_private(self) -> bool {
        self.is_link() || matches!(self, Self::Environ | Self::FdDir | Self::Maps)
    }

    /// Returns the file type and the permissions.
    pub const fn mode(self) -> u32 {
        match self {
            Self::Dir | Self::TaskDir => S_IFDIR | 0o555,
            Self::FdDir => S_IFDIR | 0o500,
            Self::FdLink(_) => S_IFLNK | 0o500,
            Self::Cwd | Self::Exe | Self::Root => S_IFLNK | 0o777,
            Self::Comm => S_IFREG | 0o644,
            Self::Environ => S_IFREG | 0o400,
            _ => S_IFREG | 0o444,
        }
    }

    /// Returns a number that no other file of the same process has.
    pub(crate) const fn number(self) -> u64 {
        match self {
            Self::Dir => 0,
            Self::Cmdline => 1,
            Self::Comm => 2,
            Self::Cwd => 3,
            Self::Environ => 4,
            Self::Exe => 5,
            Self::FdDir => 6,
            Self::Maps => 7,
            Self::Root => 8,
            Self::Stat => 9,
            Self::Statm => 10,
            Self::Status => 11,
            Self::TaskDir => 12,
            Self::Mounts => 13,
            Self::FdLink(fd) => 1 << 24 | fd as u64,
        }
    }
}

/// Collects the part of a text that a `read` asks for, and forgets the rest.
///
/// Writing to it never fails.
#[derive(Clone, Debug)]
pub struct TextWindow {
    skip: u64,
    room: usize,
    text: Vec<u8>,
}

impl TextWindow {
    /// Collects `len` bytes from `offset` on.
    pub const fn new(offset: u64, len: usize) -> Self {
        Self {
            skip: offset,
            room: len,
            text: Vec::new(),
        }
    }

    /// Collects everything.
    pub const fn all() -> Self {
        Self::new(0, usize::MAX)
    }

    /// Adds `bytes` to the text.
    pub fn push(&mut self, bytes: &[u8]) {
        let skipped = self.skip(bytes.len() as u64);
        let bytes = &bytes[skipped as usize..];
        let bytes = &bytes[..bytes.len().min(self.room)];
        self.room -= bytes.len();
        self.text.extend_from_slice(bytes);
    }

    /// Passes over up to `len` bytes that nobody asks for. Returns how many those are.
    pub fn skip(&mut self, len: u64) -> u64 {
        let skipped = self.skip.min(len);
        self.skip -= skipped;
        skipped
    }

    /// Returns `true` if nothing more fits.
    pub const fn is_full(&self) -> bool {
        self.room == 0
    }

    /// Returns what was collected.
    pub fn into_text(self) -> Vec<u8> {
        self.text
    }
}

impl Write for TextWindow {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push(s.as_bytes());
        Ok(())
    }
}

/// What a process or thread is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    Running,
    /// Waits for something, and a signal ends that.
    Sleeping,
    /// A signal has stopped it.
    Stopped,
    /// Has ended, and `wait4` has yet to report it.
    Zombie,
}

impl ProcessState {
    const fn letter_and_name(self) -> (char, &'static str) {
        match self {
            Self::Running => ('R', "running"),
            Self::Sleeping => ('S', "sleeping"),
            Self::Stopped => ('T', "stopped"),
            Self::Zombie => ('Z', "zombie"),
        }
    }
}

/// Sets of signals, with bit `n - 1` for signal `n`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalSets {
    /// Sent to the thread and not yet delivered.
    pub thread_pending: u64,
    /// Sent to the process and not yet delivered.
    pub process_pending: u64,
    pub blocked: u64,
    pub ignored: u64,
    /// Those with a handler.
    pub caught: u64,
}

/// What the kernel knows about a process or thread, for its files in `/proc`.
#[derive(Clone, Debug)]
pub struct ProcessView<'a> {
    /// The process, or the thread that this is about.
    pub id: TaskId,
    pub tgid: TaskId,
    /// `None` for `init`.
    pub ppid: Option<TaskId>,
    pub pgid: TaskId,
    pub sid: TaskId,
    /// Name, without the NUL bytes at the end.
    pub comm: &'a [u8],
    pub state: ProcessState,
    pub creds: Credentials,
    pub groups: &'a [u32],
    /// `None` once it has ended.
    pub umask: Option<u32>,
    pub threads: usize,
    /// Number of the controlling terminal, and its foreground process group.
    pub terminal: Option<(u32, Option<TaskId>)>,
    /// How long it has run, and how long its children have that `wait4` has reported.
    pub cpu_ns: u64,
    pub children_cpu_ns: u64,
    /// When it started, since the kernel did.
    pub start_ns: u64,
    /// Its memory. `None` once it has ended.
    pub memory: Option<&'a VmMapSet>,
    /// How many descriptors its table has room for.
    pub fd_slots: usize,
    pub signals: SignalSets,
    /// The signal that its end sends to the parent, or -1 for a thread.
    pub exit_signal: i32,
    pub no_new_privs: bool,
    /// `true` if the reader may see where things are in the memory of the process.
    pub shows_addresses: bool,
}

/// How many bytes and pages of the memory of a process are what.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MemoryUse {
    size: u64,
    resident: u64,
    resident_file: u64,
    resident_shared: u64,
    /// Private and writable, without the stack.
    data: u64,
    stack: u64,
    code: u64,
}

impl MemoryUse {
    fn of(memory: Option<&VmMapSet>) -> Self {
        let mut used = Self::default();
        let Some(memory) = memory else {
            return used;
        };
        for vma in memory.iter() {
            let present = vma.allocated_page_count() as u64 * PAGE_SIZE;
            used.size += vma.len();
            used.resident += present;
            if vma.file_backing.is_some() {
                used.resident_file += present;
            } else if vma.flags.contains(MmapFlags::SHARED) {
                used.resident_shared += present;
            }
            if (vma.start..vma.end).contains(&memory.initial_stack().pointer) {
                used.stack += vma.len();
            } else if vma.prot.contains(ProtFlags::EXEC) {
                used.code += vma.len();
            } else if vma.prot.contains(ProtFlags::WRITE) && !vma.flags.contains(MmapFlags::SHARED)
            {
                used.data += vma.len();
            }
        }
        used
    }
}

/// The text of `mounts`, which is the same for every process.
const MOUNTS: &str = "\
snapfs / snapfs rw,relatime 0 0
proc /proc proc rw,relatime 0 0
devtmpfs /dev devtmpfs rw,relatime,mode=755 0 0
devpts /dev/pts devpts rw,relatime,mode=600,ptmxmode=000 0 0
";

impl ProcessView<'_> {
    /// Writes the text of `file`. That is nothing for files with no text, for `maps`
    /// ([`render_maps`]), and for those that the kernel has to read from the memory of the process.
    pub fn render(&self, file: ProcessFile, out: &mut TextWindow) {
        // Writing to a `TextWindow` can't fail.
        let _ = match file {
            ProcessFile::Comm => {
                out.push(self.comm);
                out.write_str("\n")
            }
            ProcessFile::Mounts => out.write_str(MOUNTS),
            ProcessFile::Stat => self.render_stat(out),
            ProcessFile::Statm => self.render_statm(out),
            ProcessFile::Status => self.render_status(out),
            _ => Ok(()),
        };
    }

    fn ppid(&self) -> u32 {
        self.ppid.map_or(0, TaskId::get)
    }

    /// Writes the 52 fields that `proc_pid_stat(5)` numbers from 1.
    fn render_stat(&self, out: &mut TextWindow) -> fmt::Result {
        let used = MemoryUse::of(self.memory);
        write!(out, "{} (", self.id.get())?;
        out.push(self.comm);
        let (state, _) = self.state.letter_and_name();
        let (tty, tpgid) = self.terminal.map_or((0, -1), |(index, group)| {
            let group = group.map_or(-1, |group| i64::from(group.get()));
            (slave_device(index), group)
        });
        write!(
            out,
            ") {state} {} {} {} {tty} {tpgid}",
            self.ppid(),
            self.pgid.get(),
            self.sid.get()
        )?;
        // 9 to 13 are flags and page faults, 15 and 17 the time in the kernel.
        let (cpu, children) = (
            self.cpu_ns / NS_PER_TICK,
            self.children_cpu_ns / NS_PER_TICK,
        );
        write!(out, " 0 0 0 0 0 {cpu} 0 {children} 0")?;
        // 18 and 19 are the priority and the nice value, 25 is the limit of the resident size.
        write!(
            out,
            " 20 0 {} 0 {} {} {} {}",
            self.threads,
            self.start_ns / NS_PER_TICK,
            used.size,
            used.resident / PAGE_SIZE,
            u64::MAX
        )?;
        let shown = self.memory.filter(|_| self.shows_addresses);
        let stack = shown.map(VmMapSet::initial_stack).unwrap_or_default();
        // 26 and 27 are where the code is, 29 and 30 where the thread runs.
        write!(out, " 0 0 {} 0 0", stack.pointer)?;
        // The first 31 signals. Tools take the others from `status`.
        const OLD_SIGNALS: u64 = 0x7fff_ffff;
        let signals = &self.signals;
        let pending = signals.thread_pending | signals.process_pending;
        for set in [pending, signals.blocked, signals.ignored, signals.caught] {
            write!(out, " {}", set & OLD_SIGNALS)?;
        }
        // 35 to 37 are what it waits for and swapped pages, 39 to 44 processor and scheduling.
        write!(out, " 0 0 0 {} 0 0 0 0 0 0", self.exit_signal)?;
        // 45 and 46 are where the data is, 52 is the exit status.
        writeln!(
            out,
            " 0 0 {} {} {} {} {} 0",
            shown.map_or(0, VmMapSet::brk_base),
            stack.args_start,
            stack.env_start,
            stack.env_start,
            stack.env_end
        )
    }

    /// Writes the numbers of pages that `proc_pid_statm(5)` lists.
    fn render_statm(&self, out: &mut TextWindow) -> fmt::Result {
        let used = MemoryUse::of(self.memory);
        writeln!(
            out,
            "{} {} {} {} 0 {} 0",
            used.size / PAGE_SIZE,
            used.resident / PAGE_SIZE,
            (used.resident_file + used.resident_shared) / PAGE_SIZE,
            used.code / PAGE_SIZE,
            (used.data + used.stack) / PAGE_SIZE
        )
    }

    fn render_status(&self, out: &mut TextWindow) -> fmt::Result {
        out.write_str("Name:\t")?;
        for &byte in self.comm {
            match byte {
                b'\n' => out.write_str("\\n")?,
                b'\\' => out.write_str("\\\\")?,
                byte => out.push(&[byte]),
            }
        }
        let (letter, name) = self.state.letter_and_name();
        writeln!(out)?;
        if let Some(umask) = self.umask {
            writeln!(out, "Umask:\t{umask:04o}")?;
        }
        writeln!(out, "State:\t{letter} ({name})")?;
        writeln!(out, "Tgid:\t{}", self.tgid.get())?;
        writeln!(out, "Pid:\t{}", self.id.get())?;
        writeln!(out, "PPid:\t{}", self.ppid())?;
        writeln!(out, "TracerPid:\t0")?;
        // The last one is for access to files. There is no call that sets it alone.
        let creds = &self.creds;
        let uids = [creds.uid, creds.euid, creds.suid, creds.euid];
        let gids = [creds.gid, creds.egid, creds.sgid, creds.egid];
        for (name, [real, effective, saved, files]) in [("Uid", uids), ("Gid", gids)] {
            writeln!(out, "{name}:\t{real}\t{effective}\t{saved}\t{files}")?;
        }
        writeln!(out, "FDSize:\t{}", self.fd_slots)?;
        write!(out, "Groups:\t")?;
        for group in self.groups {
            write!(out, "{group} ")?;
        }
        writeln!(out)?;
        if self.memory.is_some() {
            let used = MemoryUse::of(self.memory);
            let private = used.resident - used.resident_file - used.resident_shared;
            for (name, bytes) in [
                ("VmPeak", used.size),
                ("VmSize", used.size),
                ("VmLck", 0),
                ("VmHWM", used.resident),
                ("VmRSS", used.resident),
                ("RssAnon", private),
                ("RssFile", used.resident_file),
                ("RssShmem", used.resident_shared),
                ("VmData", used.data),
                ("VmStk", used.stack),
                ("VmExe", used.code),
                ("VmSwap", 0),
            ] {
                writeln!(out, "{name}:\t{:8} kB", bytes / 1024)?;
            }
        }
        writeln!(out, "Threads:\t{}", self.threads)?;
        let signals = &self.signals;
        for (name, set) in [
            ("SigPnd", signals.thread_pending),
            ("ShdPnd", signals.process_pending),
            ("SigBlk", signals.blocked),
            ("SigIgn", signals.ignored),
            ("SigCgt", signals.caught),
        ] {
            writeln!(out, "{name}:\t{set:016x}")?;
        }
        writeln!(out, "NoNewPrivs:\t{}", u8::from(self.no_new_privs))?;
        writeln!(out, "Seccomp:\t0")?;
        writeln!(out, "Cpus_allowed:\t1\nCpus_allowed_list:\t0")
    }
}

/// How far a `read` of `maps` has come. The next one goes on there, and doesn't have to go through
/// all the lines before that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapsPosition {
    /// Where the line of the next mapping starts in the text.
    offset: u64,
    /// The next mapping is the one that contains this address, or the first one behind it.
    va: u64,
}

/// Part of the text of `maps`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MapsPart {
    pub text: Vec<u8>,
    /// Where the next `read` goes on.
    pub end: MapsPosition,
    /// Set if there is more to come, but it took too long.
    pub is_cut: bool,
}

/// Most paths that a `read` of `maps` remembers. All of them together could fill the memory.
const KEPT_PATHS: usize = 4;

/// Returns up to `len` bytes of the text of `maps` from `start` on.
///
/// `last` is where the last `read` has ended. `file_path` finds the path of a file that was opened
/// at a place. If `is_late` returns `true`, this looks for no more than one path.
pub fn render_maps(
    memory: &VmMapSet,
    (start, len): (u64, usize),
    last: MapsPosition,
    mut file_path: impl FnMut(ObjHandle, &FilePlace) -> Option<Vec<u8>>,
    is_late: impl Fn() -> bool,
) -> MapsPart {
    let mut end = if last.offset <= start {
        last
    } else {
        MapsPosition::default()
    };
    let mut out = TextWindow::new(start - end.offset, len);
    let mut paths: Vec<((ObjHandle, &FilePlace), Vec<u8>)> = Vec::new();
    let mut is_cut = false;
    let start_va = end.va;
    for vma in memory.iter().filter(|vma| start_va < vma.end) {
        if out.is_full() {
            break;
        }
        let file = vma.file_backing.zip(vma.file_place.as_deref());
        let file = file.map(|(backing, place)| (backing.handle, place));
        if let Some(file) = file.filter(|file| paths.iter().all(|(known, _)| known != file)) {
            if !paths.is_empty() && is_late() {
                is_cut = true;
                break;
            }
            if paths.len() == KEPT_PATHS {
                paths.remove(0);
            }
            paths.push((file, file_path(file.0, file.1).unwrap_or_default()));
        }
        let path = paths.iter().find(|&&(known, _)| Some(known) == file);
        let line = maps_line(memory, vma, path.map_or(&[], |(_, path)| path));
        out.push(&line);
        if !out.is_full() {
            end.offset += line.len() as u64;
            end.va = vma.end;
        }
    }
    MapsPart {
        text: out.into_text(),
        end,
        is_cut,
    }
}

/// Returns the line of `maps` for `vma`, which maps the file `path`, if any.
fn maps_line(memory: &VmMapSet, vma: &VmMapping, path: &[u8]) -> Vec<u8> {
    /// Column that the names start at.
    const NAME_COLUMN: usize = 73;
    let bit = |flag, letter| {
        if vma.prot.contains(flag) {
            letter
        } else {
            '-'
        }
    };
    let mut line = TextWindow::all();
    // Writing to a `TextWindow` can't fail.
    let _ = write!(
        line,
        "{:08x}-{:08x} {}{}{}{}",
        vma.start,
        vma.end,
        bit(ProtFlags::READ, 'r'),
        bit(ProtFlags::WRITE, 'w'),
        bit(ProtFlags::EXEC, 'x'),
        if vma.flags.contains(MmapFlags::SHARED) {
            's'
        } else {
            'p'
        }
    );
    let heap = memory.brk_base()..memory.brk_current();
    let (offset, major, minor, inode, name) = match vma.file_backing {
        Some(file) => {
            let inode = file.handle.id.get();
            (file.offset, ROOT_DEV_MAJOR, ROOT_DEV_MINOR, inode, path)
        }
        None if (vma.start..vma.end).contains(&memory.initial_stack().pointer) => {
            (0, 0, 0, 0, &b"[stack]"[..])
        }
        None if vma.start < heap.end && heap.start < vma.end => (0, 0, 0, 0, &b"[heap]"[..]),
        None => (0, 0, 0, 0, &[][..]),
    };
    let _ = write!(line, " {offset:08x} {major:02x}:{minor:02x} {inode} ");
    let mut line = line.into_text();
    if !name.is_empty() {
        line.resize(line.len().max(NAME_COLUMN), b' ');
    }
    for &byte in name {
        match byte {
            b'\n' => line.extend_from_slice(b"\\012"),
            byte => line.push(byte),
        }
    }
    line.push(b'\n');
    line
}

/// A descriptor of any process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdPlace {
    pub table: FdTableId,
    pub fd: i32,
}

/// What a link of a process leads to.
#[derive(Clone, Debug)]
pub enum LinkTarget<'a> {
    /// A file that is open as a descriptor.
    Open(FdPlace, &'a OpenFileDesc),
    /// The root directory.
    Root,
    /// A directory in SnapFS.
    Dir(ObjHandle),
    /// A directory in `/dev` or `/proc`.
    Node(PseudoNode),
    /// The program.
    Program(&'a Program),
}

/// The processes that a thread sees in `/proc`.
#[derive(Clone, Copy)]
pub struct Processes<'a> {
    pub table: &'a ProcessTable,
    pub runtimes: &'a BTreeMap<TaskId, TaskRuntimeState>,
    pub fs_infos: &'a FsInfoTable,
    /// The thread that looks.
    pub reader: ProcTask,
}

impl<'a> Processes<'a> {
    /// Returns the thread that files such as `stat` are about. For a process, that is the first
    /// one. It may have ended.
    pub fn thread_of(&self, task: ProcTask) -> Option<TaskId> {
        let group = self.table.thread_group(task.tgid)?;
        match task.tid {
            Some(tid) if group.threads.contains(&tid) => Some(tid),
            Some(tid) => (tid == group.leader_tid).then_some(tid),
            None => Some(group.leader_tid),
        }
    }

    /// Returns `true` if `task` has a directory in `/proc`.
    pub fn exists(&self, task: ProcTask) -> bool {
        self.thread_of(task).is_some()
    }

    /// Returns `true` if the current directory of the reader is in `/proc/<pid>`, and that process
    /// or thread is gone.
    pub fn has_lost_cwd(&self) -> bool {
        let runtime = self
            .thread_of(self.reader)
            .and_then(|tid| self.runtimes.get(&tid));
        let info = runtime.and_then(|runtime| self.fs_infos.get(runtime.fs_info));
        info.is_some_and(|info| !self.has_cwd(info))
    }

    /// Returns `false` if the current directory `info` is in `/proc/<pid>`, and that process or thread
    /// is gone. Another one can have got its number.
    fn has_cwd(&self, info: &FsInfo) -> bool {
        match (info.pseudo_cwd, info.cwd_process) {
            (Some(PseudoNode::Process(task, _)), serial @ Some(_)) => {
                self.table.serial(task) == serial
            }
            _ => true,
        }
    }

    /// Returns the user and groups of `task`, also if it has ended.
    pub fn creds_of(&self, task: ProcTask) -> Option<Credentials> {
        let record = self.table.process(self.thread_of(task)?);
        let ended = self.table.thread_group(task.tgid)?.ended_leader;
        record
            .map(|record| record.creds)
            .or(ended.map(|leader| leader.creds))
    }

    /// Returns `true` if the reader may see what [`ProcessFile::is_private`] is about.
    pub fn may_inspect(&self, task: ProcTask) -> bool {
        if task.tgid == self.reader.tgid {
            return true;
        }
        let (Some(reader), Some(creds)) = (self.creds_of(self.reader), self.creds_of(task)) else {
            return false;
        };
        let same_user = [creds.uid, creds.euid, creds.suid] == [reader.euid; 3]
            && [creds.gid, creds.egid, creds.sgid] == [reader.egid; 3];
        reader.euid == 0 || same_user && self.is_dumpable(task)
    }

    /// Returns `false` if only root may look at the memory of `task`.
    pub fn is_dumpable(&self, task: ProcTask) -> bool {
        let record = self.thread_of(task).and_then(|tid| self.table.process(tid));
        let space = record.and_then(|record| self.table.addr_space(record.addr_space));
        space.is_none_or(|(_, memory, _)| memory.is_dumpable())
    }

    /// Follows a link of `task`. Fails with [`Errno::ENOENT`] if there is no such process,
    /// thread or descriptor, or if it has ended.
    pub fn follow(&self, task: ProcTask, link: ProcessFile) -> Result<LinkTarget<'a>, Errno> {
        let tid = self.thread_of(task).ok_or(Errno::ENOENT)?;
        let record = self.table.process(tid).ok_or(Errno::ENOENT)?;
        if !self.may_inspect(task) {
            return Err(Errno::EACCES);
        }
        let runtime = self.runtimes.get(&tid).ok_or(Errno::ENOENT)?;
        match link {
            ProcessFile::FdLink(fd) => {
                let table = record.fd_table;
                let (fds, _) = self.table.fd_table(table).ok_or(Errno::ENOENT)?;
                let ofd = fds.get(fd).map_err(|_| Errno::ENOENT)?;
                Ok(LinkTarget::Open(FdPlace { table, fd }, ofd))
            }
            ProcessFile::Cwd => {
                let info = self.fs_infos.get(runtime.fs_info);
                let info = info
                    .filter(|info| self.has_cwd(info))
                    .ok_or(Errno::ENOENT)?;
                Ok(match info.pseudo_cwd {
                    Some(node) => LinkTarget::Node(node),
                    None => LinkTarget::Dir(info.cwd_handle),
                })
            }
            ProcessFile::Root => Ok(LinkTarget::Root),
            ProcessFile::Exe => {
                let space = self.table.addr_space(record.addr_space);
                let program = space.and_then(|(_, memory, _)| memory.program());
                Ok(LinkTarget::Program(program.ok_or(Errno::ENOENT)?))
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;

    use frame_mock::MockFrame;

    use super::*;
    use crate::frame_alloc::FrameAllocator;
    use crate::page_fault::{resolve_page_fault, PF_ERR_USER, PF_ERR_WRITE};
    use crate::vm_mappings::InitialStack;
    use frame_api::{VerifiedFrame, VmSpaceOps};

    fn id(raw: u32) -> TaskId {
        TaskId::new(raw).unwrap()
    }

    fn view(memory: &VmMapSet) -> ProcessView<'_> {
        ProcessView {
            id: id(33),
            tgid: id(31),
            ppid: Some(id(30)),
            pgid: id(29),
            sid: id(28),
            comm: b"a b) R\\\n",
            state: ProcessState::Sleeping,
            creds: Credentials {
                uid: 1000,
                euid: 1001,
                suid: 1002,
                gid: 2000,
                egid: 2001,
                sgid: 2002,
            },
            groups: &[5, 2000],
            umask: Some(0o27),
            threads: 3,
            terminal: Some((4, Some(id(29)))),
            cpu_ns: 1_239_999_999,
            children_cpu_ns: 70_000_000,
            start_ns: 42_019_999_999,
            memory: Some(memory),
            fd_slots: 256,
            signals: SignalSets {
                thread_pending: 1 << 9,
                process_pending: 1 << 11,
                blocked: 1 << 33 | 1,
                ignored: 1 << 12,
                caught: 1 << 1,
            },
            exit_signal: 17,
            no_new_privs: true,
            shows_addresses: true,
        }
    }

    /// Two pages of code, a page that was written to and one that wasn't, and a stack.
    fn memory() -> VmMapSet {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let mut alloc = FrameAllocator::new(ram_base, 16 * PAGE_SIZE).unwrap();
        let mut memory = VmMapSet::new();
        let anonymous = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED;
        for (start, pages, prot) in [
            (0x2000_0000, 2, ProtFlags::READ.union(ProtFlags::EXEC)),
            (0x3000_0000, 2, ProtFlags::READ.union(ProtFlags::WRITE)),
            (0x7000_0000, 1, ProtFlags::READ.union(ProtFlags::WRITE)),
        ] {
            let (space, len) = (frame.user_space_mut(), pages * PAGE_SIZE);
            memory
                .mmap_demand_zero(space, &mut alloc, 1, start, len, prot, anonymous)
                .unwrap();
        }
        let access = PF_ERR_USER | PF_ERR_WRITE;
        let space = frame.user_space_mut();
        resolve_page_fault(space, &mut alloc, &mut memory, 1, 0x3000_0000, access).unwrap();
        memory.set_initial_stack(InitialStack {
            pointer: 0x7000_0800,
            args_start: 0x7000_0900,
            env_start: 0x7000_0910,
            env_end: 0x7000_0920,
        });
        memory
    }

    fn text(view: &ProcessView<'_>, file: ProcessFile) -> String {
        let mut out = TextWindow::all();
        view.render(file, &mut out);
        String::from_utf8(out.into_text()).unwrap()
    }

    #[test]
    fn a_window_keeps_what_was_asked_for() {
        for (offset, len, expected) in [
            (0, 100, "hello, world"),
            (0, 5, "hello"),
            (3, 6, "lo, wo"),
            (7, 100, "world"),
            (12, 1, ""),
            (u64::MAX, usize::MAX, ""),
        ] {
            let (mut out, comma) = (TextWindow::new(offset, len), ',');
            write!(out, "hello{comma} ").unwrap();
            assert_eq!(out.is_full(), len <= 5 && offset == 0);
            out.push(b"world");
            assert_eq!(out.into_text(), expected.as_bytes(), "{offset} {len}");
        }
        let mut out = TextWindow::new(10, 4);
        assert_eq!((out.skip(8), out.skip(8)), (8, 2));
        out.push(b"abcdef");
        assert_eq!(out.into_text(), b"abcd");
    }

    #[test]
    fn stat_has_the_fields_of_linux() {
        let memory = memory();
        let view = view(&memory);
        let stat = text(&view, ProcessFile::Stat);
        // The name can hold anything, so tools look for the last parenthesis.
        let rest = stat.strip_prefix("33 (a b) R\\\n) ").expect(&stat);
        let rest = rest.strip_suffix('\n').unwrap();
        let fields: Vec<&str> = rest.split(' ').collect();
        assert_eq!(fields.len(), 50);
        let field = |number: usize| fields[number - 3];
        for (number, expected) in [
            (3, "S"),
            (4, "30"),
            (5, "29"),
            (6, "28"),
            // Terminal 136:4.
            (7, "34820"),
            (8, "29"),
            (14, "123"),
            (16, "7"),
            (18, "20"),
            (20, "3"),
            (22, "4201"),
            (23, "20480"),
            (24, "1"),
            (25, "18446744073709551615"),
            (28, "1879050240"),
            // Signals 10 and 12, 1, 13 and 2. Those above 31 aren't in here.
            (31, "2560"),
            (32, "1"),
            (33, "4096"),
            (34, "2"),
            (38, "17"),
            (48, "1879050496"),
            (49, "1879050512"),
            (50, "1879050512"),
            (51, "1879050528"),
            (52, "0"),
        ] {
            assert_eq!(field(number), expected, "field {number} of {stat}");
        }

        let ended = ProcessView {
            comm: b"init",
            state: ProcessState::Zombie,
            ppid: None,
            terminal: None,
            memory: None,
            ..view.clone()
        };
        let stat = text(&ended, ProcessFile::Stat);
        assert!(stat.starts_with("33 (init) Z 0 29 28 0 -1 0 "), "{stat}");
        assert_eq!(stat.split_whitespace().nth(22), Some("0"));

        // Others don't see where things are.
        let hidden = ProcessView {
            shows_addresses: false,
            ..view
        };
        assert!(!text(&hidden, ProcessFile::Stat).contains("1879050"));
    }

    #[test]
    fn status_statm_and_comm() {
        let memory = memory();
        let view = view(&memory);
        let status = text(&view, ProcessFile::Status);
        let expected =
            "Name:\ta b) R\\\\\\n\nUmask:\t0027\nState:\tS (sleeping)\nTgid:\t31\nPid:\t33\n\
                        PPid:\t30\nTracerPid:\t0\nUid:\t1000\t1001\t1002\t1001\n\
                        Gid:\t2000\t2001\t2002\t2001\nFDSize:\t256\nGroups:\t5 2000 \n";
        assert!(status.starts_with(expected), "{status}");
        for line in [
            "VmSize:\t      20 kB",
            "VmRSS:\t       4 kB",
            "RssAnon:\t       4 kB",
            "VmData:\t       8 kB",
            "VmStk:\t       4 kB",
            "VmExe:\t       8 kB",
            "Threads:\t3",
            "SigPnd:\t0000000000000200",
            "ShdPnd:\t0000000000000800",
            "SigBlk:\t0000000200000001",
            "SigIgn:\t0000000000001000",
            "SigCgt:\t0000000000000002",
            "NoNewPrivs:\t1",
        ] {
            assert!(status.lines().any(|found| found == line), "{line}");
        }
        assert_eq!(text(&view, ProcessFile::Statm), "5 1 0 2 0 3 0\n");
        assert_eq!(text(&view, ProcessFile::Comm), "a b) R\\\n\n");

        let ended = ProcessView {
            state: ProcessState::Zombie,
            umask: None,
            memory: None,
            ..view
        };
        let status = text(&ended, ProcessFile::Status);
        assert!(status.contains("\nState:\tZ (zombie)\n"));
        assert!(!status.contains("Umask:") && !status.contains("\nVm"));
        assert_eq!(text(&ended, ProcessFile::Statm), "0 0 0 0 0 0 0\n");
    }

    #[test]
    fn maps_shows_where_things_are() {
        let memory = memory();
        let mut stack = String::from("70000000-70001000 rw-p 00000000 00:00 0 ");
        while stack.len() < 73 {
            stack.push(' ');
        }
        let lines = [
            String::from("20000000-20002000 r-xp 00000000 00:00 0 "),
            String::from("30000000-30002000 rw-p 00000000 00:00 0 "),
            stack + "[stack]",
        ];
        let expected = (lines.join("\n") + "\n").into_bytes();
        let read = |start, len, last| {
            let part = render_maps(&memory, (start, len), last, |_, _| None, || true);
            assert!(!part.is_cut);
            (part.text, part.end)
        };
        let (maps, end) = read(0, usize::MAX, MapsPosition::default());
        assert_eq!(maps, expected);
        assert_eq!(end.offset, maps.len() as u64);
        assert!(read(end.offset, 10, end).0.is_empty());
        // A `read` in the middle, and reads of all lengths from the start to the end.
        let part = read(30, 60, MapsPosition::default()).0;
        assert_eq!(part, expected[30..90]);
        for len in 1..=expected.len() {
            let (mut maps, mut last) = (Vec::new(), MapsPosition::default());
            loop {
                let (part, end) = read(maps.len() as u64, len, last);
                if part.is_empty() {
                    break;
                }
                maps.extend(part);
                last = end;
            }
            assert_eq!(maps, expected, "{len} bytes at a time");
            // Back to the start.
            assert_eq!(read(3, 7, last).0, expected[3..10]);
        }
    }
}
