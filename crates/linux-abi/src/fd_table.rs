//! Per-process file descriptor table, refcounted open file descriptions, `dup*`, `fcntl`, and `close`.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use snapfs_core::FilePlace;

use crate::errno::Errno;
use crate::pty::PtyEnd;

/// Linux x86-64 open access mode mask (`<asm-generic/fcntl.h>`).
pub const O_ACCMODE: u32 = 0o3;
/// Open for reading only.
pub const O_RDONLY: u32 = 0;
/// Open for writing only.
pub const O_WRONLY: u32 = 1;
/// Open for reading and writing.
pub const O_RDWR: u32 = 2;
/// Create file if it does not exist.
pub const O_CREAT: u32 = 0o100;
/// Exclusive use flag when combined with [`O_CREAT`].
pub const O_EXCL: u32 = 0o200;
/// Don't make the opened terminal the controlling terminal.
pub const O_NOCTTY: u32 = 0o400;
/// Truncate existing regular file to length 0 on open.
pub const O_TRUNC: u32 = 0o1000;
/// Append writes to the end of the file.
pub const O_APPEND: u32 = 0o2000;
/// Non-blocking I/O mode.
pub const O_NONBLOCK: u32 = 0o4000;
/// Direct I/O / packet mode for pipes (`pipe2`).
pub const O_DIRECT: u32 = 0o40000;
/// Fail if the opened pathname is not a directory.
pub const O_DIRECTORY: u32 = 0o200000;
/// Set close-on-exec (`FD_CLOEXEC`) on the newly allocated descriptor slot.
pub const O_CLOEXEC: u32 = 0o2000000;

/// Per-descriptor flag: close the descriptor across `execve`.
pub const FD_CLOEXEC: u32 = 1;

/// `fcntl` command: duplicate `fd` to the lowest free descriptor `>= arg` with `FD_CLOEXEC` cleared.
pub const F_DUPFD: i32 = 0;
/// `fcntl` command: return the per-descriptor flags (`FD_CLOEXEC`).
pub const F_GETFD: i32 = 1;
/// `fcntl` command: set the per-descriptor flags (`FD_CLOEXEC`).
pub const F_SETFD: i32 = 2;
/// `fcntl` command: return the open file description access mode and status flags.
pub const F_GETFL: i32 = 3;
/// `fcntl` command: update mutable file status flags (`O_APPEND`, `O_NONBLOCK`, `O_DIRECT`).
pub const F_SETFL: i32 = 4;
/// `fcntl` command: duplicate `fd` to the lowest free descriptor `>= arg` with `FD_CLOEXEC` set.
pub const F_DUPFD_CLOEXEC: i32 = 1030;

/// Default per-table maximum number of open file descriptors.
pub const DEFAULT_MAX_FDS: usize = 1024;

/// Maximum configurable `max_fds` so every valid descriptor index fits in a non-negative `i32`.
const MAX_FD_LIMIT: usize = i32::MAX as usize;

/// Bitmask of Linux x86-64 open access mode, creation, and file status flags.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OpenFlags(u32);

impl OpenFlags {
    /// Mask covering the access mode bits (`O_RDONLY`, `O_WRONLY`, `O_RDWR`).
    pub const ACCMODE: Self = Self(O_ACCMODE);
    /// Read-only access mode.
    pub const RDONLY: Self = Self(O_RDONLY);
    /// Write-only access mode.
    pub const WRONLY: Self = Self(O_WRONLY);
    /// Read-write access mode.
    pub const RDWR: Self = Self(O_RDWR);
    /// Create file if absent.
    pub const CREAT: Self = Self(O_CREAT);
    /// Fail if file already exists (with [`Self::CREAT`]).
    pub const EXCL: Self = Self(O_EXCL);
    /// Truncate file on open.
    pub const TRUNC: Self = Self(O_TRUNC);
    /// Append mode (shared file status flag).
    pub const APPEND: Self = Self(O_APPEND);
    /// Non-blocking mode (shared file status flag).
    pub const NONBLOCK: Self = Self(O_NONBLOCK);
    /// Direct / packet mode (shared file status flag; used by `pipe2`).
    pub const DIRECT: Self = Self(O_DIRECT);
    /// Require the opened path to be a directory (stripped on [`OpenFileDesc::new`]).
    pub const DIRECTORY: Self = Self(O_DIRECTORY);
    /// Close-on-exec open flag (translated to [`FdFlags::CLOEXEC`] on the descriptor slot).
    pub const CLOEXEC: Self = Self(O_CLOEXEC);

    /// File status flags mutable through `fcntl(F_SETFL)`.
    pub const STATUS_FLAGS: Self = Self(O_APPEND | O_NONBLOCK | O_DIRECT);

    /// Flags retained on an [`OpenFileDesc`] (access mode plus mutable status flags).
    pub const OFD_FLAGS: Self = Self(O_ACCMODE | O_APPEND | O_NONBLOCK | O_DIRECT);

    /// All open flags defined in this module.
    pub const ALL_VALID: Self = Self(
        O_ACCMODE
            | O_CREAT
            | O_EXCL
            | O_TRUNC
            | O_APPEND
            | O_NONBLOCK
            | O_DIRECT
            | O_DIRECTORY
            | O_CLOEXEC,
    );

    /// Constructs [`OpenFlags`] if no bits outside [`Self::ALL_VALID`] are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_VALID.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs [`OpenFlags`], masking off any bits outside [`Self::ALL_VALID`].
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_VALID.0)
    }

    /// Returns the raw `u32` bit representation.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no bits are set (`O_RDONLY` with no extra flags).
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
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

    /// Returns only the access mode bits (`self & O_ACCMODE`).
    pub const fn access_mode(self) -> Self {
        Self(self.0 & O_ACCMODE)
    }

    /// Returns `true` if the access mode is `O_RDONLY`, `O_WRONLY`, or `O_RDWR` (not `3`).
    pub const fn is_valid_access_mode(self) -> bool {
        (self.0 & O_ACCMODE) != O_ACCMODE
    }

    /// Returns `true` if the access mode allows reading (`O_RDONLY` or `O_RDWR`).
    pub const fn is_readable(self) -> bool {
        matches!(self.0 & O_ACCMODE, O_RDONLY | O_RDWR)
    }

    /// Returns `true` if the access mode allows writing (`O_WRONLY` or `O_RDWR`).
    pub const fn is_writable(self) -> bool {
        matches!(self.0 & O_ACCMODE, O_WRONLY | O_RDWR)
    }

    /// Returns only the mutable file status flags (`O_APPEND | O_NONBLOCK`).
    pub const fn status_flags(self) -> Self {
        Self(self.0 & Self::STATUS_FLAGS.0)
    }

    /// Returns the subset of flags retained on an [`OpenFileDesc`] (access mode + status flags).
    pub const fn for_ofd(self) -> Self {
        Self(self.0 & Self::OFD_FLAGS.0)
    }

    /// Replaces only [`Self::STATUS_FLAGS`] with those from `new_flags`, preserving access mode
    /// and all non-status bits (`F_SETFL` semantics).
    pub const fn with_status_flags(self, new_flags: Self) -> Self {
        Self((self.0 & !Self::STATUS_FLAGS.0) | (new_flags.0 & Self::STATUS_FLAGS.0))
    }
}

impl BitOr for OpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for OpenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.insert(rhs);
    }
}

impl BitAnd for OpenFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for OpenFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Per-descriptor flags stored on each slot in [`FDTable`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FdFlags(u32);

impl FdFlags {
    /// No per-descriptor flags set.
    pub const EMPTY: Self = Self(0);
    /// Close this descriptor automatically on `execve`.
    pub const CLOEXEC: Self = Self(FD_CLOEXEC);

    /// Constructs [`FdFlags`] if no bits outside [`FD_CLOEXEC`] are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !FD_CLOEXEC) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs [`FdFlags`], masking off any bits outside [`FD_CLOEXEC`].
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & FD_CLOEXEC)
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

    /// Returns `true` if [`Self::CLOEXEC`] is set.
    pub const fn is_cloexec(self) -> bool {
        (self.0 & FD_CLOEXEC) != 0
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
}

impl BitOr for FdFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for FdFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.insert(rhs);
    }
}

impl BitAnd for FdFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for FdFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Opaque identifier referencing an external backing object (inode, pipe, socket, epoll, etc.)
/// stored outside [`FDTable`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(u64);

impl ObjectId {
    /// Wraps a raw `u64` backing object identifier.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier of a shared open file description entry inside an [`FDTable`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfdId(usize);

impl OfdId {
    /// Returns the raw table index for this open file description.
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for OfdId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Default backing handle kind stored inside an [`OpenFileDesc`].
///
/// [`FDTable`] is generic over `H = OfdKind`, so downstream subsystems (`LX06`, `LX07`, `LX08`,
/// `LX13`, `LX14`, `LX15`, `LX19`) can either use typed variants ([`OfdKind::Pipe`],
/// [`OfdKind::EventFd`], [`OfdKind::Epoll`]), reference external objects via [`OfdKind::Custom`],
/// or instantiate `FDTable<MyHandle>` directly without modifying `FDTable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OfdKind {
    /// Standard input stream.
    Stdin,
    /// Standard output stream.
    Stdout,
    /// Standard error stream.
    Stderr,
    /// Anonymous pipe object managed by [`crate::pipe::PipeTable`].
    Pipe(ObjectId),
    /// Linux `eventfd` counter object managed by [`crate::eventfd::EventFdTable`].
    EventFd(ObjectId),
    /// Linux `timerfd` timer object managed by [`crate::timerfd::TimerFdTable`].
    TimerFd(ObjectId),
    /// Linux `inotify` object managed by [`crate::inotify::InotifyTable`].
    Inotify(ObjectId),
    /// One end of a pseudo-terminal managed by [`crate::pty::PtyTable`].
    Pty(PtyEnd),
    /// `AF_UNIX` socket managed by [`crate::unix_socket::UnixTable`].
    Unix(ObjectId),
    /// Linux `epoll` instance managed by [`crate::epoll::EpollTable`].
    Epoll(ObjectId),
    /// Network socket managed by [`crate::socket_syscalls::SocketTable`].
    Socket(ObjectId),
    /// Regular file backed by a SnapFS [`snapfs_core::ObjHandle`].
    File(snapfs_core::ObjHandle),
    /// Directory backed by a SnapFS [`snapfs_core::ObjHandle`].
    Dir(snapfs_core::ObjHandle),
    /// Opaque identifier referencing a backing kernel object managed outside [`FDTable`].
    Custom(ObjectId),
}

/// The part of an open file description that can change after `open`.
#[derive(Debug, PartialEq, Eq)]
struct OfdState {
    flags: Cell<OpenFlags>,
    offset: Cell<u64>,
    /// Set while an [`OffsetGuard`] exists.
    offset_held: Cell<bool>,
    /// See [`OpenFileDesc::place`].
    place: RefCell<Option<HeldPlace>>,
    /// See [`OpenFileDesc::set_mapped`].
    mapped: Cell<bool>,
}

/// Counts the bytes of the names that open files keep, for [`OpenFileDesc::place`].
///
/// All clones count together. At [`Self::MAX_BYTES`], further files are open without a name.
#[derive(Clone, Debug, Default)]
pub struct NameMemory(Rc<Cell<usize>>);

impl NameMemory {
    /// Most bytes that the names of all open files take together.
    pub const MAX_BYTES: usize = 256 * 1024;

    fn hold(&self, place: FilePlace) -> Option<HeldPlace> {
        let bytes = self.0.get() + place.name.capacity();
        (bytes <= Self::MAX_BYTES).then(|| {
            self.0.set(bytes);
            HeldPlace {
                place,
                memory: self.clone(),
            }
        })
    }
}

/// A name whose bytes are counted in `memory` as long as this exists.
#[derive(Debug)]
struct HeldPlace {
    place: FilePlace,
    memory: NameMemory,
}

impl PartialEq for HeldPlace {
    fn eq(&self, other: &Self) -> bool {
        self.place == other.place
    }
}

impl Eq for HeldPlace {}

impl Drop for HeldPlace {
    fn drop(&mut self) {
        let bytes = self.memory.0.get() - self.place.name.capacity();
        self.memory.0.set(bytes);
    }
}

/// Exclusive use of an open file description's offset, like `f_pos_lock` in Linux.
///
/// A call that moves the offset holds this from reading the offset until storing the new one, also
/// across preemption points, so two calls never transfer the same range. Dropping it gives the
/// offset back.
#[derive(Debug)]
pub struct OffsetGuard {
    state: Rc<OfdState>,
}

impl OffsetGuard {
    /// Returns the byte offset.
    pub fn get(&self) -> u64 {
        self.state.offset.get()
    }

    /// Sets the byte offset.
    pub fn set(&mut self, offset: u64) {
        self.state.offset.set(offset);
    }
}

impl Drop for OffsetGuard {
    fn drop(&mut self) {
        self.state.offset_held.set(false);
    }
}

/// Open file description shared across duplicated file descriptors.
///
/// File status flags (`O_APPEND`, `O_NONBLOCK`) and the seek offset live here so changes made
/// through one descriptor are immediately visible through any descriptor sharing the description.
/// Per-descriptor flags (`FD_CLOEXEC`) are stored separately on each slot in [`FDTable`].
///
/// A clone is the same description, not a new one: both see each other's changes to the offset
/// and flags. This is how the [`FDTable`] copies of a parent and child process share it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenFileDesc<H = OfdKind> {
    /// Backing object handle.
    pub kind: H,
    state: Rc<OfdState>,
    /// Unique owner ID for OFD-scoped advisory locks (`flock` / `F_OFD_*`), or `0` if not yet
    /// assigned. Must be assigned before a `fork`, because clones do not share later changes.
    pub lock_id: u64,
}

impl<H> OpenFileDesc<H> {
    /// Creates a new [`OpenFileDesc`] at offset `0`, retaining access mode and status flags
    /// ([`OpenFlags::for_ofd`]).
    pub fn new(kind: H, flags: OpenFlags) -> Self {
        Self::with_offset(kind, flags, 0)
    }

    /// Creates a new [`OpenFileDesc`] with an explicit initial byte offset.
    pub fn with_offset(kind: H, flags: OpenFlags, offset: u64) -> Self {
        Self {
            kind,
            state: Rc::new(OfdState {
                flags: Cell::new(flags.for_ofd()),
                offset: Cell::new(offset),
                offset_held: Cell::new(false),
                place: RefCell::new(None),
                mapped: Cell::new(false),
            }),
            lock_id: 0,
        }
    }

    /// Sets the name that the file was opened by, for [`Self::place`].
    pub fn opened_at(self, place: Option<FilePlace>, memory: &NameMemory) -> Self {
        let held = place.and_then(|place| memory.hold(place));
        self.state.place.replace(held);
        self
    }

    /// Returns the name that the file was opened by. It follows renames, and stays the same if
    /// that name is deleted. Directories opened by a path such as `.` have none, and neither do
    /// files for whose name there was no [`NameMemory`] left.
    pub fn place(&self) -> Option<FilePlace> {
        let held = self.state.place.borrow();
        held.as_ref().map(|held| held.place.clone())
    }

    /// Changes [`Self::place`] to `to` if it is `from`.
    pub fn follow_rename(&self, from: &FilePlace, to: &FilePlace) {
        let mut held = self.state.place.borrow_mut();
        if let Some(old) = held.take_if(|held| held.place == *from) {
            let memory = old.memory.clone();
            drop(old);
            *held = memory.hold(to.clone());
        }
    }

    /// Remembers that a program mapped the file, so that a mapping may still use the open file
    /// after its last descriptor is closed.
    pub fn set_mapped(&self) {
        self.state.mapped.set(true);
    }

    /// Returns `true` if [`Self::set_mapped`] was called.
    pub fn was_mapped(&self) -> bool {
        self.state.mapped.get()
    }

    /// Returns the access mode and file status flags (`O_CLOEXEC` and creation flags are stripped
    /// by [`Self::new`]).
    pub fn flags(&self) -> OpenFlags {
        self.state.flags.get()
    }

    /// Replaces the file status flags, keeping the access mode ([`OpenFlags::with_status_flags`]).
    pub fn set_status_flags(&mut self, flags: OpenFlags) {
        self.state.flags.set(self.flags().with_status_flags(flags));
    }

    /// Returns the byte offset for seekable files. Use [`Self::hold_offset`] to change it.
    pub fn offset(&self) -> u64 {
        self.state.offset.get()
    }

    /// Takes the offset for a call that moves it.
    ///
    /// Returns [`Errno::EAGAIN`] while another call holds it. That call is then waiting at one of
    /// its preemption points, further down the same stack, so waiting here would never end. The
    /// code that runs at the preemption point must repeat its call after that one has returned, and
    /// must not pass this error on to user space. The agent kernel runs no other call at its
    /// preemption points, so it never gets this error.
    pub fn hold_offset(&self) -> Result<OffsetGuard, Errno> {
        if self.state.offset_held.replace(true) {
            return Err(Errno::EAGAIN);
        }
        Ok(OffsetGuard {
            state: Rc::clone(&self.state),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FdSlot {
    ofd_id: OfdId,
    flags: FdFlags,
}

#[derive(Clone, Debug)]
struct OfdEntry<H> {
    desc: OpenFileDesc<H>,
    refcount: usize,
}

/// Per-process file descriptor table mapping non-negative descriptor numbers (`0..max_fds`)
/// to refcounted [`OpenFileDesc`] entries.
///
/// Uses an internal slot vector and OFD slab with explicit reference counts so all operations run
/// sequentially under `&self` / `&mut self` per design §4.2.
///
/// `fork` clones the table. The copy has its own descriptors, `FD_CLOEXEC` flags and reference
/// counts, but its entries are the same open file descriptions, so the offset and status flags of
/// a file opened before the `fork` stay shared by both processes (see [`OpenFileDesc`]).
#[derive(Clone, Debug)]
pub struct FDTable<H = OfdKind> {
    max_fds: usize,
    open_count: usize,
    slots: Vec<Option<FdSlot>>,
    ofds: Vec<Option<OfdEntry<H>>>,
    free_ofds: Vec<usize>,
}

impl<H> Default for FDTable<H> {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FDS)
    }
}

impl<H> FDTable<H> {
    /// Creates an empty [`FDTable`] allowing at most `max_fds` descriptors (`0..max_fds`).
    ///
    /// Values above `i32::MAX` are clamped so every valid descriptor fits in a non-negative `i32`.
    pub fn new(max_fds: usize) -> Self {
        Self {
            max_fds: max_fds.min(MAX_FD_LIMIT),
            open_count: 0,
            slots: Vec::new(),
            ofds: Vec::new(),
            free_ofds: Vec::new(),
        }
    }

    /// Returns the maximum number of descriptors permitted by this table.
    pub const fn max_fds(&self) -> usize {
        self.max_fds
    }

    /// Returns the number of currently open file descriptor slots.
    pub const fn len(&self) -> usize {
        self.open_count
    }

    /// Returns `true` if no file descriptors are currently open.
    pub const fn is_empty(&self) -> bool {
        self.open_count == 0
    }

    /// Returns `true` if `fd` is non-negative, in range, and currently open.
    pub fn is_open(&self, fd: i32) -> bool {
        self.slot(fd).is_ok()
    }

    /// Allocates the lowest free descriptor `< max_fds` pointing to a new open file description.
    ///
    /// Returns [`Errno::EMFILE`] if no descriptor slot is available, leaving the table unchanged.
    pub fn alloc(&mut self, ofd: OpenFileDesc<H>, fd_flags: FdFlags) -> Result<i32, Errno> {
        let fd_idx = self.find_free_slot(0)?;
        let ofd_id = self.insert_ofd(ofd);
        self.install_slot(
            fd_idx,
            FdSlot {
                ofd_id,
                flags: fd_flags,
            },
        );
        self.open_count += 1;
        i32::try_from(fd_idx).map_err(|_| Errno::EMFILE)
    }

    /// Returns `true` if at least one descriptor slot is free below `max_fds`.
    pub const fn has_free_slot(&self) -> bool {
        self.open_count < self.max_fds
    }

    /// Returns a shared reference to the open file description referenced by `fd`.
    ///
    /// Returns [`Errno::EBADF`] if `fd` is negative, out of range, or closed.
    pub fn get(&self, fd: i32) -> Result<&OpenFileDesc<H>, Errno> {
        let slot = self.slot(fd)?;
        self.ofds
            .get(slot.ofd_id.0)
            .and_then(Option::as_ref)
            .map(|entry| &entry.desc)
            .ok_or(Errno::EBADF)
    }

    /// Returns a mutable reference to the open file description referenced by `fd`.
    ///
    /// Returns [`Errno::EBADF`] if `fd` is negative, out of range, or closed.
    pub fn get_mut(&mut self, fd: i32) -> Result<&mut OpenFileDesc<H>, Errno> {
        let ofd_id = self.slot(fd)?.ofd_id;
        self.ofds
            .get_mut(ofd_id.0)
            .and_then(Option::as_mut)
            .map(|entry| &mut entry.desc)
            .ok_or(Errno::EBADF)
    }

    /// Returns the internal [`OfdId`] shared by `fd` and all of its duplicates.
    pub fn ofd_id(&self, fd: i32) -> Result<OfdId, Errno> {
        Ok(self.slot(fd)?.ofd_id)
    }

    /// Returns the live [`OpenFileDesc`] referenced by `ofd_id`, or `None` if all descriptors
    /// sharing that open file description have been closed.
    pub fn ofd_by_id(&self, ofd_id: OfdId) -> Option<&OpenFileDesc<H>> {
        self.ofds
            .get(ofd_id.0)
            .and_then(Option::as_ref)
            .map(|entry| &entry.desc)
    }

    /// Returns a currently open descriptor number referencing `ofd_id`, if any exists.
    pub fn find_fd_for_ofd(&self, ofd_id: OfdId) -> Option<i32> {
        self.slots
            .iter()
            .enumerate()
            .find_map(|(idx, slot)| match slot {
                Some(s) if s.ofd_id == ofd_id => i32::try_from(idx).ok(),
                _ => None,
            })
    }

    /// Returns the number of open descriptors currently sharing `fd`'s open file description.
    pub fn ofd_refcount(&self, fd: i32) -> Result<usize, Errno> {
        let ofd_id = self.slot(fd)?.ofd_id;
        self.ofds
            .get(ofd_id.0)
            .and_then(Option::as_ref)
            .map(|entry| entry.refcount)
            .ok_or(Errno::EBADF)
    }

    /// Returns the per-descriptor flags (`FD_CLOEXEC`) for `fd`.
    pub fn get_fd_flags(&self, fd: i32) -> Result<FdFlags, Errno> {
        Ok(self.slot(fd)?.flags)
    }

    /// Replaces the per-descriptor flags (`FD_CLOEXEC`) for `fd`.
    pub fn set_fd_flags(&mut self, fd: i32, flags: FdFlags) -> Result<(), Errno> {
        let idx = self.fd_index(fd)?;
        let slot = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        slot.flags = flags;
        Ok(())
    }

    /// Duplicates `oldfd` to the lowest free descriptor `< max_fds`, sharing the same open file
    /// description with `FD_CLOEXEC` cleared.
    pub fn dup(&mut self, oldfd: i32) -> Result<i32, Errno> {
        self.dup_from(oldfd, 0, FdFlags::EMPTY)
    }

    /// Duplicates `oldfd` onto `newfd` with `FD_CLOEXEC` cleared.
    ///
    /// - Validates `oldfd` is open ([`Errno::EBADF`]) and `0 <= newfd < max_fds` ([`Errno::EBADF`]).
    /// - If `oldfd == newfd` and `oldfd` is open, performs no change (preserving `FD_CLOEXEC`) and
    ///   returns `Ok(newfd)`.
    /// - Otherwise atomically closes any existing descriptor at `newfd` and points `newfd` to
    ///   `oldfd`'s open file description with `FD_CLOEXEC` cleared.
    ///
    /// Use [`Self::dup2_replacing`] when the caller needs the closed [`OpenFileDesc`] returned if
    /// replacing `newfd` dropped its reference count to `0`.
    pub fn dup2(&mut self, oldfd: i32, newfd: i32) -> Result<i32, Errno> {
        self.dup2_replacing(oldfd, newfd).map(|(fd, _)| fd)
    }

    /// Like [`Self::dup2`], also returning the evicted [`OpenFileDesc`] if replacing `newfd`
    /// caused its reference count to drop to `0`.
    pub fn dup2_replacing(
        &mut self,
        oldfd: i32,
        newfd: i32,
    ) -> Result<(i32, Option<OpenFileDesc<H>>), Errno> {
        let old_ofd_id = self.slot(oldfd)?.ofd_id;
        let new_idx = self.fd_index(newfd)?;
        if oldfd == newfd {
            return Ok((newfd, None));
        }
        let closed = self.replace_slot(new_idx, old_ofd_id, FdFlags::EMPTY)?;
        Ok((newfd, closed))
    }

    /// Duplicates `oldfd` onto `newfd`, rejecting `oldfd == newfd` and any flag bit outside
    /// [`O_CLOEXEC`] with [`Errno::EINVAL`].
    ///
    /// Sets `FD_CLOEXEC` on `newfd` if and only if `flags & O_CLOEXEC != 0`.
    ///
    /// Use [`Self::dup3_replacing`] when the caller needs the closed [`OpenFileDesc`] returned if
    /// replacing `newfd` dropped its reference count to `0`.
    pub fn dup3(&mut self, oldfd: i32, newfd: i32, flags: u32) -> Result<i32, Errno> {
        self.dup3_replacing(oldfd, newfd, flags).map(|(fd, _)| fd)
    }

    /// Like [`Self::dup3`], also returning the evicted [`OpenFileDesc`] if replacing `newfd`
    /// caused its reference count to drop to `0`.
    pub fn dup3_replacing(
        &mut self,
        oldfd: i32,
        newfd: i32,
        flags: u32,
    ) -> Result<(i32, Option<OpenFileDesc<H>>), Errno> {
        if (flags & !O_CLOEXEC) != 0 || oldfd == newfd {
            return Err(Errno::EINVAL);
        }
        let old_ofd_id = self.slot(oldfd)?.ofd_id;
        let new_idx = self.fd_index(newfd)?;
        let fd_flags = if (flags & O_CLOEXEC) != 0 {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        };
        let closed = self.replace_slot(new_idx, old_ofd_id, fd_flags)?;
        Ok((newfd, closed))
    }

    /// Executes a Linux `fcntl(fd, cmd, arg)` operation.
    ///
    /// Supported commands:
    /// - [`F_DUPFD`]: allocates the lowest free descriptor `>= arg` with `FD_CLOEXEC` cleared.
    /// - [`F_DUPFD_CLOEXEC`]: allocates the lowest free descriptor `>= arg` with `FD_CLOEXEC` set.
    /// - [`F_GETFD`]: returns the descriptor's [`FdFlags`] bits.
    /// - [`F_SETFD`]: sets the descriptor's [`FdFlags`] bits (truncated to [`FD_CLOEXEC`]).
    /// - [`F_GETFL`]: returns the shared open file description's [`OpenFlags`] bits.
    /// - [`F_SETFL`]: updates only [`OpenFlags::STATUS_FLAGS`] on the shared open file description,
    ///   preserving access mode and other non-status bits.
    ///
    /// Returns [`Errno::EBADF`] if `fd` is invalid/closed, [`Errno::EINVAL`] for unknown commands
    /// or `min_fd < 0` / `min_fd >= max_fds` (or `i32` overflow) in `F_DUPFD*`, and
    /// [`Errno::EMFILE`] when an in-range `min_fd` has no free descriptor `< max_fds`.
    pub fn fcntl(&mut self, fd: i32, cmd: i32, arg: u64) -> Result<u64, Errno> {
        // Validate `fd` first, matching Linux `fdget_raw(fd)` ordering.
        let slot = self.slot(fd)?;
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min_fd = i32::try_from(arg as i64).map_err(|_| Errno::EINVAL)?;
                if min_fd < 0 || (min_fd as usize) >= self.max_fds {
                    return Err(Errno::EINVAL);
                }
                let fd_flags = if cmd == F_DUPFD_CLOEXEC {
                    FdFlags::CLOEXEC
                } else {
                    FdFlags::EMPTY
                };
                let new_fd = self.dup_from(fd, min_fd as usize, fd_flags)?;
                Ok(new_fd as u64)
            }
            F_GETFD => Ok(u64::from(slot.flags.bits())),
            F_SETFD => {
                self.set_fd_flags(fd, FdFlags::from_bits_truncate(arg as u32))?;
                Ok(0)
            }
            F_GETFL => {
                let ofd = self.get(fd)?;
                Ok(u64::from(ofd.flags().bits()))
            }
            F_SETFL => {
                let new_status = OpenFlags::from_bits_truncate(arg as u32);
                self.get_mut(fd)?.set_status_flags(new_status);
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Closes `fd`, decrementing the reference count on its open file description.
    ///
    /// Returns `Ok(Some(ofd))` if this was the last descriptor referencing `ofd` so callers can
    /// flush or release backing resources, `Ok(None)` if other descriptors still reference it, or
    /// [`Errno::EBADF`] if `fd` is negative, out of range, or already closed.
    pub fn close(&mut self, fd: i32) -> Result<Option<OpenFileDesc<H>>, Errno> {
        let idx = self.fd_index(fd)?;
        let slot = self
            .slots
            .get_mut(idx)
            .and_then(Option::take)
            .ok_or(Errno::EBADF)?;
        self.open_count -= 1;
        self.trim_trailing_empty_slots();
        Ok(self.release_ofd(slot.ofd_id))
    }

    /// Closes every open descriptor whose [`FdFlags::CLOEXEC`] bit is set (for `execve`).
    ///
    /// Returns any [`OpenFileDesc`] values whose reference count dropped to `0`, in ascending
    /// descriptor order.
    pub fn close_on_exec(&mut self) -> Vec<OpenFileDesc<H>> {
        let mut closed = Vec::new();
        for idx in 0..self.slots.len() {
            let should_close = matches!(self.slots[idx], Some(slot) if slot.flags.is_cloexec());
            if should_close {
                if let Some(slot) = self.slots[idx].take() {
                    self.open_count -= 1;
                    if let Some(ofd) = self.release_ofd(slot.ofd_id) {
                        closed.push(ofd);
                    }
                }
            }
        }
        self.trim_trailing_empty_slots();
        closed
    }

    /// Iterates over each live unique [`OpenFileDesc`] stored in this table (once per open file
    /// description, regardless of how many `dup`'d descriptor slots reference it).
    ///
    /// Useful during `fork` when duplicating an [`FDTable`] across processes so external backing
    /// tables (e.g. `PipeTable::retain_ofd`, `EventFdTable::retain_ofd`) increment their
    /// reference counts exactly once per shared description.
    pub fn unique_ofds(&self) -> impl Iterator<Item = &OpenFileDesc<H>> {
        self.ofds
            .iter()
            .filter_map(|entry| entry.as_ref().map(|e| &e.desc))
    }

    /// Iterates over all currently open `(fd, &OpenFileDesc)` pairs in ascending descriptor order.
    ///
    /// Used by `/proc/self/fd` directory listing and `readlink` without scanning unused slots up
    /// to `max_fds`.
    pub fn open_fds(&self) -> impl Iterator<Item = (i32, &OpenFileDesc<H>)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| {
            let slot = (*slot)?;
            let fd = i32::try_from(idx).ok()?;
            let entry = self.ofds.get(slot.ofd_id.0)?.as_ref()?;
            Some((fd, &entry.desc))
        })
    }

    /// Closes every open descriptor in this table (for process exit) and returns all live unique
    /// [`OpenFileDesc`] values so callers can release external backing resources.
    pub fn close_all(&mut self) -> Vec<OpenFileDesc<H>> {
        self.slots.clear();
        self.open_count = 0;
        let mut closed = Vec::new();
        for slot in &mut self.ofds {
            if let Some(entry) = slot.take() {
                closed.push(entry.desc);
            }
        }
        self.free_ofds.clear();
        closed
    }

    fn fd_index(&self, fd: i32) -> Result<usize, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let idx = fd as usize;
        if idx >= self.max_fds {
            return Err(Errno::EBADF);
        }
        Ok(idx)
    }

    fn slot(&self, fd: i32) -> Result<FdSlot, Errno> {
        let idx = self.fd_index(fd)?;
        self.slots
            .get(idx)
            .and_then(|entry| *entry)
            .ok_or(Errno::EBADF)
    }

    fn find_free_slot(&self, min_fd: usize) -> Result<usize, Errno> {
        if min_fd >= self.max_fds {
            return Err(Errno::EMFILE);
        }
        if min_fd < self.slots.len() {
            for (idx, slot) in self.slots.iter().enumerate().skip(min_fd) {
                if slot.is_none() {
                    return Ok(idx);
                }
            }
        }
        let next = self.slots.len().max(min_fd);
        if next < self.max_fds {
            Ok(next)
        } else {
            Err(Errno::EMFILE)
        }
    }

    fn install_slot(&mut self, idx: usize, slot: FdSlot) {
        if idx >= self.slots.len() {
            self.slots.resize(idx + 1, None);
        }
        self.slots[idx] = Some(slot);
    }

    fn trim_trailing_empty_slots(&mut self) {
        while matches!(self.slots.last(), Some(None)) {
            self.slots.pop();
        }
    }

    fn insert_ofd(&mut self, desc: OpenFileDesc<H>) -> OfdId {
        let entry = OfdEntry { desc, refcount: 1 };
        if let Some(id) = self.free_ofds.pop() {
            self.ofds[id] = Some(entry);
            OfdId(id)
        } else {
            let id = self.ofds.len();
            self.ofds.push(Some(entry));
            OfdId(id)
        }
    }

    fn retain_ofd(&mut self, ofd_id: OfdId) -> Result<(), Errno> {
        let entry = self
            .ofds
            .get_mut(ofd_id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        entry.refcount = entry.refcount.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    fn release_ofd(&mut self, ofd_id: OfdId) -> Option<OpenFileDesc<H>> {
        let drop_entry = match self.ofds.get_mut(ofd_id.0).and_then(Option::as_mut) {
            Some(entry) => {
                entry.refcount -= 1;
                entry.refcount == 0
            }
            None => false,
        };
        if drop_entry {
            let entry = self.ofds[ofd_id.0].take()?;
            self.free_ofds.push(ofd_id.0);
            Some(entry.desc)
        } else {
            None
        }
    }

    fn dup_from(&mut self, oldfd: i32, min_fd: usize, fd_flags: FdFlags) -> Result<i32, Errno> {
        let ofd_id = self.slot(oldfd)?.ofd_id;
        let new_idx = self.find_free_slot(min_fd)?;
        self.retain_ofd(ofd_id)?;
        self.install_slot(
            new_idx,
            FdSlot {
                ofd_id,
                flags: fd_flags,
            },
        );
        self.open_count += 1;
        i32::try_from(new_idx).map_err(|_| Errno::EMFILE)
    }

    fn replace_slot(
        &mut self,
        new_idx: usize,
        old_ofd_id: OfdId,
        fd_flags: FdFlags,
    ) -> Result<Option<OpenFileDesc<H>>, Errno> {
        if let Some(existing) = self.slots.get_mut(new_idx).and_then(Option::as_mut) {
            if existing.ofd_id == old_ofd_id {
                existing.flags = fd_flags;
                return Ok(None);
            }
            let prev_ofd_id = existing.ofd_id;
            self.retain_ofd(old_ofd_id)?;
            if let Some(slot) = self.slots.get_mut(new_idx).and_then(Option::as_mut) {
                slot.ofd_id = old_ofd_id;
                slot.flags = fd_flags;
            }
            Ok(self.release_ofd(prev_ofd_id))
        } else {
            self.retain_ofd(old_ofd_id)?;
            self.install_slot(
                new_idx,
                FdSlot {
                    ofd_id: old_ofd_id,
                    flags: fd_flags,
                },
            );
            self.open_count += 1;
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_x86_64_constant_values_match_abi() {
        assert_eq!(O_RDONLY, 0);
        assert_eq!(O_WRONLY, 1);
        assert_eq!(O_RDWR, 2);
        assert_eq!(O_ACCMODE, 3);
        assert_eq!(O_CREAT, 0o100);
        assert_eq!(O_EXCL, 0o200);
        assert_eq!(O_TRUNC, 0o1000);
        assert_eq!(O_APPEND, 0o2000);
        assert_eq!(O_NONBLOCK, 0o4000);
        assert_eq!(O_CLOEXEC, 0o2000000);
        assert_eq!(FD_CLOEXEC, 1);
        assert_eq!(F_DUPFD, 0);
        assert_eq!(F_GETFD, 1);
        assert_eq!(F_SETFD, 2);
        assert_eq!(F_GETFL, 3);
        assert_eq!(F_SETFL, 4);
        assert_eq!(F_DUPFD_CLOEXEC, 1030);
    }

    #[test]
    fn open_flags_and_fd_flags_helpers() {
        let flags = OpenFlags::RDWR | OpenFlags::APPEND | OpenFlags::CLOEXEC | OpenFlags::CREAT;
        assert!(flags.is_readable());
        assert!(flags.is_writable());
        assert!(flags.is_valid_access_mode());
        assert_eq!(flags.access_mode(), OpenFlags::RDWR);
        assert_eq!(flags.status_flags(), OpenFlags::APPEND);
        assert_eq!(flags.for_ofd(), OpenFlags::RDWR | OpenFlags::APPEND);

        assert!(OpenFlags::RDONLY.is_readable());
        assert!(!OpenFlags::RDONLY.is_writable());
        assert!(!OpenFlags::WRONLY.is_readable());
        assert!(OpenFlags::WRONLY.is_writable());
        assert!(!OpenFlags::ACCMODE.is_valid_access_mode());

        assert_eq!(OpenFlags::from_bits(1 << 31), None);
        assert_eq!(
            OpenFlags::from_bits_truncate(O_APPEND | (1 << 31)),
            OpenFlags::APPEND
        );

        let mut f = OpenFlags::RDONLY;
        f |= OpenFlags::NONBLOCK;
        assert!(f.contains(OpenFlags::NONBLOCK));
        f &= OpenFlags::STATUS_FLAGS;
        assert_eq!(f, OpenFlags::NONBLOCK);
        f.remove(OpenFlags::NONBLOCK);
        assert!(f.is_empty());

        let updated = (OpenFlags::WRONLY | OpenFlags::APPEND)
            .with_status_flags(OpenFlags::RDONLY | OpenFlags::NONBLOCK | OpenFlags::CLOEXEC);
        assert_eq!(updated, OpenFlags::WRONLY | OpenFlags::NONBLOCK);

        assert_eq!(FdFlags::from_bits(2), None);
        assert_eq!(FdFlags::from_bits_truncate(0xFF), FdFlags::CLOEXEC);
        let mut fd_flags = FdFlags::EMPTY;
        assert!(!fd_flags.is_cloexec());
        fd_flags |= FdFlags::CLOEXEC;
        assert!(fd_flags.is_cloexec());
        fd_flags &= FdFlags::CLOEXEC;
        assert_eq!(fd_flags, FdFlags::CLOEXEC);
        fd_flags.remove(FdFlags::CLOEXEC);
        assert!(fd_flags.is_empty());
    }

    #[test]
    fn alloc_assigns_lowest_free_fd_reuses_gaps_and_returns_emfile() {
        let mut table: FDTable = FDTable::new(4);
        assert_eq!(table.max_fds(), 4);
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);

        let f0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdin, OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let f1 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let f2 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stderr, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let f3 = table
            .alloc(
                OpenFileDesc::new(
                    OfdKind::Custom(ObjectId::new(99)),
                    OpenFlags::RDWR | OpenFlags::CLOEXEC,
                ),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        assert_eq!((f0, f1, f2, f3), (0, 1, 2, 3));
        assert_eq!(table.len(), 4);
        assert_eq!(table.get(f3).unwrap().flags(), OpenFlags::RDWR);
        assert_eq!(table.get_fd_flags(f3).unwrap(), FdFlags::CLOEXEC);

        // Table full -> EMFILE and existing entries untouched.
        assert_eq!(
            table.alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(100)), OpenFlags::RDONLY),
                FdFlags::EMPTY
            ),
            Err(Errno::EMFILE)
        );
        assert_eq!(table.len(), 4);

        // Closing fd 1 frees the lowest gap; next alloc reuses fd 1.
        let closed = table.close(1).unwrap().expect("last ref dropped");
        assert_eq!(closed.kind, OfdKind::Stdout);
        assert_eq!(table.len(), 3);
        let reused = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(7)), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(reused, 1);
        assert_eq!(
            table.get(1).unwrap().kind,
            OfdKind::Custom(ObjectId::new(7))
        );

        // Zero-capacity table rejects every alloc with EMFILE.
        let mut empty: FDTable = FDTable::new(0);
        assert_eq!(
            empty.alloc(
                OpenFileDesc::new(OfdKind::Stdin, OpenFlags::RDONLY),
                FdFlags::EMPTY
            ),
            Err(Errno::EMFILE)
        );
    }

    #[test]
    fn ebadf_on_negative_closed_and_out_of_range_fds() {
        let mut table: FDTable = FDTable::new(8);
        let fd = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(1)), OpenFlags::RDWR),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(fd, 0);
        assert!(table.is_open(0));
        assert!(!table.is_open(-1));
        assert!(!table.is_open(1));
        assert!(!table.is_open(8));
        assert!(!table.is_open(i32::MAX));

        for bad in [-1, 1, 8, 999, i32::MIN, i32::MAX] {
            assert_eq!(table.get(bad), Err(Errno::EBADF));
            assert_eq!(table.get_mut(bad), Err(Errno::EBADF));
            assert_eq!(table.ofd_id(bad), Err(Errno::EBADF));
            assert_eq!(table.ofd_refcount(bad), Err(Errno::EBADF));
            assert_eq!(table.get_fd_flags(bad), Err(Errno::EBADF));
            assert_eq!(table.set_fd_flags(bad, FdFlags::CLOEXEC), Err(Errno::EBADF));
            assert_eq!(table.dup(bad), Err(Errno::EBADF));
            assert_eq!(table.dup2(bad, 0), Err(Errno::EBADF));
            assert_eq!(table.dup3(bad, 0, 0), Err(Errno::EBADF));
            assert_eq!(table.fcntl(bad, F_GETFD, 0), Err(Errno::EBADF));
            assert_eq!(table.close(bad), Err(Errno::EBADF));
        }

        for out_of_range in [-1, 8, 999, i32::MIN, i32::MAX] {
            assert_eq!(table.dup2(0, out_of_range), Err(Errno::EBADF));
            assert_eq!(table.dup3(0, out_of_range, 0), Err(Errno::EBADF));
        }

        // Closing twice returns EBADF.
        assert!(table.close(0).unwrap().is_some());
        assert_eq!(table.close(0), Err(Errno::EBADF));
        assert_eq!(table.get(0), Err(Errno::EBADF));
    }

    #[test]
    fn dup_shares_ofd_offset_and_status_flags_but_clears_cloexec() {
        let mut table: FDTable = FDTable::new(8);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(11)), OpenFlags::RDWR),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let fd1 = table.dup(fd0).unwrap();
        assert_eq!(fd1, 1);
        assert_eq!(table.ofd_id(fd0).unwrap(), table.ofd_id(fd1).unwrap());
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 2);
        assert_eq!(table.ofd_refcount(fd1).unwrap(), 2);

        // `dup` clears FD_CLOEXEC on the new descriptor while leaving `oldfd` unchanged.
        assert_eq!(table.get_fd_flags(fd0).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(table.get_fd_flags(fd1).unwrap(), FdFlags::EMPTY);

        // Offset and status flags live on the shared OFD.
        table.get(fd0).unwrap().hold_offset().unwrap().set(4096);
        assert_eq!(table.get(fd1).unwrap().offset(), 4096);
        table
            .fcntl(fd1, F_SETFL, u64::from(O_APPEND | O_NONBLOCK))
            .unwrap();
        assert_eq!(
            table.fcntl(fd0, F_GETFL, 0).unwrap(),
            u64::from(O_RDWR | O_APPEND | O_NONBLOCK)
        );
    }

    #[test]
    fn cloned_table_shares_offset_and_status_flags_but_not_descriptors() {
        let ofd = |id, flags| OpenFileDesc::new(OfdKind::Custom(ObjectId::new(id)), flags);
        let mut parent: FDTable = FDTable::new(8);
        let fd = parent
            .alloc(ofd(1, OpenFlags::RDWR), FdFlags::EMPTY)
            .unwrap();
        let set_offset = |table: &FDTable, fd, offset| {
            table.get(fd).unwrap().hold_offset().unwrap().set(offset);
        };
        set_offset(&parent, fd, 10);
        let mut child = parent.clone();

        // Both directions, including through a duplicate made after the fork.
        set_offset(&child, fd, 20);
        assert_eq!(parent.get(fd).unwrap().offset(), 20);
        let dup = parent.dup(fd).unwrap();
        set_offset(&parent, dup, 30);
        assert_eq!(child.get(fd).unwrap().offset(), 30);
        child.fcntl(fd, F_SETFL, u64::from(O_APPEND)).unwrap();
        assert_eq!(
            parent.fcntl(fd, F_GETFL, 0).unwrap(),
            u64::from(O_RDWR | O_APPEND)
        );

        // Only one call at a time can use the offset, whichever table it comes from.
        let held = parent.get(fd).unwrap().hold_offset().unwrap();
        assert_eq!(
            child.get(fd).unwrap().hold_offset().unwrap_err(),
            Errno::EAGAIN
        );
        drop(held);
        assert_eq!(child.get(fd).unwrap().hold_offset().unwrap().get(), 30);

        // Descriptors, `FD_CLOEXEC`, reference counts and later opens stay separate.
        assert!(!child.is_open(dup));
        assert_eq!(parent.ofd_refcount(fd).unwrap(), 2);
        assert_eq!(child.ofd_refcount(fd).unwrap(), 1);
        child.set_fd_flags(fd, FdFlags::CLOEXEC).unwrap();
        assert_eq!(parent.get_fd_flags(fd).unwrap(), FdFlags::EMPTY);
        let new = child
            .alloc(ofd(2, OpenFlags::RDWR), FdFlags::EMPTY)
            .unwrap();
        assert_eq!(new, dup);
        set_offset(&child, new, 99);
        assert_eq!(parent.get(dup).unwrap().offset(), 30);

        // Each table reports its own last close, and the state lives until the final one.
        let closed = child.close(fd).unwrap().unwrap();
        let state = Rc::downgrade(&closed.state);
        drop(closed);
        assert_eq!(parent.get(fd).unwrap().offset(), 30);
        assert_eq!(parent.close(fd).unwrap(), None);
        assert_eq!(state.strong_count(), 1);
        drop(parent.close(dup).unwrap().unwrap());
        assert_eq!(state.strong_count(), 0);
    }

    #[test]
    fn dup2_self_noop_and_atomic_replacement() {
        let mut table: FDTable = FDTable::new(8);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(1)), OpenFlags::RDONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let fd1 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(2)), OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();

        // Self-dup on open fd is a no-op and preserves FD_CLOEXEC.
        assert_eq!(table.dup2(fd0, fd0), Ok(fd0));
        assert_eq!(table.get_fd_flags(fd0).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 1);

        // Self-dup on closed fd returns EBADF.
        assert_eq!(table.dup2(5, 5), Err(Errno::EBADF));

        // Replacing open target drops target OFD refcount to 0 and clears FD_CLOEXEC on newfd.
        let (ret_fd, evicted) = table.dup2_replacing(fd0, fd1).unwrap();
        assert_eq!(ret_fd, fd1);
        assert_eq!(evicted.unwrap().kind, OfdKind::Custom(ObjectId::new(2)));
        assert_eq!(table.ofd_id(fd0).unwrap(), table.ofd_id(fd1).unwrap());
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 2);
        assert_eq!(table.get_fd_flags(fd0).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(table.get_fd_flags(fd1).unwrap(), FdFlags::EMPTY);
        assert_eq!(table.len(), 2);

        // Replacing a duplicate pointing to the same OFD keeps refcount unchanged and clears FD_CLOEXEC.
        table.set_fd_flags(fd1, FdFlags::CLOEXEC).unwrap();
        let (ret_fd, evicted) = table.dup2_replacing(fd0, fd1).unwrap();
        assert_eq!(ret_fd, fd1);
        assert!(evicted.is_none());
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 2);
        assert_eq!(table.get_fd_flags(fd1).unwrap(), FdFlags::EMPTY);

        // Duplicating onto a previously closed higher slot works and clears FD_CLOEXEC.
        assert_eq!(table.dup2(fd0, 6), Ok(6));
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 3);
        assert_eq!(table.get_fd_flags(6).unwrap(), FdFlags::EMPTY);
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn dup3_validates_args_and_honors_o_cloexec() {
        let mut table: FDTable = FDTable::new(8);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(10)), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let fd1 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(20)), OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();

        // Rejects old == new (even when closed) and unknown flags.
        assert_eq!(table.dup3(fd0, fd0, 0), Err(Errno::EINVAL));
        assert_eq!(table.dup3(fd0, fd0, O_CLOEXEC), Err(Errno::EINVAL));
        assert_eq!(table.dup3(5, 5, 0), Err(Errno::EINVAL));
        assert_eq!(table.dup3(fd0, 3, O_APPEND), Err(Errno::EINVAL));
        assert_eq!(
            table.dup3(fd0, 3, O_CLOEXEC | O_NONBLOCK),
            Err(Errno::EINVAL)
        );

        // O_CLOEXEC sets FD_CLOEXEC only on newfd.
        let (ret, evicted) = table.dup3_replacing(fd0, fd1, O_CLOEXEC).unwrap();
        assert_eq!(ret, fd1);
        assert_eq!(evicted.unwrap().kind, OfdKind::Custom(ObjectId::new(20)));
        assert_eq!(table.get_fd_flags(fd0).unwrap(), FdFlags::EMPTY);
        assert_eq!(table.get_fd_flags(fd1).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 2);

        // flags == 0 clears FD_CLOEXEC on newfd even when oldfd has it set.
        table.set_fd_flags(fd0, FdFlags::CLOEXEC).unwrap();
        assert_eq!(table.dup3(fd0, fd1, 0), Ok(fd1));
        assert_eq!(table.get_fd_flags(fd0).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(table.get_fd_flags(fd1).unwrap(), FdFlags::EMPTY);
    }

    #[test]
    fn fcntl_dupfd_fd_flags_and_fl_status_flags() {
        let mut table: FDTable = FDTable::new(8);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(5)), OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();

        // F_DUPFD selects lowest free fd >= min_fd and clears FD_CLOEXEC.
        let fd4 = table.fcntl(fd0, F_DUPFD, 4).unwrap() as i32;
        assert_eq!(fd4, 4);
        assert_eq!(table.fcntl(fd4, F_GETFD, 0).unwrap(), 0);
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 2);

        // F_DUPFD_CLOEXEC sets FD_CLOEXEC on the new descriptor.
        let fd5 = table.fcntl(fd4, F_DUPFD_CLOEXEC, 4).unwrap() as i32;
        assert_eq!(fd5, 5);
        assert_eq!(table.fcntl(fd5, F_GETFD, 0).unwrap(), u64::from(FD_CLOEXEC));
        assert_eq!(table.fcntl(fd4, F_GETFD, 0).unwrap(), 0);

        // F_DUPFD* rejects negative, overflowing, and >= max_fds min_fd with EINVAL.
        assert_eq!(
            table.fcntl(fd0, F_DUPFD, (-1i64) as u64),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            table.fcntl(fd0, F_DUPFD_CLOEXEC, (-42i64) as u64),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            table.fcntl(fd0, F_DUPFD, u64::from(u32::MAX)),
            Err(Errno::EINVAL)
        );
        assert_eq!(table.fcntl(fd0, F_DUPFD, 8), Err(Errno::EINVAL));
        assert_eq!(table.fcntl(fd0, F_DUPFD_CLOEXEC, 8), Err(Errno::EINVAL));
        assert_eq!(table.fcntl(fd0, F_DUPFD, 99), Err(Errno::EINVAL));

        // F_DUPFD* returns EMFILE when an in-range search finds no free fd < max_fds.
        let fd6 = table.fcntl(fd0, F_DUPFD, 6).unwrap() as i32;
        let fd7 = table.fcntl(fd0, F_DUPFD, 6).unwrap() as i32;
        assert_eq!((fd6, fd7), (6, 7));
        assert_eq!(table.fcntl(fd0, F_DUPFD, 6), Err(Errno::EMFILE));
        assert_eq!(table.fcntl(fd0, F_DUPFD_CLOEXEC, 7), Err(Errno::EMFILE));

        // F_SETFD updates only the targeted slot and truncates unknown bits.
        assert_eq!(table.fcntl(fd4, F_SETFD, 0xFF).unwrap(), 0);
        assert_eq!(table.fcntl(fd4, F_GETFD, 0).unwrap(), u64::from(FD_CLOEXEC));
        assert_eq!(table.fcntl(fd6, F_GETFD, 0).unwrap(), 0);
        assert_eq!(table.fcntl(fd4, F_SETFD, 0).unwrap(), 0);
        assert_eq!(table.fcntl(fd4, F_GETFD, 0).unwrap(), 0);

        // F_SETFL mutates only status flags (O_APPEND, O_NONBLOCK), preserving access mode
        // and ignoring O_CREAT/O_EXCL/O_TRUNC/O_CLOEXEC across all shared descriptors.
        assert_eq!(table.fcntl(fd0, F_GETFL, 0).unwrap(), u64::from(O_WRONLY));
        let setfl_arg = u64::from(O_RDWR | O_APPEND | O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC);
        assert_eq!(table.fcntl(fd0, F_SETFL, setfl_arg).unwrap(), 0);
        assert_eq!(
            table.fcntl(fd4, F_GETFL, 0).unwrap(),
            u64::from(O_WRONLY | O_APPEND)
        );
        assert_eq!(
            table
                .fcntl(fd4, F_SETFL, u64::from(O_RDONLY | O_NONBLOCK))
                .unwrap(),
            0
        );
        assert_eq!(
            table.fcntl(fd0, F_GETFL, 0).unwrap(),
            u64::from(O_WRONLY | O_NONBLOCK)
        );
        // F_SETFL must not alter FD_CLOEXEC.
        assert_eq!(table.fcntl(fd4, F_GETFD, 0).unwrap(), 0);

        // Unknown command returns EINVAL.
        assert_eq!(table.fcntl(fd0, 9999, 0), Err(Errno::EINVAL));
    }

    #[test]
    fn names_of_open_files_take_limited_memory() {
        let dir = snapfs_core::ObjHandle::new(snapfs_core::ObjectId::new(1), 1);
        let place = |name: &[u8]| FilePlace {
            dir,
            name: name.to_vec(),
        };
        let memory = NameMemory::default();
        let open = |place: &FilePlace| {
            let ofd = OpenFileDesc::new(OfdKind::File(dir), OpenFlags::RDWR);
            ofd.opened_at(Some(place.clone()), &memory)
        };
        let (short, long) = (place(b"a"), place(&[b'a'; 255]));
        let mut files: Vec<_> = (0..2 * NameMemory::MAX_BYTES / 255)
            .map(|_| open(&short))
            .collect();
        assert_eq!(memory.0.get(), files.len());
        // A rename can make names longer. Files for whose name there is no room lose it.
        for file in &files {
            file.follow_rename(&short, &long);
        }
        let named = files.iter().filter(|file| file.place().is_some()).count();
        assert_eq!(memory.0.get(), named * 255);
        assert!((NameMemory::MAX_BYTES - 255..=NameMemory::MAX_BYTES).contains(&(named * 255)));
        assert_eq!(open(&long).place(), None);
        // A second descriptor of the same open file takes nothing.
        let copy = files[0].clone();
        files.remove(0);
        assert_eq!(copy.place(), Some(long.clone()));
        drop(files);
        assert_eq!(memory.0.get(), 255);
        drop(copy);
        assert_eq!(memory.0.get(), 0);
        assert_eq!(open(&long).place(), Some(long));
    }

    #[test]
    fn close_refcount_and_close_on_exec_selective_cleanup() {
        let mut table: FDTable = FDTable::new(16);
        let fd_shared_keep = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(1)), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let fd_shared_cloexec = table.fcntl(fd_shared_keep, F_DUPFD_CLOEXEC, 1).unwrap() as i32;
        let fd_only_cloexec_a = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(2)), OpenFlags::WRONLY),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let fd_only_cloexec_b = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(3)), OpenFlags::RDWR),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        let fd_keep = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();

        assert_eq!(table.len(), 5);
        assert_eq!(table.ofd_refcount(fd_shared_keep).unwrap(), 2);

        // close_on_exec closes fd_shared_cloexec (dropping refcount 2->1, NOT returned),
        // fd_only_cloexec_a and fd_only_cloexec_b (dropping refcount 1->0, returned in order).
        let dropped = table.close_on_exec();
        let kinds: Vec<OfdKind> = dropped.into_iter().map(|d| d.kind).collect();
        assert_eq!(
            kinds,
            alloc::vec![
                OfdKind::Custom(ObjectId::new(2)),
                OfdKind::Custom(ObjectId::new(3)),
            ]
        );
        assert!(table.is_open(fd_shared_keep));
        assert!(!table.is_open(fd_shared_cloexec));
        assert!(!table.is_open(fd_only_cloexec_a));
        assert!(!table.is_open(fd_only_cloexec_b));
        assert!(table.is_open(fd_keep));
        assert_eq!(table.ofd_refcount(fd_shared_keep).unwrap(), 1);
        assert_eq!(table.len(), 2);

        // Closing the final ref returns the OFD; reusing freed OFD slots works cleanly.
        let last = table.close(fd_shared_keep).unwrap().expect("last ref");
        assert_eq!(last.kind, OfdKind::Custom(ObjectId::new(1)));
        let new_fd = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(42)), OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(new_fd, 0);
        assert_eq!(
            table.get(new_fd).unwrap().kind,
            OfdKind::Custom(ObjectId::new(42))
        );
        assert_eq!(table.ofd_refcount(new_fd).unwrap(), 1);
    }

    #[test]
    fn custom_handle_type_works_with_generic_fd_table() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum CustomHandle {
            File { inode: u64 },
            Pipe { id: u32, writer: bool },
        }

        let mut table: FDTable<CustomHandle> = FDTable::new(4);
        let f = table
            .alloc(
                OpenFileDesc::with_offset(CustomHandle::File { inode: 7 }, OpenFlags::RDWR, 512),
                FdFlags::EMPTY,
            )
            .unwrap();
        let p = table
            .alloc(
                OpenFileDesc::new(
                    CustomHandle::Pipe {
                        id: 3,
                        writer: true,
                    },
                    OpenFlags::WRONLY | OpenFlags::NONBLOCK,
                ),
                FdFlags::CLOEXEC,
            )
            .unwrap();
        assert_eq!(table.get(f).unwrap().offset(), 512);
        assert_eq!(table.get(f).unwrap().kind, CustomHandle::File { inode: 7 });
        assert_eq!(
            table.get(p).unwrap().kind,
            CustomHandle::Pipe {
                id: 3,
                writer: true
            }
        );
        assert_eq!(
            table.close(p).unwrap().unwrap().flags(),
            OpenFlags::WRONLY | OpenFlags::NONBLOCK
        );
    }

    #[test]
    fn fcntl_dupfd_min_fd_bounds_return_einval() {
        let mut table: FDTable = FDTable::new(4);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdin, OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(fd0, 0);

        for cmd in [F_DUPFD, F_DUPFD_CLOEXEC] {
            assert_eq!(table.fcntl(fd0, cmd, (-1i64) as u64), Err(Errno::EINVAL));
            assert_eq!(
                table.fcntl(fd0, cmd, u64::from(u32::MAX)),
                Err(Errno::EINVAL)
            );
            // Exact boundary min_fd == max_fds and above must return EINVAL (Linux spec).
            assert_eq!(table.fcntl(fd0, cmd, 4), Err(Errno::EINVAL));
            assert_eq!(table.fcntl(fd0, cmd, 5), Err(Errno::EINVAL));
            assert_eq!(table.fcntl(fd0, cmd, i32::MAX as u64), Err(Errno::EINVAL));
        }
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn fcntl_dupfd_full_table_returns_emfile() {
        let mut table: FDTable = FDTable::new(4);
        let fd0 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdin, OpenFlags::RDONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let fd1 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let fd2 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Stderr, OpenFlags::WRONLY),
                FdFlags::EMPTY,
            )
            .unwrap();
        let fd3 = table
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(9)), OpenFlags::RDWR),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!((fd0, fd1, fd2, fd3), (0, 1, 2, 3));

        for cmd in [F_DUPFD, F_DUPFD_CLOEXEC] {
            assert_eq!(table.fcntl(fd0, cmd, 0), Err(Errno::EMFILE));
            assert_eq!(table.fcntl(fd0, cmd, 3), Err(Errno::EMFILE));
        }
        assert_eq!(table.ofd_refcount(fd0).unwrap(), 1);
    }
}
