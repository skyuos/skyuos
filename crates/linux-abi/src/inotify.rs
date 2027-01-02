//! Linux `inotify`: reports changes to files and directories through a descriptor.
//!
//! [`InotifyTable`] holds the `inotify` objects with their watches and unread events. It does not
//! look at files itself. The agent kernel collects what calls did to files, as [`FileEvent`]s and
//! SnapFS name changes, and gives it to [`InotifyTable::send`] when a call has ended.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::mem::{self, size_of};
use core::ops::Bound;

use snapfs_core::{DirEntry, DirEntryKind, FilePlace, ObjHandle};

use crate::errno::Errno;
use crate::fd_table::{FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags};
use crate::heap::HeapRoom;
use crate::process::ProcessTable;
use crate::scheduler::Scheduler;
use crate::task::TaskId;
use crate::wait_queue::{
    ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue, WaitQueueId, WaitQueueIdAlloc,
    WaitQueueKind, WatcherId,
};

/// The file was read.
pub const IN_ACCESS: u32 = 0x1;
/// The file's contents or size changed.
pub const IN_MODIFY: u32 = 0x2;
/// The file's mode, owner, times or number of links changed.
pub const IN_ATTRIB: u32 = 0x4;
/// A file that was open for writing was closed.
pub const IN_CLOSE_WRITE: u32 = 0x8;
/// A file or directory that was not open for writing was closed.
pub const IN_CLOSE_NOWRITE: u32 = 0x10;
/// The file or directory was opened.
pub const IN_OPEN: u32 = 0x20;
/// An entry of the watched directory was renamed. This has the old name.
pub const IN_MOVED_FROM: u32 = 0x40;
/// An entry of the watched directory was renamed. This has the new name.
pub const IN_MOVED_TO: u32 = 0x80;
/// The watched directory got a new entry.
pub const IN_CREATE: u32 = 0x100;
/// An entry of the watched directory was deleted.
pub const IN_DELETE: u32 = 0x200;
/// The watched file or directory itself was deleted.
pub const IN_DELETE_SELF: u32 = 0x400;
/// The watched file or directory itself was renamed.
pub const IN_MOVE_SELF: u32 = 0x800;
/// Every event that a watch can ask for.
pub const IN_ALL_EVENTS: u32 = 0xfff;

/// Events were lost because too many were unread. Its watch descriptor is `-1`.
pub const IN_Q_OVERFLOW: u32 = 0x4000;
/// The watch is gone. This is its last event.
pub const IN_IGNORED: u32 = 0x8000;

/// `inotify_add_watch` flag: fail if the path is not a directory.
pub const IN_ONLYDIR: u32 = 0x0100_0000;
/// `inotify_add_watch` flag: do not follow a symbolic link at the end of the path.
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
/// `inotify_add_watch` flag: leave out files that no longer have their name in the directory.
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// `inotify_add_watch` flag: fail if the file is watched already.
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
/// `inotify_add_watch` flag: add to the events of an existing watch instead of replacing them.
pub const IN_MASK_ADD: u32 = 0x2000_0000;
/// Set in an event that is about a directory.
pub const IN_ISDIR: u32 = 0x4000_0000;
/// `inotify_add_watch` flag: remove the watch after its first event.
pub const IN_ONESHOT: u32 = 0x8000_0000;

/// The bits of which `inotify_add_watch` needs at least one.
const IN_ANY_KNOWN_BIT: u32 = IN_ALL_EVENTS
    | 0x2000 // IN_UNMOUNT
    | IN_Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;

/// `inotify_init1` flag: do not block when reading.
pub const IN_NONBLOCK: u32 = OpenFlags::NONBLOCK.bits();
/// `inotify_init1` flag: close the descriptor on `execve`.
pub const IN_CLOEXEC: u32 = OpenFlags::CLOEXEC.bits();

/// Size of `struct inotify_event` without the name.
pub const INOTIFY_EVENT_SIZE: usize = 16;

/// Most `inotify` objects at a time.
pub const MAX_INOTIFY_INSTANCES: usize = 128;
/// Most watches of all `inotify` objects together.
pub const MAX_INOTIFY_WATCHES: usize = 8192;
/// Most unread events of one `inotify` object.
pub const MAX_INOTIFY_EVENTS: usize = 8192;
/// Most kernel heap that the unread events of all `inotify` objects together take, apart from a
/// few entries for each object.
const MAX_EVENT_MEMORY: usize = 512 * 1024;
/// Size of an entry in the queue of unread events.
const ENTRY_MEMORY: usize = mem::size_of::<QueuedEvent>();
/// Every allocation takes a multiple of this from the kernel heap.
const HEAP_ALIGNMENT: usize = 16;

/// Most closed files that wait for the end of their last mapping, see [`InotifyTable::log_close`].
pub(crate) const MAX_MAPPED_FILES: usize = 512;

/// Something that happened to a file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEvent {
    /// One of the `IN_*` event bits.
    pub event: u32,
    /// The file whose own watches get the event, without a name. `None` for the events that only
    /// a watch of its directory gets.
    pub file: Option<ObjHandle>,
    /// The name to report to the watches of its directory. `None` if they don't get the event.
    pub place: Option<FilePlace>,
    pub is_dir: bool,
    /// The same number in both events of a rename, and 0 in all others.
    pub cookie: u32,
    /// Set if a call used an open file. Then watches with [`IN_EXCL_UNLINK`] don't get the event
    /// if `unlinked` is set.
    pub by_open_file: bool,
    /// Set if the file no longer has the name it was opened by.
    pub unlinked: bool,
}

impl FileEvent {
    /// Creates an event that both the file's own watches and those of its directory get.
    pub const fn new(event: u32, file: ObjHandle, place: Option<FilePlace>, is_dir: bool) -> Self {
        Self {
            event,
            file: Some(file),
            place,
            is_dir,
            cookie: 0,
            by_open_file: false,
            unlinked: false,
        }
    }

    /// Creates an event about the file that a path led to.
    pub fn of_entry(event: u32, entry: &DirEntry, place: Option<FilePlace>) -> Self {
        let is_dir = entry.kind == DirEntryKind::Directory;
        Self::new(event, entry.handle, place, is_dir)
    }

    /// Creates an event about the open file `ofd`. `None` if it is not a file or directory.
    pub fn of_open_file(event: u32, ofd: &OpenFileDesc) -> Option<Self> {
        match ofd.kind {
            OfdKind::File(file) => Some(Self::new(event, file, ofd.place(), false)),
            OfdKind::Dir(dir) => Some(Self::new(event, dir, ofd.place(), true)),
            _ => None,
        }
    }

    /// Creates an event that only the watches of the directory `place.dir` get.
    pub fn in_dir(event: u32, place: FilePlace, kind: DirEntryKind) -> Self {
        Self {
            event,
            file: None,
            place: Some(place),
            is_dir: kind == DirEntryKind::Directory,
            cookie: 0,
            by_open_file: false,
            unlinked: false,
        }
    }
}

/// An unread event, `struct inotify_event`.
#[derive(Debug, PartialEq, Eq)]
struct QueuedEvent {
    watch: i32,
    mask: u32,
    cookie: u32,
    name: Box<[u8]>,
}

impl QueuedEvent {
    fn new(watch: i32, mask: u32) -> Self {
        Self {
            watch,
            mask,
            cookie: 0,
            name: Box::default(),
        }
    }

    /// Returns the length of the name field. It ends with at least one zero byte and keeps the
    /// next event aligned.
    fn name_field_len(&self) -> usize {
        match self.name.len() {
            0 => 0,
            len => (len + 1).next_multiple_of(INOTIFY_EVENT_SIZE),
        }
    }

    fn size(&self) -> usize {
        INOTIFY_EVENT_SIZE + self.name_field_len()
    }

    /// Returns `true` if this event needs no entry of its own behind `last`.
    fn repeats(&self, last: &Self) -> bool {
        // Linux does not compare the cookies.
        self.watch == last.watch && self.mask == last.mask && self.name == last.name
    }

    /// Returns how much of the kernel heap the name takes.
    fn name_memory(&self) -> usize {
        self.name.len().next_multiple_of(HEAP_ALIGNMENT)
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let end = out.len() + self.size();
        out.extend_from_slice(&self.watch.to_le_bytes());
        out.extend_from_slice(&self.mask.to_le_bytes());
        out.extend_from_slice(&self.cookie.to_le_bytes());
        out.extend_from_slice(&(self.name_field_len() as u32).to_le_bytes());
        out.extend_from_slice(&self.name);
        out.resize(end, 0);
    }
}

#[derive(Debug)]
struct Watch {
    file: ObjHandle,
    /// Events to report, and `IN_EXCL_UNLINK` and `IN_ONESHOT`.
    mask: u32,
}

#[derive(Debug)]
struct Inotify {
    /// Number of descriptor tables that have it open.
    refs: usize,
    wait_queue: WaitQueue,
    watches: BTreeMap<i32, Watch>,
    /// The watch of each watched file.
    by_file: BTreeMap<ObjHandle, i32>,
    last_watch: i32,
    queue: VecDeque<QueuedEvent>,
}

impl Inotify {
    fn new(queue_id: WaitQueueId) -> Self {
        Self {
            refs: 1,
            wait_queue: WaitQueue::new(queue_id),
            watches: BTreeMap::new(),
            by_file: BTreeMap::new(),
            last_watch: 0,
            queue: VecDeque::new(),
        }
    }

    /// Adds an event, unless it repeats the last one.
    fn push(&mut self, event: QueuedEvent, totals: &mut Totals) {
        if self.queue.back().is_some_and(|last| event.repeats(last)) {
            return;
        }
        let len = self.queue.len();
        let growth = if len < self.queue.capacity() {
            0
        } else {
            (len / 4).max(4).min(MAX_INOTIFY_EVENTS + 1 - len)
        };
        let memory = growth * ENTRY_MEMORY + event.name_memory();
        // To grow, the queue is copied.
        let copy = (len + growth) * usize::from(growth > 0) * ENTRY_MEMORY;
        let has_heap = totals.has_heap(copy + event.name_memory());
        if len < MAX_INOTIFY_EVENTS && totals.event_memory + memory <= MAX_EVENT_MEMORY && has_heap
        {
            self.add_entry(event, growth, totals);
            return;
        }
        self.push_overflow(has_heap, totals);
    }

    /// Adds the event that says that others are lost, unless it is the last one already.
    fn push_overflow(&mut self, has_heap: bool, totals: &mut Totals) {
        let overflow = QueuedEvent::new(-1, IN_Q_OVERFLOW);
        match self.queue.back_mut() {
            Some(last) if *last == overflow => {}
            // The last event is lost too.
            Some(last) if !has_heap => {
                totals.event_memory -= last.name_memory();
                *last = overflow;
            }
            _ => self.add_entry(overflow, 1, totals),
        }
    }

    /// Adds `event` to the queue, which grows by `growth` entries if it is full.
    fn add_entry(&mut self, event: QueuedEvent, growth: usize, totals: &mut Totals) {
        let old_memory = self.entry_memory();
        self.queue.reserve_exact(growth);
        totals.event_memory += self.entry_memory() - old_memory + event.name_memory();
        self.queue.push_back(event);
    }

    /// Takes the first event from the queue, which shrinks if it has many unused entries.
    fn take_first(&mut self, totals: &mut Totals) -> Option<QueuedEvent> {
        let event = self.queue.pop_front()?;
        let old_memory = self.entry_memory();
        let len = self.queue.len();
        let enough = len + len / 4;
        if 2 * len < self.queue.capacity() && totals.has_heap(enough * ENTRY_MEMORY) {
            self.queue.shrink_to(enough);
        }
        totals.event_memory -= old_memory - self.entry_memory() + event.name_memory();
        Some(event)
    }

    /// Returns how much of the kernel heap the entries of the queue take, used or not.
    fn entry_memory(&self) -> usize {
        self.queue.capacity() * ENTRY_MEMORY
    }

    /// Returns how much of the kernel heap the unread events take.
    fn event_memory(&self) -> usize {
        let names = self.queue.iter().map(QueuedEvent::name_memory);
        self.entry_memory() + names.sum::<usize>()
    }

    /// Removes a watch, whose last event is `IN_IGNORED`.
    fn remove_watch(&mut self, watch: i32, totals: &mut Totals) -> Result<(), Errno> {
        let removed = self.watches.remove(&watch).ok_or(Errno::EINVAL)?;
        self.by_file.remove(&removed.file);
        totals.watches -= 1;
        self.push(QueuedEvent::new(watch, IN_IGNORED), totals);
        Ok(())
    }

    /// Reports `event` to the watch of `file`, if there is one that wants it. Returns `true` if
    /// it did.
    fn report(
        &mut self,
        file: ObjHandle,
        event: &FileEvent,
        name: &[u8],
        totals: &mut Totals,
    ) -> bool {
        let Some(&number) = self.by_file.get(&file) else {
            return false;
        };
        let wanted = self.watches[&number].mask;
        let excluded = event.unlinked && wanted & IN_EXCL_UNLINK != 0;
        if wanted & event.event == 0 || excluded {
            return false;
        }
        // Linux leaves `IN_ISDIR` out of these two.
        let names_dir = event.is_dir && event.event & (IN_DELETE_SELF | IN_MOVE_SELF) == 0;
        let queued = QueuedEvent {
            watch: number,
            mask: event.event | if names_dir { IN_ISDIR } else { 0 },
            cookie: event.cookie,
            name: name.into(),
        };
        self.push(queued, totals);
        if wanted & IN_ONESHOT != 0 {
            let _ = self.remove_watch(number, totals);
        }
        true
    }
}

/// A file that was open for writing and is closed, but that a process still has mapped.
#[derive(Debug)]
struct MappedFile {
    /// The event for the end of the last mapping.
    event: FileEvent,
    /// Used by [`InotifyTable::log_unmapped`] while it looks for mappings.
    is_mapped: bool,
}

/// What all objects of an [`InotifyTable`] use together.
#[derive(Debug, Default)]
struct Totals {
    watches: usize,
    /// Kernel heap that the unread events take.
    event_memory: usize,
    /// How much of the kernel heap is free.
    heap: HeapRoom,
}

impl Totals {
    /// Returns `true` if the kernel heap has room for a block of `size` bytes.
    fn has_heap(&self, size: usize) -> bool {
        self.heap.check_for_paging(size, size).is_ok()
    }
}

/// All `inotify` objects.
#[derive(Debug)]
pub struct InotifyTable {
    objects: BTreeMap<ObjectId, Inotify>,
    object_ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
    totals: Totals,
    last_cookie: u32,
    /// What happened during the current call.
    log: Vec<FileEvent>,
    /// There was no room in the log for everything that happened.
    has_lost_events: bool,
    /// Watched files that have no name any more but are still in use.
    unlinked: BTreeSet<ObjHandle>,
    /// By the [`OpenFileDesc::lock_id`] that the mappings know. Up to [`MAX_MAPPED_FILES`].
    still_mapped: BTreeMap<u64, MappedFile>,
}

impl Default for InotifyTable {
    fn default() -> Self {
        Self {
            objects: BTreeMap::new(),
            object_ids: ObjectIdAlloc::new(),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Inotify),
            totals: Totals::default(),
            last_cookie: 0,
            log: Vec::new(),
            has_lost_events: false,
            unlinked: BTreeSet::new(),
            still_mapped: BTreeMap::new(),
        }
    }
}

impl InotifyTable {
    /// Sets what tells how much of the kernel heap is free. Without room for more events, they are
    /// lost, as if the queue were full.
    pub(crate) fn set_heap(&mut self, heap: HeapRoom) {
        self.totals.heap = heap;
    }

    /// Handles `inotify_init1(flags)`.
    pub fn init(&mut self, fds: &mut FDTable, flags: u32) -> Result<i32, Errno> {
        if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        if self.objects.len() >= MAX_INOTIFY_INSTANCES {
            return Err(Errno::EMFILE);
        }
        let id = self.object_ids.next_id()?;
        let queue_id = self.queue_ids.next_id()?;
        let status = OpenFlags::from_bits_truncate(flags & IN_NONBLOCK);
        let fd_flags = if flags & IN_CLOEXEC != 0 {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        };
        let fd = fds.alloc(OpenFileDesc::new(OfdKind::Inotify(id), status), fd_flags)?;
        self.objects.insert(id, Inotify::new(queue_id));
        Ok(fd)
    }

    /// Checks the arguments of `inotify_add_watch(fd, path, mask)` that don't depend on the path.
    pub fn check_watch(&self, fds: &FDTable, fd: i32, mask: u32) -> Result<(), Errno> {
        if mask & IN_ANY_KNOWN_BIT == 0 {
            return Err(Errno::EINVAL);
        }
        Self::object_of(fds, fd)?;
        let both = IN_MASK_ADD | IN_MASK_CREATE;
        if mask & both == both {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Handles `inotify_add_watch(fd, path, mask)` for the file that `path` leads to. Returns the
    /// watch descriptor.
    pub fn add_watch(
        &mut self,
        fds: &FDTable,
        fd: i32,
        file: ObjHandle,
        mask: u32,
    ) -> Result<i32, Errno> {
        self.check_watch(fds, fd, mask)?;
        let id = Self::object_of(fds, fd)?;
        let object = self.objects.get_mut(&id).ok_or(Errno::EBADF)?;
        let wanted = mask & (IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT);
        if let Some(&number) = object.by_file.get(&file) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(Errno::EEXIST);
            }
            let watch = object.watches.get_mut(&number).ok_or(Errno::EINVAL)?;
            let kept = if mask & IN_MASK_ADD != 0 {
                watch.mask
            } else {
                0
            };
            watch.mask = kept | wanted;
            return Ok(number);
        }
        if self.totals.watches >= MAX_INOTIFY_WATCHES {
            return Err(Errno::ENOSPC);
        }
        // Numbers are not used again soon, because events of a removed watch may be unread.
        let mut number = object.last_watch;
        loop {
            number = number.checked_add(1).unwrap_or(1);
            if !object.watches.contains_key(&number) {
                break;
            }
        }
        object.last_watch = number;
        object.watches.insert(number, Watch { file, mask: wanted });
        object.by_file.insert(file, number);
        self.totals.watches += 1;
        Ok(number)
    }

    /// Handles `inotify_rm_watch(fd, watch)`.
    pub fn remove_watch<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watch: i32,
        sched: &mut Scheduler,
        hook: &mut H,
    ) -> Result<(), Errno> {
        let id = Self::object_of(fds, fd)?;
        let object = self.objects.get_mut(&id).ok_or(Errno::EBADF)?;
        object.remove_watch(watch, &mut self.totals)?;
        object
            .wait_queue
            .notify_with_hook(sched, PollEvents::READABLE, hook);
        Ok(())
    }

    /// Returns `true` if there is a watch, so that events matter at all.
    pub const fn has_watches(&self) -> bool {
        self.totals.watches > 0
    }

    /// Returns `true` if `file` itself is watched.
    pub fn is_watched(&self, file: ObjHandle) -> bool {
        self.has_watches() && self.objects.values().any(|o| o.by_file.contains_key(&file))
    }

    /// Returns `true` if a watch of `file` has any of the bits `mask`.
    pub fn is_watched_for(&self, file: ObjHandle, mask: u32) -> bool {
        self.has_watches()
            && self.objects.values().any(|object| {
                let watch = object.by_file.get(&file);
                watch.is_some_and(|number| object.watches[number].mask & mask != 0)
            })
    }

    /// Notes what the current call did to a file, for [`Self::take_log`].
    pub fn log(&mut self, event: FileEvent) {
        if self.has_watches() {
            self.add_to_log(event);
        }
    }

    /// Adds `event` to the log. It is lost if the kernel heap has no room for it.
    fn add_to_log(&mut self, event: FileEvent) {
        let len = self.log.len();
        let more = if len < self.log.capacity() {
            0
        } else {
            len.max(8)
        };
        // To grow, the log is copied.
        let copy = (len + more) * usize::from(more > 0) * size_of::<FileEvent>();
        let name = event.place.as_ref().map_or(0, |place| place.name.len());
        if self.totals.has_heap(copy + name) && self.log.try_reserve_exact(more).is_ok() {
            self.log.push(event);
        } else {
            self.has_lost_events = true;
        }
    }

    /// Like [`Self::log`], for a call that used the open file `ofd`.
    pub fn log_open_file(&mut self, event: u32, ofd: &OpenFileDesc) {
        if !self.has_watches() {
            return;
        }
        if let Some(mut event) = FileEvent::of_open_file(event, ofd) {
            event.by_open_file = true;
            self.add_to_log(event);
        }
    }

    /// Notes that the last descriptor of `ofd` was closed. To Linux, a mapping keeps the file
    /// open. For a file that is open for writing, the event waits for that, because the program
    /// can still change the file through the mapping. Only if too many files wait already, the
    /// event comes at once.
    pub fn log_close(&mut self, ofd: &OpenFileDesc) {
        if !ofd.flags().is_writable() {
            self.log_open_file(IN_CLOSE_NOWRITE, ofd);
            return;
        }
        if ofd.was_mapped() && self.still_mapped.len() < MAX_MAPPED_FILES {
            if let Some(mut event) = FileEvent::of_open_file(IN_CLOSE_WRITE, ofd) {
                event.by_open_file = true;
                let is_mapped = true;
                let file = MappedFile { event, is_mapped };
                self.still_mapped.insert(ofd.lock_id, file);
            }
        } else {
            self.log_open_file(IN_CLOSE_WRITE, ofd);
        }
    }

    /// Notes the end of closed files that no process has mapped any more.
    pub fn log_unmapped(&mut self, procs: &ProcessTable) {
        let mut unseen = self.still_mapped.len();
        if unseen == 0 {
            return;
        }
        for file in self.still_mapped.values_mut() {
            file.is_mapped = false;
        }
        for id in procs.mapped_writers() {
            if let Some(file) = self.still_mapped.get_mut(&id) {
                if !mem::replace(&mut file.is_mapped, true) {
                    unseen -= 1;
                    if unseen == 0 {
                        return;
                    }
                }
            }
        }
        let mut files = mem::take(&mut self.still_mapped);
        files.retain(|_, file| {
            if !file.is_mapped {
                let place = file.event.place.take();
                let event = file.event.clone();
                self.log(FileEvent { place, ..event });
            }
            file.is_mapped
        });
        self.still_mapped = files;
    }

    /// Makes closed files that are still mapped know a new name, like
    /// [`ProcessTable::follow_rename`].
    pub fn follow_rename(&mut self, file: ObjHandle, from: &FilePlace, to: &FilePlace) {
        for MappedFile { event, .. } in self.still_mapped.values_mut() {
            if event.file == Some(file) && event.place.as_ref() == Some(from) {
                event.place = Some(to.clone());
            }
        }
    }

    /// Returns what was noted since the last time.
    pub fn take_log(&mut self) -> Vec<FileEvent> {
        mem::take(&mut self.log)
    }

    /// Returns a number for the two events of a rename.
    pub fn next_cookie(&mut self) -> u32 {
        self.last_cookie = self.last_cookie.checked_add(1).unwrap_or(1);
        self.last_cookie
    }

    /// Reports `event` to the watches of the file's directory and of the file itself.
    pub fn send<H: ReadinessHook + ?Sized>(
        &mut self,
        event: &FileEvent,
        sched: &mut Scheduler,
        hook: &mut H,
    ) {
        if !self.has_watches() {
            return;
        }
        for object in self.objects.values_mut() {
            let mut sent = false;
            if let Some(place) = &event.place {
                sent |= object.report(place.dir, event, &place.name, &mut self.totals);
            }
            if let Some(file) = event.file {
                sent |= object.report(file, event, b"", &mut self.totals);
            }
            if sent {
                object
                    .wait_queue
                    .notify_with_hook(sched, PollEvents::READABLE, hook);
            }
        }
    }

    /// If events were lost because the log was full, tells so all objects that watch anything.
    pub fn send_lost<H: ReadinessHook + ?Sized>(&mut self, sched: &mut Scheduler, hook: &mut H) {
        if !mem::take(&mut self.has_lost_events) {
            return;
        }
        let has_heap = self.totals.has_heap(ENTRY_MEMORY);
        for object in self.objects.values_mut() {
            if !object.watches.is_empty() {
                object.push_overflow(has_heap, &mut self.totals);
                object
                    .wait_queue
                    .notify_with_hook(sched, PollEvents::READABLE, hook);
            }
        }
    }

    /// Remembers that the watched `file` has no name any more, for [`Self::next_unlinked`].
    pub fn add_unlinked(&mut self, file: ObjHandle) {
        self.unlinked.insert(file);
    }

    /// Returns the next watched file after `last` that has no name any more and was not deleted
    /// yet. Without `last`, it starts from the first.
    pub fn next_unlinked(&mut self, last: Option<ObjHandle>) -> Option<ObjHandle> {
        let from = last.map_or(Bound::Unbounded, Bound::Excluded);
        loop {
            let mut files = self.unlinked.range((from, Bound::Unbounded));
            let file = *files.next()?;
            if self.is_watched(file) {
                return Some(file);
            }
            self.unlinked.remove(&file);
        }
    }

    /// Reports that `file` was deleted, and removes its watches.
    pub fn file_deleted<H: ReadinessHook + ?Sized>(
        &mut self,
        file: ObjHandle,
        sched: &mut Scheduler,
        hook: &mut H,
    ) {
        self.unlinked.remove(&file);
        let event = FileEvent::new(IN_DELETE_SELF, file, None, false);
        for object in self.objects.values_mut() {
            let sent = object.report(file, &event, b"", &mut self.totals);
            let watch = object.by_file.get(&file).copied();
            if let Some(number) = watch {
                let _ = object.remove_watch(number, &mut self.totals);
            }
            if sent || watch.is_some() {
                object
                    .wait_queue
                    .notify_with_hook(sched, PollEvents::READABLE, hook);
            }
        }
    }

    /// Returns how many bytes a read of up to `max_len` bytes gives now, which is only whole
    /// events. Fails with [`Errno::EAGAIN`] if there are none, and with [`Errno::EINVAL`] if the
    /// first does not fit.
    pub fn readable_len(&self, id: ObjectId, max_len: usize) -> Result<usize, Errno> {
        let object = self.objects.get(&id).ok_or(Errno::EBADF)?;
        let first = object.queue.front().ok_or(Errno::EAGAIN)?;
        if first.size() > max_len {
            return Err(Errno::EINVAL);
        }
        let mut len = 0;
        for event in &object.queue {
            if len + event.size() > max_len {
                break;
            }
            len += event.size();
        }
        Ok(len)
    }

    /// Takes the unread events that fit into `len` bytes.
    pub fn read(&mut self, id: ObjectId, len: usize) -> Result<Vec<u8>, Errno> {
        let len = self.readable_len(id, len)?;
        let object = self.objects.get_mut(&id).ok_or(Errno::EBADF)?;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let event = object.take_first(&mut self.totals).ok_or(Errno::EIO)?;
            event.write_to(&mut out);
        }
        Ok(out)
    }

    /// Returns the size of all unread events, for the `FIONREAD` ioctl.
    pub fn unread_bytes(&self, id: ObjectId) -> Result<usize, Errno> {
        let object = self.objects.get(&id).ok_or(Errno::EBADF)?;
        Ok(object.queue.iter().map(QueuedEvent::size).sum())
    }

    /// Returns what `poll` reports for the object now.
    pub fn readiness(&self, id: ObjectId) -> Result<PollEvents, Errno> {
        let object = self.objects.get(&id).ok_or(Errno::EBADF)?;
        Ok(if object.queue.is_empty() {
            PollEvents::EMPTY
        } else {
            PollEvents::READABLE
        })
    }

    /// Returns the queue of tasks that wait for the object.
    pub fn wait_queue_mut(&mut self, id: ObjectId) -> Result<&mut WaitQueue, Errno> {
        let object = self.objects.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(&mut object.wait_queue)
    }

    /// Makes an `epoll` set stop hearing about the object that has the queue `queue_id`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        self.objects
            .values_mut()
            .find(|object| object.wait_queue.id() == queue_id)
            .is_some_and(|object| object.wait_queue.detach_watcher(watcher_id))
    }

    /// Makes the task `tid` stop waiting for any of the objects.
    pub fn remove_waiter(&mut self, tid: TaskId) {
        for object in self.objects.values_mut() {
            object.wait_queue.remove_waiter(tid);
        }
    }

    /// Counts one more descriptor table that has the object open.
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::Inotify(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let object = self.objects.get_mut(&id).ok_or(Errno::EBADF)?;
        object.refs = object.refs.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Counts one descriptor table less that has the object open. After the last one, the object
    /// and its watches are gone.
    pub fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        let OfdKind::Inotify(id) = ofd.kind else {
            return;
        };
        let Some(object) = self.objects.get_mut(&id) else {
            return;
        };
        object.refs -= 1;
        if object.refs > 0 {
            return;
        }
        self.totals.watches -= object.watches.len();
        self.totals.event_memory -= object.event_memory();
        self.objects.remove(&id);
        if !self.has_watches() {
            self.log.clear();
            self.has_lost_events = false;
            self.unlinked.clear();
        }
    }

    fn object_of(fds: &FDTable, fd: i32) -> Result<ObjectId, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::Inotify(id) => Ok(id),
            _ => Err(Errno::EINVAL),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use snapfs_core::ObjectId as FileId;

    use super::*;
    use crate::wait_queue::NoopReadinessHook;

    struct Setup {
        table: InotifyTable,
        fds: FDTable,
        sched: Scheduler,
    }

    fn file(id: u64) -> ObjHandle {
        ObjHandle::new(FileId::new(id), 1)
    }

    fn in_dir(event: u32, dir: u64, name: &str) -> FileEvent {
        let place = FilePlace {
            dir: file(dir),
            name: name.as_bytes().to_vec(),
        };
        FileEvent::in_dir(event, place, DirEntryKind::FileData)
    }

    impl Setup {
        fn new() -> Self {
            Self {
                table: InotifyTable::default(),
                fds: FDTable::new(256),
                sched: Scheduler::new(1),
            }
        }

        fn init(&mut self) -> i32 {
            self.table.init(&mut self.fds, 0).unwrap()
        }

        fn id(&self, fd: i32) -> ObjectId {
            InotifyTable::object_of(&self.fds, fd).unwrap()
        }

        fn watch(&mut self, fd: i32, id: u64, mask: u32) -> Result<i32, Errno> {
            self.table.add_watch(&self.fds, fd, file(id), mask)
        }

        fn send(&mut self, event: FileEvent) {
            let hook = &mut NoopReadinessHook;
            self.table.send(&event, &mut self.sched, hook);
        }

        /// Reads everything and returns the watch and mask of each event.
        fn read(&mut self, fd: i32) -> Vec<(i32, u32)> {
            let id = self.id(fd);
            let mut events = Vec::new();
            while let Ok(bytes) = self.table.read(id, 4096) {
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    let word =
                        |i: usize| u32::from_le_bytes(rest[4 * i..][..4].try_into().unwrap());
                    events.push((word(0) as i32, word(1)));
                    rest = &rest[INOTIFY_EVENT_SIZE + word(3) as usize..];
                }
            }
            assert_eq!(self.table.unread_bytes(id), Ok(0));
            events
        }
    }

    #[test]
    fn events_have_the_format_of_linux() {
        let mut t = Setup::new();
        let fd = t.init();
        let id = t.id(fd);
        assert_eq!(t.watch(fd, 5, IN_ALL_EVENTS), Ok(1));
        // With its zero byte, the first name fills the field and the second does not fit in it.
        let mut from = in_dir(IN_MOVED_FROM, 5, "fifteen-letters");
        from.cookie = 9;
        t.send(from);
        t.send(in_dir(IN_DELETE, 5, "sixteen--letters"));

        assert_eq!(t.table.readiness(id), Ok(PollEvents::READABLE));
        assert_eq!(t.table.unread_bytes(id), Ok(32 + 48));
        assert_eq!(t.table.read(id, 31), Err(Errno::EINVAL));
        let mut want = [1, IN_MOVED_FROM, 9, 16].map(u32::to_le_bytes).concat();
        want.extend(b"fifteen-letters\0");
        assert_eq!(t.table.read(id, 79), Ok(want));
        let mut want = [1, IN_DELETE, 0, 32].map(u32::to_le_bytes).concat();
        want.extend(b"sixteen--letters");
        want.extend([0; 16]);
        assert_eq!(t.table.read(id, 48), Ok(want));
        assert_eq!(t.table.read(id, 48), Err(Errno::EAGAIN));
        assert_eq!(t.table.readiness(id), Ok(PollEvents::EMPTY));
    }

    #[test]
    fn a_watch_gets_the_events_it_asks_for() {
        let mut t = Setup::new();
        let (fd, other) = (t.init(), t.init());
        assert_eq!(t.watch(fd, 5, IN_CREATE), Ok(1));
        assert_eq!(t.watch(other, 5, IN_DELETE | IN_ONESHOT), Ok(1));
        for _ in 0..2 {
            t.send(in_dir(IN_CREATE, 5, "a"));
            t.send(in_dir(IN_DELETE, 5, "a"));
            t.send(in_dir(IN_CREATE, 6, "a"));
        }
        // A second event is dropped only if it directly follows the same one.
        assert_eq!(t.read(fd), [(1, IN_CREATE)]);
        assert_eq!(t.read(other), [(1, IN_DELETE), (1, IN_IGNORED)]);
        assert_eq!(t.table.totals.watches, 1);

        assert_eq!(t.watch(fd, 5, IN_DELETE | IN_MASK_ADD), Ok(1));
        t.send(in_dir(IN_CREATE, 5, "a"));
        t.send(in_dir(IN_DELETE, 5, "a"));
        assert_eq!(t.read(fd), [(1, IN_CREATE), (1, IN_DELETE)]);
        assert_eq!(t.watch(fd, 5, IN_DELETE), Ok(1));
        t.send(in_dir(IN_CREATE, 5, "a"));
        t.send(in_dir(IN_DELETE, 5, "a"));
        assert_eq!(t.read(fd), [(1, IN_DELETE)]);
    }

    #[test]
    fn unread_events_are_limited() {
        let mut t = Setup::new();
        let fd = t.init();
        assert_eq!(t.watch(fd, 5, IN_ALL_EVENTS), Ok(1));
        for i in 0..MAX_INOTIFY_EVENTS + 5 {
            t.send(in_dir(IN_CREATE, 5, &format!("{i}")));
        }
        let events = t.read(fd);
        assert_eq!(events.len(), MAX_INOTIFY_EVENTS + 1);
        assert_eq!(events[MAX_INOTIFY_EVENTS], (-1, IN_Q_OVERFLOW));
        t.send(in_dir(IN_CREATE, 5, "a"));
        assert_eq!(t.read(fd), [(1, IN_CREATE)]);

        // Long names, and several objects.
        let fds = [fd, t.init(), t.init()];
        for fd in fds {
            assert_eq!(t.watch(fd, 5, IN_ALL_EVENTS), Ok(1));
        }
        for i in 0..MAX_INOTIFY_EVENTS {
            t.send(in_dir(IN_CREATE, 5, &format!("{i:0255}")));
        }
        assert!(t.table.totals.event_memory <= MAX_EVENT_MEMORY + fds.len() * ENTRY_MEMORY);
        // The unread events of one object go away with it, which makes room for the others.
        let ofd = t.fds.close(fds[2]).unwrap().unwrap();
        t.table.release_ofd(&ofd);
        for fd in [fds[0], fds[1]] {
            assert_eq!(t.read(fd).last(), Some(&(-1, IN_Q_OVERFLOW)));
        }
        assert_eq!(t.table.totals.event_memory, 0);
    }

    #[test]
    fn objects_that_are_almost_read_keep_little_memory() {
        let mut t = Setup::new();
        let mut queues = Vec::new();
        for _ in 0..MAX_INOTIFY_INSTANCES {
            let fd = t.init();
            assert_eq!(t.watch(fd, 5, IN_ALL_EVENTS), Ok(1));
            for i in 0..=MAX_INOTIFY_EVENTS {
                t.send(in_dir([IN_CREATE, IN_DELETE][i % 2], 5, ""));
            }
            t.table
                .remove_watch(&t.fds, fd, 1, &mut t.sched, &mut NoopReadinessHook)
                .unwrap();
            // All but the last event, which tells that some were lost.
            let id = t.id(fd);
            let len = t.table.unread_bytes(id).unwrap() - INOTIFY_EVENT_SIZE;
            let events = t.table.read(id, len).unwrap();
            assert_eq!(events.len(), MAX_INOTIFY_EVENTS * INOTIFY_EVENT_SIZE);
            queues.push(id);
        }
        let memory = |id| t.table.objects[&id].event_memory();
        let memory: usize = queues.into_iter().map(memory).sum();
        assert_eq!(memory, t.table.totals.event_memory);
        assert!(memory <= MAX_INOTIFY_INSTANCES * 8 * ENTRY_MEMORY);
    }

    #[test]
    fn a_repeated_event_is_reported_once_even_if_it_has_another_cookie() {
        let mut t = Setup::new();
        let fd = t.init();
        assert_eq!(t.watch(fd, 5, IN_MOVED_FROM), Ok(1));
        for (name, cookie) in [("a", 1), ("a", 2), ("b", 3)] {
            let mut event = in_dir(IN_MOVED_FROM, 5, name);
            event.cookie = cookie;
            t.send(event);
        }
        assert_eq!(t.read(fd), [(1, IN_MOVED_FROM); 2]);
    }

    #[test]
    fn objects_and_watches_are_limited() {
        let mut t = Setup::new();
        let fds: Vec<i32> = (0..MAX_INOTIFY_INSTANCES).map(|_| t.init()).collect();
        assert_eq!(t.table.init(&mut t.fds, 0), Err(Errno::EMFILE));

        for i in 0..MAX_INOTIFY_WATCHES as u64 {
            let fd = fds[i as usize % 2];
            assert_eq!(t.watch(fd, 1 + i, IN_OPEN), Ok(1 + i as i32 / 2));
        }
        assert_eq!(t.watch(fds[2], 1, IN_OPEN), Err(Errno::ENOSPC));
        assert_eq!(t.watch(fds[1], 2, IN_CLOSE_WRITE), Ok(1));

        let shared = t.fds.get(fds[0]).unwrap().clone();
        t.table.retain_ofd(&shared).unwrap();
        t.table.release_ofd(&shared);
        assert_eq!(t.table.totals.watches, MAX_INOTIFY_WATCHES);
        t.table.release_ofd(&shared);
        assert_eq!(t.table.totals.watches, MAX_INOTIFY_WATCHES / 2);
        assert_eq!(t.watch(fds[2], 1, IN_OPEN), Ok(1));
        assert_eq!(t.table.init(&mut t.fds, 0).map(|_| ()), Ok(()));
    }

    #[test]
    fn a_watch_number_is_not_used_again_soon() {
        let mut t = Setup::new();
        let fd = t.init();
        let id = t.id(fd);
        let hook = &mut NoopReadinessHook;
        assert_eq!(t.watch(fd, 5, IN_OPEN), Ok(1));
        assert_eq!(t.watch(fd, 6, IN_OPEN), Ok(2));
        let removed = t.table.remove_watch(&t.fds, fd, 2, &mut t.sched, hook);
        assert_eq!(removed, Ok(()));
        assert_eq!(t.watch(fd, 6, IN_OPEN), Ok(3));
        t.table.objects.get_mut(&id).unwrap().last_watch = i32::MAX;
        assert_eq!(t.watch(fd, 7, IN_OPEN), Ok(2));

        // A file without a name is forgotten when nothing watches it any more.
        t.table.add_unlinked(file(5));
        t.table.add_unlinked(file(6));
        assert_eq!(t.table.next_unlinked(None), Some(file(5)));
        assert_eq!(t.table.next_unlinked(Some(file(5))), Some(file(6)));
        assert_eq!(t.table.next_unlinked(Some(file(6))), None);
        let removed = t.table.remove_watch(&t.fds, fd, 1, &mut t.sched, hook);
        assert_eq!(removed, Ok(()));
        assert_eq!(t.table.next_unlinked(None), Some(file(6)));

        t.table.file_deleted(file(6), &mut t.sched, hook);
        assert!(!t.table.is_watched(file(6)));
        let ignored = [2, 1, 3].map(|watch| (watch, IN_IGNORED));
        assert_eq!(t.read(fd), ignored);
    }
}
