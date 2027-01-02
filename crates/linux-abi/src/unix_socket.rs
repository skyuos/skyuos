//! `AF_UNIX` sockets: `socketpair`, sockets with a path or an abstract name, and messages that
//! carry open files or credentials.
//!
//! The functions here change only the [`UnixTable`]. They follow `net/unix/af_unix.c` of Linux
//! 6.18, also in the order of their checks, because programs see that in the error they get.
//!
//! A call that has to wait returns a [`UnixWait`]. The kernel then puts the task in the queue
//! that this stands for, and repeats the call after the task is woken. Tasks to wake and files to
//! close are noted until the end of a call, see [`UnixTable::wake`] and
//! [`UnixTable::take_dropped_files`].

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::OnceCell;

use net_core::{SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET};
use snapfs_core::ObjHandle;

use crate::errno::Errno;
use crate::fd_table::{ObjectId, OfdKind, OpenFileDesc};
use crate::heap::{HeapRoom, HEAP_RESERVE};
use crate::scheduler::{Scheduler, NSEC_PER_SEC};
use crate::task::TaskId;
use crate::wait_queue::{
    ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue, WaitQueueId, WaitQueueIdAlloc,
    WaitQueueKind, WatcherId,
};

/// Address family of these sockets.
pub const AF_UNIX: i32 = 1;
/// Address family of the address that ends the connection of a datagram socket.
pub const AF_UNSPEC: i32 = 0;
/// Copies the bytes of a message from a position on into a buffer.
pub type ReadPart<'a> = dyn FnMut(usize, &mut [u8]) -> Result<(), Errno> + 'a;
/// Copies bytes to a position of the memory for a message.
pub type WritePart<'a> = dyn FnMut(usize, &[u8]) -> Result<(), Errno> + 'a;

/// `struct sockaddr_un` has a family and up to 108 bytes of name.
pub const SOCKADDR_UN_SIZE: usize = 110;
/// The longest address that `getsockname` returns. It has a NUL after a path of 108 bytes.
pub const MAX_UNIX_ADDRESS: usize = SOCKADDR_UN_SIZE + 1;
/// Most files in a message.
pub const MAX_MESSAGE_FILES: usize = 253;

const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
/// Bytes of the address family in an address.
const FAMILY_SIZE: usize = 2;

/// The number of the first socket. `/proc` shows it, and network sockets have lower ones.
const FIRST_ID: u64 = 1 << 20;
/// Most sockets at a time.
const MAX_SOCKETS: usize = 1024;
/// Most files at a time in messages that nobody has received, and in calls that send them.
const MAX_QUEUED_FILES: usize = 1024;
/// Memory for the messages of all sockets. A message that starts below it can go over it.
const QUEUE_CAPACITY: usize = 1024 * 1024;
/// Initial `SO_SNDBUF` and `SO_RCVBUF`, and the most that a program can ask for.
const DEFAULT_BUFFER: usize = 212_992;
/// `net.core.somaxconn`.
const MAX_BACKLOG: usize = 4096;
/// `net.unix.max_dgram_qlen`: datagrams that wait in a socket before senders have to wait.
const DATAGRAM_BACKLOG: usize = 10;
/// Most bytes of a stream that go into one message.
const STREAM_MESSAGE_SIZE: usize = 36_544;
/// What a message counts in the send buffer for its own memory, about as much as in Linux.
const MESSAGE_COST: usize = 576;
/// Messages are kept in pieces of this size, so that a long one needs no large block of memory.
const PIECE_SIZE: usize = 4096;
/// User and group of a message whose sender is not known.
const OVERFLOW_ID: u32 = 65_534;

const SO_DEBUG: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_OOBINLINE: i32 = 10;
const SO_PRIORITY: i32 = 12;
const SO_LINGER: i32 = 13;
const SO_REUSEPORT: i32 = 15;
pub const SO_PASSCRED: i32 = 16;
pub const SO_PEERCRED: i32 = 17;
const SO_RCVLOWAT: i32 = 18;
const SO_SNDLOWAT: i32 = 19;
pub const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_ACCEPTCONN: i32 = 30;
const SO_SNDBUFFORCE: i32 = 32;
const SO_RCVBUFFORCE: i32 = 33;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;
const SO_RCVTIMEO_NEW: i32 = 66;
const SO_SNDTIMEO_NEW: i32 = 67;

/// The options that only keep their value.
const PLAIN_OPTIONS: [i32; 7] = [
    SO_DEBUG,
    SO_REUSEADDR,
    SO_DONTROUTE,
    SO_BROADCAST,
    SO_KEEPALIVE,
    SO_OOBINLINE,
    SO_PRIORITY,
];

/// Type of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnixKind {
    Stream,
    Datagram,
    /// Like a stream, but keeps the bounds of messages.
    SeqPacket,
}

impl UnixKind {
    /// Finds the type that `socket` and `socketpair` create.
    pub fn from_linux(sock_type: i32, protocol: i32) -> Result<Self, Errno> {
        match sock_type {
            ..=-1 | 11.. => Err(Errno::EINVAL),
            _ if protocol != 0 && protocol != AF_UNIX => Err(Errno::EPROTONOSUPPORT),
            SOCK_STREAM => Ok(Self::Stream),
            SOCK_DGRAM | SOCK_RAW => Ok(Self::Datagram),
            SOCK_SEQPACKET => Ok(Self::SeqPacket),
            _ => Err(Errno::ESOCKTNOSUPPORT),
        }
    }

    const fn to_linux(self) -> i32 {
        match self {
            Self::Stream => SOCK_STREAM,
            Self::Datagram => SOCK_DGRAM,
            Self::SeqPacket => SOCK_SEQPACKET,
        }
    }
}

/// `struct ucred`: a process and its user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

impl UnixCred {
    pub const SIZE: usize = 12;

    /// What a receiver gets if the sender did not say who it is.
    const UNKNOWN: Self = Self {
        pid: 0,
        uid: OVERFLOW_ID,
        gid: OVERFLOW_ID,
    };

    pub fn from_bytes(raw: [u8; Self::SIZE]) -> Self {
        let [p0, p1, p2, p3, u0, u1, u2, u3, g0, g1, g2, g3] = raw;
        Self {
            pid: i32::from_le_bytes([p0, p1, p2, p3]),
            uid: u32::from_le_bytes([u0, u1, u2, u3]),
            gid: u32::from_le_bytes([g0, g1, g2, g3]),
        }
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut raw = [0; Self::SIZE];
        raw[..4].copy_from_slice(&self.pid.to_le_bytes());
        raw[4..8].copy_from_slice(&self.uid.to_le_bytes());
        raw[8..].copy_from_slice(&self.gid.to_le_bytes());
        raw
    }
}

/// An address that a program passes to a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixAddress {
    /// No name. `bind` then chooses an abstract one.
    Unnamed,
    /// A name that is no file, with the NUL at its start.
    Abstract(Vec<u8>),
    /// The path of a file.
    Path(Vec<u8>),
}

impl UnixAddress {
    /// Reads an address of any family. Fails with [`Errno::EINVAL`] if it is no Unix address.
    pub fn parse(raw: &[u8]) -> Result<Self, Errno> {
        let Some((family, name)) = raw.split_at_checked(FAMILY_SIZE) else {
            return Err(Errno::EINVAL);
        };
        if family != (AF_UNIX as u16).to_le_bytes() || raw.len() > SOCKADDR_UN_SIZE {
            return Err(Errno::EINVAL);
        }
        Ok(match name.first() {
            None => Self::Unnamed,
            Some(0) => Self::Abstract(name.to_vec()),
            Some(_) => {
                let path = name.split(|&byte| byte == 0).next();
                Self::Path(path.unwrap_or_default().to_vec())
            }
        })
    }
}

/// Something that `sendmsg` sends in addition to the data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlMessage {
    /// `SCM_RIGHTS`: open files, by their descriptors.
    Files(Vec<i32>),
    /// `SCM_CREDENTIALS`: who the message is from.
    Cred(UnixCred),
}

/// `struct cmsghdr`: a length of 8 bytes, a level and a type.
pub const CMSG_HEADER_SIZE: usize = 16;
pub const SCM_RIGHTS: i32 = 1;
pub const SCM_CREDENTIALS: i32 = 2;

/// Returns the control messages in `raw`. An error ends the list.
pub fn control_messages(raw: &[u8]) -> impl Iterator<Item = Result<ControlMessage, Errno>> + '_ {
    let mut rest = Some(raw);
    core::iter::from_fn(move || loop {
        let raw = rest.take()?;
        let (header, _) = raw.split_first_chunk::<CMSG_HEADER_SIZE>()?;
        let word = |at: usize| i32::from_le_bytes([0, 1, 2, 3].map(|i| header[at + i]));
        let len = u64::from(word(0) as u32) | u64::from(word(4) as u32) << 32;
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let Some(data) = raw.get(CMSG_HEADER_SIZE..len) else {
            return Some(Err(Errno::EINVAL));
        };
        rest = raw.get(len.next_multiple_of(8)..);
        if word(8) != SOL_SOCKET {
            continue;
        }
        return Some(match word(12) {
            SCM_RIGHTS => {
                let files = data.as_chunks().0.iter();
                let files: Vec<_> = files.map(|&file| i32::from_le_bytes(file)).collect();
                if files.len() > MAX_MESSAGE_FILES {
                    Err(Errno::EINVAL)
                } else {
                    Ok(ControlMessage::Files(files))
                }
            }
            SCM_CREDENTIALS => {
                let cred = <[u8; UnixCred::SIZE]>::try_from(data).map_err(|_| Errno::EINVAL);
                cred.map(|raw| ControlMessage::Cred(UnixCred::from_bytes(raw)))
            }
            _ => Err(Errno::EINVAL),
        });
    })
}

/// Where a call finds another socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixTarget {
    /// An abstract name, with the NUL at its start.
    Abstract(Vec<u8>),
    /// The file that a path leads to.
    File(ObjHandle),
}

/// The name of a socket. Its connections and messages share it, because they need it after the
/// socket is closed. It has everything in an address but the family.
type Name = Rc<OnceCell<Vec<u8>>>;

/// Returns the address with the name `name`.
fn address_of(name: &Name) -> Vec<u8> {
    let family = (AF_UNIX as u16).to_le_bytes();
    [&family[..], name.get().map_or(&[], Vec::as_slice)].concat()
}

/// Returns the address of the sender of a message. That is empty if it has no name.
fn sender_address(name: &Name) -> Vec<u8> {
    match name.get() {
        Some(_) => address_of(name),
        None => Vec::new(),
    }
}

/// What a call waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixWait {
    /// Something to read or accept.
    Input,
    /// That others receive what this socket has sent.
    Output,
    /// Room in the queue of another socket.
    Queue(ObjectId),
}

/// The content of a message.
#[derive(Debug, Default)]
struct Payload {
    /// All but the last have [`PIECE_SIZE`] bytes.
    pieces: Vec<Vec<u8>>,
    len: usize,
}

impl Payload {
    /// Gets `len` bytes from `read`, which takes the position of what it is to fill in.
    fn new(len: usize, read: &mut ReadPart<'_>) -> Result<Self, Errno> {
        let mut pieces = Vec::new();
        let count = len.div_ceil(PIECE_SIZE);
        pieces
            .try_reserve_exact(count)
            .map_err(|_| Errno::ENOBUFS)?;
        for start in (0..len).step_by(PIECE_SIZE) {
            let size = PIECE_SIZE.min(len - start);
            let mut piece = Vec::new();
            piece.try_reserve_exact(size).map_err(|_| Errno::ENOBUFS)?;
            piece.resize(size, 0);
            read(start, &mut piece)?;
            pieces.push(piece);
        }
        Ok(Self { pieces, len })
    }

    /// Passes `len` bytes from `start` on to `write`, which also takes their position.
    fn copy(&self, start: usize, len: usize, write: &mut WritePart<'_>) -> Result<(), Errno> {
        let mut done = 0;
        while done < len {
            let at = start + done;
            let piece = self.pieces.get(at / PIECE_SIZE).ok_or(Errno::EIO)?;
            let rest = piece.get(at % PIECE_SIZE..).ok_or(Errno::EIO)?;
            let rest = &rest[..rest.len().min(len - done)];
            write(done, rest)?;
            done += rest.len();
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Message {
    data: Payload,
    /// Bytes that are read already. Only messages of streams are read in parts.
    read: usize,
    cred: Option<UnixCred>,
    files: Vec<OpenFileDesc>,
    sender: ObjectId,
    sender_name: Name,
    /// What it takes of the send buffer of its sender.
    cost: usize,
}

impl Message {
    fn unread(&self) -> usize {
        self.data.len - self.read
    }
}

#[derive(Clone, Debug)]
struct Peer {
    id: ObjectId,
    name: Name,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Unconnected,
    Listening,
    Connected,
}

#[derive(Debug)]
struct Socket {
    kind: UnixKind,
    /// Descriptor tables and messages that have an open file of the socket. It is 0 while the
    /// socket waits to be accepted.
    files: usize,
    state: State,
    name: Name,
    /// The file it is bound to.
    bound_file: Option<ObjHandle>,
    peer: Option<Peer>,
    /// Received messages.
    messages: VecDeque<Message>,
    /// Connections that nobody has accepted.
    connections: VecDeque<ObjectId>,
    /// How many of those, or of messages from others than the peer, can wait. There is room for
    /// one more.
    backlog: usize,
    shut_read: bool,
    shut_write: bool,
    error: Option<Errno>,
    /// Cost of the messages that it has sent and that are not received.
    sent_cost: usize,
    send_buffer: usize,
    receive_buffer: usize,
    receive_low: usize,
    receive_timeout_ns: Option<u64>,
    send_timeout_ns: Option<u64>,
    linger: [u8; 8],
    plain_options: Vec<(i32, i32)>,
    /// `SO_PASSCRED`.
    passes_cred: bool,
    peer_cred: Option<UnixCred>,
    /// Permissions, which `fchmod` can change before `bind` creates a file with them.
    mode: u32,
    queue: WaitQueue,
    /// Tasks that wait until [`Self::can_send`]. That can be long before `poll` reports it.
    send_queue: WaitQueue,
    /// Tasks that wait for room in the queue of this socket.
    room_queue: WaitQueue,
    /// What to tell `queue` at the end of the call.
    news: PollEvents,
    /// Set if `room_queue` is to be woken.
    has_new_room: bool,
}

impl Socket {
    /// Returns `true` if others have to wait before they can put more into its queue.
    fn is_queue_full(&self) -> bool {
        let len = match self.state {
            State::Listening => self.connections.len(),
            _ => self.messages.len(),
        };
        len > self.backlog
    }

    /// Returns `true` if its send buffer has room.
    fn can_send(&self) -> bool {
        self.sent_cost < self.send_buffer
    }

    fn is_peer(&self, id: ObjectId) -> bool {
        self.peer.as_ref().is_some_and(|peer| peer.id == id)
    }

    /// Returns the sockets in its messages and those that wait for `accept`.
    fn held_sockets(&self) -> impl Iterator<Item = ObjectId> + '_ {
        let files = self.messages.iter().flat_map(|message| &message.files);
        let in_messages = files.filter_map(|file| match file.kind {
            OfdKind::Unix(id) => Some(id),
            _ => None,
        });
        in_messages.chain(self.connections.iter().copied())
    }
}

/// What a call sends.
#[derive(Debug)]
pub struct UnixSend<'a> {
    /// Bytes of the whole message.
    pub len: usize,
    /// `true` if the call has an address, also if there is no `target` yet.
    pub has_address: bool,
    pub target: Option<&'a UnixTarget>,
    /// The calling process.
    pub caller: UnixCred,
    /// Who the message claims to be from, if it does.
    pub cred: Option<UnixCred>,
    /// Goes with the first bytes, and is empty after that.
    pub files: &'a mut Vec<OpenFileDesc>,
    /// Bytes that are sent already. Streams send long messages in parts.
    pub done: usize,
    /// Set if the call has waited.
    pub has_waited: bool,
}

/// How a call receives.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixReceive {
    /// Size of the buffer.
    pub size: usize,
    /// Leaves the message in the queue.
    pub peek: bool,
    /// Waits until the buffer is full.
    pub wait_all: bool,
    /// Returns the length of the message, even if the buffer is shorter.
    pub full_len: bool,
    pub nonblock: bool,
}

/// Files that a call sends and that no message has yet. They stay open until the call is gone, with
/// all its copies.
pub type HeldFiles = Rc<Vec<OpenFileDesc>>;

/// What a call has received.
#[derive(Clone, Debug, Default)]
pub struct UnixReceived {
    /// The number of bytes in the buffer.
    pub done: usize,
    /// What the call returns, if that is not `done`.
    pub full_len: Option<usize>,
    /// Set if the buffer was too short for the message.
    pub is_truncated: bool,
    /// Address of the sender.
    pub address: Option<Vec<u8>>,
    /// The sender of the first message.
    pub cred: Option<UnixCred>,
    /// With `peek`, these are copies that the caller has to count.
    pub files: Vec<OpenFileDesc>,
}

/// Every `AF_UNIX` socket.
#[derive(Debug)]
pub struct UnixTable {
    sockets: BTreeMap<ObjectId, Socket>,
    abstract_names: BTreeMap<(UnixKind, Vec<u8>), ObjectId>,
    bound_files: BTreeMap<ObjHandle, ObjectId>,
    ids: ObjectIdAlloc,
    queue_ids: WaitQueueIdAlloc,
    next_name: u32,
    /// Cost of all messages.
    queued_cost: usize,
    /// Number of files in all messages.
    queued_files: usize,
    /// Sockets with something for [`Self::wake`].
    changed: Vec<ObjectId>,
    /// Queues of closed sockets, for [`Self::wake`].
    closed_queues: Vec<WaitQueue>,
    /// Files of the calls that send, until messages have them.
    held_files: Vec<HeldFiles>,
    dropped_files: Vec<OpenFileDesc>,
    /// How much of the kernel heap is free.
    heap: HeapRoom,
}

impl Default for UnixTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UnixTable {
    /// Creates an empty table.
    pub const fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
            abstract_names: BTreeMap::new(),
            bound_files: BTreeMap::new(),
            ids: ObjectIdAlloc::starting_at(FIRST_ID),
            queue_ids: WaitQueueIdAlloc::for_kind(WaitQueueKind::Unix),
            next_name: 0,
            queued_cost: 0,
            queued_files: 0,
            changed: Vec::new(),
            closed_queues: Vec::new(),
            held_files: Vec::new(),
            dropped_files: Vec::new(),
            heap: HeapRoom::UNLIMITED,
        }
    }

    /// Sets what tells how much of the kernel heap is free. Without room for a message, sending it
    /// fails with [`Errno::ENOBUFS`].
    pub(crate) fn set_heap(&mut self, heap: HeapRoom) {
        self.heap = heap;
    }

    fn socket(&self, id: ObjectId) -> Result<&Socket, Errno> {
        self.sockets.get(&id).ok_or(Errno::EBADF)
    }

    fn socket_mut(&mut self, id: ObjectId) -> Result<&mut Socket, Errno> {
        self.sockets.get_mut(&id).ok_or(Errno::EBADF)
    }

    // --- Opening and closing ---

    fn add(&mut self, kind: UnixKind, files: usize) -> Result<ObjectId, Errno> {
        if self.sockets.len() >= MAX_SOCKETS {
            return Err(Errno::ENFILE);
        }
        let id = self.ids.next_id()?;
        let socket = Socket {
            kind,
            files,
            state: State::Unconnected,
            name: Name::default(),
            bound_file: None,
            peer: None,
            messages: VecDeque::new(),
            connections: VecDeque::new(),
            backlog: DATAGRAM_BACKLOG,
            shut_read: false,
            shut_write: false,
            error: None,
            sent_cost: 0,
            send_buffer: DEFAULT_BUFFER,
            receive_buffer: DEFAULT_BUFFER,
            receive_low: 1,
            receive_timeout_ns: None,
            send_timeout_ns: None,
            linger: [0; 8],
            plain_options: Vec::new(),
            passes_cred: false,
            peer_cred: None,
            mode: 0o777,
            queue: WaitQueue::new(self.queue_ids.next_id()?),
            send_queue: WaitQueue::new(self.queue_ids.next_id()?),
            room_queue: WaitQueue::new(self.queue_ids.next_id()?),
            news: PollEvents::EMPTY,
            has_new_room: false,
        };
        self.sockets.insert(id, socket);
        Ok(id)
    }

    /// Creates a socket. The caller has one open file of it.
    pub fn create(&mut self, kind: UnixKind) -> Result<ObjectId, Errno> {
        self.add(kind, 1)
    }

    /// Creates two sockets that are connected to each other, for `cred`.
    pub fn create_pair(&mut self, kind: UnixKind, cred: UnixCred) -> Result<[ObjectId; 2], Errno> {
        if self.sockets.len() + 2 > MAX_SOCKETS {
            return Err(Errno::ENFILE);
        }
        let pair = [self.add(kind, 1)?, self.add(kind, 1)?];
        self.join(pair[0], pair[1], cred)?;
        self.join(pair[1], pair[0], cred)?;
        Ok(pair)
    }

    /// Makes `peer`, which belongs to `cred`, the peer of `id`.
    fn join(&mut self, id: ObjectId, peer: ObjectId, cred: UnixCred) -> Result<(), Errno> {
        let name = Rc::clone(&self.socket(peer)?.name);
        let socket = self.socket_mut(id)?;
        socket.peer = Some(Peer { id: peer, name });
        socket.peer_cred = Some(cred);
        socket.state = State::Connected;
        Ok(())
    }

    /// Counts one more descriptor table or message that has an open file of the socket.
    pub fn retain(&mut self, id: ObjectId) -> Result<(), Errno> {
        let socket = self.socket_mut(id)?;
        socket.files = socket.files.checked_add(1).ok_or(Errno::EMFILE)?;
        Ok(())
    }

    /// Counts one less, and closes the socket after the last one.
    pub fn release(&mut self, id: ObjectId) {
        let Some(socket) = self.sockets.get_mut(&id) else {
            return;
        };
        socket.files = socket.files.saturating_sub(1);
        if socket.files == 0 {
            self.close(id, false);
        } else if self.queued_files > 0 {
            self.drop_unreachable_messages();
        }
    }

    /// Closes a socket. `is_refused` is set for a connection that nobody has accepted.
    fn close(&mut self, id: ObjectId, is_refused: bool) {
        let Some(socket) = self.sockets.remove(&id) else {
            return;
        };
        if let Some(file) = socket.bound_file {
            self.bound_files.remove(&file);
        }
        if let Some(name) = socket.name.get() {
            let key = (socket.kind, name.clone());
            if self.abstract_names.get(&key) == Some(&id) {
                self.abstract_names.remove(&key);
            }
        }
        let is_datagram = socket.kind == UnixKind::Datagram;
        let was_full = socket.is_queue_full();
        if let Some(peer) = socket.peer.filter(|_| !is_datagram) {
            if let Some(other) = self.sockets.get_mut(&peer.id) {
                other.shut_read = true;
                other.shut_write = true;
                // Like Linux, it doesn't miss an empty message, but only at the front.
                let mut lost = socket.messages.iter().enumerate();
                if is_refused || lost.any(|(at, message)| at > 0 || message.data.len > 0) {
                    other.error = Some(Errno::ECONNRESET);
                }
                self.tell(peer.id, PollEvents::ALL_VALID);
            }
        }
        if is_datagram && was_full {
            self.tell_senders(id);
        }
        for connection in socket.connections {
            self.close(connection, true);
        }
        for message in socket.messages {
            self.drop_message(message);
        }
        let queues = [socket.queue, socket.send_queue, socket.room_queue];
        self.closed_queues.extend(queues);
    }

    /// Notes that `events` happened to a socket. [`PollEvents::ALL_VALID`] wakes everyone who waits
    /// for it.
    fn tell(&mut self, id: ObjectId, events: PollEvents) {
        if let Some(socket) = self.sockets.get_mut(&id) {
            if socket.news.is_empty() && !socket.has_new_room {
                self.changed.push(id);
            }
            socket.news |= events;
        }
    }

    /// Notes that there is room in the queue of a socket.
    fn tell_room(&mut self, id: ObjectId, was_full: bool) {
        if let Some(socket) = self.sockets.get_mut(&id) {
            if socket.news.is_empty() && !socket.has_new_room {
                self.changed.push(id);
            }
            socket.has_new_room = true;
            if was_full && socket.kind == UnixKind::Datagram {
                self.tell_senders(id);
            }
        }
    }

    /// Tells the sockets that send to `id` without being its peer that they can go on.
    fn tell_senders(&mut self, id: ObjectId) {
        let senders = self.sockets.iter().filter(|(_, other)| other.is_peer(id));
        let senders: Vec<_> = senders.map(|(&sender, _)| sender).collect();
        for sender in senders {
            self.tell(sender, PollEvents::WRITABLE | PollEvents::WRBAND);
        }
    }

    /// Frees the room that a message took.
    fn drop_message(&mut self, message: Message) {
        self.queued_files -= message.files.len();
        self.dropped_files.extend(message.files);
        let was_full = self.queued_cost >= QUEUE_CAPACITY;
        self.queued_cost -= message.cost;
        if let Some(sender) = self.sockets.get_mut(&message.sender) {
            sender.sent_cost -= message.cost;
        }
        let writable = PollEvents::WRITABLE | PollEvents::WRBAND;
        if was_full && self.queued_cost < QUEUE_CAPACITY {
            let all: Vec<_> = self.sockets.keys().copied().collect();
            for id in all {
                self.tell(id, writable);
            }
        } else {
            self.tell(message.sender, writable);
        }
    }

    /// Closes sockets that no program can get at any more, because the only open files of them are
    /// in messages that wait in each other's queues. That releases files, and so leads here again
    /// if there are more.
    fn drop_unreachable_messages(&mut self) {
        // The sockets that keep another one: with a message, or because it has not been accepted.
        let mut holders = BTreeMap::<_, Vec<_>>::new();
        for (&id, socket) in &self.sockets {
            for held in socket.held_sockets() {
                holders.entry(held).or_default().push(id);
            }
        }
        if holders.is_empty() {
            return;
        }
        let holders_of = |id: ObjectId| holders.get(&id).into_iter().flatten().copied();
        let is_open = |(&id, socket): (&ObjectId, &Socket)| {
            (socket.files > holders_of(id).count()).then_some(id)
        };
        let open = self.sockets.iter().filter_map(is_open).collect();
        let held_by = |id: ObjectId| {
            let socket = self.sockets.get(&id);
            socket.into_iter().flat_map(Socket::held_sockets)
        };
        let mut reached = BTreeSet::new();
        reach(&mut reached, open, held_by);
        // None of the others leads to the last one here, unless that leads to them too.
        let mut last = None;
        for &id in self.sockets.keys() {
            if !reached.contains(&id) {
                reach(&mut reached, vec![id], held_by);
                last = Some(id);
            }
        }
        let mut lost = BTreeSet::new();
        reach(&mut lost, last.into_iter().collect(), holders_of);
        for id in lost {
            let socket = self.sockets.get_mut(&id);
            for message in socket.map_or_default(|socket| core::mem::take(&mut socket.messages)) {
                self.drop_message(message);
            }
        }
    }

    /// Takes files of messages that nobody has received, and of calls that ended without sending
    /// them. The caller releases them, which can lead to more.
    pub fn take_dropped_files(&mut self) -> Vec<OpenFileDesc> {
        let mut dropped = core::mem::take(&mut self.dropped_files);
        self.held_files.retain(|files| {
            let is_used = has_call(files);
            if !is_used {
                dropped.extend_from_slice(files);
            }
            is_used
        });
        dropped
    }

    /// Returns `true` if there is room for the copies of files that a call with `peek` returns. A
    /// program can get any number of them from one message.
    pub fn has_heap_to_copy_files(&self) -> bool {
        self.heap.has(0, HEAP_RESERVE)
    }

    /// Returns the open files in messages, and those that a call waits to send.
    pub fn files_in_messages(&self) -> impl Iterator<Item = &OpenFileDesc> {
        let messages = self.sockets.values().flat_map(|socket| &socket.messages);
        let held = self.held_files.iter().flat_map(|files| files.iter());
        messages.flat_map(|message| &message.files).chain(held)
    }

    /// Checks if a call can send `count` files.
    pub fn check_file_room(&self, count: usize) -> Result<(), Errno> {
        let held: usize = self.held_files.iter().map(|files| files.len()).sum();
        if self.queued_files + held + count > MAX_QUEUED_FILES {
            return Err(Errno::ETOOMANYREFS);
        }
        Ok(())
    }

    /// Keeps `files`, which the caller has counted, for a call that sends them.
    pub fn hold_files(&mut self, files: Vec<OpenFileDesc>) -> HeldFiles {
        let held = Rc::new(files);
        self.held_files.push(Rc::clone(&held));
        held
    }

    /// Forgets `files`, because a message has them now. `has_waited` is set if the program may have
    /// closed its own descriptors of them since the call.
    pub fn hand_over_files(&mut self, files: &HeldFiles, has_waited: bool) {
        self.held_files.retain(|held| !Rc::ptr_eq(held, files));
        if has_waited {
            self.drop_unreachable_messages();
        }
    }

    // --- Names ---

    /// Returns `true` if the socket has a name.
    pub fn is_bound(&self, id: ObjectId) -> Result<bool, Errno> {
        Ok(self.socket(id)?.name.get().is_some())
    }

    /// Gives the socket the abstract name `name`, which starts with a NUL.
    pub fn bind_abstract(&mut self, id: ObjectId, name: Vec<u8>) -> Result<(), Errno> {
        if self.is_bound(id)? {
            return Err(Errno::EINVAL);
        }
        let key = (self.socket(id)?.kind, name);
        if self.abstract_names.contains_key(&key) {
            return Err(Errno::EADDRINUSE);
        }
        let _ = self.socket(id)?.name.set(key.1.clone());
        self.abstract_names.insert(key, id);
        Ok(())
    }

    /// Gives the socket some abstract name, unless it has a name.
    pub fn bind_to_any(&mut self, id: ObjectId) -> Result<(), Errno> {
        while !self.is_bound(id)? {
            self.next_name = (self.next_name + 1) & 0xf_ffff;
            let digits = (0..5)
                .rev()
                .map(|digit| self.next_name >> (4 * digit) & 0xf);
            let digits = digits.filter_map(|digit| char::from_digit(digit, 16));
            let name = core::iter::once(0).chain(digits.map(|digit| digit as u8));
            // There are more names than sockets.
            match self.bind_abstract(id, name.collect()) {
                Err(Errno::EADDRINUSE) => {}
                result => result?,
            }
        }
        Ok(())
    }

    /// Gives the socket the name `path` of the new file `file`.
    pub fn bind_file(&mut self, id: ObjectId, file: ObjHandle, path: &[u8]) -> Result<(), Errno> {
        if self.is_bound(id)? {
            return Err(Errno::EINVAL);
        }
        let socket = self.socket_mut(id)?;
        let _ = socket.name.set([path, b"\0"].concat());
        socket.bound_file = Some(file);
        self.bound_files.insert(file, id);
        Ok(())
    }

    /// Returns the address of the socket.
    pub fn address(&self, id: ObjectId) -> Result<Vec<u8>, Errno> {
        Ok(address_of(&self.socket(id)?.name))
    }

    /// Returns the address of its peer.
    pub fn peer_address(&self, id: ObjectId) -> Result<Vec<u8>, Errno> {
        let peer = self.socket(id)?.peer.as_ref().ok_or(Errno::ENOTCONN)?;
        Ok(address_of(&peer.name))
    }

    fn find(&self, target: &UnixTarget, kind: UnixKind) -> Result<ObjectId, Errno> {
        let found = match target {
            UnixTarget::Abstract(name) => self.abstract_names.get(&(kind, name.clone())),
            UnixTarget::File(file) => self.bound_files.get(file),
        };
        let &id = found.ok_or(Errno::ECONNREFUSED)?;
        if self.socket(id)?.kind != kind {
            return Err(Errno::EPROTOTYPE);
        }
        Ok(id)
    }

    /// Returns the permissions of the socket.
    pub fn mode(&self, id: ObjectId) -> Result<u32, Errno> {
        Ok(self.socket(id)?.mode)
    }

    /// Changes the permissions of the socket.
    pub fn set_mode(&mut self, id: ObjectId, mode: u32) -> Result<(), Errno> {
        self.socket_mut(id)?.mode = mode & 0o7777;
        Ok(())
    }

    // --- Connecting ---

    /// Lets others connect to the socket.
    pub fn listen(&mut self, id: ObjectId, backlog: i32, cred: UnixCred) -> Result<(), Errno> {
        let is_bound = self.is_bound(id)?;
        let socket = self.socket_mut(id)?;
        if socket.kind == UnixKind::Datagram {
            return Err(Errno::EOPNOTSUPP);
        }
        if !is_bound || socket.state == State::Connected {
            return Err(Errno::EINVAL);
        }
        // A negative number stands for as many as possible.
        let backlog = usize::try_from(backlog).unwrap_or(MAX_BACKLOG);
        let has_more_room = backlog > socket.backlog;
        socket.backlog = backlog.min(MAX_BACKLOG);
        socket.state = State::Listening;
        socket.peer_cred = Some(cred);
        if has_more_room {
            self.tell_room(id, false);
        }
        Ok(())
    }

    /// Gives the socket a name if it has none and `SO_PASSCRED` is set. That happens before it
    /// looks for a socket to connect or send to.
    pub fn name_sender(&mut self, id: ObjectId) -> Result<(), Errno> {
        if self.socket(id)?.passes_cred {
            self.bind_to_any(id)?;
        }
        Ok(())
    }

    /// Connects the socket to `target`, or ends the connection of a datagram socket if that is
    /// `None`. Returns what it has to wait for.
    pub fn connect(
        &mut self,
        id: ObjectId,
        target: Option<&UnixTarget>,
        cred: UnixCred,
    ) -> Result<Option<UnixWait>, Errno> {
        let kind = self.socket(id)?.kind;
        let other_id = target.map(|target| self.find(target, kind)).transpose()?;
        if kind == UnixKind::Datagram {
            return self.connect_datagram(id, other_id).map(|()| None);
        }
        let other_id = other_id.ok_or(Errno::EINVAL)?;
        let other = self.socket(other_id)?;
        if other.state != State::Listening || other.shut_read {
            return Err(Errno::ECONNREFUSED);
        }
        if other.is_queue_full() {
            return Ok(Some(UnixWait::Queue(other_id)));
        }
        let (name, listener) = (Rc::clone(&other.name), other.peer_cred);
        let passes_cred = other.passes_cred;
        match self.socket(id)?.state {
            State::Unconnected => {}
            State::Listening => return Err(Errno::EINVAL),
            State::Connected => return Err(Errno::EISCONN),
        }
        let accepted = self.add(kind, 0)?;
        self.join(accepted, id, cred)?;
        let socket = self.socket_mut(accepted)?;
        socket.name = name;
        socket.passes_cred = passes_cred;
        self.join(id, accepted, cred)?;
        self.socket_mut(id)?.peer_cred = listener;
        self.socket_mut(other_id)?.connections.push_back(accepted);
        self.tell(other_id, PollEvents::READABLE);
        Ok(None)
    }

    fn connect_datagram(&mut self, id: ObjectId, other: Option<ObjectId>) -> Result<(), Errno> {
        let mut peer = None;
        if let Some(other_id) = other {
            let other = self.socket(other_id)?;
            if other.peer.is_some() && !other.is_peer(id) {
                return Err(Errno::EPERM);
            }
            let name = Rc::clone(&other.name);
            peer = Some(Peer { id: other_id, name });
        }
        let could_write = self.readiness(id)?.intersects(PollEvents::WRITABLE);
        let old = core::mem::replace(&mut self.socket_mut(id)?.peer, peer);
        if !could_write {
            // It may have waited for room in the queue of the old peer.
            self.tell(id, PollEvents::WRITABLE | PollEvents::WRBAND);
        }
        if let Some(old) = old.filter(|old| Some(old.id) != other) {
            self.forget_datagrams(id, old.id);
        }
        Ok(())
    }

    /// Drops what a datagram socket has received, because it is not connected to `old` any more.
    fn forget_datagrams(&mut self, id: ObjectId, old: ObjectId) {
        let Some(socket) = self.sockets.get_mut(&id) else {
            return;
        };
        let lost = core::mem::take(&mut socket.messages);
        if lost.is_empty() {
            return;
        }
        for message in lost {
            self.drop_message(message);
        }
        self.tell_room(id, true);
        if let Some(other) = self.sockets.get_mut(&old).filter(|other| other.is_peer(id)) {
            other.error = Some(Errno::ECONNRESET);
            self.tell(old, PollEvents::ERR);
        }
    }

    /// Returns `true` if the socket is a stream.
    pub fn is_stream(&self, id: ObjectId) -> bool {
        self.sockets
            .get(&id)
            .is_some_and(|socket| socket.kind == UnixKind::Stream)
    }

    /// Returns `true` if the socket is for datagrams.
    pub fn is_datagram(&self, id: ObjectId) -> Result<bool, Errno> {
        Ok(self.socket(id)?.kind == UnixKind::Datagram)
    }

    /// Fails if [`Self::accept`] can never succeed.
    pub fn check_accept(&self, id: ObjectId) -> Result<(), Errno> {
        let socket = self.socket(id)?;
        if socket.kind == UnixKind::Datagram {
            return Err(Errno::EOPNOTSUPP);
        }
        if socket.state != State::Listening {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Accepts a connection, and returns its socket, of which the caller has an open file.
    /// Returns `None` if the call has to wait for one.
    pub fn accept(&mut self, id: ObjectId, nonblock: bool) -> Result<Option<ObjectId>, Errno> {
        self.check_accept(id)?;
        let socket = self.socket_mut(id)?;
        if let Some(error) = socket.error.take() {
            return Err(error);
        }
        let was_full = socket.is_queue_full();
        let Some(accepted) = socket.connections.pop_front() else {
            if socket.shut_read && !nonblock {
                return Err(Errno::EINVAL);
            }
            return Ok(None);
        };
        self.tell_room(id, was_full);
        self.socket_mut(accepted)?.files = 1;
        Ok(Some(accepted))
    }

    /// Ends the connection in one or both directions. `how` is as in `shutdown`.
    pub fn shutdown(&mut self, id: ObjectId, how: i32) -> Result<(), Errno> {
        let socket = self.socket_mut(id)?;
        let (read, write) = match how {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(Errno::EINVAL),
        };
        socket.shut_read |= read;
        socket.shut_write |= write;
        let peer = socket.peer.as_ref().map(|peer| peer.id);
        let peer = peer.filter(|_| socket.kind != UnixKind::Datagram);
        self.tell(id, PollEvents::ALL_VALID);
        if let Some(other) = peer.and_then(|peer| self.sockets.get_mut(&peer)) {
            other.shut_read |= write;
            other.shut_write |= read;
        }
        if let Some(peer) = peer {
            self.tell(peer, PollEvents::ALL_VALID);
        }
        Ok(())
    }

    // --- Messages ---

    /// Checks what Linux checks before it reads the control messages of a call that sends.
    pub fn start_send(&mut self, id: ObjectId) -> Result<(), Errno> {
        let socket = self.socket_mut(id)?;
        if socket.kind == UnixKind::SeqPacket {
            if let Some(error) = socket.error.take() {
                return Err(error);
            }
            if socket.state != State::Connected {
                return Err(Errno::ENOTCONN);
            }
        }
        Ok(())
    }

    /// Returns the error for a call with `MSG_OOB`. No socket has such data.
    pub fn urgent_data_error(&self, id: ObjectId, is_read: bool) -> Result<Errno, Errno> {
        let socket = self.socket(id)?;
        Ok(match socket.kind {
            UnixKind::Stream if is_read => Errno::EINVAL,
            UnixKind::SeqPacket if socket.state != State::Connected => Errno::ENOTCONN,
            _ => Errno::EOPNOTSUPP,
        })
    }

    /// Checks if the socket can send now. A message that is too long, or that no one may ever
    /// get, fails here, before a program learns if its address exists.
    pub fn check_send(
        &mut self,
        id: ObjectId,
        send: &UnixSend<'_>,
    ) -> Result<Option<UnixWait>, Errno> {
        let is_full = self.queued_cost >= QUEUE_CAPACITY;
        let socket = self.socket_mut(id)?;
        if socket.kind == UnixKind::Stream {
            if send.has_address {
                return Err(match socket.state {
                    State::Connected => Errno::EISCONN,
                    _ => Errno::EOPNOTSUPP,
                });
            }
            if socket.peer.is_none() {
                return Err(Errno::ENOTCONN);
            }
            if socket.shut_write && !send.has_waited {
                return Err(Errno::EPIPE);
            }
            if send.len == 0 {
                return Ok(None);
            }
        }
        if socket.kind != UnixKind::Stream && send.len > socket.send_buffer - 32 {
            return Err(Errno::EMSGSIZE);
        }
        if let Some(error) = socket.error.take() {
            return Err(error);
        }
        if socket.shut_write {
            return Err(Errno::EPIPE);
        }
        let is_full = is_full || !socket.can_send();
        Ok(is_full.then_some(UnixWait::Output))
    }

    /// Sends what `send` has not sent yet. `read` copies a part of the message, from the position
    /// it gets. Returns what the rest has to wait for.
    pub fn send(
        &mut self,
        id: ObjectId,
        send: &mut UnixSend<'_>,
        read: &mut ReadPart<'_>,
    ) -> Result<Option<UnixWait>, Errno> {
        loop {
            if let Some(wait) = self.check_send(id, send)? {
                return Ok(Some(wait));
            }
            let socket = self.socket(id)?;
            let is_stream = socket.kind == UnixKind::Stream;
            let mut len = send.len - send.done;
            if is_stream {
                if len == 0 {
                    return Ok(None);
                }
                len = len
                    .min(socket.send_buffer / 2 - 64)
                    .min(STREAM_MESSAGE_SIZE);
            }
            self.heap
                .check_for_paging(0, len)
                .map_err(|_| Errno::ENOBUFS)?;
            let done = send.done;
            // Memory that can't be read is an error even if nobody can get the message.
            let data = Payload::new(len, &mut |at, piece| read(done + at, piece))?;
            let to = if is_stream {
                self.socket(id)?.peer.as_ref().ok_or(Errno::ENOTCONN)?.id
            } else {
                match self.find_receiver(id, send.target)? {
                    Ok(to) => to,
                    Err(wait) => return Ok(Some(wait)),
                }
            };
            self.queue_message(id, to, data, send)?;
            send.done += len;
            if !is_stream {
                return Ok(None);
            }
        }
    }

    /// Finds the socket that gets a datagram of `id`, or what to wait for before it can.
    fn find_receiver(
        &mut self,
        id: ObjectId,
        target: Option<&UnixTarget>,
    ) -> Result<Result<ObjectId, UnixWait>, Errno> {
        let socket = self.socket(id)?;
        let to = match target {
            Some(target) if socket.kind == UnixKind::Datagram => self.find(target, socket.kind)?,
            _ => socket.peer.as_ref().ok_or(Errno::ENOTCONN)?.id,
        };
        let Some(other) = self.sockets.get(&to) else {
            // The peer is closed.
            self.socket_mut(id)?.peer = None;
            self.forget_datagrams(id, to);
            return Err(Errno::ECONNREFUSED);
        };
        if other.peer.is_some() && !other.is_peer(id) {
            return Err(Errno::EPERM);
        }
        if other.shut_read {
            return Err(Errno::EPIPE);
        }
        if to != id && !other.is_peer(id) && other.is_queue_full() {
            return Ok(Err(UnixWait::Queue(to)));
        }
        Ok(Ok(to))
    }

    fn queue_message(
        &mut self,
        id: ObjectId,
        to: ObjectId,
        data: Payload,
        send: &mut UnixSend<'_>,
    ) -> Result<(), Errno> {
        let asks_for_cred = self.socket(id)?.passes_cred || self.socket(to)?.passes_cred;
        let cred = send.cred.or(asks_for_cred.then_some(send.caller));
        let cost = MESSAGE_COST + data.len.max(192);
        let sender_name = Rc::clone(&self.socket(id)?.name);
        let other = self.socket_mut(to)?;
        other.messages.try_reserve(1).map_err(|_| Errno::ENOBUFS)?;
        let files = core::mem::take(send.files);
        self.queued_files += files.len();
        let message = Message {
            data,
            read: 0,
            cred,
            files,
            sender: id,
            sender_name,
            cost,
        };
        self.socket_mut(to)?.messages.push_back(message);
        self.socket_mut(id)?.sent_cost += cost;
        self.queued_cost += cost;
        self.tell(to, PollEvents::READABLE);
        Ok(())
    }

    /// Receives into `got`, which has what the call got before it had to wait. `write` stores a
    /// part of a message at the position it gets. Returns `true` if the call has to wait.
    pub fn receive(
        &mut self,
        id: ObjectId,
        how: &UnixReceive,
        got: &mut UnixReceived,
        write: &mut WritePart<'_>,
    ) -> Result<bool, Errno> {
        let socket = self.socket(id)?;
        if socket.kind == UnixKind::Stream {
            if socket.state != State::Connected {
                return Err(Errno::EINVAL);
            }
            return self.receive_stream(id, how, got, write);
        }
        if socket.kind == UnixKind::SeqPacket && socket.state != State::Connected {
            return Err(Errno::ENOTCONN);
        }
        self.receive_datagram(id, how, got, write)
    }

    fn receive_stream(
        &mut self,
        id: ObjectId,
        how: &UnixReceive,
        got: &mut UnixReceived,
        write: &mut WritePart<'_>,
    ) -> Result<bool, Errno> {
        // The number of messages that a call with `peek` leaves behind.
        let mut peeked = 0;
        loop {
            let socket = self.socket_mut(id)?;
            let Some(message) = socket.messages.get_mut(peeked) else {
                if peeked > 0 {
                    return Ok(false);
                }
                let least = if how.wait_all {
                    how.size
                } else {
                    how.size.min(socket.receive_low)
                };
                if got.done >= least.max(1) {
                    return Ok(false);
                }
                return match socket.error.take() {
                    Some(error) => Err(error),
                    None if !socket.shut_read => Ok(true),
                    None => {
                        if socket.passes_cred {
                            // Linux says this about the end of the stream.
                            let (pid, uid, gid) = (0, 0, 0);
                            got.cred.get_or_insert(UnixCred { pid, uid, gid });
                        }
                        Ok(false)
                    }
                };
            };
            if socket.passes_cred {
                // It doesn't mix the messages of different senders.
                let cred = message.cred.unwrap_or(UnixCred::UNKNOWN);
                if *got.cred.get_or_insert(cred) != cred {
                    return Ok(false);
                }
            }
            if got.address.is_none() {
                got.address = Some(sender_address(&message.sender_name));
            }
            let len = message.unread().min(how.size - got.done);
            let start = got.done;
            let data = &message.data;
            data.copy(message.read, len, &mut |at, part| write(start + at, part))?;
            got.done += len;
            if how.peek {
                got.files.clone_from(&message.files);
                if !got.files.is_empty() {
                    return Ok(false);
                }
                peeked += 1;
                continue;
            }
            message.read += len;
            got.files = core::mem::take(&mut message.files);
            let is_read = message.unread() == 0;
            self.queued_files -= got.files.len();
            if is_read {
                self.remove_first(id);
            }
            if !is_read || !got.files.is_empty() || got.done == how.size {
                return Ok(false);
            }
        }
    }

    fn receive_datagram(
        &mut self,
        id: ObjectId,
        how: &UnixReceive,
        got: &mut UnixReceived,
        write: &mut WritePart<'_>,
    ) -> Result<bool, Errno> {
        let socket = self.socket_mut(id)?;
        if let Some(error) = socket.error.take() {
            return Err(error);
        }
        let was_full = socket.is_queue_full();
        let Some(message) = socket.messages.front_mut() else {
            let is_end = socket.kind == UnixKind::SeqPacket || !how.nonblock;
            return Ok(!(socket.shut_read && is_end));
        };
        let len = message.data.len.min(how.size);
        if let Err(err) = message.data.copy(0, len, write) {
            if !how.peek {
                // The message is lost.
                self.remove_first(id);
                self.tell_room(id, was_full);
            }
            return Err(err);
        }
        got.done = len;
        got.is_truncated = len < message.data.len;
        got.full_len = how.full_len.then_some(message.data.len);
        got.address = Some(sender_address(&message.sender_name));
        if socket.passes_cred {
            got.cred = Some(message.cred.unwrap_or(UnixCred::UNKNOWN));
        }
        if how.peek {
            got.files.clone_from(&message.files);
            return Ok(false);
        }
        got.files = core::mem::take(&mut message.files);
        self.queued_files -= got.files.len();
        self.remove_first(id);
        self.tell_room(id, was_full);
        Ok(false)
    }

    /// Removes the first message of a socket, which has been read.
    fn remove_first(&mut self, id: ObjectId) {
        let Some(socket) = self.sockets.get_mut(&id) else {
            return;
        };
        let message = socket.messages.pop_front();
        if socket.messages.is_empty() && socket.messages.capacity() > 16 {
            socket.messages = VecDeque::new();
        }
        if let Some(message) = message {
            self.drop_message(message);
        }
    }

    /// Returns the number of bytes that can be read: `FIONREAD`.
    pub fn unread_len(&self, id: ObjectId) -> Result<usize, Errno> {
        let socket = self.socket(id)?;
        let mut unread = socket.messages.iter().map(Message::unread);
        match (socket.state, socket.kind) {
            (State::Listening, _) => Err(Errno::EINVAL),
            (_, UnixKind::Datagram) => Ok(unread.next().unwrap_or(0)),
            _ => Ok(unread.sum()),
        }
    }

    /// Returns how much of the send buffer is in use: `SIOCOUTQ`.
    pub fn unreceived_len(&self, id: ObjectId) -> Result<usize, Errno> {
        Ok(self.socket(id)?.sent_cost)
    }

    // --- Options ---

    /// Returns how long the socket waits to receive, or to send. `None` is as long as it takes.
    pub fn timeout_ns(&self, id: ObjectId, is_send: bool) -> Result<Option<u64>, Errno> {
        let socket = self.socket(id)?;
        Ok(if is_send {
            socket.send_timeout_ns
        } else {
            socket.receive_timeout_ns
        })
    }

    /// Returns the value of an option of the level `SOL_SOCKET`.
    pub fn option(&mut self, id: ObjectId, option: i32) -> Result<Vec<u8>, Errno> {
        let socket = self.socket_mut(id)?;
        let value = match option {
            SO_TYPE => socket.kind.to_linux(),
            SO_DOMAIN => AF_UNIX,
            SO_PROTOCOL => 0,
            SO_ERROR => socket.error.take().map_or(0, |error| error as i32),
            SO_ACCEPTCONN => i32::from(socket.state == State::Listening),
            SO_SNDBUF => socket.send_buffer as i32,
            SO_RCVBUF => socket.receive_buffer as i32,
            SO_RCVLOWAT => i32::try_from(socket.receive_low).unwrap_or(i32::MAX),
            SO_SNDLOWAT => 1,
            SO_PASSCRED => i32::from(socket.passes_cred),
            SO_REUSEPORT => 0,
            SO_LINGER => return Ok(socket.linger.to_vec()),
            SO_RCVTIMEO | SO_RCVTIMEO_NEW => return Ok(timeval(socket.receive_timeout_ns)),
            SO_SNDTIMEO | SO_SNDTIMEO_NEW => return Ok(timeval(socket.send_timeout_ns)),
            SO_PEERCRED => {
                let nobody = UnixCred {
                    pid: 0,
                    uid: u32::MAX,
                    gid: u32::MAX,
                };
                return Ok(socket.peer_cred.unwrap_or(nobody).to_bytes().to_vec());
            }
            _ if PLAIN_OPTIONS.contains(&option) => {
                let mut set = socket.plain_options.iter();
                set.find(|(other, _)| *other == option)
                    .map_or(0, |&(_, value)| value)
            }
            _ => return Err(Errno::ENOPROTOOPT),
        };
        Ok(value.to_le_bytes().to_vec())
    }

    /// Changes an option of the level `SOL_SOCKET`.
    pub fn set_option(&mut self, id: ObjectId, option: i32, raw: &[u8]) -> Result<(), Errno> {
        let &first = raw.first_chunk::<4>().ok_or(Errno::EINVAL)?;
        let value = i32::from_le_bytes(first);
        let socket = self.socket_mut(id)?;
        // Linux doubles the size, because its own data counts too.
        let buffer = (value as u32 as usize).min(DEFAULT_BUFFER) * 2;
        match option {
            SO_SNDBUF | SO_SNDBUFFORCE => {
                socket.send_buffer = buffer.clamp(4608, DEFAULT_BUFFER);
                self.tell(id, PollEvents::WRITABLE | PollEvents::WRBAND);
            }
            SO_RCVBUF | SO_RCVBUFFORCE => socket.receive_buffer = buffer.max(2304),
            SO_RCVLOWAT => {
                let least = usize::try_from(value).unwrap_or(i32::MAX as usize);
                socket.receive_low = least.max(1);
            }
            SO_PASSCRED => socket.passes_cred = value != 0,
            SO_REUSEPORT if value != 0 => return Err(Errno::EOPNOTSUPP),
            SO_REUSEPORT => {}
            SO_LINGER => socket.linger = *raw.first_chunk().ok_or(Errno::EINVAL)?,
            SO_RCVTIMEO | SO_RCVTIMEO_NEW => socket.receive_timeout_ns = parse_timeval(raw)?,
            SO_SNDTIMEO | SO_SNDTIMEO_NEW => socket.send_timeout_ns = parse_timeval(raw)?,
            _ if PLAIN_OPTIONS.contains(&option) => {
                let is_number = option == SO_PRIORITY;
                let value = if is_number {
                    value
                } else {
                    (value != 0).into()
                };
                socket.plain_options.retain(|(other, _)| *other != option);
                socket.plain_options.push((option, value));
            }
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }

    // --- Waiting ---

    /// Returns what `poll` reports for the socket.
    pub fn readiness(&self, id: ObjectId) -> Result<PollEvents, Errno> {
        let socket = self.socket(id)?;
        let mut events = PollEvents::EMPTY;
        if socket.error.is_some() {
            events |= PollEvents::ERR;
        }
        if socket.shut_read {
            events |= PollEvents::RDHUP | PollEvents::READABLE;
        }
        let is_datagram = socket.kind == UnixKind::Datagram;
        let is_unconnected = !is_datagram && socket.state == State::Unconnected;
        if socket.shut_read && socket.shut_write || is_unconnected {
            events |= PollEvents::HUP;
        }
        if !socket.messages.is_empty() || !socket.connections.is_empty() {
            events |= PollEvents::READABLE;
        }
        let is_queue_of_peer_full = || {
            let peer = socket.peer.as_ref().filter(|_| is_datagram);
            let other = peer.and_then(|peer| self.sockets.get(&peer.id));
            other.is_some_and(|other| !other.is_peer(id) && other.is_queue_full())
        };
        if socket.state != State::Listening
            && socket.sent_cost * 4 <= socket.send_buffer
            && self.queued_cost < QUEUE_CAPACITY
            && !is_queue_of_peer_full()
        {
            events |= PollEvents::WRITABLE | PollEvents::WRBAND;
        }
        Ok(events)
    }

    /// Returns the queue of tasks that wait for the socket.
    pub fn wait_queue_mut(&mut self, id: ObjectId) -> Result<&mut WaitQueue, Errno> {
        Ok(&mut self.socket_mut(id)?.queue)
    }

    /// Makes the task `tid` wait for `wait`, in a call on the socket `id`.
    pub fn add_waiter(&mut self, id: ObjectId, wait: UnixWait, tid: TaskId) -> Result<(), Errno> {
        let (queue, events) = match wait {
            UnixWait::Input => (self.wait_queue_mut(id)?, PollEvents::READABLE),
            UnixWait::Output => (&mut self.socket_mut(id)?.send_queue, PollEvents::EMPTY),
            UnixWait::Queue(other) => (&mut self.socket_mut(other)?.room_queue, PollEvents::EMPTY),
        };
        queue.add_waiter(tid, events);
        Ok(())
    }

    fn queues_mut(&mut self) -> impl Iterator<Item = &mut WaitQueue> {
        let sockets = self.sockets.values_mut();
        sockets.flat_map(|socket| {
            [
                &mut socket.queue,
                &mut socket.send_queue,
                &mut socket.room_queue,
            ]
        })
    }

    /// Makes the task `tid` stop waiting for any socket.
    pub fn remove_waiter(&mut self, tid: TaskId) {
        for queue in self.queues_mut() {
            queue.remove_waiter(tid);
        }
    }

    /// Makes an `epoll` set stop hearing about the queue `queue_id`.
    pub fn detach_watcher_by_queue(
        &mut self,
        queue_id: WaitQueueId,
        watcher_id: WatcherId,
    ) -> bool {
        let queue = self.queues_mut().find(|queue| queue.id() == queue_id);
        queue.is_some_and(|queue| queue.detach_watcher(watcher_id))
    }

    /// Returns `true` if there is nothing for [`Self::wake`] and [`Self::take_dropped_files`] to
    /// do.
    pub fn is_settled(&self) -> bool {
        self.changed.is_empty()
            && self.closed_queues.is_empty()
            && self.dropped_files.is_empty()
            && self.held_files.iter().all(has_call)
    }

    /// Wakes the tasks that can go on after the last calls.
    pub fn wake<H: ReadinessHook + ?Sized>(&mut self, sched: &mut Scheduler, hook: &mut H) {
        for mut queue in core::mem::take(&mut self.closed_queues) {
            queue.notify(sched, PollEvents::ALL_VALID);
        }
        let is_full = self.queued_cost >= QUEUE_CAPACITY;
        for id in core::mem::take(&mut self.changed) {
            let ready = self.readiness(id).unwrap_or(PollEvents::EMPTY);
            let Ok(socket) = self.socket_mut(id) else {
                continue;
            };
            if core::mem::take(&mut socket.has_new_room) {
                socket.room_queue.notify(sched, PollEvents::WRITABLE);
            }
            let news = core::mem::take(&mut socket.news);
            if news == PollEvents::ALL_VALID {
                socket.queue.notify(sched, news);
                socket.send_queue.notify(sched, news);
            } else {
                // A waiting sender gets the error.
                let is_failed = news.contains(PollEvents::ERR);
                let has_room = !is_full && socket.can_send();
                if is_failed || news.contains(PollEvents::WRITABLE) && has_room {
                    socket.send_queue.notify(sched, news);
                }
            }
            if news.intersects(ready) {
                socket.queue.notify_with_hook(sched, news & ready, hook);
            }
        }
    }
}

/// Returns `true` if the call that sends `files` goes on. The table has one reference itself.
fn has_call(files: &HeldFiles) -> bool {
    Rc::strong_count(files) > 1
}

/// Adds `ids` to `reached`, and everything that `next` leads to from there.
fn reach<I: Iterator<Item = ObjectId>>(
    reached: &mut BTreeSet<ObjectId>,
    mut ids: Vec<ObjectId>,
    next: impl Fn(ObjectId) -> I,
) {
    while let Some(id) = ids.pop() {
        if reached.insert(id) {
            ids.extend(next(id));
        }
    }
}

/// Returns a timeout as `struct timeval`. 0 stands for none.
fn timeval(timeout_ns: Option<u64>) -> Vec<u8> {
    let ns = timeout_ns.unwrap_or(0);
    let parts = [ns / NSEC_PER_SEC, ns % NSEC_PER_SEC / 1000];
    parts.map(u64::to_le_bytes).concat()
}

fn parse_timeval(raw: &[u8]) -> Result<Option<u64>, Errno> {
    let &raw = raw.first_chunk::<16>().ok_or(Errno::EINVAL)?;
    let (sec, usec) = (raw.first_chunk::<8>(), raw.last_chunk::<8>());
    let [sec, usec] = [sec, usec].map(|part| i64::from_le_bytes(*part.unwrap_or(&[0; 8])));
    if !(0..1_000_000).contains(&usec) {
        return Err(Errno::EDOM);
    }
    if sec == 0 && usec == 0 {
        return Ok(None);
    }
    // A negative time is over at once.
    let sec = u64::try_from(sec).ok();
    let ns = sec.map(|sec| {
        sec.saturating_mul(NSEC_PER_SEC)
            .saturating_add(usec as u64 * 1000)
    });
    Ok(Some(ns.unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd_table::OpenFlags;

    #[test]
    fn a_socket_that_only_its_own_message_has_is_closed() {
        let mut table = UnixTable::new();
        let caller = UnixCred::UNKNOWN;
        let [a, b] = table.create_pair(UnixKind::Stream, caller).unwrap();
        // A call waits to send `b` to itself, and the program closes `b`.
        table.retain(b).unwrap();
        let file = OpenFileDesc::new(OfdKind::Unix(b), OpenFlags::RDWR);
        let held = table.hold_files(vec![file]);
        table.release(b);
        assert!(table.take_dropped_files().is_empty());
        let mut send = UnixSend {
            len: 1,
            has_address: false,
            target: None,
            caller,
            cred: None,
            files: &mut held.to_vec(),
            done: 0,
            has_waited: true,
        };
        let sent = table.send(a, &mut send, &mut |_, _| Ok(()));
        assert_eq!(sent, Ok(None));
        table.hand_over_files(&held, true);
        let dropped = table.take_dropped_files();
        assert_eq!(dropped.len(), 1);
        table.release(b);
        assert_eq!(table.option(a, SO_ERROR), Ok(0i32.to_le_bytes().to_vec()));
        assert!(table.readiness(a).unwrap().contains(PollEvents::HUP));
    }
}
