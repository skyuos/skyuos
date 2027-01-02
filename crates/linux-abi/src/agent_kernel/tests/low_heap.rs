//! Tests of what the kernel does when its heap is nearly full.

use core::cell::Cell;
use core::convert::Infallible;

use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, NetTokenTransport, RxFillStatus,
    SocketStack, TransportError, TransportSlotCounts,
};
use virtio_guest::net::VirtioNetHdr;

use super::*;
use crate::epoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL};
use crate::fd_table::{F_DUPFD, F_GETFD};
use crate::heap::{HEAP_RESERVE, MIN_HEAP_BLOCK, PAGING_RESERVE};
use crate::inotify::IN_Q_OVERFLOW;
use crate::pty::{TIOCGPTN, TIOCGPTPEER, TIOCSPTLCK};

/// The heap that the kernels in these tests think they have.
#[derive(Clone, Copy)]
enum TestHeap {
    /// Blocks of up to this size, and this many bytes in all of them.
    Free(usize, usize),
    /// Has room for so many more checks, and then no longer.
    ChecksLeft(usize),
}

std::thread_local! {
    static HEAP: Cell<TestHeap> = const { Cell::new(TestHeap::Free(usize::MAX, usize::MAX)) };
}

pub(super) const TEST_HEAP: HeapRoom = HeapRoom::new(|block, total| match HEAP.get() {
    TestHeap::Free(largest, free) => block <= largest && total <= free,
    TestHeap::ChecksLeft(0) => false,
    TestHeap::ChecksLeft(left) => {
        HEAP.set(TestHeap::ChecksLeft(left - 1));
        true
    }
});

/// Calls `run` while the heap is like `heap`.
fn with_heap<T>(heap: TestHeap, run: impl FnOnce() -> T) -> T {
    let before = HEAP.replace(heap);
    let result = run();
    HEAP.set(before);
    result
}

/// Less than a call needs that may keep memory, but enough for page faults.
const LOW: TestHeap = TestHeap::Free(usize::MAX, HEAP_RESERVE);

const SCRATCH: u64 = TEST_SCRATCH_VA;
const RDWR: u64 = O_RDWR as u64;
const SIGRTMIN: u64 = 34;
const LOCK_EX: u64 = 2;
const LOCK_UN: u64 = 8;
const F_SETLK: u64 = 6;
const MAP_ANON: u64 = 0x22;
const CLOSE_RANGE: u64 = 436;
const EPOLL_PWAIT2: u64 = 441;

fn err<T>(errno: Errno) -> Result<T, i64> {
    Err(errno as i64)
}

/// Stores the two halves of a word.
fn two(low: u32, high: u32) -> [u8; 8] {
    (u64::from(low) | u64::from(high) << 32).to_le_bytes()
}

#[test]
fn calls_that_keep_memory_fail_without_reserve() {
    let mut p = Stepped::boot(&[("/data", b"data"), ("/other", b"other")]);
    let fd = p.open("/data", 0);
    let out = SCRATCH + 2048;
    assert_eq!(p.call(SYS_PIPE2, &[out, 0]), Ok(0));
    let pipe = p.load(out, 8).unwrap();
    let [read_end, write_end] =
        [0, 4].map(|i| u64::from(u32::from_le_bytes(pipe[i..i + 4].try_into().unwrap())));
    let epoll = p.call(SYS_EPOLL_CREATE1, &[0]).unwrap();
    let inotify = p.call(SYS_INOTIFY_INIT1, &[0]).unwrap();
    let path = p.path(0, "/dev/ptmx");
    let terminal = p.call(SYS_OPEN, &[path, RDWR, 0]).unwrap();
    p.store(out, &[0; 4]).unwrap();
    let unlock = [terminal, TIOCSPTLCK.into(), out];
    assert_eq!(p.call(SYS_IOCTL, &unlock), Ok(0));
    let (stream, _) = loopback_pair(&mut p, SOCK_STREAM as u64);
    let (datagram, _) = loopback_pair(&mut p, SOCK_DGRAM as u64);
    let child = p.fork();
    let pid = u64::from(child.tid.get());

    let data = p.path(0, "/data");
    let new = p.path(1, "/new");
    // Also an `iovec` with the same address twice, an `epoll_event`, and a lock of the file.
    let iov = SCRATCH + 1024;
    p.store(iov, &[data, 3, data, 2].map(u64::to_le_bytes).concat())
        .unwrap();
    let event = SCRATCH + 1100;
    p.store(event, &[1; 12]).unwrap();
    let lock = SCRATCH + 1200;
    p.store(lock, &[0; 32]).unwrap();

    let enomem = Errno::ENOMEM;
    let full: &[(u64, &[u64], Errno)] = &[
        (SYS_OPEN, &[data, RDWR, 0], enomem),
        (SYS_OPENAT, &[AT_FDCWD as u64, new, 0o102, 0o600], enomem),
        (SYS_CREAT, &[new, 0o600], enomem),
        (SYS_MKDIR, &[new, 0o700], enomem),
        (SYS_RENAME, &[data, new], enomem),
        (SYS_LINK, &[data, new], enomem),
        (SYS_SYMLINK, &[data, new], enomem),
        (SYS_UNLINK, &[data], enomem),
        (SYS_CHMOD, &[data, 0o600], enomem),
        (SYS_TRUNCATE, &[data, 1], enomem),
        (SYS_DUP, &[fd], enomem),
        (SYS_DUP2, &[fd, 50], enomem),
        (SYS_FCNTL, &[fd, F_DUPFD as u64, 0], enomem),
        (SYS_PIPE2, &[out, 0], enomem),
        (SYS_SOCKET, &[2, 1, 0], enomem),
        (SYS_SOCKETPAIR, &[1, 1, 0, out], enomem),
        (SYS_EVENTFD2, &[0, 0], enomem),
        (SYS_EPOLL_CREATE1, &[0], enomem),
        (
            SYS_EPOLL_CTL,
            &[epoll, EPOLL_CTL_ADD as u64, read_end, event],
            enomem,
        ),
        (SYS_INOTIFY_INIT1, &[0], enomem),
        (SYS_INOTIFY_ADD_WATCH, &[inotify, data, 2], enomem),
        (SYS_TIMER_CREATE, &[1, 0, out], enomem),
        (SYS_IOCTL, &[terminal, TIOCGPTPEER.into(), RDWR], enomem),
        (SYS_WRITE, &[fd, data, 3], enomem),
        (SYS_WRITE, &[stream, data, 3], enomem),
        (SYS_WRITEV, &[stream, iov, 2], enomem),
        (SYS_SENDTO, &[datagram, data, 3, 0, 0], enomem),
        (SYS_SENDMSG, &[datagram, out, 0], enomem),
        (SYS_SENDMMSG, &[datagram, out, 1, 0], enomem),
        (SYS_PWRITE64, &[fd, data, 3, 0], enomem),
        (SYS_WRITEV, &[fd, iov, 2], enomem),
        (SYS_FORK, &[], enomem),
        (SYS_MMAP, &[0, PAGE_SIZE, 3, MAP_ANON, u64::MAX], enomem),
        (SYS_MPROTECT, &[SCRATCH, PAGE_SIZE, 1], enomem),
        (SYS_EXECVE, &[data, 0, 0], enomem),
        (SYS_FLOCK, &[fd, LOCK_EX], Errno::ENOLCK),
        (SYS_FCNTL, &[fd, F_SETLK, lock], Errno::ENOLCK),
        (SYS_KILL, &[pid, SIGRTMIN], Errno::EAGAIN),
        (SYS_TKILL, &[pid, SIGRTMIN], Errno::EAGAIN),
        (SYS_TGKILL, &[pid, pid, SIGRTMIN], Errno::EAGAIN),
        // A program has to learn that these don't exist, or it won't use others instead.
        (CLOSE_RANGE, &[3, 5, 0], Errno::ENOSYS),
        (EPOLL_PWAIT2, &[epoll, out, 1, 0, 0], Errno::ENOSYS),
        (999, &[], Errno::ENOSYS),
        (u64::MAX, &[], Errno::ENOSYS),
    ];
    for &(nr, args, errno) in full {
        assert_eq!(
            with_heap(LOW, || p.call(nr, args)),
            err(errno),
            "call {nr} {args:x?}"
        );
    }

    // What the calls above would have changed is as before.
    assert_eq!(p.contents("/data"), b"data");
    assert!(p.kernel.fs.lookup_path(b"/new").is_err());

    // These only read, wait for, or free something.
    let works: &[(u64, &[u64], u64)] = &[
        (SYS_PREAD64, &[fd, out, 4, 0], 4),
        (SYS_LSEEK, &[fd, 1, 0], 1),
        (SYS_READ, &[fd, out, 9], 3),
        (SYS_FSTAT, &[fd, out], 0),
        (SYS_STAT, &[data, out], 0),
        (SYS_FCNTL, &[fd, F_GETFD as u64, 0], 0),
        (SYS_FLOCK, &[fd, LOCK_UN], 0),
        (SYS_WRITE, &[write_end, data, 4], 4),
        (SYS_WRITEV, &[write_end, iov, 2], 5),
        (SYS_READV, &[read_end, iov, 2], 5),
        (SYS_READ, &[read_end, out, 9], 4),
        (SYS_WRITE, &[1, data, 4], 4),
        (
            SYS_EPOLL_CTL,
            &[epoll, EPOLL_CTL_DEL as u64, read_end, event],
            0,
        ),
        (SYS_IOCTL, &[terminal, TIOCGPTN.into(), out], 0),
        (SYS_KILL, &[pid, SIGUSR1 as u64], 0),
        (SYS_KILL, &[pid, 0], 0),
        (SYS_FSYNC, &[fd], 0),
        (SYS_CLOSE, &[fd], 0),
        (SYS_CLOSE, &[write_end], 0),
    ];
    for &(nr, args, expected) in works {
        let result = with_heap(LOW, || p.call(nr, args));
        if nr == SYS_EPOLL_CTL {
            assert_eq!(result, err(Errno::ENOENT), "it was not added");
        } else {
            assert_eq!(result, Ok(expected), "call {nr} {args:x?}");
        }
        // `readv` has overwritten the path.
        p.path(0, "/data");
    }

    // With more room, they all work again.
    for &(nr, args, _) in full.iter().filter(|(nr, ..)| *nr == SYS_OPEN) {
        assert!(p.call(nr, args).is_ok());
    }
    assert_eq!(p.call(SYS_KILL, &[pid, SIGRTMIN]), Ok(0));
}

/// `brk` has no errors. It returns the old end, like Linux.
#[test]
fn brk_keeps_the_old_end_without_memory() {
    let mut p = Stepped::boot(&[]);
    let old = p.call(SYS_BRK, &[0]).unwrap();
    let new = old + 64 * PAGE_SIZE;
    for left in 0.. {
        let heap = TestHeap::ChecksLeft(left);
        let end = with_heap(heap, || p.call(SYS_BRK, &[new]));
        if end == Ok(new) {
            assert!(left > 0);
            break;
        }
        assert_eq!(end, Ok(old));
        assert_eq!(with_heap(heap, || p.call(SYS_BRK, &[0])), Ok(old));
    }
    // Shrinking needs nothing.
    let none = TestHeap::Free(0, 0);
    assert_eq!(with_heap(none, || p.call(SYS_BRK, &[old])), Ok(old));
}

/// Without room, SnapFS commits first, and the memory of processes that have ended is released.
#[test]
fn a_call_releases_heap_before_it_fails() {
    let mut p = Stepped::boot(&[("/data", b"data")]);
    let fd = p.open("/data", 0);
    // From here on, SnapFS also keeps what is written for the next `fsync`.
    p.kernel.fs.rotate_log_key([3; 32], 1).unwrap();
    let bytes = vec![7; PAGE_SIZE as usize];
    p.store(SCRATCH, &bytes).unwrap();
    for i in 0..8 {
        let at = i * PAGE_SIZE;
        assert_eq!(
            p.call(SYS_PWRITE64, &[fd, SCRATCH, PAGE_SIZE, at]),
            Ok(PAGE_SIZE)
        );
    }
    let held = p.kernel.fs.releasable_heap();
    assert!(held > 32 * 1024, "{held}");

    // The check before the release is the only one that fails.
    let (_, commit) = p.kernel.fs.commit_heap();
    let free = HEAP_RESERVE + commit - 1;
    let dup = with_heap(TestHeap::Free(usize::MAX, free), || p.call(SYS_DUP, &[fd]));
    assert!(dup.is_ok(), "{dup:?}");
    assert!(p.kernel.fs.releasable_heap() < held);
    // Nothing is left to release.
    assert_eq!(
        with_heap(LOW, || p.call(SYS_DUP, &[fd])),
        err(Errno::ENOMEM)
    );
}

/// A large block that is free does not help if the largest one is too small for what the kernel
/// needs, and the other way round.
#[test]
fn small_pieces_do_not_count_as_room() {
    let mut p = Stepped::boot(&[]);
    for (block, total, works) in [
        (usize::MAX, usize::MAX, true),
        (MIN_HEAP_BLOCK - 1, usize::MAX, false),
        (usize::MAX, MIN_HEAP_BLOCK, false),
    ] {
        let fd = with_heap(TestHeap::Free(block, total), || p.call(SYS_DUP, &[0]));
        assert_eq!(fd.is_ok(), works, "{block} {total}");
    }
}

/// Everything about the current process that a failed call must not change.
fn state(p: &mut Stepped) -> (String, usize, usize) {
    let process = p.kernel.procs.process(p.task.tid).unwrap();
    let as_id = process.addr_space;
    (
        format!("{:?}", p.kernel.procs.addr_space(as_id).unwrap().1),
        p.kernel.frame_alloc.free_pages(),
        p.kernel.procs.task_count(),
    )
}

/// Makes the call with a heap that gets full at each of the checks in turn, until the call works.
/// Returns how often it failed.
fn fail_at_each_check(p: &mut Stepped, nr: u64, args: &[u64]) -> usize {
    let before = state(p);
    for left in 0.. {
        match with_heap(TestHeap::ChecksLeft(left), || p.call(nr, args)) {
            Ok(_) => return left,
            Err(errno) => assert_eq!(errno, Errno::ENOMEM as i64, "call {nr} {args:x?}"),
        }
        assert!(state(p) == before, "call {nr} with {left} checks");
    }
    unreachable!()
}

#[test]
fn memory_calls_change_nothing_when_they_fail() {
    let data = vec![5; 8 * PAGE_SIZE as usize];
    let mut p = Stepped::boot(&[("/data", &data)]);
    let fd = p.open("/data", 0);
    let map = 0x6000_0000;
    let fixed = MAP_PRIVATE_ANON_FIXED;
    let len = 16 * PAGE_SIZE;
    let mut failures = Vec::new();
    let mut call = |p: &mut Stepped, nr, args: &[u64]| {
        failures.push((nr, fail_at_each_check(p, nr, args)));
    };
    call(&mut p, SYS_MMAP, &[map, len, 3, fixed, u64::MAX]);
    for page in 0..16 {
        p.store(map + page * PAGE_SIZE, &[page as u8 + 1]).unwrap();
    }
    // In the middle, at the start, at the end, and across two mappings with different access.
    call(&mut p, SYS_MPROTECT, &[map + 4 * PAGE_SIZE, PAGE_SIZE, 1]);
    call(&mut p, SYS_MPROTECT, &[map, PAGE_SIZE, 1]);
    call(&mut p, SYS_MPROTECT, &[map + 15 * PAGE_SIZE, PAGE_SIZE, 1]);
    let across = [map + 3 * PAGE_SIZE, 4 * PAGE_SIZE, 7];
    call(&mut p, SYS_MPROTECT, &across);
    // Maps a file over some of it, private and shared.
    let over = map + 8 * PAGE_SIZE;
    call(&mut p, SYS_MMAP, &[over, 2 * PAGE_SIZE, 3, 0x12, fd]);
    let shared = map + 32 * PAGE_SIZE;
    call(&mut p, SYS_MMAP, &[shared, 4 * PAGE_SIZE, 3, 0x11, fd]);
    p.store(over, &[9]).unwrap();
    p.store(shared, &[9]).unwrap();
    // A hole in the middle, which splits a mapping.
    call(&mut p, SYS_MUNMAP, &[map + 11 * PAGE_SIZE, PAGE_SIZE]);
    call(&mut p, SYS_FORK, &[]);
    let needs_checks = failures.iter().all(|&(_, count)| count > 0);
    assert!(needs_checks, "{failures:?}");

    // The contents are still right.
    for page in [0, 3, 4, 7, 10, 12, 15] {
        let found = p.load(map + page * PAGE_SIZE, 1);
        assert_eq!(found, Ok(vec![page as u8 + 1]), "page {page}");
    }
    assert_eq!(p.load(over, 1), Ok(vec![9]));
    assert_eq!(p.load(map + 11 * PAGE_SIZE, 1), Err(Errno::EFAULT));

    // To unmap whole mappings needs no room, whatever they are.
    let none = TestHeap::Free(0, 0);
    let all = [map, 64 * PAGE_SIZE];
    assert_eq!(with_heap(none, || p.call(SYS_MUNMAP, &all)), Ok(0));
    assert_eq!(p.load(map, 1), Err(Errno::EFAULT));
}

#[test]
fn execve_leaves_the_program_alone_when_it_fails() {
    // Segments with a lot of zeros after them, as in #245.
    let big = make_static_elf64(b"\x0f\x05\xc3", b"x", 512 * PAGE_SIZE as usize);
    let mut p = Stepped::boot(&[("/big", &big)]);
    let path = p.path(0, "/big");
    let arg = p.path(1, "an argument");
    let argv = SCRATCH + 1024;
    p.store(argv, &[path, arg, 0].map(u64::to_le_bytes).concat())
        .unwrap();
    let failures = fail_at_each_check(&mut p, SYS_EXECVE, &[path, argv, 0]);
    assert!(failures > 3, "{failures}");
    assert_eq!(p.argv(), ["/big", "an argument"]);
}

#[test]
fn page_faults_may_use_more_than_calls() {
    let mut p = Stepped::boot(&[("/data", &[5; 3 * PAGE_SIZE as usize])]);
    let fd = p.open("/data", 0);
    let map = |p: &mut Stepped, flags| p.call(SYS_MMAP, &[0, 3 * PAGE_SIZE, 3, flags, fd]);
    let shared = map(&mut p, 1).unwrap();
    let private = map(&mut p, 2).unwrap();
    // The stack gets its pages when they are used.
    let stack = p.task.regs.rsp - 64 * PAGE_SIZE;
    let commit = p.kernel.fs.commit_heap().1;
    let enough = TestHeap::Free(usize::MAX, commit + PAGING_RESERVE + 64 * 1024);
    with_heap(enough, || {
        assert_eq!(p.call(SYS_DUP, &[fd]), err(Errno::ENOMEM));
        for va in [stack, shared, private] {
            p.store(va, &[1]).unwrap();
        }
    });
    let too_little = TestHeap::Free(usize::MAX, PAGING_RESERVE - 1);
    with_heap(too_little, || {
        for va in [stack, shared, private] {
            assert_eq!(p.fault(va + PAGE_SIZE, 6), Err(Errno::ENOMEM));
            // Pages that are there can still be used.
            p.store(va, &[2]).unwrap();
            // The kernel's own access to new memory fails with the same error.
            let args = [fd, va + PAGE_SIZE, 1, 0];
            assert_eq!(p.call(SYS_PREAD64, &args), err(Errno::ENOMEM));
        }
    });
    for va in [stack, shared, private] {
        p.store(va + PAGE_SIZE, &[3]).unwrap();
        assert_eq!(p.load(va, 1), Ok(vec![2]));
    }
}

/// A program can ask for any number of events, and the kernel reserved memory for all of them.
#[test]
fn epoll_wait_checks_the_number_of_events() {
    let mut p = Stepped::boot(&[]);
    let epoll = p.call(SYS_EPOLL_CREATE1, &[0]).unwrap();
    let eventfd = p.call(SYS_EVENTFD2, &[1, 0]).unwrap();
    let event = SCRATCH;
    p.store(event, &[&two(1, 7)[..], &[0; 4]].concat()).unwrap();
    let add = [epoll, EPOLL_CTL_ADD as u64, eventfd, event];
    assert_eq!(p.call(SYS_EPOLL_CTL, &add), Ok(0));
    let most = (i32::MAX / 12) as u64;
    for (count, expected) in [
        (1, Ok(1)),
        (most, Ok(1)),
        (most + 1, err(Errno::EINVAL)),
        (0, err(Errno::EINVAL)),
        (u64::from(u32::MAX), err(Errno::EINVAL)),
    ] {
        assert_eq!(p.call(SYS_EPOLL_WAIT, &[epoll, event, count, 0]), expected);
    }
}

/// Datagrams and stream data wait in the kernel until they are received.
#[test]
fn unix_sockets_refuse_data_without_room() {
    for kind in [1, SOCK_DGRAM as u64, SOCK_SEQPACKET as u64] {
        let mut p = Stepped::boot(&[]);
        let fds = SCRATCH;
        let nonblock = 0o4000;
        let args = [1, kind | nonblock, 0, fds];
        assert_eq!(p.call(SYS_SOCKETPAIR, &args), Ok(0));
        let pair = p.load(fds, 8).unwrap();
        let [a, b] = [0, 4].map(|i| u64::from(pair[i]));
        refuses_data_without_room(&mut p, a, b);
    }
}

/// The same for sockets on 127.0.0.1.
#[test]
fn loopback_sockets_refuse_data_without_room() {
    for kind in [SOCK_STREAM as u64, SOCK_DGRAM as u64] {
        let mut p = Stepped::boot(&[]);
        let (a, b) = loopback_pair(&mut p, kind);
        refuses_data_without_room(&mut p, a, b);
    }
}

/// Sends from `a` to `b` while the heap has room for some of the data only.
fn refuses_data_without_room(p: &mut Stepped, a: u64, b: u64) {
    // The call starts, and there is no room for what it sends.
    let mut sent = 0;
    let mut errors = 0;
    for left in 0..6 {
        let heap = TestHeap::ChecksLeft(left);
        match with_heap(heap, || p.call(SYS_SENDTO, &[a, SCRATCH, 1000, 0, 0])) {
            Ok(len) => sent += len,
            Err(errno) => {
                let gate = left < 2 && errno == Errno::ENOMEM as i64;
                assert!(gate || errno == Errno::ENOBUFS as i64, "{errno}");
                errors += 1;
            }
        }
    }
    assert!(errors >= 3 && sent > 0, "{errors} {sent}");
    // What was sent arrives, even without any room.
    let mut received = 0;
    let none = TestHeap::Free(0, 0);
    while let Ok(len) = with_heap(none, || p.call(SYS_READ, &[b, SCRATCH, 2000])) {
        received += len;
    }
    assert_eq!(received, sent);
}

/// Returns two sockets on 127.0.0.1 that are connected to each other and don't wait.
fn loopback_pair(p: &mut Stepped, kind: u64) -> (u64, u64) {
    let nonblock = 0o4000;
    let socket = |p: &mut Stepped| p.call(SYS_SOCKET, &[2, kind | nonblock, 0]).unwrap();
    let (a, b) = (socket(p), socket(p));
    let to_b = address(p, [127, 0, 0, 1], 7000);
    assert_eq!(p.call(SYS_BIND, &[b, to_b, 16]), Ok(0));
    if kind == SOCK_STREAM as u64 {
        assert_eq!(p.call(SYS_LISTEN, &[b, 1]), Ok(0));
    }
    assert_eq!(p.call(SYS_CONNECT, &[a, to_b, 16]), Ok(0));
    if kind == SOCK_STREAM as u64 {
        let other_end = p.call(SYS_ACCEPT4, &[b, 0, 0, nonblock]).unwrap();
        return (a, other_end);
    }
    (a, b)
}

/// Stores an IPv4 address in the memory of the process, and returns where.
fn address(p: &mut Stepped, ip: [u8; 4], port: u16) -> u64 {
    let va = SCRATCH + 3000;
    let [high, low] = port.to_be_bytes();
    let bytes = [&[2, 0, high, low][..], &ip, &[0; 8]].concat();
    p.store(va, &bytes).unwrap();
    va
}

/// A network card that loses whatever it sends.
struct LossyCard;

impl NetTokenTransport for LossyCard {
    type RxToken = Infallible;

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus {
            posted: 0,
            should_notify: false,
        })
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        Ok(None)
    }

    fn read_rx_payload(
        &self,
        token: &Self::RxToken,
        _payload_off: usize,
        _dst: &mut [u8],
    ) -> Result<(), TransportError> {
        match *token {}
    }

    fn repost_rx_token(&mut self, token: Self::RxToken) -> Result<bool, TransportError> {
        match token {}
    }

    fn release_rx_token(&mut self, token: Self::RxToken) -> Result<(), TransportError> {
        match token {}
    }

    fn submit_tx(
        &mut self,
        _header: &VirtioNetHdr,
        _payload: &[u8],
    ) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        Ok(0)
    }

    fn can_transmit(&self) -> bool {
        true
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts {
            rx_free: 0,
            rx_in_flight: 16,
            tx_free: 16,
            tx_in_flight: 0,
        }
    }
}

/// What a socket sends to the network goes through a buffer of a fixed size.
#[test]
fn network_sockets_send_without_reserve() {
    let mut p = Stepped::boot(&[]);
    let (mtu, mss) = (1500, 1460);
    let config = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], mtu, mss, 1).unwrap();
    let mut card = NetDevice::try_new(LossyCard, mtu, mss).unwrap();
    let interface = L3Interface::new(config, &mut card, instant_from_nanos(0)).unwrap();
    let stack = SocketStack::from_interface(interface, card).unwrap();
    p.kernel.attach_net(stack);

    let socket = |p: &mut Stepped| {
        let kind = SOCK_DGRAM as u64;
        p.call(SYS_SOCKET, &[2, kind, 0]).unwrap()
    };
    let send = |p: &mut Stepped, heap, from, ip| {
        let to = address(p, ip, 7001);
        p.task.regs.r9 = 16;
        with_heap(heap, || p.call(SYS_SENDTO, &[from, SCRATCH, 1000, 0, to]))
    };
    let (network, here) = ([10, 0, 2, 1], [127, 0, 0, 1]);
    let receiver = socket(&mut p);
    let to = address(&mut p, here, 7001);
    assert_eq!(p.call(SYS_BIND, &[receiver, to, 16]), Ok(0));

    // A socket on all addresses can send to both.
    let bound = socket(&mut p);
    let any = address(&mut p, [0; 4], 7002);
    assert_eq!(p.call(SYS_BIND, &[bound, any, 16]), Ok(0));
    let none = TestHeap::Free(0, 0);
    for heap in [LOW, none] {
        assert_eq!(send(&mut p, heap, bound, network), Ok(1000));
    }
    assert_eq!(send(&mut p, none, bound, here), err(Errno::ENOBUFS));

    // A new socket needs memory for its buffers first.
    let new = socket(&mut p);
    for ip in [network, here] {
        assert_eq!(send(&mut p, LOW, new, ip), err(Errno::ENOMEM));
    }
    let room = TestHeap::Free(usize::MAX, usize::MAX);
    assert_eq!(send(&mut p, room, new, network), Ok(1000));
    assert_eq!(send(&mut p, LOW, new, network), Ok(1000));
}

/// Events that don't fit become an overflow event, as when there are too many.
#[test]
fn inotify_events_without_room_are_an_overflow() {
    let mut p = Stepped::boot(&[]);
    p.make_dir("/dir", "f");
    let fd = p
        .call(SYS_INOTIFY_INIT1, &[u64::from(IN_NONBLOCK)])
        .unwrap();
    assert_eq!(p.watch(fd, "/dir", 0), Ok(1));
    let file = p.open("/dir/f", 0);
    assert_eq!(p.events(fd), [(1, IN_OPEN, "f".into())]);
    // `close` works without room, and its event does not fit.
    let none = TestHeap::Free(0, 0);
    assert_eq!(with_heap(none, || p.call(SYS_CLOSE, &[file])), Ok(0));
    assert_eq!(p.events(fd), [(-1, IN_Q_OVERFLOW, "".into())]);
    let file = p.open("/dir/f", 0);
    assert_eq!(p.call(SYS_CLOSE, &[file]), Ok(0));
    let events = [IN_OPEN, IN_CLOSE_WRITE].map(|event| (1, event, "f".into()));
    assert_eq!(p.events(fd), events);
}

/// What one call does to a file waits in a list until the call has ended.
#[test]
fn inotify_events_lost_during_a_call_are_an_overflow() {
    let mut p = Stepped::boot(&[("/f", b"data")]);
    let [fd, unused] = [(); 2].map(|()| {
        let flags = u64::from(IN_NONBLOCK);
        p.call(SYS_INOTIFY_INIT1, &[flags]).unwrap()
    });
    assert_eq!(p.watch(fd, "/f", 0), Ok(1));
    // For the first event, the list has to grow.
    let file = p.open("/f", 0);
    assert_eq!(p.events(fd), [(1, IN_OPEN, "".into())]);
    p.kernel.events.inotify.take_log();
    let none = TestHeap::Free(0, 0);
    assert_eq!(with_heap(none, || p.call(SYS_CLOSE, &[file])), Ok(0));
    assert_eq!(p.events(fd), [(-1, IN_Q_OVERFLOW, "".into())]);
    // It is reported once, and only to an object that watches anything.
    let file = p.open("/f", 0);
    assert_eq!(p.events(fd), [(1, IN_OPEN, "".into())]);
    assert_eq!(p.events(unused), []);
    assert_eq!(p.call(SYS_CLOSE, &[file]), Ok(0));
}

/// A `poll` or `select` waits at each of its files, and all threads can do that at once.
#[test]
fn waiting_for_many_files_needs_the_reserve() {
    let mut p = Stepped::boot(&[("/f", b"")]);
    // With 32 processes, each can have 128 files or buffers.
    let children: Vec<_> = (1..32).map(|_| p.fork()).collect();
    assert_eq!(p.kernel.procs.task_count(), 1 + children.len());
    let fds: Vec<u64> = (0..129)
        .map(|_| p.call(SYS_EVENTFD2, &[0, 0]).unwrap())
        .collect();
    let entries: Vec<u8> = fds.iter().flat_map(|&fd| two(fd as u32, 1)).collect();
    p.store(SCRATCH, &entries).unwrap();
    let set = SCRATCH + 1100;
    let mut bits = [0u8; 32];
    for &fd in &fds {
        bits[fd as usize / 8] |= 1 << (fd % 8);
    }
    p.store(set, &bits).unwrap();
    let time = set + 64;
    p.store(time, &[0; 16]).unwrap();

    let forever = u64::MAX;
    let poll = |count: u64, timeout: u64| (SYS_POLL, [SCRATCH, count, timeout, 0, 0]);
    let select = |timeout: u64| (SYS_SELECT, [fds[128] + 1, set, 0, 0, timeout]);
    // Without a wait, there is no such need.
    let calls = [
        (poll(129, 0), Ok(0)),
        (poll(129, forever), err(Errno::ENOMEM)),
        (select(time), Ok(0)),
        (select(0), err(Errno::ENOMEM)),
    ];
    for ((nr, args), expected) in calls {
        p.store(set, &bits).unwrap();
        assert_eq!(with_heap(LOW, || p.call(nr, &args)), expected, "{nr}");
    }
    let file = p.open("/f", 0);
    let iov = SCRATCH + 2000;
    p.store(iov, &[0; 16 * 129]).unwrap();
    for (count, expected) in [(128, Ok(0)), (129, err(Errno::ENOMEM))] {
        let args = [file, iov, count];
        assert_eq!(with_heap(LOW, || p.call(SYS_READV, &args)), expected);
    }
    // Entries without a file don't count.
    p.store(SCRATCH, &two(u32::MAX, 1)).unwrap();
    let tid = p.task.tid;
    // Only the task that the scheduler has picked can wait.
    assert_eq!(p.kernel.sched.pick_next(&mut p.kernel.frame), Some(tid));
    let (nr, args) = poll(129, forever);
    with_heap(LOW, || p.call(nr, &args)).unwrap();
    assert!(p.kernel.pending_syscall.contains_key(&tid));
}

/// The kernel has at most 128 KiB of an append in memory at once.
#[test]
fn long_appends_are_complete() {
    let mut p = Stepped::boot(&[("/log", b"start")]);
    let fd = p.open("/log", O_APPEND);
    let map = 0x6000_0000;
    let len = 48 * PAGE_SIZE;
    let args = [map, len, 3, MAP_PRIVATE_ANON_FIXED, u64::MAX];
    assert_eq!(p.call(SYS_MMAP, &args), Ok(map));
    let data: Vec<u8> = (0..len).map(|i| (i / 7) as u8).collect();
    p.store(map, &data).unwrap();
    // An empty part, a small one, and two that end after the first 64 and 128 KiB.
    let parts = [0, 100, 70_000, 90_000];
    let mut iov = Vec::new();
    let mut at = map;
    for part in parts {
        iov.extend([at, part].map(u64::to_le_bytes).concat());
        at += part;
    }
    p.store(SCRATCH, &iov).unwrap();
    let total = parts.iter().sum::<u64>();
    assert_eq!(p.call(SYS_WRITEV, &[fd, SCRATCH, 4]), Ok(total));
    assert_eq!(p.call(SYS_WRITE, &[fd, map, 150_000]), Ok(150_000));
    let expected = [b"start", &data[..total as usize], &data[..150_000]].concat();
    assert!(p.contents("/log") == expected);
}

/// Another thread can change the `iovec` array while the kernel writes what it has read first.
#[test]
fn an_append_reads_the_iovec_array_once() {
    let mut p = Stepped::boot(&[("/log", b"")]);
    let fd = p.open("/log", O_APPEND);
    let map = 0x6000_0000;
    let args = [map, 64 * PAGE_SIZE, 3, MAP_PRIVATE_ANON_FIXED, u64::MAX];
    assert_eq!(p.call(SYS_MMAP, &args), Ok(map));
    let data: Vec<u8> = (0..64 * PAGE_SIZE).map(|i| (i / 9) as u8).collect();
    p.store(map, &data).unwrap();
    let asid = p.task.asid();
    // One part that fits in the first step, and one that doesn't.
    for len in [70_000, 150_000u64] {
        let before = p.contents("/log").len();
        p.store(SCRATCH, &[map, len].map(u64::to_le_bytes).concat())
            .unwrap();
        p.kernel.frame.other_thread = Some(Box::new(move |frame| {
            let changed = [map + 5, len + 30_000].map(u64::to_le_bytes).concat();
            let space = frame.user_space_mut();
            space.copy_to_user(asid, SCRATCH, &changed).unwrap();
        }));
        assert_eq!(p.call(SYS_WRITEV, &[fd, SCRATCH, 1]), Ok(len));
        assert!(p.kernel.frame.other_thread.is_none());
        assert!(p.contents("/log")[before..] == data[..len as usize]);
    }
}

/// A program can get copies of the files in one message again and again.
#[test]
fn files_of_a_message_are_not_copied_without_reserve() {
    const MSG_PEEK: u64 = 2;
    const MSG_CTRUNC: u32 = 8;
    let mut p = Stepped::boot(&[("/data", b"data")]);
    let file = p.open("/data", 0);
    assert_eq!(p.call(SYS_SOCKETPAIR, &[1, 1, 0, SCRATCH]), Ok(0));
    let pair = p.load(SCRATCH, 8).unwrap();
    let [a, b] = [0, 4].map(|i| u64::from(pair[i]));
    let [header, iov, data, control] = [0, 64, 80, 96].map(|at| SCRATCH + at);
    let prepare = |p: &mut Stepped| {
        let words = [0, 0, iov, 1, control, 24, 0];
        p.store(header, &words.map(u64::to_le_bytes).concat())
            .unwrap();
        p.store(iov, &[data, 1].map(u64::to_le_bytes).concat())
            .unwrap();
        let message = [20, 1 | 1 << 32, file].map(u64::to_le_bytes);
        p.store(control, &message.concat()).unwrap();
    };
    prepare(&mut p);
    assert_eq!(p.call(SYS_SENDMSG, &[a, header, 0]), Ok(1));
    let mut receive = |heap, flags: u64| {
        prepare(&mut p);
        let received = with_heap(heap, || p.call(SYS_RECVMSG, &[b, header, flags]));
        assert_eq!(received, Ok(1));
        let flags = p.load(header + 48, 4).unwrap();
        let is_cut = u32::from_le_bytes(flags.try_into().unwrap()) & MSG_CTRUNC != 0;
        let fd = p.load(control + 16, 1).unwrap()[0].into();
        (is_cut, (!is_cut).then_some(fd))
    };
    let all = TestHeap::Free(usize::MAX, usize::MAX);
    let low = TestHeap::Free(usize::MAX, HEAP_RESERVE - 1);
    let next = b + 1;
    assert_eq!(receive(all, MSG_PEEK), (false, Some(next)));
    assert_eq!(receive(low, MSG_PEEK), (true, None));
    assert_eq!(receive(low, MSG_PEEK), (true, None));
    // The message still has the file, and giving it away takes no more room.
    assert_eq!(receive(low, 0), (false, Some(next + 1)));
    assert_eq!(p.call(SYS_DUP, &[file]), Ok(next + 2));
}

/// The space of a deleted file must come back, even if the heap was full when it was closed.
#[test]
fn a_deleted_file_is_freed_once_there_is_heap() {
    let data = vec![5; 64 * PAGE_SIZE as usize];
    let mut p = Stepped::boot(&[("/data", &data), ("/kept", &data)]);
    let fds = ["/data", "/kept"].map(|path| p.open(path, 0));
    for path in ["/data", "/kept"] {
        let path = p.path(0, path);
        assert_eq!(p.call(SYS_UNLINK, &[path]), Ok(0));
    }
    let used = |p: &Stepped| p.kernel.fs.pool().objset().object_count();
    let before = used(&p);
    let low = TestHeap::Free(usize::MAX, PAGING_RESERVE);
    assert_eq!(with_heap(low, || p.call(SYS_CLOSE, &[fds[0]])), Ok(0));
    assert_eq!(with_heap(low, || p.call(SYS_GETPID, &[])), Ok(1));
    assert_eq!(used(&p), before);
    // Any call will do, but a file that is open stays.
    assert_eq!(p.call(SYS_GETPID, &[]), Ok(1));
    assert_eq!(used(&p), before - 1);
    assert!(!p.kernel.fs.can_reap_again());
    assert_eq!(p.call(SYS_PREAD64, &[fds[1], SCRATCH, 4, 0]), Ok(4));
    assert_eq!(p.call(SYS_CLOSE, &[fds[1]]), Ok(0));
    assert_eq!(used(&p), before - 2);
    assert!(!p.kernel.fs.has_unlinked());
}
