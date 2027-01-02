//! Console-ring-backed standard streams (`stdin`/`stdout`/`stderr`) and single-task `exit` /
//! `exit_group` handling (design §4.2, §5).
//!
//! Uses the fixed [`CONSOLE_RING`] layout from `hv_abi::arena` without duplicating offsets or
//! capacities. [`ConsoleRingHeader`] in DMA memory is the single source of truth for ring cursors
//! and `init`'s once-only exit status.

use alloc::vec::Vec;
use core::mem::offset_of;

use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame};
use hv_abi::arena::{ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN};

use crate::errno::Errno;
use crate::fd_table::{FDTable, FdFlags, OfdKind, OpenFileDesc, OpenFlags};
use crate::syscall::SyscallOutcome;
use crate::task::{Task, TaskState};
use crate::user_copy::{copy_from_user_chunked, validate_user_range};

/// Standard input file descriptor number.
pub const STDIN_FD: i32 = 0;
/// Standard output file descriptor number.
pub const STDOUT_FD: i32 = 1;
/// Standard error file descriptor number.
pub const STDERR_FD: i32 = 2;

/// Maximum number of [`IoVec`] entries accepted by `writev` (Linux `UIO_MAXIOV`).
pub const UIO_MAXIOV: usize = 1024;
/// Byte size of one Linux x86-64 `struct iovec`.
pub const IOVEC_SIZE: usize = 16;

/// Thread-group ID of the `init` process (PID 1).
const INIT_TGID: u32 = 1;

/// Bitmask for modular indexing into [`CONSOLE_RING_DATA`] (`CONSOLE_RING_DATA_LEN - 1`).
const CONSOLE_RING_MASK: usize = CONSOLE_RING_DATA_LEN - 1;

/// DMA arena byte offset of [`ConsoleRingHeader::head`].
const CONSOLE_HEAD_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);
/// DMA arena byte offset of [`ConsoleRingHeader::tail`].
const CONSOLE_TAIL_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);
/// DMA arena byte offset of [`ConsoleRingHeader::exit_status_valid`].
const CONSOLE_EXIT_STATUS_VALID_OFF: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);
/// DMA arena byte offset of [`ConsoleRingHeader::exit_status`].
const CONSOLE_EXIT_STATUS_OFF: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

// Compile-time invariants tying ring arithmetic to `hv_abi::arena`.
const _: () = {
    assert!(CONSOLE_RING_DATA_LEN.is_power_of_two());
    assert!(CONSOLE_RING_DATA_LEN <= u32::MAX as usize);
    assert!(CONSOLE_HEAD_OFF.is_multiple_of(4));
    assert!(CONSOLE_TAIL_OFF.is_multiple_of(4));
    assert!(CONSOLE_EXIT_STATUS_VALID_OFF.is_multiple_of(4));
    assert!(CONSOLE_EXIT_STATUS_OFF.is_multiple_of(4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_HEAD_OFF, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_TAIL_OFF, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_EXIT_STATUS_VALID_OFF, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_EXIT_STATUS_OFF, 4));
};

/// Linux x86-64 `struct iovec` passed to `writev`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IoVec {
    /// User-space base pointer (`iov_base`).
    pub iov_base: u64,
    /// Buffer length in bytes (`iov_len`).
    pub iov_len: u64,
}

const _: () = {
    assert!(core::mem::size_of::<IoVec>() == IOVEC_SIZE);
    assert!(core::mem::offset_of!(IoVec, iov_base) == 0);
    assert!(core::mem::offset_of!(IoVec, iov_len) == 8);
};

impl IoVec {
    /// Decodes a little-endian 16-byte Linux x86-64 `struct iovec`.
    pub fn from_le_bytes(raw: [u8; IOVEC_SIZE]) -> Self {
        let mut base = [0u8; 8];
        let mut len = [0u8; 8];
        base.copy_from_slice(&raw[0..8]);
        len.copy_from_slice(&raw[8..16]);
        Self {
            iov_base: u64::from_le_bytes(base),
            iov_len: u64::from_le_bytes(len),
        }
    }

    /// Encodes this [`IoVec`] into 16 little-endian bytes.
    pub fn to_le_bytes(self) -> [u8; IOVEC_SIZE] {
        let mut out = [0u8; IOVEC_SIZE];
        out[0..8].copy_from_slice(&self.iov_base.to_le_bytes());
        out[8..16].copy_from_slice(&self.iov_len.to_le_bytes());
        out
    }
}

/// Stateless SPSC producer for [`CONSOLE_RING`] in `[STATIC_DMA_ARENA]`.
///
/// Reads `head` and `tail` directly from [`ConsoleRingHeader`] using `Acquire` ordering and
/// publishes new bytes with a `Release` store to `head`, wrapping cleanly around both
/// [`CONSOLE_RING_DATA_LEN`] and `u32::MAX`. When `notify_mask` is configured, calls
/// [`VerifiedFrame::dma_notify`] after writing bytes or publishing `init`'s exit status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleRingWriter {
    notify_mask: Option<u32>,
}

impl ConsoleRingWriter {
    /// Creates a [`ConsoleRingWriter`] with no Partition 0 doorbell mask configured.
    pub const fn new() -> Self {
        Self { notify_mask: None }
    }

    /// Creates a [`ConsoleRingWriter`] that calls [`VerifiedFrame::dma_notify`] with
    /// `notify_mask` whenever bytes are written or `init`'s exit status is published.
    pub const fn with_notify_mask(notify_mask: u32) -> Self {
        Self {
            notify_mask: Some(notify_mask),
        }
    }

    /// Returns the configured [`VerifiedFrame::dma_notify`] bitmask, if any.
    pub const fn notify_mask(&self) -> Option<u32> {
        self.notify_mask
    }

    /// Updates or clears the [`VerifiedFrame::dma_notify`] bitmask.
    pub fn set_notify_mask(&mut self, notify_mask: Option<u32>) {
        self.notify_mask = notify_mask;
    }

    /// Returns the number of unread bytes currently queued in [`CONSOLE_RING`].
    ///
    /// Returns [`FrameError::InvalidState`] if the observed `head.wrapping_sub(tail)` exceeds
    /// [`CONSOLE_RING_DATA_LEN`].
    pub fn used_bytes<D: UntypedSliceOps>(&self, dma: &D) -> Result<usize, FrameError> {
        let tail = dma.load_u32_acquire(CONSOLE_TAIL_OFF)?;
        let head = dma.load_u32_acquire(CONSOLE_HEAD_OFF)?;
        used_from_cursors(head, tail)
    }

    /// Returns the number of free bytes currently available for writing in [`CONSOLE_RING`].
    ///
    /// Returns [`FrameError::InvalidState`] if the observed `head.wrapping_sub(tail)` exceeds
    /// [`CONSOLE_RING_DATA_LEN`].
    pub fn free_bytes<D: UntypedSliceOps>(&self, dma: &D) -> Result<usize, FrameError> {
        let used = self.used_bytes(dma)?;
        Ok(CONSOLE_RING_DATA_LEN - used)
    }

    /// Appends as many bytes from `src` as fit in [`CONSOLE_RING`] without overwriting unread data.
    ///
    /// Writes payload bytes (splitting across the end of [`CONSOLE_RING_DATA`] if needed) before
    /// publishing the advanced `head` with `Release` ordering. Returns the exact byte count
    /// written (`0..=src.len()`). If the ring is full or `src` is empty, returns `Ok(0)` without
    /// modifying `head` or ring data.
    pub fn write_bytes<D: UntypedSliceOps>(
        &self,
        dma: &D,
        src: &[u8],
    ) -> Result<usize, FrameError> {
        if src.is_empty() {
            return Ok(0);
        }
        let tail = dma.load_u32_acquire(CONSOLE_TAIL_OFF)?;
        let head = dma.load_u32_acquire(CONSOLE_HEAD_OFF)?;
        let used = used_from_cursors(head, tail)?;
        let free = CONSOLE_RING_DATA_LEN - used;
        let to_write = src.len().min(free);
        if to_write == 0 {
            return Ok(0);
        }

        let start_idx = (head as usize) & CONSOLE_RING_MASK;
        let first_len = to_write.min(CONSOLE_RING_DATA_LEN - start_idx);
        dma.write_bytes(CONSOLE_RING_DATA.offset + start_idx, &src[..first_len])?;
        if first_len < to_write {
            dma.write_bytes(CONSOLE_RING_DATA.offset, &src[first_len..to_write])?;
        }

        dma.store_u32_release(CONSOLE_HEAD_OFF, head.wrapping_add(to_write as u32))?;
        Ok(to_write)
    }

    /// Writes bytes from `src` into `frame`'s [`CONSOLE_RING`] and rings
    /// [`VerifiedFrame::dma_notify`] if `written > 0` and a notify mask is configured.
    pub fn write_to_frame<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        src: &[u8],
    ) -> Result<usize, FrameError> {
        let written = self.write_bytes(frame.dma_region(), src)?;
        if written > 0 {
            if let Some(mask) = self.notify_mask {
                frame.dma_notify(mask);
            }
        }
        Ok(written)
    }

    /// Publishes `init`'s exit status into [`ConsoleRingHeader`] exactly once.
    ///
    /// Writes `exit_status` before setting `exit_status_valid = 1` with `Release` ordering so a
    /// consumer that `Acquire`-loads `exit_status_valid == 1` observes the published status.
    /// Returns `Ok(true)` if published by this call, or `Ok(false)` if a status was already
    /// published earlier (leaving the original value untouched).
    pub fn publish_exit_status<D: UntypedSliceOps>(
        &self,
        dma: &D,
        status: i32,
    ) -> Result<bool, FrameError> {
        if dma.load_u32_acquire(CONSOLE_EXIT_STATUS_VALID_OFF)? != 0 {
            return Ok(false);
        }
        dma.store_u32_release(CONSOLE_EXIT_STATUS_OFF, status as u32)?;
        dma.store_u32_release(CONSOLE_EXIT_STATUS_VALID_OFF, 1)?;
        Ok(true)
    }

    /// Publishes `init`'s exit status into `frame`'s [`ConsoleRingHeader`] exactly once, ringing
    /// [`VerifiedFrame::dma_notify`] if published and a notify mask is configured.
    pub fn publish_exit_status_to_frame<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        status: i32,
    ) -> Result<bool, FrameError> {
        let published = self.publish_exit_status(frame.dma_region(), status)?;
        if published {
            if let Some(mask) = self.notify_mask {
                frame.dma_notify(mask);
            }
        }
        Ok(published)
    }
}

/// Computes occupied ring bytes from wrapping `u32` cursors, rejecting corrupt `tail` values.
fn used_from_cursors(head: u32, tail: u32) -> Result<usize, FrameError> {
    let used = head.wrapping_sub(tail);
    if used > CONSOLE_RING_DATA_LEN as u32 {
        return Err(FrameError::InvalidState);
    }
    Ok(used as usize)
}

/// Pre-populates `fd 0` (`O_RDONLY`, stdin), `fd 1` (`O_WRONLY`, stdout), and `fd 2` (`O_WRONLY`,
/// stderr) in an empty [`FDTable`].
///
/// Returns:
/// - [`Errno::EINVAL`] if `fd_table` is not empty.
/// - [`Errno::EMFILE`] if `fd_table.max_fds() < 3` (leaving `fd_table` unchanged).
pub fn init_stdio_fds(fd_table: &mut FDTable) -> Result<(), Errno> {
    if !fd_table.is_empty() {
        return Err(Errno::EINVAL);
    }
    if fd_table.max_fds() < 3 {
        return Err(Errno::EMFILE);
    }
    let fd0 = fd_table.alloc(
        OpenFileDesc::new(OfdKind::Stdin, OpenFlags::RDONLY),
        FdFlags::EMPTY,
    )?;
    let fd1 = fd_table.alloc(
        OpenFileDesc::new(OfdKind::Stdout, OpenFlags::WRONLY),
        FdFlags::EMPTY,
    )?;
    let fd2 = fd_table.alloc(
        OpenFileDesc::new(OfdKind::Stderr, OpenFlags::WRONLY),
        FdFlags::EMPTY,
    )?;
    if (fd0, fd1, fd2) != (STDIN_FD, STDOUT_FD, STDERR_FD) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Validates that `fd` references an open writable stdout/stderr descriptor and returns whether
/// `O_NONBLOCK` is set on its open file description.
fn validate_stdio_writable(fd_table: &FDTable, fd: i32) -> Result<bool, Errno> {
    let ofd = fd_table.get(fd)?;
    if !matches!(ofd.kind, OfdKind::Stdout | OfdKind::Stderr) || !ofd.flags().is_writable() {
        return Err(Errno::EBADF);
    }
    Ok(ofd.flags().contains(OpenFlags::NONBLOCK))
}

/// Handles `read(fd, buf_va, len)` for the console stdin stream (always EOF).
///
/// Returns [`Errno::EBADF`] if `fd` is closed, non-readable, or does not reference [`OfdKind::Stdin`],
/// and [`Errno::EFAULT`] if `[buf_va, buf_va + len)` overflows or exceeds `USER_VA_LIMIT`.
/// Otherwise returns `Ok(0)` (EOF).
pub fn sys_read_stdin(fd_table: &FDTable, fd: i32, buf_va: u64, len: usize) -> Result<u64, Errno> {
    let ofd = fd_table.get(fd)?;
    if !matches!(ofd.kind, OfdKind::Stdin) || !ofd.flags().is_readable() {
        return Err(Errno::EBADF);
    }
    validate_user_range(buf_va, len)?;
    Ok(0)
}

/// Handles `write(fd, buf_va, len)` for console stdout/stderr streams using a no-op preemption
/// callback.
///
/// See [`sys_write_stdio_with_preempt`] for full semantics.
pub fn sys_write_stdio<F: VerifiedFrame>(
    frame: &mut F,
    task: &Task,
    fd_table: &FDTable,
    writer: &ConsoleRingWriter,
    fd: i32,
    buf_va: u64,
    len: usize,
) -> Result<u64, Errno> {
    sys_write_stdio_with_preempt(
        frame,
        task,
        fd_table,
        writer,
        fd,
        buf_va,
        len,
        |_, _| Ok(()),
    )
}

/// Maps console-ring [`FrameError`] values to syscall [`Errno`] values.
///
/// Corrupt ring cursors ([`FrameError::InvalidState`]) map to [`Errno::EIO`] rather than
/// [`Errno::EAGAIN`] because retrying cannot repair an invalid header.
fn map_ring_err(err: FrameError) -> Errno {
    match err {
        FrameError::InvalidState => Errno::EIO,
        other => Errno::from(other),
    }
}

/// Waits cooperatively until [`CONSOLE_RING`] has at least one free byte, notifying Partition 0
/// when configured and honoring the design §4.2 event-masking invariant.
fn wait_for_console_space<F, P>(
    frame: &mut F,
    writer: &ConsoleRingWriter,
    on_preempt_point: &mut P,
) -> Result<usize, Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    loop {
        if let Some(mask) = writer.notify_mask() {
            frame.dma_notify(mask);
        }
        frame.set_events_masked(false);
        let events = frame.take_pending_events();
        if let Err(err) = on_preempt_point(frame, events) {
            frame.set_events_masked(true);
            return Err(err);
        }
        // Re-check after unmasking/preemption so we never halt past an already-drained tail.
        // Partition 0 first moves the tail and then looks for a full ring to send an event. With
        // a fence on both sides, either this sees the tail, or Partition 0 sees the full ring.
        frame.dma_region().fence_seq_cst();
        match writer.free_bytes(frame.dma_region()) {
            Ok(free) if free > 0 => {
                frame.set_events_masked(true);
                return Ok(free);
            }
            Err(err) => {
                frame.set_events_masked(true);
                return Err(map_ring_err(err));
            }
            Ok(_) => {
                frame.halt_until_event();
                frame.set_events_masked(true);
            }
        }
        match writer.free_bytes(frame.dma_region()) {
            Ok(free) if free > 0 => return Ok(free),
            Err(err) => return Err(map_ring_err(err)),
            Ok(_) => {}
        }
    }
}

/// Handles `write(fd, buf_va, len)` for console stdout/stderr streams, copying user memory via
/// [`copy_from_user_chunked`] (design §4.2).
///
/// - Validates `fd` is an open writable [`OfdKind::Stdout`] or [`OfdKind::Stderr`] descriptor
///   ([`Errno::EBADF`] otherwise).
/// - Validates `[buf_va, buf_va + len)` with [`validate_user_range`] ([`Errno::EFAULT`]).
/// - Returns `Ok(0)` strictly for `len == 0` (even when the ring is full).
/// - When the console ring is full (`free == 0`), returns `Err(Errno::EAGAIN)` if `O_NONBLOCK` is
///   set on the open file description; otherwise notifies Partition 0 (if configured) and
///   cooperatively waits/yields via `on_preempt_point` + [`VerifiedFrame::halt_until_event`] until
///   `tail` advances or `on_preempt_point` returns an error (e.g., [`Errno::EINTR`]).
/// - Maps corrupt ring cursors ([`FrameError::InvalidState`]) to [`Errno::EIO`].
/// - Copies at most `min(len, free)` bytes (bounded by [`CONSOLE_RING_DATA_LEN`]) into a heap
///   scratch buffer allocated with `try_reserve_exact`, publishes them to [`CONSOLE_RING`], and
///   returns a positive byte count written.
#[allow(clippy::too_many_arguments)]
pub fn sys_write_stdio_with_preempt<F, P>(
    frame: &mut F,
    task: &Task,
    fd_table: &FDTable,
    writer: &ConsoleRingWriter,
    fd: i32,
    buf_va: u64,
    len: usize,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let nonblock = validate_stdio_writable(fd_table, fd)?;
    validate_user_range(buf_va, len)?;
    if len == 0 {
        return Ok(0);
    }

    let mut free = writer
        .free_bytes(frame.dma_region())
        .map_err(map_ring_err)?;
    if free == 0 {
        if nonblock {
            return Err(Errno::EAGAIN);
        }
        free = wait_for_console_space(frame, writer, &mut on_preempt_point)?;
    }

    let to_copy = len.min(free);
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(to_copy)
        .map_err(|_| Errno::ENOMEM)?;
    scratch.resize(to_copy, 0);

    copy_from_user_chunked(
        frame,
        task.asid(),
        buf_va,
        &mut scratch,
        &mut on_preempt_point,
    )?;

    loop {
        let written = writer
            .write_to_frame(frame, &scratch)
            .map_err(map_ring_err)?;
        if written > 0 {
            return Ok(written as u64);
        }
        if nonblock {
            return Err(Errno::EAGAIN);
        }
        let _ = wait_for_console_space(frame, writer, &mut on_preempt_point)?;
    }
}

/// Handles `writev(fd, iov_va, iovcnt)` for console stdout/stderr streams using a no-op preemption
/// callback.
///
/// See [`sys_writev_stdio_with_preempt`] for full semantics.
pub fn sys_writev_stdio<F: VerifiedFrame>(
    frame: &mut F,
    task: &Task,
    fd_table: &FDTable,
    writer: &ConsoleRingWriter,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
) -> Result<u64, Errno> {
    sys_writev_stdio_with_preempt(frame, task, fd_table, writer, fd, iov_va, iovcnt, |_, _| {
        Ok(())
    })
}

/// Handles `writev(fd, iov_va, iovcnt)` for console stdout/stderr streams, copying the `iovec`
/// array and each payload buffer via [`copy_from_user_chunked`] (design §4.2).
///
/// Matches Linux `writev` semantics:
/// - Validates `fd` is open, writable, and stdout/stderr ([`Errno::EBADF`]).
/// - Rejects `iovcnt < 0` or `iovcnt > UIO_MAXIOV` with [`Errno::EINVAL`].
/// - Rejects a total `iov_len` sum exceeding `i64::MAX` with [`Errno::EINVAL`] before writing.
/// - Skips zero-length [`IoVec`] entries, returning `Ok(0)` strictly when `iovcnt == 0` or every
///   `iov_len` is `0`.
/// - When the ring is full with `total_written == 0`, returns `Err(Errno::EAGAIN)` if `O_NONBLOCK`
///   is set; otherwise notifies Partition 0 (if configured) and waits cooperatively until `tail`
///   advances or `on_preempt_point` returns an error (e.g., [`Errno::EINTR`]).
/// - Maps corrupt ring cursors ([`FrameError::InvalidState`]) to [`Errno::EIO`] (or returns
///   `Ok(total_written)` if bytes were already written).
/// - On a partial ring fill after writing `> 0` bytes, or if a user-copy or preemption error
///   occurs after writing `> 0` bytes, stops and returns `Ok(total_written)`.
#[allow(clippy::too_many_arguments)]
pub fn sys_writev_stdio_with_preempt<F, P>(
    frame: &mut F,
    task: &Task,
    fd_table: &FDTable,
    writer: &ConsoleRingWriter,
    fd: i32,
    iov_va: u64,
    iovcnt: i32,
    mut on_preempt_point: P,
) -> Result<u64, Errno>
where
    F: VerifiedFrame,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let nonblock = validate_stdio_writable(fd_table, fd)?;
    if iovcnt < 0 || (iovcnt as usize) > UIO_MAXIOV {
        return Err(Errno::EINVAL);
    }
    let count = iovcnt as usize;
    if count == 0 {
        return Ok(0);
    }

    let iov_bytes = count.checked_mul(IOVEC_SIZE).ok_or(Errno::EINVAL)?;
    let mut raw_iovs = Vec::new();
    raw_iovs
        .try_reserve_exact(iov_bytes)
        .map_err(|_| Errno::ENOMEM)?;
    raw_iovs.resize(iov_bytes, 0);
    copy_from_user_chunked(
        frame,
        task.asid(),
        iov_va,
        &mut raw_iovs,
        &mut on_preempt_point,
    )?;

    let mut iovs = Vec::new();
    iovs.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    let mut total_len: u64 = 0;
    for &entry in raw_iovs.as_chunks::<IOVEC_SIZE>().0 {
        let iov = IoVec::from_le_bytes(entry);
        total_len = total_len.checked_add(iov.iov_len).ok_or(Errno::EINVAL)?;
        if total_len > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        iovs.push(iov);
    }

    if total_len == 0 {
        return Ok(0);
    }

    let mut total_written: u64 = 0;
    let mut scratch = Vec::new();

    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let mut free = match writer.free_bytes(frame.dma_region()) {
            Ok(f) => f,
            Err(err) => {
                return if total_written > 0 {
                    Ok(total_written)
                } else {
                    Err(map_ring_err(err))
                };
            }
        };
        if free == 0 {
            if total_written > 0 {
                return Ok(total_written);
            }
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            free = wait_for_console_space(frame, writer, &mut on_preempt_point)?;
        }

        let iov_len = usize::try_from(iov.iov_len).unwrap_or(usize::MAX);
        let to_copy = iov_len.min(free);
        if let Err(err) = validate_user_range(iov.iov_base, iov_len) {
            return if total_written > 0 {
                Ok(total_written)
            } else {
                Err(err)
            };
        }

        if scratch.len() < to_copy {
            if scratch.try_reserve_exact(to_copy - scratch.len()).is_err() {
                return if total_written > 0 {
                    Ok(total_written)
                } else {
                    Err(Errno::ENOMEM)
                };
            }
            scratch.resize(to_copy, 0);
        }

        if let Err(err) = copy_from_user_chunked(
            frame,
            task.asid(),
            iov.iov_base,
            &mut scratch[..to_copy],
            &mut on_preempt_point,
        ) {
            return if total_written > 0 {
                Ok(total_written)
            } else {
                Err(err)
            };
        }

        let written = loop {
            match writer.write_to_frame(frame, &scratch[..to_copy]) {
                Ok(n) if n > 0 => break n,
                Ok(_) => {
                    if total_written > 0 {
                        return Ok(total_written);
                    }
                    if nonblock {
                        return Err(Errno::EAGAIN);
                    }
                    let _ = wait_for_console_space(frame, writer, &mut on_preempt_point)?;
                }
                Err(err) => {
                    return if total_written > 0 {
                        Ok(total_written)
                    } else {
                        Err(map_ring_err(err))
                    };
                }
            }
        };
        total_written = total_written.saturating_add(written as u64);

        if written < iov_len {
            break;
        }
    }

    Ok(total_written)
}

/// Masks a raw Linux `exit` / `exit_group` status to its low 8 bits (`status & 0xFF`).
pub const fn mask_exit_status(status: i32) -> i32 {
    status & 0xFF
}

/// Handles Linux `exit(status)` (`SYS_EXIT = 60`) for a single task.
///
/// Masks `status` to its low 8 bits (`0..=255`), transitions `task.state` to
/// [`TaskState::Exited`], and returns [`SyscallOutcome::Exit`].
pub fn sys_exit(task: &mut Task, status: i32) -> SyscallOutcome {
    let code = mask_exit_status(status);
    task.state = TaskState::Exited(code);
    SyscallOutcome::Exit(code)
}

/// Handles Linux `exit_group(status)` (`SYS_EXIT_GROUP = 231`) for a single task.
///
/// Masks `status` to its low 8 bits (`0..=255`), transitions `task.state` to
/// [`TaskState::Exited`], and returns [`SyscallOutcome::ExitGroup`].
pub fn sys_exit_group(task: &mut Task, status: i32) -> SyscallOutcome {
    let code = mask_exit_status(status);
    task.state = TaskState::Exited(code);
    SyscallOutcome::ExitGroup(code)
}

/// Handles `exit(status)` and, if `task` is `init` (`tgid == 1`), publishes the masked exit status
/// into [`ConsoleRingHeader`] exactly once.
///
/// `task.state` is always transitioned to [`TaskState::Exited`] even if DMA publication fails.
pub fn sys_exit_init<F: VerifiedFrame>(
    frame: &mut F,
    task: &mut Task,
    writer: &ConsoleRingWriter,
    status: i32,
) -> Result<SyscallOutcome, FrameError> {
    let outcome = sys_exit(task, status);
    if task.tgid.get() == INIT_TGID {
        if let SyscallOutcome::Exit(code) = outcome {
            writer.publish_exit_status_to_frame(frame, code)?;
        }
    }
    Ok(outcome)
}

/// Handles `exit_group(status)` and, if `task` is `init` (`tgid == 1`), publishes the masked exit
/// status into [`ConsoleRingHeader`] exactly once.
///
/// `task.state` is always transitioned to [`TaskState::Exited`] even if DMA publication fails.
pub fn sys_exit_group_init<F: VerifiedFrame>(
    frame: &mut F,
    task: &mut Task,
    writer: &ConsoleRingWriter,
    status: i32,
) -> Result<SyscallOutcome, FrameError> {
    let outcome = sys_exit_group(task, status);
    if task.tgid.get() == INIT_TGID {
        if let SyscallOutcome::ExitGroup(code) = outcome {
            writer.publish_exit_status_to_frame(frame, code)?;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::boxed::Box;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{UntypedSliceOps, VerifiedFrame, VmSpaceOps};
    use frame_mock::MockFrame;
    use hv_abi::{ProtFlags, UserExitInfo, UserExitReason, UserRegs, PAGE_SIZE, USER_VA_LIMIT};

    use super::*;
    use crate::fd_table::{ObjectId, F_SETFL, O_NONBLOCK};
    use crate::run_loop::{DefaultPageFaultHandler, KernelLoop, NoopEventHandler, RunStopReason};
    use crate::syscall::{
        SyscallArgs, SyscallHandler, SYS_EXIT, SYS_EXIT_GROUP, SYS_READ, SYS_WRITE, SYS_WRITEV,
    };
    use crate::task::TaskId;

    const TEST_NOTIFY_MASK: u32 = 1 << 4;

    fn test_task(pid: u32, asid: u16) -> Task {
        let tid = TaskId::new(pid).unwrap();
        Task::new(tid, tid, asid, UserRegs::default()).unwrap()
    }

    fn map_rw(frame: &mut MockFrame, asid: u16, va: u64, gpa: u64) {
        let prot = ProtFlags::READ.union(ProtFlags::WRITE);
        frame
            .user_space_mut()
            .map_untyped(asid, va, gpa, prot)
            .unwrap();
    }

    fn read_header(dma: &impl UntypedSliceOps) -> (u32, u32, u32, i32) {
        let head = dma.load_u32_acquire(CONSOLE_HEAD_OFF).unwrap();
        let tail = dma.load_u32_acquire(CONSOLE_TAIL_OFF).unwrap();
        let valid = dma.load_u32_acquire(CONSOLE_EXIT_STATUS_VALID_OFF).unwrap();
        let status = dma.load_u32_acquire(CONSOLE_EXIT_STATUS_OFF).unwrap() as i32;
        (head, tail, valid, status)
    }

    fn drain_ring(dma: &impl UntypedSliceOps) -> Vec<u8> {
        let tail = dma.load_u32_acquire(CONSOLE_TAIL_OFF).unwrap();
        let head = dma.load_u32_acquire(CONSOLE_HEAD_OFF).unwrap();
        let used = used_from_cursors(head, tail).unwrap();
        let mut out = vec![0u8; used];
        if used == 0 {
            return out;
        }
        let start_idx = (tail as usize) & CONSOLE_RING_MASK;
        let first_len = used.min(CONSOLE_RING_DATA_LEN - start_idx);
        dma.read_bytes(CONSOLE_RING_DATA.offset + start_idx, &mut out[..first_len])
            .unwrap();
        if first_len < used {
            dma.read_bytes(CONSOLE_RING_DATA.offset, &mut out[first_len..])
                .unwrap();
        }
        dma.store_u32_release(CONSOLE_TAIL_OFF, tail.wrapping_add(used as u32))
            .unwrap();
        out
    }

    fn write_iovecs(frame: &mut MockFrame, asid: u16, va: u64, iovs: &[IoVec]) {
        let mut bytes = Vec::with_capacity(iovs.len() * IOVEC_SIZE);
        for iov in iovs {
            bytes.extend_from_slice(&iov.to_le_bytes());
        }
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &bytes)
            .unwrap();
    }

    struct ShortDma;

    impl UntypedSliceOps for ShortDma {
        fn len(&self) -> usize {
            CONSOLE_RING.offset + 8
        }

        fn read_bytes(&self, _off: usize, _dst: &mut [u8]) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn write_bytes(&self, _off: usize, _src: &[u8]) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn load_u16_acquire(&self, _off: usize) -> Result<u16, FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn store_u16_release(&self, _off: usize, _val: u16) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn load_u32_acquire(&self, _off: usize) -> Result<u32, FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn store_u32_release(&self, _off: usize, _val: u32) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn fence_seq_cst(&self) {}
    }

    #[test]
    fn init_stdio_fds_opens_0_1_2_with_expected_modes_and_validates_table() {
        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        assert_eq!(fds.len(), 3);

        let f0 = fds.get(STDIN_FD).unwrap();
        assert_eq!(f0.kind, OfdKind::Stdin);
        assert_eq!(f0.flags(), OpenFlags::RDONLY);
        assert!(f0.flags().is_readable());
        assert!(!f0.flags().is_writable());

        let f1 = fds.get(STDOUT_FD).unwrap();
        assert_eq!(f1.kind, OfdKind::Stdout);
        assert_eq!(f1.flags(), OpenFlags::WRONLY);
        assert!(!f1.flags().is_readable());
        assert!(f1.flags().is_writable());

        let f2 = fds.get(STDERR_FD).unwrap();
        assert_eq!(f2.kind, OfdKind::Stderr);
        assert_eq!(f2.flags(), OpenFlags::WRONLY);
        assert!(!f2.flags().is_readable());
        assert!(f2.flags().is_writable());

        assert_eq!(fds.get_fd_flags(STDIN_FD).unwrap(), FdFlags::EMPTY);
        assert_eq!(fds.get_fd_flags(STDOUT_FD).unwrap(), FdFlags::EMPTY);
        assert_eq!(fds.get_fd_flags(STDERR_FD).unwrap(), FdFlags::EMPTY);

        // Non-empty table is rejected without altering entries.
        assert_eq!(init_stdio_fds(&mut fds), Err(Errno::EINVAL));
        assert_eq!(fds.len(), 3);

        // Table with max_fds < 3 is rejected atomically.
        let mut tiny = FDTable::new(2);
        assert_eq!(init_stdio_fds(&mut tiny), Err(Errno::EMFILE));
        assert!(tiny.is_empty());
    }

    #[test]
    fn stdout_and_stderr_round_trip_and_notify_only_on_non_empty_writes() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let va = 0x1000_0000u64;
        map_rw(&mut frame, 1, va, ram_base);

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK);
        assert_eq!(writer.notify_mask(), Some(TEST_NOTIFY_MASK));

        frame
            .user_space_mut()
            .copy_to_user(1, va, b"hello stdout\n")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, va + 64, b"oops stderr\n")
            .unwrap();

        // Zero-length write succeeds without advancing head or notifying Partition 0.
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 0).unwrap(),
            0
        );
        assert!(frame.recorded_dma_notifies().is_empty());
        assert_eq!(writer.used_bytes(frame.dma_region()).unwrap(), 0);
        assert_eq!(
            writer.free_bytes(frame.dma_region()).unwrap(),
            CONSOLE_RING_DATA_LEN
        );

        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 13).unwrap(),
            13
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDERR_FD, va + 64, 12).unwrap(),
            12
        );
        assert_eq!(
            frame.recorded_dma_notifies(),
            &[TEST_NOTIFY_MASK, TEST_NOTIFY_MASK]
        );

        let (head, tail, valid, status) = read_header(frame.dma_region());
        assert_eq!((head, tail, valid, status), (25, 0, 0, 0));
        assert_eq!(
            drain_ring(frame.dma_region()),
            b"hello stdout\noops stderr\n"
        );
        assert_eq!(writer.used_bytes(frame.dma_region()).unwrap(), 0);
    }

    #[test]
    fn ring_wraps_across_capacity_and_u32_max_boundary() {
        let mut frame = MockFrame::default();
        let writer = ConsoleRingWriter::new();

        // Place cursors near u32::MAX (and near the end of the 32 KiB ring).
        let start = u32::MAX - 5; // index 32762 -> only 6 bytes left before wrap
        frame
            .dma_region()
            .store_u32_release(CONSOLE_TAIL_OFF, start)
            .unwrap();
        frame
            .dma_region()
            .store_u32_release(CONSOLE_HEAD_OFF, start)
            .unwrap();

        let payload = b"0123456789ABCDEF";
        let written = writer.write_to_frame(&mut frame, payload).unwrap();
        assert_eq!(written, payload.len());
        assert!(frame.recorded_dma_notifies().is_empty());

        let (head, tail, _, _) = read_header(frame.dma_region());
        assert_eq!(tail, start);
        assert_eq!(head, start.wrapping_add(payload.len() as u32));
        assert_eq!(head, 10);

        // Verify the physical wrap split inside CONSOLE_RING_DATA.
        let mut tail_bytes = [0u8; 6];
        let mut head_bytes = [0u8; 10];
        frame
            .dma_region()
            .read_bytes(
                CONSOLE_RING_DATA.offset + (CONSOLE_RING_DATA_LEN - 6),
                &mut tail_bytes,
            )
            .unwrap();
        frame
            .dma_region()
            .read_bytes(CONSOLE_RING_DATA.offset, &mut head_bytes)
            .unwrap();
        assert_eq!(&tail_bytes, b"012345");
        assert_eq!(&head_bytes, b"6789ABCDEF");

        assert_eq!(drain_ring(frame.dma_region()), payload);
        assert_eq!(
            frame
                .dma_region()
                .load_u32_acquire(CONSOLE_TAIL_OFF)
                .unwrap(),
            head
        );
    }

    #[test]
    fn full_ring_backpressure_and_corrupt_tail_never_overwrite_unread_bytes() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let va = 0x2000_0000u64;
        let pages = (CONSOLE_RING_DATA_LEN as u64 / PAGE_SIZE) + 2;
        for i in 0..pages {
            map_rw(&mut frame, 1, va + i * PAGE_SIZE, ram_base + i * PAGE_SIZE);
        }

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK);

        // Pre-fill all but 10 bytes.
        let initial_len = CONSOLE_RING_DATA_LEN - 10;
        let initial: Vec<u8> = (0..initial_len).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            writer.write_to_frame(&mut frame, &initial).unwrap(),
            initial_len
        );
        frame.clear_dma_notifies();

        // Write 32 bytes; only 10 bytes fit (partial write, no overwrite).
        let extra = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        frame.user_space_mut().copy_to_user(1, va, extra).unwrap();
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, extra.len()).unwrap(),
            10
        );
        assert_eq!(frame.recorded_dma_notifies(), &[TEST_NOTIFY_MASK]);
        assert_eq!(writer.free_bytes(frame.dma_region()).unwrap(), 0);
        frame.clear_dma_notifies();

        // Ring is full: len == 0 still returns Ok(0) without notifying.
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 0).unwrap(),
            0
        );
        assert!(frame.recorded_dma_notifies().is_empty());

        // Ring is full: blocking write notifies, unmasks, calls preempt callback, and propagates
        // EINTR while restoring events_masked = true instead of returning Ok(0).
        frame.set_events_masked(true);
        let mut saw_unmasked = false;
        assert_eq!(
            sys_write_stdio_with_preempt(
                &mut frame,
                &task,
                &fds,
                &writer,
                STDOUT_FD,
                va,
                5,
                |f, _| {
                    saw_unmasked = !f.events_masked();
                    Err(Errno::EINTR)
                },
            ),
            Err(Errno::EINTR)
        );
        assert!(saw_unmasked);
        assert!(frame.events_masked());
        assert_eq!(frame.recorded_dma_notifies(), &[TEST_NOTIFY_MASK]);
        frame.clear_dma_notifies();

        // With O_NONBLOCK enabled via fcntl, full ring returns Err(EAGAIN) and len == 0 stays Ok(0).
        fds.fcntl(STDOUT_FD, F_SETFL, u64::from(O_NONBLOCK))
            .unwrap();
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 0).unwrap(),
            0
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 5),
            Err(Errno::EAGAIN)
        );
        assert!(frame.recorded_dma_notifies().is_empty());

        // Drain and verify every unread byte is intact.
        let mut expected = initial;
        expected.extend_from_slice(&extra[..10]);
        assert_eq!(drain_ring(frame.dma_region()), expected);

        // Oversized user write (> CONSOLE_RING_DATA_LEN) returns a short write of ring capacity.
        let big_len = CONSOLE_RING_DATA_LEN + 100;
        let big: Vec<u8> = (0..big_len).map(|i| (i % 199) as u8).collect();
        frame.user_space_mut().copy_to_user(1, va, &big).unwrap();
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, big_len).unwrap(),
            CONSOLE_RING_DATA_LEN as u64
        );
        assert_eq!(
            drain_ring(frame.dma_region()),
            &big[..CONSOLE_RING_DATA_LEN]
        );

        // Corrupt tail causing used > CONSOLE_RING_DATA_LEN fails with InvalidState / EIO.
        frame
            .dma_region()
            .store_u32_release(CONSOLE_HEAD_OFF, (CONSOLE_RING_DATA_LEN + 1) as u32)
            .unwrap();
        frame
            .dma_region()
            .store_u32_release(CONSOLE_TAIL_OFF, 0)
            .unwrap();
        assert_eq!(
            writer.write_bytes(frame.dma_region(), b"x"),
            Err(FrameError::InvalidState)
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 1),
            Err(Errno::EIO)
        );

        // Truncated DMA region returns OutOfBounds cleanly.
        assert_eq!(
            writer.write_bytes(&ShortDma, b"x"),
            Err(FrameError::OutOfBounds)
        );
    }

    #[test]
    fn dup_close_stdin_eof_and_ebadf_enforcement() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let va = 0x3000_0000u64;
        map_rw(&mut frame, 1, va, ram_base);
        frame.user_space_mut().copy_to_user(1, va, b"dup!").unwrap();

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::new();

        // Stdin EOF and bounds check.
        assert_eq!(sys_read_stdin(&fds, STDIN_FD, va, 16).unwrap(), 0);
        assert_eq!(
            sys_read_stdin(&fds, STDIN_FD, USER_VA_LIMIT, 1),
            Err(Errno::EFAULT)
        );

        // Wrong mode / wrong kind fds return EBADF.
        assert_eq!(sys_read_stdin(&fds, STDOUT_FD, va, 16), Err(Errno::EBADF));
        assert_eq!(sys_read_stdin(&fds, STDERR_FD, va, 16), Err(Errno::EBADF));
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDIN_FD, va, 4),
            Err(Errno::EBADF)
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, 99, va, 4),
            Err(Errno::EBADF)
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, -1, va, 4),
            Err(Errno::EBADF)
        );

        // Non-stdio custom fd is rejected by stdio helpers.
        let custom_fd = fds
            .alloc(
                OpenFileDesc::new(OfdKind::Custom(ObjectId::new(7)), OpenFlags::RDWR),
                FdFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(sys_read_stdin(&fds, custom_fd, va, 4), Err(Errno::EBADF));
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, custom_fd, va, 4),
            Err(Errno::EBADF)
        );

        // dup stdout -> fd 4, close fd 1; fd 4 remains writable until closed.
        let dup_out = fds.dup(STDOUT_FD).unwrap();
        assert_eq!(dup_out, 4);
        assert_eq!(fds.close(STDOUT_FD).unwrap(), None);
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, va, 4),
            Err(Errno::EBADF)
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, dup_out, va, 4).unwrap(),
            4
        );
        assert_eq!(drain_ring(frame.dma_region()), b"dup!");
        assert!(fds.close(dup_out).unwrap().is_some());
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, dup_out, va, 4),
            Err(Errno::EBADF)
        );

        // dup stdin -> fd 3, close fd 0; dup'd stdin still returns EOF until closed.
        let dup_in = fds.dup(STDIN_FD).unwrap();
        assert_eq!(fds.close(STDIN_FD).unwrap(), None);
        assert_eq!(sys_read_stdin(&fds, STDIN_FD, va, 4), Err(Errno::EBADF));
        assert_eq!(sys_read_stdin(&fds, dup_in, va, 4).unwrap(), 0);
        assert!(fds.close(dup_in).unwrap().is_some());
        assert_eq!(sys_read_stdin(&fds, dup_in, va, 4), Err(Errno::EBADF));

        // Bad user pointer on valid stderr fd returns EFAULT.
        assert_eq!(
            sys_write_stdio(
                &mut frame,
                &task,
                &fds,
                &writer,
                STDERR_FD,
                USER_VA_LIMIT - 2,
                4
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            sys_write_stdio(&mut frame, &task, &fds, &writer, STDERR_FD, 0x9000_0000, 4),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    fn writev_handles_multi_iovec_partial_fill_errors_and_validation() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let iov_va = 0x4000_0000u64;
        let data_va = 0x4000_1000u64;
        map_rw(&mut frame, 1, iov_va, ram_base);
        map_rw(&mut frame, 1, data_va, ram_base + PAGE_SIZE);

        frame
            .user_space_mut()
            .copy_to_user(1, data_va, b"alpha-")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, data_va + 16, b"beta-")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, data_va + 32, b"gamma")
            .unwrap();

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::new();

        // Multi-iovec with empty entries interspersed.
        let iovs = [
            IoVec {
                iov_base: 0,
                iov_len: 0,
            },
            IoVec {
                iov_base: data_va,
                iov_len: 6,
            },
            IoVec {
                iov_base: USER_VA_LIMIT + 100, // ignored because iov_len == 0
                iov_len: 0,
            },
            IoVec {
                iov_base: data_va + 16,
                iov_len: 5,
            },
            IoVec {
                iov_base: data_va + 32,
                iov_len: 5,
            },
        ];
        write_iovecs(&mut frame, 1, iov_va, &iovs);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 5).unwrap(),
            16
        );
        assert_eq!(drain_ring(frame.dma_region()), b"alpha-beta-gamma");

        // Validation errors.
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, -1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_writev_stdio(
                &mut frame,
                &task,
                &fds,
                &writer,
                STDOUT_FD,
                iov_va,
                UIO_MAXIOV as i32 + 1
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDIN_FD, iov_va, 1),
            Err(Errno::EBADF)
        );
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 0).unwrap(),
            0
        );

        // Overflowing iov_len sum returns EINVAL before writing.
        let overflow_iovs = [
            IoVec {
                iov_base: data_va,
                iov_len: i64::MAX as u64,
            },
            IoVec {
                iov_base: data_va,
                iov_len: 1,
            },
        ];
        write_iovecs(&mut frame, 1, iov_va, &overflow_iovs);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 2),
            Err(Errno::EINVAL)
        );

        // Fault on first non-empty iovec returns EFAULT; fault on later iovec returns short count.
        let bad_first = [IoVec {
            iov_base: 0x5000_0000,
            iov_len: 4,
        }];
        write_iovecs(&mut frame, 1, iov_va, &bad_first);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 1),
            Err(Errno::EFAULT)
        );

        let bad_second = [
            IoVec {
                iov_base: data_va,
                iov_len: 6,
            },
            IoVec {
                iov_base: 0x5000_0000,
                iov_len: 4,
            },
        ];
        write_iovecs(&mut frame, 1, iov_va, &bad_second);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 2).unwrap(),
            6
        );
        assert_eq!(drain_ring(frame.dma_region()), b"alpha-");

        // Partial fill mid-writev stops cleanly without overwriting unread bytes.
        let filler = vec![b'X'; CONSOLE_RING_DATA_LEN - 8];
        writer.write_to_frame(&mut frame, &filler).unwrap();
        let partial_iovs = [
            IoVec {
                iov_base: data_va,
                iov_len: 6,
            },
            IoVec {
                iov_base: data_va + 16,
                iov_len: 5,
            },
            IoVec {
                iov_base: data_va + 32,
                iov_len: 5,
            },
        ];
        write_iovecs(&mut frame, 1, iov_va, &partial_iovs);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDERR_FD, iov_va, 3).unwrap(),
            8
        );
        let drained = drain_ring(frame.dma_region());
        assert_eq!(&drained[..filler.len()], filler.as_slice());
        assert_eq!(&drained[filler.len()..], b"alpha-be");
    }

    #[test]
    fn exit_and_exit_group_mask_status_and_publish_init_once() {
        let cases = [
            (0, 0),
            (42, 42),
            (256, 0),
            (257, 1),
            (-1, 255),
            (-2, 254),
            (i32::MIN, 0),
            (i32::MAX, 255),
        ];
        for (raw, expected) in cases {
            assert_eq!(mask_exit_status(raw), expected);

            let mut t1 = test_task(1, 1);
            assert_eq!(sys_exit(&mut t1, raw), SyscallOutcome::Exit(expected));
            assert_eq!(t1.state, TaskState::Exited(expected));

            let mut t2 = test_task(1, 1);
            assert_eq!(
                sys_exit_group(&mut t2, raw),
                SyscallOutcome::ExitGroup(expected)
            );
            assert_eq!(t2.state, TaskState::Exited(expected));
        }

        // Non-init task (tgid != 1) must not publish to ConsoleRingHeader.
        let mut frame = MockFrame::default();
        let writer = ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK);
        let mut child = test_task(2, 2);
        assert_eq!(
            sys_exit_init(&mut frame, &mut child, &writer, 7).unwrap(),
            SyscallOutcome::Exit(7)
        );
        assert_eq!(child.state, TaskState::Exited(7));
        assert_eq!(read_header(frame.dma_region()), (0, 0, 0, 0));
        assert!(frame.recorded_dma_notifies().is_empty());

        // init (tgid == 1) publishes masked exit status exactly once.
        let mut init_task = test_task(1, 1);
        assert_eq!(
            sys_exit_group_init(&mut frame, &mut init_task, &writer, 257).unwrap(),
            SyscallOutcome::ExitGroup(1)
        );
        assert_eq!(init_task.state, TaskState::Exited(1));
        assert_eq!(read_header(frame.dma_region()), (0, 0, 1, 1));
        assert_eq!(frame.recorded_dma_notifies(), &[TEST_NOTIFY_MASK]);

        // Second publication attempt is a no-op and does not overwrite or re-notify.
        let mut init_again = test_task(1, 1);
        assert_eq!(
            sys_exit_init(&mut frame, &mut init_again, &writer, -1).unwrap(),
            SyscallOutcome::Exit(255)
        );
        assert_eq!(read_header(frame.dma_region()), (0, 0, 1, 1));
        assert_eq!(frame.recorded_dma_notifies(), &[TEST_NOTIFY_MASK]);
        assert!(!writer.publish_exit_status(frame.dma_region(), 99).unwrap());
        assert_eq!(read_header(frame.dma_region()), (0, 0, 1, 1));
    }

    struct StdioSyscallHandler {
        fds: FDTable,
        writer: ConsoleRingWriter,
    }

    impl SyscallHandler<MockFrame> for StdioSyscallHandler {
        fn handle_syscall(
            &mut self,
            frame: &mut MockFrame,
            task: &mut Task,
            args: &SyscallArgs,
        ) -> Result<SyscallOutcome, Errno> {
            match args.nr {
                SYS_READ => {
                    let n = sys_read_stdin(
                        &self.fds,
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as usize,
                    )?;
                    Ok(SyscallOutcome::Return(n))
                }
                SYS_WRITE => {
                    let n = sys_write_stdio(
                        frame,
                        task,
                        &self.fds,
                        &self.writer,
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as usize,
                    )?;
                    Ok(SyscallOutcome::Return(n))
                }
                SYS_WRITEV => {
                    let n = sys_writev_stdio(
                        frame,
                        task,
                        &self.fds,
                        &self.writer,
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as i32,
                    )?;
                    Ok(SyscallOutcome::Return(n))
                }
                SYS_EXIT => sys_exit_init(frame, task, &self.writer, args.args[0] as i32)
                    .map_err(Errno::from),
                SYS_EXIT_GROUP => {
                    sys_exit_group_init(frame, task, &self.writer, args.args[0] as i32)
                        .map_err(Errno::from)
                }
                _ => Err(Errno::ENOSYS),
            }
        }
    }

    #[test]
    fn kernel_loop_runs_stdio_and_init_exit_group() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let va = 0x1000_0000u64;
        map_rw(&mut frame, 1, va, ram_base);
        frame
            .user_space_mut()
            .copy_to_user(1, va, b"hello init\n")
            .unwrap();

        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                match step_cb.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        regs.rax = SYS_READ;
                        regs.rdi = STDIN_FD as u64;
                        regs.rsi = va;
                        regs.rdx = 16;
                    }
                    1 => {
                        assert_eq!(regs.rax, 0);
                        regs.rax = SYS_WRITE;
                        regs.rdi = STDOUT_FD as u64;
                        regs.rsi = va;
                        regs.rdx = 11;
                    }
                    _ => {
                        assert_eq!(regs.rax, 11);
                        regs.rax = SYS_EXIT_GROUP;
                        regs.rdi = 257;
                    }
                }
                UserExitInfo {
                    reason: UserExitReason::Syscall as u32,
                    vector: 0,
                    fault_addr: 0,
                    error_code: 0,
                }
            })));

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let mut kloop = KernelLoop::new(
            StdioSyscallHandler {
                fds,
                writer: ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK),
            },
            DefaultPageFaultHandler,
            NoopEventHandler,
        );
        let mut init_task = test_task(1, 1);

        let stop = kloop
            .run_until_stop(&mut frame, &mut init_task, 10)
            .unwrap();
        assert_eq!(stop, RunStopReason::ExitGroup { code: 1, steps: 3 });
        assert_eq!(init_task.state, TaskState::Exited(1));
        assert_eq!(drain_ring(frame.dma_region()), b"hello init\n");
        let (_, _, valid, status) = read_header(frame.dma_region());
        assert_eq!((valid, status), (1, 1));
    }

    struct DrainingFrame {
        inner: MockFrame,
        drained: Vec<Vec<u8>>,
        drain_on_halt: usize,
        saw_unmasked_on_halt: bool,
    }

    impl DrainingFrame {
        fn new(drain_on_halt: usize) -> Self {
            Self {
                inner: MockFrame::default(),
                drained: Vec::new(),
                drain_on_halt,
                saw_unmasked_on_halt: false,
            }
        }
    }

    impl VerifiedFrame for DrainingFrame {
        type UserSpace = <MockFrame as VerifiedFrame>::UserSpace;
        type DmaRegion = <MockFrame as VerifiedFrame>::DmaRegion;

        fn boot_info(&self) -> &hv_abi::BootInfo {
            self.inner.boot_info()
        }

        fn user_space(&self) -> &Self::UserSpace {
            self.inner.user_space()
        }

        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            self.inner.user_space_mut()
        }

        fn dma_region(&self) -> &Self::DmaRegion {
            self.inner.dma_region()
        }

        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            self.inner.dma_region_mut()
        }

        fn take_pending_events(&mut self) -> EventMask {
            self.inner.take_pending_events()
        }

        fn set_events_masked(&mut self, masked: bool) {
            self.inner.set_events_masked(masked);
        }

        fn dma_notify(&mut self, dev_queue_mask: u32) {
            self.inner.dma_notify(dev_queue_mask);
        }

        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns);
        }

        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }

        fn wall_clock_ns(&self) -> u64 {
            self.inner.wall_clock_ns()
        }

        fn halt_until_event(&mut self) {
            self.saw_unmasked_on_halt = !self.inner.events_masked();
            self.inner.halt_until_event();
            if self.inner.halt_count() >= self.drain_on_halt {
                let bytes = drain_ring(self.inner.dma_region());
                if !bytes.is_empty() {
                    self.drained.push(bytes);
                }
            }
        }

        fn ack_snapshot_commit(&mut self, ack: &hv_abi::SnapAck) -> Result<(), FrameError> {
            self.inner.ack_snapshot_commit(ack)
        }
    }

    #[test]
    fn blocking_write_and_writev_wait_for_consumer_drain() {
        let mut frame = DrainingFrame::new(2);
        frame.set_events_masked(true);
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let iov_va = 0x4000_0000u64;
        let data_va = 0x4000_1000u64;
        map_rw(&mut frame.inner, 1, iov_va, ram_base);
        map_rw(&mut frame.inner, 1, data_va, ram_base + PAGE_SIZE);
        frame
            .user_space_mut()
            .copy_to_user(1, data_va, b"after-drain!")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, data_va + 32, b"part1-")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, data_va + 48, b"part2")
            .unwrap();

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK);

        // Fill the ring completely.
        let filler = vec![b'F'; CONSOLE_RING_DATA_LEN];
        assert_eq!(
            writer.write_to_frame(&mut frame, &filler).unwrap(),
            CONSOLE_RING_DATA_LEN
        );
        frame.inner.clear_dma_notifies();

        // Blocking write halts twice until DrainingFrame drains the ring, then writes all bytes.
        let n = sys_write_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, data_va, 12).unwrap();
        assert_eq!(n, 12);
        assert_eq!(frame.inner.halt_count(), 2);
        assert!(frame.saw_unmasked_on_halt);
        assert!(frame.inner.events_masked());
        assert_eq!(
            frame.inner.recorded_dma_notifies(),
            &[TEST_NOTIFY_MASK, TEST_NOTIFY_MASK, TEST_NOTIFY_MASK]
        );
        assert_eq!(frame.drained, vec![filler.clone()]);
        assert_eq!(drain_ring(frame.dma_region()), b"after-drain!");

        // Re-fill ring completely and test blocking writev.
        assert_eq!(
            writer.write_to_frame(&mut frame, &filler).unwrap(),
            CONSOLE_RING_DATA_LEN
        );
        frame.inner.clear_dma_notifies();
        frame.drained.clear();
        frame.drain_on_halt = frame.inner.halt_count() + 1;

        let iovs = [
            IoVec {
                iov_base: data_va + 32,
                iov_len: 6,
            },
            IoVec {
                iov_base: data_va + 48,
                iov_len: 5,
            },
        ];
        write_iovecs(&mut frame.inner, 1, iov_va, &iovs);

        let nv = sys_writev_stdio(&mut frame, &task, &fds, &writer, STDERR_FD, iov_va, 2).unwrap();
        assert_eq!(nv, 11);
        assert!(frame.inner.events_masked());
        assert_eq!(frame.drained, vec![filler]);
        assert_eq!(drain_ring(frame.dma_region()), b"part1-part2");
    }

    #[test]
    fn blocking_writev_preempt_drain_eintr_nonblock_empty_and_corrupt_eio() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let iov_va = 0x4100_0000u64;
        let data_va = 0x4100_1000u64;
        map_rw(&mut frame, 1, iov_va, ram_base);
        map_rw(&mut frame, 1, data_va, ram_base + PAGE_SIZE);
        frame
            .user_space_mut()
            .copy_to_user(1, data_va, b"hello")
            .unwrap();
        frame
            .user_space_mut()
            .copy_to_user(1, data_va + 16, b"world")
            .unwrap();

        let mut fds = FDTable::default();
        init_stdio_fds(&mut fds).unwrap();
        let task = test_task(1, 1);
        let writer = ConsoleRingWriter::with_notify_mask(TEST_NOTIFY_MASK);

        let iovs = [
            IoVec {
                iov_base: data_va,
                iov_len: 5,
            },
            IoVec {
                iov_base: data_va + 16,
                iov_len: 5,
            },
        ];
        write_iovecs(&mut frame, 1, iov_va, &iovs);

        // Fill ring completely.
        let filler = vec![b'Z'; CONSOLE_RING_DATA_LEN];
        writer.write_to_frame(&mut frame, &filler).unwrap();
        frame.clear_dma_notifies();

        // All-zero iovecs still return Ok(0) even when the ring is full.
        let zero_iovs = [IoVec {
            iov_base: 0,
            iov_len: 0,
        }];
        write_iovecs(&mut frame, 1, iov_va + 64, &zero_iovs);
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va + 64, 1).unwrap(),
            0
        );
        assert!(frame.recorded_dma_notifies().is_empty());

        // Preempt callback drains tail before halt: halt_until_event is never called.
        let mut saw_unmasked = false;
        let written = sys_writev_stdio_with_preempt(
            &mut frame,
            &task,
            &fds,
            &writer,
            STDOUT_FD,
            iov_va,
            2,
            |f, _| {
                saw_unmasked = !f.events_masked();
                let _ = drain_ring(f.dma_region());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(written, 10);
        assert!(saw_unmasked);
        assert!(frame.events_masked());
        assert_eq!(frame.halt_count(), 0);
        assert_eq!(drain_ring(frame.dma_region()), b"helloworld");

        // Re-fill ring: blocking writev interrupted by EINTR restores event mask.
        writer.write_to_frame(&mut frame, &filler).unwrap();
        assert_eq!(
            sys_writev_stdio_with_preempt(
                &mut frame,
                &task,
                &fds,
                &writer,
                STDOUT_FD,
                iov_va,
                2,
                |_, _| Err(Errno::EINTR),
            ),
            Err(Errno::EINTR)
        );
        assert!(frame.events_masked());

        // O_NONBLOCK writev on full ring returns EAGAIN; all-zero iov_len stays Ok(0).
        fds.fcntl(STDOUT_FD, F_SETFL, u64::from(O_NONBLOCK))
            .unwrap();
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va + 64, 1).unwrap(),
            0
        );
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 2),
            Err(Errno::EAGAIN)
        );

        // Corrupt ring cursors return EIO on writev.
        frame
            .dma_region()
            .store_u32_release(CONSOLE_HEAD_OFF, (CONSOLE_RING_DATA_LEN + 1) as u32)
            .unwrap();
        frame
            .dma_region()
            .store_u32_release(CONSOLE_TAIL_OFF, 0)
            .unwrap();
        assert_eq!(
            sys_writev_stdio(&mut frame, &task, &fds, &writer, STDOUT_FD, iov_va, 2),
            Err(Errno::EIO)
        );
    }
}
