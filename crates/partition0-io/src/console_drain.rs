//! Agent `CONSOLE_RING` drainer gated strictly behind `test-console`.
//!
//! Enforces the SkyuOS §5 and §8 console isolation contracts for Partition 0:
//! - Reuses `hv_abi::arena` [`CONSOLE_RING`] layout constants and wrapping
//!   `u32` byte cursors (`head` / `tail`) from [`ConsoleRingHeader`].
//! - Validates `arena.len() >= CONSOLE_RING.end()` and rejects hostile or
//!   corrupt `head`/`tail` deltas exceeding [`CONSOLE_RING_DATA_LEN`] by
//!   resetting `tail = head` (`Release`) and returning
//!   [`ConsoleDrainError::CorruptCursor`] without panicking or looping.
//! - Applies a bounded per-agent byte budget on multi-agent sweeps so one noisy
//!   agent cannot starve sibling tenants.
//! - Sends the agent an event when it makes room in a full ring, because a vCPU
//!   that waits for that halts.
//! - **Security invariant (§8):**
//!   - Under `#[cfg(feature = "test-console")]`, copies bytes in at most two
//!     wrapped chunks into a fixed private buffer (zero heap allocation on the
//!     hot path), forwards them tagged with `partition_id` through
//!     `ConsoleSink` / `P0Frame::console_write`, and advances `tail`
//!     (`Release`) only after the forward succeeds.
//!   - Under `#[cfg(not(feature = "test-console"))]`, **unconditionally
//!     discards** all drained bytes and advances `tail` (`Release`) so guest
//!     console rings never stall. No host-forwarding code path, sink trait, or
//!     staging buffer is compiled into non-`test-console` builds, and agent
//!     console payload bytes are never copied out of the agent arena.

use core::fmt;
use core::mem::offset_of;

use frame_api::P0Frame;
use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    CONSOLE_RING_HEADER_LEN, EV_VIRTIO_BLK, STATIC_DMA_ARENA_SIZE,
};

/// Byte offset of [`ConsoleRingHeader::head`] within an agent's `[STATIC_DMA_ARENA]`.
pub const CONSOLE_RING_HEAD_OFFSET: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);

/// Byte offset of [`ConsoleRingHeader::tail`] within an agent's `[STATIC_DMA_ARENA]`.
pub const CONSOLE_RING_TAIL_OFFSET: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);

/// Byte offset of [`ConsoleRingHeader::exit_status_valid`] within an agent's `[STATIC_DMA_ARENA]`.
pub const CONSOLE_RING_EXIT_VALID_OFFSET: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);

/// Byte offset of [`ConsoleRingHeader::exit_status`] within an agent's `[STATIC_DMA_ARENA]`.
pub const CONSOLE_RING_EXIT_STATUS_OFFSET: usize =
    CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

/// Bitmask for wrapping byte offsets inside [`CONSOLE_RING_DATA`].
pub const CONSOLE_RING_MASK: usize = CONSOLE_RING_DATA_LEN - 1;

/// Fixed private staging chunk size used under `test-console` (4 KiB).
#[cfg(feature = "test-console")]
pub const CONSOLE_DRAIN_BUF_SIZE: usize = 4096;

/// Default maximum number of bytes drained per agent in a single sweep (4 KiB).
pub const DEFAULT_CONSOLE_DRAIN_BUDGET: usize = 4096;

const _: () = {
    assert!(CONSOLE_RING_DATA_LEN.is_power_of_two());
    assert!(CONSOLE_RING_DATA_LEN <= u32::MAX as usize);
    assert!(CONSOLE_RING_MASK == CONSOLE_RING_DATA_LEN - 1);
    assert!(CONSOLE_RING_HEADER_LEN == core::mem::size_of::<ConsoleRingHeader>());
    assert!(CONSOLE_RING_HEAD_OFFSET.is_multiple_of(4));
    assert!(CONSOLE_RING_TAIL_OFFSET.is_multiple_of(4));
    assert!(CONSOLE_RING_EXIT_VALID_OFFSET.is_multiple_of(4));
    assert!(CONSOLE_RING_EXIT_STATUS_OFFSET.is_multiple_of(4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_RING_HEAD_OFFSET, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_RING_TAIL_OFFSET, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_RING_EXIT_VALID_OFFSET, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_RING_EXIT_STATUS_OFFSET, 4));
    assert!(CONSOLE_RING.contains_range(CONSOLE_RING_DATA.offset, CONSOLE_RING_DATA.len));
    assert!(CONSOLE_RING.end() <= STATIC_DMA_ARENA_SIZE);
    assert!(DEFAULT_CONSOLE_DRAIN_BUDGET > 0);
    #[cfg(feature = "test-console")]
    {
        assert!(CONSOLE_DRAIN_BUF_SIZE > 0);
        assert!(CONSOLE_DRAIN_BUF_SIZE <= CONSOLE_RING_DATA_LEN);
    }
};

/// Output sink for drained agent console bytes (`test-console` feature only).
#[cfg(feature = "test-console")]
pub trait ConsoleSink {
    /// Forwards `bytes` tagged with `agent_partition` to the test console.
    fn write_console(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError>;
}

/// Adapter forwarding [`ConsoleSink::write_console`] to [`P0Frame::console_write`].
#[cfg(feature = "test-console")]
pub struct P0FrameConsoleSink<'a, F: P0Frame>(pub &'a mut F);

#[cfg(feature = "test-console")]
impl<F: P0Frame> ConsoleSink for P0FrameConsoleSink<'_, F> {
    fn write_console(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
        self.0.console_write(agent_partition, bytes)
    }
}

/// Error returned by [`ConsoleDrainer`] configuration or single-agent draining.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleDrainError {
    /// A per-agent drain budget of `0` was requested.
    InvalidBudget,
    /// Partition ID `0` belongs to Partition 0 itself and has no agent console ring.
    InvalidPartitionId,
    /// Requested agent partition ID is not present in the [`P0Frame`].
    UnknownPartition(u16),
    /// Shared arena header/data access failed bounds or alignment checks.
    Arena(FrameError),
    /// Observed wrapping `head.wrapping_sub(tail)` exceeded [`CONSOLE_RING_DATA_LEN`].
    ///
    /// The drainer reset `tail = head` (`Release`) to resynchronize the ring
    /// before returning this error.
    CorruptCursor {
        /// Agent partition ID owning the corrupt console ring.
        partition_id: u16,
        /// `head` cursor observed with `Acquire` ordering.
        head: u32,
        /// `tail` cursor observed with `Acquire` ordering.
        tail: u32,
        /// Wrapping byte delta `head.wrapping_sub(tail)` (`> CONSOLE_RING_DATA_LEN`).
        available: u32,
    },
    /// Forwarding drained bytes to the `test-console` sink failed.
    #[cfg(feature = "test-console")]
    Sink(FrameError),
    /// The agent could not be told that its ring has room again.
    Event(FrameError),
}

impl fmt::Display for ConsoleDrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget => f.write_str("console drain byte budget must be nonzero"),
            Self::InvalidPartitionId => {
                f.write_str("partition id 0 cannot be drained as an agent console")
            }
            Self::UnknownPartition(id) => write!(f, "unknown agent partition id: {id}"),
            Self::Arena(err) => write!(f, "console ring arena error: {err}"),
            Self::CorruptCursor {
                partition_id,
                head,
                tail,
                available,
            } => write!(
                f,
                "corrupt console ring cursor for partition {partition_id}: head={head} tail={tail} delta={available}"
            ),
            #[cfg(feature = "test-console")]
            Self::Sink(err) => write!(f, "test console sink error: {err}"),
            Self::Event(err) => write!(f, "console event error: {err}"),
        }
    }
}

impl core::error::Error for ConsoleDrainError {}

/// Aggregate counters from a multi-agent console drain sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleDrainSummary {
    /// Total bytes drained (forwarded under `test-console`, discarded otherwise).
    pub bytes_drained: usize,
    /// Number of agents whose corrupt cursor was reset (`tail = head`).
    pub corrupt_cursors_reset: usize,
    /// Number of agents that encountered a non-cursor error (arena, partition, or sink).
    pub errors: usize,
}

impl ConsoleDrainSummary {
    fn record(&mut self, result: Result<usize, ConsoleDrainError>) {
        match result {
            Ok(n) => self.bytes_drained = self.bytes_drained.saturating_add(n),
            Err(ConsoleDrainError::CorruptCursor { .. }) => {
                self.corrupt_cursors_reset = self.corrupt_cursors_reset.saturating_add(1);
            }
            Err(_) => {
                self.errors = self.errors.saturating_add(1);
            }
        }
    }
}

/// Validates and decodes the current byte range ready to drain from `arena`.
///
/// Returns `Ok(None)` when empty, `Ok(Some((tail, avail)))` when valid, or
/// `Err(ConsoleDrainError::CorruptCursor { .. })` after resetting `tail = head`.
fn inspect_console_ring(
    partition_id: u16,
    arena: &impl UntypedSliceOps,
) -> Result<Option<(u32, u32)>, ConsoleDrainError> {
    if partition_id == 0 {
        return Err(ConsoleDrainError::InvalidPartitionId);
    }
    if arena.len() < CONSOLE_RING.end() {
        return Err(ConsoleDrainError::Arena(FrameError::OutOfBounds));
    }
    let head = arena
        .load_u32_acquire(CONSOLE_RING_HEAD_OFFSET)
        .map_err(ConsoleDrainError::Arena)?;
    let tail = arena
        .load_u32_acquire(CONSOLE_RING_TAIL_OFFSET)
        .map_err(ConsoleDrainError::Arena)?;
    let available = head.wrapping_sub(tail);
    if available == 0 {
        return Ok(None);
    }
    if available > CONSOLE_RING_DATA_LEN as u32 {
        arena
            .store_u32_release(CONSOLE_RING_TAIL_OFFSET, head)
            .map_err(ConsoleDrainError::Arena)?;
        return Err(ConsoleDrainError::CorruptCursor {
            partition_id,
            head,
            tail,
            available,
        });
    }
    Ok(Some((tail, available)))
}

/// Returns whether the ring may have been full before the last `drained` bytes
/// were taken from it.
///
/// An agent halts if it sees a full ring after it has stored `head`, and this looks
/// at `head` after `tail` was stored. With a fence on both sides, either the agent
/// sees the new `tail`, or this sees the `head` that filled the ring.
fn ring_was_full<F: P0Frame>(
    frame: &F,
    partition_id: u16,
    drained: usize,
) -> Result<bool, ConsoleDrainError> {
    let arena = frame
        .agent_arena(partition_id)
        .ok_or(ConsoleDrainError::UnknownPartition(partition_id))?;
    arena.fence_seq_cst();
    let load = |offset| {
        arena
            .load_u32_acquire(offset)
            .map_err(ConsoleDrainError::Arena)
    };
    let left = load(CONSOLE_RING_HEAD_OFFSET)?.wrapping_sub(load(CONSOLE_RING_TAIL_OFFSET)?);
    Ok((left as usize).saturating_add(drained) >= CONSOLE_RING_DATA_LEN)
}

/// Reads an agent's published `init` exit status from [`ConsoleRingHeader`].
///
/// Uses `Acquire` ordering on `exit_status_valid` before reading `exit_status`,
/// matching the guest's `Release`-ordered publication in `LX19`
/// (`exit_status` stored before `exit_status_valid = 1`).
///
/// Returns `Ok(None)` when `exit_status_valid != 1`, `Ok(Some(code))` once
/// published, or `Err(ConsoleDrainError::Arena(_))` if `arena` is truncated or
/// inaccessible.
pub fn read_agent_exit_status(
    arena: &impl UntypedSliceOps,
) -> Result<Option<i32>, ConsoleDrainError> {
    if arena.len() < CONSOLE_RING.end() {
        return Err(ConsoleDrainError::Arena(FrameError::OutOfBounds));
    }
    let valid = arena
        .load_u32_acquire(CONSOLE_RING_EXIT_VALID_OFFSET)
        .map_err(ConsoleDrainError::Arena)?;
    if valid != 1 {
        return Ok(None);
    }
    let raw_status = arena
        .load_u32_acquire(CONSOLE_RING_EXIT_STATUS_OFFSET)
        .map_err(ConsoleDrainError::Arena)?;
    Ok(Some(raw_status as i32))
}

/// Reads at most two contiguous wrapped slices totaling `chunk_len` bytes from
/// `CONSOLE_RING_DATA` starting at wrapping byte cursor `cursor` into
/// `dst[..chunk_len]`.
#[cfg(feature = "test-console")]
fn copy_wrapped_chunk(
    arena: &impl UntypedSliceOps,
    cursor: u32,
    dst: &mut [u8],
) -> Result<(), ConsoleDrainError> {
    let chunk_len = dst.len();
    let start = (cursor as usize) & CONSOLE_RING_MASK;
    let first_len = chunk_len.min(CONSOLE_RING_DATA_LEN - start);
    let second_len = chunk_len - first_len;

    arena
        .read_bytes(CONSOLE_RING_DATA.offset + start, &mut dst[..first_len])
        .map_err(ConsoleDrainError::Arena)?;
    if second_len > 0 {
        arena
            .read_bytes(CONSOLE_RING_DATA.offset, &mut dst[first_len..chunk_len])
            .map_err(ConsoleDrainError::Arena)?;
    }
    Ok(())
}

/// Drains agent `CONSOLE_RING` buffers with bounded per-agent fairness.
///
/// Under `test-console`, bytes are copied into an internal fixed buffer and
/// forwarded tagged with the agent's `partition_id`. In all other builds, bytes
/// are unconditionally discarded while `tail` is advanced cleanly.
pub struct ConsoleDrainer {
    per_agent_budget: usize,
    #[cfg(feature = "test-console")]
    buf: [u8; CONSOLE_DRAIN_BUF_SIZE],
}

impl fmt::Debug for ConsoleDrainer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleDrainer")
            .field("per_agent_budget", &self.per_agent_budget)
            .finish()
    }
}

impl Default for ConsoleDrainer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleDrainer {
    /// Creates a new [`ConsoleDrainer`] using [`DEFAULT_CONSOLE_DRAIN_BUDGET`].
    pub const fn new() -> Self {
        Self {
            per_agent_budget: DEFAULT_CONSOLE_DRAIN_BUDGET,
            #[cfg(feature = "test-console")]
            buf: [0u8; CONSOLE_DRAIN_BUF_SIZE],
        }
    }

    /// Creates a new [`ConsoleDrainer`] with an explicit nonzero per-agent byte
    /// budget per sweep.
    pub const fn with_budget(per_agent_budget: usize) -> Result<Self, ConsoleDrainError> {
        if per_agent_budget == 0 {
            return Err(ConsoleDrainError::InvalidBudget);
        }
        Ok(Self {
            per_agent_budget,
            #[cfg(feature = "test-console")]
            buf: [0u8; CONSOLE_DRAIN_BUF_SIZE],
        })
    }

    /// Returns the maximum number of bytes drained from any single agent per sweep.
    pub const fn per_agent_budget(&self) -> usize {
        self.per_agent_budget
    }

    /// Drains up to `per_agent_budget` bytes from `arena` for `partition_id`
    /// and forwards them tagged with `partition_id` to `sink`
    /// (`test-console` feature only).
    ///
    /// Copies each chunk (at most two wrapped reads) into the internal fixed
    /// buffer, forwards it to `sink`, and advances `tail` (`Release`) only
    /// after `sink` accepts the chunk.
    #[cfg(feature = "test-console")]
    pub fn drain_agent_to_sink(
        &mut self,
        partition_id: u16,
        arena: &impl UntypedSliceOps,
        sink: &mut impl ConsoleSink,
    ) -> Result<usize, ConsoleDrainError> {
        let Some((tail, available)) = inspect_console_ring(partition_id, arena)? else {
            return Ok(0);
        };
        let mut remaining = (available as usize).min(self.per_agent_budget);
        let mut cursor = tail;
        let mut drained = 0usize;

        while remaining > 0 {
            let chunk_len = remaining.min(self.buf.len());
            copy_wrapped_chunk(arena, cursor, &mut self.buf[..chunk_len])?;
            sink.write_console(partition_id, &self.buf[..chunk_len])
                .map_err(ConsoleDrainError::Sink)?;
            cursor = cursor.wrapping_add(chunk_len as u32);
            arena
                .store_u32_release(CONSOLE_RING_TAIL_OFFSET, cursor)
                .map_err(ConsoleDrainError::Arena)?;
            drained += chunk_len;
            remaining -= chunk_len;
        }
        Ok(drained)
    }

    /// Drains up to `per_agent_budget` bytes from `partition_id`'s console ring
    /// on `frame`, and then sends the agent an event if it may wait for room.
    pub fn drain_frame_agent<F: P0Frame>(
        &mut self,
        frame: &mut F,
        partition_id: u16,
    ) -> Result<usize, ConsoleDrainError> {
        if partition_id == 0 {
            return Err(ConsoleDrainError::InvalidPartitionId);
        }
        let drained = self.drain_ring(frame, partition_id)?;
        if drained > 0 && ring_was_full(frame, partition_id, drained)? {
            frame
                .inject_agent_event(partition_id, EV_VIRTIO_BLK)
                .map_err(ConsoleDrainError::Event)?;
        }
        Ok(drained)
    }

    /// Forwards the bytes via [`P0Frame::console_write`] (`test-console` feature).
    #[cfg(feature = "test-console")]
    fn drain_ring<F: P0Frame>(
        &mut self,
        frame: &mut F,
        partition_id: u16,
    ) -> Result<usize, ConsoleDrainError> {
        let Some((tail, available)) = ({
            let arena = frame
                .agent_arena(partition_id)
                .ok_or(ConsoleDrainError::UnknownPartition(partition_id))?;
            inspect_console_ring(partition_id, arena)?
        }) else {
            return Ok(0);
        };
        let mut remaining = (available as usize).min(self.per_agent_budget);
        let mut cursor = tail;
        let mut drained = 0usize;

        while remaining > 0 {
            let chunk_len = remaining.min(self.buf.len());
            {
                let arena = frame
                    .agent_arena(partition_id)
                    .ok_or(ConsoleDrainError::UnknownPartition(partition_id))?;
                copy_wrapped_chunk(arena, cursor, &mut self.buf[..chunk_len])?;
            }
            frame
                .console_write(partition_id, &self.buf[..chunk_len])
                .map_err(ConsoleDrainError::Sink)?;
            cursor = cursor.wrapping_add(chunk_len as u32);
            {
                let arena = frame
                    .agent_arena(partition_id)
                    .ok_or(ConsoleDrainError::UnknownPartition(partition_id))?;
                arena
                    .store_u32_release(CONSOLE_RING_TAIL_OFFSET, cursor)
                    .map_err(ConsoleDrainError::Arena)?;
            }
            drained += chunk_len;
            remaining -= chunk_len;
        }
        Ok(drained)
    }

    /// Drains and **unconditionally discards** up to `per_agent_budget` bytes
    /// from `arena` for `partition_id`, advancing `tail` (`Release`) so the
    /// guest console ring never stalls.
    ///
    /// When `test-console` is disabled, payload bytes are never copied into
    /// Partition 0 memory and no host-forwarding path exists.
    #[cfg(not(feature = "test-console"))]
    pub fn drain_agent(
        &mut self,
        partition_id: u16,
        arena: &impl UntypedSliceOps,
    ) -> Result<usize, ConsoleDrainError> {
        let Some((tail, available)) = inspect_console_ring(partition_id, arena)? else {
            return Ok(0);
        };
        let drain_len = (available as usize).min(self.per_agent_budget);
        let new_tail = tail.wrapping_add(drain_len as u32);
        arena
            .store_u32_release(CONSOLE_RING_TAIL_OFFSET, new_tail)
            .map_err(ConsoleDrainError::Arena)?;
        Ok(drain_len)
    }

    /// **Unconditionally discards** the bytes.
    #[cfg(not(feature = "test-console"))]
    fn drain_ring<F: P0Frame>(
        &mut self,
        frame: &mut F,
        partition_id: u16,
    ) -> Result<usize, ConsoleDrainError> {
        let arena = frame
            .agent_arena(partition_id)
            .ok_or(ConsoleDrainError::UnknownPartition(partition_id))?;
        self.drain_agent(partition_id, arena)
    }

    /// Sweeps each partition in `partition_ids` once, enforcing
    /// `per_agent_budget` per agent.
    ///
    /// Per-agent errors and corrupt cursor resets are recorded in the returned
    /// [`ConsoleDrainSummary`] without aborting remaining agents.
    pub fn drain_agents<F: P0Frame>(
        &mut self,
        frame: &mut F,
        partition_ids: &[u16],
    ) -> ConsoleDrainSummary {
        let mut summary = ConsoleDrainSummary::default();
        for &partition_id in partition_ids {
            summary.record(self.drain_frame_agent(frame, partition_id));
        }
        summary
    }

    /// Sweeps every agent listed in [`P0Frame::agent_ids`] once, enforcing
    /// `per_agent_budget` per agent with zero heap allocation.
    pub fn drain_all<F: P0Frame>(&mut self, frame: &mut F) -> ConsoleDrainSummary {
        let mut summary = ConsoleDrainSummary::default();
        let count = frame.agent_ids().len();
        for idx in 0..count {
            let partition_id = frame.agent_ids()[idx];
            summary.record(self.drain_frame_agent(frame, partition_id));
        }
        summary
    }

    /// Sweeps each partition in `partition_ids` once into `sink`
    /// (`test-console` feature only).
    #[cfg(feature = "test-console")]
    pub fn drain_agents_to_sink<F: P0Frame>(
        &mut self,
        frame: &F,
        partition_ids: &[u16],
        sink: &mut impl ConsoleSink,
    ) -> ConsoleDrainSummary {
        let mut summary = ConsoleDrainSummary::default();
        for &partition_id in partition_ids {
            let res = match frame.agent_arena(partition_id) {
                Some(arena) => self.drain_agent_to_sink(partition_id, arena, sink),
                None if partition_id == 0 => Err(ConsoleDrainError::InvalidPartitionId),
                None => Err(ConsoleDrainError::UnknownPartition(partition_id)),
            };
            summary.record(res);
        }
        summary
    }

    /// Sweeps every agent listed in [`P0Frame::agent_ids`] once into `sink`
    /// (`test-console` feature only).
    #[cfg(feature = "test-console")]
    pub fn drain_all_to_sink<F: P0Frame>(
        &mut self,
        frame: &F,
        sink: &mut impl ConsoleSink,
    ) -> ConsoleDrainSummary {
        self.drain_agents_to_sink(frame, frame.agent_ids(), sink)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "test-console")]
    use alloc::vec;
    #[cfg(feature = "test-console")]
    use alloc::vec::Vec;
    use core::cell::Cell;

    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};

    use super::*;

    /// Helper that simulates a guest writing bytes into `CONSOLE_RING` with a
    /// wrapping `u32` producer cursor and `Release`-publishing `head`.
    fn write_guest_console(arena: &MockArenaView, bytes: &[u8]) {
        assert!(bytes.len() <= CONSOLE_RING_DATA_LEN);
        let tail = arena.load_u32_acquire(CONSOLE_RING_TAIL_OFFSET).unwrap();
        let head = arena.load_u32_acquire(CONSOLE_RING_HEAD_OFFSET).unwrap();
        let used = head.wrapping_sub(tail) as usize;
        assert!(used + bytes.len() <= CONSOLE_RING_DATA_LEN);
        let start = (head as usize) & CONSOLE_RING_MASK;
        let first_len = bytes.len().min(CONSOLE_RING_DATA_LEN - start);
        let second_len = bytes.len() - first_len;
        arena
            .write_bytes(CONSOLE_RING_DATA.offset + start, &bytes[..first_len])
            .unwrap();
        if second_len > 0 {
            arena
                .write_bytes(CONSOLE_RING_DATA.offset, &bytes[first_len..])
                .unwrap();
        }
        arena
            .store_u32_release(
                CONSOLE_RING_HEAD_OFFSET,
                head.wrapping_add(bytes.len() as u32),
            )
            .unwrap();
    }

    fn set_cursors(arena: &MockArenaView, head: u32, tail: u32) {
        arena
            .store_u32_release(CONSOLE_RING_HEAD_OFFSET, head)
            .unwrap();
        arena
            .store_u32_release(CONSOLE_RING_TAIL_OFFSET, tail)
            .unwrap();
    }

    fn read_cursors(arena: &MockArenaView) -> (u32, u32) {
        let head = arena.load_u32_acquire(CONSOLE_RING_HEAD_OFFSET).unwrap();
        let tail = arena.load_u32_acquire(CONSOLE_RING_TAIL_OFFSET).unwrap();
        (head, tail)
    }

    struct CountingReadArena<'a> {
        inner: &'a MockArenaView,
        data_reads: Cell<usize>,
    }

    impl<'a> CountingReadArena<'a> {
        fn new(inner: &'a MockArenaView) -> Self {
            Self {
                inner,
                data_reads: Cell::new(0),
            }
        }
    }

    impl UntypedSliceOps for CountingReadArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            if off >= CONSOLE_RING_DATA.offset && off < CONSOLE_RING_DATA.end() {
                self.data_reads.set(self.data_reads.get() + 1);
            }
            self.inner.read_bytes(off, dst)
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    #[test]
    fn rejects_zero_budget_and_invalid_partition_or_short_arena() {
        assert_eq!(
            ConsoleDrainer::with_budget(0).unwrap_err(),
            ConsoleDrainError::InvalidBudget
        );
        let mut drainer = ConsoleDrainer::new();
        assert_eq!(drainer.per_agent_budget(), DEFAULT_CONSOLE_DRAIN_BUDGET);

        let mut frame = MockP0Frame::with_arena_size(0, 1, CONSOLE_RING.offset + 64).unwrap();
        assert_eq!(
            drainer.drain_frame_agent(&mut frame, 0),
            Err(ConsoleDrainError::InvalidPartitionId)
        );
        assert_eq!(
            drainer.drain_frame_agent(&mut frame, 9),
            Err(ConsoleDrainError::UnknownPartition(9))
        );
        assert_eq!(
            drainer.drain_frame_agent(&mut frame, 1),
            Err(ConsoleDrainError::Arena(FrameError::OutOfBounds))
        );
    }

    #[test]
    fn empty_ring_is_noop() {
        let mut frame = MockP0Frame::with_arena_size(0, 1, CONSOLE_RING.end()).unwrap();
        let mut drainer = ConsoleDrainer::new();
        assert_eq!(drainer.drain_frame_agent(&mut frame, 1), Ok(0));
        assert_eq!(read_cursors(frame.agent_arena(1).unwrap()), (0, 0));
    }

    #[test]
    fn an_agent_gets_an_event_when_its_full_ring_has_room_again() {
        let mut frame = MockP0Frame::with_arena_size(0, 1, CONSOLE_RING.end()).unwrap();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut drainer = ConsoleDrainer::with_budget(4096).unwrap();

        set_cursors(&arena, u32::MAX - 99, u32::MAX - 99);
        write_guest_console(&arena, &[b'x'; CONSOLE_RING_DATA_LEN - 1]);
        assert_eq!(drainer.drain_frame_agent(&mut frame, 1), Ok(4096));
        assert_eq!(frame.injected_events, []);

        write_guest_console(&arena, &[b'y'; 4097]);
        assert_eq!(drainer.drain_frame_agent(&mut frame, 1), Ok(4096));
        assert_eq!(frame.injected_events, [(1, EV_VIRTIO_BLK)]);
        for _ in 0..8 {
            drainer.drain_frame_agent(&mut frame, 1).unwrap();
        }
        assert_eq!(frame.injected_events.len(), 1);

        // The agent fills the ring while Partition 0 already drains it.
        write_guest_console(&arena, &[b'z'; 4096]);
        drainer.drain_ring(&mut frame, 1).unwrap();
        assert!(!ring_was_full(&frame, 1, 4096).unwrap());
        write_guest_console(&arena, &[b'z'; CONSOLE_RING_DATA_LEN - 4096]);
        assert!(ring_was_full(&frame, 1, 4096).unwrap());
    }

    #[test]
    fn hostile_head_delta_resets_tail_and_returns_corrupt_cursor_error() {
        let mut frame = MockP0Frame::with_arena_size(0, 2, CONSOLE_RING.end()).unwrap();
        let arena1 = frame.agent_arena(1).unwrap().clone();
        let arena2 = frame.agent_arena(2).unwrap().clone();

        // Delta == capacity + 1 (hostile jump).
        let bad_head = (CONSOLE_RING_DATA_LEN as u32) + 1;
        set_cursors(&arena1, bad_head, 0);

        // Agent 2 has honest data.
        write_guest_console(&arena2, b"honest");

        // Use a smaller budget than ring capacity to verify corruption check runs
        // before clamping to per_agent_budget.
        let mut drainer = ConsoleDrainer::with_budget(16).unwrap();
        let err = drainer.drain_frame_agent(&mut frame, 1).unwrap_err();
        assert_eq!(
            err,
            ConsoleDrainError::CorruptCursor {
                partition_id: 1,
                head: bad_head,
                tail: 0,
                available: bad_head,
            }
        );
        // Tail was reset to head so subsequent honest writes resume cleanly.
        assert_eq!(read_cursors(&arena1), (bad_head, bad_head));
        write_guest_console(&arena1, b"ok");
        assert_eq!(drainer.drain_frame_agent(&mut frame, 1), Ok(2));
        assert_eq!(read_cursors(&arena1), (bad_head + 2, bad_head + 2));

        // Corrupt delta via sweep does not prevent honest agent 2 from draining.
        set_cursors(&arena1, 10, 20); // wrapping delta = u32::MAX - 9
        let summary = drainer.drain_all(&mut frame);
        assert_eq!(
            summary,
            ConsoleDrainSummary {
                bytes_drained: 6,
                corrupt_cursors_reset: 1,
                errors: 0,
            }
        );
        assert_eq!(read_cursors(&arena1), (10, 10));
        assert_eq!(read_cursors(&arena2), (6, 6));
    }

    #[cfg(feature = "test-console")]
    mod test_console_tests {
        use super::*;

        struct FailingSink {
            fail_on_call: usize,
            calls: usize,
            recorded: Vec<(u16, Vec<u8>)>,
        }

        impl ConsoleSink for FailingSink {
            fn write_console(
                &mut self,
                agent_partition: u16,
                bytes: &[u8],
            ) -> Result<(), FrameError> {
                self.calls += 1;
                if self.calls == self.fail_on_call {
                    return Err(FrameError::Hypercall(hv_abi::HvStatus::Eio));
                }
                self.recorded.push((agent_partition, bytes.to_vec()));
                Ok(())
            }
        }

        #[test]
        fn forwards_tagged_bytes_and_wraps_ring_and_u32_cursor() {
            let mut frame = MockP0Frame::with_arena_size(0, 2, CONSOLE_RING.end()).unwrap();
            let arena1 = frame.agent_arena(1).unwrap().clone();

            // Place cursor 5 bytes before u32::MAX wrap (also 5 bytes before end of 32 KiB ring).
            let start_tail = u32::MAX - 4;
            set_cursors(&arena1, start_tail, start_tail);
            let msg = b"hello-wrap!";
            write_guest_console(&arena1, msg);

            let counting = CountingReadArena::new(&arena1);
            let mut drainer = ConsoleDrainer::with_budget(64).unwrap();
            let mut sink = P0FrameConsoleSink(&mut frame);
            let drained = drainer
                .drain_agent_to_sink(1, &counting, &mut sink)
                .unwrap();
            assert_eq!(drained, msg.len());
            // Wrapped read across ring end performs exactly 2 read_bytes calls.
            assert_eq!(counting.data_reads.get(), 2);
            assert_eq!(frame.console_writes, vec![(1, msg.to_vec())]);
            let expected = start_tail.wrapping_add(msg.len() as u32);
            assert_eq!(read_cursors(&arena1), (expected, expected));
        }

        #[test]
        fn drains_full_capacity_across_multiple_fixed_buffer_chunks() {
            let mut frame = MockP0Frame::with_arena_size(0, 1, CONSOLE_RING.end()).unwrap();
            let arena = frame.agent_arena(1).unwrap().clone();

            // Offset by 17 bytes so the full 32 KiB payload wraps across the ring boundary.
            let start = (CONSOLE_RING_DATA_LEN as u32) - 17;
            set_cursors(&arena, start, start);
            let payload: Vec<u8> = (0..CONSOLE_RING_DATA_LEN)
                .map(|i| (i % 251) as u8)
                .collect();
            write_guest_console(&arena, &payload);

            let mut drainer = ConsoleDrainer::with_budget(CONSOLE_RING_DATA_LEN).unwrap();
            let drained = drainer.drain_frame_agent(&mut frame, 1).unwrap();
            assert_eq!(drained, CONSOLE_RING_DATA_LEN);

            let mut reassembled = Vec::new();
            for (pid, chunk) in &frame.console_writes {
                assert_eq!(*pid, 1);
                assert!(chunk.len() <= CONSOLE_DRAIN_BUF_SIZE);
                reassembled.extend_from_slice(chunk);
            }
            assert_eq!(reassembled, payload);
            let expected = start.wrapping_add(CONSOLE_RING_DATA_LEN as u32);
            assert_eq!(read_cursors(&arena), (expected, expected));
        }

        #[test]
        fn multi_agent_sweep_enforces_per_agent_budget_fairness() {
            let mut frame =
                MockP0Frame::with_partition_ids(0, &[1, 3], CONSOLE_RING.end()).unwrap();
            let arena1 = frame.agent_arena(1).unwrap().clone();
            let arena3 = frame.agent_arena(3).unwrap().clone();

            let noisy = vec![b'A'; 100];
            let quiet = b"ping";
            write_guest_console(&arena1, &noisy);
            write_guest_console(&arena3, quiet);

            let mut drainer = ConsoleDrainer::with_budget(16).unwrap();
            let summary1 = drainer.drain_all(&mut frame);
            assert_eq!(
                summary1,
                ConsoleDrainSummary {
                    bytes_drained: 20,
                    corrupt_cursors_reset: 0,
                    errors: 0,
                }
            );
            assert_eq!(
                frame.console_writes,
                vec![(1, vec![b'A'; 16]), (3, quiet.to_vec())]
            );
            assert_eq!(read_cursors(&arena1), (100, 16));
            assert_eq!(read_cursors(&arena3), (4, 4));

            // Subsequent sweep drains agent 1's next bounded chunk without touching agent 3.
            let summary2 = drainer.drain_all(&mut frame);
            assert_eq!(summary2.bytes_drained, 16);
            assert_eq!(read_cursors(&arena1), (100, 32));
        }

        #[test]
        fn sink_error_does_not_advance_tail_for_failed_chunk() {
            let frame = MockP0Frame::with_arena_size(0, 1, CONSOLE_RING.end()).unwrap();
            let arena = frame.agent_arena(1).unwrap().clone();
            let payload = vec![0x5Au8; CONSOLE_DRAIN_BUF_SIZE + 12];
            write_guest_console(&arena, &payload);

            let mut drainer = ConsoleDrainer::with_budget(payload.len()).unwrap();
            let mut sink = FailingSink {
                fail_on_call: 2,
                calls: 0,
                recorded: Vec::new(),
            };
            let err = drainer
                .drain_agent_to_sink(1, &arena, &mut sink)
                .unwrap_err();
            assert_eq!(
                err,
                ConsoleDrainError::Sink(FrameError::Hypercall(hv_abi::HvStatus::Eio))
            );
            // First chunk committed; second chunk left unread in the ring.
            assert_eq!(sink.recorded.len(), 1);
            assert_eq!(sink.recorded[0].1.len(), CONSOLE_DRAIN_BUF_SIZE);
            assert_eq!(
                read_cursors(&arena),
                (payload.len() as u32, CONSOLE_DRAIN_BUF_SIZE as u32)
            );
        }
    }

    #[cfg(not(feature = "test-console"))]
    mod discard_mode_tests {
        use super::*;

        #[test]
        fn discards_bytes_and_advances_tail_without_reading_payload() {
            let mut frame =
                MockP0Frame::with_partition_ids(0, &[1, 3], CONSOLE_RING.end()).unwrap();
            let arena1 = frame.agent_arena(1).unwrap().clone();
            let arena3 = frame.agent_arena(3).unwrap().clone();

            // Wrap across both the 32 KiB ring boundary and u32::MAX.
            let start_tail = u32::MAX - 4;
            set_cursors(&arena1, start_tail, start_tail);
            let secret = b"TOP-SECRET-AGENT-OUTPUT";
            write_guest_console(&arena1, secret);

            let counting = CountingReadArena::new(&arena1);
            let mut drainer = ConsoleDrainer::with_budget(64).unwrap();
            let drained = drainer.drain_agent(1, &counting).unwrap();
            assert_eq!(drained, secret.len());
            // In non-test-console builds payload bytes are never even read out of the arena.
            assert_eq!(counting.data_reads.get(), 0);
            let expected = start_tail.wrapping_add(secret.len() as u32);
            assert_eq!(read_cursors(&arena1), (expected, expected));

            // Multi-agent fairness budget still applies in discard mode.
            write_guest_console(&arena1, &[b'X'; 40]);
            write_guest_console(&arena3, b"secret3");
            let mut bounded = ConsoleDrainer::with_budget(16).unwrap();
            let summary = bounded.drain_all(&mut frame);
            assert_eq!(
                summary,
                ConsoleDrainSummary {
                    bytes_drained: 23,
                    corrupt_cursors_reset: 0,
                    errors: 0,
                }
            );
            assert_eq!(
                read_cursors(&arena1),
                (expected.wrapping_add(40), expected.wrapping_add(16))
            );
            assert_eq!(read_cursors(&arena3), (7, 7));

            // Drain remaining bytes for agent 1 so ring returns completely empty.
            let summary2 = bounded.drain_all(&mut frame);
            assert_eq!(summary2.bytes_drained, 16);
            let summary3 = bounded.drain_all(&mut frame);
            assert_eq!(summary3.bytes_drained, 8);
            assert_eq!(
                read_cursors(&arena1),
                (expected.wrapping_add(40), expected.wrapping_add(40))
            );
        }
    }

    #[test]
    fn read_agent_exit_status_validates_bounds_and_flag() {
        let short = MockArenaView::with_len(CONSOLE_RING.offset + 64).unwrap();
        assert_eq!(
            read_agent_exit_status(&short),
            Err(ConsoleDrainError::Arena(FrameError::OutOfBounds))
        );

        let arena = MockArenaView::with_len(CONSOLE_RING.end()).unwrap();
        assert_eq!(read_agent_exit_status(&arena), Ok(None));

        // Status written before valid flag == 1 is not exposed yet.
        arena
            .store_u32_release(CONSOLE_RING_EXIT_STATUS_OFFSET, 42)
            .unwrap();
        assert_eq!(read_agent_exit_status(&arena), Ok(None));

        // Valid flag values other than 1 are ignored.
        arena
            .store_u32_release(CONSOLE_RING_EXIT_VALID_OFFSET, 2)
            .unwrap();
        assert_eq!(read_agent_exit_status(&arena), Ok(None));

        // Valid flag == 1 exposes exit status.
        arena
            .store_u32_release(CONSOLE_RING_EXIT_VALID_OFFSET, 1)
            .unwrap();
        assert_eq!(read_agent_exit_status(&arena), Ok(Some(42)));
    }
}
