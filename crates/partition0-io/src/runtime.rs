//! Partition 0 worker context and copy-then-validate arena helpers.
//!
//! Enforces the design §3.2 no-double-fetch invariant for concurrent agent
//! `[STATIC_DMA_ARENA]` reads: every untrusted record is copied once into a
//! private buffer before any field is validated or decoded.

use alloc::vec::Vec;
use core::fmt;

pub use frame_api::P0Frame;
use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    SnapAck, SnapCtrlError, SnapRevoke, SNAP_ACK_LEN, SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_SLOT_SIZE,
    SNAP_REVOKE_LEN, STATIC_DMA_ARENA_SIZE,
};

/// Error returned when constructing or validating a [`WorkerContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// Partition ID `0` belongs to Partition 0 itself and cannot be assigned as an agent.
    InvalidPartitionId(u16),
    /// An agent partition ID appeared more than once in a worker's assignment list.
    DuplicatePartitionId(u16),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPartitionId(id) => write!(f, "invalid agent partition id: {id}"),
            Self::DuplicatePartitionId(id) => write!(f, "duplicate agent partition id: {id}"),
        }
    }
}

impl core::error::Error for RuntimeError {}

/// Per-core Partition 0 worker state and static agent routing table (design §7.1).
///
/// Each agent partition is routed to exactly one Partition 0 worker core so
/// `poll_active` doorbell elision never drops an IPI across cores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerContext {
    worker_id: u16,
    assigned_agents: Vec<u16>,
    poll_active: bool,
    sweeps: u64,
    doorbells_handled: u64,
    checkpoint_ticks: u64,
}

impl WorkerContext {
    /// Creates a new [`WorkerContext`] for `worker_id` serving `assigned_agents`.
    ///
    /// Rejects partition ID `0` and duplicate partition IDs. Stores the
    /// assigned IDs in sorted ascending order for deterministic iteration and
    /// `O(log n)` membership checks.
    pub fn new(worker_id: u16, mut assigned_agents: Vec<u16>) -> Result<Self, RuntimeError> {
        for &id in &assigned_agents {
            if id == 0 {
                return Err(RuntimeError::InvalidPartitionId(id));
            }
        }
        assigned_agents.sort_unstable();
        for pair in assigned_agents.windows(2) {
            if pair[0] == pair[1] {
                return Err(RuntimeError::DuplicatePartitionId(pair[0]));
            }
        }
        Ok(Self {
            worker_id,
            assigned_agents,
            poll_active: false,
            sweeps: 0,
            doorbells_handled: 0,
            checkpoint_ticks: 0,
        })
    }

    /// Returns this worker's static identifier.
    pub fn worker_id(&self) -> u16 {
        self.worker_id
    }

    /// Returns the sorted slice of agent partition IDs assigned to this worker.
    pub fn assigned_agents(&self) -> &[u16] {
        &self.assigned_agents
    }

    /// Returns `true` if `partition_id` is statically routed to this worker.
    pub fn is_assigned(&self, partition_id: u16) -> bool {
        partition_id != 0 && self.assigned_agents.binary_search(&partition_id).is_ok()
    }

    /// Returns whether this worker currently advertises `poll_active`.
    pub fn poll_active(&self) -> bool {
        self.poll_active
    }

    /// Updates this worker's cached `poll_active` flag.
    pub fn set_poll_active(&mut self, active: bool) {
        self.poll_active = active;
    }

    /// Returns the number of polling sweeps completed by this worker.
    pub fn sweeps(&self) -> u64 {
        self.sweeps
    }

    /// Increments the polling sweep counter (saturating on overflow).
    pub fn record_sweep(&mut self) {
        self.sweeps = self.sweeps.saturating_add(1);
    }

    /// Returns the number of agent doorbells handled by this worker.
    pub fn doorbells_handled(&self) -> u64 {
        self.doorbells_handled
    }

    /// Increments the handled-doorbell counter (saturating on overflow).
    pub fn record_doorbell(&mut self) {
        self.doorbells_handled = self.doorbells_handled.saturating_add(1);
    }

    /// Returns the number of periodic checkpoint service ticks completed by this worker.
    pub fn checkpoint_ticks(&self) -> u64 {
        self.checkpoint_ticks
    }

    /// Increments the checkpoint tick counter (saturating on overflow).
    pub fn record_checkpoint_tick(&mut self) {
        self.checkpoint_ticks = self.checkpoint_ticks.saturating_add(1);
    }

    /// Invokes a periodic [`WorkerTickHook`] (e.g., `CK11` checkpoint service)
    /// for this worker at monotonic timestamp `now_ms`.
    ///
    /// Existing `IO15`/`IT02` callers that do not attach a hook are unaffected.
    pub fn run_tick_hook(&mut self, hook: &mut impl WorkerTickHook, now_ms: u64) {
        hook.on_tick(self, now_ms);
    }
}

/// Optional periodic per-worker tick hook invoked from [`WorkerContext::run_tick_hook`].
///
/// Decouples `runtime.rs` from checkpoint service generics so Partition 0
/// worker loops can attach `CK11` cleanly without pulling object-store, KMS,
/// or coordinator dependencies into existing `IO15`/`IT02` paths.
pub trait WorkerTickHook {
    /// Drives one non-blocking tick at monotonic millisecond timestamp `now_ms`.
    fn on_tick(&mut self, ctx: &mut WorkerContext, now_ms: u64);
}

/// Error returned by copy-then-validate helpers reading from an agent arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyValidateError<E> {
    /// Underlying arena read failed bounds or alignment checks.
    Arena(FrameError),
    /// Offset or span lies outside the permitted arena region.
    InvalidOffset,
    /// Offset does not satisfy required slot alignment.
    Unaligned,
    /// Local validation or decoding failed on the private copied snapshot.
    Validation(E),
}

impl<E: fmt::Display> fmt::Display for CopyValidateError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(err) => write!(f, "arena read failed: {err}"),
            Self::InvalidOffset => f.write_str("offset lies outside permitted arena region"),
            Self::Unaligned => f.write_str("offset is not aligned to required slot boundary"),
            Self::Validation(err) => write!(f, "validation failed: {err}"),
        }
    }
}

impl<E: core::error::Error> core::error::Error for CopyValidateError<E> {}

/// Copies exactly `N` bytes from `arena` at `off` into a private stack array
/// **once**, then invokes `validate` solely on that local copy.
///
/// Enforces the design §3.2 no-double-fetch invariant against concurrent
/// mutation by the agent partition.
pub fn copy_then_validate<const N: usize, T, E>(
    arena: &impl UntypedSliceOps,
    off: usize,
    validate: impl FnOnce(&[u8; N]) -> Result<T, E>,
) -> Result<T, CopyValidateError<E>> {
    let mut local = [0u8; N];
    arena
        .read_bytes(off, &mut local)
        .map_err(CopyValidateError::Arena)?;
    validate(&local).map_err(CopyValidateError::Validation)
}

/// Copies and decodes a [`SnapAck`] from a 128-byte-aligned slot within
/// [`SNAP_CTRL_G2P_DATA`] without double-fetching from `arena`.
pub fn read_snap_ack(
    arena: &impl UntypedSliceOps,
    off: usize,
) -> Result<SnapAck, CopyValidateError<SnapCtrlError>> {
    if !off.is_multiple_of(SNAP_CTRL_G2P_SLOT_SIZE) {
        return Err(CopyValidateError::Unaligned);
    }
    if !SNAP_CTRL_G2P_DATA.contains_range(off, SNAP_ACK_LEN) {
        return Err(CopyValidateError::InvalidOffset);
    }
    copy_then_validate::<SNAP_ACK_LEN, _, _>(arena, off, |raw| SnapAck::decode(raw))
}

/// Copies and decodes a zero-padded [`SnapRevoke`] from a 128-byte-aligned slot
/// within [`SNAP_CTRL_G2P_DATA`] without double-fetching from `arena`.
///
/// Rejects unaligned offsets, offsets outside [`SNAP_CTRL_G2P_DATA`], and
/// nonzero trailing padding bytes past [`SNAP_REVOKE_LEN`].
pub fn read_snap_revoke(
    arena: &impl UntypedSliceOps,
    off: usize,
) -> Result<SnapRevoke, CopyValidateError<SnapCtrlError>> {
    if !off.is_multiple_of(SNAP_CTRL_G2P_SLOT_SIZE) {
        return Err(CopyValidateError::Unaligned);
    }
    if !SNAP_CTRL_G2P_DATA.contains_range(off, SNAP_CTRL_G2P_SLOT_SIZE) {
        return Err(CopyValidateError::InvalidOffset);
    }
    copy_then_validate::<SNAP_CTRL_G2P_SLOT_SIZE, _, _>(arena, off, |raw| {
        if raw[SNAP_REVOKE_LEN..].iter().any(|&b| b != 0) {
            return Err(SnapCtrlError::NonZeroReserved);
        }
        SnapRevoke::decode(&raw[..SNAP_REVOKE_LEN])
    })
}

/// Copies `dst.len()` little-endian `u16` values from `arena` at `off` into the
/// caller-supplied `dst` slice using a fixed stack staging buffer (zero heap
/// allocation), fetching each byte from `arena` exactly once.
///
/// Validates bounds against both `arena.len()` and [`STATIC_DMA_ARENA_SIZE`]
/// before reading so errors leave `dst` unchanged.
pub fn read_u16_array_copy(
    arena: &impl UntypedSliceOps,
    off: usize,
    dst: &mut [u16],
) -> Result<(), FrameError> {
    const CHUNK_U16: usize = 32;
    let byte_len = dst.len().checked_mul(2).ok_or(FrameError::OutOfBounds)?;
    let end = off.checked_add(byte_len).ok_or(FrameError::OutOfBounds)?;
    if end > arena.len() || end > STATIC_DMA_ARENA_SIZE {
        return Err(FrameError::OutOfBounds);
    }
    let mut raw = [0u8; CHUNK_U16 * 2];
    let mut cursor = off;
    for chunk in dst.chunks_mut(CHUNK_U16) {
        let chunk_bytes = chunk.len() * 2;
        arena.read_bytes(cursor, &mut raw[..chunk_bytes])?;
        for (i, slot) in chunk.iter_mut().enumerate() {
            let base = i * 2;
            *slot = u16::from_le_bytes([raw[base], raw[base + 1]]);
        }
        cursor += chunk_bytes;
    }
    Ok(())
}

/// Copies `dst.len()` bytes from `arena` at `off` in a single bounded read,
/// checking both `arena.len()` and [`STATIC_DMA_ARENA_SIZE`].
pub fn copy_bytes_bounded(
    arena: &impl UntypedSliceOps,
    off: usize,
    dst: &mut [u8],
) -> Result<(), FrameError> {
    let end = off.checked_add(dst.len()).ok_or(FrameError::OutOfBounds)?;
    if end > arena.len() || end > STATIC_DMA_ARENA_SIZE {
        return Err(FrameError::OutOfBounds);
    }
    arena.read_bytes(off, dst)
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use frame_api::P0Frame;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, SnapAck, SnapRevoke, SnapRevokeReason, EV_VIRTIO_BLK,
        SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_RING, SNAP_CTRL_P2G_DATA,
    };

    use super::*;

    /// Test wrapper that records `read_bytes` calls and flips the first byte
    /// after the first read to detect any illegal double-fetch.
    struct FlipOnReadArena<'a> {
        inner: &'a MockArenaView,
        reads: Cell<usize>,
    }

    impl<'a> FlipOnReadArena<'a> {
        fn new(inner: &'a MockArenaView) -> Self {
            Self {
                inner,
                reads: Cell::new(0),
            }
        }
    }

    impl UntypedSliceOps for FlipOnReadArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.reads.set(self.reads.get() + 1);
            self.inner.read_bytes(off, dst)?;
            if !dst.is_empty() {
                let mut cur = [0u8; 1];
                self.inner.read_bytes(off, &mut cur)?;
                self.inner.write_bytes(off, &[cur[0] ^ 0xFF])?;
            }
            Ok(())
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
    fn worker_context_validates_routing_and_tracks_counters() {
        assert_eq!(
            WorkerContext::new(0, alloc::vec![0, 1]),
            Err(RuntimeError::InvalidPartitionId(0))
        );
        assert_eq!(
            WorkerContext::new(0, alloc::vec![2, 5, 2]),
            Err(RuntimeError::DuplicatePartitionId(2))
        );

        let mut ctx = WorkerContext::new(1, alloc::vec![7, 3, 5]).unwrap();
        assert_eq!(ctx.worker_id(), 1);
        assert_eq!(ctx.assigned_agents(), &[3, 5, 7]);
        assert!(ctx.is_assigned(3));
        assert!(ctx.is_assigned(5));
        assert!(ctx.is_assigned(7));
        assert!(!ctx.is_assigned(0));
        assert!(!ctx.is_assigned(4));

        assert!(!ctx.poll_active());
        ctx.set_poll_active(true);
        assert!(ctx.poll_active());
        assert_eq!(ctx.sweeps(), 0);
        ctx.record_sweep();
        assert_eq!(ctx.sweeps(), 1);
        assert_eq!(ctx.doorbells_handled(), 0);
        ctx.record_doorbell();
        assert_eq!(ctx.doorbells_handled(), 1);
    }

    #[test]
    fn copy_then_validate_reads_arena_exactly_once() {
        let arena = MockArenaView::with_len(0x4000).unwrap();
        arena.write_bytes(64, &[0x42, 0x10, 0x20, 0x30]).unwrap();
        let wrapper = FlipOnReadArena::new(&arena);

        let val = copy_then_validate::<4, _, ()>(&wrapper, 64, |buf| {
            // Even though `FlipOnReadArena` mutated byte 0 after copying, the
            // validator observes the original private snapshot once.
            assert_eq!(buf, &[0x42, 0x10, 0x20, 0x30]);
            Ok(u32::from_le_bytes(*buf))
        })
        .unwrap();

        assert_eq!(val, 0x3020_1042);
        assert_eq!(wrapper.reads.get(), 1);
    }

    #[test]
    fn read_snap_ack_and_revoke_enforce_bounds_alignment_and_single_fetch() {
        let frame = MockP0Frame::with_arena_size(0, 2, 0x5000).unwrap();
        let arena = frame.agent_arena(1).unwrap();

        let ack = SnapAck::committed([0x11; 16], 12, 34, [0x22; 64]);
        let ack_bytes = ack.encode().unwrap();
        let slot0 = snap_ctrl_g2p_slot_offset(0);
        arena.write_bytes(slot0, &ack_bytes).unwrap();

        // Single-fetch check with FlipOnReadArena.
        let wrapper = FlipOnReadArena::new(arena);
        assert_eq!(read_snap_ack(&wrapper, slot0), Ok(ack));
        assert_eq!(wrapper.reads.get(), 1);

        // Unaligned offset rejected.
        assert_eq!(
            read_snap_ack(arena, slot0 + 64),
            Err(CopyValidateError::Unaligned)
        );
        // Outside SNAP_CTRL_G2P_DATA (e.g., ring header or P2G region) rejected.
        assert_eq!(
            read_snap_ack(arena, SNAP_CTRL_G2P_RING.offset),
            Err(CopyValidateError::InvalidOffset)
        );
        assert_eq!(
            read_snap_ack(arena, SNAP_CTRL_P2G_DATA.offset),
            Err(CopyValidateError::InvalidOffset)
        );
        assert_eq!(
            read_snap_ack(arena, SNAP_CTRL_G2P_DATA.end()),
            Err(CopyValidateError::InvalidOffset)
        );

        // Valid zero-padded SnapRevoke.
        let slot1 = snap_ctrl_g2p_slot_offset(1);
        let revoke = SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: 99,
        };
        let mut padded = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        padded[..SNAP_REVOKE_LEN].copy_from_slice(&revoke.encode());
        arena.write_bytes(slot1, &padded).unwrap();

        let wrapper2 = FlipOnReadArena::new(arena);
        assert_eq!(read_snap_revoke(&wrapper2, slot1), Ok(revoke));
        assert_eq!(wrapper2.reads.get(), 1);

        // Nonzero trailing padding byte inside the 128-byte G2P slot is rejected.
        arena.write_bytes(slot1 + SNAP_REVOKE_LEN, &[1]).unwrap();
        assert_eq!(
            read_snap_revoke(arena, slot1),
            Err(CopyValidateError::Validation(
                SnapCtrlError::NonZeroReserved
            ))
        );
        assert_eq!(
            read_snap_revoke(arena, slot1 + 32),
            Err(CopyValidateError::Unaligned)
        );
        assert_eq!(
            read_snap_revoke(arena, SNAP_CTRL_P2G_DATA.offset),
            Err(CopyValidateError::InvalidOffset)
        );
    }

    #[test]
    fn array_and_bounded_copy_helpers_work_with_mock_p0_frame() {
        let mut frame = MockP0Frame::with_arena_size(0, 2, 1024).unwrap();
        let ctx = WorkerContext::new(0, alloc::vec![1]).unwrap();
        assert!(ctx.is_assigned(1));
        assert!(!ctx.is_assigned(2));

        let arena = frame.agent_arena(1).unwrap();
        arena
            .write_bytes(16, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
            .unwrap();
        let mut small = [0u16; 3];
        read_u16_array_copy(arena, 16, &mut small).unwrap();
        assert_eq!(small, [0x0201, 0x0403, 0x0605]);

        let mut oob = [0xFFFFu16; 2];
        assert_eq!(
            read_u16_array_copy(arena, 1022, &mut oob),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(oob, [0xFFFFu16; 2]);

        // Exercise multi-chunk stack-staged decoding (> 32 u16 elements).
        let mut raw_multi = [0u8; 80];
        for i in 0..40u16 {
            let bytes = (0x1000 + i).to_le_bytes();
            raw_multi[usize::from(i) * 2] = bytes[0];
            raw_multi[usize::from(i) * 2 + 1] = bytes[1];
        }
        arena.write_bytes(64, &raw_multi).unwrap();
        let mut multi = [0u16; 40];
        read_u16_array_copy(arena, 64, &mut multi).unwrap();
        for (i, &val) in multi.iter().enumerate() {
            assert_eq!(val, 0x1000 + i as u16);
        }

        let mut dst = [0u8; 4];
        copy_bytes_bounded(arena, 17, &mut dst).unwrap();
        assert_eq!(dst, [0x02, 0x03, 0x04, 0x05]);
        assert_eq!(
            copy_bytes_bounded(arena, 1022, &mut dst),
            Err(FrameError::OutOfBounds)
        );

        frame.inject_agent_event(1, EV_VIRTIO_BLK).unwrap();
        assert_eq!(frame.injected_events, alloc::vec![(1, EV_VIRTIO_BLK)]);
    }
}
