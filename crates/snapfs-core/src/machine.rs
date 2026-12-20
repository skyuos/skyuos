//! Sans-I/O state machine skeleton for `snapfs-core` (design §4.2).

use core::fmt;
use core::slice;

use crate::types::{BlockId, BlockIoError};

/// Maximum number of effects emitted by a single [`SnapFsMachine::step`] call.
pub const MAX_EFFECTS: usize = 8;

/// Private filler value for unused slots past `len` in [`EffectBatch`].
/// Never exposed by `as_slice`, `iter`, `PartialEq`, or `Debug`.
const UNUSED_EFFECT_SLOT: FsEffect = FsEffect::Flush { op_id: 0 };

/// Fixed-capacity, stack-allocated effect list requiring no heap allocator.
#[derive(Copy, Clone)]
pub struct Effects<T: Copy, const N: usize> {
    items: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> Effects<T, N> {
    /// Creates an empty effect buffer using `fill` for inaccessible backing slots.
    #[inline]
    pub const fn new_filled(fill: T) -> Self {
        Self {
            items: [fill; N],
            len: 0,
        }
    }

    /// Creates an empty effect buffer for types implementing [`Default`].
    #[inline]
    pub fn new() -> Self
    where
        T: Default,
    {
        Self::new_filled(T::default())
    }

    /// Appends `item`, returning `Err(item)` if the buffer is at capacity.
    #[inline]
    pub fn push(&mut self, item: T) -> Result<(), T> {
        if self.len >= N {
            return Err(item);
        }
        self.items[self.len] = item;
        self.len += 1;
        Ok(())
    }

    /// Returns the populated effects as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[T] {
        &self.items[..self.len]
    }

    /// Returns an iterator over the populated effects.
    #[inline]
    pub fn iter(&self) -> slice::Iter<'_, T> {
        self.as_slice().iter()
    }

    /// Returns the number of populated effects.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no effects have been pushed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the maximum capacity `N`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if the buffer cannot accept any more effects.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Removes all effects from the buffer.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<T: Copy + Default, const N: usize> Default for Effects<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy + PartialEq, const N: usize> PartialEq for Effects<T, N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Copy + Eq, const N: usize> Eq for Effects<T, N> {}

impl<T: Copy + fmt::Debug, const N: usize> fmt::Debug for Effects<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a, T: Copy, const N: usize> IntoIterator for &'a Effects<T, N> {
    type Item = &'a T;
    type IntoIter = slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Effect batch returned by [`SnapFsMachine::step`].
pub type EffectBatch = Effects<FsEffect, MAX_EFFECTS>;

/// Input events driving the sans-I/O [`SnapFsMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsEvent {
    /// Begin filesystem initialization on the backing volume.
    Init,
    /// A previously requested block read completed successfully.
    ReadComplete {
        /// Identifier matching [`FsEffect::ReadBlocks::op_id`].
        op_id: u64,
    },
    /// A previously requested block write completed successfully.
    WriteComplete {
        /// Identifier matching [`FsEffect::WriteBlocks::op_id`].
        op_id: u64,
    },
    /// A previously requested flush completed successfully.
    FlushComplete {
        /// Identifier matching [`FsEffect::Flush::op_id`].
        op_id: u64,
    },
    /// An underlying block I/O or flush operation failed.
    IoFailed(BlockIoError),
    /// Periodic housekeeping / group-commit timer tick.
    Tick,
}

/// Output effects requested by the sans-I/O [`SnapFsMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsEffect {
    /// Request reading `block_count` contiguous 4 KiB blocks from `start`.
    ReadBlocks {
        /// Caller-tracked operation identifier.
        op_id: u64,
        /// Starting 4 KiB logical block offset.
        start: BlockId,
        /// Number of 4 KiB blocks to read.
        block_count: u32,
    },
    /// Request writing `block_count` contiguous 4 KiB blocks starting at `start`.
    WriteBlocks {
        /// Caller-tracked operation identifier.
        op_id: u64,
        /// Starting 4 KiB logical block offset.
        start: BlockId,
        /// Number of 4 KiB blocks to write.
        block_count: u32,
    },
    /// Request flushing all prior writes to durable storage.
    Flush {
        /// Caller-tracked operation identifier.
        op_id: u64,
    },
    /// Signals that the volume has permanently entered the failed state.
    VolumeFailed(BlockIoError),
}

/// Lifecycle state of [`SnapFsMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MachineState {
    /// Initial state before [`FsEvent::Init`] has been processed.
    Uninitialized,
    /// Operational state ready to service filesystem events.
    Ready,
    /// Sticky failed state entered on [`FsEvent::IoFailed`].
    Failed(BlockIoError),
}

/// Deterministic sans-I/O state machine skeleton for SnapFS.
///
/// Subsequent M1 tasks extend this transducer with uberblock recovery, TXG
/// commit sequencing, intent-log replay, and send-hold lifecycle effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapFsMachine {
    state: MachineState,
}

impl SnapFsMachine {
    /// Creates a new state machine in [`MachineState::Uninitialized`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: MachineState::Uninitialized,
        }
    }

    /// Returns the current lifecycle state.
    #[inline]
    pub const fn state(&self) -> MachineState {
        self.state
    }

    /// Advances the state machine in response to `event` and returns the
    /// resulting stack-allocated batch of I/O effects.
    ///
    /// Once [`FsEvent::IoFailed`] transitions the machine into
    /// [`MachineState::Failed`], the failure is sticky: all subsequent events
    /// preserve the original error and emit no effects.
    pub fn step(&mut self, event: FsEvent) -> EffectBatch {
        let mut effects = Effects::new_filled(UNUSED_EFFECT_SLOT);

        if matches!(self.state, MachineState::Failed(_)) {
            return effects;
        }

        if let FsEvent::IoFailed(err) = event {
            self.state = MachineState::Failed(err);
            let _ = effects.push(FsEffect::VolumeFailed(err));
            return effects;
        }

        if matches!(
            (self.state, event),
            (MachineState::Uninitialized, FsEvent::Init)
        ) {
            self.state = MachineState::Ready;
        }

        effects
    }
}

impl Default for SnapFsMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effects_fixed_capacity_operations() {
        let mut fx: Effects<u32, 3> = Effects::new();
        assert!(fx.is_empty());
        assert_eq!(fx.len(), 0);
        assert_eq!(fx.capacity(), 3);
        assert!(!fx.is_full());

        assert_eq!(fx.push(10), Ok(()));
        assert_eq!(fx.push(20), Ok(()));
        assert_eq!(fx.push(30), Ok(()));
        assert!(fx.is_full());
        assert_eq!(fx.push(40), Err(40));
        assert_eq!(fx.as_slice(), &[10, 20, 30]);

        let mut sum = 0;
        for v in &fx {
            sum += *v;
        }
        assert_eq!(sum, 60);

        let mut other: Effects<u32, 3> = Effects::new_filled(999);
        assert_eq!(other.as_slice(), &[]);
        other.push(10).unwrap();
        other.push(20).unwrap();
        other.push(30).unwrap();
        assert_eq!(fx, other);

        fx.clear();
        assert!(fx.is_empty());
        assert_eq!(fx.as_slice(), &[]);
        assert_ne!(fx, other);
    }

    #[test]
    fn machine_init_and_ready_transitions() {
        let mut m = SnapFsMachine::default();
        assert_eq!(m.state(), MachineState::Uninitialized);

        // Events prior to Init leave state Uninitialized and emit nothing.
        assert!(m.step(FsEvent::Tick).is_empty());
        assert_eq!(m.state(), MachineState::Uninitialized);

        // Init moves Uninitialized -> Ready.
        let fx = m.step(FsEvent::Init);
        assert!(fx.is_empty());
        assert_eq!(m.state(), MachineState::Ready);

        // Repeated Init and completion/tick events remain Ready.
        for ev in [
            FsEvent::Init,
            FsEvent::ReadComplete { op_id: 1 },
            FsEvent::WriteComplete { op_id: 2 },
            FsEvent::FlushComplete { op_id: 3 },
            FsEvent::Tick,
        ] {
            assert!(m.step(ev).is_empty());
            assert_eq!(m.state(), MachineState::Ready);
        }
    }

    #[test]
    fn machine_io_failed_is_sticky() {
        let mut m = SnapFsMachine::new();
        assert_eq!(m.step(FsEvent::Init).as_slice(), &[]);

        let fx = m.step(FsEvent::IoFailed(BlockIoError::IoError));
        assert_eq!(
            fx.as_slice(),
            &[FsEffect::VolumeFailed(BlockIoError::IoError)]
        );
        assert_eq!(m.state(), MachineState::Failed(BlockIoError::IoError));

        // Subsequent events—including Init and another IoFailed—preserve the
        // original error and emit no effects.
        for ev in [
            FsEvent::Init,
            FsEvent::ReadComplete { op_id: 1 },
            FsEvent::WriteComplete { op_id: 2 },
            FsEvent::FlushComplete { op_id: 3 },
            FsEvent::Tick,
            FsEvent::IoFailed(BlockIoError::OutOfBounds),
        ] {
            assert!(m.step(ev).is_empty());
            assert_eq!(m.state(), MachineState::Failed(BlockIoError::IoError));
        }
    }

    #[test]
    fn machine_io_failed_before_init_is_also_sticky() {
        let mut m = SnapFsMachine::new();
        let fx = m.step(FsEvent::IoFailed(BlockIoError::NotSupported));
        assert_eq!(
            fx.as_slice(),
            &[FsEffect::VolumeFailed(BlockIoError::NotSupported)]
        );
        assert_eq!(m.state(), MachineState::Failed(BlockIoError::NotSupported));

        assert!(m.step(FsEvent::Init).is_empty());
        assert_eq!(m.state(), MachineState::Failed(BlockIoError::NotSupported));
    }

    #[test]
    fn effect_variants_carry_expected_fields() {
        let mut batch: EffectBatch = Effects::new_filled(UNUSED_EFFECT_SLOT);
        let read = FsEffect::ReadBlocks {
            op_id: 7,
            start: BlockId::new(32),
            block_count: 4,
        };
        let write = FsEffect::WriteBlocks {
            op_id: 8,
            start: BlockId::new(2080),
            block_count: 2,
        };
        let flush = FsEffect::Flush { op_id: 9 };

        batch.push(read).unwrap();
        batch.push(write).unwrap();
        batch.push(flush).unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.as_slice(), &[read, write, flush]);
    }
}
