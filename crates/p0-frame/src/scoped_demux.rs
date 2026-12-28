//! Shared, `#![no_std]`, zero-`unsafe` bounce-I/O completion demultiplexer and
//! single-owner `Rc<RefCell<ScopedIoOwner>>` frame wrapper for Partition 0.
//!
//! Eliminates raw-pointer aliasing between block-read bounce progress and
//! synchronous network polling by acquiring `RefCell::borrow_mut` /
//! `try_borrow_mut` strictly per method call and dropping the `RefMut` before
//! returning.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use frame_api::{AgentArenaSlot, BounceStagingRange, FrameError, P0Frame};
use hv_abi::{
    AttestationReq, BounceIoComp, BounceIoDesc, PartitionLoadSpec, PartitionOp, SnapCommitAckNotice,
};

/// Logical completion ring target sharing Partition 0's bounce-I/O poll queue.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DemuxTarget {
    /// Upstream `virtio-blk` completions.
    Blk,
    /// Upstream `virtio-net` completions.
    Net,
}

/// Separate FIFO queues demultiplexing block and network bounce completions
/// polled from a single [`P0Frame`].
pub struct BounceDemuxQueues {
    net_device_id: Option<u16>,
    device_from_req_id: fn(u64) -> u16,
    /// Pending block completions.
    pub blk: VecDeque<BounceIoComp>,
    /// Pending network completions.
    pub net: VecDeque<BounceIoComp>,
}

impl BounceDemuxQueues {
    /// Creates an empty completion demultiplexer.
    ///
    /// When `net_device_id` is `Some(dev)`, completions whose
    /// `device_from_req_id(comp.req_id) == dev` route to `self.net`; all
    /// others route to `self.blk`.
    pub const fn new(net_device_id: Option<u16>, device_from_req_id: fn(u64) -> u16) -> Self {
        Self {
            net_device_id,
            device_from_req_id,
            blk: VecDeque::new(),
            net: VecDeque::new(),
        }
    }

    /// Drains all currently ready bounce completions from `inner` into `self.blk`
    /// and `self.net`.
    pub fn refill_from<F: P0Frame>(&mut self, inner: &mut F) -> Result<(), FrameError> {
        let mut tmp = [BounceIoComp::default(); 64];
        loop {
            let n = usize::from(inner.poll_bounce_io(&mut tmp)?).min(tmp.len());
            if n == 0 {
                break;
            }
            for &comp in &tmp[..n] {
                if self.net_device_id == Some((self.device_from_req_id)(comp.req_id)) {
                    self.net.push_back(comp);
                } else {
                    self.blk.push_back(comp);
                }
            }
            if n < tmp.len() {
                break;
            }
        }
        Ok(())
    }

    /// Pops up to `out.len()` completions for `target` without polling `inner`.
    pub fn drain_target(&mut self, target: DemuxTarget, out: &mut [BounceIoComp]) -> u16 {
        let src = match target {
            DemuxTarget::Blk => &mut self.blk,
            DemuxTarget::Net => &mut self.net,
        };
        let mut n = 0usize;
        while n < out.len() {
            let Some(comp) = src.pop_front() else {
                break;
            };
            out[n] = comp;
            n += 1;
        }
        n as u16
    }
}

/// Borrowing [`P0Frame`] view exposing strictly one [`DemuxTarget`] completion queue.
pub struct DemuxFrame<'a, F: P0Frame> {
    /// Underlying frame used for hypercalls and bounce submissions.
    pub inner: &'a mut F,
    /// Shared block/net demultiplexer queues.
    pub queues: &'a mut BounceDemuxQueues,
    /// Completion queue drained by [`P0Frame::poll_bounce_io`].
    pub target: DemuxTarget,
}

impl<F: P0Frame> P0Frame for DemuxFrame<'_, F> {
    type ArenaView = F::ArenaView;
    type StagingView = F::StagingView;

    fn worker_id(&self) -> u16 {
        self.inner.worker_id()
    }
    fn agent_count(&self) -> u16 {
        self.inner.agent_count()
    }
    fn agent_ids(&self) -> &[u16] {
        self.inner.agent_ids()
    }
    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
        self.inner.agent_arena(partition_id)
    }
    fn bounce_staging_range(&self) -> BounceStagingRange {
        self.inner.bounce_staging_range()
    }
    fn bounce_staging_view(&self) -> &Self::StagingView {
        self.inner.bounce_staging_view()
    }
    fn take_pending_events(&mut self) -> u32 {
        self.inner.take_pending_events()
    }
    fn set_poll_active(&mut self, active: bool) {
        self.inner.set_poll_active(active);
    }
    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError> {
        self.inner.inject_agent_event(target_partition, event_mask)
    }
    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
        self.inner.submit_bounce_io(descs)
    }
    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
        self.queues.refill_from(self.inner)?;
        Ok(self.queues.drain_target(self.target, out))
    }
    fn poll_snap_commit_acks(
        &mut self,
        out: &mut [SnapCommitAckNotice],
    ) -> Result<u16, FrameError> {
        self.inner.poll_snap_commit_acks(out)
    }
    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError> {
        self.inner.request_attestation(req, resp_buf)
    }
    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError> {
        self.inner.partition_control(target_partition, op, arg)
    }
    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
        self.inner.console_write(agent_partition, bytes)
    }
    fn arm_timer(&mut self, deadline_ns: u64) {
        self.inner.arm_timer(deadline_ns);
    }
    fn poll_or_halt(&mut self) {
        self.inner.poll_or_halt();
    }
    fn monotonic_ns(&self) -> u64 {
        self.inner.monotonic_ns()
    }
}

/// Single owner combining a [`P0Frame`], [`BounceDemuxQueues`], and network
/// runtime state behind a reentrancy guard.
pub struct ScopedIoOwner<F: P0Frame, N> {
    /// Owned hypercall frame.
    pub frame: F,
    /// Shared block/net completion queues.
    pub queues: BounceDemuxQueues,
    /// Network runtime state (e.g. `Option<NetRuntime>`).
    pub net: N,
    pumping: bool,
}

impl<F: P0Frame, N> ScopedIoOwner<F, N> {
    /// Creates a new single-owner I/O container.
    pub const fn new(frame: F, queues: BounceDemuxQueues, net: N) -> Self {
        Self {
            frame,
            queues,
            net,
            pumping: false,
        }
    }

    /// Runs `pump` with exclusive borrows of `frame`, `queues`, and `net`,
    /// suppressing reentrant calls and returning `None` if a pump is already active.
    pub fn run_pump<R>(
        &mut self,
        pump: impl FnOnce(&mut F, &mut BounceDemuxQueues, &mut N) -> R,
    ) -> Option<R> {
        if self.pumping {
            return None;
        }
        self.pumping = true;
        let out = pump(&mut self.frame, &mut self.queues, &mut self.net);
        self.pumping = false;
        Some(out)
    }
}

/// Safe single-owner [`P0Frame`] handle backed by `Rc<RefCell<ScopedIoOwner<F, N>>>`.
///
/// Acquires `RefCell::borrow_mut` strictly per method call and drops the borrow
/// before returning so block-read callbacks and network polling can never create
/// aliased `&mut` references.
pub struct ScopedDemuxFrame<F: P0Frame, N, A, S> {
    io: Rc<RefCell<ScopedIoOwner<F, N>>>,
    worker_id: u16,
    agent_ids: Vec<u16>,
    arenas: Vec<(u16, A)>,
    staging_range: BounceStagingRange,
    staging_view: S,
}

impl<F: P0Frame, N, A, S> ScopedDemuxFrame<F, N, A, S> {
    /// Constructs a new [`ScopedDemuxFrame`] wrapping `io` with cached immutable
    /// arena and staging metadata.
    pub fn new(
        io: Rc<RefCell<ScopedIoOwner<F, N>>>,
        worker_id: u16,
        agent_ids: Vec<u16>,
        arenas: Vec<AgentArenaSlot<A>>,
        staging_range: BounceStagingRange,
        staging_view: S,
    ) -> Self {
        let arenas = arenas
            .into_iter()
            .map(|slot| (slot.partition_id, slot.view))
            .collect();
        Self {
            io,
            worker_id,
            agent_ids,
            arenas,
            staging_range,
            staging_view,
        }
    }

    /// Returns a cloned handle to the shared [`ScopedIoOwner`] cell.
    pub fn owner(&self) -> Rc<RefCell<ScopedIoOwner<F, N>>> {
        Rc::clone(&self.io)
    }

    /// Attempts to borrow the owner, poll/halt the frame, and invoke
    /// [`ScopedIoOwner::run_pump`]. Returns `false` if the owner is already
    /// mutably borrowed or a pump is already in progress.
    pub fn poll_and_pump(
        &mut self,
        pump: impl FnOnce(&mut F, &mut BounceDemuxQueues, &mut N),
    ) -> bool {
        let Ok(mut owner) = self.io.try_borrow_mut() else {
            return false;
        };
        owner.frame.poll_or_halt();
        owner.run_pump(pump).is_some()
    }
}

impl<F: P0Frame, N, A: frame_api::UntypedSliceOps, S: frame_api::UntypedSliceOps> P0Frame
    for ScopedDemuxFrame<F, N, A, S>
{
    type ArenaView = A;
    type StagingView = S;

    fn worker_id(&self) -> u16 {
        self.worker_id
    }
    fn agent_count(&self) -> u16 {
        self.agent_ids.len() as u16
    }
    fn agent_ids(&self) -> &[u16] {
        &self.agent_ids
    }
    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
        self.arenas
            .iter()
            .find_map(|(id, arena)| (*id == partition_id).then_some(arena))
    }
    fn bounce_staging_range(&self) -> BounceStagingRange {
        self.staging_range
    }
    fn bounce_staging_view(&self) -> &Self::StagingView {
        &self.staging_view
    }
    fn take_pending_events(&mut self) -> u32 {
        self.io.borrow_mut().frame.take_pending_events()
    }
    fn set_poll_active(&mut self, active: bool) {
        self.io.borrow_mut().frame.set_poll_active(active);
    }
    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError> {
        self.io
            .borrow_mut()
            .frame
            .inject_agent_event(target_partition, event_mask)
    }
    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
        self.io.borrow_mut().frame.submit_bounce_io(descs)
    }
    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
        let mut owner = self.io.borrow_mut();
        let ScopedIoOwner { frame, queues, .. } = &mut *owner;
        let mut demux = DemuxFrame {
            inner: frame,
            queues,
            target: DemuxTarget::Blk,
        };
        demux.poll_bounce_io(out)
    }
    fn poll_snap_commit_acks(
        &mut self,
        out: &mut [SnapCommitAckNotice],
    ) -> Result<u16, FrameError> {
        self.io.borrow_mut().frame.poll_snap_commit_acks(out)
    }
    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError> {
        self.io
            .borrow_mut()
            .frame
            .request_attestation(req, resp_buf)
    }
    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError> {
        self.io
            .borrow_mut()
            .frame
            .partition_control(target_partition, op, arg)
    }
    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
        self.io
            .borrow_mut()
            .frame
            .console_write(agent_partition, bytes)
    }
    fn arm_timer(&mut self, deadline_ns: u64) {
        self.io.borrow_mut().frame.arm_timer(deadline_ns);
    }
    fn poll_or_halt(&mut self) {
        self.io.borrow_mut().frame.poll_or_halt();
    }
    fn monotonic_ns(&self) -> u64 {
        self.io.borrow().frame.monotonic_ns()
    }
}
