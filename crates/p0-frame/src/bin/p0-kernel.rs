//! Bare-metal static `ET_EXEC` ELF64 entry binary for SkyuOS Partition 0 (`IT02`).
//!
//! Wires [`BareMetalP0Frame`], [`BlockHarvester`] with
//! `VolumeCrypto<FixedKeyTestProvider>`, [`UpstreamBlkDriver`], [`BlkBackend`],
//! optional upstream `virtio-net` forwarding (`VirtioNetBackend` ->
//! `L3Forwarder` + `ArpCache` + `GroTable` + `UpstreamNetDriver`), and
//! [`ConsoleDrainer`] into a cooperative single-worker loop.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[allow(unexpected_cfgs)]
mod p0_entry {
    extern crate alloc;

    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::mem::{align_of, size_of};
    use core::panic::PanicInfo;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    use alloc::boxed::Box;
    use frame_api::{AgentArenaSlot, BounceStagingRange, FrameError, P0Frame, UntypedSliceOps};
    use hv_abi::{
        AttestationReq, BounceIoComp, BounceIoDesc, P0BootInfo, PartitionLoadSpec, PartitionOp,
        SnapCommitAckNotice, VcpuSharedState, EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
        VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
    };
    use p0_frame::{BareMetalP0Frame, RawArenaView, RawBounceStagingView};
    #[cfg(feature = "test-console")]
    use partition0_io::{
        build_coord_attest_request, execute_signed_acquire_writer, prepare_acquire_writer,
        prepare_coord_attestation_req, AttestationProtocolTag, BootIdentity,
        CheckpointServiceConfig, CoordinatorGrantSigner, EvidencePolicy, KmsClient,
        MockCoordAttestationVerifier, MockCoordinator, MockKms, MockObjectStore, PoolLayout,
        ServiceAgentConfig, TenantId, TestEvidenceSigner, TestEvidenceVerifier, DEFAULT_LOG_BLOCKS,
    };
    use partition0_io::{
        decode_rx_frame_into_with_mtu, desc_id_device, read_agent_exit_status, seed_global_bytes,
        AgentId, ArpCache, ArpConfig, ArpProcessOutcome, BlkBackend, BlockHarvester,
        CheckpointService, CheckpointServiceError, ClientDriver, ConsoleDrainer, CoordClock,
        Coordinator, CoordinatorClient, CoordinatorSession, DemuxDestination, DeviceSplitRing,
        EgressPolicy, EgressRule, EntropySource, ForwarderConfig, GroConfig, GroTable,
        HarvesterConfig, InboundOutcome, Ipv4Cidr, KmsClock, L3Forwarder, L4Proto, NetIoKind,
        ObjectStore, OutboundArpOutcome, P0NetEndpoint, P0NetError, P0NetTransport, PortRange,
        S3ObjectStore, TenantDekTable, TxPollResult, UpstreamBlkConfig, UpstreamBlkDriver,
        UpstreamNetConfig, UpstreamNetDemux, UpstreamNetDriver, VirtioNetBackend, VirtioNetHdr,
        VolumeCrypto, VolumeCryptoError, VolumeExtent, VolumeTable, WorkerContext, WorkerTickHook,
        DEFAULT_PORT_RANGE_END, DEFAULT_PORT_RANGE_START, ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4,
        REQUIRED_UPSTREAM_BLK_FEATURES, VIRTIO_NET_HDR_LEN,
    };
    #[cfg(all(feature = "test-console", it06b_has_test_ca))]
    use partition0_io::{
        seeded_crypto_provider, AttestationEvidence, AwsCredentials, CoordAttestError,
        CoordClientConfig, CoordEvidenceProvider, P0NetConfig, P0TlsConfig, S3Config,
    };

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../p0-kernel.ld");

    /// Static heap size for `p0-kernel` (6 MiB).
    const P0_HEAP_SIZE: usize = 6 * 1024 * 1024;

    /// Disjoint staging layout used when `info.net_enabled != 0`.
    const NET_MIN_STAGING_LEN: usize = 1024 * 1024;
    const BLK_STAGING_LIMIT: usize = 512 * 1024;
    const NET_TX_STAGING_OFF: usize = 512 * 1024;
    const NET_TX_STAGING_LEN: usize = 256 * 1024;
    const NET_RX_STAGING_OFF: usize = 768 * 1024;
    const NET_RX_SLOT_LEN: usize = 4096;
    const NET_RX_SLOTS: usize = 8;
    const MAX_PENDING_TX_QUEUE: usize = 64;
    const MAX_PENDING_TX_BYTES: usize = 256 * 1024;

    const _: () = {
        assert!(BLK_STAGING_LIMIT == NET_TX_STAGING_OFF);
        assert!(NET_TX_STAGING_OFF + NET_TX_STAGING_LEN == NET_RX_STAGING_OFF);
        assert!(NET_RX_STAGING_OFF + NET_RX_SLOTS * NET_RX_SLOT_LEN <= NET_MIN_STAGING_LEN);
    };

    #[repr(C)]
    struct FreeBlock {
        size: usize,
        next: *mut FreeBlock,
    }

    const MIN_BLOCK_SIZE: usize = size_of::<FreeBlock>();
    const MIN_BLOCK_ALIGN: usize = align_of::<FreeBlock>();

    struct AllocState {
        cursor: usize,
        free_head: *mut FreeBlock,
    }

    /// Minimal single-vCPU bump + address-ordered coalescing free-list allocator.
    #[repr(C, align(4096))]
    struct P0Heap<const N: usize> {
        buf: UnsafeCell<[u8; N]>,
        state: UnsafeCell<AllocState>,
        in_use: AtomicBool,
    }

    // SAFETY: Access to `buf` and `state` is serialized by `in_use`.
    unsafe impl<const N: usize> Sync for P0Heap<N> {}

    impl<const N: usize> P0Heap<N> {
        const fn new() -> Self {
            Self {
                buf: UnsafeCell::new([0u8; N]),
                state: UnsafeCell::new(AllocState {
                    cursor: 0,
                    free_head: ptr::null_mut(),
                }),
                in_use: AtomicBool::new(false),
            }
        }

        fn block_size(layout: Layout) -> Option<usize> {
            let align = layout.align().max(MIN_BLOCK_ALIGN);
            let padded = layout.size().max(MIN_BLOCK_SIZE).checked_add(align - 1)?;
            let rounded = padded & !(align - 1);
            if rounded < MIN_BLOCK_SIZE {
                Some(MIN_BLOCK_SIZE)
            } else {
                Some(rounded)
            }
        }
    }

    // SAFETY: Single-vCPU allocator guarded by `in_use` Acquire/Release flag.
    unsafe impl<const N: usize> GlobalAlloc for P0Heap<N> {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if self
                .in_use
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return ptr::null_mut();
            }
            let ret = (|| {
                let Some(size) = Self::block_size(layout) else {
                    return ptr::null_mut();
                };
                let align = layout.align().max(MIN_BLOCK_ALIGN);
                // SAFETY: Exclusive access held via `in_use`.
                let state = unsafe { &mut *self.state.get() };
                // First-fit search on address-ordered free list.
                let mut prev: *mut FreeBlock = ptr::null_mut();
                let mut cur = state.free_head;
                while !cur.is_null() {
                    let cur_addr = cur as usize;
                    // SAFETY: `cur` is a valid free-list node inside `self.buf`.
                    let cur_size = unsafe { (*cur).size };
                    let cur_next = unsafe { (*cur).next };
                    if cur_addr.is_multiple_of(align) && cur_size >= size {
                        let rem = cur_size - size;
                        let next_node = if rem >= MIN_BLOCK_SIZE {
                            let tail = (cur_addr + size) as *mut FreeBlock;
                            // SAFETY: `tail` is aligned to `MIN_BLOCK_ALIGN` and inside `cur`.
                            unsafe {
                                (*tail).size = rem;
                                (*tail).next = cur_next;
                            }
                            tail
                        } else {
                            cur_next
                        };
                        if prev.is_null() {
                            state.free_head = next_node;
                        } else {
                            // SAFETY: `prev` is a valid free-list node.
                            unsafe { (*prev).next = next_node };
                        }
                        return cur as *mut u8;
                    }
                    prev = cur;
                    cur = cur_next;
                }
                // Fall back to bump tail.
                let base = self.buf.get() as usize;
                let Some(raw) = base.checked_add(state.cursor) else {
                    return ptr::null_mut();
                };
                let Some(aligned) = raw.checked_add(align - 1).map(|v| v & !(align - 1)) else {
                    return ptr::null_mut();
                };
                let Some(end) = aligned.checked_add(size) else {
                    return ptr::null_mut();
                };
                if end - base > N {
                    return ptr::null_mut();
                }
                state.cursor = end - base;
                aligned as *mut u8
            })();
            self.in_use.store(false, Ordering::Release);
            ret
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() {
                return;
            }
            if self
                .in_use
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
            if let Some(size) = Self::block_size(layout) {
                let addr = ptr as usize;
                let base = self.buf.get() as usize;
                if addr >= base
                    && addr.is_multiple_of(MIN_BLOCK_ALIGN)
                    && addr.checked_add(size).is_some_and(|end| end - base <= N)
                {
                    let end = addr + size;
                    // SAFETY: Exclusive access held via `in_use`.
                    let state = unsafe { &mut *self.state.get() };
                    let mut prev: *mut FreeBlock = ptr::null_mut();
                    let mut cur = state.free_head;
                    while !cur.is_null() && (cur as usize) < addr {
                        prev = cur;
                        // SAFETY: `cur` is a valid free-list node.
                        cur = unsafe { (*cur).next };
                    }
                    let node = ptr as *mut FreeBlock;
                    // SAFETY: `ptr` is valid, aligned, and disjoint from live allocations.
                    unsafe {
                        (*node).size = size;
                        (*node).next = cur;
                        if !cur.is_null() && end == cur as usize {
                            (*node).size = (*node).size.saturating_add((*cur).size);
                            (*node).next = (*cur).next;
                        }
                        if !prev.is_null() {
                            let prev_end = (prev as usize).saturating_add((*prev).size);
                            if prev_end == addr {
                                (*prev).size = (*prev).size.saturating_add((*node).size);
                                (*prev).next = (*node).next;
                            } else {
                                (*prev).next = node;
                            }
                        } else {
                            state.free_head = node;
                        }
                    }
                }
            }
            self.in_use.store(false, Ordering::Release);
        }
    }

    #[global_allocator]
    static P0_HEAP: P0Heap<P0_HEAP_SIZE> = P0Heap::new();

    #[cfg(feature = "test-console")]
    fn emit_p0_msg(frame: &mut ScopedP0Frame, msg: &[u8]) {
        let _ = frame.console_write(1, msg);
    }

    #[cfg(not(feature = "test-console"))]
    fn emit_p0_msg(_frame: &mut ScopedP0Frame, _msg: &[u8]) {}

    #[cfg(feature = "test-console")]
    fn emit_p0_fmt(frame: &mut ScopedP0Frame, args: core::fmt::Arguments<'_>) {
        use core::fmt::Write;
        struct FixedBuf {
            buf: [u8; 256],
            len: usize,
        }
        impl Write for FixedBuf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.buf.len().saturating_sub(self.len));
                self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                self.len += take;
                Ok(())
            }
        }
        let mut out = FixedBuf {
            buf: [0u8; 256],
            len: 0,
        };
        let _ = out.write_fmt(args);
        if out.len > 0 {
            let _ = frame.console_write(1, &out.buf[..out.len]);
        }
    }

    #[cfg(not(feature = "test-console"))]
    fn emit_p0_fmt(_frame: &mut ScopedP0Frame, _args: core::fmt::Arguments<'_>) {}

    #[cfg(feature = "test-console")]
    fn format_exit_line(code: i32, out: &mut [u8; 64]) -> usize {
        const PREFIX: &[u8] = b"p0-kernel: agent 1 exited with status ";
        let mut pos = PREFIX.len();
        out[..pos].copy_from_slice(PREFIX);
        let mut val = if code < 0 {
            out[pos] = b'-';
            pos += 1;
            code.unsigned_abs()
        } else {
            code as u32
        };
        let mut digits = [0u8; 10];
        let mut dlen = 0usize;
        if val == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while val > 0 {
                digits[dlen] = b'0' + (val % 10) as u8;
                val /= 10;
                dlen += 1;
            }
        }
        while dlen > 0 {
            dlen -= 1;
            out[pos] = digits[dlen];
            pos += 1;
        }
        out[pos] = b'\n';
        pos += 1;
        pos
    }

    // ---- Completion demultiplexer so blk and net share BounceIoPoll cleanly ----

    struct BounceDemuxQueues {
        net_device_id: Option<u16>,
        blk: VecDeque<BounceIoComp>,
        net: VecDeque<BounceIoComp>,
    }

    impl BounceDemuxQueues {
        const fn new(net_device_id: Option<u16>) -> Self {
            Self {
                net_device_id,
                blk: VecDeque::new(),
                net: VecDeque::new(),
            }
        }

        fn refill_from(&mut self, inner: &mut BareMetalP0Frame<'_>) -> Result<(), FrameError> {
            let mut tmp = [BounceIoComp::default(); 64];
            loop {
                let n = usize::from(inner.poll_bounce_io(&mut tmp)?).min(tmp.len());
                if n == 0 {
                    break;
                }
                for &comp in &tmp[..n] {
                    if self.net_device_id == Some(desc_id_device(comp.req_id)) {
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
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    #[allow(dead_code)]
    enum DemuxTarget {
        Blk,
        Net,
    }

    struct DemuxFrame<'a, 'b> {
        inner: &'a mut BareMetalP0Frame<'b>,
        queues: &'a mut BounceDemuxQueues,
        target: DemuxTarget,
    }

    impl<'b> P0Frame for DemuxFrame<'_, 'b> {
        type ArenaView = RawArenaView;
        type StagingView = RawBounceStagingView;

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
            let src = match self.target {
                DemuxTarget::Blk => &mut self.queues.blk,
                DemuxTarget::Net => &mut self.queues.net,
            };
            let mut n = 0usize;
            while n < out.len() {
                let Some(comp) = src.pop_front() else {
                    break;
                };
                out[n] = comp;
                n += 1;
            }
            Ok(n as u16)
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

    // ---- Optional upstream virtio-net forwarding pipeline ----

    enum PendingTxItem {
        RawEth(Vec<u8>),
        Ipv4 {
            eth_src: [u8; 6],
            eth_dst: [u8; 6],
            hdr: VirtioNetHdr,
            l3_payload: Vec<u8>,
        },
    }

    const MAX_P0_NET_QUEUE: usize = 64;
    const MAX_P0_NET_QUEUE_BYTES: usize = 256 * 1024;
    /// S3 and Coordinator use disjoint ephemeral ports strictly above
    /// `DEFAULT_PORT_RANGE_END` (`60_000`) so agent NAPT replies never collide.
    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    const S3_EPHEMERAL_PORT_START: u16 = 60_001;
    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    const S3_EPHEMERAL_PORT_END: u16 = 62_767;
    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    const COORD_EPHEMERAL_PORT_START: u16 = 62_768;
    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    const COORD_EPHEMERAL_PORT_END: u16 = 65_535;
    /// Bounded P0 staged ciphertext limit so staging fits comfortably in P0's heap.
    #[cfg_attr(not(feature = "test-console"), allow(dead_code))]
    const P0_MAX_STAGED_BYTES: usize = 2 * 1024 * 1024;
    /// Default wall-clock Unix epoch floor for TLS certificate validity.
    const DEFAULT_NOW_UNIX_SECS: u64 = 1_766_800_000;

    use alloc::rc::Rc;
    use core::cell::RefCell;

    struct P0IoOwner {
        frame: BareMetalP0Frame<'static>,
        queues: BounceDemuxQueues,
        net_rt: Option<NetRuntime>,
        agent_arena_va: u64,
        agent_arena_len: usize,
        now_unix_base: u64,
        pumping: bool,
    }

    impl P0IoOwner {
        fn pump_net(&mut self) {
            if self.pumping {
                return;
            }
            if let Some(ref mut rt) = self.net_rt {
                self.pumping = true;
                rt.pump(
                    &mut self.frame,
                    &mut self.queues,
                    self.agent_arena_va,
                    self.agent_arena_len,
                );
                self.pumping = false;
            }
        }

        fn now_ns(&mut self) -> u64 {
            self.frame.monotonic_ns()
        }

        fn now_unix_secs(&mut self) -> u64 {
            let mono = self.frame.monotonic_ns();
            self.now_unix_base.saturating_add(mono / 1_000_000_000)
        }

        fn poll_or_halt(&mut self) {
            self.frame.poll_or_halt();
        }
    }

    /// Safe, single-owner `P0Frame` wrapper that acquires `RefCell::try_borrow_mut`
    /// strictly per method call and drops the borrow before returning — ZERO raw
    /// pointers, ZERO `transmute`, ZERO aliased `&mut` references.
    struct ScopedP0Frame {
        io: Rc<RefCell<P0IoOwner>>,
        worker_id: u16,
        agent_count: u16,
        agent_ids: &'static [u16],
        arena_view: RawArenaView,
        staging_range: BounceStagingRange,
        staging_view: RawBounceStagingView,
    }

    impl ScopedP0Frame {
        fn poll_and_pump_net(&mut self) {
            if let Ok(mut owner) = self.io.try_borrow_mut() {
                owner.poll_or_halt();
                owner.pump_net();
            }
        }
    }

    impl P0Frame for ScopedP0Frame {
        type ArenaView = RawArenaView;
        type StagingView = RawBounceStagingView;

        fn worker_id(&self) -> u16 {
            self.worker_id
        }
        fn agent_count(&self) -> u16 {
            self.agent_count
        }
        fn agent_ids(&self) -> &[u16] {
            self.agent_ids
        }
        fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
            if partition_id == 1 {
                Some(&self.arena_view)
            } else {
                None
            }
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
            let P0IoOwner { frame, queues, .. } = &mut *owner;
            queues.refill_from(frame)?;
            let mut n = 0usize;
            while n < out.len() {
                let Some(comp) = queues.blk.pop_front() else {
                    break;
                };
                out[n] = comp;
                n += 1;
            }
            Ok(n as u16)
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
        fn console_write(&mut self, agent_id: u16, bytes: &[u8]) -> Result<(), FrameError> {
            self.io.borrow_mut().frame.console_write(agent_id, bytes)
        }
        fn poll_or_halt(&mut self) {
            self.io.borrow_mut().poll_or_halt();
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.io.borrow_mut().frame.arm_timer(deadline_ns);
        }
        fn monotonic_ns(&self) -> u64 {
            self.io.borrow().frame.monotonic_ns()
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    enum NetClientKind {
        S3,
        Coord,
    }

    /// Safe shared-NIC L2 transport bridging `S3ObjectStore` and
    /// `CoordinatorClient` directly to `P0IoOwner` via `RefCell::try_borrow_mut`.
    #[derive(Clone)]
    struct SharedVirtioNetTransport {
        io: Rc<RefCell<P0IoOwner>>,
        kind: NetClientKind,
    }

    impl P0NetTransport for SharedVirtioNetTransport {
        fn send_frame(&mut self, eth_frame: &[u8]) -> Result<bool, P0NetError> {
            let Ok(mut owner) = self.io.try_borrow_mut() else {
                return Ok(false);
            };
            let P0IoOwner {
                frame,
                queues,
                net_rt,
                ..
            } = &mut *owner;
            let Some(rt) = net_rt.as_mut() else {
                return Ok(false);
            };
            if rt.tx_queue.len() >= MAX_P0_NET_QUEUE
                || rt.tx_queue_bytes.saturating_add(eth_frame.len()) > MAX_P0_NET_QUEUE_BYTES
            {
                return Ok(false);
            }
            rt.enqueue_tx(PendingTxItem::RawEth(eth_frame.to_vec()));
            rt.flush_tx_queue(frame, queues);
            Ok(true)
        }

        fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
            let mut owner = match self.io.try_borrow_mut() {
                Ok(g) => g,
                Err(_) => return Ok(None),
            };
            if let Some(f) = owner
                .net_rt
                .as_mut()
                .and_then(|rt| rt.pop_client_rx(self.kind))
            {
                return Ok(Some(f));
            }
            owner.pump_net();
            Ok(owner
                .net_rt
                .as_mut()
                .and_then(|rt| rt.pop_client_rx(self.kind)))
        }
    }

    struct BareMetalS3Driver(Rc<RefCell<P0IoOwner>>);
    impl ClientDriver<SharedVirtioNetTransport> for BareMetalS3Driver {
        fn now_ns(&mut self) -> u64 {
            self.0.borrow_mut().now_ns()
        }
        fn now_unix_secs(&mut self) -> u64 {
            self.0.borrow_mut().now_unix_secs()
        }
        fn step(
            &mut self,
            _endpoint: &mut P0NetEndpoint<SharedVirtioNetTransport>,
            _now_ns: u64,
            _now_unix_secs: u64,
        ) {
            if let Ok(mut owner) = self.0.try_borrow_mut() {
                owner.pump_net();
                owner.poll_or_halt();
            }
        }
        fn request_timeout_ns(&self) -> u64 {
            15_000_000_000
        }
    }

    struct BareMetalCoordClock(Rc<RefCell<P0IoOwner>>);
    impl CoordClock for BareMetalCoordClock {
        fn now_ns(&mut self) -> u64 {
            self.0.borrow_mut().now_ns()
        }
        fn now_unix_secs(&mut self) -> u64 {
            self.0.borrow_mut().now_unix_secs()
        }
        fn wait_ns(&mut self, _ns: u64) {
            if let Ok(mut owner) = self.0.try_borrow_mut() {
                owner.pump_net();
                owner.poll_or_halt();
            }
        }
    }

    /// Production cryptographic `EntropySource` backed by `P0_SECURE_RANDOM`
    /// (seeded strictly from full 256-bit hardware `RDRAND`). Fails closed on
    /// any unseeded/fill error — never falls back to a deterministic PRNG.
    #[cfg(not(feature = "test-console"))]
    struct P0Rng(&'static partition0_io::P0SecureRandom);
    #[cfg(not(feature = "test-console"))]
    impl EntropySource for P0Rng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), partition0_io::IdentityError> {
            self.0.fill_bytes_checked(dest)
        }
    }

    /// Deterministic PRNG confined strictly to `test-console` builds when TCG
    /// lacks `RDRAND`.
    #[cfg(feature = "test-console")]
    struct P0Rng(u64);
    #[cfg(feature = "test-console")]
    impl P0Rng {
        fn from_hw_or_fallback(fallback: u64) -> Option<Self> {
            if let Some(b) = rdrand_seed() {
                let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v != 0 {
                    return Some(Self(v));
                }
            }
            Some(Self(fallback))
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }
    #[cfg(feature = "test-console")]
    impl EntropySource for P0Rng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), partition0_io::IdentityError> {
            for chunk in dest.chunks_mut(8) {
                let b = self.next_u64().to_le_bytes();
                let n = chunk.len();
                chunk.copy_from_slice(&b[..n]);
            }
            Ok(())
        }
    }

    /// Returns the base Unix timestamp for TLS certificate verification.
    #[cfg(all(feature = "test-console", it06b_has_test_ca))]
    fn it06b_now_unix_secs() -> u64 {
        let s = env!("IT06B_NOW_UNIX_SECS");
        let mut acc: u64 = 0;
        for b in s.bytes() {
            if b.is_ascii_digit() {
                acc = acc.saturating_mul(10).saturating_add(u64::from(b - b'0'));
            }
        }
        if acc >= DEFAULT_NOW_UNIX_SECS {
            acc
        } else {
            DEFAULT_NOW_UNIX_SECS
        }
    }

    #[cfg(not(all(feature = "test-console", it06b_has_test_ca)))]
    const fn it06b_now_unix_secs() -> u64 {
        DEFAULT_NOW_UNIX_SECS
    }

    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    enum P0StoreBackend {
        S3(Box<S3ObjectStore<SharedVirtioNetTransport, BareMetalS3Driver>>),
        #[cfg(feature = "test-console")]
        Mock(MockObjectStore),
    }
    impl P0StoreBackend {
        fn as_dyn_mut(&mut self) -> &mut dyn ObjectStore {
            match self {
                Self::S3(s) => &mut **s,
                #[cfg(feature = "test-console")]
                Self::Mock(m) => m,
            }
        }
    }

    #[cfg_attr(
        not(all(feature = "test-console", it06b_has_test_ca)),
        allow(dead_code)
    )]
    enum P0CoordBackend {
        Tls(Box<CoordinatorClient<SharedVirtioNetTransport, BareMetalCoordClock>>),
        #[cfg(feature = "test-console")]
        Mock(MockCoordinator),
    }
    impl P0CoordBackend {
        fn as_dyn_mut(&mut self) -> &mut dyn Coordinator {
            match self {
                Self::Tls(c) => &mut **c,
                #[cfg(feature = "test-console")]
                Self::Mock(m) => m,
            }
        }
    }

    struct P0CheckpointRuntime {
        service: CheckpointService,
        store: P0StoreBackend,
        coordinator: P0CoordBackend,
        coord_session: CoordinatorSession,
        rng: P0Rng,
        is_networked: bool,
        pinned_once: bool,
    }

    /// Hardware `RDRAND` seed helper for `P0NetConfig`; returns `None` if any
    /// `RDRAND` draw fails so TLS/TCP never starts with predictable entropy.
    fn rdrand_seed() -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            let mut val: u64 = 0;
            let mut ok: u8 = 0;
            for _ in 0..16 {
                // SAFETY: `rdrand` is read-only CPU RNG instruction with no memory operands.
                unsafe {
                    core::arch::asm!(
                        "rdrand {val}",
                        "setc {ok}",
                        val = out(reg) val,
                        ok = out(reg_byte) ok,
                        options(nomem, nostack),
                    );
                }
                if ok != 0 {
                    break;
                }
            }
            if ok == 0 {
                return None;
            }
            *chunk = val.to_le_bytes();
        }
        Some(out)
    }

    /// Monotonic clock adapter implementing `KmsClock` and `CoordClock` from
    /// hypervisor `monotonic_ns()`.
    #[allow(dead_code)]
    struct P0MonotonicClock(u64);

    impl KmsClock for P0MonotonicClock {
        fn now_ns(&mut self) -> u64 {
            self.0
        }
        fn now_unix_secs(&mut self) -> u64 {
            self.0 / 1_000_000_000
        }
    }

    impl CoordClock for P0MonotonicClock {
        fn now_ns(&mut self) -> u64 {
            self.0
        }
        fn now_unix_secs(&mut self) -> u64 {
            self.0 / 1_000_000_000
        }
    }

    struct NetRuntime {
        backend: VirtioNetBackend,
        fwd: L3Forwarder,
        arp: ArpCache,
        driver: UpstreamNetDriver,
        gro: GroTable,
        demux: Option<UpstreamNetDemux>,
        s3_port: u16,
        coord_port: u16,
        s3_rx: VecDeque<Vec<u8>>,
        s3_rx_bytes: usize,
        coord_rx: VecDeque<Vec<u8>>,
        coord_rx_bytes: usize,
        local_mac: [u8; 6],
        rx_slot_busy: [bool; NET_RX_SLOTS],
        rx_slot_req: [u64; NET_RX_SLOTS],
        tx_queue: VecDeque<PendingTxItem>,
        tx_queue_bytes: usize,
        tx_in_flight: usize,
        raw_rx_buf: Vec<u8>,
        l3_buf: Vec<u8>,
    }

    impl NetRuntime {
        fn push_queue(q: &mut VecDeque<Vec<u8>>, bytes: &mut usize, eth: &[u8]) {
            if q.len() >= MAX_P0_NET_QUEUE
                || bytes.saturating_add(eth.len()) > MAX_P0_NET_QUEUE_BYTES
            {
                return;
            }
            *bytes += eth.len();
            q.push_back(eth.to_vec());
        }

        #[allow(clippy::too_many_arguments)]
        fn push_p0_rx_split(
            s3_port: u16,
            coord_port: u16,
            s3_rx: &mut VecDeque<Vec<u8>>,
            s3_rx_bytes: &mut usize,
            coord_rx: &mut VecDeque<Vec<u8>>,
            coord_rx_bytes: &mut usize,
            eth: &[u8],
            is_arp: bool,
        ) {
            if is_arp {
                if s3_port != 0 {
                    Self::push_queue(s3_rx, s3_rx_bytes, eth);
                }
                if coord_port != 0 {
                    Self::push_queue(coord_rx, coord_rx_bytes, eth);
                }
                return;
            }
            if eth.len() < ETH_HDR_LEN + 20 {
                return;
            }
            let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
            if ethertype != ETH_TYPE_IPV4 {
                return;
            }
            let ihl = usize::from(eth[14] & 0x0f) * 4;
            let proto = eth[23];
            if proto != 6 || ihl < 20 || eth.len() < ETH_HDR_LEN + ihl + 4 {
                return;
            }
            let src_port = u16::from_be_bytes([eth[14 + ihl], eth[14 + ihl + 1]]);
            if s3_port != 0 && src_port == s3_port {
                Self::push_queue(s3_rx, s3_rx_bytes, eth);
            } else if coord_port != 0 && src_port == coord_port {
                Self::push_queue(coord_rx, coord_rx_bytes, eth);
            }
        }

        fn pop_client_rx(&mut self, kind: NetClientKind) -> Option<Vec<u8>> {
            let (q, bytes) = match kind {
                NetClientKind::S3 => (&mut self.s3_rx, &mut self.s3_rx_bytes),
                NetClientKind::Coord => (&mut self.coord_rx, &mut self.coord_rx_bytes),
            };
            let f = q.pop_front()?;
            *bytes = bytes.saturating_sub(f.len());
            Some(f)
        }

        fn new(info: &P0BootInfo) -> Option<Self> {
            let ext_mtu = info.net_ext_mtu;
            let ext_mss = ext_mtu.checked_sub(40)?;
            let backend = VirtioNetBackend::from_regions(
                1,
                VIRTIO_NET_TX_RING,
                VIRTIO_NET_TX_DATA,
                VIRTIO_NET_RX_RING,
                VIRTIO_NET_RX_DATA,
                ext_mss,
            )
            .ok()?
            .with_ext_mtu(ext_mtu)
            .ok()?;

            let mut fwd = L3Forwarder::new(ForwarderConfig::napt(info.net_ipv4)).ok()?;
            let mut policy = EgressPolicy::deny_all();
            let gw_cidr = Ipv4Cidr::new(info.net_gateway_ipv4, 32)?;
            policy
                .allow_rules
                .push(EgressRule::new(gw_cidr, Some(L4Proto::Tcp), None));
            fwd.register_agent(AgentId(1), policy).ok()?;

            let arp = ArpCache::new(ArpConfig::new(
                info.net_ipv4,
                info.net_mac,
                info.net_gateway_ipv4,
            ))
            .ok()?;

            let mut drv_cfg = UpstreamNetConfig::new(
                info.net_device_id,
                info.net_features,
                ext_mss,
                info.net_mac,
                [0u8; 6],
            )
            .with_ext_mtu(ext_mtu);
            drv_cfg.max_in_flight_descs = 32;
            drv_cfg.max_batch_descs = 16;
            let driver = UpstreamNetDriver::attach(drv_cfg).ok()?;
            let gro = GroTable::new(GroConfig::new(ext_mss).with_ext_mtu(ext_mtu)).ok()?;

            let demux = if info.ckpt_enabled != 0 {
                Some(
                    UpstreamNetDemux::new(
                        info.net_mac,
                        info.net_ipv4,
                        Some(info.net_gateway_ipv4),
                        Some(info.net_mac),
                        Some(info.net_ipv4),
                    )
                    .with_agent_napt_ports(PortRange::new(
                        DEFAULT_PORT_RANGE_START,
                        DEFAULT_PORT_RANGE_END,
                    )?),
                )
            } else {
                None
            };

            Some(Self {
                backend,
                fwd,
                arp,
                driver,
                gro,
                demux,
                s3_port: info.ckpt_s3_port,
                coord_port: info.ckpt_coord_port,
                s3_rx: VecDeque::new(),
                s3_rx_bytes: 0,
                coord_rx: VecDeque::new(),
                coord_rx_bytes: 0,
                local_mac: info.net_mac,
                rx_slot_busy: [false; NET_RX_SLOTS],
                rx_slot_req: [0; NET_RX_SLOTS],
                tx_queue: VecDeque::new(),
                tx_queue_bytes: 0,
                tx_in_flight: 0,
                raw_rx_buf: vec![0u8; NET_RX_SLOT_LEN],
                l3_buf: vec![0u8; 2048],
            })
        }

        fn refill_rx(&mut self, frame: &mut BareMetalP0Frame<'_>, queues: &mut BounceDemuxQueues) {
            let mut net_frame = DemuxFrame {
                inner: frame,
                queues,
                target: DemuxTarget::Net,
            };
            for slot in 0..NET_RX_SLOTS {
                if self.rx_slot_busy[slot] {
                    continue;
                }
                let off = NET_RX_STAGING_OFF + slot * NET_RX_SLOT_LEN;
                match self
                    .driver
                    .submit_rx(&mut net_frame, off, NET_RX_SLOT_LEN as u32)
                {
                    Ok(req_id) => {
                        self.rx_slot_busy[slot] = true;
                        self.rx_slot_req[slot] = req_id.0;
                    }
                    Err(_) => break,
                }
            }
        }

        fn tx_item_bytes(item: &PendingTxItem) -> usize {
            match item {
                PendingTxItem::RawEth(b) => b.len(),
                PendingTxItem::Ipv4 { l3_payload, .. } => l3_payload.len(),
            }
        }

        fn enqueue_tx(&mut self, item: PendingTxItem) {
            let item_bytes = Self::tx_item_bytes(&item);
            if item_bytes > MAX_PENDING_TX_BYTES {
                return;
            }
            while self.tx_queue.len() >= MAX_PENDING_TX_QUEUE
                || self.tx_queue_bytes.saturating_add(item_bytes) > MAX_PENDING_TX_BYTES
            {
                let Some(dropped) = self.tx_queue.pop_front() else {
                    break;
                };
                self.tx_queue_bytes = self
                    .tx_queue_bytes
                    .saturating_sub(Self::tx_item_bytes(&dropped));
            }
            self.tx_queue_bytes = self.tx_queue_bytes.saturating_add(item_bytes);
            self.tx_queue.push_back(item);
        }

        fn flush_tx_queue(
            &mut self,
            frame: &mut BareMetalP0Frame<'_>,
            queues: &mut BounceDemuxQueues,
        ) {
            if self.tx_in_flight > 0 || self.driver.pending_submit_count() > 0 {
                return;
            }
            let Some(item) = self.tx_queue.pop_front() else {
                return;
            };
            self.tx_queue_bytes = self
                .tx_queue_bytes
                .saturating_sub(Self::tx_item_bytes(&item));
            let mut net_frame = DemuxFrame {
                inner: frame,
                queues,
                target: DemuxTarget::Net,
            };
            match item {
                PendingTxItem::RawEth(eth_bytes) => {
                    if self
                        .driver
                        .submit_raw_eth_tx(&mut net_frame, NET_TX_STAGING_OFF, &eth_bytes)
                        .is_ok()
                    {
                        self.tx_in_flight = 1;
                    }
                }
                PendingTxItem::Ipv4 {
                    eth_src,
                    eth_dst,
                    hdr,
                    l3_payload,
                } => {
                    match self.driver.submit_tx_frame_with_macs(
                        &mut net_frame,
                        NET_TX_STAGING_OFF,
                        eth_dst,
                        eth_src,
                        hdr,
                        &l3_payload,
                    ) {
                        Ok(summary) => {
                            self.tx_in_flight = summary.req_ids.len();
                        }
                        Err(partition0_io::UpstreamNetError::PartialSubmit {
                            accepted_descs,
                            ..
                        }) => {
                            self.tx_in_flight = accepted_descs;
                        }
                        Err(_) => {
                            // Drop on unrecoverable validation/staging error.
                        }
                    }
                }
            }
        }

        fn pump(
            &mut self,
            frame: &mut BareMetalP0Frame<'_>,
            queues: &mut BounceDemuxQueues,
            arena_va: u64,
            arena_len: usize,
        ) {
            // Re-construct arena view without keeping borrow across `&mut frame`.
            // SAFETY: `arena_va..arena_va+arena_len` is mapped exclusively for P0.
            let arena = match unsafe { RawArenaView::new(arena_va as *mut u8, arena_len) } {
                Ok(a) => a,
                Err(_) => return,
            };
            let now_ns = frame.monotonic_ns();

            // 1. Drain pending agent TX descriptors.
            for _ in 0..16 {
                let mut captured: Option<(VirtioNetHdr, Vec<u8>)> = None;
                let res = self.backend.poll_tx_with_frame(&arena, frame, |hdr, l3| {
                    captured = Some((hdr, l3.to_vec()));
                });
                match res {
                    Ok(TxPollResult::Forwarded(_)) => {
                        if let Some((hdr, l3)) = captured {
                            match self.fwd.forward_outbound_with_arp(
                                AgentId(1),
                                hdr,
                                &l3,
                                now_ns,
                                &mut self.arp,
                            ) {
                                OutboundArpOutcome::Send {
                                    eth_src,
                                    eth_dst,
                                    hdr,
                                    l3_payload,
                                } => {
                                    self.enqueue_tx(PendingTxItem::Ipv4 {
                                        eth_src,
                                        eth_dst,
                                        hdr,
                                        l3_payload,
                                    });
                                }
                                OutboundArpOutcome::AwaitingArp { request_frame, .. } => {
                                    if let Some(req) = request_frame {
                                        self.enqueue_tx(PendingTxItem::RawEth(req.to_vec()));
                                    }
                                }
                                OutboundArpOutcome::Dropped { .. } => {}
                            }
                        }
                    }
                    Ok(TxPollResult::Dropped(_)) => {}
                    Ok(TxPollResult::Empty) | Err(_) => break,
                }
            }

            // 2. Submit any pending outbound TX item if TX staging slot is free.
            let _ = self.driver.drain_pending(&mut DemuxFrame {
                inner: frame,
                queues,
                target: DemuxTarget::Net,
            });
            self.flush_tx_queue(frame, queues);

            // 3. Poll upstream virtio-net completions.
            let completed = {
                let mut net_frame = DemuxFrame {
                    inner: frame,
                    queues,
                    target: DemuxTarget::Net,
                };
                match self.driver.poll_completions(&mut net_frame, 32) {
                    Ok(p) => p.completed,
                    Err(_) => Vec::new(),
                }
            };

            let mut deliver_list: Vec<(VirtioNetHdr, Vec<u8>)> = Vec::new();
            for comp in completed {
                match comp.kind {
                    NetIoKind::Tx => {
                        self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                    }
                    NetIoKind::Rx => {
                        for slot in 0..NET_RX_SLOTS {
                            if self.rx_slot_busy[slot] && self.rx_slot_req[slot] == comp.req_id.0 {
                                self.rx_slot_busy[slot] = false;
                                self.rx_slot_req[slot] = 0;
                                break;
                            }
                        }
                        if comp.status != Some(hv_abi::HvStatus::Ok) {
                            continue;
                        }
                        let rx_len = (comp.bytes_done as usize).min(self.raw_rx_buf.len());
                        if rx_len < VIRTIO_NET_HDR_LEN + ETH_HDR_LEN {
                            continue;
                        }
                        if frame
                            .bounce_staging_view()
                            .read_bytes(comp.staging_offset, &mut self.raw_rx_buf[..rx_len])
                            .is_err()
                        {
                            continue;
                        }
                        let eth = &self.raw_rx_buf[VIRTIO_NET_HDR_LEN..rx_len];
                        let route_to_agent = if let Some(ref demux) = self.demux {
                            match demux.demux_frame(eth) {
                                DemuxDestination::Partition0 => {
                                    Self::push_p0_rx_split(
                                        self.s3_port,
                                        self.coord_port,
                                        &mut self.s3_rx,
                                        &mut self.s3_rx_bytes,
                                        &mut self.coord_rx,
                                        &mut self.coord_rx_bytes,
                                        eth,
                                        false,
                                    );
                                    false
                                }
                                DemuxDestination::BothArp => {
                                    Self::push_p0_rx_split(
                                        self.s3_port,
                                        self.coord_port,
                                        &mut self.s3_rx,
                                        &mut self.s3_rx_bytes,
                                        &mut self.coord_rx,
                                        &mut self.coord_rx_bytes,
                                        eth,
                                        true,
                                    );
                                    true
                                }
                                DemuxDestination::AgentForwarder => true,
                                DemuxDestination::Drop(_) => false,
                            }
                        } else {
                            true
                        };
                        if !route_to_agent {
                            continue;
                        }
                        let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
                        match ethertype {
                            ETH_TYPE_ARP => match self.arp.handle_frame(eth, now_ns) {
                                ArpProcessOutcome::Resolved { mac, drained, .. } => {
                                    for pending in drained {
                                        self.enqueue_tx(PendingTxItem::Ipv4 {
                                            eth_src: self.local_mac,
                                            eth_dst: mac,
                                            hdr: pending.hdr,
                                            l3_payload: pending.l3_payload,
                                        });
                                    }
                                }
                                ArpProcessOutcome::ReplyFrame(reply) => {
                                    self.enqueue_tx(PendingTxItem::RawEth(reply.to_vec()));
                                }
                                ArpProcessOutcome::Dropped(_) => {}
                            },
                            ETH_TYPE_IPV4 => {
                                let ext_mtu = self.driver.config().ext_mtu;
                                let ext_mss = self.driver.config().ext_mss;
                                let Ok((dec_hdr, _eth_hdr, l3_len)) = decode_rx_frame_into_with_mtu(
                                    &self.raw_rx_buf[..rx_len],
                                    ext_mtu,
                                    ext_mss,
                                    &mut self.l3_buf,
                                ) else {
                                    continue;
                                };
                                if let InboundOutcome::Deliver {
                                    agent_id,
                                    hdr,
                                    l3_payload,
                                } = self.fwd.forward_inbound(
                                    dec_hdr,
                                    &self.l3_buf[..l3_len],
                                    now_ns,
                                ) {
                                    for pkt in self.gro.ingest(agent_id.0, hdr, &l3_payload, now_ns)
                                    {
                                        deliver_list.push((pkt.hdr, pkt.payload));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            for pkt in self.gro.flush_all() {
                deliver_list.push((pkt.hdr, pkt.payload));
            }
            for (hdr, payload) in deliver_list {
                let _ = self
                    .backend
                    .deliver_rx_with_frame(&arena, frame, hdr, &payload);
            }

            // 4. Flush any newly unlocked/ARP-resolved TX and refill RX descriptors.
            self.flush_tx_queue(frame, queues);
            self.refill_rx(frame, queues);
        }
    }

    /// Bare-metal Partition 0 entry point invoked by `cvm-hv`.
    #[link_section = ".text.entry"]
    #[no_mangle]
    pub extern "C" fn _start(boot_info_ptr: *const P0BootInfo) -> ! {
        if boot_info_ptr.is_null() {
            halt_forever();
        }
        // SAFETY: `cvm-hv` maps `P0BootInfo` read-only at `boot_info_ptr` before entering P0.
        let info = unsafe { *boot_info_ptr };
        if info.validate().is_err() {
            halt_forever();
        }
        p0_main(info)
    }

    fn p0_main(info: P0BootInfo) -> ! {
        let arena_len = info.agent1_arena_len as usize;
        let staging_len = info.staging_len as usize;

        if info.net_enabled != 0 && staging_len < NET_MIN_STAGING_LEN {
            halt_forever();
        }

        // SAFETY: `cvm-hv` maps agent 1's `[STATIC_DMA_ARENA]` at `agent1_arena_va`
        // and P0's dedicated untyped bounce-staging range at `staging_base_gpa`.
        let arena_view = unsafe { RawArenaView::new(info.agent1_arena_va as *mut u8, arena_len) }
            .unwrap_or_else(|_| halt_forever());
        let staging_view =
            unsafe { RawBounceStagingView::new(info.staging_base_gpa as *mut u8, staging_len) }
                .unwrap_or_else(|_| halt_forever());
        let staging_range = BounceStagingRange::new(info.staging_base_gpa, info.staging_len)
            .unwrap_or_else(|_| halt_forever());

        let arenas: &'static [AgentArenaSlot<RawArenaView>] =
            Box::leak(Box::new([AgentArenaSlot::new(1, arena_view)]));
        let agent_ids: &'static [u16] = Box::leak(Box::new([1u16]));
        // SAFETY: `shared_state_gpa`, `arenas`, `agent_ids`, `staging_range`, and
        // `staging_view` are exclusively mapped by `cvm-hv` per `P0BootInfo`.
        let mut raw_frame = unsafe {
            BareMetalP0Frame::new(
                info.worker_id,
                info.shared_state_gpa as *mut VcpuSharedState,
                arenas,
                agent_ids,
                0,
                staging_range,
                staging_view,
            )
        }
        .unwrap_or_else(|_| halt_forever());

        let queues = BounceDemuxQueues::new(if info.net_enabled != 0 {
            Some(info.net_device_id)
        } else {
            None
        });
        let mut queues_opt = queues;
        let net_rt = if info.net_enabled != 0 {
            let Some(mut rt) = NetRuntime::new(&info) else {
                #[cfg(feature = "test-console")]
                let _ = raw_frame.console_write(1, b"p0-kernel: NetRuntime init failed\n");
                halt_forever();
            };
            rt.refill_rx(&mut raw_frame, &mut queues_opt);
            #[cfg(feature = "test-console")]
            let _ = raw_frame.console_write(1, b"p0-kernel: upstream virtio-net enabled\n");
            Some(rt)
        } else {
            None
        };

        let now_unix_base = it06b_now_unix_secs();
        let io = Rc::new(RefCell::new(P0IoOwner {
            frame: raw_frame,
            queues: queues_opt,
            net_rt,
            agent_arena_va: info.agent1_arena_va,
            agent_arena_len: arena_len,
            now_unix_base,
            pumping: false,
        }));
        // SAFETY: same exclusively mapped `P0BootInfo` regions as `raw_frame`.
        let scoped_arena_view =
            unsafe { RawArenaView::new(info.agent1_arena_va as *mut u8, arena_len) }
                .unwrap_or_else(|_| halt_forever());
        let scoped_staging_view =
            unsafe { RawBounceStagingView::new(info.staging_base_gpa as *mut u8, staging_len) }
                .unwrap_or_else(|_| halt_forever());
        let mut frame = ScopedP0Frame {
            io: Rc::clone(&io),
            worker_id: info.worker_id,
            agent_count: 1,
            agent_ids,
            arena_view: scoped_arena_view,
            staging_range,
            staging_view: scoped_staging_view,
        };

        emit_p0_msg(&mut frame, b"p0-kernel: booted\n");

        // Configure IO07 VolumeCrypto unified on TenantDekTable in BOTH builds:
        // - `test-console`: bootstraps `info.fixture_dek` through real `MockKms::release_deks_hpke`
        //   -> `KmsSession::unwrap_into_table` -> `CheckpointService::install_kms_deks`.
        // - Confidential builds: NEVER read `info.fixture_dek` and start fail-closed with an
        //   empty `TenantDekTable` until attested KMS DEK release completes (`IT07b`/`IT08b`).
        let crypto = VolumeCrypto::new(TenantDekTable::new());
        let mut ctx = WorkerContext::new(info.worker_id, vec![1u16])
            .unwrap_or_else(|_| halt_with_frame(&mut frame));

        let extent = VolumeExtent::new(0, 0, info.blk_capacity_sectors)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let volume_table =
            VolumeTable::new(vec![(1u16, extent)]).unwrap_or_else(|_| halt_with_frame(&mut frame));

        let harvester_cfg = HarvesterConfig {
            staging_limit: if info.net_enabled != 0 {
                Some(BLK_STAGING_LIMIT)
            } else {
                None
            },
            ..HarvesterConfig::default()
        };
        let mut harvester = BlockHarvester::new(volume_table, crypto, harvester_cfg)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let blk_cfg =
            UpstreamBlkConfig::new(0, REQUIRED_UPSTREAM_BLK_FEATURES, info.blk_capacity_sectors);
        let driver =
            UpstreamBlkDriver::attach(blk_cfg).unwrap_or_else(|_| halt_with_frame(&mut frame));
        harvester
            .add_device(driver)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        harvester
            .bind_volume(1, info.blk_volume_id)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));

        let ring = DeviceSplitRing::new(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING.offset, VIRTIO_BLK_DATA)
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
        let backend = BlkBackend::new(ring, extent).unwrap_or_else(|_| halt_with_frame(&mut frame));
        let mut backends = [backend];
        let mut drainer = ConsoleDrainer::new();

        // Seed global cryptographic CSPRNG (`P0_SECURE_RANDOM`) strictly from full
        // 256-bit hardware `RDRAND`. Non-`test-console` builds fail closed on failure.
        if let Some(hw_seed) = rdrand_seed() {
            if seed_global_bytes(&hw_seed).is_err() {
                emit_p0_msg(&mut frame, b"p0-kernel: CSPRNG seed failed\n");
                halt_with_frame(&mut frame);
            }
        } else {
            #[cfg(feature = "test-console")]
            {
                let _ = seed_global_bytes(&[0x53; 32]);
            }
            #[cfg(not(feature = "test-console"))]
            {
                halt_with_frame(&mut frame);
            }
        }

        // Validate checkpoint configuration fail-closed BEFORE entering the worker loop.
        let has_net = io.borrow().net_rt.is_some();
        let has_test_ca = cfg!(all(feature = "test-console", it06b_has_test_ca));
        let ckpt_mode = match p0_frame::validate_ckpt_init_mode(
            info.ckpt_enabled,
            info.ckpt_s3_port,
            info.ckpt_coord_port,
            has_net,
            has_test_ca,
            cfg!(feature = "test-console"),
        ) {
            Ok(mode) => mode,
            Err(msg) => {
                emit_p0_fmt(
                    &mut frame,
                    format_args!("p0-kernel: unsupported ckpt config: {msg}\n"),
                );
                halt_with_frame(&mut frame);
            }
        };

        // Under `test-console`, ALWAYS install `info.fixture_dek` into the shared
        // `TenantDekTable` via `MockKms::release_deks_hpke` -> `KmsSession::unwrap_into_table`
        // even when `info.ckpt_enabled == 0` (`lx31b-large-guest` / `lx32-build-guest`).
        #[cfg(feature = "test-console")]
        let (mut rng_opt, test_bootstrap) = {
            let Some(mut rng) = P0Rng::from_hw_or_fallback(0x534B_5955_4954_3032) else {
                emit_p0_msg(&mut frame, b"p0-kernel: RDRAND unavailable\n");
                halt_with_frame(&mut frame);
            };
            let identity = BootIdentity::generate(&mut rng).unwrap_or_else(|_| {
                emit_p0_msg(&mut frame, b"p0-kernel: BootIdentity failed\n");
                halt_with_frame(&mut frame);
            });
            let mut service = CheckpointService::from_identity(
                CheckpointServiceConfig::with_tick_interval_ms(10)
                    .unwrap_or_else(|_| halt_with_frame(&mut frame)),
                &identity,
            )
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let evidence_signer = TestEvidenceSigner::generate(&mut rng)
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let grant_signer = CoordinatorGrantSigner::generate(&mut rng)
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let launch_digest = [0x42u8; 48];
            let mut kms = MockKms::new(
                TestEvidenceVerifier::new(
                    *evidence_signer.public_key(),
                    EvidencePolicy {
                        expected_domain_tag: AttestationProtocolTag::P0KmsV1,
                        expected_launch_digest: launch_digest,
                        min_tcb_version: 2,
                    },
                )
                .unwrap_or_else(|_| halt_with_frame(&mut frame)),
                *grant_signer.public_key(),
            )
            .unwrap_or_else(|_| halt_with_frame(&mut frame));
            if kms
                .seed_dek("tenant-it02", "dek-v1", info.fixture_dek)
                .is_err()
            {
                emit_p0_msg(&mut frame, b"p0-kernel: invalid fixture DEK\n");
                halt_with_frame(&mut frame);
            }
            let now_ns = frame.monotonic_ns();
            let kms_exp = [0xA1u8; 32];
            let kms_nonce = kms
                .issue_nonce(&mut rng, now_ns, 60_000_000_000)
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let mut kms_session = KmsClient::new(&identity).start_session(kms_nonce.nonce, kms_exp);
            let kms_rd = kms_session
                .report_data()
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let kms_ev = evidence_signer
                .sign_evidence(
                    AttestationProtocolTag::P0KmsV1,
                    launch_digest,
                    2,
                    false,
                    false,
                    kms_rd,
                )
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let tenants = vec![alloc::string::String::from("tenant-it02")];
            let grant = grant_signer
                .sign_grant(
                    [0x19u8; 16],
                    tenants.clone(),
                    vec![],
                    *identity.hpke_recipient().public_key(),
                    *identity.signing_key().public_key(),
                    now_ns,
                    now_ns.saturating_add(60_000_000_000),
                )
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let rel_req = kms_session
                .build_release_request(kms_ev, tenants, Some(grant))
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            let envelopes = kms
                .release_deks_hpke(&rel_req, &kms_exp, now_ns, &mut rng)
                .unwrap_or_else(|_| halt_with_frame(&mut frame));
            if service
                .install_kms_deks(harvester.crypto_mut(), &mut kms_session, &envelopes, false)
                .is_err()
            {
                emit_p0_msg(&mut frame, b"p0-kernel: KMS HPKE DEK install failed\n");
                halt_with_frame(&mut frame);
            }
            if harvester
                .crypto_mut()
                .key_table_mut()
                .bind_volume(info.blk_volume_id, "tenant-it02")
                .is_err()
            {
                emit_p0_msg(&mut frame, b"p0-kernel: test volume bind failed\n");
                halt_with_frame(&mut frame);
            }
            emit_p0_msg(&mut frame, b"p0-kernel: KMS HPKE DEK installed\n");
            (
                Some(rng),
                (identity, service, evidence_signer, launch_digest),
            )
        };
        #[cfg(not(feature = "test-console"))]
        let _ = info.fixture_dek;

        let mut ckpt_rt: Option<P0CheckpointRuntime> = match ckpt_mode {
            p0_frame::CkptInitMode::Disabled => None,
            p0_frame::CkptInitMode::LiveVirtioNetTestCa => {
                #[cfg(all(feature = "test-console", it06b_has_test_ca))]
                {
                    let (mut rng, (identity, mut service, ev_signer, launch_digest)) = (
                        rng_opt
                            .take()
                            .unwrap_or_else(|| halt_with_frame(&mut frame)),
                        test_bootstrap,
                    );
                    let mut tls_seed_s3 = [0u8; 32];
                    let mut tls_seed_coord = [0u8; 32];
                    let mut tls_provider_seed = [0u8; 32];
                    let _ = rng.fill_bytes(&mut tls_seed_s3);
                    let _ = rng.fill_bytes(&mut tls_seed_coord);
                    let _ = rng.fill_bytes(&mut tls_provider_seed);
                    let tls_provider = seeded_crypto_provider(&tls_provider_seed)
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let tls_cfg = P0TlsConfig::from_ca_der(
                        include_bytes!(env!("IT06B_TEST_CA_DER")),
                        tls_provider,
                    )
                    .unwrap_or_else(|e| {
                        emit_p0_fmt(&mut frame, format_args!("p0-kernel: CA DER err: {e:?}\n"));
                        halt_with_frame(&mut frame);
                    });

                    let s3_net_cfg = P0NetConfig::new(
                        info.net_mac,
                        info.net_ipv4,
                        info.net_prefix_len,
                        info.net_gateway_ipv4,
                        tls_seed_s3,
                    )
                    .and_then(|c| {
                        c.with_ephemeral_ports(S3_EPHEMERAL_PORT_START, S3_EPHEMERAL_PORT_END)
                    })
                    .map(|c| c.with_min_unix_secs(now_unix_base))
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_net_cfg = P0NetConfig::new(
                        info.net_mac,
                        info.net_ipv4,
                        info.net_prefix_len,
                        info.net_gateway_ipv4,
                        tls_seed_coord,
                    )
                    .and_then(|c| {
                        c.with_ephemeral_ports(COORD_EPHEMERAL_PORT_START, COORD_EPHEMERAL_PORT_END)
                    })
                    .map(|c| c.with_min_unix_secs(now_unix_base))
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));

                    let s3_ep = P0NetEndpoint::new(
                        s3_net_cfg,
                        SharedVirtioNetTransport {
                            io: Rc::clone(&io),
                            kind: NetClientKind::S3,
                        },
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_ep = P0NetEndpoint::new(
                        coord_net_cfg,
                        SharedVirtioNetTransport {
                            io: Rc::clone(&io),
                            kind: NetClientKind::Coord,
                        },
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));

                    // Test-only S3 endpoint credentials strictly gated behind
                    // `#[cfg(all(feature = "test-console", it06b_has_test_ca))]`.
                    let mut s3_cfg = S3Config::new(
                        "s3.skyuos.local",
                        info.ckpt_server_ipv4,
                        "skyuos-it06b",
                        "us-east-1",
                        AwsCredentials::new("AKIAIT06BTEST", "it06b-test-secret-key")
                            .unwrap_or_else(|_| halt_with_frame(&mut frame)),
                        now_unix_base,
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    s3_cfg.remote_port = info.ckpt_s3_port;
                    let s3_store = S3ObjectStore::new(
                        s3_cfg,
                        s3_ep,
                        tls_cfg.clone(),
                        BareMetalS3Driver(Rc::clone(&io)),
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));

                    let coord_cfg = CoordClientConfig::new(
                        alloc::string::String::from("coord.skyuos.local"),
                        info.ckpt_server_ipv4,
                        info.ckpt_coord_port,
                    )
                    .and_then(|c| c.with_rpc_timeout_ns(15_000_000_000))
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let mut coord_client = CoordinatorClient::new(
                        coord_cfg,
                        coord_ep,
                        tls_cfg,
                        BareMetalCoordClock(Rc::clone(&io)),
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));

                    struct LocalEvProvider<'a> {
                        identity: &'a BootIdentity,
                        signer: &'a TestEvidenceSigner,
                        launch_digest: [u8; 48],
                    }
                    impl CoordEvidenceProvider for LocalEvProvider<'_> {
                        fn attest(
                            &mut self,
                            req: &AttestationReq,
                        ) -> Result<AttestationEvidence, CoordAttestError> {
                            let rd = self
                                .identity
                                .report_data(
                                    AttestationProtocolTag::P0CoordV1,
                                    &req.nonce,
                                    &req.tls_exporter,
                                )
                                .map_err(|_| CoordAttestError::InvalidEvidencePolicy)?;
                            self.signer
                                .sign_evidence(
                                    AttestationProtocolTag::P0CoordV1,
                                    self.launch_digest,
                                    2,
                                    false,
                                    false,
                                    rd,
                                )
                                .map_err(|_| CoordAttestError::InvalidEvidencePolicy)
                        }
                    }

                    let mut ev = LocalEvProvider {
                        identity: &identity,
                        signer: &ev_signer,
                        launch_digest,
                    };
                    let (sess, epoch) = coord_client
                        .connect_and_attest(&identity, &mut ev)
                        .map_err(|e| alloc::format!("attest: {e:?}"))
                        .and_then(|s| {
                            coord_client
                                .acquire_writer(&s, info.ckpt_lineage_id, None)
                                .map(|ep| (s, ep))
                                .map_err(|e| alloc::format!("acquire: {e:?}"))
                        })
                        .unwrap_or_else(|e| {
                            emit_p0_fmt(
                                &mut frame,
                                format_args!("p0-kernel: coord TLS err: {e}\n"),
                            );
                            halt_with_frame(&mut frame);
                        });
                    let layout = PoolLayout::new(info.blk_capacity_sectors / 8, DEFAULT_LOG_BLOCKS)
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let tenant = TenantId::new("tenant-it02")
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let mut agent_cfg = ServiceAgentConfig::new(
                        AgentId(1),
                        tenant,
                        info.ckpt_lineage_id,
                        info.blk_volume_id,
                        layout,
                        "tenants/it02/agent-1",
                        "tenants/it02/manifests",
                        epoch,
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    agent_cfg.stream_config.max_staged_bytes = P0_MAX_STAGED_BYTES;
                    if let Err(e) = service.register_agent(&ctx, harvester.crypto_mut(), agent_cfg)
                    {
                        emit_p0_fmt(
                            &mut frame,
                            format_args!("p0-kernel: register_agent err: {e:?}\n"),
                        );
                        halt_with_frame(&mut frame);
                    }
                    emit_p0_msg(
                        &mut frame,
                        b"p0-kernel: CheckpointService enabled (virtio-net)\n",
                    );
                    Some(P0CheckpointRuntime {
                        service,
                        store: P0StoreBackend::S3(Box::new(s3_store)),
                        coordinator: P0CoordBackend::Tls(Box::new(coord_client)),
                        coord_session: sess,
                        rng,
                        is_networked: true,
                        pinned_once: false,
                    })
                }
                #[cfg(not(all(feature = "test-console", it06b_has_test_ca)))]
                {
                    halt_with_frame(&mut frame);
                }
            }
            p0_frame::CkptInitMode::OfflineMock => {
                #[cfg(feature = "test-console")]
                {
                    let (mut rng, (identity, mut service, ev_signer, launch_digest)) = (
                        rng_opt
                            .take()
                            .unwrap_or_else(|| halt_with_frame(&mut frame)),
                        test_bootstrap,
                    );
                    let now_ns = frame.monotonic_ns();
                    let mut coord_verifier = MockCoordAttestationVerifier::new(
                        TestEvidenceVerifier::new(
                            *ev_signer.public_key(),
                            EvidencePolicy {
                                expected_domain_tag: AttestationProtocolTag::P0CoordV1,
                                expected_launch_digest: launch_digest,
                                min_tcb_version: 2,
                            },
                        )
                        .unwrap_or_else(|_| halt_with_frame(&mut frame)),
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_exp = [0xA2u8; 32];
                    let coord_nonce = coord_verifier
                        .issue_nonce(&mut rng, now_ns, 60_000_000_000)
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let att_req =
                        prepare_coord_attestation_req(&identity, coord_nonce.nonce, coord_exp)
                            .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_rd = identity
                        .report_data(
                            AttestationProtocolTag::P0CoordV1,
                            &att_req.nonce,
                            &att_req.tls_exporter,
                        )
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_ev = ev_signer
                        .sign_evidence(
                            AttestationProtocolTag::P0CoordV1,
                            launch_digest,
                            2,
                            false,
                            false,
                            coord_rd,
                        )
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_req = build_coord_attest_request(
                        &identity,
                        coord_nonce.nonce,
                        &coord_exp,
                        coord_ev,
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let coord_session = coord_verifier
                        .verify_and_open_session(&coord_req, &coord_exp, now_ns)
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let mut coordinator = MockCoordinator::new();
                    let mut lease_nonce = [0u8; 32];
                    let _ = rng.fill_bytes(&mut lease_nonce);
                    let prep = prepare_acquire_writer(
                        &mut coordinator,
                        identity.signing_key(),
                        info.ckpt_lineage_id,
                        None,
                        lease_nonce,
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let lease = execute_signed_acquire_writer(
                        &mut coordinator,
                        &prep.signed_request,
                        coord_session.instance_key(),
                        &lease_nonce,
                        prep.head_seq(),
                        prep.origin(),
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let layout = PoolLayout::new(info.blk_capacity_sectors / 8, DEFAULT_LOG_BLOCKS)
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let tenant = TenantId::new("tenant-it02")
                        .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    let mut agent_cfg = ServiceAgentConfig::new(
                        AgentId(1),
                        tenant,
                        info.ckpt_lineage_id,
                        info.blk_volume_id,
                        layout,
                        "tenants/it02/agent-1",
                        "tenants/it02/manifests",
                        lease.writer_epoch(),
                    )
                    .unwrap_or_else(|_| halt_with_frame(&mut frame));
                    agent_cfg.stream_config.max_staged_bytes = P0_MAX_STAGED_BYTES;
                    if let Err(e) = service.register_agent(&ctx, harvester.crypto_mut(), agent_cfg)
                    {
                        emit_p0_fmt(
                            &mut frame,
                            format_args!("p0-kernel: register_agent err: {e:?}\n"),
                        );
                        halt_with_frame(&mut frame);
                    }
                    emit_p0_msg(&mut frame, b"p0-kernel: CheckpointService enabled (mock)\n");
                    Some(P0CheckpointRuntime {
                        service,
                        store: P0StoreBackend::Mock(MockObjectStore::new()),
                        coordinator: P0CoordBackend::Mock(coordinator),
                        coord_session,
                        rng,
                        is_networked: false,
                        pinned_once: false,
                    })
                }
                #[cfg(not(feature = "test-console"))]
                {
                    halt_with_frame(&mut frame);
                }
            }
        };

        emit_p0_msg(&mut frame, b"p0-kernel: starting worker loop\n");

        struct LiveCkptTickHook<'a> {
            ckpt: &'a mut P0CheckpointRuntime,
            harvester: &'a mut BlockHarvester<TenantDekTable>,
            frame: &'a mut ScopedP0Frame,
            arena_va: u64,
            arena_len: usize,
            fatal_err: Option<CheckpointServiceError>,
            recoverable_err: Option<CheckpointServiceError>,
            pinned_seq: Option<u64>,
        }

        impl WorkerTickHook for LiveCkptTickHook<'_> {
            fn on_tick(&mut self, ctx: &mut WorkerContext, now_ms: u64) {
                if self.harvester.is_halted() {
                    self.fatal_err = Some(CheckpointServiceError::Crypto(
                        VolumeCryptoError::CryptoHalted,
                    ));
                    return;
                }
                let arena_va = self.arena_va;
                let arena_len = self.arena_len;
                let res = self.ckpt.service.worker_tick_with_harvester(
                    ctx,
                    self.frame,
                    self.harvester,
                    |_f, agent_id| {
                        if agent_id == 1 {
                            // SAFETY: matches exclusive mapped agent 1 arena bounds from P0BootInfo.
                            unsafe { RawArenaView::new(arena_va as *mut u8, arena_len).ok() }
                        } else {
                            None
                        }
                    },
                    |f| f.poll_and_pump_net(),
                    64,
                    self.ckpt.store.as_dyn_mut(),
                    self.ckpt.coordinator.as_dyn_mut(),
                    &self.ckpt.coord_session,
                    &mut self.ckpt.rng,
                    now_ms,
                );
                match res {
                    Ok(rep) => {
                        if !self.ckpt.pinned_once && !rep.confirmed_pins.is_empty() {
                            self.ckpt.pinned_once = true;
                            self.pinned_seq = Some(rep.confirmed_pins[0].identity.seq);
                        }
                    }
                    Err(err) => {
                        let is_fatal = self.harvester.is_halted()
                            || matches!(
                                err,
                                CheckpointServiceError::Harvester(_)
                                    | CheckpointServiceError::Crypto(
                                        VolumeCryptoError::CryptoHalted
                                    )
                                    | CheckpointServiceError::TableHalted
                            );
                        if is_fatal {
                            self.fatal_err = Some(err);
                        } else {
                            self.recoverable_err = Some(err);
                        }
                    }
                }
            }
        }

        let mut reported_exit = false;
        let mut pending_exit_code: Option<i32> = None;
        loop {
            // 1. Always run the block sweep first and propagate any fatal error.
            let sweep_res = harvester.harvest_sweep(&mut ctx, &mut frame, &mut backends);
            if let Err(err) = sweep_res {
                emit_p0_fmt(
                    &mut frame,
                    format_args!("p0-kernel: harvest_sweep error: {err}\n"),
                );
                halt_with_frame(&mut frame);
            }
            if harvester.is_halted() {
                emit_p0_msg(&mut frame, b"p0-kernel: harvester halted\n");
                halt_with_frame(&mut frame);
            }

            // 2. Drive live CheckpointService via WorkerContext::run_tick_hook.
            if let Some(ref mut ckpt) = ckpt_rt {
                let now_ms = frame.monotonic_ns() / 1_000_000;
                let is_networked = ckpt.is_networked;
                let (fatal_err, recoverable_err, pinned_seq) = {
                    let mut hook = LiveCkptTickHook {
                        ckpt,
                        harvester: &mut harvester,
                        frame: &mut frame,
                        arena_va: info.agent1_arena_va,
                        arena_len,
                        fatal_err: None,
                        recoverable_err: None,
                        pinned_seq: None,
                    };
                    ctx.run_tick_hook(&mut hook, now_ms);
                    (hook.fatal_err, hook.recoverable_err, hook.pinned_seq)
                };
                if let Some(err) = fatal_err {
                    emit_p0_fmt(
                        &mut frame,
                        format_args!("p0-kernel: fatal checkpoint error: {err:?}\n"),
                    );
                    halt_with_frame(&mut frame);
                }
                if let Some(err) = recoverable_err {
                    emit_p0_fmt(
                        &mut frame,
                        format_args!("p0-kernel: checkpoint tick error: {err:?}\n"),
                    );
                }
                if let Some(seq) = pinned_seq {
                    let transport = if is_networked { "virtio-net" } else { "mock" };
                    emit_p0_fmt(
                        &mut frame,
                        format_args!(
                            "p0-kernel: checkpoint pinned (transport={transport}, seq={seq})\n"
                        ),
                    );
                }
            }

            io.borrow_mut().pump_net();
            let summary = drainer.drain_all(&mut frame);
            if summary.errors > 0 {
                emit_p0_fmt(
                    &mut frame,
                    format_args!(
                        "p0-kernel: console drain failed (errors={}, corrupt={})\n",
                        summary.errors, summary.corrupt_cursors_reset
                    ),
                );
                halt_with_frame(&mut frame);
            }

            if !reported_exit {
                if pending_exit_code.is_none() {
                    pending_exit_code = frame
                        .agent_arena(1)
                        .and_then(|arena| read_agent_exit_status(arena).ok())
                        .flatten();
                }
                #[cfg(feature = "test-console")]
                let ready_to_report_exit = ckpt_rt.as_ref().is_none_or(|c| c.pinned_once);
                #[cfg(not(feature = "test-console"))]
                let ready_to_report_exit = true;
                if let Some(code) = pending_exit_code {
                    if ready_to_report_exit {
                        for _ in 0..16 {
                            let tail = drainer.drain_all(&mut frame);
                            if tail.errors > 0 {
                                emit_p0_fmt(
                                    &mut frame,
                                    format_args!(
                                        "p0-kernel: trailing console drain failed (errors={})\n",
                                        tail.errors
                                    ),
                                );
                                halt_with_frame(&mut frame);
                            }
                            if tail.bytes_drained == 0 {
                                break;
                            }
                        }
                        #[cfg(feature = "test-console")]
                        {
                            let mut line = [0u8; 64];
                            let len = format_exit_line(code, &mut line);
                            let _ = frame.console_write(1, &line[..len]);
                        }
                        let _ = code;
                        reported_exit = true;
                    }
                }
            }

            frame.poll_or_halt();
        }
    }

    fn halt_with_frame(frame: &mut ScopedP0Frame) -> ! {
        loop {
            frame.poll_or_halt();
        }
    }

    fn halt_forever() -> ! {
        loop {
            // SAFETY: Safe idle yield via `PollOrHalt` syscall with zero pointer args.
            unsafe {
                let _ =
                    p0_frame::p0_syscall([hv_abi::HvCallNumber::PollOrHalt.as_u64(), 0, 0, 0, 0]);
            }
        }
    }

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        #[cfg(feature = "test-console")]
        {
            struct StackBuf {
                buf: [u8; 256],
                len: usize,
            }
            impl core::fmt::Write for StackBuf {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let b = s.as_bytes();
                    let rem = self.buf.len().saturating_sub(self.len);
                    let n = b.len().min(rem);
                    self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
                    self.len += n;
                    Ok(())
                }
            }
            let mut sb = StackBuf {
                buf: [0u8; 256],
                len: 0,
            };
            let _ = core::fmt::write(&mut sb, format_args!("p0-kernel: PANIC: {info}\n"));
            // SAFETY: stack buffer pointer valid for `sb.len` bytes during syscall.
            unsafe {
                let _ = p0_frame::p0_syscall([
                    hv_abi::P0CallNumber::ConsoleWrite.as_u64(),
                    1,
                    sb.buf.as_ptr() as u64,
                    sb.len as u64,
                    0,
                ]);
            }
        }
        let _ = info;
        halt_forever()
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
