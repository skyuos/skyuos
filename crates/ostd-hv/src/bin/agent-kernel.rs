//! Bare-metal static `ET_EXEC` ELF64 entry binary for SkyuOS agent partitions (`LX18`).
//!
//! Links `ostd-hv`, `virtio-guest`, `snapfs-core`, and `linux-abi` into a single
//! W^X static ELF64 matching `cvm-hv`'s `HV09` (`elf_loader.rs`) validation rules.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod kernel_entry {
    use core::mem::offset_of;
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use frame_api::{UserRun, Vcpu, VerifiedFrame};
    use hv_abi::arena::{
        ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    };
    use hv_abi::BootInfo;
    use linux_abi::agent_kernel::{
        run_cpu, AgentKernel, AgentKernelConfig, AgentKernelError, VirtioBlkBlockIo,
    };
    use linux_abi::{EntropyMode, EntropySource};
    use net_core::{
        instant_from_nanos, L3Config, L3Interface, NetDevice, SocketStack, VirtioNetAdapter,
    };
    use ostd_hv::allocator::{KernelHeap, DEFAULT_AGENT_HEAP_SIZE};
    use ostd_hv::{
        boot_with_entry, hv_poll_or_halt, KernelMutex, OstdBlkDmaRegion, OstdBlkTransport,
        OstdFrame, OstdNetDmaRegion, OstdUserSpace, OstdVcpu, RdseedRdrandEntropy, UserAsids,
        VcpuStack, VcpuStates,
    };

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../agent-kernel.ld");

    #[cfg(not(feature = "large-heap"))]
    #[global_allocator]
    static AGENT_HEAP: KernelHeap<DEFAULT_AGENT_HEAP_SIZE> = KernelHeap::new();
    #[cfg(all(feature = "large-heap", not(feature = "xl-heap")))]
    #[global_allocator]
    static AGENT_HEAP: KernelHeap<{ 8 * 1024 * 1024 }> = KernelHeap::new();
    #[cfg(feature = "xl-heap")]
    #[global_allocator]
    static AGENT_HEAP: KernelHeap<{ 64 * 1024 * 1024 }> = KernelHeap::new();

    /// How much of [`AGENT_HEAP`] is free.
    const HEAP_ROOM: linux_abi::HeapRoom =
        linux_abi::HeapRoom::new(|block, total| AGENT_HEAP.has_room(block, total));

    /// Recorded `[STATIC_DMA_ARENA]` base address for best-effort panic diagnostics.
    static DMA_BASE: AtomicUsize = AtomicUsize::new(0);

    const CONSOLE_HEAD_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);
    const CONSOLE_TAIL_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);
    const CONSOLE_EXIT_VALID_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);
    const CONSOLE_EXIT_STATUS_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

    /// Bare-metal guest entry point invoked by `cvm-hv` (`HV09`).
    ///
    /// Expects `boot_info_ptr` (`rdi`) to point to the read-only identity-mapped
    /// [`BootInfo`] page inside `[KERNEL_TYPED_MEM]` and `rsp` to be a valid
    /// stack inside `[KERNEL_TYPED_MEM]`.
    #[link_section = ".text.entry"]
    #[no_mangle]
    pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> ! {
        // SAFETY: `cvm-hv` (`HV09`) enters `_start` with `boot_info_ptr` pointing
        // to the validated, read-only identity-mapped `BootInfo` page whose
        // static segments (`dma_arena`, `user_untyped`, `vcpu_shared_state_gpa`)
        // are identity-mapped in `ASID 0`.
        unsafe { boot_with_entry(boot_info_ptr, agent_kernel_main) }
    }

    /// Best-effort, non-panicking write of diagnostic text + optional exit code to `CONSOLE_RING`.
    fn write_diag(msg: &[u8], exit_code: Option<i32>) {
        let base = DMA_BASE.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: `DMA_BASE` is set once from validated `BootInfo::dma_arena_base`
        // spanning `STATIC_DMA_ARENA_SIZE`; offsets stay strictly within `CONSOLE_RING`.
        unsafe {
            let head_ptr = (base + CONSOLE_HEAD_OFF) as *mut u32;
            let tail_ptr = (base + CONSOLE_TAIL_OFF) as *mut u32;
            let mut head = AtomicU32::from_ptr(head_ptr).load(Ordering::Acquire);
            let tail = AtomicU32::from_ptr(tail_ptr).load(Ordering::Acquire);
            let used = head.wrapping_sub(tail) as usize;
            let avail = CONSOLE_RING_DATA_LEN.saturating_sub(used);
            let to_write = msg.len().min(avail);
            for (i, &b) in msg[..to_write].iter().enumerate() {
                let slot = ((head as usize) + i) & (CONSOLE_RING_DATA_LEN - 1);
                core::ptr::write_volatile((base + CONSOLE_RING_DATA.offset + slot) as *mut u8, b);
            }
            head = head.wrapping_add(to_write as u32);
            AtomicU32::from_ptr(head_ptr).store(head, Ordering::Release);

            if let Some(code) = exit_code {
                let valid_ptr = (base + CONSOLE_EXIT_VALID_OFF) as *mut u32;
                let status_ptr = (base + CONSOLE_EXIT_STATUS_OFF) as *mut u32;
                if AtomicU32::from_ptr(valid_ptr).load(Ordering::Acquire) == 0 {
                    AtomicU32::from_ptr(status_ptr).store(code as u32, Ordering::Release);
                    AtomicU32::from_ptr(valid_ptr).store(1, Ordering::Release);
                }
            }
        }
    }

    type AgentNetStack = SocketStack<VirtioNetAdapter<OstdNetDmaRegion>>;

    // Ensure worst-case socket ring buffers occupy <= 25% of the actual agent heap.
    const _: () = {
        assert!(linux_abi::AGENT_SOCKET_RING_BUDGET_BYTES * 4 <= DEFAULT_AGENT_HEAP_SIZE);
    };

    /// Best-effort initialization of `virtio-net` + `net-core` `SocketStack`.
    ///
    /// Returns `None` (degrading cleanly to disk-only boot) if `BootInfo` does
    /// not specify valid usable guest networking, hardware entropy is unavailable
    /// to seed TCP ISNs, or `virtio-net` ring initialization fails.
    fn try_init_net_stack(
        boot_info: &BootInfo,
        net_dma: OstdNetDmaRegion,
        monotonic_ns: u64,
        entropy: &mut RdseedRdrandEntropy,
    ) -> Option<AgentNetStack> {
        let mut seed_bytes = [0u8; 8];
        entropy
            .fill_bytes(&mut seed_bytes, EntropyMode::NonBlock)
            .ok()?;
        let seed = u64::from_le_bytes(seed_bytes);
        let l3_cfg = L3Config::from_boot_info(boot_info, seed).ok()?;
        let net_dev = virtio_guest::net::VirtioNetDevice::init_default(
            virtio_guest::net::REQUIRED_NET_FEATURES,
            &net_dma,
        )
        .ok()?;
        let adapter = VirtioNetAdapter::new(net_dev, net_dma);
        let mut device = NetDevice::try_new(adapter, l3_cfg.ext_mtu(), l3_cfg.ext_mss()).ok()?;
        let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(monotonic_ns)).ok()?;
        let table_cfg = linux_abi::agent_socket_table_config(&l3_cfg);
        let mut stack = SocketStack::new(iface, device, table_cfg).ok()?;
        stack.set_memory_check(|| HEAP_ROOM.has(0, linux_abi::heap::HEAP_RESERVE));
        Some(stack)
    }

    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::collections::{BTreeMap, VecDeque};
    use alloc::vec::Vec;
    use frame_api::{EventMask, FrameError, VmSpaceOps};
    use hv_abi::SnapAck;
    use hv_abi::{
        MmuOp, MmuOpKind, MmuProgress, ProtFlags, RunUserXsaveSyncOp, RunUserXsaveTag,
        UserExitInfo, UserRegs, PAGE_SIZE, RUN_USER_XSAVE_CTX_ID_MASK, USER_VA_LIMIT,
        XSAVE_SYNC_BYTES,
    };

    #[repr(C, align(64))]
    struct AlignedXsaveBuf([u8; XSAVE_SYNC_BYTES]);

    /// Which programs the vCPUs run.
    static USER_ASIDS: UserAsids = UserAsids::new();

    /// The size of a vCPU's stack. The tests use up to 1 MiB of it in debug builds.
    const STACK_SIZE: usize = 1536 * 1024;

    struct FullShadowUserSpace {
        inner: OstdUserSpace<'static>,
        vcpus: VcpuStates<'static>,
        shadow: BTreeMap<(u16, u64), (u64, ProtFlags)>,
        current_ctx_id: u64,
        pending_resets: Vec<u64>,
        pending_eager_clones: VecDeque<(u64, u64)>,
        pending_frees: VecDeque<u64>,
    }

    impl FullShadowUserSpace {
        fn new(inner: OstdUserSpace<'static>, vcpus: VcpuStates<'static>) -> Self {
            Self {
                inner,
                vcpus,
                shadow: BTreeMap::new(),
                current_ctx_id: 0,
                pending_resets: Vec::new(),
                pending_eager_clones: VecDeque::new(),
                pending_frees: VecDeque::new(),
            }
        }

        fn apply_op(&mut self, asid: u16, op: MmuOp) {
            let page_va = op.vaddr & !(PAGE_SIZE - 1);
            let Ok((kind, prot)) = hv_abi::decode_mmu_op_flags(op.flags) else {
                return;
            };
            match kind {
                MmuOpKind::Map | MmuOpKind::Protect => {
                    self.shadow.insert((asid, page_va), (op.gpa, prot));
                }
                MmuOpKind::Unmap => {
                    self.shadow.remove(&(asid, page_va));
                }
            }
        }

        fn remove_range(&mut self, asid: u16, start: u64, end: u64) {
            let mut cur = start & !(PAGE_SIZE - 1);
            while cur < end {
                self.shadow.remove(&(asid, cur));
                match cur.checked_add(PAGE_SIZE) {
                    Some(next) => cur = next,
                    None => break,
                }
            }
        }

        /// Frees and copies saved SIMD states in `cvm-hv`, as the kernel has asked for since the
        /// last run of user code. After an error, the next run tries the rest again.
        fn update_saved_xsave(&mut self) -> Result<(), FrameError> {
            loop {
                let clones = &self.pending_eager_clones;
                let is_parent = |id| clones.iter().any(|&(parent, _)| parent == id);
                // The copies need free slots, so free all that aren't to be copied first.
                let free = self.pending_frees.iter().position(|&id| !is_parent(id));
                if let Some(pos) = free {
                    ostd_hv::hv_update_task_xsave(RunUserXsaveTag {
                        free_ctx_id: self.pending_frees[pos],
                        ..RunUserXsaveTag::default()
                    })?;
                    self.pending_frees.remove(pos);
                } else if let Some(&(clone_parent_id, clone_child_id)) = clones.front() {
                    ostd_hv::hv_update_task_xsave(RunUserXsaveTag {
                        clone_parent_id,
                        clone_child_id,
                        ..RunUserXsaveTag::default()
                    })?;
                    self.pending_eager_clones.pop_front();
                } else {
                    return Ok(());
                }
            }
        }

        fn validate_range(
            &self,
            asid: u16,
            va: u64,
            len: usize,
            write: bool,
        ) -> Result<(), FrameError> {
            if len == 0 {
                return Ok(());
            }
            let end = va.checked_add(len as u64).ok_or(FrameError::Fault)?;
            if end > USER_VA_LIMIT {
                return Err(FrameError::Fault);
            }
            let req = if write {
                ProtFlags::WRITE
            } else {
                ProtFlags::READ
            };
            let mut cur = va;
            while cur < end {
                let page_va = cur & !(PAGE_SIZE - 1);
                let &(_, prot) = self.shadow.get(&(asid, page_va)).ok_or(FrameError::Fault)?;
                if !prot.contains(req) {
                    return Err(FrameError::Fault);
                }
                let page_off = cur - page_va;
                let chunk = (PAGE_SIZE - page_off).min(end - cur);
                cur = cur.checked_add(chunk).ok_or(FrameError::Fault)?;
            }
            Ok(())
        }
    }

    impl VmSpaceOps for FullShadowUserSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            self.inner.untyped_ram_range()
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            let p = self.inner.map_untyped(asid, vaddr, gpa, prot)?;
            if p.done > 0 {
                self.shadow
                    .insert((asid, vaddr & !(PAGE_SIZE - 1)), (gpa, prot));
            }
            Ok(p)
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            let p = self.inner.map_batch(asid, ops)?;
            let count = (p.done as usize).min(ops.len());
            for &op in &ops[..count] {
                self.apply_op(asid, op);
            }
            Ok(p)
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            let p = self.inner.unmap(asid, vaddr, len)?;
            let end = if p.resume_vaddr > vaddr {
                p.resume_vaddr
            } else if p.done > 0 {
                vaddr.saturating_add(len)
            } else {
                vaddr
            };
            self.remove_range(asid, vaddr, end);
            Ok(p)
        }

        fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            let run = self.prepare_user_run(asid)?;
            let vcpu = self.vcpus.current_index();
            OstdVcpu::new(vcpu, &self.vcpus, &USER_ASIDS).run_user(&run, regs)
        }

        fn prepare_user_run(&mut self, asid: u16) -> Result<UserRun, FrameError> {
            self.update_saved_xsave()?;
            let ctx_id = self.current_ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
            let reset = self.pending_resets.iter().position(|&id| id == ctx_id);
            if let Some(pos) = reset {
                self.pending_resets.swap_remove(pos);
            }
            USER_ASIDS.enter(self.vcpus.current_index(), asid);
            Ok(UserRun {
                asid,
                xsave: RunUserXsaveTag {
                    ctx_id,
                    reset: reset.is_some(),
                    ..RunUserXsaveTag::default()
                },
            })
        }

        fn stop_user_code(&mut self, asid: u16) {
            USER_ASIDS.stop(asid, ostd_hv::interrupt_vcpu);
        }

        fn compare_exchange_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            current: u32,
            new: u32,
        ) -> Result<u32, FrameError> {
            self.validate_range(asid, user_vaddr, size_of::<u32>(), true)?;
            let offset = user_vaddr % PAGE_SIZE;
            let page = self.shadow.get(&(asid, user_vaddr - offset));
            let &(gpa, _) = page.ok_or(FrameError::Fault)?;
            self.inner
                .compare_exchange_untyped(gpa + offset, current, new)
        }

        fn set_current_task_ctx(&mut self, ctx_id: u64) {
            self.current_ctx_id = ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
        }

        fn reset_task_xsave(&mut self, ctx_id: u64) {
            let id = ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
            if id != 0 {
                self.pending_eager_clones.retain(|&(_, c)| c != id);
                if !self.pending_resets.contains(&id) {
                    self.pending_resets.push(id);
                }
            }
        }

        fn clone_task_xsave(&mut self, parent_ctx_id: u64, child_ctx_id: u64) {
            let parent = parent_ctx_id & hv_abi::RUN_USER_XSAVE_CLONE_MASK;
            let child = child_ctx_id & hv_abi::RUN_USER_XSAVE_CLONE_MASK;
            if parent != 0 && child != 0 && parent != child {
                self.pending_eager_clones.push_back((parent, child));
            }
        }

        fn release_task_xsave(&mut self, ctx_id: u64) {
            let id = ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
            if id != 0 {
                self.pending_resets.retain(|&x| x != id);
                self.pending_eager_clones.retain(|&(_, c)| c != id);
                self.pending_frees.push_back(id);
            }
        }

        fn read_task_xsave(&mut self, ctx_id: u64, dst: &mut [u8]) -> Result<usize, FrameError> {
            let id = ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
            if id == 0 {
                return Err(FrameError::InvalidState);
            }
            if dst.len() < XSAVE_SYNC_BYTES {
                return Err(FrameError::OutOfBounds);
            }
            if self.pending_resets.contains(&id) {
                dst[..XSAVE_SYNC_BYTES].fill(0);
                dst[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
                dst[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
                dst[512..520].copy_from_slice(&0x3u64.to_le_bytes());
                return Ok(XSAVE_SYNC_BYTES);
            }
            let effective_id = self
                .pending_eager_clones
                .iter()
                .rev()
                .find(|&&(_, c)| c == id)
                .map_or(id, |&(p, _)| p);
            let mut bounce = AlignedXsaveBuf([0u8; XSAVE_SYNC_BYTES]);
            let buf_gpa = bounce.0.as_mut_ptr() as u64;
            // SAFETY: `bounce` is mutable, 64-byte aligned, exclusively owned on the
            // identity-mapped kernel stack inside `[KERNEL_TYPED_MEM]`, and `XSAVE_SYNC_BYTES` long.
            let status = unsafe {
                ostd_hv::hv_sync_task_xsave(
                    RunUserXsaveSyncOp::Read {
                        ctx_id: effective_id,
                    },
                    buf_gpa,
                )
            };
            if status != hv_abi::HvStatus::Ok {
                return Err(FrameError::from(status));
            }
            dst[..XSAVE_SYNC_BYTES].copy_from_slice(&bounce.0);
            Ok(XSAVE_SYNC_BYTES)
        }

        fn write_task_xsave(&mut self, ctx_id: u64, src: &[u8]) -> Result<(), FrameError> {
            let id = ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
            if id == 0 {
                return Err(FrameError::InvalidState);
            }
            if src.len() > XSAVE_SYNC_BYTES || src.len() < 576 {
                return Err(FrameError::InvalidRange);
            }
            let mut bounce = AlignedXsaveBuf([0u8; XSAVE_SYNC_BYTES]);
            bounce.0[..src.len()].copy_from_slice(src);
            let buf_gpa = bounce.0.as_ptr() as u64;
            // SAFETY: `bounce` is 64-byte aligned, exclusively owned on the identity-mapped
            // kernel stack inside `[KERNEL_TYPED_MEM]`, and `XSAVE_SYNC_BYTES` bytes long.
            let status = unsafe {
                ostd_hv::hv_sync_task_xsave(RunUserXsaveSyncOp::Write { ctx_id: id }, buf_gpa)
            };
            if status != hv_abi::HvStatus::Ok {
                return Err(FrameError::from(status));
            }
            // Clear deferred reset/clone hints so the next `run_user` does not clobber the
            // freshly restored `fpstate`.
            self.pending_resets.retain(|&x| x != id);
            self.pending_eager_clones.retain(|&(_, c)| c != id);
            Ok(())
        }

        fn copy_from_user(
            &self,
            asid: u16,
            user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            if let Ok(()) = self.inner.copy_from_user(asid, user_vaddr, dst) {
                return Ok(());
            }
            self.validate_range(asid, user_vaddr, dst.len(), false)?;
            let end = user_vaddr + dst.len() as u64;
            let mut cur = user_vaddr;
            let mut pos = 0usize;
            while cur < end {
                let page_va = cur & !(PAGE_SIZE - 1);
                let &(page_gpa, _) = self.shadow.get(&(asid, page_va)).ok_or(FrameError::Fault)?;
                let page_off = (cur - page_va) as usize;
                let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
                self.inner
                    .read_untyped(page_gpa + page_off as u64, &mut dst[pos..pos + chunk])?;
                cur += chunk as u64;
                pos += chunk;
            }
            Ok(())
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            src: &[u8],
        ) -> Result<(), FrameError> {
            if let Ok(()) = self.inner.copy_to_user(asid, user_vaddr, src) {
                return Ok(());
            }
            self.validate_range(asid, user_vaddr, src.len(), true)?;
            let end = user_vaddr + src.len() as u64;
            let mut cur = user_vaddr;
            let mut pos = 0usize;
            while cur < end {
                let page_va = cur & !(PAGE_SIZE - 1);
                let &(page_gpa, _) = self.shadow.get(&(asid, page_va)).ok_or(FrameError::Fault)?;
                let page_off = (cur - page_va) as usize;
                let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
                self.inner
                    .write_untyped(page_gpa + page_off as u64, &src[pos..pos + chunk])?;
                cur += chunk as u64;
                pos += chunk;
            }
            Ok(())
        }

        fn protect(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            let p = self.inner.protect(asid, vaddr, gpa, prot)?;
            if p.done > 0 {
                let page_va = vaddr & !(PAGE_SIZE - 1);
                if let Some(entry) = self.shadow.get_mut(&(asid, page_va)) {
                    entry.1 = prot;
                }
            }
            Ok(p)
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_untyped(gpa, dst)
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_untyped(gpa, src)
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            self.inner.zero_untyped_page(gpa)
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            self.inner.copy_untyped_page(src_gpa, dst_gpa)
        }
    }

    struct FullShadowFrame {
        boot_info: BootInfo,
        us: FullShadowUserSpace,
        dma: ostd_hv::OstdUserDmaRegion,
        vcpus: VcpuStates<'static>,
    }

    impl VerifiedFrame for FullShadowFrame {
        type UserSpace = FullShadowUserSpace;
        type DmaRegion = ostd_hv::OstdUserDmaRegion;

        fn boot_info(&self) -> &BootInfo {
            &self.boot_info
        }
        fn user_space(&self) -> &Self::UserSpace {
            &self.us
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            &mut self.us
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            &self.dma
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            &mut self.dma
        }
        fn take_pending_events(&mut self) -> EventMask {
            self.vcpus.current().take_pending_events()
        }
        fn set_events_masked(&mut self, masked: bool) {
            self.vcpus.current().set_evt_masked(masked);
        }
        fn dma_notify(&mut self, dev_queue_mask: u32) {
            let _ = ostd_hv::hv_dma_notify(dev_queue_mask);
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            let _ = ostd_hv::hv_set_timer(deadline_ns);
        }
        fn monotonic_ns(&self) -> u64 {
            self.vcpus.current().monotonic_ns()
        }
        fn wall_clock_ns(&self) -> u64 {
            self.vcpus.current().wall_clock_ns()
        }
        fn halt_until_event(&mut self) {
            let _ = ostd_hv::halt_until_event(&self.vcpus.current());
        }
        fn vcpu_count(&self) -> usize {
            self.vcpus.count()
        }
        fn enter_vcpu(&mut self, vcpu: usize) {
            self.vcpus.set_current(vcpu);
            // It is in the kernel now, and that is all that the sender wants.
            self.vcpus.get(vcpu).drop_events(EventMask::VCPU);
        }
        fn send_device_events_to(&mut self, vcpu: usize) {
            self.vcpus.set_current(vcpu);
        }
        fn interrupt_vcpu(&mut self, vcpu: usize) {
            ostd_hv::interrupt_vcpu(vcpu);
        }
        fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
            ostd_hv::ack_snapshot_commit(&self.dma, ack)
                .map(|_| ())
                .map_err(FrameError::from)
        }
    }

    type AgentBlkIo = VirtioBlkBlockIo<OstdBlkDmaRegion, OstdBlkTransport>;
    type Kernel = KernelMutex<AgentKernel<FullShadowFrame, AgentBlkIo, RdseedRdrandEntropy>>;

    /// What a vCPU gets when it starts.
    struct VcpuStart {
        kernel: &'static Kernel,
        vcpu: OstdVcpu,
    }

    fn agent_kernel_main(frame: OstdFrame) -> ! {
        let dma_base = frame.boot_info().dma_arena_base as usize;
        DMA_BASE.store(dma_base, Ordering::Release);

        let capacity_sectors = frame.boot_info().blk_capacity_sectors;
        let (user_frame, blk_dma, blk_transport, net_dma) = frame.into_blk_net_split();
        // Note: `BootInfo` does not yet carry device-offered virtio-blk feature bits,
        // so pass `REQUIRED_BLK_FEATURES` until `BootInfo` exposes them.
        match VirtioBlkBlockIo::new(
            blk_dma,
            blk_transport,
            virtio_guest::REQUIRED_BLK_FEATURES,
            capacity_sectors,
            false,
        ) {
            Ok(blk) => {
                let mut entropy = RdseedRdrandEntropy::new();
                let net_stack = try_init_net_stack(
                    user_frame.boot_info(),
                    net_dma,
                    user_frame.monotonic_ns(),
                    &mut entropy,
                );
                let (boot_info, user_space, dma_region, vcpus) = user_frame.into_parts();
                let wrapped = FullShadowFrame {
                    boot_info,
                    us: FullShadowUserSpace::new(user_space, vcpus),
                    dma: dma_region,
                    vcpus,
                };
                #[cfg(not(feature = "large-heap"))]
                let heap_bytes = DEFAULT_AGENT_HEAP_SIZE;
                #[cfg(all(feature = "large-heap", not(feature = "xl-heap")))]
                let heap_bytes = 8 * 1024 * 1024;
                #[cfg(feature = "xl-heap")]
                let heap_bytes = 64 * 1024 * 1024;
                let cfg = AgentKernelConfig {
                    lineage_id: boot_info.lineage_id,
                    max_total_pipe_bytes: heap_bytes / 4,
                    heap: HEAP_ROOM,
                    #[cfg(feature = "xl-heap")]
                    snapfs_cache_capacity: 1024,
                    // Enough for a compiler and its libraries. At about 150 bytes for each page,
                    // the cache takes up to 19 MiB of the heap.
                    #[cfg(feature = "xl-heap")]
                    file_page_cache_capacity: 512 * 1024 / 4,
                    ..AgentKernelConfig::default()
                };
                let kernel = AgentKernel::boot(wrapped, blk, cfg, entropy);
                let result = kernel.map(|mut kernel| {
                    if let Some(stack) = net_stack {
                        kernel.attach_net(stack);
                    }
                    run_on_all_vcpus(kernel, &vcpus, &boot_info)
                });
                if !matches!(result, Ok(Ok(_))) {
                    write_diag(b"agent-kernel: fatal boot or run error\n", Some(127));
                }
            }
            Err(_err) => {
                write_diag(b"agent-kernel: virtio-blk init failed\n", Some(127));
            }
        }
        halt_forever()
    }

    /// Starts the other vCPUs, and runs the kernel on all of them.
    ///
    /// Their stacks are at the end of the kernel's memory, like that of vCPU 0, which `cvm-hv`
    /// starts there. So a guest needs more memory only if it has more vCPUs.
    fn run_on_all_vcpus(
        kernel: AgentKernel<FullShadowFrame, AgentBlkIo, RdseedRdrandEntropy>,
        vcpus: &VcpuStates<'static>,
        boot_info: &BootInfo,
    ) -> Result<i32, AgentKernelError> {
        extern "C" {
            /// The end of the kernel's image, from `agent-kernel.ld`.
            static __bss_end: u8;
        }
        let on_stack = 0u8;
        let on_stack = &raw const on_stack as usize;
        let memory_end = (boot_info.kernel_typed_base + boot_info.kernel_typed_len) as usize;
        let start_of_stack = |vcpu: usize| memory_end.saturating_sub((vcpu + 1) * STACK_SIZE);
        if vcpus.count() > 1
            && (start_of_stack(vcpus.count() - 1) < &raw const __bss_end as usize
                || !(start_of_stack(0)..memory_end).contains(&on_stack))
        {
            return Err(AgentKernelError::Frame(FrameError::NoMemory));
        }

        // SAFETY: the kernel has no data in common with the rest of this program except for memory
        // that is mapped on all vCPUs.
        let kernel: &Kernel = Box::leak(Box::new(unsafe { KernelMutex::new(kernel) }));
        for index in 1..vcpus.count() {
            // SAFETY: this is the kernel's memory, between its image and the stack of the vCPU
            // before, and nothing else is there. Any bytes are a valid `VcpuStack`.
            let stack = unsafe { &*(start_of_stack(index) as *const VcpuStack<STACK_SIZE>) };
            let vcpu = OstdVcpu::new(index, vcpus, &USER_ASIDS);
            let start: *mut VcpuStart = Box::leak(Box::new(VcpuStart { kernel, vcpu }));
            // SAFETY: this function runs once, so each vCPU has its own stack and `start`. What
            // that points to is never freed.
            let started =
                unsafe { ostd_hv::start_vcpu(index, stack, vcpu_main, start as usize as u64) };
            started.map_err(|status| AgentKernelError::Frame(FrameError::from(status)))?;
        }
        run_cpu(kernel, &mut OstdVcpu::new(0, vcpus, &USER_ASIDS))
    }

    extern "C" fn vcpu_main(start: u64) -> ! {
        // SAFETY: `run_on_all_vcpus` passes the address of a `VcpuStart` that only this vCPU uses.
        let start = unsafe { &mut *(start as usize as *mut VcpuStart) };
        // If it fails, vCPU 0 reports that.
        let _ = run_cpu(start.kernel, &mut start.vcpu);
        halt_forever()
    }

    fn halt_forever() -> ! {
        loop {
            let _ = hv_poll_or_halt();
            core::hint::spin_loop();
        }
    }

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        use core::fmt::Write;
        struct Buf {
            data: [u8; 256],
            len: usize,
        }
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let b = s.as_bytes();
                let n = b.len().min(self.data.len().saturating_sub(self.len));
                self.data[self.len..self.len + n].copy_from_slice(&b[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut buf = Buf {
            data: [0u8; 256],
            len: 0,
        };
        let _ = writeln!(buf, "agent-kernel: panic: {info}");
        write_diag(&buf.data[..buf.len], Some(127));
        halt_forever()
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
