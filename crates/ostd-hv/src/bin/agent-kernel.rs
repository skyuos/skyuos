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

    use frame_api::VerifiedFrame;
    use hv_abi::arena::{
        ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    };
    use hv_abi::BootInfo;
    use linux_abi::{EntropyMode, EntropySource};
    use net_core::{
        instant_from_nanos, L3Config, L3Interface, NetDevice, SocketStack, VirtioNetAdapter,
    };
    use ostd_hv::allocator::{BumpFreeListAllocator, DEFAULT_AGENT_HEAP_SIZE};
    use ostd_hv::{
        boot_with_entry, hv_poll_or_halt, OstdFrame, OstdNetDmaRegion, RdseedRdrandEntropy,
    };

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../agent-kernel.ld");

    #[global_allocator]
    static AGENT_HEAP: BumpFreeListAllocator<DEFAULT_AGENT_HEAP_SIZE> =
        BumpFreeListAllocator::new();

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
        let _ = device.fill_rx();
        let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(monotonic_ns)).ok()?;
        let table_cfg = linux_abi::agent_socket_table_config(&l3_cfg);
        let stack = SocketStack::new(iface, device, table_cfg).ok()?;
        Some(stack)
    }

    fn agent_kernel_main(frame: OstdFrame) -> ! {
        let dma_base = frame.boot_info().dma_arena_base as usize;
        DMA_BASE.store(dma_base, Ordering::Release);

        let capacity_sectors = frame.boot_info().blk_capacity_sectors;
        let (user_frame, blk_dma, blk_transport, net_dma) = frame.into_blk_net_split();
        // Note: `BootInfo` does not yet carry device-offered virtio-blk feature bits,
        // so pass `REQUIRED_BLK_FEATURES` until `BootInfo` exposes them.
        match linux_abi::agent_kernel::VirtioBlkBlockIo::new(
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
                let cfg = linux_abi::agent_kernel::AgentKernelConfig::default();
                if let Err(_err) = linux_abi::agent_kernel::run_agent_kernel_with_net(
                    user_frame, blk, cfg, entropy, net_stack,
                ) {
                    write_diag(b"agent-kernel: fatal boot or run error\n", Some(127));
                }
            }
            Err(_err) => {
                write_diag(b"agent-kernel: virtio-blk init failed\n", Some(127));
            }
        }
        halt_forever()
    }

    fn halt_forever() -> ! {
        loop {
            let _ = hv_poll_or_halt();
            core::hint::spin_loop();
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        write_diag(b"agent-kernel: panic\n", Some(127));
        halt_forever()
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
