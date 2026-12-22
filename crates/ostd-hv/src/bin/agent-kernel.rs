//! Bare-metal static `ET_EXEC` ELF64 entry binary for SkyuOS agent partitions (`LX18`).
//!
//! Links `ostd-hv`, `virtio-guest`, `snapfs-core`, and `linux-abi` into a single
//! W^X static ELF64 matching `cvm-hv`'s `HV09` (`elf_loader.rs`) validation rules.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod kernel_entry {
    use core::panic::PanicInfo;

    use hv_abi::BootInfo;
    use ostd_hv::allocator::{BumpFreeListAllocator, DEFAULT_AGENT_HEAP_SIZE};
    use ostd_hv::{boot_with_entry, hv_poll_or_halt, OstdFrame};

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../agent-kernel.ld");

    #[global_allocator]
    static AGENT_HEAP: BumpFreeListAllocator<DEFAULT_AGENT_HEAP_SIZE> =
        BumpFreeListAllocator::new();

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

    fn agent_kernel_main(frame: OstdFrame) -> ! {
        let capacity_sectors = frame.boot_info().blk_capacity_sectors;
        let (user_frame, blk_dma, blk_transport) = frame.into_blk_split();
        // Run the safe `linux-abi` agent kernel loop over byte-disjoint DMA handles;
        // on clean exit or fatal boot error, halt cooperatively rather than returning past `_start`.
        if let Ok(blk) = linux_abi::agent_kernel::VirtioBlkBlockIo::new(
            blk_dma,
            blk_transport,
            virtio_guest::REQUIRED_BLK_FEATURES,
            capacity_sectors,
            false,
        ) {
            let _ = linux_abi::agent_kernel::run_agent_kernel(user_frame, blk);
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
        halt_forever()
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
