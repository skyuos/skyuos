//! Trusted guest framekernel implementing `VerifiedFrame` over `cvm-hv` hypercalls.

#![no_std]

pub mod boot;
pub mod hypercalls;
pub mod layout;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use boot::boot_with_entry;
pub use boot::{boot_from_ref, init_from_boot_info, GuestEntryFn, OstdFrame};
pub use hypercalls::{
    hv_dma_notify, hv_mmu_batch, hv_mmu_map, hv_mmu_unmap, hv_poll_or_halt, hv_run_user_asid,
    hv_set_timer, hv_snap_commit_ack, raw_hypercall,
};
pub use layout::{FrameBootError, GpaSplit};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
