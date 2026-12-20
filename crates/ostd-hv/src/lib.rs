//! Trusted guest framekernel implementing `VerifiedFrame` over `cvm-hv` hypercalls.

#![no_std]

pub mod boot;
pub mod hypercalls;
pub mod layout;

pub use boot::{init_from_boot_info, GuestEntryFn, OstdFrame};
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
