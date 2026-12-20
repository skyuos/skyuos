//! Trusted guest framekernel implementing `VerifiedFrame` over `cvm-hv` hypercalls.

#![no_std]

pub mod boot;
pub mod dma;
pub mod events_time;
pub mod hypercalls;
pub mod layout;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use boot::boot_with_entry;
pub use boot::{boot_from_ref, init_from_boot_info, GuestEntryFn, OstdFrame};
pub use dma::{write_snap_ack, OstdDmaRegion, G2P_HEAD_OFF, G2P_TAIL_OFF};
pub use events_time::{
    ack_snapshot_commit, apply_wall_offset, arm_timer, dma_notify, halt_until_event, monotonic_ns,
    rdtsc, scale_tsc_to_ns, wall_clock_ns, TimeSnapshot, VcpuStateBacking, VcpuStateView,
};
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
