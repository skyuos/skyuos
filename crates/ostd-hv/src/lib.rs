//! Trusted guest framekernel implementing `VerifiedFrame` over `cvm-hv` hypercalls.

#![no_std]

pub mod allocator;
pub mod boot;
pub mod dma;
pub mod entropy;
pub mod events_time;
pub mod hypercalls;
pub mod layout;
pub mod shared_copy;
pub mod userspace;
pub mod vcpus;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use boot::boot_with_entry;
pub use boot::{
    boot_from_ref, init_from_boot_info, validate_boot_info, GuestEntryFn, OstdBlkTransport,
    OstdFrame, OstdUserFrame,
};
pub use dma::{
    write_snap_ack, OstdBlkDmaRegion, OstdDmaRegion, OstdNetDmaRegion, OstdUserDmaRegion,
    G2P_HEAD_OFF, G2P_TAIL_OFF,
};
pub use entropy::{fill_bytes_with_backend, HwRngBackend, RdseedRdrandEntropy, X86HwRngBackend};
#[cfg(any(test, feature = "test-util"))]
pub use events_time::VcpuStateBacking;
pub use events_time::{
    ack_snapshot_commit, apply_wall_offset, halt_until_event, rdtsc, renotify_snapshot_commit,
    scale_tsc_to_ns, AckCommitError, TimeSnapshot, VcpuStateView,
};
pub use hypercalls::{
    hv_dma_notify, hv_interrupt_vcpu, hv_mmu_batch, hv_mmu_map, hv_mmu_unmap, hv_poll_or_halt,
    hv_run_user_asid, hv_run_user_asid_with_xsave, hv_set_timer, hv_snap_commit_ack, hv_start_vcpu,
    hv_sync_task_xsave, hv_update_task_xsave, raw_hypercall,
};
pub use layout::{FrameBootError, GpaSplit};
pub use userspace::{OstdUserSpace, USER_SHADOW_MAP_CAPACITY};
pub use vcpus::{
    interrupt_vcpu, start_vcpu, KernelMutex, OstdVcpu, UserAsids, VcpuStack, VcpuStates,
};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
