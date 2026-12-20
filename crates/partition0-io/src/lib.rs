//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod blk_backend;
pub mod coordinator;
pub mod device_ring;
pub mod object_store;
pub mod runtime;

pub use blk_backend::{
    BlkBackend, BlkBackendError, BlkReqKind, BlkUpstreamOp, CompletionOutcome, PollOutcome,
    SyncRejectReason, UpstreamBlkTarget, UpstreamHandle, UpstreamLocation, UpstreamResult,
    VirtioBlkReqHdr, VolumeError, VolumeExtent, VolumeTable, VIRTIO_BLK_BLOCK_SIZE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_HDR_LEN, VIRTIO_BLK_SECTORS_PER_BLOCK, VIRTIO_BLK_SECTOR_SIZE,
    VIRTIO_BLK_STATUS_LEN, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
};
pub use coordinator::{
    Coordinator, CoordinatorError, CoordinatorFault, CoordinatorSession, InstanceKey, LineageId,
    LineageSnapshot, MockCoordinator, PinRootEntry, PinRootOutcome, MAX_INSTANCE_KEY_LEN,
};
pub use device_ring::{
    need_event, ChainError, DescriptorChain, DeviceRingError, DeviceSplitRing, EventInjector,
    P0FrameEventInjector, RawDesc, ValidatedDesc, VRING_DESC_F_ALLOWED, VRING_DESC_F_INDIRECT,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
pub use object_store::{MockObjectStore, ObjectStore, ObjectStoreError};
pub use runtime::{
    copy_bytes_bounded, copy_then_validate, read_snap_ack, read_snap_revoke, read_u16_array_copy,
    CopyValidateError, P0Frame, RuntimeError, WorkerContext,
};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
