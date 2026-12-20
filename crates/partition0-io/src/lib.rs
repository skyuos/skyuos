//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod coordinator;
pub mod object_store;
pub mod runtime;

pub use coordinator::{
    Coordinator, CoordinatorError, CoordinatorFault, CoordinatorSession, InstanceKey, LineageId,
    LineageSnapshot, MockCoordinator, PinRootEntry, PinRootOutcome, MAX_INSTANCE_KEY_LEN,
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
