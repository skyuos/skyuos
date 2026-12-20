//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod console_drain;
pub mod coordinator;
pub mod device_ring;
pub mod identity;
pub mod object_store;
pub mod runtime;

pub use console_drain::{
    ConsoleDrainError, ConsoleDrainSummary, ConsoleDrainer, CONSOLE_RING_HEAD_OFFSET,
    CONSOLE_RING_MASK, CONSOLE_RING_TAIL_OFFSET, DEFAULT_CONSOLE_DRAIN_BUDGET,
};
#[cfg(feature = "test-console")]
pub use console_drain::{ConsoleSink, P0FrameConsoleSink, CONSOLE_DRAIN_BUF_SIZE};
pub use coordinator::{
    Coordinator, CoordinatorError, CoordinatorFault, CoordinatorSession, InstanceKey, LineageId,
    LineageSnapshot, MockCoordinator, PinRootEntry, PinRootOutcome, MAX_INSTANCE_KEY_LEN,
};
pub use device_ring::{
    need_event, ChainError, DescriptorChain, DeviceRingError, DeviceSplitRing, EventInjector,
    P0FrameEventInjector, RawDesc, ValidatedDesc, VRING_DESC_F_ALLOWED, VRING_DESC_F_INDIRECT,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
pub use identity::{
    build_attestation_req, compute_report_data, report_data_for_req, verify_ed25519_signature,
    AttestationEvidence, AttestationProtocolTag, AttestationReq, AttestationRespHeader,
    BootIdentity, EntropySource, EvidencePolicy, HpkeRecipientHandle, IdentityError, LaunchDigest,
    SharedSecretBytes, SigningKeyHandle, TestEvidenceSigner, TestEvidenceVerifier,
    VerificationError, ATTESTATION_MAX_PUBKEY_LEN, ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN,
    EVIDENCE_SIGNING_PAYLOAD_LEN, LAUNCH_DIGEST_LEN, NONCE_LEN, REPORT_DATA_LEN, TLS_EXPORTER_LEN,
    X25519_KEY_LEN,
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
