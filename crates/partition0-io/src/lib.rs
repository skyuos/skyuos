//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod coordinator;
pub mod device_ring;
pub mod identity;
pub mod mock_kms;
pub mod object_store;
pub mod runtime;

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
pub use mock_kms::{
    build_pop_transcript, seal_dek_for_recipient, unwrap_dek_with_handle, CoordinatorGrantSigner,
    IssuedNonce, KmsError, MockKms, PlacementGrant, PlaintextDek, ReleaseDeksRequest,
    ReleasedDekEnvelope, DEK_LEN, DEK_TAG_LEN, GRANT_ID_LEN,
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
