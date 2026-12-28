//! Partition 0 multi-tenant I/O backends, checkpoint streamer, and attestation logic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub use snapfs_core::{PoolLayout, DEFAULT_LOG_BLOCKS};

pub mod blk_backend;
pub mod checkpoint_service;
pub mod console_drain;
pub mod coord_attest;
pub mod coord_client;
pub mod coordinator;
pub mod device_ring;
pub mod flush_group;
pub mod gro_receive;
pub mod harvester;
pub mod hpke;
pub mod identity;
pub mod kms_client;
pub mod kms_transport;
pub mod l3_forwarder;
pub mod mock_kms;
pub mod net_backend;
pub mod object_store;
pub mod p0_net_tls;
pub mod p0_tls_crypto;
pub mod packfile;
pub mod pin_batcher;
pub mod poll_sleep;
pub mod publisher;
pub mod restore;
pub mod runtime;
pub mod s3_gcs_client;
pub mod snp_evidence;
pub mod streamer;
pub mod tdx_evidence;
pub mod upstream_blk;
pub mod upstream_net;
pub mod volume_crypto;
pub mod writer_epoch;
pub mod x25519_blinded;

pub use blk_backend::{
    BlkBackend, BlkBackendError, BlkReqKind, BlkUpstreamOp, CompletionOutcome, PollOutcome,
    SyncRejectReason, UpstreamBlkTarget, UpstreamHandle, UpstreamLocation, UpstreamResult,
    VirtioBlkReqHdr, VolumeError, VolumeExtent, VolumeTable, VIRTIO_BLK_BLOCK_SIZE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_HDR_LEN, VIRTIO_BLK_SECTORS_PER_BLOCK, VIRTIO_BLK_SECTOR_SIZE,
    VIRTIO_BLK_STATUS_LEN, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
};
pub use checkpoint_service::{
    attested_instance_key, verify_coordinator_session_binding, CheckpointService,
    CheckpointServiceConfig, CheckpointServiceError, CheckpointServiceHook,
    CheckpointServiceMetrics, CheckpointTickReport, EncryptedVolumeReader, HarvesterVolumeReader,
    ServiceAgentConfig, DEFAULT_HARVESTER_READ_MAX_POLLS, DEFAULT_MAX_ACK_NOTICES_PER_TICK,
    DEFAULT_MAX_PUBLISHES_PER_TICK, DEFAULT_MAX_PUBLISH_RETRIES,
    DEFAULT_MAX_TRACKED_PUBLISHER_KEYS, DEFAULT_PUBLISH_INITIAL_BACKOFF_MS,
    DEFAULT_PUBLISH_MAX_BACKOFF_MS,
};
pub use console_drain::{
    read_agent_exit_status, ConsoleDrainError, ConsoleDrainSummary, ConsoleDrainer,
    CONSOLE_RING_EXIT_STATUS_OFFSET, CONSOLE_RING_EXIT_VALID_OFFSET, CONSOLE_RING_HEAD_OFFSET,
    CONSOLE_RING_MASK, CONSOLE_RING_TAIL_OFFSET, DEFAULT_CONSOLE_DRAIN_BUDGET,
};
#[cfg(feature = "test-console")]
pub use console_drain::{ConsoleSink, P0FrameConsoleSink, CONSOLE_DRAIN_BUF_SIZE};
pub use coord_attest::{
    build_coord_attest_request, build_coord_pop_transcript, prepare_coord_attestation_req,
    CoordAttestError, CoordAttestRequest, CoordIssuedNonce, MockCoordAttestationVerifier,
    COORD_POP_TRANSCRIPT_DOMAIN, DEFAULT_MAX_PENDING_NONCES, MAX_NONCE_TTL_NS,
};
pub use coord_client::{
    decode_request_frame, decode_response_frame, encode_request_frame, encode_response_frame,
    CoordAttestationClient, CoordClientConfig, CoordClientError, CoordClock, CoordConnState,
    CoordDispatchOutcome, CoordEvidenceProvider, CoordFrameDecoder, CoordRpcRequest,
    CoordRpcResponse, CoordServerDispatcher, CoordServerErrorCode, CoordWireError,
    CoordinatorClient, COORD_FRAME_HEADER_LEN, COORD_TLS_EXPORTER_CONTEXT,
    COORD_TLS_EXPORTER_LABEL, COORD_WIRE_MAGIC, COORD_WIRE_VERSION, DEFAULT_COORD_MAX_POLL_STEPS,
    DEFAULT_COORD_NONCE_TTL_NS, DEFAULT_COORD_POLL_STEP_NS, DEFAULT_COORD_RPC_TIMEOUT_NS,
    DEFAULT_MAX_CHALLENGES_PER_CONN, MAX_CLIENT_WAIT_SLICE_NS, MAX_COORD_FRAME_LEN,
    MAX_COORD_FRAME_PAYLOAD_LEN, MAX_LINEAGE_HISTORY_LEN, MAX_PIN_BATCH_ENTRIES,
    MAX_REASONABLE_HISTORY_TOTAL,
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
pub use flush_group::{
    merge_upstream_result, DeviceFlushGroup, FlushCompletion, FlushEpochPhase, FlushGroupError,
    FlushGroupStats, FlushIssueOutcome, FlushWaiter,
};
pub use gro_receive::{
    GroConfig, GroError, GroFlowKey, GroPacket, GroStats, GroTable, DEFAULT_GRO_IDLE_TIMEOUT_NS,
    DEFAULT_GRO_MAX_AGE_NS, DEFAULT_GRO_MAX_FLOWS, DEFAULT_GRO_MAX_FLOWS_PER_AGENT,
    DEFAULT_GRO_MAX_SEGMENTS, MAX_GRO_PACKET_BYTES, MIN_GRO_PACKET_BYTES, TCP_FLAG_ACK,
    TCP_FLAG_ECE, TCP_FLAG_URG,
};
pub use harvester::{
    BlkBackendPollOps, BlockHarvester, HarvesterConfig, HarvesterError, HarvesterStats,
    SweepReport, DEFAULT_MAX_COMPLETIONS_PER_SWEEP, DEFAULT_PER_AGENT_BUDGET,
};
pub use hpke::{
    hpke_backend_name, hpke_open_base_with_blinded_handle, hpke_open_base_with_handle,
    hpke_seal_base, HpkeBaseSealed, HpkeError, HPKE_AEAD_ID_AES_256_GCM, HPKE_ENC_LEN,
    HPKE_KDF_ID_HKDF_SHA256, HPKE_KEM_ID_X25519_HKDF_SHA256, HPKE_KEY_LEN, HPKE_MODE_BASE,
    HPKE_NONCE_LEN, HPKE_TAG_LEN,
};
pub use identity::{
    build_attestation_req, compute_report_data, hpke_handle_backend_name, report_data_for_req,
    verify_ed25519_signature, AttestationEvidence, AttestationProtocolTag, AttestationReq,
    AttestationRespHeader, BlindedHpkeRecipientHandle, BootIdentity, EntropySource, EvidencePolicy,
    HpkeRecipientHandle, IdentityError, LaunchDigest, SharedSecretBytes, SigningKeyHandle,
    TestEvidenceSigner, TestEvidenceVerifier, VerificationError, ATTESTATION_MAX_PUBKEY_LEN,
    ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN, EVIDENCE_SIGNING_PAYLOAD_LEN, LAUNCH_DIGEST_LEN,
    NONCE_LEN, REPORT_DATA_LEN, TLS_EXPORTER_LEN, X25519_KEY_LEN,
};
pub use kms_client::{
    KmsClient, KmsClientError, KmsSession, TenantDekTable, KMS_TLS_EXPORTER_CONTEXT,
    KMS_TLS_EXPORTER_LABEL,
};
pub use kms_transport::{
    decode_kms_request_frame, decode_kms_response_frame, derive_kms_server_exporter_from_slot,
    encode_kms_request_frame, encode_kms_response_frame, KmsClock, KmsConnState,
    KmsDispatchOutcome, KmsEvidenceProvider, KmsFrameDecoder, KmsRpcRequest, KmsRpcResponse,
    KmsServerDispatcher, KmsServerErrorCode, KmsTransportClient, KmsTransportConfig,
    KmsTransportError, KmsWireError, KmsWireEvidence, KmsWireEvidenceProvider,
    KmsWireEvidenceVerifier, WireReleaseDeksRequest, DEFAULT_KMS_MAX_POLL_STEPS,
    DEFAULT_KMS_NONCE_TTL_NS, DEFAULT_KMS_POLL_STEP_NS, DEFAULT_KMS_RPC_TIMEOUT_NS,
    DEFAULT_MAX_KMS_NONCES_PER_CONN, EVIDENCE_KIND_SEV_SNP, EVIDENCE_KIND_TDX,
    EVIDENCE_KIND_TEST_ED25519, KMS_FRAME_HEADER_LEN, KMS_WIRE_MAGIC, KMS_WIRE_VERSION,
    MAX_KMS_CLOSE_POLL_STEPS, MAX_KMS_CLOSE_TIMEOUT_NS, MAX_KMS_FRAME_LEN,
    MAX_KMS_FRAME_PAYLOAD_LEN, MAX_KMS_ID_LEN, MAX_KMS_LIST_LEN, MAX_KMS_WAIT_SLICE_NS,
};
pub use l3_forwarder::{
    build_arp_reply_frame, build_arp_request_frame, rfc1624_update_ipv4_addr,
    update_partial_csum_ipv4_addr, AgentId, ArpCache, ArpCacheEntry, ArpConfig, ArpDropReason,
    ArpPacket, ArpProcessOutcome, ArpResolveOutcome, ArpStats, DropReason, EgressPolicy,
    EgressRule, ForwarderConfig, ForwarderError, ForwarderStats, ForwardingMode, InboundOutcome,
    Ipv4Cidr, L3Forwarder, L4Proto, NatEntry, NatKey, OutboundArpOutcome, OutboundOutcome,
    PendingArpFrame, PortRange, RejectDetail, ARP_FRAME_LEN, ARP_HLEN_ETHERNET, ARP_HTYPE_ETHERNET,
    ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PKT_LEN, ARP_PLEN_IPV4, ARP_PTYPE_IPV4, BROADCAST_MAC,
    DEFAULT_ARP_RETRY_INTERVAL_NS, DEFAULT_ARP_TTL_NS, DEFAULT_MAX_ARP_ENTRIES,
    DEFAULT_MAX_NAT_ENTRIES, DEFAULT_MAX_NAT_ENTRIES_PER_AGENT, DEFAULT_MAX_PENDING_ARP_FRAMES,
    DEFAULT_MAX_PENDING_PER_AGENT, DEFAULT_NAT_ICMP_IDLE_TIMEOUT_NS, DEFAULT_NAT_IDLE_TIMEOUT_NS,
    DEFAULT_NAT_TCP_CLOSED_TIMEOUT_NS, DEFAULT_NAT_TCP_RST_TIMEOUT_NS,
    DEFAULT_NAT_UDP_IDLE_TIMEOUT_NS, DEFAULT_PENDING_ARP_TTL_NS, DEFAULT_PORT_RANGE_END,
    DEFAULT_PORT_RANGE_START, DROP_REASON_COUNT, ETH_TYPE_ARP, GUEST_GATEWAY_IPV4, GUEST_IPV4_ADDR,
    GUEST_IPV4_PREFIX_LEN, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_MIN_HDR_LEN,
    IPV4_RF_AND_FRAG_MASK, IP_PROTO_ICMP,
};
pub use mock_kms::{
    build_hpke_dek_aad, build_pop_transcript, seal_dek_for_recipient, seal_dek_hpke_for_recipient,
    unwrap_dek_hpke_with_handle, unwrap_dek_with_handle, CoordinatorGrantSigner, HpkeDekEnvelope,
    IssuedNonce, KmsError, MockKms, PlacementGrant, PlaintextDek, ReleaseDeksRequest,
    ReleasedDekEnvelope, DEK_LEN, DEK_TAG_LEN, GRANT_ID_LEN, KMS_HPKE_AAD_DOMAIN, KMS_HPKE_INFO,
};
pub use net_backend::{
    rfc1624_update_u16, validate_and_clamp_frame, validate_and_clamp_frame_with_mtu,
    validate_and_clamp_packet, validate_and_clamp_packet_with_mtu, NetBackendError,
    NetBackendStats, NetDirection, NetDropReason, RxDeliverResult, TxPollResult, ValidatedNetFrame,
    VirtioNetBackend, VirtioNetHdr, IPV4_FRAG_MASK, IPV4_MIN_HDR_LEN, IP_PROTO_TCP,
    MAX_NET_FRAME_LEN, NET_MAX_PACKET_SIZE, TCP_CSUM_OFFSET, TCP_FLAG_SYN, TCP_MIN_HDR_LEN,
    TCP_OPT_EOL, TCP_OPT_MSS, TCP_OPT_MSS_LEN, TCP_OPT_NOP, VIRTIO_NET_HDR_F_DATA_VALID,
    VIRTIO_NET_HDR_F_KNOWN_MASK, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
pub use object_store::{MockObjectStore, ObjectStore, ObjectStoreError};
pub use p0_net_tls::{
    DemuxDestination, DemuxDropReason, ExporterKeyLog, ExporterSecretSlot, P0NetConfig,
    P0NetEndpoint, P0NetError, P0NetPollOutcome, P0NetStats, P0NetTransport, P0SessionId,
    P0SessionState, P0TlsConfig, UpstreamNetDemux, DEFAULT_P0_EPHEMERAL_PORT_END,
    DEFAULT_P0_EPHEMERAL_PORT_START, DEFAULT_P0_FRAME_QUEUE_CAP, DEFAULT_P0_MAX_SESSIONS,
    DEFAULT_P0_MIN_UNIX_SECS, DEFAULT_P0_MTU, DEFAULT_P0_PLAINTEXT_RX_BUF_BYTES,
    DEFAULT_P0_PLAINTEXT_TX_BUF_BYTES, DEFAULT_P0_TCP_CONNECT_TIMEOUT_NS,
    DEFAULT_P0_TCP_RX_BUF_BYTES, DEFAULT_P0_TCP_STALL_TIMEOUT_NS, DEFAULT_P0_TCP_TX_BUF_BYTES,
    DEFAULT_P0_TLS_HANDSHAKE_TIMEOUT_NS, DEFAULT_P0_TLS_IN_BUF_BYTES, DEFAULT_P0_TLS_OUT_BUF_BYTES,
    MAX_P0_MTU, MAX_P0_SESSIONS, MAX_TLS13_PLAINTEXT_RECORD_BYTES, MIN_P0_MTU,
    MIN_P0_TLS_BUF_BYTES,
};
pub use p0_tls_crypto::{
    crypto_provider_from_entropy, derive_tls13_exporter, hkdf_expand_label_rfc8446,
    p0_crypto_provider, seed_global_bytes, seed_global_entropy, seeded_crypto_provider,
    Ed25519SigningKey, P0SecureRandom, P0TimeProvider, P256SigningKey, Tls13HashSuite,
    KX_SECP256R1, KX_X25519, P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_CIPHER_SUITES,
    SUPPORTED_KX_GROUPS, SUPPORTED_SIG_ALGS, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    VERIFY_ECDSA_P256_SHA256, VERIFY_ED25519,
};
pub use packfile::{
    CompressionKind, ExtentKey, IndexId, PackId, PackIndex, PackIndexEntry, PackIndexPack, PackKey,
    PackfileError, PackfileReader, PackfileSealResult, PackfileWriter, TenantId, WrittenExtent,
    AES256_KEY_LEN, EXTENT_HEADER_LEN, EXTENT_MAC_HKDF_DOMAIN, GCM_BLOCK_LEN, GCM_NONCE_LEN,
    GCM_TAG_LEN, INDEX_AAD_DOMAIN, INDEX_HKDF_DOMAIN, INDEX_ID_LEN, MAX_EXTENT_KEY_LEN,
    MAX_INDEX_ENTRIES, MAX_PACK_INDEX_BYTES, MAX_TENANT_ID_LEN, PACKFILE_CHUNK_OVERHEAD,
    PACKFILE_CHUNK_SIZE, PACKFILE_DEK_LEN, PACKFILE_FOOTER_LEN, PACKFILE_FOOTER_MAGIC,
    PACKFILE_MAGIC, PACKFILE_MAX_BYTES, PACKFILE_MAX_EXTENT_BYTES, PACKFILE_META_FRAME_LEN,
    PACKFILE_VERSION, PACK_CHUNK_AAD_DOMAIN, PACK_HKDF_DOMAIN, PACK_ID_LEN,
    PACK_INDEX_FOOTER_MAGIC, PACK_INDEX_MAGIC, PACK_INDEX_VERSION, PACK_KEY_LEN,
    PACK_META_AAD_DOMAIN,
};
pub use pin_batcher::{
    BaseRecordUpdate, ConfirmedPin, EnqueueOutcome, FailedPin, ManifestIdentity, PinBatcher,
    PinBatcherConfig, PinBatcherError, PinBatcherMetrics, PinRetryReason, PinTerminalReason,
    PinTickReport, RetriedPin, DEFAULT_INITIAL_RETRY_BACKOFF_MS, DEFAULT_MAX_BATCH_ENTRIES,
    DEFAULT_MAX_PENDING_PINS, DEFAULT_MAX_PENDING_PINS_PER_AGENT, DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_RETRY_BACKOFF_MS, DEFAULT_PIN_TICK_MS, MAX_PIN_TICK_MS,
    MAX_RECENT_CONFIRMED_PER_AGENT, MIN_PIN_TICK_MS,
};
pub use poll_sleep::{
    hot_window_expired, notify_worker_if_sleeping, should_wake_worker, validate_assigned_rings,
    FramePollBackend, PollSleepError, PollSleepOps, PollStepOutcome, WorkerPollState, WorkerPoller,
    HOT_WINDOW_NS,
};
pub use publisher::{
    index_object_key, manifest_object_key, pack_object_key, CheckpointPublisher, ClosedPack,
    ConfirmationMismatchKind, PendingAgentCheckpoint, PublishMetadata, PublishPhase,
    PublishedCheckpoint, PublisherConfig, PublisherError, PublisherMetrics, TenantTickReport,
    TickPublishReport,
};
pub use restore::{
    fetch_and_verify_chain, restore_checkpoint, restore_checkpoint_from_ref, RestoreConfig,
    RestoreError, RestoreMetrics, RestoreResult, VerifiedManifest, DEFAULT_MAX_CHAIN_LEN,
    DEFAULT_MAX_PACK_CACHE_BYTES, DEFAULT_MAX_STREAM_BYTES, DEFAULT_RESTORE_CACHE_BLOCKS,
    MAX_MANIFEST_BYTES,
};
pub use runtime::{
    copy_bytes_bounded, copy_then_validate, read_snap_ack, read_snap_revoke, read_u16_array_copy,
    CopyValidateError, P0Frame, RuntimeError, WorkerContext, WorkerTickHook,
};
pub use s3_gcs_client::{
    base64_decode, base64_encode, crc32c_checksum, crc32c_update, format_amz_date, hex_encode,
    parse_http_response, sign_aws_sigv4, uri_encode_path, uri_encode_segment,
    validate_same_origin_location, AwsCredentials, ClientDriver, ClientError, GcsConfig,
    GcsCredentials, GcsObjectStore, HttpLimits, HttpResponse, HttpResponseParser, S3Config,
    S3ObjectStore, SigV4Request, SigV4Signature, DEFAULT_GCS_RESUMABLE_CHUNK_SIZE,
    DEFAULT_GCS_RESUMABLE_THRESHOLD, DEFAULT_HTTPS_PORT, DEFAULT_MAX_CHUNKS,
    DEFAULT_MAX_CHUNK_LINE_BYTES, DEFAULT_MAX_HTTP_BODY_BYTES, DEFAULT_MAX_HTTP_HEADERS,
    DEFAULT_MAX_HTTP_HEADER_BYTES, DEFAULT_MAX_POLLS_PER_REQUEST, DEFAULT_OBJECT_STORE_MAX_RETRIES,
    DEFAULT_REQUEST_TIMEOUT_NS, DEFAULT_S3_MULTIPART_THRESHOLD, DEFAULT_S3_PART_SIZE,
    EMPTY_SHA256_HEX, MAX_S3_MULTIPART_PARTS,
};
pub use snp_evidence::{
    SnpAttestationReport, SnpEvidenceError, SNP_OFF_CURRENT_TCB, SNP_OFF_GUEST_SVN,
    SNP_OFF_MEASUREMENT, SNP_OFF_POLICY, SNP_OFF_REPORTED_TCB, SNP_OFF_REPORT_DATA,
    SNP_OFF_RESERVED_TAIL, SNP_OFF_SIG_ALGO, SNP_OFF_SIG_R, SNP_OFF_SIG_S, SNP_OFF_VERSION,
    SNP_OFF_VMPL, SNP_P384_FIXED_SIG_LEN, SNP_P384_SEC1_UNCOMPRESSED_LEN, SNP_POLICY_DEBUG_BIT,
    SNP_POLICY_DEFAULT_VALID, SNP_POLICY_MIGRATE_MA_BIT, SNP_POLICY_RESERVED_BIT_17,
    SNP_POLICY_SMT_BIT, SNP_REPORT_LEN, SNP_REPORT_VERSION_MAX, SNP_REPORT_VERSION_MIN,
    SNP_SIGNED_BODY_LEN, SNP_SIG_ALGO_ECDSA_P384_SHA384, SNP_SIG_COMPONENT_LEN, SNP_SIG_FIELD_LEN,
};
#[cfg(not(target_os = "none"))]
pub use snp_evidence::{
    SnpEvidencePolicy, SnpEvidenceVerifier, SnpKmsLoopback, SnpLoopbackTransport, SnpReportParams,
    SnpTcbLayout, SnpTcbParts, TestVcekSigner,
};
pub use streamer::{
    is_g2p_ring_full, AgentStreamConfig, BlockIoReader, CancelSignal, CheckpointStreamer,
    FallbackReason, FlushReleasesReport, G2pEvent, ReadOnlyBlockIo, RestartReport, SendMode,
    StagedCheckpoint, StagedPack, StreamerError, StreamerMetrics, ValidatedSnapAck,
    VolumeBlockReader, DEFAULT_MAX_STAGED_BYTES, DEFAULT_STREAM_CACHE_BLOCKS,
    DEFAULT_STREAM_EXTENT_TARGET_BYTES, MAX_PENDING_RELEASES_PER_AGENT,
};
pub use tdx_evidence::{
    TdxEvidenceError, TdxQuoteV4, TDX_ATT_KEY_TYPE_ECDSA_P256, TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
    TDX_HEADER_USER_DATA_LEN, TDX_INTEL_QE_VENDOR_ID, TDX_MIN_SIG_DATA_LEN, TDX_MR_LEN,
    TDX_OFF_ATT_KEY_TYPE, TDX_OFF_HEADER_RESERVED, TDX_OFF_MRCONFIGID, TDX_OFF_MROWNER,
    TDX_OFF_MROWNERCONFIG, TDX_OFF_MRSEAM, TDX_OFF_MRSIGNER_SEAM, TDX_OFF_MRTD,
    TDX_OFF_QE_VENDOR_ID, TDX_OFF_REPORTDATA, TDX_OFF_RTMR0, TDX_OFF_SEAMATTRIBUTES,
    TDX_OFF_SIG_DATA, TDX_OFF_SIG_DATA_LEN, TDX_OFF_TDATTRIBUTES, TDX_OFF_TEE_TCB_SVN,
    TDX_OFF_TEE_TYPE, TDX_OFF_USER_DATA, TDX_OFF_VERSION, TDX_OFF_XFAM, TDX_P256_FIXED_SIG_LEN,
    TDX_P256_RAW_PUBKEY_LEN, TDX_P256_SEC1_UNCOMPRESSED_LEN, TDX_QE_AUTH_DATA_LEN_FIELD_LEN,
    TDX_QE_CERT_DATA_HDR_LEN, TDX_QE_CERT_DATA_TYPE_QE_REPORT, TDX_QE_REPORT_LEN,
    TDX_QE_REPORT_SIG_LEN, TDX_QUOTE_BODY_LEN, TDX_QUOTE_HEADER_LEN, TDX_QUOTE_MAX_LEN,
    TDX_QUOTE_MIN_LEN, TDX_QUOTE_V4_MIN_LEN, TDX_QUOTE_VERSION_V4, TDX_RTMR_COUNT,
    TDX_SIGNED_BODY_LEN, TDX_TCB_SVN_LEN, TDX_TD_ATTR_ALLOWED_MASK, TDX_TD_ATTR_DEBUG_BIT,
    TDX_TD_ATTR_DEFAULT_VALID, TDX_TD_ATTR_MIGRATABLE_BIT, TDX_TD_ATTR_PERFMON_BIT,
    TDX_TD_ATTR_SEPT_VE_DISABLE_BIT, TDX_TEE_TYPE_TDX, TDX_V4_MIN_SIG_DATA_LEN,
    TDX_XFAM_DEFAULT_ALLOWED_MASK,
};
#[cfg(not(target_os = "none"))]
pub use tdx_evidence::{
    TdxEvidencePolicy, TdxEvidenceVerifier, TdxKmsLoopback, TdxLoopbackTransport, TdxQuoteParams,
    TestTdxQeSigner,
};
pub use upstream_blk::{
    desc_id_device, CompletionMatch, DeviceFailureReason, DeviceState, PollCompletions, SgSegment,
    SubmitError, UpstreamBlkCompletion, UpstreamBlkConfig, UpstreamBlkDriver, UpstreamBlkError,
    UpstreamBlkReq, UpstreamBlkStats, UpstreamReqId, DEFAULT_MAX_BATCH_DESCS,
    DEFAULT_MAX_IN_FLIGHT_DESCS, DEFAULT_MAX_SG_SEGMENTS, REQUIRED_UPSTREAM_BLK_FEATURES,
    VIRTIO_BLK_F_CONFIG_WCE,
};
pub use upstream_net::{
    complete_needs_csum_in_place, decode_rx_frame, decode_rx_frame_into,
    decode_rx_frame_into_with_mtu, decode_rx_frame_with_mtu, estimate_tx_plan,
    fold_ones_complement, internet_checksum, ipv4_header_checksum, lower_rx_hdr_offsets,
    negotiate_upstream_net_features, net_desc_id_device, ones_complement_sum_add,
    prepare_tx_frames, prepare_tx_frames_with_mtu, pseudo_header_sum_ipv4, pseudo_header_sum_ipv6,
    raise_tx_hdr_offsets, segment_tcp_ipv4, segment_tcp_ipv6, tcp_checksum_ipv4, tcp_checksum_ipv6,
    udp_checksum_ipv4, udp_checksum_ipv6, update_ipv4_header_checksum,
    validate_and_clamp_ipv6_packet, validate_and_clamp_ipv6_packet_with_mtu, DecodedRxPacket,
    EncodedUpstreamFrame, EthernetHdr, NetCompletionMatch, NetIoKind, NetPollCompletions,
    NetSubmitError, PreparedTx, TxPath, TxPlanEstimate, TxSubmitSummary, UpstreamNetCompletion,
    UpstreamNetConfig, UpstreamNetDriver, UpstreamNetError, UpstreamNetReqId, UpstreamNetStats,
    ValidatedIpv6Frame, DEFAULT_MAX_NET_BATCH_DESCS, DEFAULT_MAX_NET_IN_FLIGHT_DESCS, ETH_ADDR_LEN,
    ETH_HDR_LEN, ETH_TYPE_IPV4, ETH_TYPE_IPV6, IPV6_HDR_LEN, IP_PROTO_UDP,
    MAX_UPSTREAM_NET_FRAME_LEN, MIN_UPSTREAM_NET_FRAME_LEN, TCP_FLAG_CWR, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_RST, UDP_CSUM_OFFSET, UDP_MIN_HDR_LEN, VIRTIO_NET_F_CSUM,
    VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6,
    VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6, VIRTIO_NET_HDR_GSO_TCPV6,
};
pub use volume_crypto::{
    derive_volume_xts_key, dual_check_enabled, FixedKeyTestProvider, VolumeCrypto,
    VolumeCryptoError, VolumeDek, VolumeGuard, VolumeKeyTable, VolumeXtsKey, XtsAes256,
    XTS_AES_KEY_LEN, XTS_BLOCK_LEN, XTS_DATA_UNIT_SIZE, XTS_DEK_LEN, XTS_HKDF_INFO_DOMAIN,
    XTS_HKDF_SALT, XTS_KEY_LEN, XTS_SECTOR_SIZE,
};
pub use writer_epoch::{
    acquire_writer_on_resume, execute_signed_acquire_writer, execute_signed_fork,
    fork_from_checkpoint, open_readonly, prepare_acquire_writer, prepare_fork, rebind_for_fork,
    session_from_identity, session_from_signing_key, sign_coordinator_request,
    verify_signed_request, AcquiredLease, CoordinatorRequest, LeaseOrigin, PreparedAcquireWriter,
    PreparedFork, ReadOnlyCheckpoint, RecoveryFailureReason, SignedCoordinatorRequest,
    WriterEpochError, WriterLease, COORD_OP_ACQUIRE_WRITER, COORD_OP_FORK, COORD_REQ_DOMAIN,
    COORD_REQ_DOMAIN_LEN, COORD_REQ_NONCE_LEN,
};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
