//! End-to-end integration tests for `CK13-coordinator-client`:
//!
//! Runs the real stack:
//! `CoordinatorClient` -> canonical binary frames -> `IO14` `P0NetEndpoint`
//! (smoltcp + rustls TLS 1.3 client + RFC 8446 §7.5 EKM exporter) -> in-memory
//! L2 Ethernet loopback -> `smoltcp` + `rustls::server::UnbufferedServerConnection`
//! -> `CoordServerDispatcher` -> `CK12` `MockCoordAttestationVerifier` -> `MockCoordinator`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ckpt_types::{ManifestId, DIGEST_256_LEN, LINEAGE_ID_LEN};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use partition0_io::{
    compute_report_data, decode_response_frame, encode_request_frame, encode_response_frame,
    p0_crypto_provider, seed_global_bytes, AttestationEvidence, AttestationProtocolTag,
    AttestationReq, BootIdentity, CoordAttestError, CoordClientConfig, CoordClientError,
    CoordClock, CoordConnState, CoordDispatchOutcome, CoordEvidenceProvider, CoordFrameDecoder,
    CoordRpcRequest, CoordRpcResponse, CoordServerDispatcher, CoordServerErrorCode, CoordWireError,
    Coordinator, CoordinatorClient, CoordinatorError, CoordinatorFault, CoordinatorSession,
    Ed25519SigningKey, EntropySource, EvidencePolicy, ExporterKeyLog, ExporterSecretSlot,
    IdentityError, InstanceKey, LaunchDigest, LineageId, MockCoordAttestationVerifier,
    MockCoordinator, P0NetConfig, P0NetEndpoint, P0NetError, P0NetTransport, P0TimeProvider,
    P0TlsConfig, PinRootEntry, PinRootOutcome, TestEvidenceSigner, TestEvidenceVerifier,
    COORD_FRAME_HEADER_LEN, COORD_TLS_EXPORTER_CONTEXT, COORD_TLS_EXPORTER_LABEL, COORD_WIRE_MAGIC,
    COORD_WIRE_VERSION, ETH_HDR_LEN, LAUNCH_DIGEST_LEN, MAX_COORD_FRAME_PAYLOAD_LEN,
    P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS, TLS13_AES_256_GCM_SHA384,
    TLS_EXPORTER_LEN,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{RootCertStore, ServerConfig};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [192, 0, 2, 1];
const SERVER_PORT: u16 = 443;
const SERVER_NAME: &str = "coord.skyuos.test";
const NOW_UNIX_VALID: u64 = 1_781_481_600; // 2026-06-15 00:00:00 UTC
const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const LAUNCH_DIGEST: LaunchDigest = [0x42; LAUNCH_DIGEST_LEN];
const MIN_TCB: u64 = 10;

// ============================================================================
// Pure-Rust minimal X.509 v3 Ed25519 cert builder (matching IO14 test harness)
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_int(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = raw[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_bit_string(unused: u8, bits: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bits.len());
    body.push(unused);
    body.extend_from_slice(bits);
    der_tlv(0x03, &body)
}

fn der_utctime(yy: u16, mm: u8, dd: u8) -> Vec<u8> {
    let s = format!("{:02}{mm:02}{dd:02}000000Z", yy % 100);
    der_tlv(0x17, s.as_bytes())
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[attr])])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid)];
    if critical {
        fields.push(der_tlv(0x01, &[0xff]));
    }
    fields.push(der_tlv(0x04, value));
    der_seq(&fields)
}

fn build_ed25519_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_sk: &Ed25519DalekSigningKey,
    issuer_sk: &Ed25519DalekSigningKey,
    is_ca: bool,
    san_dns: &[&str],
) -> CertificateDer<'static> {
    let alg = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let spki = Ed25519SigningKey::from_bytes(subject_sk.to_bytes())
        .spki_der()
        .as_ref()
        .to_vec();
    let mut exts = Vec::new();
    let bc = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x13], true, &bc));
    let ku = if is_ca {
        der_bit_string(1, &[0x06])
    } else {
        der_bit_string(7, &[0x80])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x0f], true, &ku));
    if !is_ca {
        let eku = der_seq(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &eku));
        let names: Vec<Vec<u8>> = san_dns
            .iter()
            .map(|d| der_tlv(0x82, d.as_bytes()))
            .collect();
        exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &der_seq(&names)));
    }
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int(2)),
        der_int(serial),
        alg.clone(),
        der_name_cn(issuer_cn),
        der_seq(&[der_utctime(2026, 1, 1), der_utctime(2027, 1, 1)]),
        der_name_cn(subject_cn),
        spki,
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig = issuer_sk.sign(&tbs).to_bytes();
    CertificateDer::from(der_seq(&[tbs, alg, der_bit_string(0, &sig)]))
}

struct CertBundle {
    ca_cert: CertificateDer<'static>,
    leaf_cert: CertificateDer<'static>,
    leaf_sk: Ed25519DalekSigningKey,
}

fn make_certs(seed_byte: u8) -> CertBundle {
    let ca_sk = Ed25519DalekSigningKey::from_bytes(&[seed_byte; 32]);
    let leaf_sk = Ed25519DalekSigningKey::from_bytes(&[seed_byte.wrapping_add(17); 32]);
    let ca_cert = build_ed25519_cert(
        1,
        "SkyuOS Test CA",
        "SkyuOS Test CA",
        &ca_sk,
        &ca_sk,
        true,
        &[],
    );
    let leaf_cert = build_ed25519_cert(
        2,
        "SkyuOS Test CA",
        SERVER_NAME,
        &leaf_sk,
        &ca_sk,
        false,
        &[SERVER_NAME],
    );
    CertBundle {
        ca_cert,
        leaf_cert,
        leaf_sk,
    }
}

// ============================================================================
// Deterministic RNG, clock, and evidence providers
// ============================================================================

struct SeqRng(u8);

impl EntropySource for SeqRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for b in dest {
            *b = self.0;
            self.0 = self.0.wrapping_add(1).max(1);
        }
        Ok(())
    }
}

struct TestClock {
    now_ns: u64,
    unix_secs: u64,
}

impl TestClock {
    fn new() -> Self {
        Self {
            now_ns: 1_000_000_000,
            unix_secs: NOW_UNIX_VALID,
        }
    }
}

impl CoordClock for TestClock {
    fn now_ns(&mut self) -> u64 {
        self.now_ns
    }

    fn now_unix_secs(&mut self) -> u64 {
        self.unix_secs
    }

    fn wait_ns(&mut self, delay_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delay_ns.min(1_000_000));
    }
}

struct RecordingEvidenceProvider {
    signer: Arc<TestEvidenceSigner>,
    override_tag: Option<AttestationProtocolTag>,
    override_exporter: Option<[u8; TLS_EXPORTER_LEN]>,
    recorded_exporters: Vec<[u8; TLS_EXPORTER_LEN]>,
}

impl RecordingEvidenceProvider {
    fn new(signer: Arc<TestEvidenceSigner>) -> Self {
        Self {
            signer,
            override_tag: None,
            override_exporter: None,
            recorded_exporters: Vec::new(),
        }
    }
}

impl CoordEvidenceProvider for RecordingEvidenceProvider {
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, CoordAttestError> {
        self.recorded_exporters.push(req.tls_exporter);
        let tag = self
            .override_tag
            .unwrap_or(AttestationProtocolTag::P0CoordV1);
        let exporter = self.override_exporter.unwrap_or(req.tls_exporter);
        let hpke_len = req.hpke_pubkey_len as usize;
        let sign_len = req.signing_pubkey_len as usize;
        let rd = compute_report_data(
            tag,
            &req.hpke_pubkey[..hpke_len],
            &req.signing_pubkey[..sign_len],
            &req.nonce,
            &exporter,
        )?;
        Ok(self
            .signer
            .sign_evidence(tag, LAUNCH_DIGEST, MIN_TCB, false, false, rd)?)
    }
}

// ============================================================================
// In-memory L2 Ethernet loopback + real TLS 1.3 CoordServerDispatcher peer
// ============================================================================

struct MemEthDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl MemEthDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

struct MemRx(Vec<u8>);
impl RxToken for MemRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for MemTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for MemEthDevice {
    type RxToken<'a> = MemRx;
    type TxToken<'a> = MemTx<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((MemRx(frame), MemTx(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(MemTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1500 + ETH_HDR_LEN;
        caps
    }
}

#[derive(Clone)]
enum ServerReplyFault {
    None,
    WrongRequestId(u64),
    TruncateAndClose,
    OversizedHeader,
    WrongOpcode(CoordRpcResponse),
    MismatchedAttestedKey(InstanceKey),
    OverrideServerExporter([u8; TLS_EXPORTER_LEN]),
    DropChallengeReply,
    MalformedChallengeHeader,
    DropAttestReply,
    OverrideQueryHeadLineage(LineageId),
    TrailingByteAfterReply,
    OverrideRawResponse(CoordRpcResponse),
    OverrideAcquireWriterEpoch(u64),
}

struct SharedServerState {
    dispatcher: CoordServerDispatcher,
    conn: CoordConnState,
    rng: SeqRng,
    now_ns: u64,
    server_cfg: Arc<ServerConfig>,
    device: MemEthDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    tls: Option<UnbufferedServerConnection>,
    exporter_slot: Arc<ExporterSecretSlot>,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    tx_plaintext: VecDeque<u8>,
    decoder: CoordFrameDecoder,
    close_after_tx: bool,
    sent_close_notify: bool,
    frames_received: usize,
    reply_fault: ServerReplyFault,
}

impl SharedServerState {
    fn new(certs: &CertBundle, evidence_signer: &TestEvidenceSigner, seed_tag: u8) -> Self {
        let mut seed = [0x6d; 32];
        seed[0] ^= seed_tag;
        seed_global_bytes(&seed).unwrap();

        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
            kx_groups: p0_crypto_provider().kx_groups.clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let time_provider = Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID));
        let exporter_slot = Arc::new(ExporterSecretSlot::new());
        let cert_key = CertifiedKey::new(
            vec![certs.leaf_cert.clone()],
            Arc::new(Ed25519SigningKey::from_bytes(certs.leaf_sk.to_bytes())),
        );
        let mut server_cfg = ServerConfig::builder_with_details(provider, time_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert_key)));
        server_cfg.key_log = Arc::new(ExporterKeyLog::new(exporter_slot.clone()));
        let server_cfg = Arc::new(server_cfg);

        let mut device = MemEthDevice::new();
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(SERVER_MAC)));
        icfg.random_seed = 0xfeed_face_cafe_0000 ^ (seed_tag as u64);
        let mut iface = Interface::new(icfg, &mut device, Instant::from_micros(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(SmolIpv4Cidr::new(
                    Ipv4Address::from_octets(SERVER_IP),
                    24,
                )))
                .unwrap();
        });

        let mut sockets = SocketSet::new(vec![]);
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
        );
        sock.listen(SERVER_PORT).unwrap();
        let tcp_handle = sockets.add(sock);
        let tls = Some(UnbufferedServerConnection::new(server_cfg.clone()).unwrap());

        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*evidence_signer.public_key(), policy).unwrap();
        let verifier = MockCoordAttestationVerifier::new(ev).unwrap();
        let dispatcher = CoordServerDispatcher::new(verifier, MockCoordinator::new());
        let conn = dispatcher.new_conn_state();

        Self {
            dispatcher,
            conn,
            rng: SeqRng(seed_tag.wrapping_add(50).max(1)),
            now_ns: 1_000_000_000,
            server_cfg,
            device,
            iface,
            sockets,
            tcp_handle,
            tls,
            exporter_slot,
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            tx_plaintext: VecDeque::new(),
            decoder: CoordFrameDecoder::new(),
            close_after_tx: false,
            sent_close_notify: false,
            frames_received: 0,
            reply_fault: ServerReplyFault::None,
        }
    }

    fn reset_connection(&mut self) {
        self.conn = self.dispatcher.new_conn_state();
        self.exporter_slot.clear();
        self.incoming_tls.clear();
        self.outgoing_tls.clear();
        self.tx_plaintext.clear();
        self.decoder.clear();
        self.close_after_tx = false;
        self.sent_close_notify = false;
        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        sock.abort();
        sock.listen(SERVER_PORT).unwrap();
        self.tls = Some(UnbufferedServerConnection::new(self.server_cfg.clone()).unwrap());
    }

    fn server_exporter(&self) -> [u8; TLS_EXPORTER_LEN] {
        if let ServerReplyFault::OverrideServerExporter(forced) = self.reply_fault {
            return forced;
        }
        let (secret, len) = self
            .exporter_slot
            .read()
            .expect("server EXPORTER_SECRET captured");
        let suite = partition0_io::Tls13HashSuite::Sha384;
        let mut out = [0u8; TLS_EXPORTER_LEN];
        partition0_io::derive_tls13_exporter(
            suite,
            &secret[..len],
            COORD_TLS_EXPORTER_LABEL,
            Some(COORD_TLS_EXPORTER_CONTEXT),
            &mut out,
        )
        .expect("derive server exporter");
        out
    }

    fn handle_plaintext_frame(&mut self, frame: &[u8]) {
        self.frames_received += 1;
        let exporter = self.server_exporter();
        let outcome = self.dispatcher.handle_frame(
            &mut self.conn,
            frame,
            &exporter,
            &mut self.rng,
            self.now_ns,
        );

        let req_id = u64::from_le_bytes(frame[8..16].try_into().unwrap());
        let opcode = frame[5];

        // Challenge-stage faults (opcode == 0x01).
        if opcode == 0x01 {
            match self.reply_fault.clone() {
                ServerReplyFault::DropChallengeReply => {
                    self.reply_fault = ServerReplyFault::None;
                    return;
                }
                ServerReplyFault::MalformedChallengeHeader => {
                    self.reply_fault = ServerReplyFault::None;
                    let mut hdr = [0u8; COORD_FRAME_HEADER_LEN];
                    hdr[..4].copy_from_slice(&COORD_WIRE_MAGIC);
                    hdr[4] = COORD_WIRE_VERSION;
                    hdr[5] = 0x81;
                    hdr[8..16].copy_from_slice(&req_id.to_le_bytes());
                    hdr[16..20]
                        .copy_from_slice(&((MAX_COORD_FRAME_PAYLOAD_LEN + 1) as u32).to_le_bytes());
                    self.tx_plaintext.extend(hdr);
                    return;
                }
                _ => {}
            }
        }

        // Optional response-tamper fault applied to non-challenge RPC responses (opcode != 0x01).
        if opcode != 0x01 {
            match self.reply_fault.clone() {
                ServerReplyFault::DropAttestReply if opcode == 0x02 => {
                    self.reply_fault = ServerReplyFault::None;
                    return;
                }
                ServerReplyFault::OverrideQueryHeadLineage(spoofed_lineage) if opcode == 0x06 => {
                    self.reply_fault = ServerReplyFault::None;
                    if let CoordDispatchOutcome::Reply(ref bytes) = outcome {
                        let (rid, resp) = decode_response_frame(bytes).unwrap();
                        if let CoordRpcResponse::QueryHead {
                            snapshot: Some(mut snap),
                            history_total,
                            history_start,
                        } = resp
                        {
                            snap.lineage_id = spoofed_lineage;
                            let bad = encode_response_frame(
                                rid,
                                &CoordRpcResponse::QueryHead {
                                    snapshot: Some(snap),
                                    history_total,
                                    history_start,
                                },
                            )
                            .unwrap();
                            self.tx_plaintext.extend(bad);
                            return;
                        }
                    }
                }
                ServerReplyFault::TrailingByteAfterReply => {
                    self.reply_fault = ServerReplyFault::None;
                    if let CoordDispatchOutcome::Reply(bytes) = outcome {
                        self.tx_plaintext.extend(bytes);
                        self.tx_plaintext.push_back(0xfe);
                        return;
                    }
                }
                ServerReplyFault::OverrideRawResponse(resp) => {
                    self.reply_fault = ServerReplyFault::None;
                    let bad = encode_response_frame(req_id, &resp).unwrap();
                    self.tx_plaintext.extend(bad);
                    return;
                }
                ServerReplyFault::OverrideAcquireWriterEpoch(epoch) if opcode == 0x03 => {
                    self.reply_fault = ServerReplyFault::None;
                    let bad = encode_response_frame(
                        req_id,
                        &CoordRpcResponse::AcquireWriter {
                            writer_epoch: epoch,
                        },
                    )
                    .unwrap();
                    self.tx_plaintext.extend(bad);
                    return;
                }
                ServerReplyFault::WrongRequestId(bad_id) => {
                    self.reply_fault = ServerReplyFault::None;
                    if let CoordDispatchOutcome::Reply(bytes) = outcome {
                        let mut tampered = bytes;
                        tampered[8..16].copy_from_slice(&bad_id.to_le_bytes());
                        self.tx_plaintext.extend(tampered);
                        return;
                    }
                }
                ServerReplyFault::TruncateAndClose => {
                    self.reply_fault = ServerReplyFault::None;
                    if let CoordDispatchOutcome::Reply(bytes) = outcome {
                        self.tx_plaintext
                            .extend(&bytes[..COORD_FRAME_HEADER_LEN - 2]);
                        self.close_after_tx = true;
                        return;
                    }
                }
                ServerReplyFault::OversizedHeader => {
                    self.reply_fault = ServerReplyFault::None;
                    let mut hdr = [0u8; COORD_FRAME_HEADER_LEN];
                    hdr[..4].copy_from_slice(&COORD_WIRE_MAGIC);
                    hdr[4] = COORD_WIRE_VERSION;
                    hdr[5] = 0x85;
                    hdr[8..16].copy_from_slice(&req_id.to_le_bytes());
                    hdr[16..20]
                        .copy_from_slice(&((MAX_COORD_FRAME_PAYLOAD_LEN + 1) as u32).to_le_bytes());
                    self.tx_plaintext.extend(hdr);
                    return;
                }
                ServerReplyFault::WrongOpcode(resp) => {
                    self.reply_fault = ServerReplyFault::None;
                    let bad = encode_response_frame(req_id, &resp).unwrap();
                    self.tx_plaintext.extend(bad);
                    return;
                }
                ServerReplyFault::MismatchedAttestedKey(bad_key) => {
                    self.reply_fault = ServerReplyFault::None;
                    let bad = encode_response_frame(
                        req_id,
                        &CoordRpcResponse::Attested {
                            session_key: bad_key,
                        },
                    )
                    .unwrap();
                    self.tx_plaintext.extend(bad);
                    return;
                }
                ServerReplyFault::None
                | ServerReplyFault::OverrideServerExporter(_)
                | ServerReplyFault::DropChallengeReply
                | ServerReplyFault::MalformedChallengeHeader
                | ServerReplyFault::DropAttestReply
                | ServerReplyFault::OverrideQueryHeadLineage(_)
                | ServerReplyFault::OverrideAcquireWriterEpoch(_) => {}
            }
        }

        match outcome {
            CoordDispatchOutcome::Reply(bytes) => {
                self.tx_plaintext.extend(bytes);
            }
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                self.tx_plaintext.extend(bytes);
                self.close_after_tx = true;
            }
            CoordDispatchOutcome::DropReplyAndClose => {
                let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
                sock.abort();
            }
            CoordDispatchOutcome::CloseImmediately(_) => {
                let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
                sock.abort();
            }
        }
    }

    fn poll(&mut self) {
        self.now_ns = self.now_ns.saturating_add(500_000);
        let instant = Instant::from_micros((self.now_ns / 1_000) as i64);
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);

        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if sock.can_recv() {
            let mut tmp = vec![0u8; 32 * 1024];
            if let Ok(n) = sock.recv_slice(&mut tmp) {
                self.incoming_tls.extend_from_slice(&tmp[..n]);
            }
        }

        let mut received_frames = Vec::new();
        if let Some(conn) = self.tls.as_mut() {
            for _ in 0..64 {
                let status = conn.process_tls_records(&mut self.incoming_tls[..]);
                let mut discard = status.discard;
                let mut keep_going = false;

                match status.state {
                    Ok(ConnectionState::ReadTraffic(mut rt)) => {
                        while let Some(Ok(rec)) = rt.next_record() {
                            discard += rec.discard;
                            if self.decoder.push(rec.payload).is_ok() {
                                while let Ok(Some(f)) = self.decoder.next_frame() {
                                    received_frames.push(f);
                                }
                            } else {
                                self.close_after_tx = true;
                            }
                            keep_going = true;
                        }
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        let mut scratch = vec![0u8; 32 * 1024];
                        match enc.encode(&mut scratch) {
                            Ok(n) => {
                                self.outgoing_tls.extend_from_slice(&scratch[..n]);
                                keep_going = true;
                            }
                            Err(EncodeError::InsufficientSize(_)) | Err(_) => keep_going = false,
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(tx)) => {
                        tx.done();
                        keep_going = true;
                    }
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        if !self.tx_plaintext.is_empty() {
                            let chunk_len = self.tx_plaintext.len().min(16_384);
                            let mut chunk = Vec::with_capacity(chunk_len);
                            for _ in 0..chunk_len {
                                chunk.push(self.tx_plaintext.pop_front().unwrap());
                            }
                            let mut scratch = vec![0u8; chunk_len + 256];
                            if let Ok(n) = wt.encrypt(&chunk, &mut scratch) {
                                self.outgoing_tls.extend_from_slice(&scratch[..n]);
                                keep_going = !self.tx_plaintext.is_empty();
                            }
                        }
                        if self.tx_plaintext.is_empty()
                            && self.close_after_tx
                            && !self.sent_close_notify
                        {
                            let mut scratch = vec![0u8; 128];
                            if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                                self.outgoing_tls.extend_from_slice(&scratch[..n]);
                                self.sent_close_notify = true;
                            }
                        }
                    }
                    Ok(_) | Err(_) => {}
                }

                if discard > 0 {
                    let d = discard.min(self.incoming_tls.len());
                    self.incoming_tls.drain(..d);
                }
                if !keep_going {
                    break;
                }
            }
        }

        for frame in received_frames {
            self.handle_plaintext_frame(&frame);
        }

        // Flush newly produced plaintext responses into TLS right away.
        if !self.tx_plaintext.is_empty() || self.close_after_tx {
            if let Some(conn) = self.tls.as_mut() {
                let status = conn.process_tls_records(&mut self.incoming_tls[..]);
                if let Ok(ConnectionState::WriteTraffic(mut wt)) = status.state {
                    while !self.tx_plaintext.is_empty() {
                        let chunk_len = self.tx_plaintext.len().min(16_384);
                        let mut chunk = Vec::with_capacity(chunk_len);
                        for _ in 0..chunk_len {
                            chunk.push(self.tx_plaintext.pop_front().unwrap());
                        }
                        let mut scratch = vec![0u8; chunk_len + 256];
                        if let Ok(n) = wt.encrypt(&chunk, &mut scratch) {
                            self.outgoing_tls.extend_from_slice(&scratch[..n]);
                        }
                    }
                    if self.close_after_tx && !self.sent_close_notify {
                        let mut scratch = vec![0u8; 128];
                        if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                            self.outgoing_tls.extend_from_slice(&scratch[..n]);
                            self.sent_close_notify = true;
                        }
                    }
                }
            }
        }

        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if self.sent_close_notify && self.outgoing_tls.is_empty() && self.tx_plaintext.is_empty() {
            sock.close();
        }
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);
    }
}

fn is_ipv4_tcp_syn(frame: &[u8]) -> bool {
    if frame.len() < 14 + 20 + 14 {
        return false;
    }
    if frame[12..14] != [0x08, 0x00] || (frame[14] >> 4) != 4 || frame[14 + 9] != 6 {
        return false;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    if ihl < 20 || frame.len() < 14 + ihl + 14 {
        return false;
    }
    let tcp_flags = frame[14 + ihl + 13];
    (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0
}

struct SharedLoopbackTransport {
    server: Arc<Mutex<SharedServerState>>,
}

impl P0NetTransport for SharedLoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        let mut srv = self.server.lock().unwrap();
        if is_ipv4_tcp_syn(frame) && srv.conn.is_failed_closed() {
            srv.reset_connection();
        }
        srv.device.rx.push_back(frame.to_vec());
        srv.poll();
        Ok(true)
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
        let mut srv = self.server.lock().unwrap();
        srv.poll();
        Ok(srv.device.tx.pop_front())
    }
}

fn make_client_tls_config(ca_cert: &CertificateDer<'static>) -> P0TlsConfig {
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.clone()).expect("add CA");
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
        kx_groups: p0_crypto_provider().kx_groups.clone(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &P0_SECURE_RANDOM,
        key_provider: P0_KEY_PROVIDER,
    });
    P0TlsConfig::with_time_provider(
        roots,
        provider,
        Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID)),
    )
    .expect("tls config")
}

fn make_client(
    certs: &CertBundle,
    server: Arc<Mutex<SharedServerState>>,
    seed_tag: u8,
) -> CoordinatorClient<SharedLoopbackTransport, TestClock> {
    let mut seed = [0x91; 32];
    seed[0] ^= seed_tag;
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let ep = P0NetEndpoint::new(net_cfg, SharedLoopbackTransport { server }).unwrap();
    let cfg = CoordClientConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT).unwrap();
    CoordinatorClient::new(
        cfg,
        ep,
        make_client_tls_config(&certs.ca_cert),
        TestClock::new(),
    )
    .unwrap()
}

fn lid(b: u8) -> LineageId {
    [b; LINEAGE_ID_LEN]
}

fn mid(b: u8) -> ManifestId {
    ManifestId::from_bytes([b; DIGEST_256_LEN])
}

// ============================================================================
// Integration tests
// ============================================================================

#[test]
fn full_attested_tls_coordinator_lifecycle() {
    let mut rng = SeqRng(1);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(10);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 1)));
    let mut client = make_client(&certs, server.clone(), 2);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let session = client
        .connect_and_attest(&id_a, &mut provider)
        .expect("connect and attest");
    assert!(client.is_attested());
    assert_eq!(
        session.instance_key().as_bytes(),
        id_a.signing_key().public_key()
    );
    assert_eq!(provider.recorded_exporters.len(), 1);
    assert_eq!(
        provider.recorded_exporters[0],
        server.lock().unwrap().server_exporter()
    );

    // Initial acquire_writer -> epoch 1.
    let epoch = client
        .acquire_writer(&session, lid(1), None)
        .expect("acquire_writer");
    assert_eq!(epoch, 1);

    // Pin root m1.
    let outcomes = client
        .pin_roots(
            &session,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(1),
            }],
        )
        .expect("pin_roots");
    assert_eq!(
        outcomes,
        vec![PinRootOutcome::Pinned {
            head: mid(1),
            writer_epoch: 1,
        }]
    );

    // Live query_head populates Coordinator::get_lineage cache.
    let snap = client.query_head(lid(1)).expect("query_head").unwrap();
    assert_eq!(snap.head, Some(mid(1)));
    assert_eq!(snap.writer_epoch, 1);
    assert_eq!(snap.pinned_history, vec![mid(1)]);
    assert_eq!(client.get_lineage(lid(1)), Some(snap));

    // Fork creates child lineage L2 at epoch 1 and leaves L1 untouched.
    let fork_ep = client.fork(&session, lid(1), mid(1), lid(2)).expect("fork");
    assert_eq!(fork_ep, 1);
    let child_snap = client.query_head(lid(2)).expect("query child").unwrap();
    assert_eq!(child_snap.head, Some(mid(1)));
    assert_eq!(child_snap.writer_epoch, 1);

    // Missing lineage query returns None.
    assert_eq!(client.query_head(lid(99)).expect("query missing"), None);

    // HeadMismatch round-trips losslessly across the wire.
    assert_eq!(
        client.acquire_writer(&session, lid(1), Some(mid(9))),
        Err(CoordinatorError::HeadMismatch {
            current_head: Some(mid(1))
        })
    );
    // Mutation invalidated cache for L1.
    assert_eq!(client.get_lineage(lid(1)), None);

    client.close();
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);
}

#[test]
fn wrong_domain_kms_evidence_rejected_and_tears_down() {
    let mut rng = SeqRng(20);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(20);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 3)));
    let mut client = make_client(&certs, server.clone(), 4);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);
    provider.override_tag = Some(AttestationProtocolTag::P0KmsV1);

    let err = client
        .connect_and_attest(&id, &mut provider)
        .expect_err("KMS evidence must fail");
    assert_eq!(
        err,
        CoordClientError::ServerError {
            code: CoordServerErrorCode::WrongDomainTag,
            current_head: None,
        }
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);
    assert!(server.lock().unwrap().conn.is_failed_closed());
}

#[test]
fn ekm_mismatch_and_cross_session_replay_rejected() {
    let mut rng = SeqRng(30);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(30);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 5)));
    let mut client = make_client(&certs, server.clone(), 6);
    let mut provider = RecordingEvidenceProvider::new(ev_signer.clone());

    // Session 1 captures EKM_1.
    client
        .connect_and_attest(&id, &mut provider)
        .expect("session 1");
    let ekm_1 = provider.recorded_exporters[0];
    client.close();

    // Reset server TCP listener for Session 2 (fresh TLS 1.3 handshake -> EKM_2 != EKM_1).
    server.lock().unwrap().reset_connection();

    // Replay EKM_1 into Session 2 -> rejected with ReportDataMismatch.
    let mut replay_provider = RecordingEvidenceProvider::new(ev_signer.clone());
    replay_provider.override_exporter = Some(ekm_1);
    let err = client
        .reconnect_and_attest(&id, &mut replay_provider)
        .expect_err("cross-session EKM replay must fail");
    assert_eq!(
        err,
        CoordClientError::ServerError {
            code: CoordServerErrorCode::ReportDataMismatch,
            current_head: None,
        }
    );
    let ekm_2 = replay_provider.recorded_exporters[0];
    assert_ne!(ekm_1, ekm_2);
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // Server-side exporter mismatch (server expects forced exporter while client uses live EKM_3).
    {
        let mut srv = server.lock().unwrap();
        srv.reset_connection();
        srv.reply_fault = ServerReplyFault::OverrideServerExporter([0xee; TLS_EXPORTER_LEN]);
    }
    let mut normal_provider = RecordingEvidenceProvider::new(ev_signer);
    let err = client
        .reconnect_and_attest(&id, &mut normal_provider)
        .expect_err("server EKM mismatch must fail");
    assert_eq!(
        err,
        CoordClientError::ServerError {
            code: CoordServerErrorCode::ReportDataMismatch,
            current_head: None,
        }
    );
    assert!(!client.is_attested());
}

#[test]
fn mismatched_session_key_and_unattested_rpcs_rejected() {
    let mut rng = SeqRng(40);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(40);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 7)));
    let mut client = make_client(&certs, server.clone(), 8);

    // Unattested RPCs fail locally before sending anything.
    let fake_sess =
        CoordinatorSession::new(InstanceKey::new(id_a.signing_key().public_key()).unwrap());
    assert_eq!(
        client.acquire_writer_rpc(&fake_sess, lid(1), None),
        Err(CoordClientError::UnattestedSession)
    );
    assert_eq!(
        client.pin_roots_rpc(&fake_sess, &[]),
        Err(CoordClientError::UnattestedSession)
    );
    assert_eq!(
        client.fork_rpc(&fake_sess, lid(1), mid(1), lid(2)),
        Err(CoordClientError::UnattestedSession)
    );
    assert_eq!(
        client.query_head(lid(1)),
        Err(CoordClientError::UnattestedSession)
    );
    assert_eq!(server.lock().unwrap().frames_received, 0);

    // Attest as id_a, then try using id_b's CoordinatorSession -> SessionKeyMismatch tears down without sending.
    let mut provider = RecordingEvidenceProvider::new(ev_signer);
    let sess_b =
        CoordinatorSession::new(InstanceKey::new(id_b.signing_key().public_key()).unwrap());

    let _ = client
        .connect_and_attest(&id_a, &mut provider)
        .expect("attest a");
    let before = server.lock().unwrap().frames_received;
    assert_eq!(
        client.acquire_writer_rpc(&sess_b, lid(1), None),
        Err(CoordClientError::SessionKeyMismatch)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);
    assert_eq!(server.lock().unwrap().frames_received, before);

    server.lock().unwrap().reset_connection();
    let _ = client
        .connect_and_attest(&id_a, &mut provider)
        .expect("attest a2");
    let before = server.lock().unwrap().frames_received;
    assert_eq!(
        client.pin_roots_rpc(&sess_b, &[]),
        Err(CoordClientError::SessionKeyMismatch)
    );
    assert!(!client.is_attested());
    assert_eq!(server.lock().unwrap().frames_received, before);

    server.lock().unwrap().reset_connection();
    let _ = client
        .connect_and_attest(&id_a, &mut provider)
        .expect("attest a3");
    let before = server.lock().unwrap().frames_received;
    assert_eq!(
        client.fork_rpc(&sess_b, lid(1), mid(1), lid(2)),
        Err(CoordClientError::SessionKeyMismatch)
    );
    assert!(!client.is_attested());
    assert_eq!(server.lock().unwrap().frames_received, before);

    // Send an unattested RPC directly over a fresh real TLS 1.3 connection to server.
    server.lock().unwrap().reset_connection();
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, [0x77; 32])
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let mut ep = P0NetEndpoint::new(
        net_cfg,
        SharedLoopbackTransport {
            server: server.clone(),
        },
    )
    .unwrap();
    let tls_cfg = make_client_tls_config(&certs.ca_cert);
    let sid = ep
        .connect_tls(
            SERVER_NAME,
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut t = 1_000_000_000u64;
    for _ in 0..200 {
        t += 1_000_000;
        ep.poll(t, NOW_UNIX_VALID).unwrap();
        if ep.is_handshake_complete(sid).unwrap() {
            break;
        }
    }
    let raw = encode_request_frame(1, &CoordRpcRequest::QueryHead { lineage_id: lid(1) }).unwrap();
    ep.write_plaintext(sid, &raw).unwrap();
    let mut dec = CoordFrameDecoder::new();
    let mut buf = [0u8; 1024];
    let mut got = None;
    for _ in 0..200 {
        t += 1_000_000;
        ep.poll(t, NOW_UNIX_VALID).unwrap();
        if let Ok(n) = ep.read_plaintext(sid, &mut buf) {
            if n > 0 {
                dec.push(&buf[..n]).unwrap();
                if let Some(f) = dec.next_frame().unwrap() {
                    got = Some(decode_response_frame(&f).unwrap());
                    break;
                }
            }
        }
    }
    assert_eq!(
        got,
        Some((
            1,
            CoordRpcResponse::Error {
                code: CoordServerErrorCode::Unattested,
                current_head: None,
            }
        ))
    );
    assert!(server.lock().unwrap().conn.is_failed_closed());
}

#[test]
fn malformed_wrong_id_truncated_and_oversized_responses_fail_closed() {
    let mut rng = SeqRng(50);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let other_id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(50);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 9)));
    let mut client = make_client(&certs, server.clone(), 10);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    // 1. Mismatched session_key echoed on Attested.
    let bad_key = InstanceKey::new(other_id.signing_key().public_key()).unwrap();
    server.lock().unwrap().reply_fault = ServerReplyFault::MismatchedAttestedKey(bad_key);
    assert_eq!(
        client.connect_and_attest(&id, &mut provider),
        Err(CoordClientError::ServerAttestedKeyMismatch)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 2. Wrong request_id response.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault = ServerReplyFault::WrongRequestId(999);
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::ResponseIdMismatch {
            expected: 3,
            actual: 999,
        })
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 3. Oversized payload header rejected immediately.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault = ServerReplyFault::OversizedHeader;
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::Wire(CoordWireError::PayloadTooLarge {
            len: MAX_COORD_FRAME_PAYLOAD_LEN + 1,
            max: MAX_COORD_FRAME_PAYLOAD_LEN,
        }))
    );
    assert!(!client.is_attested());

    // 4. Truncated response followed by close_notify.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault = ServerReplyFault::TruncateAndClose;
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::ConnectionClosed)
    );
    assert!(!client.is_attested());

    // 5. Wrong response opcode (AcquireWriter gets Fork).
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::WrongOpcode(CoordRpcResponse::Fork { writer_epoch: 1 });
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::UnexpectedResponseKind {
            expected: "AcquireWriter",
            actual: 0x84,
        })
    );
    assert!(!client.is_attested());
}

#[test]
fn dropped_reply_after_commit_reconnect_reattest_idempotent_pin_retry() {
    let mut rng = SeqRng(60);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(60);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 11)));
    let mut client = make_client(&certs, server.clone(), 12);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let sess1 = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest 1");
    let ekm_1 = provider.recorded_exporters[0];
    assert_eq!(client.acquire_writer(&sess1, lid(1), None), Ok(1));

    // Inject DropReplyAfterCommit on lineage L1.
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: lid(1) });

    let entry = PinRootEntry {
        lineage_id: lid(1),
        writer_epoch: 1,
        expected_head: None,
        new_head: mid(7),
    };
    assert_eq!(
        client.pin_roots_rpc(&sess1, &[entry]),
        Err(CoordClientError::ConnectionClosed)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // Server committed despite dropping reply and tearing down TLS connection.
    assert_eq!(
        server
            .lock()
            .unwrap()
            .dispatcher
            .coordinator()
            .get_lineage(lid(1))
            .unwrap()
            .head,
        Some(mid(7))
    );

    // Reconnect with fresh TLS 1.3 handshake + fresh EKM + fresh nonce.
    server.lock().unwrap().reset_connection();
    let sess2 = client
        .reconnect_and_attest(&id, &mut provider)
        .expect("reconnect and attest");
    let ekm_2 = provider.recorded_exporters[1];
    assert_ne!(ekm_1, ekm_2);

    // Idempotent retry returns IdempotentRetry without duplicating history.
    let retry_outcomes = client.pin_roots(&sess2, &[entry]).expect("retry pin");
    assert_eq!(
        retry_outcomes,
        vec![PinRootOutcome::IdempotentRetry {
            head: mid(7),
            writer_epoch: 1,
        }]
    );
    let snap = client.query_head(lid(1)).expect("query").unwrap();
    assert_eq!(snap.head, Some(mid(7)));
    assert_eq!(snap.pinned_history, vec![mid(7)]);
}

#[test]
fn fenced_epoch_and_batch_partial_failure_isolation() {
    let mut rng = SeqRng(70);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(70);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 13)));
    let mut client = make_client(&certs, server.clone(), 14);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    // Client A initializes L1 (with m1), L2, and L3 at epoch 1.
    let sess_a = client
        .connect_and_attest(&id_a, &mut provider)
        .expect("attest a");
    assert_eq!(client.acquire_writer(&sess_a, lid(1), None), Ok(1));
    assert_eq!(client.acquire_writer(&sess_a, lid(2), None), Ok(1));
    assert_eq!(client.acquire_writer(&sess_a, lid(3), None), Ok(1));
    assert_eq!(
        client.pin_roots(
            &sess_a,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(1),
            }],
        ),
        Ok(vec![PinRootOutcome::Pinned {
            head: mid(1),
            writer_epoch: 1,
        }])
    );
    client.close();

    // Client B acquires L1 epoch 2, fencing out A on L1.
    server.lock().unwrap().reset_connection();
    let sess_b = client
        .connect_and_attest(&id_b, &mut provider)
        .expect("attest b");
    assert_eq!(client.acquire_writer(&sess_b, lid(1), Some(mid(1))), Ok(2));
    client.close();

    // Client A reconnects and submits mixed batch covering every partial-failure mode.
    server.lock().unwrap().reset_connection();
    let sess_a2 = client
        .reconnect_and_attest(&id_a, &mut provider)
        .expect("re-attest a");
    let batch = vec![
        // Stale epoch on L1 -> FencedEpoch { 2 }.
        PinRootEntry {
            lineage_id: lid(1),
            writer_epoch: 1,
            expected_head: Some(mid(1)),
            new_head: mid(10),
        },
        // Current epoch on L1 with A's key -> UnauthorizedKey.
        PinRootEntry {
            lineage_id: lid(1),
            writer_epoch: 2,
            expected_head: Some(mid(1)),
            new_head: mid(11),
        },
        // Valid pin on L2 -> Pinned!
        PinRootEntry {
            lineage_id: lid(2),
            writer_epoch: 1,
            expected_head: None,
            new_head: mid(2),
        },
        // Wrong expected_head on L3 -> HeadMismatch { None }.
        PinRootEntry {
            lineage_id: lid(3),
            writer_epoch: 1,
            expected_head: Some(mid(9)),
            new_head: mid(3),
        },
        // Unknown lineage -> UnknownLineage.
        PinRootEntry {
            lineage_id: lid(99),
            writer_epoch: 1,
            expected_head: None,
            new_head: mid(4),
        },
    ];
    let outcomes = client.pin_roots(&sess_a2, &batch).expect("mixed batch");
    assert_eq!(
        outcomes,
        vec![
            PinRootOutcome::FencedEpoch { current_epoch: 2 },
            PinRootOutcome::UnauthorizedKey,
            PinRootOutcome::Pinned {
                head: mid(2),
                writer_epoch: 1,
            },
            PinRootOutcome::HeadMismatch { current_head: None },
            PinRootOutcome::UnknownLineage,
        ]
    );

    // Self-pin / rollback on L2 -> AlreadyPinned.
    let rollback = client
        .pin_roots(
            &sess_a2,
            &[PinRootEntry {
                lineage_id: lid(2),
                writer_epoch: 1,
                expected_head: Some(mid(2)),
                new_head: mid(2),
            }],
        )
        .expect("rollback");
    assert_eq!(
        rollback,
        vec![PinRootOutcome::AlreadyPinned {
            current_head: mid(2),
        }]
    );
}

#[test]
fn pre_attestation_handshake_failures_reclaim_session_and_reconnect() {
    let mut rng = SeqRng(80);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(80);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 15)));
    let mut seed = [0x91; 32];
    seed[0] ^= 16;
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
        .unwrap()
        .with_max_sessions(1)
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let ep = P0NetEndpoint::new(
        net_cfg,
        SharedLoopbackTransport {
            server: server.clone(),
        },
    )
    .unwrap();
    let cfg = CoordClientConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT)
        .unwrap()
        .with_rpc_timeout_ns(250_000_000)
        .unwrap();
    let mut client = CoordinatorClient::new(
        cfg,
        ep,
        make_client_tls_config(&certs.ca_cert),
        TestClock::new(),
    )
    .unwrap();
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    // 1. GetChallenge receives no reply -> RpcTimeout, slot reclaimed (max_sessions == 1).
    server.lock().unwrap().reply_fault = ServerReplyFault::DropChallengeReply;
    assert_eq!(
        client.connect_and_attest(&id, &mut provider),
        Err(CoordClientError::RpcTimeout)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 2. GetChallenge receives oversized malformed header -> Wire(PayloadTooLarge), slot reclaimed.
    {
        let mut srv = server.lock().unwrap();
        srv.reset_connection();
        srv.reply_fault = ServerReplyFault::MalformedChallengeHeader;
    }
    assert_eq!(
        client.connect_and_attest(&id, &mut provider),
        Err(CoordClientError::Wire(CoordWireError::PayloadTooLarge {
            len: MAX_COORD_FRAME_PAYLOAD_LEN + 1,
            max: MAX_COORD_FRAME_PAYLOAD_LEN,
        }))
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 3. AttestSession receives no reply -> RpcTimeout, slot reclaimed.
    {
        let mut srv = server.lock().unwrap();
        srv.reset_connection();
        srv.reply_fault = ServerReplyFault::DropAttestReply;
    }
    assert_eq!(
        client.connect_and_attest(&id, &mut provider),
        Err(CoordClientError::RpcTimeout)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 4. With max_sessions == 1, clean reconnect succeeds immediately (proving no leak).
    server.lock().unwrap().reset_connection();
    let sess = client
        .reconnect_and_attest(&id, &mut provider)
        .expect("clean reconnect after handshake failures");
    assert_eq!(client.acquire_writer(&sess, lid(1), None), Ok(1));
    assert_eq!(client.endpoint().active_session_count(), 1);
    client.close();
    assert_eq!(client.endpoint().active_session_count(), 0);
}

#[test]
fn duplicate_and_decreasing_request_ids_fail_closed_over_tls() {
    let mut rng = SeqRng(90);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(90);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 17)));
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, [0x78; 32])
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let mut ep = P0NetEndpoint::new(
        net_cfg,
        SharedLoopbackTransport {
            server: server.clone(),
        },
    )
    .unwrap();
    let tls_cfg = make_client_tls_config(&certs.ca_cert);
    let sid = ep
        .connect_tls(
            SERVER_NAME,
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut t = 1_000_000_000u64;
    for _ in 0..200 {
        t += 1_000_000;
        ep.poll(t, NOW_UNIX_VALID).unwrap();
        if ep.is_handshake_complete(sid).unwrap() {
            break;
        }
    }

    let send_and_recv = |ep: &mut P0NetEndpoint<SharedLoopbackTransport>,
                         t: &mut u64,
                         frame: &[u8]|
     -> Result<CoordRpcResponse, P0NetError> {
        ep.write_plaintext(sid, frame).unwrap();
        let mut dec = CoordFrameDecoder::new();
        let mut buf = [0u8; 4096];
        for _ in 0..200 {
            *t += 1_000_000;
            ep.poll(*t, NOW_UNIX_VALID).unwrap();
            match ep.read_plaintext(sid, &mut buf) {
                Ok(0) => return Err(P0NetError::PeerClosedWithoutCloseNotify),
                Ok(n) => {
                    dec.push(&buf[..n]).unwrap();
                    if let Some(f) = dec.next_frame().unwrap() {
                        return Ok(decode_response_frame(&f).unwrap().1);
                    }
                }
                Err(P0NetError::WouldBlock) => {}
                Err(e) => return Err(e),
            }
        }
        Err(P0NetError::TcpTimeout)
    };

    // Complete legitimate attestation with request_ids 1 and 2.
    let mut ekm = [0u8; TLS_EXPORTER_LEN];
    ep.export_keying_material(
        sid,
        COORD_TLS_EXPORTER_LABEL,
        Some(COORD_TLS_EXPORTER_CONTEXT),
        &mut ekm,
    )
    .unwrap();
    let c_frame = encode_request_frame(1, &CoordRpcRequest::GetChallenge).unwrap();
    let issued = match send_and_recv(&mut ep, &mut t, &c_frame).unwrap() {
        CoordRpcResponse::Challenge(c) => c,
        other => panic!("unexpected challenge resp: {other:?}"),
    };
    let req_abi = partition0_io::prepare_coord_attestation_req(&id, issued.nonce, ekm).unwrap();
    let evidence = provider.attest(&req_abi).unwrap();
    let attest_req =
        partition0_io::build_coord_attest_request(&id, issued.nonce, &ekm, evidence).unwrap();
    let a_frame =
        encode_request_frame(2, &CoordRpcRequest::AttestSession(Box::new(attest_req))).unwrap();
    assert!(matches!(
        send_and_recv(&mut ep, &mut t, &a_frame).unwrap(),
        CoordRpcResponse::Attested { .. }
    ));

    // Legitimate AcquireWriter at request_id = 3 -> epoch 1.
    let acq_3 = encode_request_frame(
        3,
        &CoordRpcRequest::AcquireWriter {
            lineage_id: lid(1),
            expected_head: None,
        },
    )
    .unwrap();
    assert_eq!(
        send_and_recv(&mut ep, &mut t, &acq_3).unwrap(),
        CoordRpcResponse::AcquireWriter { writer_epoch: 1 }
    );

    // Duplicate request_id = 3 trying to mutate L2 fails closed without creating L2.
    let dup_3 = encode_request_frame(
        3,
        &CoordRpcRequest::AcquireWriter {
            lineage_id: lid(2),
            expected_head: None,
        },
    )
    .unwrap();
    assert!(send_and_recv(&mut ep, &mut t, &dup_3).is_err());
    {
        let srv = server.lock().unwrap();
        assert!(srv.conn.is_failed_closed());
        assert_eq!(srv.dispatcher.coordinator().get_lineage(lid(2)), None);
        assert_eq!(srv.conn.last_request_id(), 3);
    }
}

#[test]
fn query_head_mismatched_lineage_rejected_without_cache_poisoning() {
    let mut rng = SeqRng(100);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(100);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 19)));
    let mut client = make_client(&certs, server.clone(), 20);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    assert_eq!(client.acquire_writer(&sess, lid(1), None), Ok(1));
    assert_eq!(
        client.pin_roots(
            &sess,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(5),
            }],
        ),
        Ok(vec![PinRootOutcome::Pinned {
            head: mid(5),
            writer_epoch: 1,
        }])
    );

    // Spoof QueryHead(L1) response with lineage_id == L2.
    server.lock().unwrap().reply_fault = ServerReplyFault::OverrideQueryHeadLineage(lid(2));
    assert_eq!(
        client.query_head(lid(1)),
        Err(CoordClientError::ResponseLineageMismatch {
            expected: lid(1),
            actual: lid(2),
        })
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);
    assert_eq!(client.get_lineage(lid(1)), None);
    assert_eq!(client.get_lineage(lid(2)), None);
}

struct LatencyClock {
    now_ns: u64,
    unix_secs: u64,
    waited_ns: u64,
    wait_calls: usize,
}

impl CoordClock for LatencyClock {
    fn now_ns(&mut self) -> u64 {
        self.now_ns
    }

    fn now_unix_secs(&mut self) -> u64 {
        self.unix_secs
    }

    fn wait_ns(&mut self, delay_ns: u64) {
        self.wait_calls += 1;
        let step = delay_ns.min(1_000_000);
        self.waited_ns = self.waited_ns.saturating_add(step);
        self.now_ns = self.now_ns.saturating_add(step);
    }
}

#[test]
fn real_clock_latency_deadline_uses_wait_ns_not_poll_count() {
    let mut rng = SeqRng(110);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(110);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 21)));
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let mut seed = [0x91; 32];
    seed[0] ^= 22;
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let ep = P0NetEndpoint::new(
        net_cfg,
        SharedLoopbackTransport {
            server: server.clone(),
        },
    )
    .unwrap();
    let cfg = CoordClientConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT)
        .unwrap()
        .with_rpc_timeout_ns(2_000_000_000)
        .unwrap()
        .with_poll_step_ns(500_000)
        .unwrap();
    let clock = LatencyClock {
        now_ns: 1_000_000_000,
        unix_secs: NOW_UNIX_VALID,
        waited_ns: 0,
        wait_calls: 0,
    };
    let mut client =
        CoordinatorClient::new(cfg, ep, make_client_tls_config(&certs.ca_cert), clock).unwrap();

    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    assert_eq!(client.acquire_writer(&sess, lid(1), None), Ok(1));

    // Confirm a silent server triggers RpcTimeout via wait_ns at the 2s deadline.
    {
        let mut srv = server.lock().unwrap();
        srv.reset_connection();
        srv.reply_fault = ServerReplyFault::DropChallengeReply;
    }
    let before = client.clock().now_ns;
    assert_eq!(
        client.reconnect_and_attest(&id, &mut provider),
        Err(CoordClientError::RpcTimeout)
    );
    assert!(client.clock().wait_calls > 0);
    let elapsed = client.clock().now_ns - before;
    assert!(
        elapsed >= 2_000_000_000,
        "expected >= 2s elapsed, got {elapsed}"
    );
}

#[test]
fn query_head_and_history_page_succeed_past_512_pins() {
    let mut rng = SeqRng(120);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(120);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 23)));
    let mut client = make_client(&certs, server.clone(), 24);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    assert_eq!(client.acquire_writer(&sess, lid(1), None), Ok(1));

    let make_mid = |idx: u32| {
        let mut raw = [0u8; DIGEST_256_LEN];
        raw[..4].copy_from_slice(&idx.to_le_bytes());
        ManifestId::from_bytes(raw)
    };

    // Commit 515 manifests (> MAX_LINEAGE_HISTORY_LEN = 512).
    let mut prev: Option<ManifestId> = None;
    for i in 1u32..=515 {
        let next = make_mid(i);
        let outcome = client
            .pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: lid(1),
                    writer_epoch: 1,
                    expected_head: prev,
                    new_head: next,
                }],
            )
            .expect("pin");
        assert_eq!(
            outcome,
            vec![PinRootOutcome::Pinned {
                head: next,
                writer_epoch: 1,
            }]
        );
        prev = Some(next);
    }

    // QueryHead succeeds at 515 pins, returning authoritative metadata + newest 512 window.
    let (snap, total, start) = client
        .query_head_with_meta(lid(1))
        .expect("query_head past 512")
        .expect("lineage exists");
    assert_eq!(total, 515);
    assert_eq!(start, 3);
    assert_eq!(snap.head, Some(make_mid(515)));
    assert_eq!(snap.pinned_history.len(), 512);
    assert_eq!(snap.pinned_history[0], make_mid(4));
    assert_eq!(snap.pinned_history[511], make_mid(515));

    // QueryHistoryPage fetches the earliest 5 entries cleanly.
    let (ptotal, poffset, manifests) = client
        .query_history_page(lid(1), 0, 5)
        .expect("query_history_page");
    assert_eq!(ptotal, 515);
    assert_eq!(poffset, 0);
    assert_eq!(
        manifests,
        vec![
            make_mid(1),
            make_mid(2),
            make_mid(3),
            make_mid(4),
            make_mid(5)
        ]
    );
}

#[test]
fn leftover_trailing_bytes_semantic_mismatches_and_wrong_opcode_tear_down() {
    let mut rng = SeqRng(130);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(130);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 25)));
    let mut client = make_client(&certs, server.clone(), 26);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    // 1. Trailing byte appended after a valid response tears down immediately.
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault = ServerReplyFault::TrailingByteAfterReply;
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::Wire(CoordWireError::TrailingBytes {
            extra: 1
        }))
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 2. AcquireWriter returning epoch 0 fails closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::AcquireWriter { writer_epoch: 0 });
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(2), None),
        Err(CoordClientError::InvalidResponse(
            "acquire_writer returned epoch 0"
        ))
    );
    assert!(!client.is_attested());

    // 3. Fork returning epoch != 1 fails closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::Fork { writer_epoch: 77 });
    assert_eq!(
        client.fork_rpc(&sess, lid(1), mid(1), lid(3)),
        Err(CoordClientError::InvalidResponse(
            "fork must return writer_epoch 1"
        ))
    );
    assert!(!client.is_attested());

    // 4. PinRoots outcome count mismatch fails closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::PinRoots { outcomes: vec![] });
    assert_eq!(
        client.pin_roots_rpc(
            &sess,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(1),
            }]
        ),
        Err(CoordClientError::BatchLengthMismatch {
            expected: 1,
            actual: 0,
        })
    );
    assert!(!client.is_attested());

    // 5. PinRoots Pinned outcome with wrong epoch fails closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::PinRoots {
            outcomes: vec![PinRootOutcome::Pinned {
                head: mid(1),
                writer_epoch: 999,
            }],
        });
    assert_eq!(
        client.pin_roots_rpc(
            &sess,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(1),
            }]
        ),
        Err(CoordClientError::InvalidResponse(
            "pin_roots outcome head or epoch did not match request"
        ))
    );
    assert!(!client.is_attested());

    // 6. Wrong opcode tears down session and reclaims slot.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::WrongOpcode(CoordRpcResponse::Fork { writer_epoch: 1 });
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(1), None),
        Err(CoordClientError::UnexpectedResponseKind {
            expected: "AcquireWriter",
            actual: 0x84,
        })
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);
}

#[test]
fn pin_roots_chunks_over_256_and_reply_dropped_maps_for_ck08() {
    let mut rng = SeqRng(140);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(140);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 27)));
    let mut client = make_client(&certs, server.clone(), 28);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");

    // get_cached_lineage distinguishes uncached from confirmed absent.
    assert_eq!(
        client.get_cached_lineage(lid(42)),
        Err(CoordClientError::LineageNotCached)
    );
    assert_eq!(client.query_head(lid(42)).unwrap(), None);
    assert_eq!(client.get_cached_lineage(lid(42)).unwrap(), None);

    // Build a 300-entry batch (> MAX_PIN_BATCH_ENTRIES = 256) and assert transparent chunking.
    let mut entries = Vec::with_capacity(300);
    for i in 0u32..300 {
        let mut l = [0u8; LINEAGE_ID_LEN];
        l[..4].copy_from_slice(&i.to_le_bytes());
        if i == 0 {
            assert_eq!(client.acquire_writer(&sess, l, None), Ok(1));
        } else {
            let key = *sess.instance_key();
            server
                .lock()
                .unwrap()
                .dispatcher
                .coordinator_mut()
                .seed_lineage(l, None, 1, key)
                .unwrap();
        }
        let mut m = [0u8; DIGEST_256_LEN];
        m[..4].copy_from_slice(&i.to_le_bytes());
        entries.push(PinRootEntry {
            lineage_id: l,
            writer_epoch: 1,
            expected_head: None,
            new_head: ManifestId::from_bytes(m),
        });
    }
    let outcomes = client
        .pin_roots(&sess, &entries)
        .expect("chunked 300-pin batch");
    assert_eq!(outcomes.len(), 300);
    for (entry, outcome) in entries.iter().zip(&outcomes) {
        assert_eq!(
            *outcome,
            PinRootOutcome::Pinned {
                head: entry.new_head,
                writer_epoch: 1,
            }
        );
    }

    // Ambiguous post-send ReplyDropped on acquire_writer surfaces as CoordinatorError::ReplyDropped
    // so CK08 recovery paths trigger cleanly after reconnect + query_head.
    let target_lid = [0xfe; LINEAGE_ID_LEN];
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
    assert_eq!(
        client.acquire_writer(&sess, target_lid, None),
        Err(CoordinatorError::ReplyDropped)
    );
    assert!(!client.is_attested());

    // Reconnect and confirm server committed epoch 1 via query_head.
    server.lock().unwrap().reset_connection();
    let sess2 = client
        .reconnect_and_attest(&id, &mut provider)
        .expect("reconnect");
    let snap = client
        .query_head(target_lid)
        .expect("query after drop")
        .expect("committed lineage exists");
    assert_eq!(snap.writer_epoch, 1);
    assert_eq!(snap.bound_key, *sess2.instance_key());

    // Fork and open_readonly-style check via cached query_head.
    let child_lid = [0xfd; LINEAGE_ID_LEN];
    let parent_lid = entries[0].lineage_id;
    let parent_head = entries[0].new_head;
    assert_eq!(
        client.fork(&sess2, parent_lid, parent_head, child_lid),
        Ok(1)
    );
    let child_snap = client
        .query_head(child_lid)
        .expect("query child")
        .expect("child exists");
    assert_eq!(child_snap.head, Some(parent_head));
    assert_eq!(child_snap.writer_epoch, 1);
    assert_eq!(
        client.get_cached_lineage(child_lid).unwrap(),
        Some(child_snap)
    );
}

struct TestReconnectClient {
    identity: BootIdentity,
    signer: Arc<TestEvidenceSigner>,
}

impl partition0_io::CoordAttestationClient for TestReconnectClient {
    fn signing_pubkey(&self) -> &[u8; 32] {
        self.identity.signing_key().public_key()
    }

    fn attest_session(
        &mut self,
        nonce: [u8; 32],
        tls_exporter: &[u8; TLS_EXPORTER_LEN],
    ) -> Result<partition0_io::CoordAttestRequest, CoordAttestError> {
        let rd = compute_report_data(
            AttestationProtocolTag::P0CoordV1,
            self.identity.hpke_recipient().public_key(),
            self.identity.signing_key().public_key(),
            &nonce,
            tls_exporter,
        )?;
        let evidence = self.signer.sign_evidence(
            AttestationProtocolTag::P0CoordV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            false,
            false,
            rd,
        )?;
        partition0_io::build_coord_attest_request(&self.identity, nonce, tls_exporter, evidence)
    }
}

fn make_test_manifest(lineage_id: LineageId, seq: u64, tag: u8) -> ckpt_types::CheckpointManifest {
    use ckpt_types::{CheckpointManifest, ObjectRef};
    let obj = |b: u8| ObjectRef {
        key: format!("tenants/t1/obj-{b}.bin"),
        len: 4096,
        blake3_256: [b; DIGEST_256_LEN],
    };
    CheckpointManifest {
        lineage_id,
        seq,
        writer_epoch: 1,
        sender_txg: seq + 1,
        root_phys_blake3: [tag; 16],
        root_logical_blake3: [tag.wrapping_add(1); 16],
        base: None,
        index: obj(tag),
        packs: vec![obj(tag.wrapping_add(2))],
    }
}

#[test]
fn ck08_open_readonly_acquire_resume_and_fork_over_network_with_auto_reconnect() {
    let mut rng = SeqRng(150);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(150);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 29)));
    let mut client = make_client(&certs, server.clone(), 30);
    let reconn_id = BootIdentity::generate(&mut SeqRng(155)).unwrap();
    let mut provider = RecordingEvidenceProvider::new(ev_signer.clone());
    client.set_reconnect_provider(Box::new(TestReconnectClient {
        identity: BootIdentity::generate(&mut SeqRng(155)).unwrap(),
        signer: ev_signer,
    }));

    // 1. Acquire initial lineage + pin manifest m0 on server.
    let parent_lid = [0xa1; LINEAGE_ID_LEN];
    let child_lid = [0xa2; LINEAGE_ID_LEN];
    let m0 = make_test_manifest(parent_lid, 0, 1);
    let m0_id = m0.manifest_id().unwrap();
    let sess = client
        .connect_and_attest(&reconn_id, &mut provider)
        .expect("attest");
    assert_eq!(client.acquire_writer(&sess, parent_lid, None), Ok(1));
    assert_eq!(
        client.pin_roots(
            &sess,
            &[PinRootEntry {
                lineage_id: parent_lid,
                writer_epoch: 1,
                expected_head: None,
                new_head: m0_id,
            }],
        ),
        Ok(vec![PinRootOutcome::Pinned {
            head: m0_id,
            writer_epoch: 1,
        }])
    );

    // 2. open_readonly on cold cache (after close!) succeeds via auto-reconnect + ContainsManifest.
    client.close();
    server.lock().unwrap().reset_connection();
    let ro = partition0_io::open_readonly(&mut client, parent_lid, m0_id)
        .expect("open_readonly on cold cache");
    assert!(ro.is_head());
    assert_eq!(ro.observed_epoch(), 1);

    // 3. acquire_writer_on_resume with dropped reply auto-reconnects via fetch_lineage and recovers epoch 2.
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
    let acquired = partition0_io::acquire_writer_on_resume(
        &mut client,
        reconn_id.signing_key(),
        parent_lid,
        Some(&m0),
        [0x11; 32],
    )
    .expect("acquire_writer_on_resume recovers after dropped reply");
    assert_eq!(acquired.lease.writer_epoch(), 2);

    // 4. Stale-epoch reply on cold cache is caught via live fetch_lineage (EpochDidNotAdvance).
    client.close();
    server.lock().unwrap().reset_connection();
    let _ = client
        .reconnect_and_attest(&reconn_id, &mut provider)
        .expect("reconnect for stale-epoch test");
    assert_eq!(
        client.get_cached_lineage(parent_lid),
        Err(CoordClientError::LineageNotCached)
    );
    server.lock().unwrap().reply_fault = ServerReplyFault::OverrideAcquireWriterEpoch(2);
    let err = partition0_io::acquire_writer_on_resume(
        &mut client,
        reconn_id.signing_key(),
        parent_lid,
        Some(&m0),
        [0x22; 32],
    )
    .expect_err("stale epoch on cold cache must fail");
    assert!(matches!(
        err,
        partition0_io::WriterEpochError::EpochDidNotAdvance {
            prior_epoch: 2,
            observed_epoch: 2,
        }
    ));

    // 5. fork_from_checkpoint with dropped reply auto-reconnects and recovers epoch 1 on child_lid.
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropNextForkReply);
    let forked = partition0_io::fork_from_checkpoint(
        &mut client,
        reconn_id.signing_key(),
        parent_lid,
        &m0,
        child_lid,
        [0x33; 32],
    )
    .expect("fork_from_checkpoint recovers after dropped reply");
    assert_eq!(forked.lease.writer_epoch(), 1);
    assert_eq!(forked.lease.head(), Some(m0_id));

    // 6. Pin 514 more manifests (total 515) on parent_lid; open_readonly of manifest #1 (m0_id)
    // still succeeds via server-side ContainsManifest, while get_lineage hides truncated history.
    let _ = id;
    server.lock().unwrap().reset_connection();
    let sess_now = client
        .reconnect_and_attest(&reconn_id, &mut provider)
        .expect("re-attest");
    let current_epoch = client
        .query_head(parent_lid)
        .expect("query parent")
        .expect("parent exists")
        .writer_epoch;
    assert!(current_epoch >= 2);
    let mut prev = Some(m0_id);
    for i in 1u32..=514 {
        let mut raw = [0u8; DIGEST_256_LEN];
        raw[..4].copy_from_slice(&(i + 1000).to_le_bytes());
        let next = ManifestId::from_bytes(raw);
        let res = client
            .pin_roots(
                &sess_now,
                &[PinRootEntry {
                    lineage_id: parent_lid,
                    writer_epoch: current_epoch,
                    expected_head: prev,
                    new_head: next,
                }],
            )
            .expect("pin");
        assert!(matches!(res[0], PinRootOutcome::Pinned { .. }));
        prev = Some(next);
    }

    let ro_old = partition0_io::open_readonly(&mut client, parent_lid, m0_id)
        .expect("open_readonly of manifest #1 at 515 pins");
    assert!(!ro_old.is_head());
    assert_eq!(client.get_lineage(parent_lid), None);
    assert_eq!(
        client.get_cached_lineage(parent_lid),
        Err(CoordClientError::HistoryTruncated {
            total: 515,
            start: 3,
        })
    );
}

#[test]
fn pre_buffered_plaintext_and_internal_error_mutation_fail_closed() {
    let mut rng = SeqRng(160);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(160);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 31)));
    let mut client = make_client(&certs, server.clone(), 32);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);

    // 1. Server InternalError on mutating RPC closes session and maps to ReplyDropped.
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::Error {
            code: CoordServerErrorCode::InternalError,
            current_head: None,
        });
    assert_eq!(
        client.acquire_writer(&sess, lid(1), None),
        Err(CoordinatorError::ReplyDropped)
    );
    assert!(!client.is_attested());
    assert_eq!(client.endpoint().active_session_count(), 0);

    // 2. Unsolicited plaintext already buffered in the endpoint before sending a request fails closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    {
        let mut srv = server.lock().unwrap();
        let forged =
            encode_response_frame(3, &CoordRpcResponse::AcquireWriter { writer_epoch: 1 }).unwrap();
        srv.tx_plaintext.extend(forged);
        srv.poll();
    }
    // Pump client endpoint so forged bytes sit decrypted in plaintext_rx before acquire_writer_rpc.
    let mut now = client.clock_mut().now_ns();
    for _ in 0..30 {
        now += 1_000_000;
        client.endpoint_mut().poll(now, NOW_UNIX_VALID).unwrap();
    }
    assert_eq!(
        client.acquire_writer_rpc(&sess, lid(2), None),
        Err(CoordClientError::UnexpectedEarlyReply)
    );
    assert!(!client.is_attested());

    // 3. FencedEpoch matching requested epoch and HeadMismatch matching expected_head fail closed.
    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::PinRoots {
            outcomes: vec![PinRootOutcome::FencedEpoch { current_epoch: 1 }],
        });
    assert!(matches!(
        client.pin_roots_rpc(
            &sess,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(1),
            }]
        ),
        Err(CoordClientError::InvalidResponse(_))
    ));
    assert!(!client.is_attested());

    server.lock().unwrap().reset_connection();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::PinRoots {
            outcomes: vec![PinRootOutcome::HeadMismatch {
                current_head: Some(mid(1)),
            }],
        });
    assert!(matches!(
        client.pin_roots_rpc(
            &sess,
            &[PinRootEntry {
                lineage_id: lid(1),
                writer_epoch: 1,
                expected_head: Some(mid(1)),
                new_head: mid(2),
            }]
        ),
        Err(CoordClientError::InvalidResponse(_))
    ));
    assert!(!client.is_attested());
}

#[test]
fn invalid_query_head_and_query_history_page_replies_fail_closed() {
    let mut rng = SeqRng(170);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(170);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 33)));
    let mut client = make_client(&certs, server.clone(), 34);
    let mut provider = RecordingEvidenceProvider::new(ev_signer);
    let key = InstanceKey::new(id.signing_key().public_key()).unwrap();

    let bad_queries = vec![
        // QueryHead with epoch 0.
        CoordRpcResponse::QueryHead {
            snapshot: Some(partition0_io::LineageSnapshot {
                lineage_id: lid(1),
                head: None,
                writer_epoch: 0,
                bound_key: key,
                pinned_history: vec![],
            }),
            history_total: 0,
            history_start: 0,
        },
        // QueryHead with history_total = u64::MAX.
        CoordRpcResponse::QueryHead {
            snapshot: Some(partition0_io::LineageSnapshot {
                lineage_id: lid(1),
                head: Some(mid(1)),
                writer_epoch: 1,
                bound_key: key,
                pinned_history: vec![mid(1)],
            }),
            history_total: u64::MAX,
            history_start: u64::MAX - 1,
        },
        // QueryHead where head != pinned_history.last().
        CoordRpcResponse::QueryHead {
            snapshot: Some(partition0_io::LineageSnapshot {
                lineage_id: lid(1),
                head: Some(mid(9)),
                writer_epoch: 1,
                bound_key: key,
                pinned_history: vec![mid(1)],
            }),
            history_total: 1,
            history_start: 0,
        },
    ];
    for bad in bad_queries {
        server.lock().unwrap().reset_connection();
        let _ = client
            .connect_and_attest(&id, &mut provider)
            .expect("attest");
        server.lock().unwrap().reply_fault = ServerReplyFault::OverrideRawResponse(bad);
        assert!(matches!(
            client.query_head(lid(1)),
            Err(CoordClientError::InvalidResponse(_))
        ));
        assert!(!client.is_attested());
    }

    let bad_pages = vec![
        // Mismatched offset.
        CoordRpcResponse::QueryHistoryPage {
            lineage_id: lid(1),
            history_total: 10,
            offset: 5,
            manifests: vec![mid(1)],
        },
        // Empty page when offset < history_total && limit > 0.
        CoordRpcResponse::QueryHistoryPage {
            lineage_id: lid(1),
            history_total: 10,
            offset: 0,
            manifests: vec![],
        },
        // Absurd history_total = u64::MAX.
        CoordRpcResponse::QueryHistoryPage {
            lineage_id: lid(1),
            history_total: u64::MAX,
            offset: 0,
            manifests: vec![mid(1)],
        },
    ];
    for bad in bad_pages {
        server.lock().unwrap().reset_connection();
        let _ = client
            .connect_and_attest(&id, &mut provider)
            .expect("attest");
        server.lock().unwrap().reply_fault = ServerReplyFault::OverrideRawResponse(bad);
        assert!(matches!(
            client.query_history_page(lid(1), 0, 5),
            Err(CoordClientError::InvalidResponse(_))
        ));
        assert!(!client.is_attested());
    }
}

#[test]
fn recovery_state_unreadable_peer_closed_reads_and_contains_manifest_checks() {
    let mut rng = SeqRng(180);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(180);
    let server = Arc::new(Mutex::new(SharedServerState::new(&certs, &ev_signer, 35)));
    let mut client = make_client(&certs, server.clone(), 36);
    let mut provider = RecordingEvidenceProvider::new(ev_signer.clone());

    // 1. fetch_lineage when disconnected without reconnect provider returns TransportError (not Ok(None)).
    assert_eq!(
        client.fetch_lineage(lid(1)),
        Err(CoordinatorError::TransportError)
    );

    // 2. acquire_writer_on_resume dropped reply with NO reconnect provider -> RecoveryFailed::StateUnreadable.
    let parent_lid = [0xb1; LINEAGE_ID_LEN];
    let child_lid = [0xb2; LINEAGE_ID_LEN];
    let m0 = make_test_manifest(parent_lid, 0, 7);
    let m0_id = m0.manifest_id().unwrap();
    let sess = client
        .connect_and_attest(&id, &mut provider)
        .expect("attest");
    assert_eq!(client.acquire_writer(&sess, parent_lid, None), Ok(1));
    assert_eq!(
        client.pin_roots(
            &sess,
            &[PinRootEntry {
                lineage_id: parent_lid,
                writer_epoch: 1,
                expected_head: None,
                new_head: m0_id,
            }],
        ),
        Ok(vec![PinRootOutcome::Pinned {
            head: m0_id,
            writer_epoch: 1,
        }])
    );
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
    assert_eq!(
        partition0_io::acquire_writer_on_resume(
            &mut client,
            id.signing_key(),
            parent_lid,
            Some(&m0),
            [0x44; 32],
        )
        .unwrap_err(),
        partition0_io::WriterEpochError::RecoveryFailed {
            reason: partition0_io::RecoveryFailureReason::StateUnreadable,
        }
    );

    // 3. fork_from_checkpoint dropped reply with NO reconnect provider -> RecoveryFailed::StateUnreadable.
    server.lock().unwrap().reset_connection();
    let _ = client
        .reconnect_and_attest(&id, &mut provider)
        .expect("attest");
    server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .inject_fault(CoordinatorFault::DropNextForkReply);
    assert_eq!(
        partition0_io::fork_from_checkpoint(
            &mut client,
            id.signing_key(),
            parent_lid,
            &m0,
            child_lid,
            [0x55; 32],
        )
        .unwrap_err(),
        partition0_io::WriterEpochError::RecoveryFailed {
            reason: partition0_io::RecoveryFailureReason::StateUnreadable,
        }
    );

    // 4. Peer-closed idle connection during fetch_lineage / query_manifest_membership
    // retries once after auto-reconnect & re-attest.
    let reconn_id = BootIdentity::generate(&mut SeqRng(185)).unwrap();
    client.set_reconnect_provider(Box::new(TestReconnectClient {
        identity: BootIdentity::generate(&mut SeqRng(185)).unwrap(),
        signer: ev_signer,
    }));
    server.lock().unwrap().reset_connection();
    let _ = client
        .reconnect_and_attest(&reconn_id, &mut provider)
        .expect("attest reconn");
    {
        let mut srv = server.lock().unwrap();
        srv.close_after_tx = true;
        srv.poll();
        srv.conn = srv.dispatcher.new_conn_state();
        srv.reset_connection();
    }
    let snap = client
        .fetch_lineage(parent_lid)
        .expect("fetch_lineage reconnects on peer close")
        .expect("parent exists");
    assert_eq!(snap.head, Some(m0_id));

    {
        let mut srv = server.lock().unwrap();
        srv.close_after_tx = true;
        srv.poll();
        srv.conn = srv.dispatcher.new_conn_state();
        srv.reset_connection();
    }
    let (_, is_member) = client
        .query_manifest_membership(parent_lid, m0_id)
        .expect("query_manifest_membership reconnects on peer close")
        .expect("parent exists");
    assert!(is_member);

    // 5. Truncated ContainsManifest claiming is_member=false when returned window contains manifest_id fails closed.
    let key = InstanceKey::new(reconn_id.signing_key().public_key()).unwrap();
    server.lock().unwrap().reply_fault =
        ServerReplyFault::OverrideRawResponse(CoordRpcResponse::ContainsManifest {
            lineage_id: parent_lid,
            manifest_id: m0_id,
            snapshot: Some(partition0_io::LineageSnapshot {
                lineage_id: parent_lid,
                head: Some(m0_id),
                writer_epoch: 2,
                bound_key: key,
                pinned_history: vec![m0_id],
            }),
            history_total: 600,
            history_start: 599,
            is_member: false,
        });
    assert!(matches!(
        client.contains_manifest_rpc(parent_lid, m0_id),
        Err(CoordClientError::InvalidResponse(_))
    ));
    assert!(!client.is_attested());

    // 6. Unattested ContainsManifest directly on dispatcher fails closed with Unattested.
    {
        let mut srv = server.lock().unwrap();
        let mut conn = srv.dispatcher.new_conn_state();
        let frame = encode_request_frame(
            1,
            &CoordRpcRequest::ContainsManifest {
                lineage_id: parent_lid,
                manifest_id: m0_id,
            },
        )
        .unwrap();
        let exp = [0xaa; TLS_EXPORTER_LEN];
        match srv
            .dispatcher
            .handle_frame(&mut conn, &frame, &exp, &mut SeqRng(1), 1000)
        {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).unwrap();
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::Unattested,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(Unattested), got {other:?}"),
        }
        assert!(conn.is_failed_closed());
    }

    // 7. Explicit with_max_poll_steps(16_384) is honored (even when rpc_timeout_ns is huge).
    let explicit_cfg = CoordClientConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT)
        .unwrap()
        .with_rpc_timeout_ns(1_000_000_000_000)
        .unwrap()
        .with_max_poll_steps(partition0_io::DEFAULT_COORD_MAX_POLL_STEPS)
        .unwrap();
    assert_eq!(
        explicit_cfg.max_poll_steps,
        partition0_io::DEFAULT_COORD_MAX_POLL_STEPS
    );
}
