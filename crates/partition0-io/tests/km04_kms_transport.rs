//! End-to-end integration tests for `KM04-kms-transport`:
//!
//! Runs the real stack:
//! `KmsTransportClient` -> canonical `"P0KM"` binary frames -> `IO14`
//! `P0NetEndpoint` (`smoltcp` + `rustls` TLS 1.3 client + RFC 8446 §7.5 EKM)
//! -> in-memory L2 Ethernet loopback -> `smoltcp` +
//! `rustls::server::UnbufferedServerConnection` -> `KmsServerDispatcher`
//! -> `MockKms::release_deks_hpke` -> `TenantDekTable` -> `VolumeCrypto`.
//!
//! Note: uses mock server dispatcher (`KmsServerDispatcher`) and test Ed25519
//! evidence signatures (`TestEvidenceSigner` / `TestEvidenceVerifier`) until
//! real hardware attestation lands in `IT07`/`IT08`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use partition0_io::{
    compute_report_data, decode_kms_response_frame, derive_kms_server_exporter_from_slot,
    encode_kms_request_frame, encode_kms_response_frame, p0_crypto_provider, seed_global_bytes,
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity,
    CoordinatorGrantSigner, Ed25519SigningKey, EntropySource, EvidencePolicy, ExporterKeyLog,
    ExporterSecretSlot, IdentityError, IssuedNonce, KmsClient, KmsClientError, KmsClock,
    KmsConnState, KmsDispatchOutcome, KmsEvidenceProvider, KmsFrameDecoder, KmsRpcRequest,
    KmsRpcResponse, KmsServerDispatcher, KmsServerErrorCode, KmsTransportClient,
    KmsTransportConfig, KmsTransportError, KmsWireError, LaunchDigest, MockKms, P0NetConfig,
    P0NetEndpoint, P0NetError, P0NetTransport, P0TimeProvider, P0TlsConfig, PlacementGrant,
    TenantDekTable, TestEvidenceSigner, TestEvidenceVerifier, Tls13HashSuite, VolumeCrypto,
    VolumeCryptoError, DEK_LEN, ETH_HDR_LEN, GRANT_ID_LEN, KMS_FRAME_HEADER_LEN, KMS_WIRE_MAGIC,
    KMS_WIRE_VERSION, LAUNCH_DIGEST_LEN, MAX_KMS_FRAME_PAYLOAD_LEN, MAX_KMS_ID_LEN,
    MAX_KMS_LIST_LEN, MAX_KMS_WAIT_SLICE_NS, P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS,
    TLS13_AES_256_GCM_SHA384, TLS_EXPORTER_LEN, XTS_DATA_UNIT_SIZE,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{RootCertStore, ServerConfig};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x41];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 30];
const SERVER_IP: [u8; 4] = [192, 0, 2, 3];
const SERVER_PORT: u16 = 8443;
const SERVER_NAME: &str = "kms.skyuos.test";
const NOW_UNIX_VALID: u64 = 1_781_481_600; // 2026-06-15 00:00:00 UTC
const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const LAUNCH_DIGEST: LaunchDigest = [0xD4; LAUNCH_DIGEST_LEN];
const MIN_TCB: u64 = 12;

const DEK_A_V1: [u8; DEK_LEN] = [0xA1; DEK_LEN];
const DEK_A_V2: [u8; DEK_LEN] = [0xA2; DEK_LEN];
const DEK_B_V1: [u8; DEK_LEN] = [0xB1; DEK_LEN];

// ============================================================================
// Pure-Rust X.509 v3 Ed25519 cert builder (matching io14/ck13/km03 harnesses)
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
    let leaf_sk = Ed25519DalekSigningKey::from_bytes(&[seed_byte.wrapping_add(23); 32]);
    let ca_cert = build_ed25519_cert(
        1,
        "SkyuOS KMS Test CA",
        "SkyuOS KMS Test CA",
        &ca_sk,
        &ca_sk,
        true,
        &[],
    );
    let leaf_cert = build_ed25519_cert(
        2,
        "SkyuOS KMS Test CA",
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

struct SplitMixRng(u64);

impl SplitMixRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_byte(&mut self) -> u8 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z & 0xff) as u8
    }
}

impl EntropySource for SplitMixRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for b in dest {
            *b = self.next_byte();
        }
        Ok(())
    }
}

struct TestClock {
    now_ns: u64,
    unix_secs: u64,
    max_wait_seen: u64,
}

impl TestClock {
    fn new() -> Self {
        Self {
            now_ns: 1_000_000_000,
            unix_secs: NOW_UNIX_VALID,
            max_wait_seen: 0,
        }
    }
}

impl KmsClock for TestClock {
    fn now_ns(&mut self) -> u64 {
        self.now_ns
    }

    fn now_unix_secs(&mut self) -> u64 {
        self.unix_secs
    }

    fn wait_ns(&mut self, delay_ns: u64) {
        self.max_wait_seen = self.max_wait_seen.max(delay_ns);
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

impl KmsEvidenceProvider for RecordingEvidenceProvider {
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, KmsClientError> {
        self.recorded_exporters.push(req.tls_exporter);
        let tag = self.override_tag.unwrap_or(AttestationProtocolTag::P0KmsV1);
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
// In-memory L2 Ethernet loopback + real TLS 1.3 KmsServerDispatcher peer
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
enum ServerFault {
    None,
    OverrideServerExporter([u8; TLS_EXPORTER_LEN]),
    TrailingByteAfterReply,
    OversizedHeader,
    WrongRequestId(u64),
    WrongOpcode(KmsRpcResponse),
    TruncateAndClose,
    DropReply,
    PreBufferUnsolicitedByte,
    AdvanceServerClockNs(u64),
}

struct SharedServerState {
    dispatcher: KmsServerDispatcher,
    conn: KmsConnState,
    rng: SplitMixRng,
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
    decoder: KmsFrameDecoder,
    close_after_tx: bool,
    sent_close_notify: bool,
    saw_peer_close: bool,
    pre_buffered_sent: bool,
    drop_all_rx: bool,
    frames_received: usize,
    release_deks_received: usize,
    last_live_exporter: Option<[u8; TLS_EXPORTER_LEN]>,
    fault: ServerFault,
}

impl SharedServerState {
    fn new(
        certs: &CertBundle,
        ev_signer: &TestEvidenceSigner,
        grant_signer: &CoordinatorGrantSigner,
        seed_tag: u8,
    ) -> Self {
        let mut seed = [0x7c; 32];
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
        icfg.random_seed = 0xfeed_beef_cafe_0000 ^ (seed_tag as u64);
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
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*ev_signer.public_key(), policy).unwrap();
        let mut kms = MockKms::new(ev, *grant_signer.public_key()).unwrap();
        kms.seed_dek("tenant-a", "dek-a-v1", DEK_A_V1).unwrap();
        kms.seed_dek("tenant-b", "dek-b-v1", DEK_B_V1).unwrap();
        let dispatcher = KmsServerDispatcher::new(kms);
        let conn = dispatcher.new_conn_state();

        Self {
            dispatcher,
            conn,
            rng: SplitMixRng::new(0x1234_0000 + seed_tag as u64),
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
            decoder: KmsFrameDecoder::new(),
            close_after_tx: false,
            sent_close_notify: false,
            saw_peer_close: false,
            pre_buffered_sent: false,
            drop_all_rx: false,
            frames_received: 0,
            release_deks_received: 0,
            last_live_exporter: None,
            fault: ServerFault::None,
        }
    }

    fn tcp_state(&self) -> TcpState {
        self.sockets.get::<TcpSocket>(self.tcp_handle).state()
    }

    fn reset_listener(&mut self) {
        self.exporter_slot.clear();
        self.incoming_tls.clear();
        self.outgoing_tls.clear();
        self.tx_plaintext.clear();
        self.decoder.clear();
        self.close_after_tx = false;
        self.sent_close_notify = false;
        self.saw_peer_close = false;
        self.pre_buffered_sent = false;
        self.drop_all_rx = false;
        self.conn = self.dispatcher.new_conn_state();
        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        sock.abort();
        sock.listen(SERVER_PORT).unwrap();
        self.tls = Some(UnbufferedServerConnection::new(self.server_cfg.clone()).unwrap());
    }

    fn live_exporter(&mut self) -> [u8; TLS_EXPORTER_LEN] {
        let exp = derive_kms_server_exporter_from_slot(Tls13HashSuite::Sha384, &self.exporter_slot)
            .expect("live server exporter");
        let val = *exp;
        self.last_live_exporter = Some(val);
        val
    }

    fn handle_plaintext_frame(&mut self, frame: &[u8]) {
        let req_id = u64::from_le_bytes(frame[8..16].try_into().unwrap());
        let opcode = frame[5];
        self.frames_received += 1;
        if opcode == 0x02 {
            self.release_deks_received += 1;
        }

        if let ServerFault::AdvanceServerClockNs(delta) = self.fault {
            if opcode == 0x02 {
                self.now_ns = self.now_ns.saturating_add(delta);
                self.fault = ServerFault::None;
            }
        }

        let exporter = match self.fault.clone() {
            ServerFault::OverrideServerExporter(fake) if opcode == 0x02 => {
                self.fault = ServerFault::None;
                fake
            }
            _ => self.live_exporter(),
        };

        let outcome = self.dispatcher.handle_frame(
            &mut self.conn,
            frame,
            &exporter,
            &mut self.rng,
            self.now_ns,
        );

        match self.fault.clone() {
            ServerFault::DropReply => {
                self.fault = ServerFault::None;
                return;
            }
            ServerFault::TrailingByteAfterReply => {
                self.fault = ServerFault::None;
                if let KmsDispatchOutcome::Reply(bytes) = outcome {
                    self.tx_plaintext.extend(bytes);
                    self.tx_plaintext.push_back(0xEE);
                    return;
                }
            }
            ServerFault::OversizedHeader => {
                self.fault = ServerFault::None;
                let mut hdr = [0u8; KMS_FRAME_HEADER_LEN];
                hdr[..4].copy_from_slice(&KMS_WIRE_MAGIC);
                hdr[4] = KMS_WIRE_VERSION;
                hdr[5] = 0x81;
                hdr[8..16].copy_from_slice(&req_id.to_le_bytes());
                hdr[16..20]
                    .copy_from_slice(&((MAX_KMS_FRAME_PAYLOAD_LEN + 1) as u32).to_le_bytes());
                self.tx_plaintext.extend(hdr);
                return;
            }
            ServerFault::WrongRequestId(bad_id) => {
                self.fault = ServerFault::None;
                if let KmsDispatchOutcome::Reply(mut bytes) = outcome {
                    bytes[8..16].copy_from_slice(&bad_id.to_le_bytes());
                    self.tx_plaintext.extend(bytes);
                    return;
                }
            }
            ServerFault::WrongOpcode(resp) => {
                self.fault = ServerFault::None;
                let bad = encode_kms_response_frame(req_id, &resp).unwrap();
                self.tx_plaintext.extend(bad);
                return;
            }
            ServerFault::TruncateAndClose => {
                self.fault = ServerFault::None;
                if let KmsDispatchOutcome::Reply(bytes) = outcome {
                    self.tx_plaintext.extend(&bytes[..KMS_FRAME_HEADER_LEN - 2]);
                    self.close_after_tx = true;
                    return;
                }
            }
            ServerFault::None
            | ServerFault::OverrideServerExporter(_)
            | ServerFault::PreBufferUnsolicitedByte
            | ServerFault::AdvanceServerClockNs(_) => {}
        }

        match outcome {
            KmsDispatchOutcome::Reply(bytes) => {
                self.tx_plaintext.extend(bytes);
            }
            KmsDispatchOutcome::CloseWithReply(bytes) => {
                self.tx_plaintext.extend(bytes);
                self.close_after_tx = true;
            }
            KmsDispatchOutcome::CloseImmediately(_) => {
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
                        if matches!(self.fault, ServerFault::PreBufferUnsolicitedByte)
                            && !self.pre_buffered_sent
                        {
                            self.fault = ServerFault::None;
                            self.pre_buffered_sent = true;
                            self.tx_plaintext.push_back(0x42);
                        }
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
                    Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                        self.saw_peer_close = true;
                        self.close_after_tx = true;
                    }
                    Ok(_) | Err(_) => {}
                }

                if discard > 0 {
                    self.incoming_tls
                        .drain(..discard.min(self.incoming_tls.len()));
                }
                if !keep_going {
                    break;
                }
            }
        }

        for frame in received_frames {
            self.handle_plaintext_frame(&frame);
        }

        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if self.close_after_tx
            && self.outgoing_tls.is_empty()
            && self.tx_plaintext.is_empty()
            && (self.sent_close_notify || self.saw_peer_close)
        {
            sock.close();
        }
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);
    }
}

struct LoopbackTransport {
    server: Arc<Mutex<SharedServerState>>,
}

impl P0NetTransport for LoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        let mut srv = self.server.lock().unwrap();
        if !srv.drop_all_rx {
            srv.device.rx.push_back(frame.to_vec());
        }
        srv.poll();
        Ok(true)
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
        let mut srv = self.server.lock().unwrap();
        srv.poll();
        Ok(srv.device.tx.pop_front())
    }
}

struct TestRig {
    client: KmsTransportClient<LoopbackTransport, TestClock>,
    server: Arc<Mutex<SharedServerState>>,
    ev_signer: Arc<TestEvidenceSigner>,
    grant_signer: CoordinatorGrantSigner,
    identity: BootIdentity,
}

impl TestRig {
    fn new(seed_tag: u8) -> Self {
        Self::new_with_timeout(seed_tag, 5_000_000_000)
    }

    fn new_with_timeout(seed_tag: u8, timeout_ns: u64) -> Self {
        let certs = make_certs(seed_tag);
        let mut rng = SplitMixRng::new(0xABCD_0000 + seed_tag as u64);
        let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let identity = BootIdentity::generate(&mut rng).unwrap();

        let server = Arc::new(Mutex::new(SharedServerState::new(
            &certs,
            &ev_signer,
            &grant_signer,
            seed_tag,
        )));

        let mut client_seed = [0x99; 32];
        client_seed[0] ^= seed_tag;
        let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, client_seed)
            .unwrap()
            .with_min_unix_secs(MIN_UNIX_FLOOR);
        let endpoint = P0NetEndpoint::new(
            net_cfg,
            LoopbackTransport {
                server: server.clone(),
            },
        )
        .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs.ca_cert).unwrap();
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
            kx_groups: p0_crypto_provider().kx_groups.clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let tls_cfg = P0TlsConfig::with_time_provider(
            roots,
            provider,
            Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID)),
        )
        .unwrap();
        let cfg = KmsTransportConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT)
            .unwrap()
            .with_rpc_timeout_ns(timeout_ns)
            .unwrap();
        let client = KmsTransportClient::new(cfg, endpoint, tls_cfg, TestClock::new()).unwrap();

        Self {
            client,
            server,
            ev_signer,
            grant_signer,
            identity,
        }
    }

    fn sign_grant(&self, identity: &BootIdentity, tenants: &[&str]) -> PlacementGrant {
        self.grant_signer
            .sign_grant(
                [0x5A; GRANT_ID_LEN],
                tenants.iter().map(|s| (*s).to_string()).collect(),
                vec!["agent-1".to_string()],
                *identity.hpke_recipient().public_key(),
                *identity.signing_key().public_key(),
                500_000_000,
                50_000_000_000,
            )
            .unwrap()
    }
}

// ============================================================================
// Integration tests
// ============================================================================

#[test]
fn live_tls_dek_release_rotation_and_volume_crypto_roundtrip() {
    let mut rig = TestRig::new(1);
    let mut ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    let grant = rig.sign_grant(&rig.identity, &["tenant-a", "tenant-b"]);
    let mut table = TenantDekTable::new();
    table.bind_volume(1, "tenant-a").unwrap();
    table.bind_volume(2, "tenant-b").unwrap();

    // 1. Live TLS 1.3 fetch & atomic install into TenantDekTable.
    let installed = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string(), "tenant-b".to_string()],
            Some(grant.clone()),
            &mut table,
        )
        .expect("live TLS DEK release should succeed");
    assert_eq!(installed, 2);
    assert!(!rig.client.is_connected());
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v1"));
    assert_eq!(table.key_id("tenant-b"), Some("dek-b-v1"));

    // Confirm client extracted the exact same non-zero live TLS 1.3 exporter
    // as the server, and server observed a clean TLS close_notify / FIN without
    // relying on reset_listener().
    let server_exp = {
        let srv = rig.server.lock().unwrap();
        assert!(
            srv.saw_peer_close,
            "server must observe TLS close_notify on client teardown"
        );
        assert_ne!(srv.tcp_state(), TcpState::Established);
        let exp = srv
            .last_live_exporter
            .expect("server recorded live exporter");
        assert_ne!(exp, [0u8; TLS_EXPORTER_LEN]);
        exp
    };
    assert_eq!(ev.recorded_exporters, vec![server_exp]);

    // Verify secret hygiene in Debug output.
    let tbl_dbg = format!("{table:?}");
    assert!(!tbl_dbg.contains("a1"));
    assert!(!tbl_dbg.contains("161"));

    // Encrypt and decrypt 4 KiB blocks through VolumeCrypto<TenantDekTable>.
    let mut crypto = VolumeCrypto::new(table);
    let plaintext = [0x5Cu8; XTS_DATA_UNIT_SIZE];
    let mut buf_a = plaintext;
    crypto.encrypt_blocks(1, 0, &mut buf_a).unwrap();
    assert_ne!(buf_a, plaintext);
    let mut buf_a_dec = buf_a;
    crypto.decrypt_blocks(1, 0, &mut buf_a_dec).unwrap();
    assert_eq!(buf_a_dec, plaintext);

    // Tenant B decrypts with its own isolated DEK (fails to match tenant A plaintext).
    let mut wrong = buf_a;
    crypto.decrypt_blocks(2, 0, &mut wrong).unwrap();
    assert_ne!(wrong, plaintext);

    // 2. Rotate tenant-a to dek-a-v2 over a fresh TLS 1.3 session.
    let mut table = crypto.into_key_table();
    {
        let mut srv = rig.server.lock().unwrap();
        srv.reset_listener();
        srv.dispatcher
            .kms_mut()
            .seed_dek("tenant-a", "dek-a-v2", DEK_A_V2)
            .unwrap();
    }
    let rotated = rig
        .client
        .fetch_and_rotate_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(grant.clone()),
            &mut table,
        )
        .expect("live TLS DEK rotation should succeed");
    assert_eq!(rotated, 1);
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));
    assert!(!rig.client.is_connected());

    // Confirm second session produced a distinct live TLS 1.3 exporter.
    assert_eq!(ev.recorded_exporters.len(), 2);
    assert_ne!(ev.recorded_exporters[0], ev.recorded_exporters[1]);

    // Rollback to retired dek-a-v1 is rejected atomically.
    {
        let mut srv = rig.server.lock().unwrap();
        srv.reset_listener();
        srv.dispatcher
            .kms_mut()
            .seed_dek("tenant-a", "dek-a-v1", DEK_A_V1)
            .unwrap();
    }
    let rollback_err = rig
        .client
        .fetch_and_rotate_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        rollback_err,
        KmsTransportError::Client(KmsClientError::DekRollbackRejected)
    );
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));

    // Halting zeroes all keys.
    let mut crypto = VolumeCrypto::new(table);
    crypto.halt_and_zeroize();
    let mut dummy = [0u8; XTS_DATA_UNIT_SIZE];
    assert_eq!(
        crypto.decrypt_blocks(1, 0, &mut dummy).unwrap_err(),
        VolumeCryptoError::CryptoHalted
    );
}

#[test]
fn live_exporter_mismatch_and_mitm_rejected() {
    let mut rig = TestRig::new(2);
    let mut table = TenantDekTable::new();
    let grant = rig.sign_grant(&rig.identity, &["tenant-a"]);

    // Case A: Server observes a different live TLS 1.3 exporter (MITM simulation).
    rig.server.lock().unwrap().fault =
        ServerFault::OverrideServerExporter([0xFE; TLS_EXPORTER_LEN]);
    let mut ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(grant.clone()),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::ReportDataMismatch)
    );
    assert!(!rig.client.is_connected());
    assert!(!table.has_live_keys());

    // Case B: Evidence bound to a different session's exporter fails locally before send.
    rig.server.lock().unwrap().reset_listener();
    let mut bad_ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    bad_ev.override_exporter = Some([0x11; TLS_EXPORTER_LEN]);
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut bad_ev,
            vec!["tenant-a".to_string()],
            Some(grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::Client(KmsClientError::ReportDataMismatch)
    );
    assert!(!rig.client.is_connected());
    assert!(!table.has_live_keys());
}

#[test]
fn stolen_replayed_and_expired_nonces_rejected() {
    let mut rig = TestRig::new(3);
    let grant = rig.sign_grant(&rig.identity, &["tenant-a"]);

    // 1. Replayed nonce on the SAME connection after a valid release.
    let (sid, issued) = rig.client.connect_and_get_nonce().unwrap();
    let mut kms_session = KmsClient::new(&rig.identity)
        .start_session_from_endpoint(rig.client.endpoint(), sid, issued.nonce)
        .unwrap();
    let attest_req = kms_session.build_attestation_req().unwrap();
    let mut ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    let evidence = ev.attest(&attest_req).unwrap();
    let rel_req = kms_session
        .build_release_request(evidence, vec!["tenant-a".to_string()], Some(grant.clone()))
        .unwrap();
    let envs = rig.client.send_release_deks(rel_req.clone()).unwrap();
    assert_eq!(envs.len(), 1);
    let replay_err = rig.client.send_release_deks(rel_req).unwrap_err();
    assert_eq!(
        replay_err,
        KmsTransportError::ServerError(KmsServerErrorCode::ReplayedNonce)
    );
    assert!(!rig.client.is_connected());

    // 2. Stolen nonce across connections rejected without burning the victim's nonce.
    let (kms, ev_s, gr_s) = {
        let mut rng = SplitMixRng::new(0x5555);
        let ev_s = TestEvidenceSigner::generate(&mut rng).unwrap();
        let gr_s = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let verifier = TestEvidenceVerifier::new(*ev_s.public_key(), policy).unwrap();
        let mut kms = MockKms::new(verifier, *gr_s.public_key()).unwrap();
        kms.seed_dek("tenant-a", "dek-a-v1", DEK_A_V1).unwrap();
        (kms, ev_s, gr_s)
    };
    let mut dispatcher = KmsServerDispatcher::new(kms);
    let mut conn_a = dispatcher.new_conn_state();
    let mut conn_b = dispatcher.new_conn_state();
    let mut rng = SplitMixRng::new(0x9999);
    let exp_a = [0x12; TLS_EXPORTER_LEN];
    let exp_b = [0x34; TLS_EXPORTER_LEN];

    let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
    let KmsDispatchOutcome::Reply(rep_a) =
        dispatcher.handle_frame(&mut conn_a, &get_n, &exp_a, &mut rng, 100)
    else {
        panic!("expected nonce reply A");
    };
    let (_, KmsRpcResponse::NonceIssued(nonce_a)) = decode_kms_response_frame(&rep_a).unwrap()
    else {
        panic!("expected NonceIssued");
    };
    let _ = dispatcher.handle_frame(&mut conn_b, &get_n, &exp_b, &mut rng, 100);

    // Build dummy ReleaseDeks using conn A's stolen nonce and send on conn B.
    let mut stolen_req = rel_dummy(nonce_a.nonce);
    stolen_req.nonce = nonce_a.nonce;
    let stolen_frame =
        encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(stolen_req))).unwrap();
    match dispatcher.handle_frame(&mut conn_b, &stolen_frame, &exp_b, &mut rng, 101) {
        KmsDispatchOutcome::CloseWithReply(bytes) => {
            let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
            assert_eq!(
                resp,
                KmsRpcResponse::Error {
                    code: KmsServerErrorCode::UnknownNonce
                }
            );
        }
        other => panic!("expected UnknownNonce, got {other:?}"),
    }
    assert!(conn_b.is_failed_closed());
    assert!(!conn_a.is_failed_closed());

    // Victim conn A can still redeem its unburned nonce cleanly.
    let victim_id = BootIdentity::generate(&mut rng).unwrap();
    let mut victim_sess = KmsClient::new(&victim_id).start_session(nonce_a.nonce, exp_a);
    let victim_rd = victim_sess.report_data().unwrap();
    let victim_ev = ev_s
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            false,
            false,
            victim_rd,
        )
        .unwrap();
    let victim_grant = gr_s
        .sign_grant(
            [0x6B; GRANT_ID_LEN],
            vec!["tenant-a".to_string()],
            vec!["agent-1".to_string()],
            *victim_id.hpke_recipient().public_key(),
            *victim_id.signing_key().public_key(),
            50,
            5000,
        )
        .unwrap();
    let victim_req = victim_sess
        .build_release_request(victim_ev, vec!["tenant-a".to_string()], Some(victim_grant))
        .unwrap();
    let victim_frame =
        encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(victim_req))).unwrap();
    match dispatcher.handle_frame(&mut conn_a, &victim_frame, &exp_a, &mut rng, 102) {
        KmsDispatchOutcome::Reply(bytes) => {
            let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
            assert!(
                matches!(resp, KmsRpcResponse::DeksReleased { envelopes } if envelopes.len() == 1)
            );
        }
        other => panic!("victim conn A should still succeed with unburned nonce, got {other:?}"),
    }

    // 3. Expired nonce rejected over live TLS 1.3.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::AdvanceServerClockNs(120_000_000_000);
    let mut table = TenantDekTable::new();
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::ExpiredNonce)
    );
    assert!(!rig.client.is_connected());
    assert!(!table.has_live_keys());
}

fn rel_dummy(nonce: [u8; 32]) -> partition0_io::ReleaseDeksRequest {
    partition0_io::ReleaseDeksRequest {
        evidence: AttestationEvidence {
            domain_tag: AttestationProtocolTag::P0KmsV1,
            launch_digest: LAUNCH_DIGEST,
            tcb_version: MIN_TCB,
            smt_enabled: false,
            debug_enabled: false,
            report_data: [0u8; 64],
            signature: [0u8; 64],
        },
        hpke_pubkey: [0x22; 32],
        signing_pubkey: [0x33; 32],
        nonce,
        requested_tenant_ids: vec!["tenant-a".to_string()],
        pop_signature: [0x44; 64],
        placement_grant: None,
    }
}

#[test]
fn cross_protocol_coord_evidence_replay_rejected() {
    let mut rig = TestRig::new(4);
    let grant = rig.sign_grant(&rig.identity, &["tenant-a"]);
    let (sid, issued) = rig.client.connect_and_get_nonce().unwrap();
    let kms_session = KmsClient::new(&rig.identity)
        .start_session_from_endpoint(rig.client.endpoint(), sid, issued.nonce)
        .unwrap();

    // Build validly signed P0CoordV1 evidence over the same keys/nonce/live exporter,
    // bypassing KmsSession's local check by calling build_release_request with a
    // P0KmsV1 evidence first? Instead, construct ReleaseDeksRequest directly!
    let mut live_exporter = [0u8; TLS_EXPORTER_LEN];
    rig.client
        .endpoint()
        .export_keying_material(
            sid,
            partition0_io::KMS_TLS_EXPORTER_LABEL,
            Some(partition0_io::KMS_TLS_EXPORTER_CONTEXT),
            &mut live_exporter,
        )
        .unwrap();
    let coord_rd = compute_report_data(
        AttestationProtocolTag::P0CoordV1,
        rig.identity.hpke_recipient().public_key(),
        rig.identity.signing_key().public_key(),
        &issued.nonce,
        &live_exporter,
    )
    .unwrap();
    let coord_ev = rig
        .ev_signer
        .sign_evidence(
            AttestationProtocolTag::P0CoordV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            false,
            false,
            coord_rd,
        )
        .unwrap();
    let transcript = partition0_io::build_pop_transcript(
        AttestationProtocolTag::P0KmsV1,
        &issued.nonce,
        &live_exporter,
        rig.identity.hpke_recipient().public_key(),
        rig.identity.signing_key().public_key(),
        &["tenant-a".to_string()],
    );
    let pop_sig = rig.identity.signing_key().sign(&transcript).unwrap();
    let req = partition0_io::ReleaseDeksRequest {
        evidence: coord_ev,
        hpke_pubkey: *rig.identity.hpke_recipient().public_key(),
        signing_pubkey: *rig.identity.signing_key().public_key(),
        nonce: issued.nonce,
        requested_tenant_ids: vec!["tenant-a".to_string()],
        pop_signature: pop_sig,
        placement_grant: Some(grant),
    };
    let err = rig.client.send_release_deks(req).unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::WrongDomainTag)
    );
    assert!(!rig.client.is_connected());
    drop(kms_session);
}

#[test]
fn missing_partial_bad_and_wrong_key_placement_grants_rejected() {
    let mut rig = TestRig::new(5);
    let mut ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    let mut table = TenantDekTable::new();

    // 1. Missing placement grant.
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            None,
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::MissingPlacementGrant)
    );
    assert!(!table.has_live_keys());

    // 2. Partial placement grant (authorized tenant-a only, requesting tenant-a + tenant-b).
    rig.server.lock().unwrap().reset_listener();
    let partial_grant = rig.sign_grant(&rig.identity, &["tenant-a"]);
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string(), "tenant-b".to_string()],
            Some(partial_grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::TenantNotAuthorized)
    );
    assert!(!table.has_live_keys());

    // 3. Bad signature on placement grant.
    rig.server.lock().unwrap().reset_listener();
    let mut bad_grant = rig.sign_grant(&rig.identity, &["tenant-a"]);
    bad_grant.signature[0] ^= 0xFF;
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(bad_grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::InvalidPlacementGrant)
    );
    assert!(!table.has_live_keys());

    // 4. Grant issued for a different Partition 0 identity.
    rig.server.lock().unwrap().reset_listener();
    let mut other_rng = SplitMixRng::new(0xDEAD_BEEF);
    let other_id = BootIdentity::generate(&mut other_rng).unwrap();
    let wrong_key_grant = rig.sign_grant(&other_id, &["tenant-a"]);
    let err = rig
        .client
        .fetch_and_install_deks(
            &rig.identity,
            &mut ev,
            vec!["tenant-a".to_string()],
            Some(wrong_key_grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ServerError(KmsServerErrorCode::PlacementGrantKeyMismatch)
    );
    assert!(!table.has_live_keys());
    assert!(!rig.client.is_connected());
}

#[test]
fn malformed_oversized_trailing_early_and_mismatched_frames_fail_closed() {
    let mut rig = TestRig::new(6);

    // 1a. Unsolicited garbage byte ahead of reply frame fails with BadMagic.
    rig.server.lock().unwrap().fault = ServerFault::PreBufferUnsolicitedByte;
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert!(matches!(
        err,
        KmsTransportError::Wire(KmsWireError::BadMagic(_))
    ));
    assert!(!rig.client.is_connected());

    // 1b. Pre-buffered unsolicited plaintext already sitting in endpoint before
    //     sending ReleaseDeks fails closed with UnexpectedEarlyReply.
    rig.server.lock().unwrap().reset_listener();
    let (_sid, issued) = rig.client.connect_and_get_nonce().unwrap();
    rig.server.lock().unwrap().tx_plaintext.push_back(0x42);
    for step in 0..8 {
        let now_ns = 2_000_000_000 + step * 1_000_000;
        let _ = rig.client.endpoint_mut().poll(now_ns, NOW_UNIX_VALID);
    }
    let err = rig
        .client
        .send_release_deks(rel_dummy(issued.nonce))
        .unwrap_err();
    assert_eq!(err, KmsTransportError::UnexpectedEarlyReply);
    assert!(!rig.client.is_connected());

    // 2. Trailing byte after reply rejected.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::TrailingByteAfterReply;
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::Wire(KmsWireError::TrailingBytes { extra: 1 })
    );
    assert!(!rig.client.is_connected());

    // 3. Oversized payload header rejected without buffering payload.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::OversizedHeader;
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::Wire(KmsWireError::PayloadTooLarge {
            len: MAX_KMS_FRAME_PAYLOAD_LEN + 1,
            max: MAX_KMS_FRAME_PAYLOAD_LEN,
        })
    );
    assert!(!rig.client.is_connected());

    // 4. Mismatched request_id rejected.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::WrongRequestId(99);
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::ResponseIdMismatch {
            expected: 1,
            actual: 99,
        }
    );
    assert!(!rig.client.is_connected());

    // 5. Unexpected opcode rejected.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::WrongOpcode(KmsRpcResponse::DeksReleased {
        envelopes: Vec::new(),
    });
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert!(matches!(
        err,
        KmsTransportError::UnexpectedResponseKind {
            expected: "NonceIssued",
            actual: 0x82,
        }
    ));
    assert!(!rig.client.is_connected());

    // 6. Truncated reply + close rejected.
    rig.server.lock().unwrap().reset_listener();
    rig.server.lock().unwrap().fault = ServerFault::TruncateAndClose;
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(err, KmsTransportError::ConnectionClosed);
    assert!(!rig.client.is_connected());
}

#[test]
fn real_clock_timeout_caps_wait_slices_and_fails_closed() {
    let mut rig = TestRig::new_with_timeout(7, 25_000_000); // 25 ms deadline
    rig.server.lock().unwrap().fault = ServerFault::DropReply;

    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(err, KmsTransportError::RpcTimeout);
    assert!(!rig.client.is_connected());
    assert!(rig.client.clock().max_wait_seen <= MAX_KMS_WAIT_SLICE_NS);
    assert!(rig.client.clock().max_wait_seen > 0);
}

#[test]
fn frame_decoder_and_exporter_zeroize_hygiene() {
    let mut dec = KmsFrameDecoder::new();
    let frame = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
    dec.push(&frame[..10]).unwrap();
    assert_eq!(dec.buffered_len(), 10);
    dec.clear();
    assert_eq!(dec.buffered_len(), 0);

    // Unused IssuedNonce check rejects zeroed nonce from server.
    let zero_nonce_resp = KmsRpcResponse::NonceIssued(IssuedNonce {
        nonce: [0u8; 32],
        expires_at_ns: 9999,
    });
    let mut rig = TestRig::new(8);
    rig.server.lock().unwrap().fault = ServerFault::WrongOpcode(zero_nonce_resp);
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(
        err,
        KmsTransportError::InvalidResponse("nonce must not be all-zero")
    );
    assert!(!rig.client.is_connected());
}

struct SharedClock(Arc<Mutex<u64>>);

impl KmsClock for SharedClock {
    fn now_ns(&mut self) -> u64 {
        *self.0.lock().unwrap()
    }

    fn now_unix_secs(&mut self) -> u64 {
        NOW_UNIX_VALID
    }

    fn wait_ns(&mut self, delay_ns: u64) {
        let mut t = self.0.lock().unwrap();
        *t = t.saturating_add(delay_ns.min(1_000_000));
    }
}

struct SlowAttestProvider {
    inner: RecordingEvidenceProvider,
    shared_clock: Arc<Mutex<u64>>,
    bump_ns: u64,
}

impl KmsEvidenceProvider for SlowAttestProvider {
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, KmsClientError> {
        let ev = self.inner.attest(req)?;
        let mut t = self.shared_clock.lock().unwrap();
        *t = t.saturating_add(self.bump_ns);
        Ok(ev)
    }
}

#[test]
fn slow_attest_past_deadline_sends_no_release_deks() {
    let seed_tag = 9u8;
    let certs = make_certs(seed_tag);
    let mut rng = SplitMixRng::new(0xCAFE_0009);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
    let identity = BootIdentity::generate(&mut rng).unwrap();

    let server = Arc::new(Mutex::new(SharedServerState::new(
        &certs,
        &ev_signer,
        &grant_signer,
        seed_tag,
    )));
    let mut client_seed = [0x99; 32];
    client_seed[0] ^= seed_tag;
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, client_seed)
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR);
    let endpoint = P0NetEndpoint::new(
        net_cfg,
        LoopbackTransport {
            server: server.clone(),
        },
    )
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certs.ca_cert).unwrap();
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
        kx_groups: p0_crypto_provider().kx_groups.clone(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &P0_SECURE_RANDOM,
        key_provider: P0_KEY_PROVIDER,
    });
    let tls_cfg = P0TlsConfig::with_time_provider(
        roots,
        provider,
        Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID)),
    )
    .unwrap();
    let shared_clock = Arc::new(Mutex::new(1_000_000_000u64));
    let timeout_ns = 100_000_000u64;
    let cfg = KmsTransportConfig::new(SERVER_NAME.to_string(), SERVER_IP, SERVER_PORT)
        .unwrap()
        .with_rpc_timeout_ns(timeout_ns)
        .unwrap();
    let mut client =
        KmsTransportClient::new(cfg, endpoint, tls_cfg, SharedClock(shared_clock.clone())).unwrap();
    let grant = grant_signer
        .sign_grant(
            [0x5A; GRANT_ID_LEN],
            vec!["tenant-a".to_string()],
            vec!["agent-1".to_string()],
            *identity.hpke_recipient().public_key(),
            *identity.signing_key().public_key(),
            500_000_000,
            50_000_000_000,
        )
        .unwrap();
    let mut slow_ev = SlowAttestProvider {
        inner: RecordingEvidenceProvider::new(ev_signer),
        shared_clock,
        bump_ns: timeout_ns + 1,
    };
    let mut table = TenantDekTable::new();
    let err = client
        .fetch_and_install_deks(
            &identity,
            &mut slow_ev,
            vec!["tenant-a".to_string()],
            Some(grant),
            &mut table,
        )
        .unwrap_err();
    assert_eq!(err, KmsTransportError::RpcTimeout);
    assert!(!client.is_connected());
    assert!(!table.has_live_keys());
    let srv = server.lock().unwrap();
    assert_eq!(
        srv.release_deks_received, 0,
        "expired attest() must not transmit ReleaseDeks"
    );
}

#[test]
fn oversized_request_rejected_before_connecting_or_burning_nonce() {
    let mut rig = TestRig::new(10);
    let mut ev = RecordingEvidenceProvider::new(rig.ev_signer.clone());
    let mut table = TenantDekTable::new();

    // 256 unique tenants of 256 bytes each exceeds the 64 KiB frame payload cap.
    let big_tenants: Vec<String> = (0..MAX_KMS_LIST_LEN)
        .map(|i| format!("{i:04}{}", "t".repeat(MAX_KMS_ID_LEN - 4)))
        .collect();
    let err = rig
        .client
        .fetch_and_install_deks(&rig.identity, &mut ev, big_tenants, None, &mut table)
        .unwrap_err();
    assert!(matches!(
        err,
        KmsTransportError::Wire(KmsWireError::PayloadTooLarge { .. })
    ));
    assert!(!rig.client.is_connected());
    let srv = rig.server.lock().unwrap();
    assert_eq!(srv.frames_received, 0, "must fail before connecting");
    assert_eq!(
        srv.conn.nonces_issued(),
        0,
        "must fail before burning a nonce"
    );
}

#[test]
fn drop_closes_session_gracefully_and_server_observes_close() {
    let mut rig = TestRig::new(11);
    let server = rig.server.clone();
    let (_sid, _issued) = rig.client.connect_and_get_nonce().unwrap();
    assert!(rig.client.is_connected());
    assert_eq!(server.lock().unwrap().tcp_state(), TcpState::Established);

    drop(rig.client);
    let mut srv = server.lock().unwrap();
    for _ in 0..8 {
        srv.poll();
    }
    assert!(
        srv.saw_peer_close,
        "Drop must emit TLS close_notify to the peer"
    );
    assert_ne!(srv.tcp_state(), TcpState::Established);
}

#[test]
fn handshake_timeout_fails_closed() {
    let mut rig = TestRig::new_with_timeout(12, 20_000_000);
    rig.server.lock().unwrap().drop_all_rx = true;
    let err = rig.client.connect_and_get_nonce().unwrap_err();
    assert_eq!(err, KmsTransportError::RpcTimeout);
    assert!(!rig.client.is_connected());
}
