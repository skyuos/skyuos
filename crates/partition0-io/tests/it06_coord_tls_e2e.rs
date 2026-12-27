//! `IT06-checkpoint-e2e` live `CK13` TLS 1.3 coordinator integration test.
//!
//! Runs the real stack end-to-end:
//! `CoordinatorClient` -> canonical binary frames -> `IO14` `P0NetEndpoint`
//! (`smoltcp` + `rustls` TLS 1.3 + RFC 8446 §7.5 EKM exporter) -> in-memory
//! L2 Ethernet loopback -> `smoltcp` + `rustls::server::UnbufferedServerConnection`
//! -> `CoordServerDispatcher` -> `CK12` `MockCoordAttestationVerifier` -> `MockCoordinator`.
//!
//! Covers `GetLineage`, `AcquireWriter` (initial + resume fencing stale epoch),
//! `PinRoot` (initial, incremental, `IdempotentRetry`, `HeadMismatch`,
//! `FencedEpoch`, `UnauthorizedKey`), `Fork` across two distinct attested
//! `BootIdentity` clients with isolated histories, wrong-domain (`P0KmsV1`)
//! evidence rejection, and duplicate `request_id` fail-closed rejection.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ckpt_types::{ManifestId, DIGEST_256_LEN, LINEAGE_ID_LEN};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use partition0_io::{
    compute_report_data, derive_tls13_exporter, p0_crypto_provider, seed_global_bytes,
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity, CoordAttestError,
    CoordClientConfig, CoordClientError, CoordClock, CoordConnState, CoordDispatchOutcome,
    CoordEvidenceProvider, CoordFrameDecoder, CoordServerDispatcher, Coordinator,
    CoordinatorClient, CoordinatorError, Ed25519SigningKey, EntropySource, EvidencePolicy,
    ExporterKeyLog, ExporterSecretSlot, IdentityError, LaunchDigest, LineageId,
    MockCoordAttestationVerifier, MockCoordinator, P0NetConfig, P0NetEndpoint, P0NetError,
    P0NetTransport, P0TimeProvider, P0TlsConfig, PinRootEntry, PinRootOutcome, TestEvidenceSigner,
    TestEvidenceVerifier, Tls13HashSuite, COORD_TLS_EXPORTER_CONTEXT, COORD_TLS_EXPORTER_LABEL,
    ETH_HDR_LEN, LAUNCH_DIGEST_LEN, P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS,
    TLS13_AES_256_GCM_SHA384, TLS_EXPORTER_LEN,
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

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [192, 0, 2, 1];
const SERVER_PORT: u16 = 443;
const SERVER_NAME: &str = "coord.it06.skyuos.test";
const NOW_UNIX_VALID: u64 = 1_781_481_600; // 2026-06-15 00:00:00 UTC
const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const LAUNCH_DIGEST: LaunchDigest = [0x46; LAUNCH_DIGEST_LEN];
const MIN_TCB: u64 = 10;

// ============================================================================
// Minimal pure-Rust X.509 v3 Ed25519 certificate builder (matching CK13 tests)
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
    if (body[0] & 0x80) != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_bit_string(unused: u8, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(unused);
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn der_utctime(year: u16, month: u8, day: u8) -> Vec<u8> {
    let s = format!("{:02}{:02}{:02}000000Z", year % 100, month, day);
    der_tlv(0x17, s.as_bytes())
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut items = vec![der_oid(oid)];
    if critical {
        items.push(der_tlv(0x01, &[0xff]));
    }
    items.push(der_tlv(0x04, value));
    der_seq(&items)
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
        "SkyuOS IT06 Test CA",
        "SkyuOS IT06 Test CA",
        &ca_sk,
        &ca_sk,
        true,
        &[],
    );
    let leaf_cert = build_ed25519_cert(
        2,
        "SkyuOS IT06 Test CA",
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
// Deterministic RNG, clock, and evidence provider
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

struct TestEvidenceProvider {
    signer: Arc<TestEvidenceSigner>,
    domain_tag: AttestationProtocolTag,
}

impl CoordEvidenceProvider for TestEvidenceProvider {
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, CoordAttestError> {
        let hpke_len = req.hpke_pubkey_len as usize;
        let sign_len = req.signing_pubkey_len as usize;
        let rd = compute_report_data(
            self.domain_tag,
            &req.hpke_pubkey[..hpke_len],
            &req.signing_pubkey[..sign_len],
            &req.nonce,
            &req.tls_exporter,
        )?;
        Ok(self
            .signer
            .sign_evidence(self.domain_tag, LAUNCH_DIGEST, MIN_TCB, false, false, rd)?)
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

struct LoopbackCoordServer {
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
    last_raw_request: Option<Vec<u8>>,
    replay_last_request_once: bool,
    override_server_exporter: Option<[u8; TLS_EXPORTER_LEN]>,
    corrupt_pop_sig_once: bool,
}

impl LoopbackCoordServer {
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
        icfg.random_seed = 0x1706_feed_cafe_0000 ^ (seed_tag as u64);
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
            last_raw_request: None,
            replay_last_request_once: false,
            override_server_exporter: None,
            corrupt_pop_sig_once: false,
        }
    }

    fn needs_reset_for_syn(&self) -> bool {
        let state = self.sockets.get::<TcpSocket>(self.tcp_handle).state();
        self.conn.is_failed_closed()
            || self.sent_close_notify
            || matches!(
                state,
                TcpState::Closed | TcpState::TimeWait | TcpState::CloseWait
            )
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
        if let Some(forced) = self.override_server_exporter {
            return forced;
        }
        let (secret, len) = self
            .exporter_slot
            .read()
            .expect("server EXPORTER_SECRET captured");
        let mut out = [0u8; TLS_EXPORTER_LEN];
        derive_tls13_exporter(
            Tls13HashSuite::Sha384,
            &secret[..len],
            COORD_TLS_EXPORTER_LABEL,
            Some(COORD_TLS_EXPORTER_CONTEXT),
            &mut out,
        )
        .expect("derive server exporter");
        out
    }

    fn handle_plaintext_frame(&mut self, frame: &[u8]) {
        let mut owned = frame.to_vec();
        if self.corrupt_pop_sig_once && owned.len() > 20 && owned[5] == 0x02 {
            self.corrupt_pop_sig_once = false;
            let last = owned.len() - 1;
            owned[last] ^= 0xA5;
        }
        self.last_raw_request = Some(owned.clone());
        let exporter = self.server_exporter();
        let outcome = self.dispatcher.handle_frame(
            &mut self.conn,
            &owned,
            &exporter,
            &mut self.rng,
            self.now_ns,
        );
        match outcome {
            CoordDispatchOutcome::Reply(bytes) => {
                self.tx_plaintext.extend(bytes);
            }
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                self.tx_plaintext.extend(bytes);
                self.close_after_tx = true;
            }
            CoordDispatchOutcome::DropReplyAndClose | CoordDispatchOutcome::CloseImmediately(_) => {
                self.close_after_tx = true;
            }
        }
        if self.replay_last_request_once {
            self.replay_last_request_once = false;
            if let Some(dup) = self.last_raw_request.clone() {
                let dup_outcome = self.dispatcher.handle_frame(
                    &mut self.conn,
                    &dup,
                    &exporter,
                    &mut self.rng,
                    self.now_ns,
                );
                assert!(
                    matches!(
                        dup_outcome,
                        CoordDispatchOutcome::CloseWithReply(_)
                            | CoordDispatchOutcome::CloseImmediately(_)
                    ),
                    "replayed request_id must fail closed and close connection"
                );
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
    server: Arc<Mutex<LoopbackCoordServer>>,
}

impl P0NetTransport for SharedLoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        let mut srv = self.server.lock().unwrap();
        if is_ipv4_tcp_syn(frame) && srv.needs_reset_for_syn() {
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
    server: Arc<Mutex<LoopbackCoordServer>>,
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

#[test]
fn live_tls_coord_get_lineage_acquire_pin_fork_and_negative_checks() {
    let mut rng = SeqRng(7);
    let ev_signer = Arc::new(TestEvidenceSigner::generate(&mut rng).unwrap());
    let id_a = BootIdentity::generate(&mut rng).unwrap();
    let id_b = BootIdentity::generate(&mut rng).unwrap();
    let certs = make_certs(0x33);
    let server = Arc::new(Mutex::new(LoopbackCoordServer::new(&certs, &ev_signer, 1)));

    let l_parent = lid(0xA1);
    let l_child = lid(0xB2);
    let (m0, m1, m2, m_child) = (mid(0x10), mid(0x11), mid(0x12), mid(0x21));

    // 1. Wrong-domain P0KmsV1 evidence must be rejected during TLS AttestSession.
    {
        let mut bad_client = make_client(&certs, server.clone(), 0x01);
        let mut bad_ev = TestEvidenceProvider {
            signer: ev_signer.clone(),
            domain_tag: AttestationProtocolTag::P0KmsV1,
        };
        let err = bad_client
            .connect_and_attest(&id_a, &mut bad_ev)
            .expect_err("P0KmsV1 evidence must be rejected on coordinator TLS channel");
        assert!(
            matches!(err, CoordClientError::ServerError { .. }),
            "unexpected error for wrong-domain evidence: {err:?}"
        );
        bad_client.close();
    }
    server.lock().unwrap().reset_connection();

    // 1b. Mismatched/tampered TLS exporter binding must be rejected over live TLS 1.3.
    {
        server.lock().unwrap().override_server_exporter = Some([0xEE; TLS_EXPORTER_LEN]);
        let mut bad_exp_client = make_client(&certs, server.clone(), 0x05);
        let mut valid_ev = TestEvidenceProvider {
            signer: ev_signer.clone(),
            domain_tag: AttestationProtocolTag::P0CoordV1,
        };
        let err = bad_exp_client
            .connect_and_attest(&id_a, &mut valid_ev)
            .expect_err("mismatched TLS exporter binding must fail closed");
        assert!(
            matches!(err, CoordClientError::ServerError { .. }),
            "unexpected error for mismatched TLS exporter: {err:?}"
        );
        bad_exp_client.close();
    }
    {
        let mut srv = server.lock().unwrap();
        srv.override_server_exporter = None;
        srv.reset_connection();
    }

    // 1c. Tampered Proof-of-Possession signature must be rejected over live TLS 1.3.
    {
        server.lock().unwrap().corrupt_pop_sig_once = true;
        let mut bad_pop_client = make_client(&certs, server.clone(), 0x06);
        let mut valid_ev = TestEvidenceProvider {
            signer: ev_signer.clone(),
            domain_tag: AttestationProtocolTag::P0CoordV1,
        };
        let err = bad_pop_client
            .connect_and_attest(&id_a, &mut valid_ev)
            .expect_err("tampered pop_signature must fail closed");
        assert!(
            matches!(err, CoordClientError::ServerError { .. }),
            "unexpected error for tampered pop_signature: {err:?}"
        );
        bad_pop_client.close();
    }
    server.lock().unwrap().reset_connection();

    // 2. Client A connects over live TLS 1.3 + EKM binding.
    let mut client_a = make_client(&certs, server.clone(), 0x02);
    let mut ev_a = TestEvidenceProvider {
        signer: ev_signer.clone(),
        domain_tag: AttestationProtocolTag::P0CoordV1,
    };
    let sess_a = client_a
        .connect_and_attest(&id_a, &mut ev_a)
        .expect("client A TLS attest");

    // GetLineage on unknown lineage returns None over live TLS.
    assert_eq!(client_a.fetch_lineage(l_parent), Ok(None));

    // AcquireWriter creates L_parent at writer_epoch = 1.
    let ep_a1 = client_a
        .acquire_writer(&sess_a, l_parent, None)
        .expect("acquire L_parent ep 1");
    assert_eq!(ep_a1, 1);

    // PinRoot m0 (seq 0) then m1 (seq 1).
    let out = client_a
        .pin_roots(
            &sess_a,
            &[
                PinRootEntry {
                    lineage_id: l_parent,
                    expected_head: None,
                    writer_epoch: ep_a1,
                    new_head: m0,
                },
                PinRootEntry {
                    lineage_id: l_parent,
                    expected_head: Some(m0),
                    writer_epoch: ep_a1,
                    new_head: m1,
                },
            ],
        )
        .expect("pin m0, m1");
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0],
        PinRootOutcome::Pinned {
            head: m0,
            writer_epoch: 1
        }
    );
    assert_eq!(
        out[1],
        PinRootOutcome::Pinned {
            head: m1,
            writer_epoch: 1
        }
    );

    // IdempotentRetry on exact duplicate m1 pin + HeadMismatch on stale expected_head.
    let retry_out = client_a
        .pin_roots(
            &sess_a,
            &[
                PinRootEntry {
                    lineage_id: l_parent,
                    expected_head: Some(m0),
                    writer_epoch: ep_a1,
                    new_head: m1,
                },
                PinRootEntry {
                    lineage_id: l_parent,
                    expected_head: Some(m0),
                    writer_epoch: ep_a1,
                    new_head: m2,
                },
            ],
        )
        .expect("idempotent retry + mismatch");
    assert_eq!(
        retry_out[0],
        PinRootOutcome::IdempotentRetry {
            head: m1,
            writer_epoch: 1
        }
    );
    assert_eq!(
        retry_out[1],
        PinRootOutcome::HeadMismatch {
            current_head: Some(m1)
        }
    );

    // GetLineage reflects live pinned state over TLS 1.3.
    let snap_p1 = client_a
        .fetch_lineage(l_parent)
        .expect("fetch L_parent RPC")
        .expect("L_parent snapshot present");
    assert_eq!(snap_p1.head, Some(m1));
    assert_eq!(snap_p1.writer_epoch, 1);
    assert_eq!(snap_p1.pinned_history, vec![m0, m1]);

    // Close client A before client B attaches over the single loopback listener.
    client_a.close();
    server.lock().unwrap().reset_connection();

    // 3. Client B connects over live TLS 1.3, takes over writer lease, and forks L_child.
    let mut client_b = make_client(&certs, server.clone(), 0x03);
    let mut ev_b = TestEvidenceProvider {
        signer: ev_signer.clone(),
        domain_tag: AttestationProtocolTag::P0CoordV1,
    };
    let sess_b = client_b
        .connect_and_attest(&id_b, &mut ev_b)
        .expect("client B TLS attest");

    // AcquireWriter at head m1 advances epoch 1 -> 2, fencing client A.
    let ep_b2 = client_b
        .acquire_writer(&sess_b, l_parent, Some(m1))
        .expect("acquire L_parent ep 2");
    assert_eq!(ep_b2, 2);

    // Client B pins m2 on L_parent under epoch 2.
    let out_b = client_b
        .pin_roots(
            &sess_b,
            &[PinRootEntry {
                lineage_id: l_parent,
                expected_head: Some(m1),
                writer_epoch: ep_b2,
                new_head: m2,
            }],
        )
        .expect("pin m2 on L_parent");
    assert_eq!(
        out_b,
        vec![PinRootOutcome::Pinned {
            head: m2,
            writer_epoch: 2
        }]
    );

    // Fork L_child from pinned ancestor m1 under client B's identity (epoch 1).
    let child_ep = client_b
        .fork(&sess_b, l_parent, m1, l_child)
        .expect("fork L_child from m1");
    assert_eq!(child_ep, 1);

    // Pin m_child on L_child under client B's epoch 1.
    let out_child = client_b
        .pin_roots(
            &sess_b,
            &[PinRootEntry {
                lineage_id: l_child,
                expected_head: Some(m1),
                writer_epoch: child_ep,
                new_head: m_child,
            }],
        )
        .expect("pin m_child on L_child");
    assert_eq!(
        out_child,
        vec![PinRootOutcome::Pinned {
            head: m_child,
            writer_epoch: 1
        }]
    );

    // Verify isolated GetLineage views for parent and child over TLS 1.3.
    let snap_p2 = client_b
        .fetch_lineage(l_parent)
        .expect("fetch L_parent after fork RPC")
        .expect("L_parent after fork");
    assert_eq!(snap_p2.head, Some(m2));
    assert_eq!(snap_p2.writer_epoch, 2);
    assert_eq!(snap_p2.pinned_history, vec![m0, m1, m2]);

    let snap_c = client_b
        .fetch_lineage(l_child)
        .expect("fetch L_child RPC")
        .expect("L_child snapshot");
    assert_eq!(snap_c.head, Some(m_child));
    assert_eq!(snap_c.writer_epoch, 1);
    assert_eq!(snap_c.pinned_history, vec![m1, m_child]);
    client_b.close();
    server.lock().unwrap().reset_connection();

    // 4. Stale client A reconnects: FencedEpoch on L_parent, UnauthorizedKey on L_child.
    let mut client_a2 = make_client(&certs, server.clone(), 0x04);
    let sess_a2 = client_a2
        .connect_and_attest(&id_a, &mut ev_a)
        .expect("client A reconnect TLS attest");
    let stale_out = client_a2
        .pin_roots(
            &sess_a2,
            &[
                PinRootEntry {
                    lineage_id: l_parent,
                    expected_head: Some(m2),
                    writer_epoch: 1,
                    new_head: mid(0x99),
                },
                PinRootEntry {
                    lineage_id: l_child,
                    expected_head: Some(m_child),
                    writer_epoch: 1,
                    new_head: mid(0x98),
                },
            ],
        )
        .expect("fenced + unauthorized outcomes");
    assert_eq!(
        stale_out[0],
        PinRootOutcome::FencedEpoch { current_epoch: 2 }
    );
    assert_eq!(stale_out[1], PinRootOutcome::UnauthorizedKey);

    // 5. Replayed request_id on the live attested channel fails closed and closes conn.
    server.lock().unwrap().replay_last_request_once = true;
    let _ = client_a2.fetch_lineage(l_parent);
    assert!(
        server.lock().unwrap().conn.is_failed_closed(),
        "server connection must latch failed_closed after duplicate request_id"
    );
    assert_eq!(
        client_a2.fetch_lineage(l_parent),
        Err(CoordinatorError::TransportError)
    );
    let snap_final = server
        .lock()
        .unwrap()
        .dispatcher
        .coordinator_mut()
        .get_lineage(l_parent)
        .unwrap();
    assert_eq!(snap_final.head, Some(m2));
    assert_eq!(snap_final.pinned_history, vec![m0, m1, m2]);
}
