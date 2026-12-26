//! End-to-end integration tests for `KM03-kms-client-dek-table`:
//!
//! Exercises the real stack over an in-memory `rustls` TLS 1.3 session:
//! `KmsClient` / `KmsSession` (under `KM01` `BootIdentity`)
//! -> `P0NetEndpoint` (`smoltcp` + `rustls` TLS 1.3 client + RFC 8446 §7.5 EKM)
//! -> in-memory L2 Ethernet loopback -> `UnbufferedServerConnection`
//! -> `MockKms::release_deks_hpke` (RFC 9180 HPKE Base mode on `aws-lc-rs`)
//! -> `TenantDekTable` (`IO07` `VolumeKeyTable`)
//! -> `VolumeCrypto<TenantDekTable>` (XTS-AES-256 volume encryption/decryption).

use std::collections::VecDeque;
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use partition0_io::{
    build_hpke_dek_aad, build_pop_transcript, derive_tls13_exporter, p0_crypto_provider,
    seal_dek_hpke_for_recipient, seed_global_bytes, unwrap_dek_hpke_with_handle,
    AttestationEvidence, AttestationProtocolTag, BootIdentity, CoordinatorGrantSigner,
    Ed25519SigningKey, EntropySource, EvidencePolicy, ExporterKeyLog, ExporterSecretSlot,
    HpkeDekEnvelope, IdentityError, KmsClient, KmsClientError, KmsError, LaunchDigest, MockKms,
    P0NetConfig, P0NetEndpoint, P0NetError, P0NetTransport, P0SessionId, P0TimeProvider,
    P0TlsConfig, PlacementGrant, ReleaseDeksRequest, TenantDekTable, TestEvidenceSigner,
    TestEvidenceVerifier, Tls13HashSuite, VerificationError, VolumeCrypto, VolumeCryptoError,
    VolumeKeyTable, DEK_LEN, GRANT_ID_LEN, KMS_TLS_EXPORTER_CONTEXT, KMS_TLS_EXPORTER_LABEL,
    LAUNCH_DIGEST_LEN, P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS,
    TLS13_AES_256_GCM_SHA384, TLS_EXPORTER_LEN, XTS_DATA_UNIT_SIZE,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::unbuffered::ConnectionState;
use rustls::{RootCertStore, ServerConfig};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x31];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x32];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 20];
const SERVER_IP: [u8; 4] = [192, 0, 2, 2];
const SERVER_PORT: u16 = 8443;
const SERVER_NAME: &str = "kms.skyuos.test";
const NOW_UNIX_VALID: u64 = 1_781_481_600; // 2026-06-15 00:00:00 UTC
const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC

const ALLOWED_DIGEST: LaunchDigest = [0xC3; LAUNCH_DIGEST_LEN];
const MIN_TCB: u64 = 12;
const NOW_NS: u64 = 5_000_000_000;
const NONCE_TTL_NS: u64 = 10_000;
const DEK_TENANT_A: [u8; DEK_LEN] = [0xA1; DEK_LEN];
const DEK_TENANT_A_V2: [u8; DEK_LEN] = [0xA2; DEK_LEN];
const DEK_TENANT_A_V3: [u8; DEK_LEN] = [0xA3; DEK_LEN];
const DEK_TENANT_B: [u8; DEK_LEN] = [0xB2; DEK_LEN];

// -----------------------------------------------------------------------------
// Minimal pure-Rust Ed25519 X.509 v3 cert builder (matching io14/ck13 harnesses)
// -----------------------------------------------------------------------------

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
    let leaf_sk = Ed25519DalekSigningKey::from_bytes(&[seed_byte.wrapping_add(19); 32]);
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

// -----------------------------------------------------------------------------
// Deterministic entropy source for tests
// -----------------------------------------------------------------------------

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

// -----------------------------------------------------------------------------
// In-memory L2 Ethernet loopback + real rustls TLS 1.3 KMS session harness
// -----------------------------------------------------------------------------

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

struct MemRxToken(Vec<u8>);

impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for MemTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for MemEthDevice {
    type RxToken<'a> = MemRxToken;
    type TxToken<'a> = MemTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx
            .pop_front()
            .map(|frame| (MemRxToken(frame), MemTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

struct ClientLoopbackTransport {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl ClientLoopbackTransport {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl P0NetTransport for ClientLoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        self.tx.push_back(frame.to_vec());
        Ok(true)
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
        Ok(self.rx.pop_front())
    }
}

struct InMemoryKmsTlsPair {
    client: P0NetEndpoint<ClientLoopbackTransport>,
    tls_cfg: P0TlsConfig,
    srv_device: MemEthDevice,
    srv_iface: Interface,
    srv_sockets: SocketSet<'static>,
    srv_tcp: SocketHandle,
    srv_cfg: Arc<ServerConfig>,
    srv_tls: Option<UnbufferedServerConnection>,
    srv_exporter_slot: Arc<ExporterSecretSlot>,
    srv_in_tls: Vec<u8>,
    srv_out_tls: Vec<u8>,
    now_ns: u64,
}

impl InMemoryKmsTlsPair {
    fn new(seed_tag: u8) -> Self {
        let certs = make_certs(seed_tag);
        let mut client_seed = [0x51; 32];
        client_seed[0] ^= seed_tag;
        let mut server_seed = [0x92; 32];
        server_seed[0] ^= seed_tag;
        seed_global_bytes(&server_seed).unwrap();

        let srv_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
            kx_groups: p0_crypto_provider().kx_groups.clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let time_provider = Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID));
        let srv_exporter_slot = Arc::new(ExporterSecretSlot::new());
        let cert_key = CertifiedKey::new(
            vec![certs.leaf_cert.clone()],
            Arc::new(Ed25519SigningKey::from_bytes(certs.leaf_sk.to_bytes())),
        );
        let mut srv_cfg = ServerConfig::builder_with_details(srv_provider, time_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert_key)));
        srv_cfg.key_log = Arc::new(ExporterKeyLog::new(srv_exporter_slot.clone()));
        let srv_cfg = Arc::new(srv_cfg);

        let mut srv_device = MemEthDevice::new();
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(SERVER_MAC)));
        icfg.random_seed = 0x1234_5678_9abc_0000 ^ (seed_tag as u64);
        let mut srv_iface = Interface::new(icfg, &mut srv_device, Instant::from_micros(0));
        srv_iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(SmolIpv4Cidr::new(
                    Ipv4Address::from_octets(SERVER_IP),
                    24,
                )))
                .unwrap();
        });
        let mut srv_sockets = SocketSet::new(vec![]);
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        sock.listen(SERVER_PORT).unwrap();
        let srv_tcp = srv_sockets.add(sock);

        let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, client_seed)
            .unwrap()
            .with_min_unix_secs(MIN_UNIX_FLOOR);
        let client = P0NetEndpoint::new(net_cfg, ClientLoopbackTransport::new()).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs.ca_cert).unwrap();
        let tls_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![TLS13_AES_256_GCM_SHA384],
            kx_groups: p0_crypto_provider().kx_groups.clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let tls_cfg = P0TlsConfig::with_time_provider(
            roots,
            tls_provider,
            Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID)),
        )
        .unwrap();

        Self {
            client,
            tls_cfg,
            srv_device,
            srv_iface,
            srv_sockets,
            srv_tcp,
            srv_cfg,
            srv_tls: None,
            srv_exporter_slot,
            srv_in_tls: Vec::new(),
            srv_out_tls: Vec::new(),
            now_ns: 1_000_000_000,
        }
    }

    /// Performs a fresh real `rustls` TLS 1.3 handshake over L2 loopback and
    /// returns `(client_session_id, server_tls_exporter)`.
    fn handshake_session(&mut self) -> (P0SessionId, [u8; TLS_EXPORTER_LEN]) {
        self.srv_exporter_slot.clear();
        self.srv_in_tls.clear();
        self.srv_out_tls.clear();
        {
            let sock = self.srv_sockets.get_mut::<TcpSocket>(self.srv_tcp);
            sock.abort();
            sock.listen(SERVER_PORT).unwrap();
        }
        self.srv_tls = Some(UnbufferedServerConnection::new(self.srv_cfg.clone()).unwrap());

        let sid = self
            .client
            .connect_tls(
                SERVER_NAME,
                SERVER_IP,
                SERVER_PORT,
                &self.tls_cfg,
                NOW_UNIX_VALID,
            )
            .unwrap();

        for _ in 0..400 {
            self.now_ns += 1_000_000;
            let _ = self.client.poll(self.now_ns, NOW_UNIX_VALID);
            while let Some(frame) = self.client.transport_mut().tx.pop_front() {
                self.srv_device.rx.push_back(frame);
            }

            self.poll_server();
            while let Some(frame) = self.srv_device.tx.pop_front() {
                self.client.transport_mut().rx.push_back(frame);
            }

            if self.client.is_handshake_complete(sid).unwrap_or(false)
                && self.srv_exporter_slot.read().is_some()
            {
                let (secret, len) = self.srv_exporter_slot.read().expect("server exporter");
                let mut server_exporter = [0u8; TLS_EXPORTER_LEN];
                derive_tls13_exporter(
                    Tls13HashSuite::Sha384,
                    &secret[..len],
                    KMS_TLS_EXPORTER_LABEL,
                    Some(KMS_TLS_EXPORTER_CONTEXT),
                    &mut server_exporter,
                )
                .unwrap();

                // Verify client's live rustls exporter matches server's byte-for-byte.
                let mut client_exporter = [0u8; TLS_EXPORTER_LEN];
                self.client
                    .export_keying_material(
                        sid,
                        KMS_TLS_EXPORTER_LABEL,
                        Some(KMS_TLS_EXPORTER_CONTEXT),
                        &mut client_exporter,
                    )
                    .unwrap();
                assert_eq!(client_exporter, server_exporter);
                return (sid, server_exporter);
            }
        }
        panic!("TLS 1.3 handshake did not complete");
    }

    fn poll_server(&mut self) {
        let instant = Instant::from_micros((self.now_ns / 1_000) as i64);
        let _ = self
            .srv_iface
            .poll(instant, &mut self.srv_device, &mut self.srv_sockets);

        let sock = self.srv_sockets.get_mut::<TcpSocket>(self.srv_tcp);
        if sock.can_recv() {
            let _ = sock.recv(|data| {
                self.srv_in_tls.extend_from_slice(data);
                (data.len(), ())
            });
        }

        if let Some(ref mut tls) = self.srv_tls {
            for _ in 0..16 {
                let state = tls.process_tls_records(&mut self.srv_in_tls);
                let discard = state.discard;
                let status = state.state.unwrap();
                let mut stop = false;
                match status {
                    ConnectionState::EncodeTlsData(mut enc) => {
                        let mut out = vec![0u8; 16 * 1024];
                        let n = enc.encode(&mut out).unwrap();
                        self.srv_out_tls.extend_from_slice(&out[..n]);
                    }
                    ConnectionState::TransmitTlsData(trans) => {
                        trans.done();
                    }
                    ConnectionState::ReadTraffic(mut rd) => {
                        while let Some(rec) = rd.next_record() {
                            let _ = rec.unwrap();
                        }
                    }
                    ConnectionState::BlockedHandshake
                    | ConnectionState::WriteTraffic(_)
                    | ConnectionState::PeerClosed
                    | ConnectionState::Closed => {
                        stop = true;
                    }
                    _ => {}
                }
                if discard > 0 {
                    self.srv_in_tls.drain(..discard);
                }
                if stop {
                    break;
                }
            }
        }

        let sock = self.srv_sockets.get_mut::<TcpSocket>(self.srv_tcp);
        if !self.srv_out_tls.is_empty() && sock.can_send() {
            let n = sock.send_slice(&self.srv_out_tls).unwrap();
            self.srv_out_tls.drain(..n);
        }
        let _ = self
            .srv_iface
            .poll(instant, &mut self.srv_device, &mut self.srv_sockets);
    }
}

struct KmsTestFixture {
    tls: InMemoryKmsTlsPair,
    kms: MockKms,
    evidence_signer: TestEvidenceSigner,
    coord_signer: CoordinatorGrantSigner,
    p0_a: BootIdentity,
    p0_b: BootIdentity,
    rng: SplitMixRng,
}

impl KmsTestFixture {
    fn new(seed_tag: u8) -> Self {
        let mut rng = SplitMixRng::new(0xC003_0000_0000_0000 | (seed_tag as u64));
        let evidence_signer = TestEvidenceSigner::from_seed([0x21; 32]).unwrap();
        let coord_signer = CoordinatorGrantSigner::from_seed([0x41; 32]).unwrap();
        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: ALLOWED_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let verifier = TestEvidenceVerifier::new(*evidence_signer.public_key(), policy).unwrap();
        let mut kms = MockKms::new(verifier, *coord_signer.public_key()).unwrap();
        kms.seed_dek("tenant-a", "dek-a-v1", DEK_TENANT_A).unwrap();
        kms.seed_dek("tenant-b", "dek-b-v2", DEK_TENANT_B).unwrap();

        let p0_a = BootIdentity::generate(&mut rng).unwrap();
        let p0_b = BootIdentity::generate(&mut rng).unwrap();
        let tls = InMemoryKmsTlsPair::new(seed_tag);
        Self {
            tls,
            kms,
            evidence_signer,
            coord_signer,
            p0_a,
            p0_b,
            rng,
        }
    }

    fn sign_valid_evidence(&self, report_data: [u8; 64]) -> AttestationEvidence {
        self.evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                ALLOWED_DIGEST,
                MIN_TCB,
                false,
                false,
                report_data,
            )
            .unwrap()
    }

    fn sign_grant(
        &self,
        p0: &BootIdentity,
        tenants: Vec<String>,
        issued_at_ns: u64,
        expires_at_ns: u64,
    ) -> PlacementGrant {
        self.coord_signer
            .sign_grant(
                [0x77; GRANT_ID_LEN],
                tenants,
                vec!["agent-1".to_string()],
                *p0.hpke_recipient().public_key(),
                *p0.signing_key().public_key(),
                issued_at_ns,
                expires_at_ns,
            )
            .unwrap()
    }

    /// Helper to perform a full honest release for `p0` over `(sid, exporter)`.
    fn issue_and_release<'a>(
        &mut self,
        p0: &'a BootIdentity,
        sid: P0SessionId,
        exporter: &[u8; TLS_EXPORTER_LEN],
        tenants: Vec<String>,
    ) -> (partition0_io::KmsSession<'a>, Vec<HpkeDekEnvelope>) {
        let issued = self
            .kms
            .issue_nonce(&mut self.rng, NOW_NS, NONCE_TTL_NS)
            .unwrap();
        let mut session = KmsClient::new(p0)
            .start_session_from_endpoint(&self.tls.client, sid, issued.nonce)
            .unwrap();
        let ev = self.sign_valid_evidence(session.report_data().unwrap());
        let grant = self.sign_grant(p0, tenants.clone(), NOW_NS, NOW_NS + 60_000);
        let req = session
            .build_release_request(ev, tenants, Some(grant))
            .unwrap();
        let envelopes = self
            .kms
            .release_deks_hpke(&req, exporter, NOW_NS, &mut self.rng)
            .unwrap();
        (session, envelopes)
    }

    /// Crafts a raw request directly (bypassing honest `KmsSession` client-side
    /// guards) to test server-side `MockKms` enforcement against hostile peers.
    fn craft_raw_request(
        p0: &BootIdentity,
        evidence: AttestationEvidence,
        nonce: [u8; 32],
        exporter: &[u8; TLS_EXPORTER_LEN],
        tenants: Vec<String>,
        grant: Option<PlacementGrant>,
    ) -> ReleaseDeksRequest {
        let hpke_pubkey = *p0.hpke_recipient().public_key();
        let signing_pubkey = *p0.signing_key().public_key();
        let transcript = build_pop_transcript(
            AttestationProtocolTag::P0KmsV1,
            &nonce,
            exporter,
            &hpke_pubkey,
            &signing_pubkey,
            &tenants,
        );
        let pop_signature = p0.signing_key().sign(&transcript).unwrap();
        ReleaseDeksRequest {
            evidence,
            hpke_pubkey,
            signing_pubkey,
            nonce,
            requested_tenant_ids: tenants,
            pop_signature,
            placement_grant: grant,
        }
    }
}

#[test]
fn happy_path_tls_kms_release_and_io07_volume_crypto() {
    let mut fx = KmsTestFixture::new(1);
    let (sid, server_exporter) = fx.tls.handshake_session();
    let issued = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();

    let client = KmsClient::new(&fx.p0_a);
    let mut session = client
        .start_session_from_endpoint(&fx.tls.client, sid, issued.nonce)
        .unwrap();
    let req_abi = session.build_attestation_req().unwrap();
    assert_eq!(req_abi.protocol_tag, AttestationProtocolTag::P0KmsV1 as u32);
    assert_eq!(KMS_TLS_EXPORTER_LABEL, b"EXPORTER-skyuos-kms-v1");
    assert_eq!(KMS_TLS_EXPORTER_CONTEXT, b"skyuos/p0-kms/v1");

    let report_data = session.report_data().unwrap();
    let evidence = fx.sign_valid_evidence(report_data);
    let tenants = vec!["tenant-a".to_string(), "tenant-b".to_string()];
    let grant = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let release_req = session
        .build_release_request(evidence, tenants, Some(grant))
        .unwrap();
    assert!(session.has_pending_release());

    let envelopes = fx
        .kms
        .release_deks_hpke(&release_req, &server_exporter, NOW_NS, &mut fx.rng)
        .unwrap();
    assert_eq!(envelopes.len(), 2);

    let mut table = TenantDekTable::new();
    let installed = session.unwrap_into_table(&envelopes, &mut table).unwrap();
    assert_eq!(installed, 2);
    assert!(!session.has_pending_release());
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v1"));
    assert_eq!(table.key_id("tenant-b"), Some("dek-b-v2"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A
    );
    assert_eq!(
        table.get_tenant_dek("tenant-b").unwrap().as_bytes(),
        &DEK_TENANT_B
    );

    // Ensure Debug output never leaks key material or TLS exporter.
    let session_dbg = format!("{session:?}");
    let table_dbg = format!("{table:?}");
    let exp_hex: String = server_exporter[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(session_dbg.contains("[REDACTED]"));
    assert!(session_dbg.contains("tls_exporter: \"[REDACTED]\""));
    assert!(session_dbg.contains("nonce: \"[REDACTED]\""));
    assert!(!session_dbg.contains(&exp_hex));
    let exp_dec = server_exporter[..6]
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(!session_dbg.contains(&exp_dec));
    assert!(!table_dbg.contains("a1a1"));
    assert!(!table_dbg.contains("161, 161"));

    table.bind_volume(101, "tenant-a").unwrap();
    table.bind_volume(202, "tenant-b").unwrap();

    // IO07 VolumeCrypto encrypts and decrypts 4 KiB blocks under KMS-released DEKs.
    let mut codec = VolumeCrypto::new(table);
    let original = [0x5Au8; XTS_DATA_UNIT_SIZE * 2];
    let mut buf_a = original;
    let mut buf_b = original;

    codec.encrypt_blocks(101, 0, &mut buf_a).unwrap();
    codec.encrypt_blocks(202, 0, &mut buf_b).unwrap();
    assert_ne!(buf_a, original);
    assert_ne!(buf_b, original);
    assert_ne!(buf_a, buf_b);

    // Decrypt under matching volume succeeds byte-for-byte.
    let mut dec_a = buf_a;
    codec.decrypt_blocks(101, 0, &mut dec_a).unwrap();
    assert_eq!(dec_a, original);

    let mut dec_b = buf_b;
    codec.decrypt_blocks(202, 0, &mut dec_b).unwrap();
    assert_eq!(dec_b, original);

    // Decrypting tenant A's ciphertext with tenant B's key does not yield plaintext.
    let mut wrong_dec = buf_a;
    codec.decrypt_blocks(202, 0, &mut wrong_dec).unwrap();
    assert_ne!(wrong_dec, original);

    // Removing tenant A's DEK fails only tenant A while tenant B stays usable.
    assert!(codec.key_table_mut().remove_tenant_dek("tenant-a"));
    assert_eq!(
        codec.decrypt_blocks(101, 0, &mut dec_a).unwrap_err(),
        VolumeCryptoError::KeyUnavailable { volume_id: 101 }
    );
    let mut dec_b2 = buf_b;
    codec.decrypt_blocks(202, 0, &mut dec_b2).unwrap();
    assert_eq!(dec_b2, original);

    // halt_and_zeroize wipes all keys and latches halted across VolumeCrypto + table.
    codec.halt_and_zeroize();
    assert!(codec.is_halted());
    assert!(codec.key_table().is_halted());
    assert!(!codec.key_table().has_live_keys());
    assert_eq!(
        codec.decrypt_blocks(202, 0, &mut dec_b2).unwrap_err(),
        VolumeCryptoError::CryptoHalted
    );
    assert_eq!(
        codec.key_table().get_volume_dek(202).unwrap_err(),
        VolumeCryptoError::CryptoHalted
    );
}

#[test]
fn acceptance_1_allowed_image_different_recipient_key_rejected() {
    let mut fx = KmsTestFixture::new(2);
    let (sid, server_exporter) = fx.tls.handshake_session();
    let tenants = vec!["tenant-a".to_string()];

    // Case 1a: Valid evidence for allowed image bound to p0_a, presented with p0_b's HPKE key.
    let issued_1 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut session_a = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, issued_1.nonce)
        .unwrap();
    let ev_a = fx.sign_valid_evidence(session_a.report_data().unwrap());
    let grant_a = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let mut req_swapped_hpke = session_a
        .build_release_request(ev_a.clone(), tenants.clone(), Some(grant_a.clone()))
        .unwrap();
    req_swapped_hpke.hpke_pubkey = *fx.p0_b.hpke_recipient().public_key();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_swapped_hpke, &server_exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::ReportDataMismatch)
    );

    // Case 1b: Valid evidence for allowed image bound to p0_a, presented with p0_b's signing key.
    let issued_2 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut session_a2 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, issued_2.nonce)
        .unwrap();
    let ev_a2 = fx.sign_valid_evidence(session_a2.report_data().unwrap());
    let grant_a2 = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let mut req_swapped_sign = session_a2
        .build_release_request(ev_a2, tenants.clone(), Some(grant_a2))
        .unwrap();
    req_swapped_sign.signing_pubkey = *fx.p0_b.signing_key().public_key();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_swapped_sign, &server_exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::ReportDataMismatch)
    );

    // Case 1c: Attacker builds full valid PoP under p0_b with p0_a's allowed-image evidence.
    let issued_3 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let ev_for_a = fx.sign_valid_evidence(
        KmsClient::new(&fx.p0_a)
            .start_session_from_endpoint(&fx.tls.client, sid, issued_3.nonce)
            .unwrap()
            .report_data()
            .unwrap(),
    );
    let grant_b = fx.sign_grant(&fx.p0_b, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let req_b_with_ev_a = KmsTestFixture::craft_raw_request(
        &fx.p0_b,
        ev_for_a,
        issued_3.nonce,
        &server_exporter,
        tenants,
        Some(grant_b),
    );
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_b_with_ev_a, &server_exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::ReportDataMismatch)
    );
}

#[test]
fn acceptance_2_replayed_nonce_and_wrong_tls_session_rejected() {
    let mut fx = KmsTestFixture::new(3);
    let tenants = vec!["tenant-a".to_string()];

    // Establish TLS session 1 and succeed once.
    let (sid_1, exporter_1) = fx.tls.handshake_session();
    let nonce_1 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut session_1 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid_1, nonce_1.nonce)
        .unwrap();
    let ev_1 = fx.sign_valid_evidence(session_1.report_data().unwrap());
    let grant = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let req_1 = session_1
        .build_release_request(ev_1, tenants.clone(), Some(grant.clone()))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_1, &exporter_1, NOW_NS, &mut fx.rng)
            .unwrap()
            .len(),
        1
    );

    // Replaying nonce_1 on the same TLS session is rejected.
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_1, &exporter_1, NOW_NS, &mut fx.rng),
        Err(KmsError::ReplayedNonce)
    );

    // Establish TLS session 2 with a distinct live exporter.
    let (sid_2, exporter_2) = fx.tls.handshake_session();
    assert_ne!(exporter_1, exporter_2);

    // Replaying nonce_1 on TLS session 2 is still rejected.
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_1, &exporter_2, NOW_NS, &mut fx.rng),
        Err(KmsError::ReplayedNonce)
    );

    // Fresh nonce, but report/PoP bound to session 1's exporter presented over session 2.
    let nonce_2 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut session_1_bound = KmsClient::new(&fx.p0_a).start_session(nonce_2.nonce, exporter_1);
    let ev_wrong_tls = fx.sign_valid_evidence(session_1_bound.report_data().unwrap());
    let req_wrong_tls = session_1_bound
        .build_release_request(ev_wrong_tls, tenants.clone(), Some(grant.clone()))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_wrong_tls, &exporter_2, NOW_NS, &mut fx.rng),
        Err(KmsError::ReportDataMismatch)
    );

    // Different TLS exporter label over the SAME live TLS 1.3 session is rejected.
    let nonce_lbl = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut wrong_label_exporter = [0u8; TLS_EXPORTER_LEN];
    fx.tls
        .client
        .export_keying_material(
            sid_2,
            b"EXPORTER-wrong-kms-label",
            Some(KMS_TLS_EXPORTER_CONTEXT),
            &mut wrong_label_exporter,
        )
        .unwrap();
    assert_ne!(wrong_label_exporter, exporter_2);
    let mut session_wrong_lbl =
        KmsClient::new(&fx.p0_a).start_session(nonce_lbl.nonce, wrong_label_exporter);
    let ev_wrong_lbl = fx.sign_valid_evidence(session_wrong_lbl.report_data().unwrap());
    let req_wrong_lbl = session_wrong_lbl
        .build_release_request(ev_wrong_lbl, tenants.clone(), Some(grant.clone()))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_wrong_lbl, &exporter_2, NOW_NS, &mut fx.rng),
        Err(KmsError::ReportDataMismatch)
    );

    // Cross-protocol P0CoordV1 evidence replayed to KMS is rejected server-side.
    let nonce_3 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let coord_rd = fx
        .p0_a
        .report_data(
            AttestationProtocolTag::P0CoordV1,
            &nonce_3.nonce,
            &exporter_2,
        )
        .unwrap();
    let coord_ev = fx
        .evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0CoordV1,
            ALLOWED_DIGEST,
            MIN_TCB,
            false,
            false,
            coord_rd,
        )
        .unwrap();
    let req_coord_replay = KmsTestFixture::craft_raw_request(
        &fx.p0_a,
        coord_ev,
        nonce_3.nonce,
        &exporter_2,
        tenants.clone(),
        Some(grant.clone()),
    );
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_coord_replay, &exporter_2, NOW_NS, &mut fx.rng),
        Err(KmsError::EvidenceRejected(
            VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0KmsV1,
                actual: AttestationProtocolTag::P0CoordV1,
            }
        ))
    );

    // Expired nonce rejected.
    let nonce_4 = fx.kms.issue_nonce(&mut fx.rng, NOW_NS, 100).unwrap();
    let mut session_exp = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid_2, nonce_4.nonce)
        .unwrap();
    let ev_exp = fx.sign_valid_evidence(session_exp.report_data().unwrap());
    let req_exp = session_exp
        .build_release_request(ev_exp, tenants, Some(grant))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_exp, &exporter_2, NOW_NS + 100, &mut fx.rng),
        Err(KmsError::ExpiredNonce {
            expires_at_ns: NOW_NS + 100,
            now_ns: NOW_NS + 100,
        })
    );
}

#[test]
fn acceptance_3_valid_p0_without_placement_grant_receives_nothing() {
    let mut fx = KmsTestFixture::new(4);
    let (sid, exporter) = fx.tls.handshake_session();
    let both_tenants = vec!["tenant-a".to_string(), "tenant-b".to_string()];

    // Case 3a: No placement grant at all.
    let n1 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s1 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n1.nonce)
        .unwrap();
    let ev1 = fx.sign_valid_evidence(s1.report_data().unwrap());
    let req_no_grant = s1
        .build_release_request(ev1, both_tenants.clone(), None)
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_no_grant, &exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::MissingPlacementGrant)
    );

    // Case 3b: Grant authorizes tenant-a only; requesting [tenant-a, tenant-b] releases nothing.
    let n2 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s2 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n2.nonce)
        .unwrap();
    let ev2 = fx.sign_valid_evidence(s2.report_data().unwrap());
    let partial_grant = fx.sign_grant(
        &fx.p0_a,
        vec!["tenant-a".to_string()],
        NOW_NS,
        NOW_NS + 60_000,
    );
    let req_partial = s2
        .build_release_request(ev2, both_tenants.clone(), Some(partial_grant))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_partial, &exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::TenantNotAuthorized)
    );

    // Case 3c: Valid grant targeting p0_b presented by p0_a.
    let n3 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s3 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n3.nonce)
        .unwrap();
    let ev3 = fx.sign_valid_evidence(s3.report_data().unwrap());
    let other_p0_grant = fx.sign_grant(&fx.p0_b, both_tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let req_other_grant = s3
        .build_release_request(ev3, both_tenants.clone(), Some(other_p0_grant))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_other_grant, &exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::PlacementGrantKeyMismatch)
    );

    // Case 3d: Expired grant rejected.
    let n4 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s4 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n4.nonce)
        .unwrap();
    let ev4 = fx.sign_valid_evidence(s4.report_data().unwrap());
    let expired_grant = fx.sign_grant(&fx.p0_a, both_tenants.clone(), NOW_NS - 500, NOW_NS);
    let req_expired_grant = s4
        .build_release_request(ev4, both_tenants, Some(expired_grant))
        .unwrap();
    assert_eq!(
        fx.kms
            .release_deks_hpke(&req_expired_grant, &exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::ExpiredPlacementGrant {
            expires_at_ns: NOW_NS,
            now_ns: NOW_NS,
        })
    );

    // Sanity: tampered PoP signature also fails even with valid grant.
    let n5 = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s5 = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n5.nonce)
        .unwrap();
    let ev5 = fx.sign_valid_evidence(s5.report_data().unwrap());
    let tenants = vec!["tenant-a".to_string()];
    let valid_grant = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let mut bad_pop = s5
        .build_release_request(ev5, tenants, Some(valid_grant))
        .unwrap();
    bad_pop.pop_signature[0] ^= 0x01;
    assert_eq!(
        fx.kms
            .release_deks_hpke(&bad_pop, &exporter, NOW_NS, &mut fx.rng),
        Err(KmsError::ProofOfPossessionFailed)
    );
}

#[test]
fn dek_lifecycle_strict_binding_single_use_and_mutant_killers() {
    let mut fx = KmsTestFixture::new(5);
    let (sid, exporter) = fx.tls.handshake_session();
    let p0_a_owned = BootIdentity::generate(&mut fx.rng).unwrap();
    let p0_b_owned = BootIdentity::generate(&mut fx.rng).unwrap();
    let p0_a = &p0_a_owned;
    let p0_b = &p0_b_owned;

    // 1. Direct tenant_id AAD check (kills mutant dropping tenant_id from HPKE AAD).
    assert_ne!(
        build_hpke_dek_aad("tenant-a", "dek-a-v1"),
        build_hpke_dek_aad("tenant-b", "dek-a-v1")
    );
    let sealed_a = seal_dek_hpke_for_recipient(
        &mut fx.rng,
        p0_a.hpke_recipient().public_key(),
        "tenant-a",
        "dek-a-v1",
        &DEK_TENANT_A,
    )
    .unwrap();
    let mut swapped_tenant_env = sealed_a.clone();
    swapped_tenant_env.tenant_id = "tenant-b".to_string();
    assert!(matches!(
        unwrap_dek_hpke_with_handle(p0_a.hpke_recipient(), &swapped_tenant_env),
        Err(KmsError::Hpke(_))
    ));

    // Also test through unwrap_into_table with a pending release matching the
    // swapped tenant name so UnexpectedTenant does NOT mask the AAD check.
    let mut table = TenantDekTable::new();
    let n_aad = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s_aad = KmsClient::new(p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n_aad.nonce)
        .unwrap();
    let ev_aad = fx.sign_valid_evidence(s_aad.report_data().unwrap());
    let g_aad = fx.sign_grant(p0_a, vec!["tenant-b".to_string()], NOW_NS, NOW_NS + 60_000);
    let _ = s_aad
        .build_release_request(ev_aad, vec!["tenant-b".to_string()], Some(g_aad))
        .unwrap();
    assert!(matches!(
        s_aad.unwrap_into_table(&[swapped_tenant_env], &mut table),
        Err(KmsClientError::Kms(KmsError::Hpke(_)))
    ));
    assert!(!table.has_live_keys());
    // Pending release was consumed on the failed unwrap.
    assert_eq!(
        s_aad.unwrap_into_table(&[], &mut table),
        Err(KmsClientError::NoPendingRelease)
    );

    // 2. build_release_request rejects empty/duplicate tenants & mismatched report_data
    //    WITHOUT spending the KMS nonce.
    let n_local = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s_local = KmsClient::new(p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n_local.nonce)
        .unwrap();
    let ev_local = fx.sign_valid_evidence(s_local.report_data().unwrap());
    let ev_bad_rd = fx.sign_valid_evidence([0xEE; 64]);
    let g_ab = fx.sign_grant(
        p0_a,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
        NOW_NS,
        NOW_NS + 60_000,
    );
    assert_eq!(
        s_local.unwrap_into_table(&[], &mut table),
        Err(KmsClientError::NoPendingRelease)
    );
    assert_eq!(
        s_local.build_release_request(ev_local.clone(), vec![], Some(g_ab.clone())),
        Err(KmsClientError::EmptyTenantRequest)
    );
    assert_eq!(
        s_local.build_release_request(
            ev_local.clone(),
            vec!["tenant-a".to_string(), "tenant-a".to_string()],
            Some(g_ab.clone()),
        ),
        Err(KmsClientError::DuplicateTenant)
    );
    assert_eq!(
        s_local.build_release_request(ev_bad_rd, vec!["tenant-a".to_string()], Some(g_ab.clone()),),
        Err(KmsClientError::ReportDataMismatch)
    );
    // Now the valid request on the SAME nonce succeeds and records pending release.
    let req_local = s_local
        .build_release_request(
            ev_local.clone(),
            vec!["tenant-a".to_string(), "tenant-b".to_string()],
            Some(g_ab.clone()),
        )
        .unwrap();
    // Second build_release_request rejected while one is pending.
    assert_eq!(
        s_local.build_release_request(ev_local, vec!["tenant-a".to_string()], Some(g_ab)),
        Err(KmsClientError::ReleaseAlreadyPending)
    );
    let envelopes = fx
        .kms
        .release_deks_hpke(&req_local, &exporter, NOW_NS, &mut fx.rng)
        .unwrap();
    assert_eq!(envelopes.len(), 2);

    // 3. Missing envelope count check (1 instead of 2) -> EnvelopeCountMismatch.
    assert_eq!(
        s_local.unwrap_into_table(&envelopes[..1], &mut table),
        Err(KmsClientError::EnvelopeCountMismatch {
            expected: 2,
            actual: 1,
        })
    );
    assert!(!table.has_live_keys());

    // 4. Extra envelope count check (3 instead of 2) -> EnvelopeCountMismatch.
    let (mut s_extra, envs_extra) = fx.issue_and_release(
        p0_a,
        sid,
        &exporter,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
    );
    let three = vec![
        envs_extra[0].clone(),
        envs_extra[1].clone(),
        envs_extra[0].clone(),
    ];
    assert_eq!(
        s_extra.unwrap_into_table(&three, &mut table),
        Err(KmsClientError::EnvelopeCountMismatch {
            expected: 2,
            actual: 3,
        })
    );
    assert!(!table.has_live_keys());

    // 5. Duplicate tenant envelope check ([env_a, env_a]) -> DuplicateTenant.
    let (mut s_dup, envs_dup) = fx.issue_and_release(
        p0_a,
        sid,
        &exporter,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
    );
    let dup = vec![envs_dup[0].clone(), envs_dup[0].clone()];
    assert_eq!(
        s_dup.unwrap_into_table(&dup, &mut table),
        Err(KmsClientError::DuplicateTenant)
    );
    assert!(!table.has_live_keys());

    // 6. Install initial dek-a-v1 + dek-b-v2, verify idempotency and single-use.
    let (mut s_init, envs_init) = fx.issue_and_release(
        p0_a,
        sid,
        &exporter,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
    );
    let v1_env_for_a = envs_init[0].clone();
    assert_eq!(s_init.unwrap_into_table(&envs_init, &mut table), Ok(2));
    assert_eq!(
        s_init.unwrap_into_table(&envs_init, &mut table),
        Err(KmsClientError::NoPendingRelease)
    );

    // Reinstall identical (key_id, bytes) is idempotent.
    let (mut s_idem, envs_idem) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(s_idem.unwrap_into_table(&envs_idem, &mut table), Ok(1));

    // Same key_id with different bytes -> DekKeyConflict (original bytes preserved).
    fx.kms
        .seed_dek("tenant-a", "dek-a-v1", DEK_TENANT_A_V2)
        .unwrap();
    let (mut s_conflict, envs_conflict) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(
        s_conflict.unwrap_into_table(&envs_conflict, &mut table),
        Err(KmsClientError::DekKeyConflict)
    );
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A
    );

    // Different key_id (dek-a-v2) via unwrap_into_table -> DekRotationRequired.
    fx.kms
        .seed_dek("tenant-a", "dek-a-v2", DEK_TENANT_A_V2)
        .unwrap();
    let (mut s_no_rot, envs_v2) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(
        s_no_rot.unwrap_into_table(&envs_v2, &mut table),
        Err(KmsClientError::DekRotationRequired)
    );
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v1"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A
    );

    // Explicit rotation succeeds and retires dek-a-v1 (not a no-op!).
    let (mut s_rot, envs_rot) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(s_rot.rotate_into_table(&envs_rot, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A_V2
    );

    // Replaying dek-a-v1 envelope via a new KmsSession fails with DekRollbackRejected.
    let n_rb = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s_rb = KmsClient::new(p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, n_rb.nonce)
        .unwrap();
    let ev_rb = fx.sign_valid_evidence(s_rb.report_data().unwrap());
    let g_rb = fx.sign_grant(p0_a, vec!["tenant-a".to_string()], NOW_NS, NOW_NS + 60_000);
    let _ = s_rb
        .build_release_request(ev_rb, vec!["tenant-a".to_string()], Some(g_rb))
        .unwrap();
    assert_eq!(
        s_rb.rotate_into_table(std::slice::from_ref(&v1_env_for_a), &mut table),
        Err(KmsClientError::DekRollbackRejected)
    );
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A_V2
    );

    // Removing dek-a-v2 retires it; reinstalling dek-a-v2 is rejected, fresh v3 succeeds.
    assert!(table.remove_tenant_dek("tenant-a"));
    let (mut s_resurrect, envs_resurrect) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(
        s_resurrect.unwrap_into_table(&envs_resurrect, &mut table),
        Err(KmsClientError::DekRollbackRejected)
    );
    fx.kms
        .seed_dek("tenant-a", "dek-a-v3", DEK_TENANT_A_V3)
        .unwrap();
    let (mut s_v3, envs_v3) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(s_v3.unwrap_into_table(&envs_v3, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v3"));
    assert!(s_v3.is_nonce_used());

    // Reusing the same KmsSession nonce after pending_release is consumed fails.
    let ev_reuse = fx.sign_valid_evidence(s_v3.report_data().unwrap());
    let g_reuse = fx.sign_grant(p0_a, vec!["tenant-a".to_string()], NOW_NS, NOW_NS + 60_000);
    assert_eq!(
        s_v3.build_release_request(ev_reuse, vec!["tenant-a".to_string()], Some(g_reuse)),
        Err(KmsClientError::NonceAlreadyUsed)
    );

    // Cache eviction (evict_tenant_dek) does NOT retire key_id: same current v3 can return.
    assert!(table.evict_tenant_dek("tenant-a"));
    assert_eq!(table.key_id("tenant-a"), None);
    let (mut s_reinstall_v3, envs_reinstall_v3) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(
        s_reinstall_v3.unwrap_into_table(&envs_reinstall_v3, &mut table),
        Ok(1)
    );
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v3"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A_V3
    );

    // UnexpectedTenant: pending release expects tenant-a, receives envelope for tenant-b.
    let (mut s_unexp, _) = fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    let (_, env_only_b) = fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-b".to_string()]);
    assert_eq!(
        s_unexp.unwrap_into_table(&env_only_b, &mut table),
        Err(KmsClientError::UnexpectedTenant)
    );

    // Multi-tenant batch atomicity: tenant-a is valid and absent, while tenant-b
    // fails pre-commit validation (DekKeyConflict and DekRotationRequired).
    // Assert tenant-a is NOT committed in either case.
    assert!(table.evict_tenant_dek("tenant-a"));
    assert_eq!(table.tenant_count(), 1);
    assert_eq!(table.key_id("tenant-b"), Some("dek-b-v2"));
    fx.kms
        .seed_dek("tenant-b", "dek-b-v2", [0xF1; DEK_LEN])
        .unwrap();
    let (mut s_atomic_conflict, envs_atomic_conflict) = fx.issue_and_release(
        p0_a,
        sid,
        &exporter,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
    );
    assert_eq!(
        s_atomic_conflict.unwrap_into_table(&envs_atomic_conflict, &mut table),
        Err(KmsClientError::DekKeyConflict)
    );
    assert_eq!(table.key_id("tenant-a"), None);
    assert_eq!(table.tenant_count(), 1);
    assert_eq!(
        table.get_tenant_dek("tenant-b").unwrap().as_bytes(),
        &DEK_TENANT_B
    );
    fx.kms
        .seed_dek("tenant-b", "dek-b-v3", [0xF2; DEK_LEN])
        .unwrap();
    let (mut s_atomic_rot, envs_atomic_rot) = fx.issue_and_release(
        p0_a,
        sid,
        &exporter,
        vec!["tenant-a".to_string(), "tenant-b".to_string()],
    );
    assert_eq!(
        s_atomic_rot.unwrap_into_table(&envs_atomic_rot, &mut table),
        Err(KmsClientError::DekRotationRequired)
    );
    assert_eq!(table.key_id("tenant-a"), None);
    assert_eq!(table.tenant_count(), 1);
    assert_eq!(table.key_id("tenant-b"), Some("dek-b-v2"));
    // Restore tenant-a and original tenant-b DEK for remaining assertions.
    fx.kms
        .seed_dek("tenant-b", "dek-b-v2", DEK_TENANT_B)
        .unwrap();
    let (mut s_restore_a, envs_restore_a) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert_eq!(
        s_restore_a.unwrap_into_table(&envs_restore_a, &mut table),
        Ok(1)
    );

    // 7. Strict bind_volume: idempotent same-tenant, rejects cross-tenant until unbound.
    table.bind_volume(55, "tenant-a").unwrap();
    table.bind_volume(55, "tenant-a").unwrap();
    assert_eq!(
        table.bind_volume(55, "tenant-b"),
        Err(KmsClientError::VolumeAlreadyBound { volume_id: 55 })
    );
    assert_eq!(
        table.get_volume_dek(55).unwrap().as_bytes(),
        &DEK_TENANT_A_V3
    );
    assert!(table.unbind_volume(55));
    table.bind_volume(55, "tenant-b").unwrap();
    assert_eq!(table.get_volume_dek(55).unwrap().as_bytes(), &DEK_TENANT_B);

    // 8. Wrong BootIdentity fails closed without modifying table.
    let n_wrong = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s_wrong = KmsClient::new(p0_b)
        .start_session_from_endpoint(&fx.tls.client, sid, n_wrong.nonce)
        .unwrap();
    let ev_wrong = fx.sign_valid_evidence(s_wrong.report_data().unwrap());
    let g_wrong = fx.sign_grant(p0_b, vec!["tenant-a".to_string()], NOW_NS, NOW_NS + 60_000);
    let _ = s_wrong
        .build_release_request(ev_wrong, vec!["tenant-a".to_string()], Some(g_wrong))
        .unwrap();
    assert!(matches!(
        s_wrong.unwrap_into_table(&envs_v3, &mut table),
        Err(KmsClientError::Kms(KmsError::Hpke(_)))
    ));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v3"));

    // 9. Tampered key_id / ciphertext rejected atomically.
    let mut bad_key_id = envs_v3.clone();
    bad_key_id[0].key_id = "dek-a-v999".to_string();
    let (mut s_bad_kid, _) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert!(matches!(
        s_bad_kid.unwrap_into_table(&bad_key_id, &mut table),
        Err(KmsClientError::Kms(KmsError::Hpke(_)))
    ));
    let mut bad_ct = envs_v3.clone();
    bad_ct[0].ciphertext[0] ^= 0x40;
    let (mut s_bad_ct, _) =
        fx.issue_and_release(p0_a, sid, &exporter, vec!["tenant-a".to_string()]);
    assert!(matches!(
        s_bad_ct.unwrap_into_table(&bad_ct, &mut table),
        Err(KmsClientError::Kms(KmsError::Hpke(_)))
    ));
}

#[cfg(feature = "dual-check-crypto")]
#[test]
fn dual_check_fault_halts_and_zeroizes_tenant_dek_table() {
    let mut fx = KmsTestFixture::new(6);
    let (sid, exporter) = fx.tls.handshake_session();
    let tenants = vec!["tenant-a".to_string()];
    let nonce = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut session = KmsClient::new(&fx.p0_a)
        .start_session_from_endpoint(&fx.tls.client, sid, nonce.nonce)
        .unwrap();
    let ev = fx.sign_valid_evidence(session.report_data().unwrap());
    let grant = fx.sign_grant(&fx.p0_a, tenants.clone(), NOW_NS, NOW_NS + 60_000);
    let req = session
        .build_release_request(ev, tenants, Some(grant))
        .unwrap();
    let envelopes = fx
        .kms
        .release_deks_hpke(&req, &exporter, NOW_NS, &mut fx.rng)
        .unwrap();

    let mut table = TenantDekTable::new();
    session.unwrap_into_table(&envelopes, &mut table).unwrap();
    table.bind_volume(77, "tenant-a").unwrap();

    let mut codec = VolumeCrypto::new(table);
    let mut block = [0x33u8; XTS_DATA_UNIT_SIZE];
    let err = codec
        .encrypt_blocks_with_fault_hook(77, 0, &mut block, |idx, blk| {
            if idx == 0 {
                blk[0] ^= 0xFF;
            }
        })
        .unwrap_err();
    assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
    assert!(block.iter().all(|&b| b == 0));
    assert!(codec.is_halted());
    assert!(codec.key_table().is_halted());
    assert!(!codec.key_table().has_live_keys());
    assert_eq!(
        codec.key_table().get_volume_dek(77).unwrap_err(),
        VolumeCryptoError::CryptoHalted
    );
}

#[test]
fn evicted_dek_record_lifecycle_and_retirement() {
    let mut fx = KmsTestFixture::new(7);
    let (sid, exporter) = fx.tls.handshake_session();
    let p0_owned = BootIdentity::generate(&mut fx.rng).unwrap();
    let p0 = &p0_owned;
    let tenant = vec!["tenant-a".to_string()];

    // Install v1 initially.
    let mut table = TenantDekTable::new();
    let (mut s_init, envs_v1) = fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(s_init.unwrap_into_table(&envs_v1, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v1"));

    // Case 1: evict -> re-release identical (v1, same bytes) succeeds.
    assert!(table.evict_tenant_dek("tenant-a"));
    assert!(!table.has_live_keys());
    assert_eq!(table.key_id("tenant-a"), None);
    let (mut s_repop, envs_v1_again) = fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(s_repop.unwrap_into_table(&envs_v1_again, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v1"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A
    );

    // Case 4: v1 -> evict -> same v1 with different bytes rejected (DekKeyConflict).
    assert!(table.evict_tenant_dek("tenant-a"));
    fx.kms
        .seed_dek("tenant-a", "dek-a-v1", DEK_TENANT_A_V2)
        .unwrap();
    let (mut s_conflict, envs_conflict) = fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(
        s_conflict.unwrap_into_table(&envs_conflict, &mut table),
        Err(KmsClientError::DekKeyConflict)
    );
    assert!(!table.has_live_keys());

    // Case 5: v1 -> evict -> plain unwrap_into_table with different key_id rejected (DekRotationRequired).
    fx.kms
        .seed_dek("tenant-a", "dek-a-v2", DEK_TENANT_A_V2)
        .unwrap();
    let (mut s_unrotated, envs_v2) = fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(
        s_unrotated.unwrap_into_table(&envs_v2, &mut table),
        Err(KmsClientError::DekRotationRequired)
    );
    assert!(!table.has_live_keys());

    // Case 3: v1 -> evict -> rotate_into_table(v2) -> rotate_into_table(v1) rejected (DekRollbackRejected).
    let (mut s_rot_v2, envs_rot_v2) = fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(s_rot_v2.rotate_into_table(&envs_rot_v2, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));
    assert_eq!(
        table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
        &DEK_TENANT_A_V2
    );
    let n_rb = fx
        .kms
        .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
        .unwrap();
    let mut s_rb = KmsClient::new(p0)
        .start_session_from_endpoint(&fx.tls.client, sid, n_rb.nonce)
        .unwrap();
    let ev_rb = fx.sign_valid_evidence(s_rb.report_data().unwrap());
    let g_rb = fx.sign_grant(p0, tenant.clone(), NOW_NS, NOW_NS + 60_000);
    let _ = s_rb
        .build_release_request(ev_rb, tenant.clone(), Some(g_rb))
        .unwrap();
    assert_eq!(
        s_rb.rotate_into_table(&envs_v1, &mut table),
        Err(KmsClientError::DekRollbackRejected)
    );
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v2"));

    // Case 2: evict v2 -> remove_tenant_dek returns true and retires v2, blocking later v2 reinstall.
    assert!(table.evict_tenant_dek("tenant-a"));
    assert!(table.remove_tenant_dek("tenant-a"));
    // Calling remove_tenant_dek again returns false (already retired/removed).
    assert!(!table.remove_tenant_dek("tenant-a"));
    let (mut s_after_destroy, envs_v2_replay) =
        fx.issue_and_release(p0, sid, &exporter, tenant.clone());
    assert_eq!(
        s_after_destroy.unwrap_into_table(&envs_v2_replay, &mut table),
        Err(KmsClientError::DekRollbackRejected)
    );
    assert!(!table.has_live_keys());
    // Brand-new key v3 still installs cleanly after v2 destruction.
    fx.kms
        .seed_dek("tenant-a", "dek-a-v3", DEK_TENANT_A_V3)
        .unwrap();
    let (mut s_v3, envs_v3) = fx.issue_and_release(p0, sid, &exporter, tenant);
    assert_eq!(s_v3.unwrap_into_table(&envs_v3, &mut table), Ok(1));
    assert_eq!(table.key_id("tenant-a"), Some("dek-a-v3"));

    // Confirm halt_and_zeroize clears evicted_records.
    assert!(table.evict_tenant_dek("tenant-a"));
    assert!(format!("{table:?}").contains("evicted_count: 1"));
    table.halt_and_zeroize();
    assert!(format!("{table:?}").contains("evicted_count: 0"));
}
