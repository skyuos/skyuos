//! Integration tests for `IO14-p0-net-tls`:
//! - Real X.509 v3 CA + leaf certificates (Ed25519 and ECDSA P-256) built in pure Rust.
//! - Real `rustls::server::UnbufferedServerConnection` over an in-memory L2 Ethernet loopback
//!   connected to `P0NetEndpoint` (`smoltcp` `Medium::Ethernet` + `UnbufferedClientConnection`).
//! - Full TLS 1.3 handshake + 64 KiB bidirectional encrypted round-trip across all 4 matrix
//!   combinations (AES-256-GCM-SHA384 / AES-128-GCM-SHA256 x X25519 / P-256 x Ed25519 / P-256).
//! - RFC 8446 §7.5 `export_keying_material` parity, label/context/session separation, and
//!   fail-closed pre-handshake rejection.
//! - Fail-closed negatives: untrusted CA, wrong hostname/SAN, expired cert, not-yet-valid cert,
//!   unset clock, corrupted TLS record/AEAD tag, peer TCP reset, premature close without
//!   `close_notify`, blackhole TCP/TLS timeouts with slot reclamation, session cap exhaustion,
//!   unseeded/zero RNG, `Debug` redaction, `P0KeyProvider` PKCS#8/SEC1 loading, healthy idle
//!   session survival, clean bidirectional shutdown, and `UpstreamNetDemux`.

use std::collections::VecDeque;
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use hkdf::Hkdf;
use p256::ecdsa::SigningKey as P256EcdsaSigningKey;
use partition0_io::{
    build_arp_reply_frame, build_arp_request_frame, p0_crypto_provider, seed_global_bytes,
    ArpPacket, DemuxDestination, DemuxDropReason, Ed25519SigningKey, EntropySource, EthernetHdr,
    ExporterKeyLog, ExporterSecretSlot, IdentityError, P0NetConfig, P0NetEndpoint, P0NetError,
    P0NetTransport, P0SecureRandom, P0SessionId, P0SessionState, P0TimeProvider, P0TlsConfig,
    P256SigningKey, PortRange, UpstreamNetDemux, ARP_FRAME_LEN, ARP_OP_REPLY, BROADCAST_MAC,
    ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4, KX_SECP256R1, KX_X25519, P0_KEY_PROVIDER,
    P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, TrustAnchor,
};
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{RootCertStore, ServerConfig, SupportedCipherSuite};
use sha2::{Digest, Sha256, Sha384};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [192, 0, 2, 1];
const SERVER_PORT: u16 = 443;

// Fixed UTC timestamp: 2026-06-15 00:00:00 UTC.
const NOW_UNIX_VALID: u64 = 1_781_481_600;
const CERT_NOT_BEFORE: (u16, u8, u8) = (2026, 1, 1);
const CERT_NOT_AFTER: (u16, u8, u8) = (2027, 1, 1);

const TEST_SEED_BASE: [u8; 32] = [
    0x41, 0x52, 0x63, 0x74, 0x85, 0x96, 0xa7, 0xb8, 0xc9, 0xda, 0xeb, 0xfc, 0x0d, 0x1e, 0x2f, 0x30,
    0x55, 0xaa, 0x33, 0xcc, 0x77, 0x11, 0x99, 0xee, 0x22, 0x44, 0x66, 0x88, 0xde, 0xad, 0xbe, 0xef,
];

fn make_seed(tag: u8) -> [u8; 32] {
    let mut s = TEST_SEED_BASE;
    s[0] ^= tag;
    s[31] ^= tag.wrapping_mul(37).wrapping_add(1);
    s
}

// ============================================================================
// Minimal pure-Rust DER + X.509 v3 certificate builder (zero rcgen / C deps)
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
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

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = raw[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_bit_string(unused_bits: u8, bits: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bits.len());
    body.push(unused_bits);
    body.extend_from_slice(bits);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utctime(year: u16, month: u8, day: u8) -> Vec<u8> {
    let yy = year % 100;
    let s = format!("{yy:02}{month:02}{day:02}000000Z");
    der_tlv(0x17, s.as_bytes())
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[attr])])
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid)];
    if critical {
        fields.push(der_tlv(0x01, &[0xff]));
    }
    fields.push(der_octet_string(value));
    der_seq(&fields)
}

#[derive(Clone)]
enum TestKey {
    Ed25519(Ed25519DalekSigningKey),
    P256(P256EcdsaSigningKey),
}

impl TestKey {
    fn ed25519(seed: [u8; 32]) -> Self {
        Self::Ed25519(Ed25519DalekSigningKey::from_bytes(&seed))
    }

    fn p256(scalar: [u8; 32]) -> Self {
        Self::P256(P256EcdsaSigningKey::from_slice(&scalar).expect("valid P-256 scalar"))
    }

    fn sig_alg_id(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(_) => der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]),
            Self::P256(_) => der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]),
        }
    }

    fn spki_der(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(sk) => {
                let k = Ed25519SigningKey::from_bytes(sk.to_bytes());
                k.spki_der().as_ref().to_vec()
            }
            Self::P256(sk) => {
                let k = P256SigningKey::from_secret_bytes(&sk.to_bytes().into()).unwrap();
                k.spki_der().as_ref().to_vec()
            }
        }
    }

    fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(sk) => sk.sign(msg).to_bytes().to_vec(),
            Self::P256(sk) => {
                use p256::ecdsa::signature::Signer as _;
                let sig: p256::ecdsa::Signature = sk.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
        }
    }

    fn to_rustls_signing_key(&self) -> Arc<dyn SigningKey> {
        match self {
            Self::Ed25519(sk) => Arc::new(Ed25519SigningKey::from_bytes(sk.to_bytes())),
            Self::P256(sk) => {
                Arc::new(P256SigningKey::from_secret_bytes(&sk.to_bytes().into()).unwrap())
            }
        }
    }

    fn pkcs8_der(&self) -> PrivateKeyDer<'static> {
        match self {
            Self::Ed25519(sk) => {
                let inner = der_octet_string(&sk.to_bytes());
                let der = der_seq(&[
                    der_integer_u64(0),
                    der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]),
                    der_octet_string(&inner),
                ]);
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
            }
            Self::P256(sk) => {
                let ec_priv = der_seq(&[der_integer_u64(1), der_octet_string(&sk.to_bytes())]);
                let der = der_seq(&[
                    der_integer_u64(0),
                    der_seq(&[
                        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
                    ]),
                    der_octet_string(&ec_priv),
                ]);
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
            }
        }
    }

    fn sec1_p256_der(&self) -> PrivateKeyDer<'static> {
        let Self::P256(sk) = self else {
            panic!("not a P-256 key");
        };
        let curve = der_tlv(
            0xa0,
            &der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        );
        let der = der_seq(&[der_integer_u64(1), der_octet_string(&sk.to_bytes()), curve]);
        PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))
    }
}

struct CertSpec<'a> {
    serial: u64,
    issuer_cn: &'a str,
    subject_cn: &'a str,
    not_before: (u16, u8, u8),
    not_after: (u16, u8, u8),
    subject_key: &'a TestKey,
    issuer_key: &'a TestKey,
    is_ca: bool,
    san_dns: &'a [&'a str],
}

fn build_x509_v3_cert(spec: CertSpec<'_>) -> CertificateDer<'static> {
    let mut exts = Vec::new();
    // BasicConstraints (2.5.29.19), critical
    let bc = if spec.is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_extension(&[0x55, 0x1d, 0x13], true, &bc));

    // KeyUsage (2.5.29.15), critical
    let ku = if spec.is_ca {
        der_bit_string(1, &[0x06]) // keyCertSign | cRLSign
    } else {
        der_bit_string(7, &[0x80]) // digitalSignature
    };
    exts.push(der_extension(&[0x55, 0x1d, 0x0f], true, &ku));

    if !spec.is_ca {
        // ExtendedKeyUsage: id-kp-serverAuth
        let eku = der_seq(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_extension(&[0x55, 0x1d, 0x25], false, &eku));

        // SubjectAltName (2.5.29.17)
        if !spec.san_dns.is_empty() {
            let names: Vec<Vec<u8>> = spec
                .san_dns
                .iter()
                .map(|dns| der_tlv(0x82, dns.as_bytes()))
                .collect();
            exts.push(der_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&names)));
        }
    }

    let tbs = der_seq(&[
        der_tlv(0xa0, &der_integer_u64(2)), // v3
        der_integer_u64(spec.serial),
        spec.issuer_key.sig_alg_id(),
        der_name_cn(spec.issuer_cn),
        der_seq(&[
            der_utctime(spec.not_before.0, spec.not_before.1, spec.not_before.2),
            der_utctime(spec.not_after.0, spec.not_after.1, spec.not_after.2),
        ]),
        der_name_cn(spec.subject_cn),
        spec.subject_key.spki_der(),
        der_tlv(0xa3, &der_seq(&exts)),
    ]);

    let sig = spec.issuer_key.sign_raw(&tbs);
    let cert_der = der_seq(&[tbs, spec.issuer_key.sig_alg_id(), der_bit_string(0, &sig)]);
    CertificateDer::from(cert_der)
}

fn root_store_with(cert: &CertificateDer<'static>) -> RootCertStore {
    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    store.add(cert.clone()).expect("valid CA cert");
    added += 1;
    assert_eq!(added, 1);
    store
}

fn verify_trust_anchor_parses(cert: &CertificateDer<'static>) -> TrustAnchor<'static> {
    webpki::anchor_from_trusted_cert(cert)
        .expect("valid trust anchor")
        .to_owned()
}

struct TestCertBundle {
    ca_cert: CertificateDer<'static>,
    leaf_cert: CertificateDer<'static>,
    leaf_key: TestKey,
}

fn make_cert_bundle(
    ca_key: TestKey,
    leaf_key: TestKey,
    ca_cn: &str,
    san_dns: &[&str],
    not_before: (u16, u8, u8),
    not_after: (u16, u8, u8),
) -> TestCertBundle {
    let ca_cert = build_x509_v3_cert(CertSpec {
        serial: 1,
        issuer_cn: ca_cn,
        subject_cn: ca_cn,
        not_before: (2025, 1, 1),
        not_after: (2030, 1, 1),
        subject_key: &ca_key,
        issuer_key: &ca_key,
        is_ca: true,
        san_dns: &[],
    });
    let _ = verify_trust_anchor_parses(&ca_cert);
    let leaf_cert = build_x509_v3_cert(CertSpec {
        serial: 2,
        issuer_cn: ca_cn,
        subject_cn: san_dns.first().copied().unwrap_or("leaf.invalid"),
        not_before,
        not_after,
        subject_key: &leaf_key,
        issuer_key: &ca_key,
        is_ca: false,
        san_dns,
    });
    TestCertBundle {
        ca_cert,
        leaf_cert,
        leaf_key,
    }
}

// ============================================================================
// Independent RFC 8446 §7.5 exporter computation (cross-check against endpoint)
// ============================================================================

fn independent_hkdf_expand_label(
    is_sha384: bool,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    let full_label_len = 6 + label.len();
    let mut info = Vec::new();
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    if is_sha384 {
        Hkdf::<Sha384>::from_prk(secret)
            .unwrap()
            .expand(&info, out)
            .unwrap();
    } else {
        Hkdf::<Sha256>::from_prk(secret)
            .unwrap()
            .expand(&info, out)
            .unwrap();
    }
}

fn independent_rfc8446_exporter(
    is_sha384: bool,
    exporter_master_secret: &[u8],
    label: &[u8],
    context: Option<&[u8]>,
    out_len: usize,
) -> Vec<u8> {
    let ctx = context.unwrap_or(&[]);
    let mut out = vec![0u8; out_len];
    if is_sha384 {
        let h_empty = Sha384::digest([]);
        let mut derived = [0u8; 48];
        independent_hkdf_expand_label(true, exporter_master_secret, label, &h_empty, &mut derived);
        let h_ctx = Sha384::digest(ctx);
        independent_hkdf_expand_label(true, &derived, b"exporter", &h_ctx, &mut out);
    } else {
        let h_empty = Sha256::digest([]);
        let mut derived = [0u8; 32];
        independent_hkdf_expand_label(false, exporter_master_secret, label, &h_empty, &mut derived);
        let h_ctx = Sha256::digest(ctx);
        independent_hkdf_expand_label(false, &derived, b"exporter", &h_ctx, &mut out);
    }
    out
}

// ============================================================================
// In-memory L2 Ethernet loopback + real UnbufferedServerConnection peer
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum WireFault {
    None,
    /// Drop all frames from client to server (blackhole).
    Blackhole,
    /// Flip one bit inside the first server-to-client TLS ApplicationData record
    /// whose length is >= `min_len`.
    CorruptServerAppData {
        min_len: usize,
        done: bool,
    },
}

struct LoopbackTransport {
    tx_to_server: VecDeque<Vec<u8>>,
    rx_from_server: VecDeque<Vec<u8>>,
}

impl LoopbackTransport {
    fn new() -> Self {
        Self {
            tx_to_server: VecDeque::new(),
            rx_from_server: VecDeque::new(),
        }
    }
}

impl P0NetTransport for LoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        self.tx_to_server.push_back(frame.to_vec());
        Ok(true)
    }

    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
        Ok(self.rx_from_server.pop_front())
    }
}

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

struct TlsTestServer {
    device: MemEthDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    server_cfg: Arc<ServerConfig>,
    conn: Option<UnbufferedServerConnection>,
    exporter_slot: Arc<ExporterSecretSlot>,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    rx_plaintext: Vec<u8>,
    tx_plaintext: VecDeque<u8>,
    handshake_complete: bool,
    peer_closed: bool,
    queue_close_notify: bool,
    sent_close_notify: bool,
    /// When set, server drops TLS processing so TCP establishes but TLS hangs.
    hang_tls: bool,
    /// When set, server sends TCP RST as soon as TCP establishes.
    rst_on_connect: bool,
    /// When set, server closes TCP without sending TLS close_notify after sending `tx_plaintext`.
    raw_tcp_close_without_notify: bool,
}

impl TlsTestServer {
    fn new(
        bundle: &TestCertBundle,
        suite: SupportedCipherSuite,
        kx_group: &'static dyn SupportedKxGroup,
        seed_tag: u8,
    ) -> Self {
        seed_global_bytes(&make_seed(seed_tag)).unwrap();
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            kx_groups: vec![kx_group],
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let time_provider = Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID));
        let exporter_slot = Arc::new(ExporterSecretSlot::new());

        let cert_key = CertifiedKey::new(
            vec![bundle.leaf_cert.clone()],
            bundle.leaf_key.to_rustls_signing_key(),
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
        icfg.random_seed = 0xfeed_face_cafe_babe;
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

        let conn = UnbufferedServerConnection::new(server_cfg.clone()).unwrap();

        Self {
            device,
            iface,
            sockets,
            tcp_handle,
            server_cfg,
            conn: Some(conn),
            exporter_slot,
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            rx_plaintext: Vec::new(),
            tx_plaintext: VecDeque::new(),
            handshake_complete: false,
            peer_closed: false,
            queue_close_notify: false,
            sent_close_notify: false,
            hang_tls: false,
            rst_on_connect: false,
            raw_tcp_close_without_notify: false,
        }
    }

    fn export_keying_material(
        &self,
        is_sha384: bool,
        label: &[u8],
        context: Option<&[u8]>,
        out_len: usize,
    ) -> Vec<u8> {
        let (secret, len) = self
            .exporter_slot
            .read()
            .expect("server EXPORTER_SECRET captured");
        independent_rfc8446_exporter(is_sha384, &secret[..len], label, context, out_len)
    }

    fn reset_connection(&mut self) {
        self.exporter_slot.clear();
        self.incoming_tls.clear();
        self.outgoing_tls.clear();
        self.rx_plaintext.clear();
        self.tx_plaintext.clear();
        self.handshake_complete = false;
        self.peer_closed = false;
        self.queue_close_notify = false;
        self.sent_close_notify = false;
        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        sock.abort();
        sock.listen(SERVER_PORT).unwrap();
        self.conn = Some(UnbufferedServerConnection::new(self.server_cfg.clone()).unwrap());
    }

    fn poll(&mut self, now_ns: u64) {
        let instant = Instant::from_micros((now_ns / 1_000) as i64);
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);

        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        if self.rst_on_connect && sock.state() == tcp::State::Established {
            sock.abort();
            let _ = self
                .iface
                .poll(instant, &mut self.device, &mut self.sockets);
            return;
        }
        if self.hang_tls {
            return;
        }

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

        if let Some(conn) = self.conn.as_mut() {
            for _ in 0..64 {
                let status = conn.process_tls_records(&mut self.incoming_tls[..]);
                let mut discard = status.discard;
                let mut keep_going = false;

                match status.state {
                    Ok(ConnectionState::ReadTraffic(mut rt)) => {
                        while let Some(Ok(rec)) = rt.next_record() {
                            discard += rec.discard;
                            self.rx_plaintext.extend_from_slice(rec.payload);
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
                            Err(EncodeError::InsufficientSize(_)) => keep_going = false,
                            Err(_) => keep_going = false,
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(mut tx)) => {
                        if tx.may_encrypt_app_data().is_some() {
                            self.handshake_complete = true;
                        }
                        tx.done();
                        keep_going = true;
                    }
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        self.handshake_complete = true;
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
                            && self.queue_close_notify
                            && !self.sent_close_notify
                        {
                            let mut scratch = vec![0u8; 128];
                            if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                                self.outgoing_tls.extend_from_slice(&scratch[..n]);
                                self.sent_close_notify = true;
                            }
                        }
                    }
                    Ok(ConnectionState::PeerClosed) => {
                        self.peer_closed = true;
                    }
                    Ok(ConnectionState::Closed) => {
                        self.peer_closed = true;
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

        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if (self.sent_close_notify
            || (self.raw_tcp_close_without_notify && self.handshake_complete))
            && self.outgoing_tls.is_empty()
            && self.tx_plaintext.is_empty()
        {
            sock.close();
        }
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);
    }
}

fn pump(
    ep: &mut P0NetEndpoint<LoopbackTransport>,
    srv: &mut TlsTestServer,
    now_ns: &mut u64,
    unix_secs: u64,
    rounds: usize,
    fault: &mut WireFault,
) {
    for _ in 0..rounds {
        *now_ns += 5_000_000; // 5 ms
        ep.poll(*now_ns, unix_secs).unwrap();

        while let Some(frame) = ep.transport_mut().tx_to_server.pop_front() {
            if !matches!(fault, WireFault::Blackhole) {
                srv.device.rx.push_back(frame);
            }
        }

        srv.poll(*now_ns);

        while let Some(mut frame) = srv.device.tx.pop_front() {
            if let WireFault::CorruptServerAppData { min_len, done } = fault {
                if !*done && frame.len() > ETH_HDR_LEN + 40 + *min_len {
                    // Locate TCP payload inside Ethernet + IPv4 + TCP headers.
                    if u16::from_be_bytes([frame[12], frame[13]]) == ETH_TYPE_IPV4 {
                        let ip = &frame[ETH_HDR_LEN..];
                        let ihl = ((ip[0] & 0x0f) as usize) * 4;
                        if ip.len() > ihl + 20 && ip[9] == 6 {
                            let tcp_hdr_len = ((ip[ihl + 12] >> 4) as usize) * 4;
                            let payload_off = ETH_HDR_LEN + ihl + tcp_hdr_len;
                            if frame.len() > payload_off + 10
                                && frame[payload_off] == 0x17 // TLS ApplicationData
                                && frame[payload_off + 1] == 0x03
                                && frame[payload_off + 2] == 0x03
                            {
                                let flip_at = frame.len() - 1;
                                frame[flip_at] ^= 0x01;
                                // Recompute TCP checksum so the tampered TLS record reaches rustls.
                                let ip_mut = &mut frame[ETH_HDR_LEN..];
                                let total_len = u16::from_be_bytes([ip_mut[2], ip_mut[3]]) as usize;
                                ip_mut[ihl + 16] = 0;
                                ip_mut[ihl + 17] = 0;
                                let csum = partition0_io::tcp_checksum_ipv4(
                                    &ip_mut[..ihl],
                                    &ip_mut[ihl..total_len],
                                )
                                .expect("valid IPv4/TCP headers");
                                ip_mut[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
                                *done = true;
                            }
                        }
                    }
                }
            }
            if !matches!(fault, WireFault::Blackhole) {
                ep.transport_mut().rx_from_server.push_back(frame);
            }
        }
    }
}

fn new_endpoint(
    seed_tag: u8,
    cfg_override: Option<P0NetConfig>,
) -> P0NetEndpoint<LoopbackTransport> {
    let cfg = cfg_override.unwrap_or_else(|| {
        P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(seed_tag)).unwrap()
    });
    P0NetEndpoint::new(cfg, LoopbackTransport::new()).unwrap()
}

fn client_tls_cfg(
    ca: &CertificateDer<'static>,
    suite: SupportedCipherSuite,
    kx_group: &'static dyn SupportedKxGroup,
) -> P0TlsConfig {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![suite],
        kx_groups: vec![kx_group],
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &P0_SECURE_RANDOM,
        key_provider: P0_KEY_PROVIDER,
    });
    P0TlsConfig::new(root_store_with(ca), provider).unwrap()
}

fn write_all_plaintext(
    ep: &mut P0NetEndpoint<LoopbackTransport>,
    srv: &mut TlsTestServer,
    sid: P0SessionId,
    data: &[u8],
    now_ns: &mut u64,
    unix_secs: u64,
) {
    let mut off = 0;
    let mut fault = WireFault::None;
    while off < data.len() {
        match ep.write_plaintext(sid, &data[off..]) {
            Ok(n) => off += n,
            Err(P0NetError::WouldBlock) => {}
            Err(e) => panic!("write_plaintext failed unexpectedly: {e:?}"),
        }
        pump(ep, srv, now_ns, unix_secs, 4, &mut fault);
    }
}

fn run_matrix_roundtrip(
    suite: SupportedCipherSuite,
    is_sha384: bool,
    kx_group: &'static dyn SupportedKxGroup,
    use_p256_cert: bool,
    seed_tag: u8,
) {
    let ca_key = if use_p256_cert {
        TestKey::p256(make_seed(seed_tag.wrapping_add(1)))
    } else {
        TestKey::ed25519(make_seed(seed_tag.wrapping_add(1)))
    };
    let leaf_key = if use_p256_cert {
        TestKey::p256(make_seed(seed_tag.wrapping_add(2)))
    } else {
        TestKey::ed25519(make_seed(seed_tag.wrapping_add(2)))
    };
    let bundle = make_cert_bundle(
        ca_key,
        leaf_key,
        "SkyuOS Test CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );

    let mut srv = TlsTestServer::new(&bundle, suite, kx_group, seed_tag);
    let mut ep = new_endpoint(seed_tag, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, suite, kx_group);

    let sid = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();

    // Exporter MUST fail closed before handshake completes.
    let mut early_ekm = [0u8; 32];
    assert_eq!(
        ep.export_keying_material(sid, b"EXPORTER-skyuos-kms", Some(b"ctx"), &mut early_ekm),
        Err(P0NetError::HandshakeNotComplete)
    );
    assert!(!ep.is_handshake_complete(sid).unwrap());

    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );

    assert!(ep.is_handshake_complete(sid).unwrap());
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);

    // Export keying material must match independent RFC 8446 §7.5 computation on server.
    for ctx in [None, Some(&b""[..]), Some(&b"skyuos/p0-kms/v1/nonce"[..])] {
        let mut client_ekm = [0u8; 32];
        ep.export_keying_material(sid, b"EXPORTER-skyuos-kms", ctx, &mut client_ekm)
            .unwrap();
        let server_ekm = srv.export_keying_material(is_sha384, b"EXPORTER-skyuos-kms", ctx, 32);
        assert_eq!(client_ekm.as_slice(), server_ekm.as_slice());
    }

    // Different label must produce different keying material.
    let mut ekm_a = [0u8; 32];
    let mut ekm_b = [0u8; 32];
    ep.export_keying_material(sid, b"EXPORTER-label-a", Some(b"n1"), &mut ekm_a)
        .unwrap();
    ep.export_keying_material(sid, b"EXPORTER-label-b", Some(b"n1"), &mut ekm_b)
        .unwrap();
    assert_ne!(ekm_a, ekm_b);

    // 64 KiB bidirectional encrypted payload round-trip.
    let client_payload: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
        .collect();
    let server_payload: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(19) ^ (i >> 5)) & 0xff) as u8)
        .collect();

    srv.tx_plaintext.extend(&server_payload);
    write_all_plaintext(
        &mut ep,
        &mut srv,
        sid,
        &client_payload,
        &mut now_ns,
        NOW_UNIX_VALID,
    );

    let mut received = Vec::with_capacity(server_payload.len());
    let mut buf = [0u8; 4096];
    for _ in 0..200 {
        pump(
            &mut ep,
            &mut srv,
            &mut now_ns,
            NOW_UNIX_VALID,
            3,
            &mut fault,
        );
        loop {
            match ep.read_plaintext(sid, &mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(P0NetError::WouldBlock) => break,
                Err(e) => panic!("read_plaintext failed: {e:?}"),
            }
        }
        if received.len() >= server_payload.len() && srv.rx_plaintext.len() >= client_payload.len()
        {
            break;
        }
    }

    assert_eq!(srv.rx_plaintext, client_payload);
    assert_eq!(received, server_payload);

    // Clean bidirectional TLS close_notify shutdown.
    srv.queue_close_notify = true;
    ep.close(sid).unwrap();
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        20,
        &mut fault,
    );
    assert_eq!(ep.read_plaintext(sid, &mut buf), Ok(0));
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Closed);
    ep.close(sid).unwrap();
    assert_eq!(ep.active_session_count(), 0);
}

#[test]
fn matrix_aes256_gcm_sha384_x25519_ed25519_64k() {
    run_matrix_roundtrip(TLS13_AES_256_GCM_SHA384, true, KX_X25519, false, 10);
}

#[test]
fn matrix_aes128_gcm_sha256_x25519_ed25519_64k() {
    run_matrix_roundtrip(TLS13_AES_128_GCM_SHA256, false, KX_X25519, false, 20);
}

#[test]
fn matrix_aes256_gcm_sha384_p256_ecdsa_p256_64k() {
    run_matrix_roundtrip(TLS13_AES_256_GCM_SHA384, true, KX_SECP256R1, true, 30);
}

#[test]
fn matrix_aes128_gcm_sha256_p256_ecdsa_p256_64k() {
    run_matrix_roundtrip(TLS13_AES_128_GCM_SHA256, false, KX_SECP256R1, true, 40);
}

#[test]
fn exporter_differs_across_sessions_and_rejects_bad_args() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(51)),
        TestKey::ed25519(make_seed(52)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 50);
    let mut ep = new_endpoint(50, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let mut now_ns = 0u64;
    let mut fault = WireFault::None;

    let s1 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );
    assert!(ep.is_handshake_complete(s1).unwrap());

    let mut e1 = [0u8; 32];
    ep.export_keying_material(s1, b"skyuos-kms", Some(b"same"), &mut e1)
        .unwrap();

    // Bad argument rejections.
    assert!(matches!(
        ep.export_keying_material(s1, b"", None, &mut e1),
        Err(P0NetError::InvalidExporterArgs(_))
    ));
    assert!(matches!(
        ep.export_keying_material(s1, b"skyuos-kms", None, &mut []),
        Err(P0NetError::InvalidExporterArgs(_))
    ));
    let long_label = vec![b'a'; 250];
    assert!(matches!(
        ep.export_keying_material(s1, &long_label, None, &mut e1),
        Err(P0NetError::InvalidExporterArgs(_))
    ));

    ep.remove_session(s1).unwrap();
    srv.reset_connection();

    let s2 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );
    assert!(ep.is_handshake_complete(s2).unwrap());

    let mut e2 = [0u8; 32];
    ep.export_keying_material(s2, b"skyuos-kms", Some(b"same"), &mut e2)
        .unwrap();
    assert_ne!(e1, e2);
}

#[test]
fn rejects_untrusted_ca() {
    let server_bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(61)),
        TestKey::ed25519(make_seed(62)),
        "Untrusted CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let trusted_bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(63)),
        TestKey::ed25519(make_seed(64)),
        "Trusted CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&server_bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 60);
    let mut ep = new_endpoint(60, None);
    let tls_cfg = client_tls_cfg(&trusted_bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let sid = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );

    assert!(matches!(
        ep.session_state(sid).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));
    let mut ekm = [0u8; 32];
    assert!(ep
        .export_keying_material(sid, b"test", None, &mut ekm)
        .is_err());
}

#[test]
fn rejects_wrong_hostname_san() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(71)),
        TestKey::ed25519(make_seed(72)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 70);
    let mut ep = new_endpoint(70, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let sid = ep
        .connect_tls(
            "storage.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );

    assert!(matches!(
        ep.session_state(sid).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));
}

#[test]
fn rejects_expired_and_not_yet_valid_certs() {
    let bundle = make_cert_bundle(
        TestKey::p256(make_seed(81)),
        TestKey::p256(make_seed(82)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE, // 2026-01-01
        CERT_NOT_AFTER,  // 2027-01-01
    );
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_SECP256R1);

    // Not yet valid: 2025-12-01.
    let not_yet_valid_unix = 1_764_547_200;
    let mut srv1 = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_SECP256R1, 80);
    let mut ep1 = new_endpoint(80, None);
    let s1 = ep1
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            not_yet_valid_unix,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep1,
        &mut srv1,
        &mut now_ns,
        not_yet_valid_unix,
        30,
        &mut fault,
    );
    assert!(matches!(
        ep1.session_state(s1).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));

    // Expired: 2027-02-01.
    let expired_unix = 1_801_440_000;
    let mut srv2 = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_SECP256R1, 85);
    let mut ep2 = new_endpoint(85, None);
    let s2 = ep2
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            expired_unix,
        )
        .unwrap();
    now_ns = 0;
    pump(
        &mut ep2,
        &mut srv2,
        &mut now_ns,
        expired_unix,
        30,
        &mut fault,
    );
    assert!(matches!(
        ep2.session_state(s2).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));
}

#[test]
fn rejects_corrupted_tls_record_tag() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(91)),
        TestKey::ed25519(make_seed(92)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 90);
    let mut ep = new_endpoint(90, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let sid = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut no_fault = WireFault::None;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut no_fault,
    );
    assert!(ep.is_handshake_complete(sid).unwrap());

    srv.tx_plaintext
        .extend(b"secret payload that will be bit-flipped on the wire");
    let mut corrupt = WireFault::CorruptServerAppData {
        min_len: 30,
        done: false,
    };
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        15,
        &mut corrupt,
    );
    assert!(matches!(
        corrupt,
        WireFault::CorruptServerAppData { done: true, .. }
    ));
    assert!(matches!(
        ep.session_state(sid).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));
    let mut buf = [0u8; 64];
    assert!(matches!(
        ep.read_plaintext(sid, &mut buf),
        Err(P0NetError::TlsError(_))
    ));
}

#[test]
fn detects_peer_reset_and_truncation_without_close_notify() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(101)),
        TestKey::ed25519(make_seed(102)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    // 1. Peer TCP RST during handshake.
    let mut srv1 = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 100);
    srv1.rst_on_connect = true;
    let mut ep1 = new_endpoint(100, None);
    let s1 = ep1
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep1,
        &mut srv1,
        &mut now_ns,
        NOW_UNIX_VALID,
        20,
        &mut fault,
    );
    assert_eq!(
        ep1.session_state(s1).unwrap(),
        P0SessionState::Failed(P0NetError::PeerReset)
    );
    ep1.close(s1).unwrap();
    assert_eq!(ep1.active_session_count(), 0);

    // 2. Peer TCP FIN without TLS close_notify (truncation attack).
    let mut srv2 = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 105);
    srv2.raw_tcp_close_without_notify = true;
    let mut ep2 = new_endpoint(105, None);
    let s2 = ep2
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    now_ns = 0;
    pump(
        &mut ep2,
        &mut srv2,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );
    assert_eq!(
        ep2.session_state(s2).unwrap(),
        P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
    );
    let mut buf = [0u8; 32];
    assert_eq!(
        ep2.read_plaintext(s2, &mut buf),
        Err(P0NetError::PeerClosedWithoutCloseNotify)
    );
}

#[test]
fn blackhole_and_handshake_timeouts_reclaim_slots() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(111)),
        TestKey::ed25519(make_seed(112)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    // 1. TCP SYN blackhole times out and slot can be reclaimed and reused.
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(110))
        .unwrap()
        .with_max_sessions(1)
        .unwrap()
        .with_timeouts(500_000_000, 500_000_000, 1_000_000_000)
        .unwrap();
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 110);
    let mut ep = new_endpoint(110, Some(cfg));

    let s1 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut blackhole = WireFault::Blackhole;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        5,
        &mut blackhole,
    );
    now_ns += 600_000_000;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        2,
        &mut blackhole,
    );
    assert_eq!(
        ep.session_state(s1).unwrap(),
        P0SessionState::Failed(P0NetError::TcpTimeout)
    );
    // Slot exhausted until closed.
    assert_eq!(
        ep.connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID
        ),
        Err(P0NetError::SessionLimitReached)
    );
    ep.close(s1).unwrap();
    assert_eq!(ep.active_session_count(), 0);

    // 2. TCP connects, server hangs TLS -> HandshakeTimeout (assert HandshakeInProgress first).
    let cfg2 = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(113))
        .unwrap()
        .with_max_sessions(1)
        .unwrap()
        .with_timeouts(500_000_000, 500_000_000, 1_000_000_000)
        .unwrap();
    let mut ep2 = new_endpoint(113, Some(cfg2));
    srv.hang_tls = true;
    srv.reset_connection();
    let s2 = ep2
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut no_fault = WireFault::None;
    let mut now_ns2 = 0u64;
    pump(
        &mut ep2,
        &mut srv,
        &mut now_ns2,
        NOW_UNIX_VALID,
        10,
        &mut no_fault,
    );
    assert_eq!(
        ep2.session_state(s2).unwrap(),
        P0SessionState::HandshakeInProgress
    );
    now_ns2 += 600_000_000;
    ep2.poll(now_ns2, NOW_UNIX_VALID).unwrap();
    assert_eq!(
        ep2.session_state(s2).unwrap(),
        P0SessionState::Failed(P0NetError::HandshakeTimeout)
    );
    ep2.close(s2).unwrap();

    // 3. Reclaimed slot works for a healthy handshake.
    srv.hang_tls = false;
    srv.reset_connection();
    let s3 = ep2
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    pump(
        &mut ep2,
        &mut srv,
        &mut now_ns2,
        NOW_UNIX_VALID,
        30,
        &mut no_fault,
    );
    assert!(ep2.is_handshake_complete(s3).unwrap());
}

#[test]
fn idle_established_session_survives_past_stall_timeout() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(121)),
        TestKey::ed25519(make_seed(122)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(120))
        .unwrap()
        .with_timeouts(2_000_000_000, 2_000_000_000, 1_000_000_000)
        .unwrap();
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 120);
    let mut ep = new_endpoint(120, Some(cfg));
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let sid = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let mut now_ns = 0u64;
    let mut fault = WireFault::None;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut fault,
    );
    assert!(ep.is_handshake_complete(sid).unwrap());

    // Sit idle for 5x tcp_stall_timeout_ns.
    now_ns += 5_000_000_000;
    ep.poll(now_ns, NOW_UNIX_VALID).unwrap();
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);

    write_all_plaintext(
        &mut ep,
        &mut srv,
        sid,
        b"still alive",
        &mut now_ns,
        NOW_UNIX_VALID,
    );
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        10,
        &mut fault,
    );
    assert_eq!(srv.rx_plaintext, b"still alive");
}

#[test]
fn session_cap_exhaustion_enforced() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(131)),
        TestKey::ed25519(make_seed(132)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(130))
        .unwrap()
        .with_max_sessions(2)
        .unwrap();
    let mut ep = new_endpoint(130, Some(cfg));
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);

    let s1 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    let _s2 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    assert_eq!(
        ep.connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID
        ),
        Err(P0NetError::SessionLimitReached)
    );
    ep.close(s1).unwrap();
    let _s3 = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    assert_eq!(ep.active_session_count(), 2);
}

#[test]
fn crypto_hygiene_unseeded_rng_zero_seed_unset_clock_and_redaction() {
    use rustls::crypto::SecureRandom;

    // Zero seed rejected by P0NetConfig.
    assert_eq!(
        P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, [0u8; 32]).unwrap_err(),
        P0NetError::ZeroRandomSeed
    );

    // Unseeded DRBG fails closed and rejects all-zero seed.
    let rng = P0SecureRandom::new_unseeded();
    let mut out = [0u8; 32];
    assert!(rng.fill(&mut out).is_err());
    assert_eq!(rng.mix_seed(&[0u8; 32]), Err(IdentityError::DegenerateKey));

    struct FixedEntropy([u8; 32]);
    impl EntropySource for FixedEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0[i % self.0.len()];
            }
            Ok(())
        }
    }
    let seeded = P0SecureRandom::from_entropy(&mut FixedEntropy(make_seed(141))).unwrap();
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    seeded.fill(&mut r1).unwrap();
    seeded.fill(&mut r2).unwrap();
    assert_ne!(r1, r2);

    // Unset P0TimeProvider fails closed.
    let clock = P0TimeProvider::new();
    assert!(clock.current_time().is_none());
    clock.set_unix_secs(NOW_UNIX_VALID);
    assert!(clock.current_time().is_some());
    clock.clear();
    assert!(clock.current_time().is_none());

    // Debug output redacts secrets.
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, [0xab; 32]).unwrap();
    let cfg_dbg = format!("{cfg:?}");
    assert!(cfg_dbg.contains("[REDACTED]"));
    assert!(!cfg_dbg.contains("171")); // 0xab decimal

    let slot = ExporterSecretSlot::new();
    slot.store_once(&[0xcd; 32]);
    let slot_dbg = format!("{slot:?}");
    assert!(slot_dbg.contains("[REDACTED]"));

    let ed_key = Ed25519SigningKey::from_bytes([0xef; 32]);
    assert!(format!("{ed_key:?}").contains("[REDACTED]"));
    let p256_key = P256SigningKey::from_secret_bytes(&make_seed(142)).unwrap();
    assert!(format!("{p256_key:?}").contains("[REDACTED]"));

    // P0KeyProvider loads PKCS#8 Ed25519, PKCS#8 P-256, SEC1 P-256, and rejects garbage.
    let _provider = p0_crypto_provider();
    let ed_t = TestKey::ed25519(make_seed(143));
    let p256_t = TestKey::p256(make_seed(144));
    assert!(P0_KEY_PROVIDER.load_private_key(ed_t.pkcs8_der()).is_ok());
    assert!(P0_KEY_PROVIDER.load_private_key(p256_t.pkcs8_der()).is_ok());
    assert!(P0_KEY_PROVIDER
        .load_private_key(p256_t.sec1_p256_der())
        .is_ok());
    assert!(P0_KEY_PROVIDER
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![
            0x30, 0x00
        ])))
        .is_err());
}

fn make_ipv4_eth_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    dst_port: u16,
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&EthernetHdr::new(dst_mac, src_mac, ETH_TYPE_IPV4).encode());
    let total_len: u16 = 28; // 20B IPv4 + 8B L4
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    frame.extend_from_slice(&ip);
    let mut l4 = [0u8; 8];
    l4[0..2].copy_from_slice(&12345u16.to_be_bytes());
    l4[2..4].copy_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&l4);
    frame
}

#[test]
fn upstream_net_demux_separates_p0_and_agent_frames() {
    let p0_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let agent_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let gw_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0xfe];
    let p0_ip = [10, 10, 0, 10];
    let napt_ip = [10, 10, 0, 20];
    let static_ip = [10, 10, 0, 30];
    let gw_ip = [10, 10, 0, 1];

    // Disjoint-IP mode.
    let mut demux =
        UpstreamNetDemux::new(p0_mac, p0_ip, Some(gw_ip), Some(agent_mac), Some(napt_ip));
    demux.add_agent_static_ip(static_ip);

    let to_p0 = make_ipv4_eth_frame(p0_mac, gw_mac, [198, 51, 100, 5], p0_ip, 6, 49152);
    let to_napt = make_ipv4_eth_frame(agent_mac, gw_mac, [198, 51, 100, 5], napt_ip, 6, 40001);
    let to_static = make_ipv4_eth_frame(agent_mac, gw_mac, [198, 51, 100, 5], static_ip, 17, 53);
    let to_other = make_ipv4_eth_frame(p0_mac, gw_mac, [198, 51, 100, 5], [10, 10, 0, 99], 6, 80);
    let wrong_mac = make_ipv4_eth_frame(
        [0x02, 0x99, 0x00, 0x00, 0x00, 0x99],
        gw_mac,
        [198, 51, 100, 5],
        p0_ip,
        6,
        49152,
    );

    assert_eq!(demux.demux_frame(&to_p0), DemuxDestination::Partition0);
    assert!(demux.is_for_p0(&to_p0));
    assert_eq!(
        demux.demux_frame(&to_napt),
        DemuxDestination::AgentForwarder
    );
    assert!(!demux.is_for_p0(&to_napt));
    assert_eq!(
        demux.demux_frame(&to_static),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&to_other),
        DemuxDestination::Drop(DemuxDropReason::UnmatchedIpv4Dst)
    );
    assert_eq!(
        demux.demux_frame(&wrong_mac),
        DemuxDestination::Drop(DemuxDropReason::WrongEthernetDst)
    );
    assert_eq!(
        demux.demux_frame(&[0u8; 4]),
        DemuxDestination::Drop(DemuxDropReason::TruncatedEthernet)
    );

    // ARP requests and replies.
    let arp_req_p0 = build_arp_request_frame(gw_mac, gw_ip, p0_ip);
    let arp_req_agent = build_arp_request_frame(gw_mac, gw_ip, napt_ip);
    let arp_reply_p0 = build_arp_reply_frame(gw_mac, gw_ip, p0_mac, p0_ip);
    let arp_reply_agent = build_arp_reply_frame(gw_mac, gw_ip, agent_mac, napt_ip);
    let mut bad_arp = [0u8; ARP_FRAME_LEN];
    bad_arp[..ETH_HDR_LEN]
        .copy_from_slice(&EthernetHdr::new(BROADCAST_MAC, gw_mac, ETH_TYPE_ARP).encode());
    bad_arp[ETH_HDR_LEN..].copy_from_slice(
        &ArpPacket {
            op: ARP_OP_REPLY,
            sha: [0x01, 0x00, 0x00, 0x00, 0x00, 0x01], // multicast invalid
            spa: gw_ip,
            tha: p0_mac,
            tpa: p0_ip,
        }
        .encode(),
    );

    assert_eq!(demux.demux_frame(&arp_req_p0), DemuxDestination::Partition0);
    assert_eq!(
        demux.demux_frame(&arp_req_agent),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&arp_reply_p0),
        DemuxDestination::Partition0
    );
    assert_eq!(
        demux.demux_frame(&arp_reply_agent),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&bad_arp),
        DemuxDestination::Drop(DemuxDropReason::InvalidArpSenderMac)
    );

    // Shared-IP mode: port range splits agent NAPT from P0.
    let shared_demux = UpstreamNetDemux::new(p0_mac, p0_ip, Some(gw_ip), Some(p0_mac), Some(p0_ip))
        .with_agent_napt_ports(PortRange::new(30_000, 40_000).unwrap());
    let shared_to_agent = make_ipv4_eth_frame(p0_mac, gw_mac, [198, 51, 100, 5], p0_ip, 6, 35_000);
    let shared_to_p0 = make_ipv4_eth_frame(p0_mac, gw_mac, [198, 51, 100, 5], p0_ip, 6, 49_500);
    let shared_arp_reply = build_arp_reply_frame(gw_mac, gw_ip, p0_mac, p0_ip);
    assert_eq!(
        shared_demux.demux_frame(&shared_to_agent),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        shared_demux.demux_frame(&shared_to_p0),
        DemuxDestination::Partition0
    );
    assert_eq!(
        shared_demux.demux_frame(&shared_arp_reply),
        DemuxDestination::BothArp
    );
}
