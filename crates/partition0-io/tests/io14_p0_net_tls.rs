//! Integration tests for `IO14-p0-net-tls`:
//! - Real X.509 v3 CA + leaf certificates (Ed25519 and ECDSA P-256) built in pure Rust.
//! - Real `rustls::server::UnbufferedServerConnection` over an in-memory L2 Ethernet loopback
//!   connected to `P0NetEndpoint` (`smoltcp` `Medium::Ethernet` + `UnbufferedClientConnection`).
//! - Full TLS 1.3 handshake + 64 KiB bidirectional encrypted round-trip across all 4 matrix
//!   combinations (AES-256-GCM-SHA384 / AES-128-GCM-SHA256 x X25519 / P-256 x Ed25519 / P-256).
//! - RustCrypto cross-check for RFC 8446 §7.5 `export_keying_material`, RFC 8448 §3
//!   HKDF-Expand-Label KAT, label/context/session separation, and fail-closed pre-handshake check.
//! - NIST SP 800-38D AES-128-GCM and AES-256-GCM KATs + wrong-AAD / wrong-seq / flipped-tag checks.
//! - Fail-closed negatives: untrusted CA, wrong hostname/SAN, expired cert, not-yet-valid cert,
//!   forged cert / forged CertificateVerify, non-canonical Ed25519, low-order X25519, invalid P-256,
//!   unset clock, clock rollback floor, corrupted TLS record/AEAD tag, peer TCP reset, premature
//!   close/RST with partial TLS record buffered, continuous > 35 s upload vs stalled-peer timeout,
//!   tail-draining `close()` + silent-peer close timeout, blackhole/handshake timeouts with slot
//!   reclamation, session cap exhaustion, unseeded/zero RNG, `Debug` redaction, PKCS#8 trailing bytes
//!   and wrong curve OID, compressed P-256 SPKI rejection, ALPN, clean EOF vs `WouldBlock`,
//!   and `UpstreamNetDemux`.

use std::collections::VecDeque;
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use hkdf::Hkdf;
use p256::ecdsa::SigningKey as P256EcdsaSigningKey;
use partition0_io::{
    build_arp_reply_frame, build_arp_request_frame, hkdf_expand_label_rfc8446, p0_crypto_provider,
    seed_global_bytes, ArpPacket, DemuxDestination, DemuxDropReason, Ed25519SigningKey,
    EntropySource, EthernetHdr, ExporterKeyLog, ExporterSecretSlot, IdentityError, P0NetConfig,
    P0NetEndpoint, P0NetError, P0NetTransport, P0SecureRandom, P0SessionId, P0SessionState,
    P0TimeProvider, P0TlsConfig, P256SigningKey, PortRange, Tls13HashSuite, UpstreamNetDemux,
    ARP_FRAME_LEN, ARP_OP_REPLY, BROADCAST_MAC, DEFAULT_P0_EPHEMERAL_PORT_START,
    DEFAULT_P0_MIN_UNIX_SECS, ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4, KX_SECP256R1, KX_X25519,
    P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384, VERIFY_ECDSA_P256_SHA256, VERIFY_ED25519,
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
        P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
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

// ============================================================================
// Fable review #8061791827 regression tests, KATs, and crypto negatives
// ============================================================================

#[test]
fn continuous_upload_over_35s_never_times_out() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(201)),
        TestKey::ed25519(make_seed(202)),
        "SkyuOS CA",
        &["storage.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    // Use the default 30 s tcp_stall_timeout_ns.
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(200)).unwrap();
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 200);
    let mut ep = new_endpoint(200, Some(cfg));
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
    assert!(ep.is_handshake_complete(sid).unwrap());

    // Stream 1 KiB every 100 ms for 36 seconds (> 30 s tcp_stall_timeout_ns),
    // keeping outbound traffic continuously active while the server ACKs steadily.
    let chunk = vec![0x5au8; 1024];
    let mut total_sent = 0usize;
    let start_ns = now_ns;
    for step in 0..360u64 {
        let _ = step;
        let wrote = ep.write_plaintext(sid, &chunk).unwrap();
        total_sent += wrote;

        // Advance 100 ms in 20 ms ticks, pumping frames in both directions.
        for _ in 0..5 {
            now_ns += 20_000_000;
            ep.poll(now_ns, NOW_UNIX_VALID).unwrap();
            while let Some(f) = ep.transport_mut().tx_to_server.pop_front() {
                srv.device.rx.push_back(f);
            }
            srv.poll(now_ns);
            while let Some(f) = srv.device.tx.pop_front() {
                ep.transport_mut().rx_from_server.push_back(f);
            }
        }
        assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);
    }
    assert!(now_ns - start_ns >= 35_000_000_000);
    // Final drain to verify all bytes arrived intact.
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        20,
        &mut fault,
    );
    assert_eq!(srv.rx_plaintext.len(), total_sent);
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);
}

#[test]
fn stalled_peer_times_out_at_30s() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(211)),
        TestKey::ed25519(make_seed(212)),
        "SkyuOS CA",
        &["storage.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(210)).unwrap();
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 210);
    let mut ep = new_endpoint(210, Some(cfg));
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

    // Write data while dropping all server ACKs (blackhole).
    let payload = vec![0xa5u8; 4096];
    assert_eq!(ep.write_plaintext(sid, &payload).unwrap(), payload.len());
    let mut blackhole = WireFault::Blackhole;
    ep.poll(now_ns, NOW_UNIX_VALID).unwrap();
    ep.transport_mut().tx_to_server.clear();
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);

    // At 29.5 s the session must still be open.
    now_ns += 29_500_000_000;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        1,
        &mut blackhole,
    );
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Established);

    // At >= 30.0 s without ACK progress, the session fails with TcpTimeout.
    now_ns += 600_000_000;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        1,
        &mut blackhole,
    );
    assert_eq!(
        ep.session_state(sid).unwrap(),
        P0SessionState::Failed(P0NetError::TcpTimeout)
    );
    ep.close(sid).unwrap();
    assert_eq!(ep.active_session_count(), 0);
}

#[test]
fn close_drains_64k_tail_data_and_close_notify_before_closed() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(221)),
        TestKey::ed25519(make_seed(222)),
        "SkyuOS CA",
        &["storage.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 220);
    let mut ep = new_endpoint(220, None);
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

    // Server sends close_notify first (half-close).
    srv.queue_close_notify = true;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        10,
        &mut no_fault,
    );
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::PeerClosing);

    // Client writes full 65,536-byte tail payload and immediately calls close().
    let tail: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    assert_eq!(ep.write_plaintext(sid, &tail).unwrap(), tail.len());
    ep.close(sid).unwrap();

    // Poll while withholding ACKs: MUST NOT prematurely report Closed!
    let mut blackhole = WireFault::Blackhole;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        10,
        &mut blackhole,
    );
    assert_ne!(ep.session_state(sid).unwrap(), P0SessionState::Closed);
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::PeerClosing);

    // Now resume normal forwarding (allowing time for smoltcp's TCP RTO after dropped packets);
    // server must receive all 65,536 bytes AND close_notify.
    for _ in 0..160 {
        now_ns += 25_000_000;
        ep.poll(now_ns, NOW_UNIX_VALID).unwrap();
        while let Some(f) = ep.transport_mut().tx_to_server.pop_front() {
            srv.device.rx.push_back(f);
        }
        srv.poll(now_ns);
        while let Some(f) = srv.device.tx.pop_front() {
            ep.transport_mut().rx_from_server.push_back(f);
        }
        if ep.session_state(sid).unwrap() == P0SessionState::Closed && srv.peer_closed {
            break;
        }
    }
    assert_eq!(srv.rx_plaintext.len(), tail.len());
    assert!(srv.rx_plaintext == tail, "server tail payload mismatch");
    assert!(srv.peer_closed);
    assert_eq!(ep.session_state(sid).unwrap(), P0SessionState::Closed);
    ep.close(sid).unwrap();
    assert_eq!(ep.active_session_count(), 0);
}

#[test]
fn silent_peer_close_timeout_reclaims_slot() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(226)),
        TestKey::ed25519(make_seed(227)),
        "SkyuOS CA",
        &["storage.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(225))
        .unwrap()
        .with_max_sessions(1)
        .unwrap()
        .with_timeouts(1_000_000_000, 1_000_000_000, 1_000_000_000)
        .unwrap();
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 225);
    let mut ep = new_endpoint(225, Some(cfg));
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

    ep.close(sid).unwrap();
    let mut blackhole = WireFault::Blackhole;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        5,
        &mut blackhole,
    );
    now_ns += 1_500_000_000;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        2,
        &mut blackhole,
    );
    assert_eq!(
        ep.session_state(sid).unwrap(),
        P0SessionState::Failed(P0NetError::TcpTimeout)
    );
    ep.close(sid).unwrap();
    assert_eq!(ep.active_session_count(), 0);
}

fn send_raw_server_bytes_and_close(
    srv: &mut TlsTestServer,
    ep: &mut P0NetEndpoint<LoopbackTransport>,
    now_ns: &mut u64,
    bytes: &[u8],
    abort_rst: bool,
) {
    let sock = srv.sockets.get_mut::<TcpSocket>(srv.tcp_handle);
    sock.send_slice(bytes).unwrap();
    if abort_rst {
        // Flush partial bytes first, then send RST.
        let instant = Instant::from_micros((*now_ns / 1_000) as i64);
        let _ = srv.iface.poll(instant, &mut srv.device, &mut srv.sockets);
        while let Some(f) = srv.device.tx.pop_front() {
            ep.transport_mut().rx_from_server.push_back(f);
        }
        *now_ns += 5_000_000;
        ep.poll(*now_ns, NOW_UNIX_VALID).unwrap();
        let sock = srv.sockets.get_mut::<TcpSocket>(srv.tcp_handle);
        sock.abort();
    } else {
        sock.close();
    }
    let instant = Instant::from_micros((*now_ns / 1_000) as i64);
    let _ = srv.iface.poll(instant, &mut srv.device, &mut srv.sockets);
    while let Some(f) = srv.device.tx.pop_front() {
        ep.transport_mut().rx_from_server.push_back(f);
    }
    for _ in 0..4 {
        *now_ns += 5_000_000;
        ep.poll(*now_ns, NOW_UNIX_VALID).unwrap();
        while let Some(f) = ep.transport_mut().tx_to_server.pop_front() {
            srv.device.rx.push_back(f);
        }
        let instant = Instant::from_micros((*now_ns / 1_000) as i64);
        let _ = srv.iface.poll(instant, &mut srv.device, &mut srv.sockets);
        while let Some(f) = srv.device.tx.pop_front() {
            ep.transport_mut().rx_from_server.push_back(f);
        }
    }
}

#[test]
fn truncation_with_partial_tls_record_fails_immediately() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(231)),
        TestKey::ed25519(make_seed(232)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);
    // Partial TLS ApplicationData record header claiming 100 bytes, only 5 bytes present.
    let partial_app_record = [0x17, 0x03, 0x03, 0x00, 0x64, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    // 1. Peer FIN mid-record during Established.
    let mut srv1 = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 230);
    let mut ep1 = new_endpoint(230, None);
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
    let mut no_fault = WireFault::None;
    pump(
        &mut ep1,
        &mut srv1,
        &mut now_ns,
        NOW_UNIX_VALID,
        30,
        &mut no_fault,
    );
    assert!(ep1.is_handshake_complete(s1).unwrap());
    srv1.conn = None; // bypass server rustls so raw partial bytes are sent
    send_raw_server_bytes_and_close(&mut srv1, &mut ep1, &mut now_ns, &partial_app_record, false);
    assert_eq!(
        ep1.session_state(s1).unwrap(),
        P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
    );
    ep1.close(s1).unwrap();
    assert_eq!(ep1.active_session_count(), 0);

    // 2. Peer RST mid-record during Established.
    let mut srv2 = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 233);
    let mut ep2 = new_endpoint(233, None);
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
        &mut no_fault,
    );
    assert!(ep2.is_handshake_complete(s2).unwrap());
    srv2.conn = None;
    send_raw_server_bytes_and_close(&mut srv2, &mut ep2, &mut now_ns, &partial_app_record, true);
    assert_eq!(
        ep2.session_state(s2).unwrap(),
        P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
    );
    ep2.close(s2).unwrap();
    assert_eq!(ep2.active_session_count(), 0);

    // 3. Peer FIN mid-handshake with partial handshake record buffered.
    let mut srv3 = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 236);
    srv3.hang_tls = true;
    let mut ep3 = new_endpoint(236, None);
    let s3 = ep3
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
        &mut ep3,
        &mut srv3,
        &mut now_ns,
        NOW_UNIX_VALID,
        10,
        &mut no_fault,
    );
    assert_eq!(
        ep3.session_state(s3).unwrap(),
        P0SessionState::HandshakeInProgress
    );
    let partial_hs_record = [0x16, 0x03, 0x03, 0x00, 0x50, 0x02, 0x00, 0x00, 0x4c, 0x03];
    send_raw_server_bytes_and_close(&mut srv3, &mut ep3, &mut now_ns, &partial_hs_record, false);
    assert_eq!(
        ep3.session_state(s3).unwrap(),
        P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
    );
    ep3.close(s3).unwrap();
    assert_eq!(ep3.active_session_count(), 0);

    // 4 & 5. Valid authenticated record left unread in plaintext_rx, followed by
    // a partial next TLS record + FIN or RST: session transitions immediately to
    // Failed(PeerClosedWithoutCloseNotify), while read_plaintext delivers the
    // authenticated bytes first and then returns Err(PeerClosedWithoutCloseNotify).
    for (idx, abort_rst) in [false, true].into_iter().enumerate() {
        let seed_tag = 238u8.wrapping_add(idx as u8);
        let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, seed_tag);
        let mut ep = new_endpoint(seed_tag, None);
        let sid = ep
            .connect_tls(
                "kms.skyuos.internal",
                SERVER_IP,
                SERVER_PORT,
                &tls_cfg,
                NOW_UNIX_VALID,
            )
            .unwrap();
        let mut t = 0u64;
        pump(&mut ep, &mut srv, &mut t, NOW_UNIX_VALID, 30, &mut no_fault);
        assert!(ep.is_handshake_complete(sid).unwrap());

        let auth_msg = b"authenticated-prefix-before-truncation";
        srv.tx_plaintext.extend(auth_msg);
        pump(&mut ep, &mut srv, &mut t, NOW_UNIX_VALID, 10, &mut no_fault);

        // Intentionally do NOT call read_plaintext yet; inject partial next record + FIN/RST.
        srv.conn = None;
        send_raw_server_bytes_and_close(&mut srv, &mut ep, &mut t, &partial_app_record, abort_rst);

        assert_eq!(
            ep.session_state(sid).unwrap(),
            P0SessionState::Failed(P0NetError::PeerClosedWithoutCloseNotify)
        );
        let mut buf = [0u8; 64];
        let n = ep.read_plaintext(sid, &mut buf).unwrap();
        assert_eq!(&buf[..n], auth_msg);
        assert_eq!(
            ep.read_plaintext(sid, &mut buf),
            Err(P0NetError::PeerClosedWithoutCloseNotify)
        );
        ep.close(sid).unwrap();
        assert_eq!(ep.active_session_count(), 0);
    }
}

#[test]
fn default_ephemeral_ports_disjoint_from_napt_and_clock_floor_monotonic() {
    assert_eq!(DEFAULT_P0_EPHEMERAL_PORT_START, 60_001);
    const {
        assert!(DEFAULT_P0_EPHEMERAL_PORT_START > 60_000);
    }
    assert_eq!(DEFAULT_P0_MIN_UNIX_SECS, 1_735_689_600);

    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(241)),
        TestKey::ed25519(make_seed(242)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE, // 2026-01-01
        CERT_NOT_AFTER,  // 2027-01-01
    );
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 240);
    let mut ep = new_endpoint(240, None);
    assert_eq!(ep.high_water_unix_secs(), DEFAULT_P0_MIN_UNIX_SECS);

    // Advance high-water mark past cert expiration (2027-02-01).
    let future_unix = 1_801_440_000;
    ep.poll(0, future_unix).unwrap();
    assert_eq!(ep.high_water_unix_secs(), future_unix);

    // Attempt to roll clock back to NOW_UNIX_VALID (2026-06-15): MUST clamp to future_unix!
    let sid = ep
        .connect_tls(
            "kms.skyuos.internal",
            SERVER_IP,
            SERVER_PORT,
            &tls_cfg,
            NOW_UNIX_VALID,
        )
        .unwrap();
    assert_eq!(ep.high_water_unix_secs(), future_unix);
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
fn pkcs8_rejects_trailing_bytes_and_wrong_curve_and_compressed_p256_spki() {
    let ed_t = TestKey::ed25519(make_seed(246));
    let mut ed_trailing = match ed_t.pkcs8_der() {
        PrivateKeyDer::Pkcs8(d) => d.secret_pkcs8_der().to_vec(),
        _ => unreachable!(),
    };
    // Insert a trailing byte inside the outer SEQUENCE and adjust length.
    ed_trailing.push(0x00);
    ed_trailing[1] += 1;
    assert!(P0_KEY_PROVIDER
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ed_trailing)))
        .is_err());

    // PKCS#8 EC key advertising secp384r1 (OID 1.3.132.0.34) instead of secp256r1.
    let p256_t = TestKey::p256(make_seed(247));
    let scalar = match &p256_t {
        TestKey::P256(sk) => sk.to_bytes(),
        _ => unreachable!(),
    };
    let ec_priv = der_seq(&[der_integer_u64(1), der_octet_string(&scalar)]);
    let wrong_curve_pkcs8 = der_seq(&[
        der_integer_u64(0),
        der_seq(&[
            der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]), // secp384r1
        ]),
        der_octet_string(&ec_priv),
    ]);
    assert!(P0_KEY_PROVIDER
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            wrong_curve_pkcs8
        )))
        .is_err());

    // Compressed SEC1 P-256 SPKI key (33 bytes, leading 0x02/0x03) must be rejected.
    let p256_sk = P256SigningKey::from_secret_bytes(&make_seed(248)).unwrap();
    let uncompressed = p256_sk.public_key_sec1();
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02 | (uncompressed[64] & 1);
    compressed[1..].copy_from_slice(&uncompressed[1..33]);
    let msg = b"compressed-spki-test";
    let sig = p256_t.sign_raw(msg);
    assert!(VERIFY_ECDSA_P256_SHA256
        .verify_signature(&compressed, msg, &sig)
        .is_err());
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn nist_sp800_38d_aes128_and_aes256_gcm_kats() {
    use aes_gcm::aead::inout::InOutBuf;
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
    use rustls::crypto::cipher::{
        AeadKey, InboundOpaqueMessage, Iv, OutboundChunks, OutboundPlainMessage,
    };
    use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

    // NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD).
    let key128 = hex_to_bytes("feffe9928665731c6d6a8f9467308308");
    let iv128 = hex_to_bytes("cafebabefacedbaddecaf888");
    let aad128 = hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt128 = hex_to_bytes(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let expected_ct128 = hex_to_bytes(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
    );
    let expected_tag128 = hex_to_bytes("5bc94fbc3221a5db94fae95ae7121a47");

    let c128 = Aes128Gcm::new_from_slice(&key128).unwrap();
    let mut buf128 = pt128.clone();
    let tag128 = c128
        .encrypt_inout_detached(
            &Nonce::try_from(iv128.as_slice()).unwrap(),
            &aad128,
            InOutBuf::from(buf128.as_mut_slice()),
        )
        .unwrap();
    assert_eq!(buf128, expected_ct128);
    assert_eq!(tag128.as_slice(), expected_tag128.as_slice());

    // Wrong AAD must fail decryption.
    let mut bad_aad = aad128.clone();
    bad_aad[0] ^= 0x01;
    let mut dec128 = buf128.clone();
    assert!(c128
        .decrypt_inout_detached(
            &Nonce::try_from(iv128.as_slice()).unwrap(),
            &bad_aad,
            InOutBuf::from(dec128.as_mut_slice()),
            &tag128,
        )
        .is_err());

    // NIST SP 800-38D Test Case 16 (AES-256-GCM with AAD).
    let key256 = hex_to_bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let iv256 = hex_to_bytes("cafebabefacedbaddecaf888");
    let aad256 = hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt256 = pt128.clone();
    let expected_ct256 = hex_to_bytes(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );
    let expected_tag256 = hex_to_bytes("76fc6ece0f4e1768cddf8853bb2d551b");

    let c256 = Aes256Gcm::new_from_slice(&key256).unwrap();
    let mut buf256 = pt256.clone();
    let tag256 = c256
        .encrypt_inout_detached(
            &Nonce::try_from(iv256.as_slice()).unwrap(),
            &aad256,
            InOutBuf::from(buf256.as_mut_slice()),
        )
        .unwrap();
    assert_eq!(buf256, expected_ct256);
    assert_eq!(tag256.as_slice(), expected_tag256.as_slice());

    // Exercise rustls MessageEncrypter / MessageDecrypter wrong-seq & flipped-tag rejection.
    let SupportedCipherSuite::Tls13(suite) = TLS13_AES_256_GCM_SHA384;
    let k_arr: [u8; 32] = key256.try_into().unwrap();
    let iv_arr: [u8; 12] = iv256.try_into().unwrap();
    let mut enc = suite
        .aead_alg
        .encrypter(AeadKey::from(k_arr), Iv::from(iv_arr));
    let mut dec = suite
        .aead_alg
        .decrypter(AeadKey::from(k_arr), Iv::from(iv_arr));
    let opaque = enc
        .encrypt(
            OutboundPlainMessage {
                typ: ContentType::ApplicationData,
                version: ProtocolVersion::TLSv1_2,
                payload: OutboundChunks::Single(b"hello-tls13-kat"),
            },
            7,
        )
        .unwrap();
    let mut raw_wrong_seq = opaque.payload.as_ref().to_vec();
    assert!(dec
        .decrypt(
            InboundOpaqueMessage::new(opaque.typ, opaque.version, &mut raw_wrong_seq),
            8,
        )
        .is_err());

    let mut raw_flipped_tag = opaque.payload.as_ref().to_vec();
    *raw_flipped_tag.last_mut().unwrap() ^= 0x80;
    assert!(dec
        .decrypt(
            InboundOpaqueMessage::new(opaque.typ, opaque.version, &mut raw_flipped_tag),
            7,
        )
        .is_err());

    let mut raw_ok = opaque.payload.as_ref().to_vec();
    let plain = dec
        .decrypt(
            InboundOpaqueMessage::new(opaque.typ, opaque.version, &mut raw_ok),
            7,
        )
        .unwrap();
    assert_eq!(plain.payload, b"hello-tls13-kat");
}

#[test]
fn rfc8448_hkdf_expand_label_kat() {
    // RFC 8448 §3 "Early Secret" -> Derive-Secret(..., "derived", "") test vector.
    let early_secret =
        hex_to_bytes("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    let empty_sha256 =
        hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let expected_derived =
        hex_to_bytes("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");

    let mut out = [0u8; 32];
    hkdf_expand_label_rfc8446(
        Tls13HashSuite::Sha256,
        &early_secret,
        b"derived",
        &empty_sha256,
        &mut out,
    )
    .unwrap();
    assert_eq!(out.as_slice(), expected_derived.as_slice());

    // Distinct context produces distinct output.
    let mut ctx2 = empty_sha256.clone();
    ctx2[0] ^= 0xff;
    let mut out2 = [0u8; 32];
    hkdf_expand_label_rfc8446(
        Tls13HashSuite::Sha256,
        &early_secret,
        b"derived",
        &ctx2,
        &mut out2,
    )
    .unwrap();
    assert_ne!(out, out2);

    // Wrong secret length fails closed.
    assert!(hkdf_expand_label_rfc8446(
        Tls13HashSuite::Sha256,
        &early_secret[..16],
        b"derived",
        &empty_sha256,
        &mut out,
    )
    .is_err());
}

#[test]
fn crypto_negatives_forged_cert_noncanonical_ed25519_and_bad_kx_shares() {
    // 1. Forged-signature leaf cert under trusted CA issuer name rejected.
    let ca_key = TestKey::ed25519(make_seed(250));
    let attacker_key = TestKey::ed25519(make_seed(251));
    let leaf_key = TestKey::ed25519(make_seed(252));
    let ca_cert = build_x509_v3_cert(CertSpec {
        serial: 1,
        issuer_cn: "SkyuOS CA",
        subject_cn: "SkyuOS CA",
        not_before: (2025, 1, 1),
        not_after: (2030, 1, 1),
        subject_key: &ca_key,
        issuer_key: &ca_key,
        is_ca: true,
        san_dns: &[],
    });
    let forged_leaf = build_x509_v3_cert(CertSpec {
        serial: 9,
        issuer_cn: "SkyuOS CA",
        subject_cn: "kms.skyuos.internal",
        not_before: CERT_NOT_BEFORE,
        not_after: CERT_NOT_AFTER,
        subject_key: &leaf_key,
        issuer_key: &attacker_key, // wrong issuer key!
        is_ca: false,
        san_dns: &["kms.skyuos.internal"],
    });
    let forged_bundle = TestCertBundle {
        ca_cert: ca_cert.clone(),
        leaf_cert: forged_leaf,
        leaf_key: leaf_key.clone(),
    };
    let mut srv = TlsTestServer::new(&forged_bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 250);
    let mut ep = new_endpoint(250, None);
    let tls_cfg = client_tls_cfg(&ca_cert, TLS13_AES_256_GCM_SHA384, KX_X25519);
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

    // 2. Forged CertificateVerify (server signs handshake with wrong private key).
    let valid_bundle = make_cert_bundle(
        ca_key.clone(),
        leaf_key,
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let wrong_cv_bundle = TestCertBundle {
        ca_cert: valid_bundle.ca_cert.clone(),
        leaf_cert: valid_bundle.leaf_cert,
        leaf_key: attacker_key, // mismatched signing key for CertificateVerify!
    };
    let mut srv2 = TlsTestServer::new(&wrong_cv_bundle, TLS13_AES_256_GCM_SHA384, KX_X25519, 253);
    let mut ep2 = new_endpoint(253, None);
    let sid2 = ep2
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
    assert!(matches!(
        ep2.session_state(sid2).unwrap(),
        P0SessionState::Failed(P0NetError::TlsError(_))
    ));

    // 3. Non-canonical Ed25519 signature (S + L) rejected by verify_strict.
    let ed_sk = Ed25519DalekSigningKey::from_bytes(&make_seed(254));
    let ed_pk = ed_sk.verifying_key().to_bytes();
    const ED_ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut found_non_canonical = false;
    for i in 0u8..=255 {
        let msg = [i; 16];
        let mut sig = ed_sk.sign(&msg).to_bytes();
        // Only add L if S + L stays < 2^256 (avoid overflow).
        let mut carry = 0u16;
        let mut non_canon = sig;
        for j in 0..32 {
            let sum = non_canon[32 + j] as u16 + ED_ORDER_L[j] as u16 + carry;
            non_canon[32 + j] = sum as u8;
            carry = sum >> 8;
        }
        if carry == 0 {
            assert!(VERIFY_ED25519.verify_signature(&ed_pk, &msg, &sig).is_ok());
            assert!(VERIFY_ED25519
                .verify_signature(&ed_pk, &msg, &non_canon)
                .is_err());
            sig[0] ^= 0xff;
            assert!(VERIFY_ED25519.verify_signature(&ed_pk, &msg, &sig).is_err());
            found_non_canonical = true;
            break;
        }
    }
    assert!(found_non_canonical);

    // 4. X25519 low-order / all-zero shared secret rejection.
    seed_global_bytes(&make_seed(255)).unwrap();
    let x_low_zero = [0u8; 32];
    let mut x_low_one = [0u8; 32];
    x_low_one[0] = 1;
    assert!(KX_X25519.start().unwrap().complete(&x_low_zero).is_err());
    assert!(KX_X25519.start().unwrap().complete(&x_low_one).is_err());
    assert!(KX_X25519.start().unwrap().complete(&[0u8; 31]).is_err());

    // 5. P-256 invalid peer public keys (off-curve, identity, compressed, bad length).
    let identity_uncompressed = {
        let mut b = [0u8; 65];
        b[0] = 0x04;
        b
    };
    let off_curve = {
        let mut b = [0u8; 65];
        b[0] = 0x04;
        b[32] = 1;
        b[64] = 1;
        b
    };
    let compressed = {
        let mut b = [0u8; 33];
        b[0] = 0x02;
        b[32] = 1;
        b
    };
    assert!(KX_SECP256R1
        .start()
        .unwrap()
        .complete(&identity_uncompressed)
        .is_err());
    assert!(KX_SECP256R1.start().unwrap().complete(&off_curve).is_err());
    assert!(KX_SECP256R1.start().unwrap().complete(&compressed).is_err());
    assert!(KX_SECP256R1.start().unwrap().complete(&[0x04; 10]).is_err());
}

#[test]
fn alpn_eof_vs_wouldblock_and_drbg_multiblock_distinctness() {
    use rustls::crypto::SecureRandom;

    // Multi-block DRBG fill produces distinct blocks and ratchets cleanly.
    let rng = P0SecureRandom::new_unseeded();
    rng.mix_seed(&make_seed(17)).unwrap();
    let mut big1 = [0u8; 96];
    let mut big2 = [0u8; 96];
    rng.fill(&mut big1).unwrap();
    rng.fill(&mut big2).unwrap();
    assert_ne!(&big1[..32], &big1[32..64]);
    assert_ne!(&big1[32..64], &big1[64..96]);
    assert_ne!(big1, big2);

    // ALPN + P-256 KX + WouldBlock vs clean Ok(0) EOF distinction.
    let bundle = make_cert_bundle(
        TestKey::p256(make_seed(18)),
        TestKey::p256(make_seed(19)),
        "SkyuOS CA",
        &["kms.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_256_GCM_SHA384, KX_SECP256R1, 16);
    let mut ep = new_endpoint(16, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_256_GCM_SHA384, KX_SECP256R1)
        .with_alpn(vec![b"skyuos-kms/1".to_vec()]);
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

    // Still open with no data -> WouldBlock (NOT Ok(0)!).
    let mut buf = [0u8; 64];
    assert_eq!(
        ep.read_plaintext(sid, &mut buf),
        Err(P0NetError::WouldBlock)
    );

    // Clean peer close_notify -> Ok(0) EOF.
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
}

#[test]
fn p1_5_more_than_64_small_tls_records_at_fin_do_not_truncate() {
    // 100 x 100-byte TLS records (10,000 bytes total) followed by clean close_notify + FIN
    // exceed MAX_PROCESS_ITERS_PER_POLL (64) in one burst and must not falsely truncate.
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(20)),
        TestKey::ed25519(make_seed(21)),
        "SkyuOS CA",
        &["obj.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_X25519, 20);
    let mut ep = new_endpoint(20, None);
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_X25519);
    let sid = ep
        .connect_tls(
            "obj.skyuos.internal",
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

    // Encrypt 100 separate 100-byte TLS records and append close_notify before delivering.
    let expected: Vec<u8> = (0..10_000usize).map(|i| (i * 13 + 7) as u8).collect();
    let mut wire = Vec::new();
    let mut scratch = vec![0u8; 512];
    let conn = srv.conn.as_mut().unwrap();
    for chunk in expected.chunks(100) {
        let status = conn.process_tls_records(&mut []);
        if let Ok(ConnectionState::WriteTraffic(mut wt)) = status.state {
            let n = wt.encrypt(chunk, &mut scratch).unwrap();
            wire.extend_from_slice(&scratch[..n]);
        } else {
            panic!("expected WriteTraffic");
        }
    }
    let status = conn.process_tls_records(&mut []);
    if let Ok(ConnectionState::WriteTraffic(mut wt)) = status.state {
        let n = wt.queue_close_notify(&mut scratch).unwrap();
        wire.extend_from_slice(&scratch[..n]);
        srv.sent_close_notify = true;
    } else {
        panic!("expected WriteTraffic for close_notify");
    }
    srv.outgoing_tls.extend_from_slice(&wire);

    let mut received = Vec::new();
    let mut tmp = [0u8; 4096];
    for _ in 0..80 {
        pump(
            &mut ep,
            &mut srv,
            &mut now_ns,
            NOW_UNIX_VALID,
            2,
            &mut fault,
        );
        loop {
            match ep.read_plaintext(sid, &mut tmp) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&tmp[..n]),
                Err(P0NetError::WouldBlock) => break,
                Err(e) => panic!("unexpected truncation/error: {e:?}"),
            }
        }
        if received.len() == expected.len() {
            break;
        }
    }
    assert_eq!(received, expected);
}

#[test]
fn p1_6_write_only_caller_detects_rst_under_rx_backpressure() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(22)),
        TestKey::ed25519(make_seed(23)),
        "SkyuOS CA",
        &["rst.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_X25519, 22);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(22))
        .unwrap()
        .with_min_unix_secs(NOW_UNIX_VALID)
        .with_plaintext_buffers(16 * 1024, 64 * 1024)
        .unwrap()
        .with_tcp_buffers(128 * 1024, 64 * 1024)
        .unwrap();
    let mut ep = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_X25519);
    let sid = ep
        .connect_tls(
            "rst.skyuos.internal",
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

    // Fill client plaintext_rx (> 16 KiB) without reading, then send TCP RST.
    srv.tx_plaintext.extend(vec![0x5Au8; 40 * 1024]);
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        15,
        &mut fault,
    );
    srv.sockets.get_mut::<TcpSocket>(srv.tcp_handle).abort();
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        10,
        &mut fault,
    );

    assert_eq!(
        ep.write_plaintext(sid, b"ping"),
        Err(P0NetError::PeerClosedWithoutCloseNotify)
    );
}

#[test]
fn p2_1_slow_reader_drains_60k_body_with_close_notify_and_rst() {
    // 60,000 B body into 16 KiB plaintext_rx with close_notify followed by TCP RST
    // must deliver all 60,000 bytes cleanly (not fail with PeerClosedWithoutCloseNotify).
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(24)),
        TestKey::ed25519(make_seed(25)),
        "SkyuOS CA",
        &["slow.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_X25519, 24);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(24))
        .unwrap()
        .with_min_unix_secs(NOW_UNIX_VALID)
        .with_plaintext_buffers(16 * 1024, 64 * 1024)
        .unwrap()
        .with_tcp_buffers(128 * 1024, 64 * 1024)
        .unwrap();
    let mut ep = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_X25519);
    let sid = ep
        .connect_tls(
            "slow.skyuos.internal",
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

    let expected: Vec<u8> = (0..60_000usize).map(|i| (i * 29 + 3) as u8).collect();
    srv.tx_plaintext.extend(expected.iter().copied());
    srv.queue_close_notify = true;
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        40,
        &mut fault,
    );
    // Simulate peer sending RST after close_notify while client plaintext_rx is backpressured.
    srv.sockets.get_mut::<TcpSocket>(srv.tcp_handle).abort();
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        5,
        &mut fault,
    );

    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    for _ in 0..80 {
        pump(
            &mut ep,
            &mut srv,
            &mut now_ns,
            NOW_UNIX_VALID,
            2,
            &mut fault,
        );
        loop {
            match ep.read_plaintext(sid, &mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(P0NetError::WouldBlock) => break,
                Err(e) => panic!("unexpected truncation: {e:?}"),
            }
        }
        if received.len() == expected.len() {
            break;
        }
    }
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
}

#[test]
fn p2_1_close_with_queued_plaintext_tx_under_rx_backpressure_does_not_hang() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(26)),
        TestKey::ed25519(make_seed(27)),
        "SkyuOS CA",
        &["hang.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_X25519, 26);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(26))
        .unwrap()
        .with_min_unix_secs(NOW_UNIX_VALID)
        .with_plaintext_buffers(16 * 1024, 64 * 1024)
        .unwrap()
        .with_tcp_buffers(128 * 1024, 64 * 1024)
        .unwrap();
    let mut ep = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_X25519);
    let sid = ep
        .connect_tls(
            "hang.skyuos.internal",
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

    // Fill client RX (backpressure) and queue TX, then stop peer and call close().
    srv.tx_plaintext.extend(vec![0x33u8; 32 * 1024]);
    pump(
        &mut ep,
        &mut srv,
        &mut now_ns,
        NOW_UNIX_VALID,
        15,
        &mut fault,
    );
    let _ = ep.write_plaintext(sid, &vec![0x44u8; 4096]).unwrap();
    ep.close(sid).unwrap();
    // Advance clock past 30 s stall timeout without reading plaintext_rx.
    for _ in 0..4 {
        now_ns += 10_000_000_000;
        let _ = ep.poll(now_ns, NOW_UNIX_VALID);
    }
    assert_ne!(ep.session_state(sid).unwrap(), P0SessionState::Established);
}

#[test]
fn p2_2_large_256k_rx_buffer_drains_500k_body_with_close_notify_and_rst() {
    // 500,000 B body with 256 KiB plaintext_rx and 256 KiB tcp_rx + close_notify + RST
    // must deliver all 500,000 bytes (no RST drop of bytes left in TCP RX buffer).
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(28)),
        TestKey::ed25519(make_seed(29)),
        "SkyuOS CA",
        &["bulk.skyuos.internal"],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    );
    let mut srv = TlsTestServer::new(&bundle, TLS13_AES_128_GCM_SHA256, KX_X25519, 28);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, make_seed(28))
        .unwrap()
        .with_min_unix_secs(NOW_UNIX_VALID)
        .with_plaintext_buffers(256 * 1024, 64 * 1024)
        .unwrap()
        .with_tcp_buffers(256 * 1024, 64 * 1024)
        .unwrap();
    let mut ep = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let tls_cfg = client_tls_cfg(&bundle.ca_cert, TLS13_AES_128_GCM_SHA256, KX_X25519);
    let sid = ep
        .connect_tls(
            "bulk.skyuos.internal",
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

    let expected: Vec<u8> = (0..500_000usize).map(|i| (i * 37 + 11) as u8).collect();
    srv.tx_plaintext.extend(expected.iter().copied());
    srv.queue_close_notify = true;

    let mut received = Vec::with_capacity(expected.len());
    let mut buf = [0u8; 16 * 1024];
    let mut sent_rst = false;
    for _ in 0..400 {
        pump(
            &mut ep,
            &mut srv,
            &mut now_ns,
            NOW_UNIX_VALID,
            2,
            &mut fault,
        );
        if !sent_rst
            && srv.tx_plaintext.is_empty()
            && srv.sent_close_notify
            && srv.outgoing_tls.is_empty()
            && srv
                .sockets
                .get_mut::<TcpSocket>(srv.tcp_handle)
                .send_queue()
                == 0
        {
            // Peer sends TCP RST only after all 500,000 bytes + close_notify have
            // arrived on the wire at the client (buffered across tcp_rx/incoming_tls/plaintext_rx).
            srv.sockets.get_mut::<TcpSocket>(srv.tcp_handle).abort();
            sent_rst = true;
            pump(
                &mut ep,
                &mut srv,
                &mut now_ns,
                NOW_UNIX_VALID,
                2,
                &mut fault,
            );
        }
        loop {
            match ep.read_plaintext(sid, &mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(P0NetError::WouldBlock) => break,
                Err(e) => panic!("unexpected truncation at {}: {e:?}", received.len()),
            }
        }
        if received.len() == expected.len() {
            break;
        }
    }
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
}

#[test]
fn shared_ip_demux_routes_napt_ports_49999_50000_60000_and_p0_60001() {
    use partition0_io::{
        DemuxDestination, PortRange, UpstreamNetDemux, DEFAULT_PORT_RANGE_END,
        DEFAULT_PORT_RANGE_START, ETH_TYPE_IPV4,
    };

    let p0_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let gw_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    let shared_ip = [192, 168, 76, 15];
    let gw_ip = [192, 168, 76, 2];

    let demux = UpstreamNetDemux::new(
        p0_mac,
        shared_ip,
        Some(gw_ip),
        Some(p0_mac),
        Some(shared_ip),
    )
    .with_agent_napt_ports(
        PortRange::new(DEFAULT_PORT_RANGE_START, DEFAULT_PORT_RANGE_END).unwrap(),
    );

    let build_tcp_reply = |dst_port: u16| -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[0..6].copy_from_slice(&p0_mac);
        frame[6..12].copy_from_slice(&gw_mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        // Minimal valid IPv4 header (IHL=5, total_len=40, proto=TCP=6).
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&gw_ip);
        frame[30..34].copy_from_slice(&shared_ip);
        // TCP header: src_port=443, dst_port=dst_port.
        frame[34..36].copy_from_slice(&443u16.to_be_bytes());
        frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
        frame[46] = 0x50; // data offset = 5 (20 bytes)
        frame
    };

    assert_eq!(
        demux.demux_frame(&build_tcp_reply(49_999)),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&build_tcp_reply(50_000)),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&build_tcp_reply(60_000)),
        DemuxDestination::AgentForwarder
    );
    assert_eq!(
        demux.demux_frame(&build_tcp_reply(60_001)),
        DemuxDestination::Partition0
    );
}
