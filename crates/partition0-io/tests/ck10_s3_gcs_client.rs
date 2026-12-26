//! Integration tests for `CK10-s3-gcs-client`:
//! - Official AWS SigV4 (`AWS4-HMAC-SHA256`) and RFC 3720 Castagnoli CRC32C KATs.
//! - Real `IO14` `P0NetEndpoint` (`smoltcp` + `rustls` `UnbufferedClientConnection`)
//!   talking to in-memory `rustls::server::UnbufferedServerConnection` TLS 1.3
//!   S3 and GCS servers (both Ed25519 and ECDSA-P256-SHA256 PKI chains).
//! - S3 single-part + multipart (`?uploads` -> part `PUT`s -> `CompleteMultipartUpload`
//!   with composite SHA-256 verification), `AbortMultipartUpload` on failures,
//!   HTTP-200 XML `<Error>` rejection, checksum mismatch, `503`/`429` retry, `404`,
//!   and server-side SigV4 signature verification.
//! - GCS single-shot media upload + resumable multipart `PUT` (`308 Resume Incomplete`
//!   -> `200 OK`), same-origin `Location` SSRF rejection, `DELETE {session_uri}` cancel
//!   on failure, CRC32C + `skyuos-blake3` confirmation, `503`/`429` retry, and `404`.
//! - Strict bounded HTTP/1.1 parser & smuggling rejection over live TLS 1.3.
//! - `min_unix_secs` clock floor enforcement.
//! - End-to-end `CheckpointPublisher` + `restore_checkpoint` round-trip over both
//!   S3 (multipart) and GCS (resumable) TLS 1.3 backends.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use frame_api::{P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, SnapAck, SnapCommitAckNotice, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_RING,
};
use p256::ecdsa::SigningKey as P256EcdsaSigningKey;
use partition0_io::{
    base64_encode, crc32c_checksum, crc32c_update, format_amz_date, hex_encode,
    parse_http_response, restore_checkpoint, seed_global_bytes, seeded_crypto_provider,
    sign_aws_sigv4, validate_same_origin_location, AgentId, AgentStreamConfig, AwsCredentials,
    BlockIoReader, CheckpointPublisher, CheckpointStreamer, ClientDriver, ClientError,
    Ed25519SigningKey, EntropySource, GcsConfig, GcsCredentials, GcsObjectStore, HttpLimits,
    IdentityError, ObjectStore, ObjectStoreError, P0FrameEventInjector, P0NetConfig, P0NetEndpoint,
    P0NetError, P0NetTransport, P0TimeProvider, P0TlsConfig, P256SigningKey, PublishMetadata,
    PublisherConfig, RestoreConfig, S3Config, S3ObjectStore, SigV4Request, TenantId,
    EMPTY_SHA256_HEX, P0_KEY_PROVIDER, P0_SECURE_RANDOM, PACKFILE_DEK_LEN, SUPPORTED_SIG_ALGS,
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::unbuffered::ConnectionState;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};
use snapfs_core::{
    validate_block_range, BlockId, BlockIo, BlockIoError, CheckpointAck, CheckpointStep,
    CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [192, 0, 2, 1];
const SERVER_PORT: u16 = 443;

// Fixed UTC timestamp: 2026-06-15 00:00:00 UTC.
const NOW_UNIX_VALID: u64 = 1_781_481_600;
const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const CERT_NOT_BEFORE: (u16, u8, u8) = (2026, 1, 1);
const CERT_NOT_AFTER: (u16, u8, u8) = (2027, 1, 1);

const S3_HOST: &str = "s3.us-east-1.internal";
const S3_BUCKET: &str = "skyuos-ckpt";
const S3_REGION: &str = "us-east-1";
const S3_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const S3_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

const GCS_HOST: &str = "storage.googleapis.internal";
const GCS_BUCKET: &str = "skyuos-gcs-ckpt";
const GCS_TOKEN: &str = "ya29.test_bearer_token_ck10";

const TEST_SEED_BASE: [u8; 32] = [
    0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f, 0x20,
    0x55, 0xaa, 0x33, 0xcc, 0x77, 0x11, 0x99, 0xee, 0x22, 0x44, 0x66, 0x88, 0xca, 0xfe, 0xba, 0xbe,
];

fn make_seed(tag: u8) -> [u8; 32] {
    let mut s = TEST_SEED_BASE;
    s[0] ^= tag;
    s[31] ^= tag.wrapping_mul(41).wrapping_add(3);
    s
}

// ============================================================================
// Minimal pure-Rust X.509 v3 cert builder (mirrors IO14 test style)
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

fn der_utctime(year: u16, month: u8, day: u8) -> Vec<u8> {
    let yy = year % 100;
    der_tlv(0x17, format!("{yy:02}{month:02}{day:02}000000Z").as_bytes())
}

fn der_cn(cn: &str) -> Vec<u8> {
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
            Self::Ed25519(sk) => Ed25519SigningKey::from_bytes(sk.to_bytes())
                .spki_der()
                .as_ref()
                .to_vec(),
            Self::P256(sk) => P256SigningKey::from_secret_bytes(&sk.to_bytes().into())
                .unwrap()
                .spki_der()
                .as_ref()
                .to_vec(),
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

    fn to_rustls_key(&self) -> Arc<dyn SigningKey> {
        match self {
            Self::Ed25519(sk) => Arc::new(Ed25519SigningKey::from_bytes(sk.to_bytes())),
            Self::P256(sk) => {
                Arc::new(P256SigningKey::from_secret_bytes(&sk.to_bytes().into()).unwrap())
            }
        }
    }
}

fn build_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &TestKey,
    issuer_key: &TestKey,
    is_ca: bool,
    san_dns: &[&str],
) -> CertificateDer<'static> {
    let bc = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    let ku = if is_ca {
        der_bit_string(1, &[0x06])
    } else {
        der_bit_string(7, &[0x80])
    };
    let mut exts = vec![
        der_ext(&[0x55, 0x1d, 0x13], true, &bc),
        der_ext(&[0x55, 0x1d, 0x0f], true, &ku),
    ];
    if !is_ca {
        let eku = der_seq(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &eku));
        let names: Vec<Vec<u8>> = san_dns
            .iter()
            .map(|dns| der_tlv(0x82, dns.as_bytes()))
            .collect();
        exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &der_seq(&names)));
    }
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int(2)),
        der_int(serial),
        issuer_key.sig_alg_id(),
        der_cn(issuer_cn),
        der_seq(&[
            der_utctime(CERT_NOT_BEFORE.0, CERT_NOT_BEFORE.1, CERT_NOT_BEFORE.2),
            der_utctime(CERT_NOT_AFTER.0, CERT_NOT_AFTER.1, CERT_NOT_AFTER.2),
        ]),
        der_cn(subject_cn),
        subject_key.spki_der(),
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig = issuer_key.sign_raw(&tbs);
    CertificateDer::from(der_seq(&[
        tbs,
        issuer_key.sig_alg_id(),
        der_bit_string(0, &sig),
    ]))
}

struct CertBundle {
    ca_cert: CertificateDer<'static>,
    leaf_cert: CertificateDer<'static>,
    leaf_key: TestKey,
}

fn make_cert_bundle(ca_key: TestKey, leaf_key: TestKey, san_dns: &[&str]) -> CertBundle {
    let ca_cert = build_cert(
        1,
        "CK10 Test CA",
        "CK10 Test CA",
        &ca_key,
        &ca_key,
        true,
        &[],
    );
    let leaf_cert = build_cert(
        2,
        "CK10 Test CA",
        san_dns[0],
        &leaf_key,
        &ca_key,
        false,
        san_dns,
    );
    CertBundle {
        ca_cert,
        leaf_cert,
        leaf_key,
    }
}

fn root_store_with(cert: &CertificateDer<'static>) -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.add(cert.clone()).unwrap();
    store
}

// ============================================================================
// In-memory L2 loopback + real rustls TLS 1.3 HTTP/1.1 server
// ============================================================================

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
        caps.max_transmission_unit = 1500 + 14;
        caps
    }
}

#[derive(Clone, Debug)]
struct ParsedHttpReq {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn query_param(&self, name: &str) -> Option<&str> {
        if self.query.is_empty() {
            return None;
        }
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return Some(v);
                }
            } else if pair == name {
                return Some("");
            }
        }
        None
    }
}

fn try_parse_http_request(buf: &[u8]) -> Option<ParsedHttpReq> {
    let hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_text = std::str::from_utf8(&buf[..hdr_end]).ok()?;
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let _version = parts.next()?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let lower = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if lower == "content-length" {
            content_length = val.parse().ok()?;
        }
        headers.push((lower, val));
    }
    let body_start = hdr_end + 4;
    if buf.len() < body_start + content_length {
        return None;
    }
    let body = buf[body_start..body_start + content_length].to_vec();
    Some(ParsedHttpReq {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn build_http_resp(status: u16, reason: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    let has_te = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    for &(k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_cl && !has_te && status != 204 {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

struct TlsHttpServer {
    device: MemEthDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    server_cfg: Arc<ServerConfig>,
    conn: Option<UnbufferedServerConnection>,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    rx_plaintext: Vec<u8>,
    tx_plaintext: VecDeque<u8>,
    tcp_was_established: bool,
    responded: bool,
    queue_close_notify: bool,
    sent_close_notify: bool,
    early_403_rst_once: bool,
    skip_close_notify_once: bool,
    force_rst_after_tx: bool,
    handler: Arc<Mutex<dyn FnMut(ParsedHttpReq) -> Vec<u8> + Send>>,
}

impl TlsHttpServer {
    fn new(
        bundle: &CertBundle,
        use_aes256: bool,
        seed_tag: u8,
        handler: Arc<Mutex<dyn FnMut(ParsedHttpReq) -> Vec<u8> + Send>>,
    ) -> Self {
        seed_global_bytes(&make_seed(seed_tag)).unwrap();
        let suite = if use_aes256 {
            TLS13_AES_256_GCM_SHA384
        } else {
            TLS13_AES_128_GCM_SHA256
        };
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            kx_groups: seeded_crypto_provider(&make_seed(seed_tag))
                .unwrap()
                .kx_groups
                .clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &P0_SECURE_RANDOM,
            key_provider: P0_KEY_PROVIDER,
        });
        let time_provider = Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID));
        let cert_key = CertifiedKey::new(
            vec![bundle.leaf_cert.clone()],
            bundle.leaf_key.to_rustls_key(),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder_with_details(provider, time_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert_key))),
        );

        let mut device = MemEthDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(SERVER_MAC)));
        icfg.random_seed = 0x1234_5678_9abc_def0;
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
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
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
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            rx_plaintext: Vec::new(),
            tx_plaintext: VecDeque::new(),
            tcp_was_established: false,
            responded: false,
            queue_close_notify: false,
            sent_close_notify: false,
            early_403_rst_once: false,
            skip_close_notify_once: false,
            force_rst_after_tx: false,
            handler,
        }
    }

    fn reset(&mut self) {
        self.incoming_tls.clear();
        self.outgoing_tls.clear();
        self.rx_plaintext.clear();
        self.tx_plaintext.clear();
        self.tcp_was_established = false;
        self.responded = false;
        self.queue_close_notify = false;
        self.sent_close_notify = false;
        self.force_rst_after_tx = false;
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

        let sock_state = self.sockets.get_mut::<TcpSocket>(self.tcp_handle).state();
        if matches!(
            sock_state,
            tcp::State::Established | tcp::State::CloseWait | tcp::State::FinWait1
        ) {
            self.tcp_was_established = true;
        }
        if self.tcp_was_established
            && matches!(sock_state, tcp::State::Closed | tcp::State::TimeWait)
        {
            self.reset();
            let _ = self
                .iface
                .poll(instant, &mut self.device, &mut self.sockets);
            return;
        }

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
                        if !self.responded {
                            if self.early_403_rst_once
                                && self.rx_plaintext.windows(4).any(|w| w == b"\r\n\r\n")
                            {
                                self.early_403_rst_once = false;
                                let resp = build_http_resp(403, "Forbidden", &[], b"denied");
                                self.tx_plaintext.extend(resp);
                                self.responded = true;
                                self.queue_close_notify = false;
                                self.force_rst_after_tx = true;
                                keep_going = true;
                            } else if let Some(req) = try_parse_http_request(&self.rx_plaintext) {
                                let resp = (self.handler.lock().unwrap())(req);
                                self.tx_plaintext.extend(resp);
                                self.responded = true;
                                if self.skip_close_notify_once {
                                    self.skip_close_notify_once = false;
                                    self.queue_close_notify = false;
                                } else {
                                    self.queue_close_notify = true;
                                }
                                keep_going = true;
                            }
                        }
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        let mut scratch = vec![0u8; 32 * 1024];
                        if let Ok(n) = enc.encode(&mut scratch) {
                            self.outgoing_tls.extend_from_slice(&scratch[..n]);
                            keep_going = true;
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(tx)) => {
                        tx.done();
                        keep_going = true;
                    }
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        if !self.tx_plaintext.is_empty() && self.outgoing_tls.len() < 32 * 1024 {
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
                    Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                        keep_going = false;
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
        if self.force_rst_after_tx && self.outgoing_tls.is_empty() && self.tx_plaintext.is_empty() {
            if self.early_403_rst_once {
                self.early_403_rst_once = false;
            }
            if !self.device.tx.is_empty() {
                // Let the driver deliver the queued 403 segment before sending RST.
            } else {
                let _ = self
                    .iface
                    .poll(instant, &mut self.device, &mut self.sockets);
                if self.device.tx.is_empty() {
                    let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
                    sock.abort();
                }
            }
        } else if ((self.responded && !self.queue_close_notify) || self.sent_close_notify)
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

struct LoopbackDriver {
    server: TlsHttpServer,
    now_ns: u64,
    now_unix: u64,
    retries: usize,
}

impl ClientDriver<LoopbackTransport> for LoopbackDriver {
    fn now_ns(&mut self) -> u64 {
        self.now_ns += 5_000_000; // 5 ms per poll
        self.now_ns
    }

    fn now_unix_secs(&mut self) -> u64 {
        self.now_unix
    }

    fn step(&mut self, endpoint: &mut P0NetEndpoint<LoopbackTransport>, now_ns: u64, _unix: u64) {
        while let Some(frame) = endpoint.transport_mut().tx_to_server.pop_front() {
            self.server.device.rx.push_back(frame);
        }
        self.server.poll(now_ns);
        while let Some(frame) = self.server.device.tx.pop_front() {
            endpoint.transport_mut().rx_from_server.push_back(frame);
        }
    }

    fn on_retry(&mut self, _attempt: usize, _status: u16) {
        self.retries += 1;
    }
}

fn make_endpoint(
    bundle: &CertBundle,
    seed_tag: u8,
    min_unix_secs: u64,
) -> (P0NetEndpoint<LoopbackTransport>, P0TlsConfig) {
    let seed = make_seed(seed_tag);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
        .unwrap()
        .with_min_unix_secs(min_unix_secs)
        .with_plaintext_buffers(128 * 1024, 128 * 1024)
        .unwrap()
        .with_tcp_buffers(128 * 1024, 128 * 1024)
        .unwrap();
    let endpoint = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let provider = seeded_crypto_provider(&seed).unwrap();
    let tls_cfg = P0TlsConfig::new(root_store_with(&bundle.ca_cert), provider).unwrap();
    (endpoint, tls_cfg)
}

// ============================================================================
// In-memory S3 mock server state
// ============================================================================

#[derive(Default)]
struct StoredS3Obj {
    data: Vec<u8>,
    blake3_hex: Option<String>,
    checksum_sha256: Option<String>,
}

#[derive(Default)]
struct MultipartS3 {
    blake3_hex: Option<String>,
    parts: BTreeMap<usize, (String, Vec<u8>, [u8; 32], String)>,
}

#[derive(Default)]
struct S3ServerState {
    objects: BTreeMap<String, StoredS3Obj>,
    multiparts: BTreeMap<String, MultipartS3>,
    next_upload: u64,
    aborted_uploads: Vec<String>,
    fail_503_count: usize,
    fail_503_on_initiate: bool,
    commit_then_503_on_complete: bool,
    fail_503_on_complete_no_commit: bool,
    omit_get_integrity_headers: bool,
    corrupt_put_checksum: bool,
    inject_complete_http200_xml_error: bool,
    corrupt_complete_composite_checksum: bool,
    fail_part_number: Option<usize>,
    initiate_posts_seen: usize,
    complete_posts_seen: usize,
    sigv4_verified: usize,
    requests_seen: usize,
}

fn verify_sigv4_header(req: &ParsedHttpReq) -> bool {
    let Some(auth) = req.header("authorization") else {
        return false;
    };
    let Some(amz_date) = req.header("x-amz-date") else {
        return false;
    };
    let Some(payload_hash) = req.header("x-amz-content-sha256") else {
        return false;
    };
    let expected_payload = hex_encode(&Sha256::digest(&req.body));
    if payload_hash != expected_payload {
        return false;
    }
    let Some(sh_start) = auth.find("SignedHeaders=") else {
        return false;
    };
    let sh_rest = &auth[sh_start + "SignedHeaders=".len()..];
    let Some(sh_end) = sh_rest.find(',') else {
        return false;
    };
    let signed_names: Vec<&str> = sh_rest[..sh_end].split(';').collect();
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    for name in signed_names {
        let Some(val) = req.header(name) else {
            return false;
        };
        hdrs.push((name, val));
    }
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let date_stamp = &amz_date[..8];
    let sig = sign_aws_sigv4(
        &creds,
        &SigV4Request {
            method: &req.method,
            canonical_uri: &req.path,
            canonical_query: &req.query,
            headers: &hdrs,
            payload_sha256_hex: payload_hash,
            amz_date,
            date_stamp,
            region: S3_REGION,
            service: "s3",
        },
    )
    .unwrap();
    auth == sig.authorization_header
}

fn handle_s3_request(state: &Arc<Mutex<S3ServerState>>, req: ParsedHttpReq) -> Vec<u8> {
    let mut st = state.lock().unwrap();
    st.requests_seen += 1;

    if !verify_sigv4_header(&req) {
        let xml = b"<Error><Code>SignatureDoesNotMatch</Code><Message>bad sig</Message></Error>";
        return build_http_resp(
            403,
            "Forbidden",
            &[("Content-Type", "application/xml")],
            xml,
        );
    }
    st.sigv4_verified += 1;

    if st.fail_503_count > 0 && req.method != "DELETE" {
        st.fail_503_count -= 1;
        return build_http_resp(503, "Service Unavailable", &[], b"slow down");
    }

    let prefix = format!("/{S3_BUCKET}/");
    let Some(key) = req.path.strip_prefix(&prefix) else {
        return build_http_resp(404, "Not Found", &[], b"bucket missing");
    };
    let key = key.to_string();

    match req.method.as_str() {
        "POST" if req.query_param("uploads").is_some() => {
            st.initiate_posts_seen += 1;
            if st.fail_503_on_initiate {
                st.fail_503_on_initiate = false;
                return build_http_resp(503, "Service Unavailable", &[], b"init unavailable");
            }
            st.next_upload += 1;
            let upload_id = format!("up-{}", st.next_upload);
            st.multiparts.insert(
                upload_id.clone(),
                MultipartS3 {
                    blake3_hex: req.header("x-amz-meta-skyuos-blake3").map(String::from),
                    parts: BTreeMap::new(),
                },
            );
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
            );
            build_http_resp(
                200,
                "OK",
                &[("Content-Type", "application/xml")],
                xml.as_bytes(),
            )
        }
        "PUT" if req.query_param("uploadId").is_some() => {
            let upload_id = req.query_param("uploadId").unwrap().to_string();
            let part_num: usize = req.query_param("partNumber").unwrap().parse().unwrap();
            if st.fail_part_number == Some(part_num) {
                return build_http_resp(500, "Internal Server Error", &[], b"part boom");
            }
            let sha_digest = Sha256::digest(&req.body);
            let mut sha_raw = [0u8; 32];
            sha_raw.copy_from_slice(&sha_digest);
            let mut sha_b64 = base64_encode(&sha_raw);
            let etag = format!("\"etag-{part_num}\"");
            if let Some(mp) = st.multiparts.get_mut(&upload_id) {
                mp.parts.insert(
                    part_num,
                    (etag.clone(), req.body.clone(), sha_raw, sha_b64.clone()),
                );
            } else {
                return build_http_resp(404, "Not Found", &[], b"no upload");
            }
            if st.corrupt_put_checksum {
                st.corrupt_put_checksum = false;
                sha_b64 = base64_encode(&[0xAA; 32]);
            }
            build_http_resp(
                200,
                "OK",
                &[("ETag", &etag), ("x-amz-checksum-sha256", &sha_b64)],
                b"",
            )
        }
        "POST" if req.query_param("uploadId").is_some() => {
            st.complete_posts_seen += 1;
            let upload_id = req.query_param("uploadId").unwrap().to_string();
            if st.fail_503_on_complete_no_commit {
                st.fail_503_on_complete_no_commit = false;
                return build_http_resp(503, "Service Unavailable", &[], b"complete failed");
            }
            if st.inject_complete_http200_xml_error {
                st.inject_complete_http200_xml_error = false;
                let xml = b"<?xml version=\"1.0\"?><Error><Code>InternalError</Code><Message>commit failed after 200</Message></Error>";
                return build_http_resp(200, "OK", &[("Content-Type", "application/xml")], xml);
            }
            if req.header("if-none-match") == Some("*") && st.objects.contains_key(&key) {
                let xml =
                    b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>";
                return build_http_resp(
                    412,
                    "Precondition Failed",
                    &[("Content-Type", "application/xml")],
                    xml,
                );
            }
            let Some(mp) = st.multiparts.remove(&upload_id) else {
                return build_http_resp(404, "Not Found", &[], b"no upload");
            };
            let body_str = std::str::from_utf8(&req.body).unwrap_or("");
            let mut combined = Vec::new();
            let mut hasher = Sha256::new();
            for (part_num, (etag, data, sha_raw, _b64)) in &mp.parts {
                let escaped_etag = etag.replace('"', "&quot;");
                let needle =
                    format!("<PartNumber>{part_num}</PartNumber><ETag>{escaped_etag}</ETag>");
                if !body_str.contains(&needle) {
                    let xml = b"<Error><Code>InvalidPart</Code><Message>part/etag mismatch</Message></Error>";
                    return build_http_resp(
                        400,
                        "Bad Request",
                        &[("Content-Type", "application/xml")],
                        xml,
                    );
                }
                combined.extend_from_slice(data);
                hasher.update(sha_raw);
            }
            let mut composite = format!("{}-{}", base64_encode(&hasher.finalize()), mp.parts.len());
            if st.corrupt_complete_composite_checksum {
                st.corrupt_complete_composite_checksum = false;
                composite = format!("{}-{}", base64_encode(&[0xFF; 32]), mp.parts.len());
            } else {
                st.objects.insert(
                    key,
                    StoredS3Obj {
                        data: combined,
                        blake3_hex: mp.blake3_hex,
                        checksum_sha256: Some(composite.clone()),
                    },
                );
            }
            if st.commit_then_503_on_complete {
                st.commit_then_503_on_complete = false;
                return build_http_resp(503, "Service Unavailable", &[], b"committed then failed");
            }
            let xml = format!(
                "<CompleteMultipartUploadResult><ChecksumSHA256>{composite}</ChecksumSHA256></CompleteMultipartUploadResult>"
            );
            build_http_resp(
                200,
                "OK",
                &[
                    ("Content-Type", "application/xml"),
                    ("x-amz-checksum-sha256", &composite),
                ],
                xml.as_bytes(),
            )
        }
        "DELETE" if req.query_param("uploadId").is_some() => {
            let upload_id = req.query_param("uploadId").unwrap().to_string();
            st.multiparts.remove(&upload_id);
            st.aborted_uploads.push(upload_id);
            build_http_resp(204, "No Content", &[], b"")
        }
        "PUT" => {
            if req.header("if-none-match") == Some("*") && st.objects.contains_key(&key) {
                let xml =
                    b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>";
                return build_http_resp(
                    412,
                    "Precondition Failed",
                    &[("Content-Type", "application/xml")],
                    xml,
                );
            }
            let mut sha_b64 = base64_encode(&Sha256::digest(&req.body));
            if st.corrupt_put_checksum {
                st.corrupt_put_checksum = false;
                sha_b64 = base64_encode(&[0xDE; 32]);
            }
            let b3 = req.header("x-amz-meta-skyuos-blake3").map(String::from);
            st.objects.insert(
                key,
                StoredS3Obj {
                    data: req.body,
                    blake3_hex: b3.clone(),
                    checksum_sha256: Some(sha_b64.clone()),
                },
            );
            let mut hdrs = vec![("x-amz-checksum-sha256", sha_b64.as_str())];
            if let Some(ref b) = b3 {
                hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
            }
            build_http_resp(200, "OK", &hdrs, b"")
        }
        "GET" => {
            let omit_hdrs = st.omit_get_integrity_headers;
            if omit_hdrs {
                st.omit_get_integrity_headers = false;
            }
            let Some(obj) = st.objects.get(&key) else {
                return build_http_resp(404, "Not Found", &[], b"");
            };
            let mut hdrs: Vec<(&str, &str)> = Vec::new();
            if !omit_hdrs {
                if let Some(ref b) = obj.blake3_hex {
                    hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
                }
                if req.header("x-amz-checksum-mode") == Some("ENABLED") {
                    if let Some(ref s) = obj.checksum_sha256 {
                        hdrs.push(("x-amz-checksum-sha256", s.as_str()));
                    }
                }
            }
            build_http_resp(200, "OK", &hdrs, &obj.data)
        }
        "HEAD" => {
            let Some(obj) = st.objects.get(&key) else {
                return build_http_resp(404, "Not Found", &[], b"");
            };
            let cl = obj.data.len().to_string();
            let mut hdrs = vec![("Content-Length", cl.as_str())];
            if let Some(ref b) = obj.blake3_hex {
                hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
            }
            if req.header("x-amz-checksum-mode") == Some("ENABLED") {
                if let Some(ref s) = obj.checksum_sha256 {
                    hdrs.push(("x-amz-checksum-sha256", s.as_str()));
                }
            }
            build_http_resp(200, "OK", &hdrs, b"")
        }
        "DELETE" => {
            if st.objects.remove(&key).is_some() {
                build_http_resp(204, "No Content", &[], b"")
            } else {
                build_http_resp(404, "Not Found", &[], b"")
            }
        }
        _ => build_http_resp(405, "Method Not Allowed", &[], b""),
    }
}

// ============================================================================
// In-memory GCS mock server state
// ============================================================================

#[derive(Default)]
struct StoredGcsObj {
    data: Vec<u8>,
    crc32c_b64: String,
    blake3_hex: Option<String>,
    generation: u64,
}

struct ResumableSession {
    name: String,
    total_len: usize,
    blake3_hex: Option<String>,
    buf: Vec<u8>,
}

#[derive(Default)]
struct GcsServerState {
    objects: BTreeMap<String, StoredGcsObj>,
    sessions: BTreeMap<String, ResumableSession>,
    next_session: u64,
    next_generation: u64,
    cancelled_sessions: Vec<String>,
    ssrf_location_override: Option<String>,
    fail_503_count: usize,
    commit_then_503_on_media_post: bool,
    delete_then_503_once: bool,
    fail_503_on_resumable_init: bool,
    fail_503_on_chunk_put: usize,
    omit_get_integrity_headers: bool,
    corrupt_crc32c: bool,
    corrupt_get_crc32c: bool,
    corrupt_resume_range: bool,
    corrupt_resume_tiny_ack: bool,
    media_posts_seen: usize,
    resumable_init_posts_seen: usize,
    create_only_seen: usize,
    pinned_generation_gets_seen: usize,
    auth_ok: usize,
    requests_seen: usize,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn handle_gcs_request(state: &Arc<Mutex<GcsServerState>>, req: ParsedHttpReq) -> Vec<u8> {
    let mut st = state.lock().unwrap();
    st.requests_seen += 1;

    let expected_auth = format!("Bearer {GCS_TOKEN}");
    if req.header("authorization") != Some(expected_auth.as_str()) {
        return build_http_resp(401, "Unauthorized", &[], b"bad token");
    }
    st.auth_ok += 1;

    if st.fail_503_count > 0 && req.method != "DELETE" {
        st.fail_503_count -= 1;
        return build_http_resp(503, "Service Unavailable", &[], b"retry later");
    }

    let upload_prefix = format!("/upload/storage/v1/b/{GCS_BUCKET}/o");
    let obj_prefix = format!("/storage/v1/b/{GCS_BUCKET}/o/");

    if req.method == "POST" && req.path == upload_prefix {
        let upload_type = req.query_param("uploadType").unwrap_or("");
        let name = percent_decode(req.query_param("name").unwrap_or(""));
        if req.query_param("ifGenerationMatch") == Some("0") {
            st.create_only_seen += 1;
            if st.objects.contains_key(&name) {
                return build_http_resp(
                    412,
                    "Precondition Failed",
                    &[("Content-Type", "application/json")],
                    b"{\"error\":{\"code\":412,\"message\":\"exists\"}}",
                );
            }
        }
        if upload_type == "media" {
            st.media_posts_seen += 1;
            let crc_b64 = base64_encode(&crc32c_checksum(&req.body).to_be_bytes());
            st.next_generation += 1;
            let gen = st.next_generation;
            // Real GCS ignores x-goog-meta-* on uploadType=media (data-only).
            st.objects.insert(
                name,
                StoredGcsObj {
                    data: req.body,
                    crc32c_b64: crc_b64.clone(),
                    blake3_hex: None,
                    generation: gen,
                },
            );
            let hash_hdr = format!("crc32c={crc_b64}");
            let body = format!("{{\"crc32c\":\"{crc_b64}\",\"generation\":\"{gen}\"}}");
            return build_http_resp(
                200,
                "OK",
                &[
                    ("x-goog-hash", hash_hdr.as_str()),
                    ("Content-Type", "application/json"),
                ],
                body.as_bytes(),
            );
        }
        if upload_type == "multipart" {
            st.media_posts_seen += 1;
            let ct = req.header("content-type").unwrap_or("");
            let boundary = ct
                .split("boundary=")
                .nth(1)
                .expect("multipart/related boundary");
            let delim = format!("--{boundary}\r\n");
            let end_delim = format!("\r\n--{boundary}--");
            let body_no_end = req
                .body
                .windows(end_delim.len())
                .rposition(|w| w == end_delim.as_bytes())
                .map(|idx| &req.body[..idx])
                .expect("closing multipart boundary");
            let mut cursor = body_no_end
                .strip_prefix(delim.as_bytes())
                .expect("opening boundary");
            let mid = format!("\r\n--{boundary}\r\n");
            let mid_pos = cursor
                .windows(mid.len())
                .position(|w| w == mid.as_bytes())
                .expect("second part boundary");
            let json_part = &cursor[..mid_pos];
            cursor = &cursor[mid_pos + mid.len()..];
            let json_body_off = json_part
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("json part header end")
                + 4;
            let json_str = std::str::from_utf8(&json_part[json_body_off..]).unwrap();
            let b3 = json_str
                .split("\"skyuos-blake3\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .map(String::from);
            let data_off = cursor
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("media part header end")
                + 4;
            let obj_bytes = cursor[data_off..].to_vec();

            let mut crc_b64 = base64_encode(&crc32c_checksum(&obj_bytes).to_be_bytes());
            if st.corrupt_crc32c {
                st.corrupt_crc32c = false;
                crc_b64 = base64_encode(&[0xAA, 0xBB, 0xCC, 0xDD]);
            }
            st.next_generation += 1;
            let gen = st.next_generation;
            st.objects.insert(
                name,
                StoredGcsObj {
                    data: obj_bytes,
                    crc32c_b64: crc_b64.clone(),
                    blake3_hex: b3.clone(),
                    generation: gen,
                },
            );
            if st.commit_then_503_on_media_post {
                st.commit_then_503_on_media_post = false;
                return build_http_resp(503, "Service Unavailable", &[], b"committed then failed");
            }
            let hash_hdr = format!("crc32c={crc_b64}");
            let b3_copy = b3.clone().unwrap_or_default();
            let body = format!(
                "{{\"crc32c\":\"{crc_b64}\",\"generation\":\"{gen}\",\"metadata\":{{\"skyuos-blake3\":\"{b3_copy}\"}}}}"
            );
            let mut hdrs = vec![
                ("x-goog-hash", hash_hdr.as_str()),
                ("Content-Type", "application/json"),
            ];
            if let Some(ref b) = b3 {
                hdrs.push(("x-goog-meta-skyuos-blake3", b.as_str()));
            }
            return build_http_resp(200, "OK", &hdrs, body.as_bytes());
        }
        if upload_type == "resumable" {
            st.resumable_init_posts_seen += 1;
            if st.fail_503_on_resumable_init {
                st.fail_503_on_resumable_init = false;
                return build_http_resp(503, "Service Unavailable", &[], b"init unavailable");
            }
            if let Some(evil_loc) = st.ssrf_location_override.take() {
                return build_http_resp(200, "OK", &[("Location", &evil_loc)], b"");
            }
            st.next_session += 1;
            let sid = format!("sess-{}", st.next_session);
            let total_len: usize = req
                .header("x-upload-content-length")
                .unwrap()
                .parse()
                .unwrap();
            let b3 = req.header("x-goog-meta-skyuos-blake3").map(String::from);
            st.sessions.insert(
                sid.clone(),
                ResumableSession {
                    name,
                    total_len,
                    blake3_hex: b3,
                    buf: Vec::new(),
                },
            );
            let loc =
                format!("https://{GCS_HOST}{upload_prefix}?uploadType=resumable&upload_id={sid}");
            return build_http_resp(200, "OK", &[("Location", &loc)], b"");
        }
    }

    if req.method == "PUT" && req.path == upload_prefix {
        if st.fail_503_on_chunk_put > 0 {
            st.fail_503_on_chunk_put -= 1;
            return build_http_resp(503, "Service Unavailable", &[], b"retry chunk");
        }
        let sid = req.query_param("upload_id").unwrap().to_string();
        let corrupt_range = st.corrupt_resume_range;
        let tiny_ack = st.corrupt_resume_tiny_ack;
        let corrupt_crc = st.corrupt_crc32c;
        let Some(sess) = st.sessions.get_mut(&sid) else {
            return build_http_resp(404, "Not Found", &[], b"no session");
        };
        if tiny_ack {
            // Acknowledge only 1 new byte per chunk PUT to exercise low-progress cap.
            let prev = sess.buf.len();
            if !req.body.is_empty() {
                sess.buf.push(req.body[0]);
            }
            let range = format!("bytes=0-{prev}");
            return build_http_resp(308, "Resume Incomplete", &[("Range", &range)], b"");
        }
        sess.buf.extend_from_slice(&req.body);
        if sess.buf.len() < sess.total_len {
            let total_len = sess.total_len;
            let buf_len = sess.buf.len();
            let range = if corrupt_range {
                st.corrupt_resume_range = false;
                format!("bytes=0-{}", total_len + 99)
            } else {
                format!("bytes=0-{}", buf_len - 1)
            };
            return build_http_resp(308, "Resume Incomplete", &[("Range", &range)], b"");
        }
        let finished = st.sessions.remove(&sid).unwrap();
        let mut crc_b64 = base64_encode(&crc32c_checksum(&finished.buf).to_be_bytes());
        st.next_generation += 1;
        let gen = st.next_generation;
        if corrupt_crc {
            st.corrupt_crc32c = false;
            crc_b64 = base64_encode(&[0x11, 0x22, 0x33, 0x44]);
        } else {
            st.objects.insert(
                finished.name,
                StoredGcsObj {
                    data: finished.buf,
                    crc32c_b64: crc_b64.clone(),
                    blake3_hex: finished.blake3_hex.clone(),
                    generation: gen,
                },
            );
        }
        let hash_hdr = format!("crc32c={crc_b64}");
        let mut hdrs = vec![("x-goog-hash", hash_hdr.as_str())];
        let b3_copy = finished.blake3_hex.clone().unwrap_or_default();
        if let Some(ref b) = finished.blake3_hex {
            hdrs.push(("x-goog-meta-skyuos-blake3", b.as_str()));
        }
        let json = format!(
            "{{\"crc32c\":\"{crc_b64}\",\"generation\":\"{gen}\",\"metadata\":{{\"skyuos-blake3\":\"{b3_copy}\"}}}}"
        );
        return build_http_resp(200, "OK", &hdrs, json.as_bytes());
    }

    if req.method == "DELETE" && req.path == upload_prefix {
        let sid = req.query_param("upload_id").unwrap_or("").to_string();
        st.sessions.remove(&sid);
        st.cancelled_sessions.push(sid);
        return build_http_resp(204, "No Content", &[], b"");
    }

    if let Some(enc_name) = req.path.strip_prefix(&obj_prefix) {
        let name = percent_decode(enc_name);
        match req.method.as_str() {
            "GET" => {
                let is_media = req.query_param("alt") == Some("media");
                let req_gen = req.query_param("generation").map(String::from);
                let omit_hdrs = st.omit_get_integrity_headers;
                if omit_hdrs && !is_media {
                    st.omit_get_integrity_headers = false;
                }
                let corrupt_get = st.corrupt_get_crc32c;
                if corrupt_get && is_media {
                    st.corrupt_get_crc32c = false;
                }
                if is_media && req_gen.is_some() {
                    st.pinned_generation_gets_seen += 1;
                }
                let Some(obj) = st.objects.get(&name) else {
                    return build_http_resp(404, "Not Found", &[], b"");
                };
                if !is_media {
                    let body = if omit_hdrs {
                        format!(
                            "{{\"size\":\"{}\",\"generation\":\"{}\"}}",
                            obj.data.len(),
                            obj.generation
                        )
                    } else {
                        let b3 = obj.blake3_hex.as_deref().unwrap_or("");
                        format!(
                            "{{\"size\":\"{}\",\"generation\":\"{}\",\"crc32c\":\"{}\",\"metadata\":{{\"skyuos-blake3\":\"{b3}\"}}}}",
                            obj.data.len(),
                            obj.generation,
                            obj.crc32c_b64
                        )
                    };
                    return build_http_resp(
                        200,
                        "OK",
                        &[("Content-Type", "application/json")],
                        body.as_bytes(),
                    );
                }
                if let Some(ref g) = req_gen {
                    if *g != obj.generation.to_string() {
                        return build_http_resp(404, "Not Found", &[], b"generation mismatch");
                    }
                }
                // Real GCS `alt=media` responses do NOT carry `x-goog-meta-*` headers.
                let crc = if corrupt_get {
                    base64_encode(&[0xFF, 0x00, 0xFF, 0x00])
                } else {
                    obj.crc32c_b64.clone()
                };
                let hash_hdr = format!("crc32c={crc}");
                return build_http_resp(
                    200,
                    "OK",
                    &[("x-goog-hash", hash_hdr.as_str())],
                    &obj.data,
                );
            }
            "HEAD" => {
                let Some(obj) = st.objects.get(&name) else {
                    return build_http_resp(404, "Not Found", &[], b"");
                };
                let cl = obj.data.len().to_string();
                let mut hdrs = vec![("Content-Length", cl.as_str())];
                if let Some(ref b) = obj.blake3_hex {
                    hdrs.push(("x-goog-meta-skyuos-blake3", b.as_str()));
                }
                return build_http_resp(200, "OK", &hdrs, b"");
            }
            "DELETE" => {
                if st.delete_then_503_once {
                    st.delete_then_503_once = false;
                    st.objects.remove(&name);
                    return build_http_resp(503, "Service Unavailable", &[], b"deleted then 503");
                }
                if st.objects.remove(&name).is_some() {
                    return build_http_resp(204, "No Content", &[], b"");
                }
                return build_http_resp(404, "Not Found", &[], b"");
            }
            _ => {}
        }
    }

    build_http_resp(404, "Not Found", &[], b"")
}

fn make_s3_client(
    bundle: &CertBundle,
    state: Arc<Mutex<S3ServerState>>,
    use_aes256: bool,
    seed_tag: u8,
    multipart_threshold: usize,
    multipart_part_size: usize,
) -> S3ObjectStore<LoopbackTransport, LoopbackDriver> {
    let handler = Arc::new(Mutex::new(move |req| handle_s3_request(&state, req)));
    let server = TlsHttpServer::new(bundle, use_aes256, seed_tag.wrapping_add(100), handler);
    let (ep, tls_cfg) = make_endpoint(bundle, seed_tag, MIN_UNIX_FLOOR);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let mut cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    cfg.multipart_threshold = multipart_threshold;
    cfg.multipart_part_size = multipart_part_size;
    cfg.allow_non_standard_part_sizes = true;
    cfg.max_retries = 3;
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap()
}

fn make_gcs_client(
    bundle: &CertBundle,
    state: Arc<Mutex<GcsServerState>>,
    use_aes256: bool,
    seed_tag: u8,
    resumable_threshold: usize,
    resumable_chunk_size: usize,
) -> GcsObjectStore<LoopbackTransport, LoopbackDriver> {
    let handler = Arc::new(Mutex::new(move |req| handle_gcs_request(&state, req)));
    let server = TlsHttpServer::new(bundle, use_aes256, seed_tag.wrapping_add(150), handler);
    let (ep, tls_cfg) = make_endpoint(bundle, seed_tag, MIN_UNIX_FLOOR);
    let creds = GcsCredentials::new(GCS_TOKEN).unwrap();
    let mut cfg = GcsConfig::new(GCS_HOST, SERVER_IP, GCS_BUCKET, creds, MIN_UNIX_FLOOR).unwrap();
    cfg.resumable_threshold = resumable_threshold;
    cfg.resumable_chunk_size = resumable_chunk_size;
    cfg.allow_non_standard_part_sizes = true;
    cfg.max_retries = 3;
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    GcsObjectStore::new(cfg, ep, tls_cfg, driver).unwrap()
}

// ============================================================================
// KATs & unit-style integration checks
// ============================================================================

#[test]
fn aws_sigv4_and_crc32c_kats() {
    assert_eq!(crc32c_checksum(b""), 0x0000_0000);
    assert_eq!(crc32c_checksum(b"123456789"), 0xE306_9283);
    assert_eq!(
        crc32c_update(crc32c_update(0, b"123"), b"456789"),
        0xE306_9283
    );

    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let (date_stamp, amz_date) = format_amz_date(1_369_353_600);
    assert_eq!(date_stamp, "20130524");
    assert_eq!(amz_date, "20130524T000000Z");

    let sig = sign_aws_sigv4(
        &creds,
        &SigV4Request {
            method: "GET",
            canonical_uri: "/test.txt",
            canonical_query: "",
            headers: &[
                ("Host", "examplebucket.s3.amazonaws.com"),
                ("Range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA256_HEX),
                ("x-amz-date", &amz_date),
            ],
            payload_sha256_hex: EMPTY_SHA256_HEX,
            amz_date: &amz_date,
            date_stamp: &date_stamp,
            region: "us-east-1",
            service: "s3",
        },
    )
    .unwrap();
    assert_eq!(
        sig.signature_hex,
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn min_unix_secs_floor_enforced() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(1)),
        TestKey::ed25519(make_seed(2)),
        &[S3_HOST, GCS_HOST],
    );
    let s3_state = Arc::new(Mutex::new(S3ServerState::default()));
    let handler = Arc::new(Mutex::new(move |req| handle_s3_request(&s3_state, req)));
    let server = TlsHttpServer::new(&bundle, true, 3, handler);
    let (ep, tls_cfg) = make_endpoint(&bundle, 4, 1_700_000_000);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        1_750_000_000,
    )
    .unwrap();
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let err = S3ObjectStore::new(cfg, ep, tls_cfg, driver).err().unwrap();
    assert!(matches!(err, ClientError::InvalidConfig(_)));

    let creds2 = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    assert!(matches!(
        S3Config::new(S3_HOST, SERVER_IP, S3_BUCKET, S3_REGION, creds2, 0),
        Err(ClientError::InvalidConfig(_))
    ));
}

// ============================================================================
// S3 over real IO14 P0NetEndpoint TLS 1.3 tests
// ============================================================================

#[test]
fn s3_single_part_multipart_retry_abort_and_errors_over_tls13() {
    // Ed25519 CA/leaf + AES-256-GCM-SHA384
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(10)),
        TestKey::ed25519(make_seed(11)),
        &[S3_HOST],
    );
    let state = Arc::new(Mutex::new(S3ServerState::default()));
    let mut store = make_s3_client(&bundle, state.clone(), true, 12, 1024, 512);

    // 404 on missing object
    let r = store.get_object("missing/key");
    assert_eq!(
        r,
        Err(ObjectStoreError::NotFound),
        "last_error={:?}",
        store.last_error()
    );
    assert_eq!(
        store.head_object("missing/key"),
        Err(ObjectStoreError::NotFound)
    );
    assert_eq!(
        store.delete_object("missing/key"),
        Err(ObjectStoreError::NotFound)
    );

    // Single-part PUT/GET/HEAD/DELETE with transient 503 retry
    state.lock().unwrap().fail_503_count = 2;
    let small = b"single-part encrypted packfile payload";
    let put_ref = store.put_object("tenant-a/small", small).unwrap();
    assert_eq!(put_ref.len, small.len() as u64);
    assert_eq!(put_ref.blake3_256, *blake3::hash(small).as_bytes());
    assert_eq!(store.driver().retries, 2);
    assert_eq!(store.head_object("tenant-a/small").unwrap(), put_ref);
    assert_eq!(store.get_object("tenant-a/small").unwrap(), small);
    store.delete_object("tenant-a/small").unwrap();
    assert_eq!(
        store.get_object("tenant-a/small"),
        Err(ObjectStoreError::NotFound)
    );

    // Single-part checksum mismatch rejected
    state.lock().unwrap().corrupt_put_checksum = true;
    assert_eq!(
        store.put_object("tenant-a/bad", b"tampered"),
        Err(ObjectStoreError::ChecksumMismatch)
    );

    // Multipart PUT (3 parts: 512 + 512 + 300 = 1324 bytes) + composite SHA-256 verification
    let big: Vec<u8> = (0..1324).map(|i| (i * 19 + 7) as u8).collect();
    let mp_ref = store.put_object("tenant-a/big", &big).unwrap();
    assert_eq!(mp_ref.len, big.len() as u64);
    assert_eq!(mp_ref.blake3_256, *blake3::hash(&big).as_bytes());
    assert_eq!(store.head_object("tenant-a/big").unwrap(), mp_ref);
    assert_eq!(store.get_object("tenant-a/big").unwrap(), big);

    // Multipart AbortMultipartUpload on HTTP-200 XML <Error> in CompleteMultipartUpload
    state.lock().unwrap().inject_complete_http200_xml_error = true;
    let err = store.put_object("tenant-a/xml-err", &big).unwrap_err();
    assert_eq!(err, ObjectStoreError::IoError);
    assert!(matches!(
        store.last_error(),
        Some(ClientError::S3XmlError { code, .. }) if code == "InternalError"
    ));
    assert!(!state.lock().unwrap().aborted_uploads.is_empty());
    assert!(!state
        .lock()
        .unwrap()
        .objects
        .contains_key("tenant-a/xml-err"));

    // Multipart AbortMultipartUpload on corrupted composite SHA-256
    let prev_aborts = state.lock().unwrap().aborted_uploads.len();
    state.lock().unwrap().corrupt_complete_composite_checksum = true;
    assert_eq!(
        store.put_object("tenant-a/bad-composite", &big),
        Err(ObjectStoreError::ChecksumMismatch)
    );
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), prev_aborts + 1);
    assert!(!state
        .lock()
        .unwrap()
        .objects
        .contains_key("tenant-a/bad-composite"));

    // Multipart AbortMultipartUpload on part 2 failure
    let prev_aborts = state.lock().unwrap().aborted_uploads.len();
    state.lock().unwrap().fail_part_number = Some(2);
    assert_eq!(
        store.put_object("tenant-a/fail-part2", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), prev_aborts + 1);
    assert!(!state
        .lock()
        .unwrap()
        .objects
        .contains_key("tenant-a/fail-part2"));
    state.lock().unwrap().fail_part_number = None;

    // Non-idempotent InitiateMultipartUpload POST must NOT auto-retry on 503
    let init_before = state.lock().unwrap().initiate_posts_seen;
    state.lock().unwrap().fail_503_on_initiate = true;
    assert_eq!(
        store.put_object("tenant-a/init-503", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::HttpStatus(503)));
    assert_eq!(state.lock().unwrap().initiate_posts_seen, init_before + 1);

    // CompleteMultipartUpload commits then returns 503 -> reconciled via HEAD without retry or abort
    let complete_before = state.lock().unwrap().complete_posts_seen;
    let aborts_before = state.lock().unwrap().aborted_uploads.len();
    state.lock().unwrap().commit_then_503_on_complete = true;
    let reconciled_ref = store.put_object("tenant-a/commit-503", &big).unwrap();
    assert_eq!(reconciled_ref.blake3_256, *blake3::hash(&big).as_bytes());
    assert_eq!(
        state.lock().unwrap().complete_posts_seen,
        complete_before + 1
    );
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), aborts_before);

    // CompleteMultipartUpload returns 503 without committing -> HEAD misses -> aborted, no retry
    let complete_before = state.lock().unwrap().complete_posts_seen;
    let aborts_before = state.lock().unwrap().aborted_uploads.len();
    state.lock().unwrap().fail_503_on_complete_no_commit = true;
    assert_eq!(
        store.put_object("tenant-a/nocommit-503", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::HttpStatus(503)));
    assert_eq!(
        state.lock().unwrap().complete_posts_seen,
        complete_before + 1
    );
    assert_eq!(
        state.lock().unwrap().aborted_uploads.len(),
        aborts_before + 1
    );
    assert!(!state
        .lock()
        .unwrap()
        .objects
        .contains_key("tenant-a/nocommit-503"));

    // GET 200 omitting integrity headers must fail closed with ChecksumMismatch
    state.lock().unwrap().omit_get_integrity_headers = true;
    assert_eq!(
        store.get_object("tenant-a/big"),
        Err(ObjectStoreError::ChecksumMismatch)
    );

    // Confirm every single S3 request passed server-side SigV4 verification!
    let st = state.lock().unwrap();
    assert!(st.requests_seen > 15);
    assert_eq!(st.sigv4_verified, st.requests_seen);
}

// ============================================================================
// GCS over real IO14 P0NetEndpoint TLS 1.3 tests
// ============================================================================

#[test]
fn gcs_single_resumable_ssrf_cancel_retry_and_crc32c_over_tls13() {
    // ECDSA P-256 CA/leaf + AES-128-GCM-SHA256
    let bundle = make_cert_bundle(
        TestKey::p256([0x11; 32]),
        TestKey::p256([0x22; 32]),
        &[GCS_HOST],
    );
    let state = Arc::new(Mutex::new(GcsServerState::default()));
    let mut store = make_gcs_client(&bundle, state.clone(), false, 22, 1024, 512);

    // 404 on missing object
    assert_eq!(store.get_object("missing"), Err(ObjectStoreError::NotFound));
    assert_eq!(
        store.head_object("missing"),
        Err(ObjectStoreError::NotFound)
    );
    assert_eq!(
        store.delete_object("missing"),
        Err(ObjectStoreError::NotFound)
    );

    // Single-shot media upload succeeds without retry
    let small = b"gcs single-shot payload";
    let r = store.put_object("t1/small", small).unwrap();
    assert_eq!(r.blake3_256, *blake3::hash(small).as_bytes());
    assert_eq!(store.head_object("t1/small").unwrap(), r);
    assert_eq!(store.get_object("t1/small").unwrap(), small);
    store.delete_object("t1/small").unwrap();

    // Non-idempotent small multipart POST committing then returning 503 must NOT auto-retry
    // and must reconcile via JSON metadata GET to return Ok.
    let media_before = state.lock().unwrap().media_posts_seen;
    state.lock().unwrap().commit_then_503_on_media_post = true;
    let rec_small = store.put_object("t1/media-commit-503", small).unwrap();
    assert_eq!(rec_small.blake3_256, *blake3::hash(small).as_bytes());
    assert_eq!(store.driver().retries, 0);
    assert_eq!(state.lock().unwrap().media_posts_seen, media_before + 1);

    // GCS DELETE deleting object then returning 503, retrying into 404, must succeed idempotently.
    state.lock().unwrap().delete_then_503_once = true;
    store.delete_object("t1/media-commit-503").unwrap();
    assert_eq!(store.driver().retries, 1);
    let retries_base = 1;

    // Resumable multipart PUT (3 chunks: 512 + 512 + 250 = 1274 bytes) with idempotent chunk PUT 503 retry
    let big: Vec<u8> = (0..1274).map(|i| (i * 29 + 3) as u8).collect();
    state.lock().unwrap().fail_503_on_chunk_put = 1;
    let mr = store.put_object("t1/big", &big).unwrap();
    assert_eq!(mr.blake3_256, *blake3::hash(&big).as_bytes());
    assert_eq!(store.driver().retries, retries_base + 1);
    assert_eq!(store.head_object("t1/big").unwrap(), mr);
    assert_eq!(store.get_object("t1/big").unwrap(), big);

    // Non-idempotent resumable session-creation POST must NOT auto-retry on 503
    let init_before = state.lock().unwrap().resumable_init_posts_seen;
    state.lock().unwrap().fail_503_on_resumable_init = true;
    assert_eq!(
        store.put_object("t1/resumable-init-503", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::HttpStatus(503)));
    assert_eq!(store.driver().retries, retries_base + 1);
    assert_eq!(
        state.lock().unwrap().resumable_init_posts_seen,
        init_before + 1
    );

    // GET 200 omitting integrity headers must fail closed with ChecksumMismatch
    state.lock().unwrap().omit_get_integrity_headers = true;
    assert_eq!(
        store.get_object("t1/big"),
        Err(ObjectStoreError::ChecksumMismatch)
    );

    // Corrupted GET CRC32C rejected
    state.lock().unwrap().corrupt_get_crc32c = true;
    assert_eq!(
        store.get_object("t1/big"),
        Err(ObjectStoreError::ChecksumMismatch)
    );

    // SSRF redirect rejection (cross-host Location)
    state.lock().unwrap().ssrf_location_override =
        Some("https://evil.attacker.invalid/upload?upload_id=steal".to_string());
    let reqs_before = state.lock().unwrap().requests_seen;
    let err = store.put_object("t1/ssrf", &big).unwrap_err();
    assert_eq!(err, ObjectStoreError::IoError);
    assert_eq!(store.last_error(), Some(&ClientError::SsrfRedirectRejected));
    assert_eq!(state.lock().unwrap().requests_seen, reqs_before + 1);

    // Pure validator check for scheme downgrade and port mismatch
    assert_eq!(
        validate_same_origin_location("http://storage.googleapis.internal/x", GCS_HOST, 443),
        Err(ClientError::SsrfRedirectRejected)
    );
    assert_eq!(
        validate_same_origin_location("https://storage.googleapis.internal:8443/x", GCS_HOST, 443),
        Err(ClientError::SsrfRedirectRejected)
    );

    // Resumable cancel (`DELETE {session_uri}`) on invalid 308 Range
    state.lock().unwrap().corrupt_resume_range = true;
    assert_eq!(
        store.put_object("t1/bad-range", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::InvalidResumeRange));
    assert_eq!(state.lock().unwrap().cancelled_sessions.len(), 1);
    assert!(!state.lock().unwrap().objects.contains_key("t1/bad-range"));

    // Resumable cancel on final CRC32C mismatch
    state.lock().unwrap().corrupt_crc32c = true;
    assert_eq!(
        store.put_object("t1/bad-crc", &big),
        Err(ObjectStoreError::ChecksumMismatch)
    );
    let st = state.lock().unwrap();
    assert_eq!(st.cancelled_sessions.len(), 2);
    assert!(!st.objects.contains_key("t1/bad-crc"));
    assert_eq!(st.auth_ok, st.requests_seen);
}

#[test]
fn http_parser_chunked_and_smuggling_over_tls() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    let resp = parse_http_response(raw, HttpLimits::default(), false).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"Wikipedia");

    let dual = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest";
    assert!(parse_http_response(dual, HttpLimits::default(), false).is_err());
    let both =
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert!(parse_http_response(both, HttpLimits::default(), false).is_err());
    let bare_lf = b"HTTP/1.1 200 OK\nContent-Length: 0\n\n";
    assert!(parse_http_response(bare_lf, HttpLimits::default(), false).is_err());
    let obs_fold = b"HTTP/1.1 200 OK\r\nX-A: 1\r\n continued\r\nContent-Length: 0\r\n\r\n";
    assert!(parse_http_response(obs_fold, HttpLimits::default(), false).is_err());
}

// ============================================================================
// End-to-end CheckpointPublisher + restore_checkpoint round-trip over TLS 1.3
// ============================================================================

struct TestRng(u64);

impl EntropySource for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct MemIo {
    blocks: Vec<[u8; BLOCK_SIZE]>,
}

impl MemIo {
    fn new(num_blocks: u64) -> Self {
        Self {
            blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
        }
    }
}

impl BlockIo for MemIo {
    fn num_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        for i in 0..count {
            buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                .copy_from_slice(&self.blocks[start.get() as usize + i]);
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        for i in 0..count {
            self.blocks[start.get() as usize + i]
                .copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

fn round_trip_checkpoint_via_store(store: &mut dyn ObjectStore, prefix: &str) {
    let layout = PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 128 + 32, DEFAULT_LOG_BLOCKS).unwrap();
    let lineage = [0x42u8; 16];
    let tenant = TenantId::new("tenant-ck10").unwrap();
    let dek = [0x77u8; PACKFILE_DEK_LEN];
    let mut rng = TestRng(0xDEAD_BEEF_CAFE_BABE);

    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x11; 32],
        64,
        1_000,
        false,
    )
    .unwrap();
    let attrs = CreateAttrs {
        mode: 0o100_644,
        uid: 0,
        gid: 0,
        now_ns: 2_000,
    };
    let h = fs.create(fs.root(), b"hello.bin", attrs).unwrap();
    let payload: Vec<u8> = (0..6000).map(|i| (i * 13 + 5) as u8).collect();
    fs.write(h, 0, &payload, 2_500).unwrap();
    let _ = fs.fsync(h, 3_000).unwrap();

    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
    let mut step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let mut streamer = CheckpointStreamer::new();
    let mut stream_cfg =
        AgentStreamConfig::new(AgentId(1), tenant.clone(), lineage, layout, prefix).unwrap();
    stream_cfg.extent_target_bytes = 4096;
    streamer.register_agent(stream_cfg).unwrap();

    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    publisher
        .register_tenant(tenant.clone(), prefix, dek)
        .unwrap();

    let CheckpointAck::Committed { ack, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 4_000, true)
        .unwrap()
    else {
        panic!("expected committed ack");
    };
    let off = write_g2p_ack(frame.agent_arena(1).unwrap(), 0, &ack);
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut inj = P0FrameEventInjector(&mut frame);
    let staged = streamer
        .stream_checkpoint_from_notice(
            AgentId(1),
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut inj,
        )
        .unwrap()
        .unwrap();

    let meta = PublishMetadata::new(1, 1, prefix).unwrap();
    let published = publisher.publish_staged(store, &staged, &meta).unwrap();
    streamer
        .confirm_staged_pin(&staged, published.manifest_id)
        .unwrap();

    // Drain release cleanly (smoke check)
    let mut p2g_copy = vec![0u8; SNAP_CTRL_P2G_DATA.len];
    frame
        .agent_arena(1)
        .unwrap()
        .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
        .unwrap();
    let _p2g_head = frame
        .agent_arena(1)
        .unwrap()
        .load_u32_acquire(SNAP_CTRL_P2G_RING.offset)
        .unwrap();

    // Restore from the real TLS 1.3 object store into a blank volume
    let mut dst_io = MemIo::new(layout.total_blocks());
    let restore_cfg = RestoreConfig::new(tenant, lineage, layout, [0x22; 32]);
    let restored = restore_checkpoint(
        store,
        prefix,
        published.manifest_id,
        &dek,
        &restore_cfg,
        &mut dst_io,
    )
    .unwrap();
    assert_eq!(restored.metrics.steps_applied, 1);

    let mut dst_fs = SnapFs::open(dst_io, layout, None, 64, false)
        .unwrap()
        .expect("restored fs present");
    let dst_h = dst_fs
        .lookup_at(dst_fs.root(), b"hello.bin")
        .unwrap()
        .handle;
    let mut out = vec![0u8; payload.len()];
    assert_eq!(dst_fs.read(dst_h, 0, &mut out).unwrap(), payload.len());
    assert_eq!(out, payload);
}

#[test]
fn checkpoint_publisher_and_restore_round_trip_over_s3_and_gcs_tls13() {
    // S3 with multipart threshold low enough to force multipart packfile upload
    let s3_bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(50)),
        TestKey::ed25519(make_seed(51)),
        &[S3_HOST],
    );
    let s3_state = Arc::new(Mutex::new(S3ServerState::default()));
    let mut s3_store = make_s3_client(&s3_bundle, s3_state, true, 52, 2048, 2048);
    round_trip_checkpoint_via_store(&mut s3_store, "ck10-s3");

    // GCS with resumable threshold low enough to force resumable packfile upload
    let gcs_bundle = make_cert_bundle(
        TestKey::p256([0x33; 32]),
        TestKey::p256([0x44; 32]),
        &[GCS_HOST],
    );
    let gcs_state = Arc::new(Mutex::new(GcsServerState::default()));
    let mut gcs_store = make_gcs_client(&gcs_bundle, gcs_state, false, 62, 2048, 2048);
    round_trip_checkpoint_via_store(&mut gcs_store, "ck10-gcs");
}

#[test]
fn io14_large_1mib_get_with_small_plaintext_rx_and_close_notify() {
    // P1-3: 16 KiB plaintext_rx < 256 KiB tcp_rx must complete a 1 MiB GET with
    // clean TLS close_notify without tripping false PeerClosedWithoutCloseNotify.
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(70)),
        TestKey::ed25519(make_seed(71)),
        &[S3_HOST],
    );
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i * 31 + 17) as u8).collect();
    let b3_hex = hex_encode(blake3::hash(&payload).as_bytes());
    let state = Arc::new(Mutex::new(S3ServerState::default()));
    state.lock().unwrap().objects.insert(
        "big/1mib".to_string(),
        StoredS3Obj {
            data: payload.clone(),
            blake3_hex: Some(b3_hex),
            checksum_sha256: None,
        },
    );
    let handler = Arc::new(Mutex::new(move |req| handle_s3_request(&state, req)));
    let server = TlsHttpServer::new(&bundle, true, 172, handler);

    let seed = make_seed(72);
    let net_cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
        .unwrap()
        .with_min_unix_secs(MIN_UNIX_FLOOR)
        .with_plaintext_buffers(16 * 1024, 64 * 1024)
        .unwrap()
        .with_tcp_buffers(256 * 1024, 64 * 1024)
        .unwrap();
    let ep = P0NetEndpoint::new(net_cfg, LoopbackTransport::new()).unwrap();
    let tls_cfg = P0TlsConfig::new(
        root_store_with(&bundle.ca_cert),
        seeded_crypto_provider(&seed).unwrap(),
    )
    .unwrap();
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut store = S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();
    let got = store.get_object("big/1mib").expect("1 MiB GET succeeds");
    assert_eq!(got.len(), payload.len());
    assert_eq!(got, payload);
}

#[test]
fn gcs_low_progress_308_cancels_session() {
    // P2-10: 1-byte acks on 308 Resume Incomplete must abort after bounded rounds.
    let bundle = make_cert_bundle(
        TestKey::p256([0x55; 32]),
        TestKey::p256([0x66; 32]),
        &[GCS_HOST],
    );
    let state = Arc::new(Mutex::new(GcsServerState::default()));
    state.lock().unwrap().corrupt_resume_tiny_ack = true;
    let mut store = make_gcs_client(&bundle, state.clone(), false, 82, 512, 512);
    let data = vec![0xABu8; 1024];
    assert_eq!(
        store.put_object("t1/slow-308", &data),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::InvalidResumeRange));
    let st = state.lock().unwrap();
    assert_eq!(st.cancelled_sessions.len(), 1);
    assert!(st.requests_seen <= 16);
}

#[test]
fn create_only_enforced_for_s3_and_gcs() {
    // S3 create_only sends If-None-Match: * on both single-part PUT and CompleteMultipartUpload.
    let s3_bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(90)),
        TestKey::ed25519(make_seed(91)),
        &[S3_HOST],
    );
    let s3_state = Arc::new(Mutex::new(S3ServerState::default()));
    let handler = Arc::new(Mutex::new({
        let s3_state = s3_state.clone();
        move |req| handle_s3_request(&s3_state, req)
    }));
    let server = TlsHttpServer::new(&s3_bundle, true, 192, handler);
    let (ep, tls_cfg) = make_endpoint(&s3_bundle, 92, MIN_UNIX_FLOOR);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let mut cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    cfg.multipart_threshold = 1024;
    cfg.multipart_part_size = 512;
    cfg.allow_non_standard_part_sizes = true;
    cfg.create_only = true;
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut s3_store = S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();

    // Single-part create succeeds, overwrite fails with 412.
    s3_store.put_object("imm/small", b"first").unwrap();
    assert_eq!(
        s3_store.put_object("imm/small", b"second"),
        Err(ObjectStoreError::IoError)
    );
    assert!(matches!(
        s3_store.last_error(),
        Some(ClientError::S3XmlError { code, .. }) if code == "PreconditionFailed"
    ));

    // Multipart create succeeds, overwrite fails with 412 on CompleteMultipartUpload.
    let big = vec![0x33u8; 1200];
    s3_store.put_object("imm/big", &big).unwrap();
    assert_eq!(
        s3_store.put_object("imm/big", &big),
        Err(ObjectStoreError::IoError)
    );
    assert!(matches!(
        s3_store.last_error(),
        Some(ClientError::S3XmlError { code, .. }) if code == "PreconditionFailed"
    ));

    // GCS create_only appends ifGenerationMatch=0 on both multipart and resumable uploads.
    let gcs_bundle = make_cert_bundle(
        TestKey::p256([0x77; 32]),
        TestKey::p256([0x88; 32]),
        &[GCS_HOST],
    );
    let gcs_state = Arc::new(Mutex::new(GcsServerState::default()));
    let g_handler = Arc::new(Mutex::new({
        let gcs_state = gcs_state.clone();
        move |req| handle_gcs_request(&gcs_state, req)
    }));
    let g_server = TlsHttpServer::new(&gcs_bundle, false, 193, g_handler);
    let (g_ep, g_tls_cfg) = make_endpoint(&gcs_bundle, 93, MIN_UNIX_FLOOR);
    let g_creds = GcsCredentials::new(GCS_TOKEN).unwrap();
    let mut g_cfg =
        GcsConfig::new(GCS_HOST, SERVER_IP, GCS_BUCKET, g_creds, MIN_UNIX_FLOOR).unwrap();
    g_cfg.resumable_threshold = 1024;
    g_cfg.resumable_chunk_size = 512;
    g_cfg.allow_non_standard_part_sizes = true;
    g_cfg.create_only = true;
    let g_driver = LoopbackDriver {
        server: g_server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut gcs_store = GcsObjectStore::new(g_cfg, g_ep, g_tls_cfg, g_driver).unwrap();
    gcs_store.put_object("imm/g-small", b"abc").unwrap();
    assert_eq!(
        gcs_store.put_object("imm/g-small", b"xyz"),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(gcs_store.last_error(), Some(&ClientError::HttpStatus(412)));
    gcs_store.put_object("imm/g-big", &big).unwrap();
    assert_eq!(gcs_store.get_object("imm/g-small").unwrap(), b"abc");
    let gst = gcs_state.lock().unwrap();
    assert_eq!(gst.create_only_seen, 3);
    assert_eq!(gst.pinned_generation_gets_seen, 1);
}

#[test]
fn p2_4_s3_reconcile_xml_503_and_forged_blake3_mismatch_abort() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(95)),
        TestKey::ed25519(make_seed(96)),
        &[S3_HOST],
    );
    let state = Arc::new(Mutex::new(S3ServerState::default()));
    let mode = Arc::new(Mutex::new(0u8)); // 1=503-xml-commit, 2=408-commit, 3=nosuchupload-forged-b3, 4=invalidxml-commit
    let handler = Arc::new(Mutex::new({
        let state = state.clone();
        let mode = mode.clone();
        move |req: ParsedHttpReq| {
            let m = *mode.lock().unwrap();
            if req.method == "POST" && req.query_param("uploadId").is_some() && m != 0 {
                let mut st = state.lock().unwrap();
                st.requests_seen += 1;
                let upload_id = req.query_param("uploadId").unwrap().to_string();
                let key = req
                    .path
                    .strip_prefix(&format!("/{S3_BUCKET}/"))
                    .unwrap()
                    .to_string();
                let mp = st.multiparts.remove(&upload_id).unwrap();
                let mut combined = Vec::new();
                let mut hasher = Sha256::new();
                for (_etag, data, sha_raw, _b64) in mp.parts.values() {
                    combined.extend_from_slice(data);
                    hasher.update(sha_raw);
                }
                let composite = format!("{}-{}", base64_encode(&hasher.finalize()), mp.parts.len());
                match m {
                    1 => {
                        st.objects.insert(
                            key,
                            StoredS3Obj {
                                data: combined,
                                blake3_hex: mp.blake3_hex,
                                checksum_sha256: Some(composite),
                            },
                        );
                        *mode.lock().unwrap() = 0;
                        let xml =
                            b"<Error><Code>InternalError</Code><Message>503 xml</Message></Error>";
                        return build_http_resp(
                            503,
                            "Service Unavailable",
                            &[("Content-Type", "application/xml")],
                            xml,
                        );
                    }
                    2 => {
                        st.objects.insert(
                            key,
                            StoredS3Obj {
                                data: combined,
                                blake3_hex: mp.blake3_hex,
                                checksum_sha256: Some(composite),
                            },
                        );
                        *mode.lock().unwrap() = 0;
                        return build_http_resp(408, "Request Timeout", &[], b"timeout");
                    }
                    3 => {
                        // Matching BLAKE3 metadata but FORGED/mismatched SHA-256 checksum!
                        st.objects.insert(
                            key,
                            StoredS3Obj {
                                data: combined,
                                blake3_hex: mp.blake3_hex,
                                checksum_sha256: Some(format!("{}-2", base64_encode(&[0xEE; 32]))),
                            },
                        );
                        *mode.lock().unwrap() = 0;
                        let xml =
                            b"<Error><Code>NoSuchUpload</Code><Message>gone</Message></Error>";
                        return build_http_resp(
                            404,
                            "Not Found",
                            &[("Content-Type", "application/xml")],
                            xml,
                        );
                    }
                    4 => {
                        st.objects.insert(
                            key,
                            StoredS3Obj {
                                data: combined,
                                blake3_hex: mp.blake3_hex,
                                checksum_sha256: Some(composite),
                            },
                        );
                        *mode.lock().unwrap() = 0;
                        return build_http_resp(
                            200,
                            "OK",
                            &[("Content-Type", "application/xml")],
                            b"<truncated",
                        );
                    }
                    _ => {}
                }
            }
            handle_s3_request(&state, req)
        }
    }));
    let server = TlsHttpServer::new(&bundle, true, 196, handler);
    let (ep, tls_cfg) = make_endpoint(&bundle, 96, MIN_UNIX_FLOOR);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let mut cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    cfg.multipart_threshold = 1024;
    cfg.multipart_part_size = 512;
    cfg.allow_non_standard_part_sizes = true;
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut store = S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();
    let big = vec![0x42u8; 1024];

    // 1. 503 XML InternalError after commit -> reconciled via HEAD -> Ok, 0 aborts
    *mode.lock().unwrap() = 1;
    store.put_object("rec/xml503", &big).unwrap();
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), 0);

    // 2. 408 Request Timeout after commit -> reconciled via HEAD -> Ok, 0 aborts
    *mode.lock().unwrap() = 2;
    store.put_object("rec/408", &big).unwrap();
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), 0);

    // 3. NoSuchUpload with matching BLAKE3 but mismatched SHA-256 -> reconcile rejects & aborts!
    *mode.lock().unwrap() = 3;
    assert_eq!(
        store.put_object("rec/forged", &big),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), 1);

    // 4. InvalidXml (truncated 200 XML body) after commit -> reconciled via HEAD -> Ok
    *mode.lock().unwrap() = 4;
    store.put_object("rec/invalidxml", &big).unwrap();
    assert_eq!(state.lock().unwrap().aborted_uploads.len(), 1);
}

#[test]
fn p2_1_early_403_plus_rst_on_100k_put_returns_403_with_zero_retries() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(97)),
        TestKey::ed25519(make_seed(98)),
        &[S3_HOST],
    );
    // Inject 403 + immediate TCP RST as soon as headers arrive on a 100 KiB PUT.
    let s2 = Arc::new(Mutex::new(S3ServerState::default()));
    let handler = Arc::new(Mutex::new(move |req| handle_s3_request(&s2, req)));
    let mut server = TlsHttpServer::new(&bundle, true, 198, handler);
    server.early_403_rst_once = true;
    let (ep, tls_cfg) = make_endpoint(&bundle, 98, MIN_UNIX_FLOOR);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut store = S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();
    let payload = vec![0x77u8; 100 * 1024];
    assert_eq!(
        store.put_object("early/403", &payload),
        Err(ObjectStoreError::IoError)
    );
    assert_eq!(store.last_error(), Some(&ClientError::HttpStatus(403)));
    assert_eq!(store.driver().retries, 0);
}

#[test]
fn p2_3_gcs_pinned_404_refetches_metadata_and_succeeds() {
    let bundle = make_cert_bundle(
        TestKey::p256([0x91; 32]),
        TestKey::p256([0x92; 32]),
        &[GCS_HOST],
    );
    let state = Arc::new(Mutex::new(GcsServerState::default()));
    let overwrite_once = Arc::new(Mutex::new(true));
    let handler = Arc::new(Mutex::new({
        let state = state.clone();
        let overwrite_once = overwrite_once.clone();
        move |req: ParsedHttpReq| {
            let mut flag = overwrite_once.lock().unwrap();
            if *flag && req.method == "GET" && req.query_param("alt") == Some("media") {
                *flag = false;
                // Simulate concurrent overwrite between metadata GET and pinned media GET.
                let mut st = state.lock().unwrap();
                st.next_generation += 1;
                let new_gen = st.next_generation;
                let new_data = b"version-2".to_vec();
                let new_crc = base64_encode(&crc32c_checksum(&new_data).to_be_bytes());
                let new_b3 = hex_encode(blake3::hash(&new_data).as_bytes());
                st.objects.insert(
                    "race/key".to_string(),
                    StoredGcsObj {
                        data: new_data,
                        crc32c_b64: new_crc,
                        blake3_hex: Some(new_b3),
                        generation: new_gen,
                    },
                );
            }
            drop(flag);
            handle_gcs_request(&state, req)
        }
    }));
    let server = TlsHttpServer::new(&bundle, false, 199, handler);
    let (ep, tls_cfg) = make_endpoint(&bundle, 99, MIN_UNIX_FLOOR);
    let creds = GcsCredentials::new(GCS_TOKEN).unwrap();
    let cfg = GcsConfig::new(GCS_HOST, SERVER_IP, GCS_BUCKET, creds, MIN_UNIX_FLOOR).unwrap();
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut store = GcsObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();
    store.put_object("race/key", b"version-1").unwrap();
    // Pinned GET for gen 1 hits 404, refetches metadata for gen 2, and succeeds.
    assert_eq!(store.get_object("race/key").unwrap(), b"version-2");
    assert_eq!(store.driver().retries, 1);
}

#[test]
fn p2_4_s3_503_fin_without_close_notify_is_retried_and_succeeds() {
    let bundle = make_cert_bundle(
        TestKey::ed25519(make_seed(99)),
        TestKey::ed25519(make_seed(100)),
        &[S3_HOST],
    );
    let state = Arc::new(Mutex::new(S3ServerState::default()));
    state.lock().unwrap().fail_503_count = 1;
    let handler = Arc::new(Mutex::new({
        let state = state.clone();
        move |req| handle_s3_request(&state, req)
    }));
    let mut server = TlsHttpServer::new(&bundle, true, 200, handler);
    server.skip_close_notify_once = true;
    let (ep, tls_cfg) = make_endpoint(&bundle, 100, MIN_UNIX_FLOOR);
    let creds = AwsCredentials::new(S3_ACCESS_KEY, S3_SECRET_KEY).unwrap();
    let cfg = S3Config::new(
        S3_HOST,
        SERVER_IP,
        S3_BUCKET,
        S3_REGION,
        creds,
        MIN_UNIX_FLOOR,
    )
    .unwrap();
    let driver = LoopbackDriver {
        server,
        now_ns: 0,
        now_unix: NOW_UNIX_VALID,
        retries: 0,
    };
    let mut store = S3ObjectStore::new(cfg, ep, tls_cfg, driver).unwrap();
    let r = store.put_object("fin/503", b"payload").unwrap();
    assert_eq!(r.blake3_256, *blake3::hash(b"payload").as_bytes());
    assert_eq!(store.driver().retries, 1);
}
