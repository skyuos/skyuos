//! S3 and GCS [`ObjectStore`] clients over `IO14`'s `P0NetEndpoint` TLS 1.3 (`rustls`) stack.
//!
//! Implements `docs/skyuos-design.md` §6.5 (`CK10`):
//! - Strictly `#![no_std]` (`extern crate alloc`) and `#![forbid(unsafe_code)]`, with zero
//!   new `Cargo.toml` / `Cargo.lock` dependencies.
//! - Honors `IO14`'s mandatory caller-supplied `min_unix_secs` monotonic clock floor and
//!   Ed25519 / ECDSA-P256-SHA256 WebPKI verification contract (`P0NetEndpoint` / `P0TlsConfig`).
//! - **S3 backend ([`S3ObjectStore`]):**
//!   - Real AWS Signature Version 4 (`AWS4-HMAC-SHA256` via `hmac` + `sha2`), with signing
//!     keys and secret credentials wrapped in [`Zeroizing`] and redacted from `Debug`.
//!   - Single-part `PUT` and multipart `PUT` (`?uploads` -> part `PUT`s with
//!     `x-amz-checksum-sha256` and `ETag` -> `CompleteMultipartUpload` with composite
//!     SHA-256 checksum verification `{base64(SHA256(p1||..||pn))}-{n}` and HTTP-200
//!     XML `<Error>` body rejection -> best-effort `AbortMultipartUpload` on any failure).
//!   - `GET`, `HEAD`, and `DELETE` with `x-amz-meta-skyuos-blake3` and SHA-256 confirmation.
//! - **GCS backend ([`GcsObjectStore`]):**
//!   - Bearer token authentication (zeroized on drop, redacted in `Debug`).
//!   - Single-shot media upload and resumable multipart `PUT` (`uploadType=resumable` ->
//!     strict same-origin `https://` `Location` validation rejecting cross-host/port/scheme
//!     SSRF redirects -> `Content-Range` `308 Resume Incomplete` -> `200 OK` -> best-effort
//!     `DELETE {session_uri}` cancellation on any failure).
//!   - Pure-Rust Castagnoli CRC32C (RFC 3720, reflected polynomial `0x82F6_3B78`) and
//!     `skyuos-blake3` confirmation.
//!   - `GET`, `HEAD`, and `DELETE`.
//! - **Strict bounded HTTP/1.1 parser:**
//!   - Supports `Content-Length` and bounded `Transfer-Encoding: chunked` only.
//!   - Rejects request/response smuggling (duplicate `Content-Length`, `Content-Length` +
//!     `Transfer-Encoding`, unsupported/duplicate `Transfer-Encoding`, CRLF/control
//!     injection, obs-fold, bare LF, oversized headers/header-count/body/chunk-lines).
//! - **Bounded idempotent retries:** retries strictly on HTTP `429` and `5xx` only.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ObjectRef, DIGEST_256_LEN, MAX_OBJECT_KEY_LEN};
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::subtle::ConstantTimeEq;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::object_store::{ObjectStore, ObjectStoreError};
use crate::p0_net_tls::{P0NetEndpoint, P0NetError, P0NetTransport, P0SessionId, P0TlsConfig};

/// Default AWS S3 / GCS HTTPS port.
pub const DEFAULT_HTTPS_PORT: u16 = 443;
/// Default S3 multipart upload threshold (5 MiB).
pub const DEFAULT_S3_MULTIPART_THRESHOLD: usize = 5 * 1024 * 1024;
/// Default S3 multipart part size (5 MiB).
pub const DEFAULT_S3_PART_SIZE: usize = 5 * 1024 * 1024;
/// Maximum part count allowed by the AWS S3 multipart specification.
pub const MAX_S3_MULTIPART_PARTS: usize = 10_000;
/// Default GCS resumable upload threshold (5 MiB).
pub const DEFAULT_GCS_RESUMABLE_THRESHOLD: usize = 5 * 1024 * 1024;
/// Default GCS resumable upload chunk size (256 KiB; real GCS requires 256 KiB multiples).
pub const DEFAULT_GCS_RESUMABLE_CHUNK_SIZE: usize = 256 * 1024;
/// Default maximum retries on HTTP `429` and `5xx` responses.
pub const DEFAULT_OBJECT_STORE_MAX_RETRIES: usize = 3;
/// Default maximum HTTP/1.1 response header block size (16 KiB).
pub const DEFAULT_MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Default maximum HTTP/1.1 response header count.
pub const DEFAULT_MAX_HTTP_HEADERS: usize = 64;
/// Default maximum HTTP/1.1 response body size (64 MiB, matching `MAX_PACK_INDEX_BYTES`).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum length of a single chunk-size line in chunked transfer encoding.
pub const DEFAULT_MAX_CHUNK_LINE_BYTES: usize = 256;
/// Default maximum number of chunks accepted in a chunked transfer-encoded response.
pub const DEFAULT_MAX_CHUNKS: usize = 65_536;
/// Default maximum poll iterations safety cap for a single HTTP request exchange
/// (high enough that [`DEFAULT_REQUEST_TIMEOUT_NS`] governs under normal polling while
/// still preventing infinite loops on frozen clocks).
pub const DEFAULT_MAX_POLLS_PER_REQUEST: usize = 10_000_000;
/// Default wall/monotonic timeout for a single HTTP request exchange (30 seconds).
pub const DEFAULT_REQUEST_TIMEOUT_NS: u64 = 30_000_000_000;
/// Maximum `Retry-After` delay honored in milliseconds (60 seconds).
const MAX_RETRY_AFTER_MS: u64 = 60_000;
/// Maximum consecutive no-progress / tiny-progress `308 Resume Incomplete` rounds.
const MAX_LOW_PROGRESS_ROUNDS: usize = 8;

/// SHA-256 hex digest of an empty byte slice (`""`).
pub const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const S3_METADATA_BLAKE3_HEADER: &str = "x-amz-meta-skyuos-blake3";
const S3_CHECKSUM_SHA256_HEADER: &str = "x-amz-checksum-sha256";
const S3_CHECKSUM_ALG_HEADER: &str = "x-amz-checksum-algorithm";
const GCS_HASH_HEADER: &str = "x-goog-hash";
const GCS_METADATA_BLAKE3_HEADER: &str = "x-goog-meta-skyuos-blake3";
const MAX_UPLOAD_ID_LEN: usize = 1024;
const MAX_ETAG_LEN: usize = 256;
const MAX_XML_ERROR_FIELD_LEN: usize = 256;
const MAX_LOCATION_LEN: usize = 2048;

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Incrementally updates a Castagnoli CRC32C state (initial state is `0`).
#[must_use]
pub fn crc32c_update(state: u32, data: &[u8]) -> u32 {
    let mut crc = !state;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Computes the pure-Rust Castagnoli CRC32C checksum (RFC 3720).
///
/// Known-answer test: `crc32c_checksum(b"123456789") == 0xE306_9283`.
#[must_use]
pub fn crc32c_checksum(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Constant-time equality comparison for equal-length byte slices.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_32(s: &str) -> Result<[u8; DIGEST_256_LEN], ClientError> {
    let bytes = s.as_bytes();
    if bytes.len() != DIGEST_256_LEN * 2 {
        return Err(ClientError::ChecksumMismatch);
    }
    let mut out = [0u8; DIGEST_256_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(ClientError::ChecksumMismatch)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(ClientError::ChecksumMismatch)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Standard RFC 4648 base64 encoding with `=` padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(ALPHABET[((v >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((v >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((v >> 6) & 0x3F) as usize] as char);
        out.push(ALPHABET[(v & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let v = (rem[0] as u32) << 16;
            out.push(ALPHABET[((v >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((v >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let v = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(ALPHABET[((v >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((v >> 12) & 0x3F) as usize] as char);
            out.push(ALPHABET[((v >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict RFC 4648 base64 decoding (rejects whitespace, invalid chars, and non-canonical padding).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, ClientError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(ClientError::ChecksumMismatch);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let num_groups = bytes.len() / 4;
    for (g_idx, group) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = g_idx + 1 == num_groups;
        let a = b64_val(group[0]).ok_or(ClientError::ChecksumMismatch)?;
        let b = b64_val(group[1]).ok_or(ClientError::ChecksumMismatch)?;
        if group[2] == b'=' {
            if !is_last || group[3] != b'=' || (b & 0x0F) != 0 {
                return Err(ClientError::ChecksumMismatch);
            }
            out.push((a << 2) | (b >> 4));
        } else if group[3] == b'=' {
            if !is_last {
                return Err(ClientError::ChecksumMismatch);
            }
            let c = b64_val(group[2]).ok_or(ClientError::ChecksumMismatch)?;
            if (c & 0x03) != 0 {
                return Err(ClientError::ChecksumMismatch);
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(group[2]).ok_or(ClientError::ChecksumMismatch)?;
            let d = b64_val(group[3]).ok_or(ClientError::ChecksumMismatch)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Percent-encodes a single URI segment (including `/` as `%2F`).
#[must_use]
pub fn uri_encode_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Percent-encodes an S3 canonical URI path (preserving `/`).
#[must_use]
pub fn uri_encode_path(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if is_rfc3986_unreserved(b) || b == b'/' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

// ============================================================================
// Errors
// ============================================================================

/// Detailed errors returned by [`S3ObjectStore`] and [`GcsObjectStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// Invalid client configuration or missing/zero `min_unix_secs` floor.
    InvalidConfig(&'static str),
    /// Invalid object key per `ckpt-types` rules.
    InvalidKey,
    /// Object does not exist (HTTP `404`).
    NotFound,
    /// Attempted header/field value contained CRLF, NUL, or control characters.
    HeaderInjection,
    /// Underlying `IO14` `P0NetEndpoint` TLS 1.3 or TCP error.
    Transport(P0NetError),
    /// Poll budget exhausted waiting for TCP/TLS/HTTP progress.
    PollTimeout,
    /// Malformed or unsafe HTTP/1.1 response (smuggling, bad framing, invalid status line).
    InvalidHttpResponse(&'static str),
    /// HTTP response headers exceeded configured bounds.
    HeadersTooLarge,
    /// HTTP response body exceeded configured `max_body_bytes`.
    BodyTooLarge,
    /// Unexpected non-success HTTP status code.
    HttpStatus(u16),
    /// S3 returned an XML `<Error>` payload (including HTTP `200 OK` embedded errors).
    S3XmlError {
        /// S3 `<Code>` element (empty if omitted).
        code: String,
        /// S3 `<Message>` element (empty if omitted).
        message: String,
    },
    /// Malformed or incomplete XML response body.
    InvalidXml(&'static str),
    /// GCS resumable upload `Location` violated same-origin `https://` validation (SSRF).
    SsrfRedirectRejected,
    /// Invalid or mismatched `Range` header in GCS `308 Resume Incomplete` response.
    InvalidResumeRange,
    /// Missing or mismatched SHA-256, composite SHA-256, CRC32C, or BLAKE3-256 checksum.
    ChecksumMismatch,
    /// Multipart or resumable upload failed and was aborted/cancelled.
    PartialUpload,
    /// Retries exhausted after repeated `429` or `5xx` responses.
    RetryExhausted(u16),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid client config: {msg}"),
            Self::InvalidKey => f.write_str("invalid object key"),
            Self::NotFound => f.write_str("object not found"),
            Self::HeaderInjection => f.write_str("header value contains forbidden control chars"),
            Self::Transport(err) => write!(f, "TLS/network error: {err}"),
            Self::PollTimeout => f.write_str("poll timeout waiting for HTTP response"),
            Self::InvalidHttpResponse(msg) => write!(f, "invalid HTTP/1.1 response: {msg}"),
            Self::HeadersTooLarge => f.write_str("HTTP response headers too large"),
            Self::BodyTooLarge => f.write_str("HTTP response body too large"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP status {code}"),
            Self::S3XmlError { code, message } => {
                write!(f, "S3 XML error {code}: {message}")
            }
            Self::InvalidXml(msg) => write!(f, "invalid S3 XML response: {msg}"),
            Self::SsrfRedirectRejected => {
                f.write_str("rejected cross-origin or non-HTTPS resumable Location redirect")
            }
            Self::InvalidResumeRange => f.write_str("invalid GCS 308 Range header"),
            Self::ChecksumMismatch => f.write_str("object checksum mismatch"),
            Self::PartialUpload => f.write_str("partial upload aborted or cancelled"),
            Self::RetryExhausted(status) => {
                write!(f, "retry limit exhausted after HTTP {status}")
            }
        }
    }
}

impl core::error::Error for ClientError {}

impl From<ClientError> for ObjectStoreError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::NotFound => Self::NotFound,
            ClientError::InvalidKey => Self::InvalidKey,
            ClientError::ChecksumMismatch => Self::ChecksumMismatch,
            ClientError::PartialUpload => Self::PartialUpload,
            _ => Self::IoError,
        }
    }
}

// ============================================================================
// Validation helpers
// ============================================================================

fn validate_object_key(key: &str) -> Result<(), ClientError> {
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_LEN || key.as_bytes().contains(&0) {
        return Err(ClientError::InvalidKey);
    }
    if key.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(ClientError::InvalidKey);
    }
    Ok(())
}

fn validate_header_value(val: &str) -> Result<(), ClientError> {
    for b in val.bytes() {
        if b < 0x20 || b == 0x7F {
            return Err(ClientError::HeaderInjection);
        }
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), ClientError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ClientError::InvalidConfig("invalid host length"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(ClientError::InvalidConfig("invalid host characters"));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(ClientError::InvalidConfig("malformed host"));
    }
    Ok(())
}

fn validate_bucket(bucket: &str) -> Result<(), ClientError> {
    if bucket.is_empty() || bucket.len() > 222 {
        return Err(ClientError::InvalidConfig("invalid bucket length"));
    }
    if !bucket
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(ClientError::InvalidConfig("invalid bucket characters"));
    }
    if bucket.contains("..") {
        return Err(ClientError::InvalidConfig("bucket must not contain '..'"));
    }
    Ok(())
}

fn validate_region(region: &str) -> Result<(), ClientError> {
    if region.is_empty() || region.len() > 64 {
        return Err(ClientError::InvalidConfig("invalid region length"));
    }
    if !region
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(ClientError::InvalidConfig("invalid region characters"));
    }
    Ok(())
}

fn format_host_header(host: &str, port: u16) -> String {
    if port == DEFAULT_HTTPS_PORT {
        String::from(host)
    } else {
        format!("{host}:{port}")
    }
}

fn join_prefix_and_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        String::from(key)
    } else if prefix.ends_with('/') {
        format!("{prefix}{key}")
    } else {
        format!("{prefix}/{key}")
    }
}

fn build_object_ref(key: &str, data: &[u8]) -> Result<ObjectRef, ClientError> {
    let len =
        u64::try_from(data.len()).map_err(|_| ClientError::InvalidConfig("data too large"))?;
    let blake3_256 = *blake3::hash(data).as_bytes();
    let obj_ref = ObjectRef {
        key: String::from(key),
        len,
        blake3_256,
    };
    obj_ref.validate().map_err(|_| ClientError::InvalidKey)?;
    Ok(obj_ref)
}

// ============================================================================
// Credentials (zeroized on Drop, redacted in Debug)
// ============================================================================

/// AWS SigV4 credentials with automatic zeroization on drop and redacted `Debug`.
#[derive(Clone)]
pub struct AwsCredentials {
    access_key_id: Zeroizing<String>,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

impl AwsCredentials {
    /// Creates validated permanent AWS credentials.
    pub fn new(access_key_id: &str, secret_access_key: &str) -> Result<Self, ClientError> {
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(ClientError::InvalidConfig(
                "AWS access key and secret must be non-empty",
            ));
        }
        validate_header_value(access_key_id)?;
        validate_header_value(secret_access_key)?;
        Ok(Self {
            access_key_id: Zeroizing::new(String::from(access_key_id)),
            secret_access_key: Zeroizing::new(String::from(secret_access_key)),
            session_token: None,
        })
    }

    /// Attaches a temporary STS session token (`x-amz-security-token`).
    pub fn with_session_token(mut self, token: &str) -> Result<Self, ClientError> {
        if token.is_empty() {
            return Err(ClientError::InvalidConfig(
                "session token must be non-empty",
            ));
        }
        validate_header_value(token)?;
        self.session_token = Some(Zeroizing::new(String::from(token)));
        Ok(self)
    }
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Zeroize for AwsCredentials {
    fn zeroize(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(ref mut tok) = self.session_token {
            tok.zeroize();
        }
        self.session_token = None;
    }
}

impl Drop for AwsCredentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// GCS OAuth2 bearer token credentials with automatic zeroization on drop and redacted `Debug`.
#[derive(Clone)]
pub struct GcsCredentials {
    bearer_token: Zeroizing<String>,
}

impl GcsCredentials {
    /// Creates validated GCS bearer token credentials.
    pub fn new(bearer_token: &str) -> Result<Self, ClientError> {
        if bearer_token.is_empty() {
            return Err(ClientError::InvalidConfig(
                "GCS bearer token must be non-empty",
            ));
        }
        if bearer_token.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(ClientError::HeaderInjection);
        }
        Ok(Self {
            bearer_token: Zeroizing::new(String::from(bearer_token)),
        })
    }
}

impl fmt::Debug for GcsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsCredentials")
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for GcsCredentials {
    fn zeroize(&mut self) {
        self.bearer_token.zeroize();
    }
}

impl Drop for GcsCredentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// ============================================================================
// AWS Signature Version 4 (AWS4-HMAC-SHA256)
// ============================================================================

/// Inputs for computing an AWS Signature Version 4 authorization header.
#[derive(Clone, Copy)]
pub struct SigV4Request<'a> {
    /// HTTP method (`GET`, `PUT`, `POST`, `HEAD`, `DELETE`).
    pub method: &'a str,
    /// RFC 3986 encoded canonical URI (starting with `/`).
    pub canonical_uri: &'a str,
    /// Sorted RFC 3986 encoded canonical query string (without leading `?`).
    pub canonical_query: &'a str,
    /// Request headers to sign (lowercased, trimmed, sorted inside [`sign_aws_sigv4`]).
    pub headers: &'a [(&'a str, &'a str)],
    /// Lowercase hex SHA-256 hash of the request payload.
    pub payload_sha256_hex: &'a str,
    /// ISO 8601 basic UTC timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: &'a str,
    /// UTC date stamp (`YYYYMMDD`).
    pub date_stamp: &'a str,
    /// AWS region (e.g., `"us-east-1"`).
    pub region: &'a str,
    /// AWS service name (e.g., `"s3"`).
    pub service: &'a str,
}

impl fmt::Debug for SigV4Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Request")
            .field("method", &self.method)
            .field("canonical_uri", &self.canonical_uri)
            .field("canonical_query", &self.canonical_query)
            .field("headers", &"[REDACTED]")
            .field("payload_sha256_hex", &self.payload_sha256_hex)
            .field("amz_date", &self.amz_date)
            .field("date_stamp", &self.date_stamp)
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

/// Output of [`sign_aws_sigv4`]. Redacts sensitive fields in `Debug` and zeroizes on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct SigV4Signature {
    /// Canonical request text hashed into the string to sign.
    pub canonical_request: String,
    /// String signed with the derived SigV4 signing key.
    pub string_to_sign: String,
    /// Semicolon-separated list of lowercased signed header names.
    pub signed_headers: String,
    /// Lowercase hex-encoded 32-byte HMAC-SHA256 signature.
    pub signature_hex: String,
    /// Complete `Authorization` header value.
    pub authorization_header: String,
}

impl fmt::Debug for SigV4Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Signature")
            .field("canonical_request", &"[REDACTED]")
            .field("string_to_sign", &self.string_to_sign)
            .field("signed_headers", &self.signed_headers)
            .field("signature_hex", &self.signature_hex)
            .field("authorization_header", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for SigV4Signature {
    fn zeroize(&mut self) {
        self.canonical_request.zeroize();
        self.authorization_header.zeroize();
    }
}

impl Drop for SigV4Signature {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| ClientError::InvalidConfig("invalid HMAC key"))?;
    mac.update(msg);
    let result = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&result);
    Ok(out)
}

fn collapse_header_value(val: &str) -> String {
    let trimmed = val.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Formats a Unix epoch timestamp into AWS SigV4 `(YYYYMMDD, YYYYMMDDTHHMMSSZ)`.
///
/// Uses Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm (pure arithmetic, `#![no_std]`).
#[must_use]
pub fn format_amz_date(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

/// Computes an AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signature.
///
/// Derived signing keys (`k_date`, `k_region`, `k_service`, `k_signing`) and the
/// prefixed secret key buffer are zeroized automatically via [`Zeroizing`].
pub fn sign_aws_sigv4(
    creds: &AwsCredentials,
    req: &SigV4Request<'_>,
) -> Result<SigV4Signature, ClientError> {
    if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
        return Err(ClientError::InvalidConfig("empty AWS credentials"));
    }
    if req.headers.is_empty() {
        return Err(ClientError::InvalidConfig(
            "SigV4 requires at least a host header",
        ));
    }

    let mut canon_hdrs: Vec<(String, String)> = Vec::with_capacity(req.headers.len());
    for &(name, value) in req.headers {
        validate_header_value(name)?;
        validate_header_value(value)?;
        canon_hdrs.push((name.to_ascii_lowercase(), collapse_header_value(value)));
    }
    canon_hdrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut canon_cap = 0usize;
    let mut signed_cap = 0usize;
    for (i, (k, v)) in canon_hdrs.iter().enumerate() {
        if i > 0 {
            signed_cap = signed_cap.saturating_add(1);
        }
        signed_cap = signed_cap.saturating_add(k.len());
        canon_cap = canon_cap
            .saturating_add(k.len())
            .saturating_add(1)
            .saturating_add(v.len())
            .saturating_add(1);
    }
    let mut canonical_headers_str = Zeroizing::new(String::with_capacity(canon_cap));
    let mut signed_headers = String::with_capacity(signed_cap);
    for (i, (k, v)) in canon_hdrs.iter().enumerate() {
        if i > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
        canonical_headers_str.push_str(k);
        canonical_headers_str.push(':');
        canonical_headers_str.push_str(v);
        canonical_headers_str.push('\n');
    }
    for (k, v) in &mut canon_hdrs {
        k.zeroize();
        v.zeroize();
    }

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        req.canonical_uri,
        req.canonical_query,
        canonical_headers_str.as_str(),
        signed_headers,
        req.payload_sha256_hex
    );
    drop(canonical_headers_str);

    let canon_req_hash = hex_encode(&Sha256::digest(canonical_request.as_bytes()));
    let scope = format!(
        "{}/{}/{}/aws4_request",
        req.date_stamp, req.region, req.service
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date, scope, canon_req_hash
    );

    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + creds.secret_access_key.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(creds.secret_access_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, req.date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date[..], req.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region[..], req.service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service[..], b"aws4_request")?;
    let sig_bytes = hmac_sha256(&k_signing[..], string_to_sign.as_bytes())?;
    let signature_hex = hex_encode(&sig_bytes[..]);

    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{},SignedHeaders={},Signature={}",
        creds.access_key_id.as_str(),
        scope,
        signed_headers,
        signature_hex
    );

    Ok(SigV4Signature {
        canonical_request,
        string_to_sign,
        signed_headers,
        signature_hex,
        authorization_header,
    })
}

fn canonicalize_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|&(k, v)| (uri_encode_segment(k), uri_encode_segment(v)))
        .collect();
    encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut out = String::new();
    for (i, (k, v)) in encoded.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn format_request_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|&(k, v)| (uri_encode_segment(k), uri_encode_segment(v)))
        .collect();
    encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut out = String::new();
    for (i, (k, v)) in encoded.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        if !v.is_empty() {
            out.push('=');
            out.push_str(v);
        } else {
            out.push('=');
        }
    }
    out
}

// ============================================================================
// Bounded strict HTTP/1.1 parser & serializer
// ============================================================================

/// Size and framing bounds enforced by the HTTP/1.1 response parser.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HttpLimits {
    /// Maximum total bytes accepted for the status line + headers block.
    pub max_header_bytes: usize,
    /// Maximum number of response headers accepted.
    pub max_headers: usize,
    /// Maximum decoded response body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum bytes allowed on a single chunked transfer-encoding size line.
    pub max_chunk_line_bytes: usize,
    /// Maximum number of chunks allowed in a chunked response.
    pub max_chunks: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HTTP_HEADER_BYTES,
            max_headers: DEFAULT_MAX_HTTP_HEADERS,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            max_chunk_line_bytes: DEFAULT_MAX_CHUNK_LINE_BYTES,
            max_chunks: DEFAULT_MAX_CHUNKS,
        }
    }
}

impl HttpLimits {
    /// Validates that all limits are non-zero.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.max_header_bytes == 0
            || self.max_headers == 0
            || self.max_body_bytes == 0
            || self.max_chunk_line_bytes == 0
            || self.max_chunks == 0
        {
            return Err(ClientError::InvalidConfig(
                "HTTP limits must all be non-zero",
            ));
        }
        Ok(())
    }
}

/// Parsed HTTP/1.1 response with lowercased header names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// 3-digit HTTP status code.
    pub status: u16,
    /// Response headers (`(lowercased_name, trimmed_value)`).
    pub headers: Vec<(String, String)>,
    /// Decoded response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first header value matching `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all header values matching `name` (case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(usize),
    DataCrLf,
    Trailer,
}

#[derive(Clone, Debug)]
enum ParsePhase {
    Headers,
    FixedBody(usize),
    Chunked(ChunkState, usize),
    Done,
}

/// Incremental, bounded, smuggling-resistant HTTP/1.1 response parser.
pub struct HttpResponseParser {
    limits: HttpLimits,
    is_head: bool,
    buf: Vec<u8>,
    phase: ParsePhase,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponseParser {
    /// Creates a new incremental parser. Set `is_head = true` for `HEAD` requests.
    #[must_use]
    pub fn new(limits: HttpLimits, is_head: bool) -> Self {
        Self {
            limits,
            is_head,
            buf: Vec::new(),
            phase: ParsePhase::Headers,
            status: 0,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Feeds newly received plaintext bytes into the parser.
    ///
    /// Returns `Ok(Some(response))` as soon as the complete response has been parsed.
    pub fn feed(&mut self, data: &[u8]) -> Result<Option<HttpResponse>, ClientError> {
        if !data.is_empty() {
            if matches!(self.phase, ParsePhase::Headers)
                && self.buf.len().saturating_add(data.len())
                    > self.limits.max_header_bytes + self.limits.max_body_bytes
            {
                return Err(ClientError::BodyTooLarge);
            }
            self.buf.extend_from_slice(data);
        }

        loop {
            match self.phase {
                ParsePhase::Headers => {
                    if let Some(hdr_end) = find_subslice(&self.buf, b"\r\n\r\n") {
                        let header_bytes_len = hdr_end + 4;
                        if header_bytes_len > self.limits.max_header_bytes {
                            return Err(ClientError::HeadersTooLarge);
                        }
                        let (status, headers, framing) = parse_status_and_headers(
                            &self.buf[..hdr_end],
                            &self.limits,
                            self.is_head,
                        )?;
                        self.status = status;
                        self.headers = headers;
                        self.buf.drain(..header_bytes_len);

                        self.phase = match framing {
                            BodyFraming::None => ParsePhase::Done,
                            BodyFraming::ContentLength(len) => {
                                if len == 0 {
                                    ParsePhase::Done
                                } else {
                                    self.body.reserve(len.min(self.limits.max_body_bytes));
                                    ParsePhase::FixedBody(len)
                                }
                            }
                            BodyFraming::Chunked => ParsePhase::Chunked(ChunkState::SizeLine, 0),
                        };
                    } else {
                        if self.buf.len() > self.limits.max_header_bytes {
                            return Err(ClientError::HeadersTooLarge);
                        }
                        return Ok(None);
                    }
                }
                ParsePhase::FixedBody(remaining) => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    let take = remaining.min(self.buf.len());
                    if self.body.len().saturating_add(take) > self.limits.max_body_bytes {
                        return Err(ClientError::BodyTooLarge);
                    }
                    self.body.extend_from_slice(&self.buf[..take]);
                    self.buf.drain(..take);
                    let next_rem = remaining - take;
                    if next_rem == 0 {
                        self.phase = ParsePhase::Done;
                    } else {
                        self.phase = ParsePhase::FixedBody(next_rem);
                        return Ok(None);
                    }
                }
                ParsePhase::Chunked(state, chunks_seen) => match state {
                    ChunkState::SizeLine => {
                        let Some(line_end) = find_crlf(&self.buf) else {
                            if self.buf.len() > self.limits.max_chunk_line_bytes {
                                return Err(ClientError::InvalidHttpResponse(
                                    "chunk size line too long",
                                ));
                            }
                            return Ok(None);
                        };
                        if line_end > self.limits.max_chunk_line_bytes {
                            return Err(ClientError::InvalidHttpResponse(
                                "chunk size line too long",
                            ));
                        }
                        let line = &self.buf[..line_end];
                        let chunk_len = parse_chunk_size_line(line)?;
                        self.buf.drain(..line_end + 2);
                        if chunk_len == 0 {
                            self.phase = ParsePhase::Chunked(ChunkState::Trailer, chunks_seen);
                        } else {
                            let next_chunks = chunks_seen.saturating_add(1);
                            if next_chunks > self.limits.max_chunks {
                                return Err(ClientError::InvalidHttpResponse(
                                    "too many HTTP chunks",
                                ));
                            }
                            if self
                                .body
                                .len()
                                .checked_add(chunk_len)
                                .is_none_or(|n| n > self.limits.max_body_bytes)
                            {
                                return Err(ClientError::BodyTooLarge);
                            }
                            self.phase =
                                ParsePhase::Chunked(ChunkState::Data(chunk_len), next_chunks);
                        }
                    }
                    ChunkState::Data(remaining) => {
                        if self.buf.is_empty() {
                            return Ok(None);
                        }
                        let take = remaining.min(self.buf.len());
                        self.body.extend_from_slice(&self.buf[..take]);
                        self.buf.drain(..take);
                        if take == remaining {
                            self.phase = ParsePhase::Chunked(ChunkState::DataCrLf, chunks_seen);
                        } else {
                            self.phase = ParsePhase::Chunked(
                                ChunkState::Data(remaining - take),
                                chunks_seen,
                            );
                            return Ok(None);
                        }
                    }
                    ChunkState::DataCrLf => {
                        if self.buf.len() < 2 {
                            return Ok(None);
                        }
                        if &self.buf[..2] != b"\r\n" {
                            return Err(ClientError::InvalidHttpResponse(
                                "chunk data missing CRLF terminator",
                            ));
                        }
                        self.buf.drain(..2);
                        self.phase = ParsePhase::Chunked(ChunkState::SizeLine, chunks_seen);
                    }
                    ChunkState::Trailer => {
                        let Some(line_end) = find_crlf(&self.buf) else {
                            if self.buf.len() > self.limits.max_header_bytes {
                                return Err(ClientError::HeadersTooLarge);
                            }
                            return Ok(None);
                        };
                        if line_end == 0 {
                            self.buf.drain(..2);
                            self.phase = ParsePhase::Done;
                        } else {
                            // Strictly reject smuggling headers inside trailers.
                            let line =
                                core::str::from_utf8(&self.buf[..line_end]).map_err(|_| {
                                    ClientError::InvalidHttpResponse("non-UTF-8 trailer")
                                })?;
                            let Some((name, val)) = line.split_once(':') else {
                                return Err(ClientError::InvalidHttpResponse("malformed trailer"));
                            };
                            if !is_valid_http_token(name) {
                                return Err(ClientError::InvalidHttpResponse(
                                    "invalid trailer name",
                                ));
                            }
                            let lower = name.to_ascii_lowercase();
                            if lower == "content-length" || lower == "transfer-encoding" {
                                return Err(ClientError::InvalidHttpResponse(
                                    "smuggling header in trailer",
                                ));
                            }
                            validate_header_value(val)?;
                            self.buf.drain(..line_end + 2);
                        }
                    }
                },
                ParsePhase::Done => {
                    return Ok(Some(HttpResponse {
                        status: self.status,
                        headers: core::mem::take(&mut self.headers),
                        body: core::mem::take(&mut self.body),
                    }));
                }
            }
        }
    }

    /// Call on clean EOF from peer to detect truncated responses.
    pub fn finish_eof(self) -> Result<HttpResponse, ClientError> {
        match self.phase {
            ParsePhase::Done => Ok(HttpResponse {
                status: self.status,
                headers: self.headers,
                body: self.body,
            }),
            _ => Err(ClientError::InvalidHttpResponse("truncated HTTP response")),
        }
    }
}

/// Convenience wrapper for parsing a complete HTTP/1.1 response buffer in one call.
pub fn parse_http_response(
    raw: &[u8],
    limits: HttpLimits,
    is_head: bool,
) -> Result<HttpResponse, ClientError> {
    let mut parser = HttpResponseParser::new(limits, is_head);
    if let Some(resp) = parser.feed(raw)? {
        return Ok(resp);
    }
    parser.finish_eof()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            return None;
        }
        if b == b'\r' {
            if i + 1 < buf.len() && buf[i + 1] == b'\n' {
                return Some(i);
            }
            return None;
        }
    }
    None
}

fn is_valid_http_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn parse_chunk_size_line(line: &[u8]) -> Result<usize, ClientError> {
    if line.is_empty() {
        return Err(ClientError::InvalidHttpResponse("empty chunk size line"));
    }
    // Reject chunk extensions and whitespace for strictness.
    if !line.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(ClientError::InvalidHttpResponse("invalid chunk size hex"));
    }
    let s = core::str::from_utf8(line)
        .map_err(|_| ClientError::InvalidHttpResponse("non-UTF-8 chunk size"))?;
    usize::from_str_radix(s, 16)
        .map_err(|_| ClientError::InvalidHttpResponse("chunk size overflow"))
}

type ParsedHeaderBlock = (u16, Vec<(String, String)>, BodyFraming);

fn parse_status_and_headers(
    raw: &[u8],
    limits: &HttpLimits,
    is_head: bool,
) -> Result<ParsedHeaderBlock, ClientError> {
    // Reject any bare CR or bare LF inside the header block.
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\r' => {
                if i + 1 >= raw.len() || raw[i + 1] != b'\n' {
                    return Err(ClientError::InvalidHttpResponse("bare CR in headers"));
                }
                i += 2;
            }
            b'\n' => return Err(ClientError::InvalidHttpResponse("bare LF in headers")),
            _ => i += 1,
        }
    }

    let text = core::str::from_utf8(raw)
        .map_err(|_| ClientError::InvalidHttpResponse("non-UTF-8 HTTP headers"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(ClientError::InvalidHttpResponse("missing status line"))?;

    // Strict HTTP/1.1 status line: `HTTP/1.1 SP 3-DIGIT [SP reason]`
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .ok_or(ClientError::InvalidHttpResponse(
            "expected HTTP/1.1 status line",
        ))?;
    let Some(code_str) = rest.get(..3) else {
        return Err(ClientError::InvalidHttpResponse("truncated status code"));
    };
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ClientError::InvalidHttpResponse("non-digit status code"));
    }
    if let Some(&sep) = rest.as_bytes().get(3) {
        if sep != b' ' {
            return Err(ClientError::InvalidHttpResponse(
                "expected space after status code",
            ));
        }
    }
    let status = code_str
        .parse::<u16>()
        .map_err(|_| ClientError::InvalidHttpResponse("invalid status code"))?;
    if !(100..=599).contains(&status) {
        return Err(ClientError::InvalidHttpResponse("status code out of range"));
    }
    if let Some(reason) = rest.get(4..) {
        validate_header_value(reason).map_err(|_| {
            ClientError::InvalidHttpResponse("control char in status reason phrase")
        })?;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut saw_te = false;

    for line in lines {
        if line.is_empty() {
            return Err(ClientError::InvalidHttpResponse(
                "unexpected blank header line",
            ));
        }
        if headers.len() >= limits.max_headers {
            return Err(ClientError::HeadersTooLarge);
        }
        // Reject obs-fold (lines starting with SP or HTAB).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ClientError::InvalidHttpResponse("obs-fold header rejected"));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ClientError::InvalidHttpResponse("header missing colon"));
        };
        if !is_valid_http_token(name) {
            return Err(ClientError::InvalidHttpResponse("invalid header name"));
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        validate_header_value(val)
            .map_err(|_| ClientError::InvalidHttpResponse("control char in header value"))?;
        let lower = name.to_ascii_lowercase();

        if lower == "content-length" {
            if content_length.is_some() {
                return Err(ClientError::InvalidHttpResponse(
                    "duplicate Content-Length header",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ClientError::InvalidHttpResponse("invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ClientError::BodyTooLarge)?;
            if parsed > limits.max_body_bytes {
                return Err(ClientError::BodyTooLarge);
            }
            content_length = Some(parsed);
        } else if lower == "transfer-encoding" {
            if saw_te {
                return Err(ClientError::InvalidHttpResponse(
                    "duplicate Transfer-Encoding header",
                ));
            }
            saw_te = true;
            if val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(ClientError::InvalidHttpResponse(
                    "unsupported Transfer-Encoding",
                ));
            }
        }

        headers.push((lower, String::from(val)));
    }

    // RFC 9112 §6.3 smuggling prevention: reject Content-Length + Transfer-Encoding together.
    if content_length.is_some() && saw_te {
        return Err(ClientError::InvalidHttpResponse(
            "conflicting Content-Length and Transfer-Encoding",
        ));
    }

    let no_body_allowed = is_head || matches!(status, 204 | 304) || (100..200).contains(&status);
    let framing = if no_body_allowed {
        BodyFraming::None
    } else if is_chunked {
        BodyFraming::Chunked
    } else if let Some(len) = content_length {
        BodyFraming::ContentLength(len)
    } else {
        return Err(ClientError::InvalidHttpResponse(
            "missing Content-Length or Transfer-Encoding",
        ));
    };

    Ok((status, headers, framing))
}

fn serialize_http_request(
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    validate_header_value(method)?;
    validate_header_value(target)?;
    let mut exact_cap = method
        .len()
        .saturating_add(1)
        .saturating_add(target.len())
        .saturating_add(11) // " HTTP/1.1\r\n"
        .saturating_add(21) // "connection: close\r\n\r\n"
        .saturating_add(body.len());
    for &(name, value) in headers {
        validate_header_value(name)?;
        validate_header_value(value)?;
        exact_cap = exact_cap
            .saturating_add(name.len())
            .saturating_add(2)
            .saturating_add(value.len())
            .saturating_add(2);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(exact_cap));
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for &(name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

// ============================================================================
// XML (S3) and JSON (GCS) bounded helpers
// ============================================================================

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(r) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = r;
        } else if let Some(r) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = r;
        } else if let Some(r) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = r;
        } else if let Some(r) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = r;
        } else if let Some(r) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = r;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search = xml;
    while let Some(pos) = search.find(&open) {
        let after_name = &search[pos + open.len()..];
        let first_byte = after_name.as_bytes().first().copied()?;
        if matches!(first_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            let gt = after_name.find('>')?;
            let content_start = &after_name[gt + 1..];
            let end = content_start.find(&close)?;
            return Some(&content_start[..end]);
        }
        search = after_name;
    }
    None
}

fn sanitize_and_truncate_error_field(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        let safe_ch = if ch.is_control() { ' ' } else { ch };
        if out.len().saturating_add(safe_ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(safe_ch);
    }
    out
}

fn detect_s3_xml_error(body: &[u8]) -> Option<ClientError> {
    let text = core::str::from_utf8(body).ok()?;
    let err_block = extract_xml_tag(text, "Error")?;
    let code = extract_xml_tag(err_block, "Code")
        .map(|s| {
            sanitize_and_truncate_error_field(&xml_unescape(s.trim()), MAX_XML_ERROR_FIELD_LEN)
        })
        .unwrap_or_default();
    let message = extract_xml_tag(err_block, "Message")
        .map(|s| {
            sanitize_and_truncate_error_field(&xml_unescape(s.trim()), MAX_XML_ERROR_FIELD_LEN)
        })
        .unwrap_or_default();
    Some(ClientError::S3XmlError { code, message })
}

fn parse_s3_upload_id(body: &[u8]) -> Result<String, ClientError> {
    if let Some(err) = detect_s3_xml_error(body) {
        return Err(err);
    }
    let text = core::str::from_utf8(body).map_err(|_| ClientError::InvalidXml("non-UTF-8 body"))?;
    let raw_id =
        extract_xml_tag(text, "UploadId").ok_or(ClientError::InvalidXml("missing <UploadId>"))?;
    let id = xml_unescape(raw_id.trim());
    if id.is_empty() || id.len() > MAX_UPLOAD_ID_LEN {
        return Err(ClientError::InvalidXml("invalid <UploadId> length"));
    }
    if id
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'<' | b'>' | b'&' | b'"' | b'\''))
    {
        return Err(ClientError::InvalidXml("invalid characters in <UploadId>"));
    }
    Ok(id)
}

fn parse_s3_complete_checksum(body: &[u8]) -> Result<Option<String>, ClientError> {
    if let Some(err) = detect_s3_xml_error(body) {
        return Err(err);
    }
    let text = core::str::from_utf8(body).map_err(|_| ClientError::InvalidXml("non-UTF-8 body"))?;
    let Some(result_block) = extract_xml_tag(text, "CompleteMultipartUploadResult") else {
        return Err(ClientError::InvalidXml(
            "missing <CompleteMultipartUploadResult>",
        ));
    };
    Ok(extract_xml_tag(result_block, "ChecksumSHA256").map(|s| xml_unescape(s.trim())))
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn parse_hex4(bytes: &[u8], start: usize) -> Option<u16> {
    let slice = bytes.get(start..start + 4)?;
    if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let s = core::str::from_utf8(slice).ok()?;
    u16::from_str_radix(s, 16).ok()
}

fn parse_json_string(json: &str, start: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'"' => {
                        out.push('"');
                        i += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 1;
                    }
                    b'/' => {
                        out.push('/');
                        i += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        i += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        i += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 1;
                    }
                    b't' => {
                        out.push('\t');
                        i += 1;
                    }
                    b'u' => {
                        let unit = parse_hex4(bytes, i + 1)?;
                        i += 5;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                                return None;
                            }
                            let low = parse_hex4(bytes, i + 2)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            i += 6;
                            let code =
                                0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            out.push(char::from_u32(code)?);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return None;
                        } else {
                            out.push(char::from_u32(unit as u32)?);
                        }
                    }
                    _ => return None,
                }
            }
            b if b < 0x20 => return None,
            b if b.is_ascii() => {
                out.push(b as char);
                i += 1;
            }
            _ => {
                // `json` is already valid UTF-8, so `str::get(i..)` is O(1).
                let ch = json.get(i..)?.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

fn extract_json_object_slice<'a>(json: &'a str, target_key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut depth = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'}') {
            return None;
        }
        let (key, next_i) = parse_json_string(json, i)?;
        i = next_i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if depth == 0 && key == target_key && bytes.get(i) == Some(&b'{') {
            let obj_start = i;
            let mut inner_depth = 0usize;
            let mut in_str = false;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' => inner_depth += 1,
                        b'}' => {
                            inner_depth -= 1;
                            if inner_depth == 0 {
                                return Some(&json[obj_start..=i]);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            return None;
        }
        // Skip arbitrary JSON value at depth 0.
        match bytes.get(i).copied()? {
            b'"' => {
                let (_, end) = parse_json_string(json, i)?;
                i = end;
            }
            b'{' | b'[' => {
                let mut inner = 0usize;
                let mut in_str = false;
                let mut esc = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if in_str {
                        if esc {
                            esc = false;
                        } else if b == b'\\' {
                            esc = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' | b'[' => inner += 1,
                            b'}' | b']' => {
                                inner = inner.checked_sub(1)?;
                                if inner == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    i += 1;
                }
            }
            _ => {
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                    i += 1;
                }
            }
        }
        depth = 0;
    }
    None
}

fn extract_json_string_field(json: &str, target_key: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'}') {
            return None;
        }
        let (key, next_i) = parse_json_string(json, i)?;
        i = next_i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        match bytes.get(i).copied()? {
            b'"' => {
                let (val, end) = parse_json_string(json, i)?;
                if key == target_key {
                    return Some(val);
                }
                i = end;
            }
            b'{' | b'[' => {
                let mut inner = 0usize;
                let mut in_str = false;
                let mut esc = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if in_str {
                        if esc {
                            esc = false;
                        } else if b == b'\\' {
                            esc = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' | b'[' => inner += 1,
                            b'}' | b']' => {
                                inner = inner.checked_sub(1)?;
                                if inner == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    i += 1;
                }
            }
            _ => {
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                    i += 1;
                }
            }
        }
    }
    None
}

// ============================================================================
// Same-origin Location validator (GCS SSRF protection) & header parsers
// ============================================================================

/// Strictly validates a GCS resumable session `Location` URL against the configured
/// `https://{expected_host}[:{expected_port}]` origin.
///
/// Rejects non-HTTPS schemes, userinfo (`@`), backslashes, fragments, control chars,
/// cross-host or cross-port redirects, and protocol-relative paths (`//...`).
/// Returns the validated origin-relative `path[?query]` target.
pub fn validate_same_origin_location(
    location: &str,
    expected_host: &str,
    expected_port: u16,
) -> Result<String, ClientError> {
    if location.is_empty() || location.len() > MAX_LOCATION_LEN {
        return Err(ClientError::SsrfRedirectRejected);
    }
    if location
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\\' || b == b'#' || b == b'@')
    {
        return Err(ClientError::SsrfRedirectRejected);
    }

    let after_scheme = match (location.get(..8), location.get(8..)) {
        (Some(scheme), Some(rest)) if scheme.eq_ignore_ascii_case("https://") => rest,
        _ => return Err(ClientError::SsrfRedirectRejected),
    };

    let (authority, path_and_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => return Err(ClientError::SsrfRedirectRejected),
    };

    if authority.is_empty() || path_and_query.starts_with("//") {
        return Err(ClientError::SsrfRedirectRejected);
    }

    let (loc_host, loc_port) = match authority.split_once(':') {
        Some((h, p_str)) => {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ClientError::SsrfRedirectRejected);
            }
            let p = p_str
                .parse::<u16>()
                .map_err(|_| ClientError::SsrfRedirectRejected)?;
            if p == 0 {
                return Err(ClientError::SsrfRedirectRejected);
            }
            (h, p)
        }
        None => (authority, DEFAULT_HTTPS_PORT),
    };

    if !loc_host.eq_ignore_ascii_case(expected_host) || loc_port != expected_port {
        return Err(ClientError::SsrfRedirectRejected);
    }

    Ok(String::from(path_and_query))
}

fn parse_goog_crc32c_header(resp: &HttpResponse) -> Result<Option<u32>, ClientError> {
    let mut found: Option<u32> = None;
    for val in resp.header_values(GCS_HASH_HEADER) {
        for part in val.split(',') {
            let trimmed = part.trim();
            if let Some(b64) = trimmed.strip_prefix("crc32c=") {
                let raw = base64_decode(b64.trim())?;
                if raw.len() != 4 {
                    return Err(ClientError::ChecksumMismatch);
                }
                let parsed = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if let Some(prev) = found {
                    if prev != parsed {
                        return Err(ClientError::ChecksumMismatch);
                    }
                }
                found = Some(parsed);
            }
        }
    }
    Ok(found)
}

fn parse_gcs_resume_range(header: &str) -> Result<usize, ClientError> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("bytes=0-")
        .ok_or(ClientError::InvalidResumeRange)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ClientError::InvalidResumeRange);
    }
    rest.parse::<usize>()
        .map_err(|_| ClientError::InvalidResumeRange)
}

fn is_retryable_status(status: u16) -> bool {
    status == 429 || (500..=599).contains(&status)
}

// ============================================================================
// Synchronous transport/clock driver over IO14 P0NetEndpoint
// ============================================================================

/// Monotonic/wall-clock and poll driver for running HTTP/1.1 over `IO14`'s [`P0NetEndpoint`].
pub trait ClientDriver<T: P0NetTransport> {
    /// Returns the current monotonic clock reading in nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// Returns the current wall-clock Unix epoch timestamp in seconds.
    fn now_unix_secs(&mut self) -> u64;
    /// Steps the transport/peer after polling `endpoint` (e.g., pumps an in-memory TLS
    /// server in tests, or yields/sleeps on bare metal).
    fn step(&mut self, endpoint: &mut P0NetEndpoint<T>, now_ns: u64, now_unix_secs: u64);
    /// Called before issuing a retry after HTTP `429` or `5xx`.
    fn on_retry(&mut self, _attempt: usize, _status: u16) {}
    /// Called before issuing a retry with the computed backoff delay in milliseconds
    /// (respecting integer-second `Retry-After` headers when present).
    fn on_retry_with_delay(&mut self, attempt: usize, status: u16, _delay_ms: u64) {
        self.on_retry(attempt, status);
    }
    /// Wall/monotonic timeout in nanoseconds for a single HTTP request exchange.
    fn request_timeout_ns(&self) -> u64 {
        DEFAULT_REQUEST_TIMEOUT_NS
    }
    /// Maximum poll iterations safety cap for a single HTTP request exchange
    /// (guards against frozen clocks).
    fn max_polls(&self) -> usize {
        DEFAULT_MAX_POLLS_PER_REQUEST
    }
}

fn retry_delay_ms(resp: &HttpResponse, attempt: usize) -> u64 {
    if let Some(ra) = resp.header("retry-after") {
        let trimmed = ra.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(secs) = trimmed.parse::<u64>() {
                return secs.saturating_mul(1_000).min(MAX_RETRY_AFTER_MS);
            }
        }
    }
    let shift = attempt.saturating_sub(1).min(8) as u32;
    (100u64.saturating_mul(1u64 << shift)).min(MAX_RETRY_AFTER_MS)
}

fn unique_header_value<'a>(
    resp: &'a HttpResponse,
    name: &str,
) -> Result<Option<&'a str>, ClientError> {
    let mut found: Option<&'a str> = None;
    for val in resp.header_values(name) {
        if let Some(prev) = found {
            if !ct_eq_bytes(prev.as_bytes(), val.as_bytes()) {
                return Err(ClientError::ChecksumMismatch);
            }
        } else {
            found = Some(val);
        }
    }
    Ok(found)
}

fn ensure_min_unix_secs_floor<T: P0NetTransport>(
    endpoint: &P0NetEndpoint<T>,
    required_floor: u64,
) -> Result<(), ClientError> {
    if required_floor == 0 {
        return Err(ClientError::InvalidConfig(
            "min_unix_secs floor must be non-zero",
        ));
    }
    if endpoint.config().min_unix_secs() < required_floor
        || endpoint.high_water_unix_secs() < required_floor
    {
        return Err(ClientError::InvalidConfig(
            "P0NetEndpoint min_unix_secs floor is below caller requirement",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_https_request<T: P0NetTransport, D: ClientDriver<T>>(
    endpoint: &mut P0NetEndpoint<T>,
    tls_config: &P0TlsConfig,
    driver: &mut D,
    server_name: &str,
    remote_ipv4: [u8; 4],
    remote_port: u16,
    limits: HttpLimits,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResponse, ClientError> {
    let raw_req = serialize_http_request(method, target, headers, body)?;
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let max_polls = driver.max_polls();

    let now_unix = driver.now_unix_secs();
    let sid = endpoint
        .connect_tls(server_name, remote_ipv4, remote_port, tls_config, now_unix)
        .map_err(ClientError::Transport)?;

    let res = drive_http_session(endpoint, driver, sid, &raw_req, limits, is_head, max_polls);

    // Always close gracefully (bounded drain for close_notify/FIN) and reclaim the slot.
    let _ = endpoint.close(sid);
    let close_polls = max_polls.min(64);
    for _ in 0..close_polls {
        match endpoint.session_state(sid) {
            Ok(crate::p0_net_tls::P0SessionState::Closed)
            | Ok(crate::p0_net_tls::P0SessionState::Failed(_))
            | Err(_) => break,
            Ok(_) => {
                let now_ns = driver.now_ns();
                let now_unix = driver.now_unix_secs();
                if endpoint.poll(now_ns, now_unix).is_err() {
                    break;
                }
                driver.step(endpoint, now_ns, now_unix);
            }
        }
    }
    let _ = endpoint.remove_session(sid);
    res
}

fn drive_http_session<T: P0NetTransport, D: ClientDriver<T>>(
    endpoint: &mut P0NetEndpoint<T>,
    driver: &mut D,
    sid: P0SessionId,
    raw_req: &[u8],
    limits: HttpLimits,
    is_head: bool,
    max_polls: usize,
) -> Result<HttpResponse, ClientError> {
    let mut parser = HttpResponseParser::new(limits, is_head);
    let mut written = 0usize;
    let mut read_buf = vec![0u8; 16 * 1024];
    let timeout_ns = driver.request_timeout_ns();
    let mut deadline_ns: Option<u64> = None;

    for _ in 0..max_polls {
        let now_ns = driver.now_ns();
        let dl = *deadline_ns.get_or_insert_with(|| now_ns.saturating_add(timeout_ns));
        if now_ns >= dl {
            return Err(ClientError::PollTimeout);
        }
        let now_unix = driver.now_unix_secs();
        endpoint
            .poll(now_ns, now_unix)
            .map_err(ClientError::Transport)?;
        driver.step(endpoint, now_ns, now_unix);

        let hs_done = match endpoint.is_handshake_complete(sid) {
            Ok(done) => done,
            Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                // Drain any already-authenticated bytes (e.g., a complete 503 response
                // sent before FIN without TLS close_notify) before failing.
                loop {
                    match endpoint.read_plaintext(sid, &mut read_buf) {
                        Ok(0) => return parser.finish_eof(),
                        Ok(n) => {
                            let mut feed_res = parser.feed(&read_buf[..n])?;
                            while let Some(resp) = feed_res {
                                if (100..200).contains(&resp.status) {
                                    let leftover = core::mem::take(&mut parser.buf);
                                    parser = HttpResponseParser::new(limits, is_head);
                                    feed_res = if leftover.is_empty() {
                                        None
                                    } else {
                                        parser.feed(&leftover)?
                                    };
                                    continue;
                                }
                                return Ok(resp);
                            }
                        }
                        Err(P0NetError::WouldBlock) => break,
                        Err(e) => return Err(ClientError::Transport(e)),
                    }
                }
                return Err(ClientError::Transport(
                    P0NetError::PeerClosedWithoutCloseNotify,
                ));
            }
            Err(e) => return Err(ClientError::Transport(e)),
        };

        if hs_done && written < raw_req.len() {
            match endpoint.write_plaintext(sid, &raw_req[written..]) {
                Ok(n) => {
                    written += n;
                    let _ = endpoint.poll(now_ns, now_unix);
                    driver.step(endpoint, now_ns, now_unix);
                }
                Err(P0NetError::WouldBlock) => {}
                Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                    // Drain any already-authenticated early HTTP response (e.g., 403 + RST
                    // during a large PUT) before reporting truncation so non-retryable 4xx
                    // statuses are preserved with 0 retries.
                    loop {
                        match endpoint.read_plaintext(sid, &mut read_buf) {
                            Ok(0) => return parser.finish_eof(),
                            Ok(n) => {
                                let mut feed_res = parser.feed(&read_buf[..n])?;
                                while let Some(resp) = feed_res {
                                    if (100..200).contains(&resp.status) {
                                        let leftover = core::mem::take(&mut parser.buf);
                                        parser = HttpResponseParser::new(limits, is_head);
                                        feed_res = if leftover.is_empty() {
                                            None
                                        } else {
                                            parser.feed(&leftover)?
                                        };
                                        continue;
                                    }
                                    return Ok(resp);
                                }
                            }
                            Err(P0NetError::WouldBlock) => break,
                            Err(e) => return Err(ClientError::Transport(e)),
                        }
                    }
                    return Err(ClientError::Transport(
                        P0NetError::PeerClosedWithoutCloseNotify,
                    ));
                }
                Err(e) => return Err(ClientError::Transport(e)),
            }
        }

        // Always drain inbound plaintext even while writing large bodies so early
        // 4xx/5xx responses (e.g., 503 on a large PUT) are observed immediately.
        if hs_done {
            loop {
                match endpoint.read_plaintext(sid, &mut read_buf) {
                    Ok(0) => {
                        return parser.finish_eof();
                    }
                    Ok(n) => {
                        let mut feed_res = parser.feed(&read_buf[..n])?;
                        while let Some(resp) = feed_res {
                            if (100..200).contains(&resp.status) {
                                // Skip interim 1xx responses (e.g., 100 Continue / 102 / 103).
                                let leftover = core::mem::take(&mut parser.buf);
                                parser = HttpResponseParser::new(limits, is_head);
                                feed_res = if leftover.is_empty() {
                                    None
                                } else {
                                    parser.feed(&leftover)?
                                };
                                continue;
                            }
                            return Ok(resp);
                        }
                    }
                    Err(P0NetError::WouldBlock) => break,
                    Err(e) => return Err(ClientError::Transport(e)),
                }
            }
        }
    }

    Err(ClientError::PollTimeout)
}

// ============================================================================
// S3 Backend
// ============================================================================

/// Configuration for [`S3ObjectStore`].
#[derive(Clone)]
pub struct S3Config {
    /// Server hostname for TLS SNI/WebPKI verification and HTTP `Host` header.
    pub host: String,
    /// Resolved IPv4 address of the S3 endpoint.
    pub remote_ipv4: [u8; 4],
    /// Remote TCP port (typically `443`).
    pub remote_port: u16,
    /// Target S3 bucket name (path-style addressing).
    pub bucket: String,
    /// AWS signing region (e.g., `"us-east-1"`).
    pub region: String,
    /// Optional object key prefix prepended to keys.
    pub prefix: String,
    /// AWS SigV4 credentials (zeroized on drop).
    pub credentials: AwsCredentials,
    /// Mandatory caller-supplied Unix epoch floor enforced against `P0NetEndpoint`.
    pub min_unix_secs: u64,
    /// Payloads with `len >= multipart_threshold` use multipart upload.
    pub multipart_threshold: usize,
    /// Size of each multipart upload part in bytes.
    pub multipart_part_size: usize,
    /// Maximum idempotent retries on HTTP `429` or `5xx`.
    pub max_retries: usize,
    /// When `true`, sends `If-None-Match: *` on object creation (`PUT` / `?uploads`)
    /// so immutable manifest/index writes fail rather than overwriting.
    pub create_only: bool,
    /// Test/compatibility opt-in permitting S3 multipart part sizes smaller than 5 MiB.
    /// Defaults to `false` (enforces AWS S3's 5 MiB minimum part size).
    pub allow_non_standard_part_sizes: bool,
    /// Strict HTTP/1.1 framing and size limits.
    pub limits: HttpLimits,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("host", &self.host)
            .field("remote_ipv4", &self.remote_ipv4)
            .field("remote_port", &self.remote_port)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .field("min_unix_secs", &self.min_unix_secs)
            .field("multipart_threshold", &self.multipart_threshold)
            .field("multipart_part_size", &self.multipart_part_size)
            .field("max_retries", &self.max_retries)
            .field("create_only", &self.create_only)
            .field(
                "allow_non_standard_part_sizes",
                &self.allow_non_standard_part_sizes,
            )
            .field("limits", &self.limits)
            .finish()
    }
}

impl S3Config {
    /// Creates an [`S3Config`] with secure production defaults.
    pub fn new(
        host: &str,
        remote_ipv4: [u8; 4],
        bucket: &str,
        region: &str,
        credentials: AwsCredentials,
        min_unix_secs: u64,
    ) -> Result<Self, ClientError> {
        let cfg = Self {
            host: String::from(host),
            remote_ipv4,
            remote_port: DEFAULT_HTTPS_PORT,
            bucket: String::from(bucket),
            region: String::from(region),
            prefix: String::new(),
            credentials,
            min_unix_secs,
            multipart_threshold: DEFAULT_S3_MULTIPART_THRESHOLD,
            multipart_part_size: DEFAULT_S3_PART_SIZE,
            max_retries: DEFAULT_OBJECT_STORE_MAX_RETRIES,
            create_only: false,
            allow_non_standard_part_sizes: false,
            limits: HttpLimits::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), ClientError> {
        validate_host(&self.host)?;
        if self.remote_port == 0 {
            return Err(ClientError::InvalidConfig("remote_port must be non-zero"));
        }
        validate_bucket(&self.bucket)?;
        validate_region(&self.region)?;
        if self.prefix.as_bytes().contains(&0) {
            return Err(ClientError::InvalidConfig("prefix contains NUL byte"));
        }
        if self.min_unix_secs == 0 {
            return Err(ClientError::InvalidConfig("min_unix_secs must be non-zero"));
        }
        if self.multipart_threshold == 0 || self.multipart_part_size == 0 {
            return Err(ClientError::InvalidConfig(
                "multipart threshold and part size must be non-zero",
            ));
        }
        if !self.allow_non_standard_part_sizes && self.multipart_part_size < DEFAULT_S3_PART_SIZE {
            return Err(ClientError::InvalidConfig(
                "S3 multipart_part_size must be >= 5 MiB (set allow_non_standard_part_sizes for tests)",
            ));
        }
        self.limits.validate()?;
        Ok(())
    }
}

struct UploadedPart {
    part_number: usize,
    etag: String,
    sha256_raw: [u8; DIGEST_256_LEN],
    sha256_b64: String,
}

/// S3-compatible [`ObjectStore`] over `IO14`'s [`P0NetEndpoint`] TLS 1.3 client.
pub struct S3ObjectStore<T: P0NetTransport, D: ClientDriver<T>> {
    config: S3Config,
    endpoint: P0NetEndpoint<T>,
    tls_config: P0TlsConfig,
    driver: D,
    last_error: Option<ClientError>,
}

impl<T: P0NetTransport, D: ClientDriver<T>> S3ObjectStore<T, D> {
    /// Constructs a new [`S3ObjectStore`], verifying `config` and `endpoint`'s
    /// caller-supplied `min_unix_secs` floor.
    pub fn new(
        config: S3Config,
        endpoint: P0NetEndpoint<T>,
        tls_config: P0TlsConfig,
        driver: D,
    ) -> Result<Self, ClientError> {
        config.validate()?;
        ensure_min_unix_secs_floor(&endpoint, config.min_unix_secs)?;
        Ok(Self {
            config,
            endpoint,
            tls_config,
            driver,
            last_error: None,
        })
    }

    /// Returns the detailed [`ClientError`] from the most recent failed operation.
    #[must_use]
    pub fn last_error(&self) -> Option<&ClientError> {
        self.last_error.as_ref()
    }

    /// Borrows the underlying [`P0NetEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &P0NetEndpoint<T> {
        &self.endpoint
    }

    /// Mutably borrows the underlying [`P0NetEndpoint`].
    pub fn endpoint_mut(&mut self) -> &mut P0NetEndpoint<T> {
        &mut self.endpoint
    }

    /// Borrows the transport/clock driver.
    #[must_use]
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Consumes the client and returns its inner endpoint and driver.
    pub fn into_parts(self) -> (P0NetEndpoint<T>, D) {
        (self.endpoint, self.driver)
    }

    fn canonical_uri_for(&self, key: &str) -> String {
        let full_key = join_prefix_and_key(&self.config.prefix, key);
        let raw_path = format!("/{}/{}", self.config.bucket, full_key);
        uri_encode_path(&raw_path)
    }

    fn signed_request_with_retry(
        &mut self,
        method: &str,
        canonical_uri: &str,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, ClientError> {
        self.signed_request_inner(
            method,
            canonical_uri,
            query_params,
            extra_headers,
            body,
            true,
        )
    }

    fn signed_request_once(
        &mut self,
        method: &str,
        canonical_uri: &str,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, ClientError> {
        self.signed_request_inner(
            method,
            canonical_uri,
            query_params,
            extra_headers,
            body,
            false,
        )
    }

    fn signed_request_inner(
        &mut self,
        method: &str,
        canonical_uri: &str,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
    ) -> Result<HttpResponse, ClientError> {
        let host_header = format_host_header(&self.config.host, self.config.remote_port);
        let payload_sha256_hex = hex_encode(&Sha256::digest(body));
        let canon_query = canonicalize_query(query_params);
        let req_target = if query_params.is_empty() {
            String::from(canonical_uri)
        } else {
            format!("{canonical_uri}?{}", format_request_query(query_params))
        };
        let content_len_str = body.len().to_string();
        let max_attempts = if allow_retry {
            self.config.max_retries
        } else {
            0
        };

        for attempt in 0..=max_attempts {
            let now_unix = self
                .driver
                .now_unix_secs()
                .max(self.endpoint.high_water_unix_secs());
            let (date_stamp, amz_date) = format_amz_date(now_unix);

            let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 6);
            hdrs.push(("host", &host_header));
            hdrs.push(("x-amz-content-sha256", &payload_sha256_hex));
            hdrs.push(("x-amz-date", &amz_date));
            if let Some(ref tok) = self.config.credentials.session_token {
                hdrs.push(("x-amz-security-token", tok.as_str()));
            }
            for &h in extra_headers {
                hdrs.push(h);
            }

            let sig = sign_aws_sigv4(
                &self.config.credentials,
                &SigV4Request {
                    method,
                    canonical_uri,
                    canonical_query: &canon_query,
                    headers: &hdrs,
                    payload_sha256_hex: &payload_sha256_hex,
                    amz_date: &amz_date,
                    date_stamp: &date_stamp,
                    region: &self.config.region,
                    service: "s3",
                },
            )?;

            let mut wire_hdrs = hdrs;
            wire_hdrs.push(("authorization", &sig.authorization_header));
            if !body.is_empty() || matches!(method, "PUT" | "POST") {
                wire_hdrs.push(("content-length", &content_len_str));
            }

            let resp = execute_https_request(
                &mut self.endpoint,
                &self.tls_config,
                &mut self.driver,
                &self.config.host,
                self.config.remote_ipv4,
                self.config.remote_port,
                self.config.limits,
                method,
                &req_target,
                &wire_hdrs,
                body,
            )?;

            if allow_retry && is_retryable_status(resp.status) {
                if attempt < max_attempts {
                    let delay = retry_delay_ms(&resp, attempt + 1);
                    self.driver
                        .on_retry_with_delay(attempt + 1, resp.status, delay);
                    continue;
                }
                return Err(ClientError::RetryExhausted(resp.status));
            }

            return Ok(resp);
        }

        Err(ClientError::RetryExhausted(503))
    }

    fn reconcile_committed_head(
        &mut self,
        canonical_uri: &str,
        expected: &ObjectRef,
        expected_sha256: &str,
    ) -> bool {
        let Ok(resp) = self.signed_request_with_retry(
            "HEAD",
            canonical_uri,
            &[],
            &[("x-amz-checksum-mode", "ENABLED")],
            &[],
        ) else {
            return false;
        };
        if resp.status != 200 {
            return false;
        }
        let Some(len_str) = resp.header("content-length") else {
            return false;
        };
        let Ok(len) = len_str.parse::<u64>() else {
            return false;
        };
        if len != expected.len {
            return false;
        }
        let Ok(Some(meta_b3)) = unique_header_value(&resp, S3_METADATA_BLAKE3_HEADER) else {
            return false;
        };
        let Ok(parsed_b3) = hex_decode_32(meta_b3) else {
            return false;
        };
        if !ct_eq_bytes(&parsed_b3, &expected.blake3_256) {
            return false;
        }
        match unique_header_value(&resp, S3_CHECKSUM_SHA256_HEADER) {
            Ok(Some(actual_sha)) => ct_eq_bytes(actual_sha.as_bytes(), expected_sha256.as_bytes()),
            Ok(None) => false, // Require provider checksum confirmation on reconcile.
            Err(_) => false,
        }
    }

    fn is_ambiguous_xml_error(err: &ClientError) -> bool {
        matches!(
            err,
            ClientError::S3XmlError { code, .. }
                if matches!(
                    code.as_str(),
                    "InternalError"
                        | "NoSuchUpload"
                        | "RequestTimeout"
                        | "ServiceUnavailable"
                        | "SlowDown"
                )
        )
    }

    fn is_truncated_error(err: &ClientError) -> bool {
        matches!(
            err,
            ClientError::Transport(P0NetError::PeerClosedWithoutCloseNotify)
                | ClientError::InvalidHttpResponse("truncated HTTP response")
        )
    }

    fn put_single_part(
        &mut self,
        canonical_uri: &str,
        key: &str,
        data: &[u8],
    ) -> Result<ObjectRef, ClientError> {
        let obj_ref = build_object_ref(key, data)?;
        let blake3_hex = hex_encode(&obj_ref.blake3_256);
        let sha256_raw = Sha256::digest(data);
        let sha256_b64 = base64_encode(&sha256_raw);

        let mut hdrs = vec![
            (S3_CHECKSUM_SHA256_HEADER, sha256_b64.as_str()),
            (S3_METADATA_BLAKE3_HEADER, blake3_hex.as_str()),
        ];
        if self.config.create_only {
            hdrs.push(("if-none-match", "*"));
        }

        // Retry on 429/5xx AND truncated replies (idempotent PUT; for create_only,
        // reconcile 503/truncated -> 412 via HEAD verifying length, BLAKE3, and SHA-256).
        let mut saw_ambiguous = false;
        let mut final_resp = None;
        for attempt in 0..=self.config.max_retries {
            match self.signed_request_once("PUT", canonical_uri, &[], &hdrs, data) {
                Ok(r) => {
                    if is_retryable_status(r.status) {
                        saw_ambiguous = true;
                        if attempt < self.config.max_retries {
                            let delay = retry_delay_ms(&r, attempt + 1);
                            self.driver
                                .on_retry_with_delay(attempt + 1, r.status, delay);
                            continue;
                        }
                        if self.config.create_only
                            && self.reconcile_committed_head(canonical_uri, &obj_ref, &sha256_b64)
                        {
                            return Ok(obj_ref);
                        }
                        return Err(ClientError::RetryExhausted(r.status));
                    }
                    if self.config.create_only
                        && saw_ambiguous
                        && r.status == 412
                        && self.reconcile_committed_head(canonical_uri, &obj_ref, &sha256_b64)
                    {
                        return Ok(obj_ref);
                    }
                    final_resp = Some(r);
                    break;
                }
                Err(e) => {
                    if Self::is_truncated_error(&e) {
                        saw_ambiguous = true;
                        if self.config.create_only
                            && self.reconcile_committed_head(canonical_uri, &obj_ref, &sha256_b64)
                        {
                            return Ok(obj_ref);
                        }
                        if attempt < self.config.max_retries {
                            let delay = (100u64.saturating_mul(1u64 << attempt.min(8)))
                                .min(MAX_RETRY_AFTER_MS);
                            self.driver.on_retry_with_delay(attempt + 1, 0, delay);
                            continue;
                        }
                    }
                    return Err(e);
                }
            }
        }
        let resp = final_resp.ok_or(ClientError::RetryExhausted(503))?;

        if let Some(err) = detect_s3_xml_error(&resp.body) {
            return Err(err);
        }
        if !matches!(resp.status, 200 | 201 | 204) {
            return Err(ClientError::HttpStatus(resp.status));
        }

        let echoed_sha = unique_header_value(&resp, S3_CHECKSUM_SHA256_HEADER)?
            .ok_or(ClientError::ChecksumMismatch)?;
        if !ct_eq_bytes(echoed_sha.as_bytes(), sha256_b64.as_bytes()) {
            return Err(ClientError::ChecksumMismatch);
        }
        if let Some(echoed_b3) = unique_header_value(&resp, S3_METADATA_BLAKE3_HEADER)? {
            let parsed_b3 = hex_decode_32(echoed_b3)?;
            if !ct_eq_bytes(&parsed_b3, &obj_ref.blake3_256) {
                return Err(ClientError::ChecksumMismatch);
            }
        }

        Ok(obj_ref)
    }

    fn abort_multipart_upload(&mut self, canonical_uri: &str, upload_id: &str) {
        let _ = self.signed_request_with_retry(
            "DELETE",
            canonical_uri,
            &[("uploadId", upload_id)],
            &[],
            &[],
        );
    }

    fn put_multipart(
        &mut self,
        canonical_uri: &str,
        key: &str,
        data: &[u8],
    ) -> Result<ObjectRef, ClientError> {
        let obj_ref = build_object_ref(key, data)?;
        let blake3_hex = hex_encode(&obj_ref.blake3_256);

        let num_parts = data.len().div_ceil(self.config.multipart_part_size);
        if num_parts == 0 || num_parts > MAX_S3_MULTIPART_PARTS {
            return Err(ClientError::InvalidConfig(
                "multipart part count out of S3 range 1..=10000",
            ));
        }

        // 1. InitiateMultipartUpload (`POST ?uploads`) — non-idempotent POST, do not auto-retry.
        // Per AWS S3 docs, conditional `If-None-Match: *` belongs on `CompleteMultipartUpload`.
        let init_hdrs = [
            (S3_CHECKSUM_ALG_HEADER, "SHA256"),
            (S3_METADATA_BLAKE3_HEADER, blake3_hex.as_str()),
        ];
        let init_resp =
            self.signed_request_once("POST", canonical_uri, &[("uploads", "")], &init_hdrs, &[])?;
        if let Some(err) = detect_s3_xml_error(&init_resp.body) {
            return Err(err);
        }
        if init_resp.status != 200 {
            return Err(ClientError::HttpStatus(init_resp.status));
        }
        let upload_id = parse_s3_upload_id(&init_resp.body)?;

        // 2. UploadPart (`PUT ?partNumber=N&uploadId=...`) — idempotent PUT, retry on 429/5xx
        // and truncated transport replies.
        let mut parts: Vec<UploadedPart> = Vec::with_capacity(num_parts);
        for (idx, chunk) in data.chunks(self.config.multipart_part_size).enumerate() {
            let part_number = idx + 1;
            let part_num_str = part_number.to_string();
            let sha_digest = Sha256::digest(chunk);
            let mut sha256_raw = [0u8; DIGEST_256_LEN];
            sha256_raw.copy_from_slice(&sha_digest);
            let sha256_b64 = base64_encode(&sha256_raw);

            let mut part_res = Err(ClientError::RetryExhausted(503));
            for attempt in 0..=self.config.max_retries {
                match self.signed_request_with_retry(
                    "PUT",
                    canonical_uri,
                    &[("partNumber", &part_num_str), ("uploadId", &upload_id)],
                    &[(S3_CHECKSUM_SHA256_HEADER, &sha256_b64)],
                    chunk,
                ) {
                    Ok(r) => {
                        part_res = Ok(r);
                        break;
                    }
                    Err(e) => {
                        if Self::is_truncated_error(&e) && attempt < self.config.max_retries {
                            let delay = (100u64.saturating_mul(1u64 << attempt.min(8)))
                                .min(MAX_RETRY_AFTER_MS);
                            self.driver.on_retry_with_delay(attempt + 1, 0, delay);
                            continue;
                        }
                        part_res = Err(e);
                        break;
                    }
                }
            }

            let part_resp = match part_res {
                Ok(r) => r,
                Err(e) => {
                    self.abort_multipart_upload(canonical_uri, &upload_id);
                    return Err(e);
                }
            };
            if let Some(err) = detect_s3_xml_error(&part_resp.body) {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(err);
            }
            if part_resp.status != 200 {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(ClientError::HttpStatus(part_resp.status));
            }
            let Some(etag) = part_resp.header("etag") else {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(ClientError::InvalidHttpResponse("missing part ETag"));
            };
            if etag.is_empty() || etag.len() > MAX_ETAG_LEN {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(ClientError::InvalidHttpResponse("invalid part ETag"));
            }
            let echoed_sha = match unique_header_value(&part_resp, S3_CHECKSUM_SHA256_HEADER) {
                Ok(Some(v)) => v,
                _ => {
                    self.abort_multipart_upload(canonical_uri, &upload_id);
                    return Err(ClientError::ChecksumMismatch);
                }
            };
            if !ct_eq_bytes(echoed_sha.as_bytes(), sha256_b64.as_bytes()) {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(ClientError::ChecksumMismatch);
            }

            parts.push(UploadedPart {
                part_number,
                etag: String::from(etag),
                sha256_raw,
                sha256_b64,
            });
        }

        // 3. CompleteMultipartUpload (`POST ?uploadId=...`) — non-idempotent POST.
        // Do not blindly retry; on ambiguous 408/429/5xx, XML InternalError/NoSuchUpload,
        // InvalidXml, or transport failure, reconcile via HEAD (length + BLAKE3 + composite SHA-256).
        let mut concat_hasher = Sha256::new();
        let mut xml = String::from(
            "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        );
        for part in &parts {
            concat_hasher.update(part.sha256_raw);
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag><ChecksumSHA256>{}</ChecksumSHA256></Part>",
                part.part_number,
                xml_escape(&part.etag),
                xml_escape(&part.sha256_b64),
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let composite_digest = concat_hasher.finalize();
        let expected_composite = format!("{}-{}", base64_encode(&composite_digest), parts.len());

        let mut complete_hdrs = vec![("content-type", "application/xml")];
        if self.config.create_only {
            complete_hdrs.push(("if-none-match", "*"));
        }
        let complete_res = self.signed_request_once(
            "POST",
            canonical_uri,
            &[("uploadId", &upload_id)],
            &complete_hdrs,
            xml.as_bytes(),
        );
        let complete_resp = match complete_res {
            Ok(r) => r,
            Err(e) => {
                let ambiguous = matches!(
                    e,
                    ClientError::Transport(_)
                        | ClientError::PollTimeout
                        | ClientError::InvalidHttpResponse(_)
                );
                if ambiguous
                    && self.reconcile_committed_head(canonical_uri, &obj_ref, &expected_composite)
                {
                    return Ok(obj_ref);
                }
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(e);
            }
        };

        let status_ambiguous =
            complete_resp.status == 408 || is_retryable_status(complete_resp.status);
        // S3 may return HTTP 200 OK or 5xx with an embedded XML `<Error>` body.
        if let Some(err) = detect_s3_xml_error(&complete_resp.body) {
            if (status_ambiguous || Self::is_ambiguous_xml_error(&err))
                && self.reconcile_committed_head(canonical_uri, &obj_ref, &expected_composite)
            {
                return Ok(obj_ref);
            }
            self.abort_multipart_upload(canonical_uri, &upload_id);
            return Err(err);
        }
        if status_ambiguous {
            if self.reconcile_committed_head(canonical_uri, &obj_ref, &expected_composite) {
                return Ok(obj_ref);
            }
            self.abort_multipart_upload(canonical_uri, &upload_id);
            return Err(ClientError::HttpStatus(complete_resp.status));
        }
        if complete_resp.status != 200 {
            self.abort_multipart_upload(canonical_uri, &upload_id);
            return Err(ClientError::HttpStatus(complete_resp.status));
        }

        let xml_checksum = match parse_s3_complete_checksum(&complete_resp.body) {
            Ok(c) => c,
            Err(e) => {
                if matches!(e, ClientError::InvalidXml(_))
                    && self.reconcile_committed_head(canonical_uri, &obj_ref, &expected_composite)
                {
                    return Ok(obj_ref);
                }
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(e);
            }
        };
        let hdr_checksum = match unique_header_value(&complete_resp, S3_CHECKSUM_SHA256_HEADER) {
            Ok(c) => c,
            Err(e) => {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(e);
            }
        };
        let confirmed = xml_checksum.as_deref().or(hdr_checksum);
        let Some(actual_composite) = confirmed else {
            self.abort_multipart_upload(canonical_uri, &upload_id);
            return Err(ClientError::ChecksumMismatch);
        };
        if !ct_eq_bytes(actual_composite.as_bytes(), expected_composite.as_bytes()) {
            self.abort_multipart_upload(canonical_uri, &upload_id);
            return Err(ClientError::ChecksumMismatch);
        }
        if let (Some(xc), Some(hc)) = (xml_checksum.as_deref(), hdr_checksum) {
            if !ct_eq_bytes(xc.as_bytes(), hc.as_bytes()) {
                self.abort_multipart_upload(canonical_uri, &upload_id);
                return Err(ClientError::ChecksumMismatch);
            }
        }

        Ok(obj_ref)
    }

    fn record_err<R>(&mut self, res: Result<R, ClientError>) -> Result<R, ObjectStoreError> {
        match res {
            Ok(v) => {
                self.last_error = None;
                Ok(v)
            }
            Err(e) => {
                let mapped = ObjectStoreError::from(e.clone());
                self.last_error = Some(e);
                Err(mapped)
            }
        }
    }
}

impl<T: P0NetTransport, D: ClientDriver<T>> ObjectStore for S3ObjectStore<T, D> {
    fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let uri = self.canonical_uri_for(key);
        let res = if data.len() >= self.config.multipart_threshold {
            self.put_multipart(&uri, key, data)
        } else {
            self.put_single_part(&uri, key, data)
        };
        self.record_err(res)
    }

    fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let uri = self.canonical_uri_for(key);
        let res = (|| {
            let mut resp_opt = None;
            for attempt in 0..=self.config.max_retries {
                match self.signed_request_with_retry(
                    "GET",
                    &uri,
                    &[],
                    &[("x-amz-checksum-mode", "ENABLED")],
                    &[],
                ) {
                    Ok(r) => {
                        resp_opt = Some(r);
                        break;
                    }
                    Err(e) => {
                        let truncated = matches!(
                            e,
                            ClientError::Transport(P0NetError::PeerClosedWithoutCloseNotify)
                                | ClientError::InvalidHttpResponse("truncated HTTP response")
                        );
                        if truncated && attempt < self.config.max_retries {
                            let delay = (100u64.saturating_mul(1u64 << attempt.min(8)))
                                .min(MAX_RETRY_AFTER_MS);
                            self.driver.on_retry_with_delay(attempt + 1, 0, delay);
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
            let resp = resp_opt.ok_or(ClientError::RetryExhausted(503))?;
            if resp.status == 404 {
                return Err(ClientError::NotFound);
            }
            if resp.status != 200 {
                if let Some(err) = detect_s3_xml_error(&resp.body) {
                    return Err(err);
                }
                return Err(ClientError::HttpStatus(resp.status));
            }
            let meta_b3 = unique_header_value(&resp, S3_METADATA_BLAKE3_HEADER)?
                .ok_or(ClientError::ChecksumMismatch)?;
            let expected = hex_decode_32(meta_b3)?;
            let actual = *blake3::hash(&resp.body).as_bytes();
            if !ct_eq_bytes(&expected, &actual) {
                return Err(ClientError::ChecksumMismatch);
            }
            if let Some(hdr_sha) = unique_header_value(&resp, S3_CHECKSUM_SHA256_HEADER)? {
                if !hdr_sha.contains('-') {
                    let expected = base64_decode(hdr_sha)?;
                    let actual = Sha256::digest(&resp.body);
                    if !ct_eq_bytes(&expected, &actual) {
                        return Err(ClientError::ChecksumMismatch);
                    }
                }
            }
            Ok(resp.body)
        })();
        self.record_err(res)
    }

    fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let uri = self.canonical_uri_for(key);
        let res = (|| {
            let resp = self.signed_request_with_retry(
                "HEAD",
                &uri,
                &[],
                &[("x-amz-checksum-mode", "ENABLED")],
                &[],
            )?;
            if resp.status == 404 {
                return Err(ClientError::NotFound);
            }
            if resp.status != 200 {
                return Err(ClientError::HttpStatus(resp.status));
            }
            let len_str = resp
                .header("content-length")
                .ok_or(ClientError::InvalidHttpResponse(
                    "HEAD missing Content-Length",
                ))?;
            let len = len_str
                .parse::<u64>()
                .map_err(|_| ClientError::InvalidHttpResponse("HEAD invalid Content-Length"))?;
            let meta_b3 = unique_header_value(&resp, S3_METADATA_BLAKE3_HEADER)?
                .ok_or(ClientError::ChecksumMismatch)?;
            let blake3_256 = hex_decode_32(meta_b3)?;
            let obj_ref = ObjectRef {
                key: String::from(key),
                len,
                blake3_256,
            };
            obj_ref.validate().map_err(|_| ClientError::InvalidKey)?;
            Ok(obj_ref)
        })();
        self.record_err(res)
    }

    fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let uri = self.canonical_uri_for(key);
        let res = (|| {
            let resp = self.signed_request_with_retry("DELETE", &uri, &[], &[], &[])?;
            if resp.status == 404 {
                return Err(ClientError::NotFound);
            }
            if !matches!(resp.status, 200 | 204) {
                return Err(ClientError::HttpStatus(resp.status));
            }
            Ok(())
        })();
        self.record_err(res)
    }
}

// ============================================================================
// GCS Backend
// ============================================================================

/// Configuration for [`GcsObjectStore`].
#[derive(Clone)]
pub struct GcsConfig {
    /// Server hostname for TLS SNI/WebPKI verification, HTTP `Host`, and same-origin checks.
    pub host: String,
    /// Resolved IPv4 address of the GCS endpoint.
    pub remote_ipv4: [u8; 4],
    /// Remote TCP port (typically `443`).
    pub remote_port: u16,
    /// Target GCS bucket name.
    pub bucket: String,
    /// Optional object key prefix prepended to keys.
    pub prefix: String,
    /// OAuth2 bearer token credentials (zeroized on drop).
    pub credentials: GcsCredentials,
    /// Mandatory caller-supplied Unix epoch floor enforced against `P0NetEndpoint`.
    pub min_unix_secs: u64,
    /// Payloads with `len >= resumable_threshold` use resumable multipart `PUT`.
    pub resumable_threshold: usize,
    /// Chunk size for resumable multipart `PUT` (defaults to 256 KiB; real GCS requires
    /// multiples of 256 KiB for non-final chunks).
    pub resumable_chunk_size: usize,
    /// Maximum idempotent retries on HTTP `429` or `5xx`.
    pub max_retries: usize,
    /// When `true`, appends `ifGenerationMatch=0` on object creation (`multipart` /
    /// `resumable`) so immutable manifest/index writes fail rather than overwriting.
    pub create_only: bool,
    /// Test/compatibility opt-in permitting GCS resumable chunk sizes that are not
    /// multiples of 256 KiB. Defaults to `false`.
    pub allow_non_standard_part_sizes: bool,
    /// Strict HTTP/1.1 framing and size limits.
    pub limits: HttpLimits,
}

impl fmt::Debug for GcsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsConfig")
            .field("host", &self.host)
            .field("remote_ipv4", &self.remote_ipv4)
            .field("remote_port", &self.remote_port)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .field("min_unix_secs", &self.min_unix_secs)
            .field("resumable_threshold", &self.resumable_threshold)
            .field("resumable_chunk_size", &self.resumable_chunk_size)
            .field("max_retries", &self.max_retries)
            .field("create_only", &self.create_only)
            .field(
                "allow_non_standard_part_sizes",
                &self.allow_non_standard_part_sizes,
            )
            .field("limits", &self.limits)
            .finish()
    }
}

impl GcsConfig {
    /// Creates a [`GcsConfig`] with secure production defaults.
    pub fn new(
        host: &str,
        remote_ipv4: [u8; 4],
        bucket: &str,
        credentials: GcsCredentials,
        min_unix_secs: u64,
    ) -> Result<Self, ClientError> {
        let cfg = Self {
            host: String::from(host),
            remote_ipv4,
            remote_port: DEFAULT_HTTPS_PORT,
            bucket: String::from(bucket),
            prefix: String::new(),
            credentials,
            min_unix_secs,
            resumable_threshold: DEFAULT_GCS_RESUMABLE_THRESHOLD,
            resumable_chunk_size: DEFAULT_GCS_RESUMABLE_CHUNK_SIZE,
            max_retries: DEFAULT_OBJECT_STORE_MAX_RETRIES,
            create_only: false,
            allow_non_standard_part_sizes: false,
            limits: HttpLimits::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), ClientError> {
        validate_host(&self.host)?;
        if self.remote_port == 0 {
            return Err(ClientError::InvalidConfig("remote_port must be non-zero"));
        }
        validate_bucket(&self.bucket)?;
        if self.prefix.as_bytes().contains(&0) {
            return Err(ClientError::InvalidConfig("prefix contains NUL byte"));
        }
        if self.min_unix_secs == 0 {
            return Err(ClientError::InvalidConfig("min_unix_secs must be non-zero"));
        }
        if self.resumable_threshold == 0 || self.resumable_chunk_size == 0 {
            return Err(ClientError::InvalidConfig(
                "resumable threshold and chunk size must be non-zero",
            ));
        }
        if !self.allow_non_standard_part_sizes
            && !self
                .resumable_chunk_size
                .is_multiple_of(DEFAULT_GCS_RESUMABLE_CHUNK_SIZE)
        {
            return Err(ClientError::InvalidConfig(
                "GCS resumable_chunk_size must be a multiple of 256 KiB (set allow_non_standard_part_sizes for tests)",
            ));
        }
        self.limits.validate()?;
        Ok(())
    }
}

/// GCS JSON API [`ObjectStore`] over `IO14`'s [`P0NetEndpoint`] TLS 1.3 client.
pub struct GcsObjectStore<T: P0NetTransport, D: ClientDriver<T>> {
    config: GcsConfig,
    endpoint: P0NetEndpoint<T>,
    tls_config: P0TlsConfig,
    driver: D,
    last_error: Option<ClientError>,
}

impl<T: P0NetTransport, D: ClientDriver<T>> GcsObjectStore<T, D> {
    /// Constructs a new [`GcsObjectStore`], verifying `config` and `endpoint`'s
    /// caller-supplied `min_unix_secs` floor.
    pub fn new(
        config: GcsConfig,
        endpoint: P0NetEndpoint<T>,
        tls_config: P0TlsConfig,
        driver: D,
    ) -> Result<Self, ClientError> {
        config.validate()?;
        ensure_min_unix_secs_floor(&endpoint, config.min_unix_secs)?;
        Ok(Self {
            config,
            endpoint,
            tls_config,
            driver,
            last_error: None,
        })
    }

    /// Returns the detailed [`ClientError`] from the most recent failed operation.
    #[must_use]
    pub fn last_error(&self) -> Option<&ClientError> {
        self.last_error.as_ref()
    }

    /// Borrows the underlying [`P0NetEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &P0NetEndpoint<T> {
        &self.endpoint
    }

    /// Mutably borrows the underlying [`P0NetEndpoint`].
    pub fn endpoint_mut(&mut self) -> &mut P0NetEndpoint<T> {
        &mut self.endpoint
    }

    /// Borrows the transport/clock driver.
    #[must_use]
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Consumes the client and returns its inner endpoint and driver.
    pub fn into_parts(self) -> (P0NetEndpoint<T>, D) {
        (self.endpoint, self.driver)
    }

    fn full_object_name(&self, key: &str) -> String {
        join_prefix_and_key(&self.config.prefix, key)
    }

    fn request_with_retry(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, ClientError> {
        self.request_inner(method, target, extra_headers, body, true)
    }

    fn request_once(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, ClientError> {
        self.request_inner(method, target, extra_headers, body, false)
    }

    fn request_inner(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
    ) -> Result<HttpResponse, ClientError> {
        let (resp, _saw_retryable) =
            self.request_inner_with_meta(method, target, extra_headers, body, allow_retry)?;
        Ok(resp)
    }

    fn request_inner_with_meta(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
    ) -> Result<(HttpResponse, bool), ClientError> {
        let host_header = format_host_header(&self.config.host, self.config.remote_port);
        let auth_header = Zeroizing::new(format!(
            "Bearer {}",
            self.config.credentials.bearer_token.as_str()
        ));
        let content_len_str = body.len().to_string();
        let max_attempts = if allow_retry {
            self.config.max_retries
        } else {
            0
        };
        let mut saw_retryable = false;

        for attempt in 0..=max_attempts {
            let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 4);
            hdrs.push(("host", &host_header));
            hdrs.push(("authorization", auth_header.as_str()));
            for &h in extra_headers {
                hdrs.push(h);
            }
            if !body.is_empty() || matches!(method, "PUT" | "POST") {
                hdrs.push(("content-length", &content_len_str));
            }

            let resp = execute_https_request(
                &mut self.endpoint,
                &self.tls_config,
                &mut self.driver,
                &self.config.host,
                self.config.remote_ipv4,
                self.config.remote_port,
                self.config.limits,
                method,
                target,
                &hdrs,
                body,
            )?;

            if allow_retry && is_retryable_status(resp.status) {
                saw_retryable = true;
                if attempt < max_attempts {
                    let delay = retry_delay_ms(&resp, attempt + 1);
                    self.driver
                        .on_retry_with_delay(attempt + 1, resp.status, delay);
                    continue;
                }
                return Err(ClientError::RetryExhausted(resp.status));
            }
            return Ok((resp, saw_retryable));
        }

        Err(ClientError::RetryExhausted(503))
    }

    fn fetch_object_metadata(
        &mut self,
        key: &str,
    ) -> Result<(ObjectRef, Option<u32>, Option<String>), ClientError> {
        let enc_name = uri_encode_segment(&self.full_object_name(key));
        let target = format!("/storage/v1/b/{}/o/{enc_name}", self.config.bucket);
        let resp = self.request_with_retry("GET", &target, &[], &[])?;
        if resp.status == 404 {
            return Err(ClientError::NotFound);
        }
        if resp.status != 200 {
            return Err(ClientError::HttpStatus(resp.status));
        }
        let text = core::str::from_utf8(&resp.body)
            .map_err(|_| ClientError::InvalidHttpResponse("non-UTF-8 GCS metadata JSON"))?;
        let size_str = extract_json_string_field(text, "size").ok_or(
            ClientError::InvalidHttpResponse("GCS metadata missing size"),
        )?;
        let len = size_str
            .parse::<u64>()
            .map_err(|_| ClientError::InvalidHttpResponse("GCS metadata invalid size"))?;
        let generation = match extract_json_string_field(text, "generation") {
            Some(g) => {
                if g.is_empty() || !g.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ClientError::InvalidHttpResponse(
                        "GCS metadata invalid generation",
                    ));
                }
                Some(g)
            }
            None => None,
        };
        let crc32c = extract_json_string_field(text, "crc32c")
            .map(|b64| {
                let raw = base64_decode(&b64)?;
                if raw.len() != 4 {
                    return Err(ClientError::ChecksumMismatch);
                }
                Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            })
            .transpose()?;
        let meta_obj =
            extract_json_object_slice(text, "metadata").ok_or(ClientError::ChecksumMismatch)?;
        let meta_b3 = extract_json_string_field(meta_obj, "skyuos-blake3")
            .ok_or(ClientError::ChecksumMismatch)?;
        let blake3_256 = hex_decode_32(&meta_b3)?;
        let obj_ref = ObjectRef {
            key: String::from(key),
            len,
            blake3_256,
        };
        obj_ref.validate().map_err(|_| ClientError::InvalidKey)?;
        Ok((obj_ref, crc32c, generation))
    }

    fn reconcile_committed_gcs_metadata(
        &mut self,
        key: &str,
        expected: &ObjectRef,
        expected_crc32c: u32,
    ) -> bool {
        let Ok((meta_ref, meta_crc, _gen)) = self.fetch_object_metadata(key) else {
            return false;
        };
        if meta_ref.len != expected.len || !ct_eq_bytes(&meta_ref.blake3_256, &expected.blake3_256)
        {
            return false;
        }
        match meta_crc {
            Some(c) => c == expected_crc32c,
            None => true,
        }
    }

    fn verify_gcs_upload_confirmation(
        resp: &HttpResponse,
        expected_crc32c: u32,
        expected_blake3: &[u8; DIGEST_256_LEN],
    ) -> Result<(), ClientError> {
        let hdr_crc = parse_goog_crc32c_header(resp)?;
        let json_crc = core::str::from_utf8(&resp.body)
            .ok()
            .and_then(|s| extract_json_string_field(s, "crc32c"))
            .map(|b64| {
                let raw = base64_decode(&b64)?;
                if raw.len() != 4 {
                    return Err(ClientError::ChecksumMismatch);
                }
                Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            })
            .transpose()?;

        let confirmed_crc = hdr_crc.or(json_crc).ok_or(ClientError::ChecksumMismatch)?;
        if confirmed_crc != expected_crc32c {
            return Err(ClientError::ChecksumMismatch);
        }
        if let (Some(hc), Some(jc)) = (hdr_crc, json_crc) {
            if hc != jc {
                return Err(ClientError::ChecksumMismatch);
            }
        }

        let hdr_b3 = unique_header_value(resp, GCS_METADATA_BLAKE3_HEADER)?
            .map(hex_decode_32)
            .transpose()?;
        let json_b3 = core::str::from_utf8(&resp.body)
            .ok()
            .and_then(|text| extract_json_object_slice(text, "metadata"))
            .and_then(|meta_obj| extract_json_string_field(meta_obj, "skyuos-blake3"))
            .map(|s| hex_decode_32(&s))
            .transpose()?;

        // Require BLAKE3 metadata confirmation (header or JSON metadata) so uploads
        // never silently succeed without storing the metadata required by HEAD/GET.
        let confirmed_b3 = hdr_b3.or(json_b3).ok_or(ClientError::ChecksumMismatch)?;
        if !ct_eq_bytes(&confirmed_b3, expected_blake3) {
            return Err(ClientError::ChecksumMismatch);
        }
        if let (Some(hb), Some(jb)) = (hdr_b3, json_b3) {
            if !ct_eq_bytes(&hb, &jb) {
                return Err(ClientError::ChecksumMismatch);
            }
        }

        Ok(())
    }

    fn cancel_resumable_session(&mut self, session_target: &str) {
        let _ = self.request_with_retry("DELETE", session_target, &[], &[]);
    }

    fn put_single_shot(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ClientError> {
        let obj_ref = build_object_ref(key, data)?;
        let obj_name = self.full_object_name(key);
        let enc_name = uri_encode_segment(&obj_name);
        // Use `uploadType=multipart` (multipart/related) rather than `uploadType=media`
        // so real GCS persists `metadata.skyuos-blake3` alongside `crc32c`.
        let mut target = format!(
            "/upload/storage/v1/b/{}/o?uploadType=multipart&name={enc_name}",
            self.config.bucket
        );
        if self.config.create_only {
            target.push_str("&ifGenerationMatch=0");
        }

        let crc32c = crc32c_checksum(data);
        let crc_b64 = base64_encode(&crc32c.to_be_bytes());
        let blake3_hex = hex_encode(&obj_ref.blake3_256);
        let meta_json = format!(
            "{{\"name\":\"{}\",\"crc32c\":\"{}\",\"metadata\":{{\"skyuos-blake3\":\"{}\"}}}}",
            json_escape(&obj_name),
            crc_b64,
            blake3_hex
        );

        let boundary = format!("skyuos_ck10_{}", &blake3_hex[..24]);
        let content_type = format!("multipart/related; boundary={boundary}");
        let mut multipart_body = Vec::with_capacity(meta_json.len() + data.len() + 256);
        multipart_body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta_json}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        multipart_body.extend_from_slice(data);
        multipart_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        // Non-idempotent multipart creation POST: do not blindly retry on 429/5xx.
        // On ambiguous 408/429/5xx/transport error, reconcile via JSON metadata GET.
        let resp = match self.request_once(
            "POST",
            &target,
            &[("content-type", content_type.as_str())],
            &multipart_body,
        ) {
            Ok(r) => r,
            Err(e) => {
                let ambiguous = matches!(
                    e,
                    ClientError::Transport(_)
                        | ClientError::PollTimeout
                        | ClientError::InvalidHttpResponse(_)
                );
                if ambiguous && self.reconcile_committed_gcs_metadata(key, &obj_ref, crc32c) {
                    return Ok(obj_ref);
                }
                return Err(e);
            }
        };
        if (resp.status == 408 || is_retryable_status(resp.status))
            && self.reconcile_committed_gcs_metadata(key, &obj_ref, crc32c)
        {
            return Ok(obj_ref);
        }
        if !matches!(resp.status, 200 | 201) {
            return Err(ClientError::HttpStatus(resp.status));
        }

        Self::verify_gcs_upload_confirmation(&resp, crc32c, &obj_ref.blake3_256)?;
        Ok(obj_ref)
    }

    fn put_resumable(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ClientError> {
        let obj_ref = build_object_ref(key, data)?;
        let obj_name = self.full_object_name(key);
        let enc_name = uri_encode_segment(&obj_name);
        let mut init_target = format!(
            "/upload/storage/v1/b/{}/o?uploadType=resumable&name={enc_name}",
            self.config.bucket
        );
        if self.config.create_only {
            init_target.push_str("&ifGenerationMatch=0");
        }

        let crc32c = crc32c_checksum(data);
        let crc_b64 = base64_encode(&crc32c.to_be_bytes());
        let blake3_hex = hex_encode(&obj_ref.blake3_256);
        let total_len_str = data.len().to_string();
        let meta_json = format!(
            "{{\"name\":\"{}\",\"crc32c\":\"{}\",\"metadata\":{{\"skyuos-blake3\":\"{}\"}}}}",
            json_escape(&obj_name),
            crc_b64,
            blake3_hex
        );

        // 1. Initiate resumable session — non-idempotent POST, do not auto-retry.
        let init_resp = self.request_once(
            "POST",
            &init_target,
            &[
                ("content-type", "application/json"),
                ("x-upload-content-type", "application/octet-stream"),
                ("x-upload-content-length", &total_len_str),
                (GCS_METADATA_BLAKE3_HEADER, &blake3_hex),
            ],
            meta_json.as_bytes(),
        )?;
        if !matches!(init_resp.status, 200 | 201) {
            return Err(ClientError::HttpStatus(init_resp.status));
        }

        let location = init_resp
            .header("location")
            .ok_or(ClientError::SsrfRedirectRejected)?;
        // Strict same-origin validation prevents SSRF redirects to attacker hosts.
        let session_target =
            validate_same_origin_location(location, &self.config.host, self.config.remote_port)?;

        // 2. Upload chunks with Content-Range / 308 Resume Incomplete -> 200 OK.
        let total = data.len();
        let mut offset = 0usize;
        let mut low_progress_rounds = 0usize;
        while offset < total {
            let end = (offset + self.config.resumable_chunk_size).min(total);
            let chunk = &data[offset..end];
            let content_range = format!("bytes {offset}-{}/{total}", end - 1);

            let chunk_res = self.request_with_retry(
                "PUT",
                &session_target,
                &[
                    ("content-type", "application/octet-stream"),
                    ("content-range", &content_range),
                ],
                chunk,
            );
            let resp = match chunk_res {
                Ok(r) => r,
                Err(e) => {
                    self.cancel_resumable_session(&session_target);
                    return Err(e);
                }
            };

            if end < total {
                if resp.status != 308 {
                    self.cancel_resumable_session(&session_target);
                    return Err(ClientError::HttpStatus(resp.status));
                }
                let next_offset = match resp.header("range") {
                    None => offset, // Missing Range means server accepted 0 new bytes.
                    Some(range_hdr) => {
                        let acked_end = match parse_gcs_resume_range(range_hdr) {
                            Ok(v) => v,
                            Err(e) => {
                                self.cancel_resumable_session(&session_target);
                                return Err(e);
                            }
                        };
                        if acked_end >= end {
                            self.cancel_resumable_session(&session_target);
                            return Err(ClientError::InvalidResumeRange);
                        }
                        if acked_end < offset {
                            offset
                        } else {
                            acked_end + 1
                        }
                    }
                };

                let advanced = next_offset.saturating_sub(offset);
                let expected_min = (chunk.len() / 2).max(1);
                if advanced < expected_min {
                    low_progress_rounds += 1;
                    if low_progress_rounds >= MAX_LOW_PROGRESS_ROUNDS {
                        self.cancel_resumable_session(&session_target);
                        return Err(ClientError::InvalidResumeRange);
                    }
                } else {
                    low_progress_rounds = 0;
                }
                offset = next_offset;
            } else {
                if !matches!(resp.status, 200 | 201) {
                    self.cancel_resumable_session(&session_target);
                    return Err(ClientError::HttpStatus(resp.status));
                }
                if let Err(e) =
                    Self::verify_gcs_upload_confirmation(&resp, crc32c, &obj_ref.blake3_256)
                {
                    self.cancel_resumable_session(&session_target);
                    return Err(e);
                }
                return Ok(obj_ref);
            }
        }

        self.cancel_resumable_session(&session_target);
        Err(ClientError::PartialUpload)
    }

    fn record_err<R>(&mut self, res: Result<R, ClientError>) -> Result<R, ObjectStoreError> {
        match res {
            Ok(v) => {
                self.last_error = None;
                Ok(v)
            }
            Err(e) => {
                let mapped = ObjectStoreError::from(e.clone());
                self.last_error = Some(e);
                Err(mapped)
            }
        }
    }
}

impl<T: P0NetTransport, D: ClientDriver<T>> ObjectStore for GcsObjectStore<T, D> {
    fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let res = if data.len() >= self.config.resumable_threshold {
            self.put_resumable(key, data)
        } else {
            self.put_single_shot(key, data)
        };
        self.record_err(res)
    }

    fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let enc_name = uri_encode_segment(&self.full_object_name(key));
        let target = format!(
            "/storage/v1/b/{}/o/{enc_name}?alt=media",
            self.config.bucket
        );
        let res = (|| {
            // GCS `alt=media` responses do not carry `x-goog-meta-*` headers; read
            // authoritative `size`, `generation`, `crc32c`, and `metadata.skyuos-blake3`
            // from the JSON object resource first and pin the media GET to that generation.
            // Use a single flat retry loop (no nested `(max_retries+1)^2` retries) so a
            // concurrent overwrite between metadata and media GET (404 on old generation)
            // cleanly refetches metadata and retries within `max_retries`.
            let (mut meta_ref, mut meta_crc, mut generation) = self.fetch_object_metadata(key)?;
            let mut resp_opt = None;
            for attempt in 0..=self.config.max_retries {
                let media_target = match generation {
                    Some(ref g) => format!("{target}&generation={g}"),
                    None => target.clone(),
                };
                match self.request_once("GET", &media_target, &[], &[]) {
                    Ok(r) => {
                        if is_retryable_status(r.status) {
                            if attempt < self.config.max_retries {
                                let delay = retry_delay_ms(&r, attempt + 1);
                                self.driver
                                    .on_retry_with_delay(attempt + 1, r.status, delay);
                                continue;
                            }
                            return Err(ClientError::RetryExhausted(r.status));
                        }
                        if r.status == 404
                            && generation.is_some()
                            && attempt < self.config.max_retries
                        {
                            let delay = (100u64.saturating_mul(1u64 << attempt.min(8)))
                                .min(MAX_RETRY_AFTER_MS);
                            self.driver.on_retry_with_delay(attempt + 1, 404, delay);
                            let (new_ref, new_crc, new_gen) = self.fetch_object_metadata(key)?;
                            meta_ref = new_ref;
                            meta_crc = new_crc;
                            generation = new_gen;
                            continue;
                        }
                        resp_opt = Some(r);
                        break;
                    }
                    Err(e) => {
                        let truncated = matches!(
                            e,
                            ClientError::Transport(P0NetError::PeerClosedWithoutCloseNotify)
                                | ClientError::InvalidHttpResponse("truncated HTTP response")
                        );
                        if truncated && attempt < self.config.max_retries {
                            let delay = (100u64.saturating_mul(1u64 << attempt.min(8)))
                                .min(MAX_RETRY_AFTER_MS);
                            self.driver.on_retry_with_delay(attempt + 1, 0, delay);
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
            let resp = resp_opt.ok_or(ClientError::RetryExhausted(503))?;
            if resp.status == 404 {
                return Err(ClientError::NotFound);
            }
            if resp.status != 200 {
                return Err(ClientError::HttpStatus(resp.status));
            }
            if (resp.body.len() as u64) != meta_ref.len {
                return Err(ClientError::ChecksumMismatch);
            }
            let actual_crc = crc32c_checksum(&resp.body);
            if let Some(expected_crc) = meta_crc {
                if actual_crc != expected_crc {
                    return Err(ClientError::ChecksumMismatch);
                }
            }
            if let Some(expected_crc) = parse_goog_crc32c_header(&resp)? {
                if actual_crc != expected_crc {
                    return Err(ClientError::ChecksumMismatch);
                }
            }
            let actual_b3 = *blake3::hash(&resp.body).as_bytes();
            if !ct_eq_bytes(&meta_ref.blake3_256, &actual_b3) {
                return Err(ClientError::ChecksumMismatch);
            }
            Ok(resp.body)
        })();
        self.record_err(res)
    }

    fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let res = self
            .fetch_object_metadata(key)
            .map(|(obj_ref, _, _)| obj_ref);
        self.record_err(res)
    }

    fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
        if let Err(e) = validate_object_key(key) {
            return self.record_err(Err(e));
        }
        let enc_name = uri_encode_segment(&self.full_object_name(key));
        let target = format!("/storage/v1/b/{}/o/{enc_name}", self.config.bucket);
        let res = (|| {
            let (resp, saw_retryable) =
                self.request_inner_with_meta("DELETE", &target, &[], &[], true)?;
            if resp.status == 404 {
                if saw_retryable {
                    return Ok(());
                }
                return Err(ClientError::NotFound);
            }
            if !matches!(resp.status, 200 | 204) {
                return Err(ClientError::HttpStatus(resp.status));
            }
            Ok(())
        })();
        self.record_err(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn crc32c_rfc3720_kat() {
        assert_eq!(crc32c_checksum(b""), 0x0000_0000);
        assert_eq!(crc32c_checksum(b"123456789"), 0xE306_9283);
        let part1 = crc32c_update(0, b"1234");
        let full = crc32c_update(part1, b"56789");
        assert_eq!(full, 0xE306_9283);
    }

    #[test]
    fn aws_sigv4_official_s3_kat() {
        let creds = AwsCredentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        )
        .unwrap();
        let (date_stamp, amz_date) = format_amz_date(1_369_353_600); // 2013-05-24T00:00:00Z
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
        assert_eq!(
            sig.authorization_header,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn http_parser_rejects_smuggling_and_parses_chunked() {
        let limits = HttpLimits::default();
        // Valid chunked response
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw, limits, false).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");

        // Dual Content-Length
        let dual_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
        assert!(matches!(
            parse_http_response(dual_cl, limits, false),
            Err(ClientError::InvalidHttpResponse(_))
        ));

        // Conflicting Content-Length + Transfer-Encoding
        let cl_te = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(matches!(
            parse_http_response(cl_te, limits, false),
            Err(ClientError::InvalidHttpResponse(_))
        ));

        // Bare LF rejected
        let bare_lf = b"HTTP/1.1 200 OK\nContent-Length: 0\n\n";
        assert!(matches!(
            parse_http_response(bare_lf, limits, false),
            Err(ClientError::InvalidHttpResponse(_))
        ));

        // Oversized body rejected before buffering
        let small_limits = HttpLimits {
            max_body_bytes: 4,
            ..limits
        };
        let too_big = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            parse_http_response(too_big, small_limits, false),
            Err(ClientError::BodyTooLarge)
        );

        // Oversized headers rejected
        let tiny_hdr = HttpLimits {
            max_header_bytes: 16,
            ..limits
        };
        assert_eq!(
            parse_http_response(raw, tiny_hdr, false),
            Err(ClientError::HeadersTooLarge)
        );
    }

    #[test]
    fn same_origin_location_rejects_ssrf() {
        assert_eq!(
            validate_same_origin_location(
                "https://storage.googleapis.com/upload/storage/v1/b/test/o?upload_id=abc",
                "storage.googleapis.com",
                443
            )
            .unwrap(),
            "/upload/storage/v1/b/test/o?upload_id=abc"
        );
        // Cross-host, scheme downgrade, port mismatch, userinfo, suffix spoof
        for bad in [
            "http://storage.googleapis.com/upload?id=1",
            "https://evil.example/upload?id=1",
            "https://storage.googleapis.com.evil.example/upload?id=1",
            "https://storage.googleapis.com:8443/upload?id=1",
            "https://storage.googleapis.com@evil.example/upload?id=1",
            "https://storage.googleapis.com//evil.example",
            "//storage.googleapis.com/upload?id=1",
            "https://storage.googleapis.com/upload\r\nX-Injected: 1",
        ] {
            assert_eq!(
                validate_same_origin_location(bad, "storage.googleapis.com", 443),
                Err(ClientError::SsrfRedirectRejected),
                "expected SSRF rejection for {bad}"
            );
        }
    }

    #[test]
    fn credentials_debug_redacted_and_crlf_rejected() {
        let aws = AwsCredentials::new("AKIASECRET", "SUPERSECRET").unwrap();
        let dbg = format!("{aws:?}");
        assert!(!dbg.contains("AKIASECRET"));
        assert!(!dbg.contains("SUPERSECRET"));
        assert!(matches!(
            AwsCredentials::new("AKIA\r\nX: 1", "secret"),
            Err(ClientError::HeaderInjection)
        ));

        let gcs = GcsCredentials::new("ya29.secret_token").unwrap();
        let gdbg = format!("{gcs:?}");
        assert!(!gdbg.contains("ya29.secret_token"));
        assert!(matches!(
            GcsCredentials::new("ya29.bad\ntoken"),
            Err(ClientError::HeaderInjection)
        ));
    }

    #[test]
    fn base64_roundtrip_and_strictness() {
        for len in 0..=16 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64_encode(&data);
            assert_eq!(base64_decode(&enc).unwrap(), data);
        }
        assert_eq!(base64_decode("YWJj\n"), Err(ClientError::ChecksumMismatch));
        assert_eq!(base64_decode("AB=="), Err(ClientError::ChecksumMismatch)); // non-canonical pad bits
        assert_eq!(base64_decode("===="), Err(ClientError::ChecksumMismatch));
        assert_eq!(base64_decode("A"), Err(ClientError::ChecksumMismatch));
        // Empty vec check to use alloc::vec import cleanly
        let empty = vec![];
        assert_eq!(base64_encode(&empty), "");
    }

    #[test]
    fn p1_1_utf8_boundaries_and_control_char_sanitization() {
        // Non-ASCII in HTTP status code must return Err, not panic
        let bad_status = b"HTTP/1.1 20\xc3\xa9 x\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(bad_status, HttpLimits::default(), false).is_err());

        // Non-ASCII straddling byte 8 in Location must return SsrfRedirectRejected, not panic
        assert_eq!(
            validate_same_origin_location("https:/\u{00e9}/x", "storage.googleapis.com", 443),
            Err(ClientError::SsrfRedirectRejected)
        );

        // Multibyte UTF-8 straddling byte 256 inside S3 XML <Message> must not panic
        // and control characters must be sanitized to spaces.
        let mut msg = "a".repeat(255);
        msg.push('\u{00e9}'); // bytes 255..257
        msg.push_str("\u{0007}\ntail");
        let xml = format!("<Error><Code>Bad\r\nCode</Code><Message>{msg}</Message></Error>");
        match detect_s3_xml_error(xml.as_bytes()).expect("error detected") {
            ClientError::S3XmlError { code, message } => {
                assert_eq!(code, "Bad  Code");
                assert!(message.len() <= MAX_XML_ERROR_FIELD_LEN);
                assert!(!message.chars().any(char::is_control));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn p2_6_p2_7_p2_9_p2_11_security_and_validation_regressions() {
        // P2-6: SigV4Request / SigV4Signature Debug must redact session token & auth header
        let creds = AwsCredentials::new("AKIAKEY", "SECRETKEY")
            .unwrap()
            .with_session_token("STS_SUPER_SECRET_TOKEN")
            .unwrap();
        let req = SigV4Request {
            method: "GET",
            canonical_uri: "/b/k",
            canonical_query: "",
            headers: &[
                ("host", "example.com"),
                ("x-amz-security-token", "STS_SUPER_SECRET_TOKEN"),
                ("x-amz-date", "20260615T000000Z"),
            ],
            payload_sha256_hex: EMPTY_SHA256_HEX,
            amz_date: "20260615T000000Z",
            date_stamp: "20260615",
            region: "us-east-1",
            service: "s3",
        };
        assert!(!format!("{req:?}").contains("STS_SUPER_SECRET_TOKEN"));
        let sig = sign_aws_sigv4(&creds, &req).unwrap();
        let sig_dbg = format!("{sig:?}");
        assert!(!sig_dbg.contains("STS_SUPER_SECRET_TOKEN"));
        assert!(!sig_dbg.contains("AKIAKEY"));

        // P2-7: Dot path traversal segments rejected
        for bad in [
            ".",
            "..",
            "../other-bucket/secret",
            "a/./b",
            "a/../b",
            "a/..",
        ] {
            assert_eq!(
                validate_object_key(bad),
                Err(ClientError::InvalidKey),
                "key={bad}"
            );
        }
        assert!(validate_object_key("tenant/a..b/file.ext").is_ok());

        // P2-9: JSON parser skips non-ASCII & \uXXXX escapes (including surrogate pairs) before crc32c
        let json = "{\"name\":\"obj-\u{00e9}-\\u0041-\\uD83D\\uDE00\",\"crc32c\":\"4waSgw==\",\"metadata\":{\"skyuos-blake3\":\"00\"}}";
        assert_eq!(
            extract_json_string_field(json, "crc32c").as_deref(),
            Some("4waSgw==")
        );
        // parse_hex4 must reject non-hex sign chars like `+`.
        assert_eq!(parse_hex4(b"+041", 0), None);
        assert_eq!(
            extract_json_string_field("{\"name\":\"\\u+041\",\"crc32c\":\"4waSgw==\"}", "crc32c"),
            None
        );
        // P1-4: Non-ASCII JSON parsing must stay linear (128 KiB non-ASCII runs cleanly).
        let big_non_ascii = alloc::format!(
            "{{\"name\":\"{}\",\"crc32c\":\"4waSgw==\"}}",
            "\u{00e9}".repeat(64 * 1024)
        );
        assert_eq!(
            extract_json_string_field(&big_non_ascii, "crc32c").as_deref(),
            Some("4waSgw==")
        );

        // P2-11: Default part/chunk size validation
        let mut s3_cfg = S3Config::new(
            "s3.internal",
            [192, 0, 2, 1],
            "bucket",
            "us-east-1",
            AwsCredentials::new("AK", "SK").unwrap(),
            1_700_000_000,
        )
        .unwrap();
        s3_cfg.multipart_part_size = 1024;
        assert!(matches!(
            s3_cfg.validate(),
            Err(ClientError::InvalidConfig(_))
        ));
        s3_cfg.allow_non_standard_part_sizes = true;
        assert!(s3_cfg.validate().is_ok());

        let mut gcs_cfg = GcsConfig::new(
            "gcs.internal",
            [192, 0, 2, 1],
            "bucket",
            GcsCredentials::new("tok").unwrap(),
            1_700_000_000,
        )
        .unwrap();
        gcs_cfg.resumable_chunk_size = 1000;
        assert!(matches!(
            gcs_cfg.validate(),
            Err(ClientError::InvalidConfig(_))
        ));
        gcs_cfg.allow_non_standard_part_sizes = true;
        assert!(gcs_cfg.validate().is_ok());

        // P2-5: Retry-After integer seconds parsed and capped
        let r_ra = HttpResponse {
            status: 429,
            headers: vec![(String::from("retry-after"), String::from("2"))],
            body: Vec::new(),
        };
        assert_eq!(retry_delay_ms(&r_ra, 1), 2_000);
        let r_cap = HttpResponse {
            status: 429,
            headers: vec![(String::from("retry-after"), String::from("999"))],
            body: Vec::new(),
        };
        assert_eq!(retry_delay_ms(&r_cap, 1), MAX_RETRY_AFTER_MS);
    }
}
