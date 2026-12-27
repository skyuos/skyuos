//! Intel TDX DCAP Quote v4 parser, ECDSA P-256 SHA-256 verifier, and host-only
//! test QE signer / TLS 1.3 KMS loopback fixtures (`IT08a-tdx-bringup-sim`).
//!
//! # Scope and Security Notes
//!
//! - The parser ([`TdxQuoteV4`]) is `#![no_std]` and pure safe Rust
//!   (crate-level `#![forbid(unsafe_code)]`), validating every structural
//!   invariant required by the Intel TDX DCAP Quoting Library API (Quote v4,
//!   ECDSA-256-with-P-256 curve, TD Quote Body `584` bytes):
//!   - total wire length in `700..=65536` bytes (full DCAP Quote v4 with
//!     required outer `cert_data_type == 6` QE Report Certification Data is at
//!     least `1226` bytes: `632 + 4 + 64 + 64 + 6 + 384 + 64 + 2 + 6`)
//!   - header `version == 4`
//!   - header `att_key_type == 2` (ECDSA-256-with-P-256)
//!   - header `tee_type == 0x0000_0081` (Intel TDX)
//!   - header reserved bytes (`0x008..0x00C`) all zero
//!   - TD Quote Body (`0x030..0x278`, `584` bytes): `tee_tcb_svn[16]`,
//!     `mrseam[48]`, `mrsigner_seam[48]`, `seamattributes[8]`,
//!     `tdattributes[8]`, `xfam[8]`, `mrtd[48]`, `mrconfigid[48]`,
//!     `mrowner[48]`, `mrownerconfig[48]`, `rtmr[0..4][48]`, `reportdata[64]`
//!   - exact `signature_data_len` framing (`bytes.len() == 632 + 4 + signature_data_len`)
//!     and `signature_data_len >= 590` (`quote_signature[64]` +
//!     `attestation_pub_key[64]` + outer type-6 envelope)
//!   - required Intel DCAP Quote Library API §§A.3.8–A.3.12 outer
//!     `qe_certification_data` with `cert_data_type == 6` (`QE Report
//!     Certification Data`), containing exact `384`-byte `qe_report`,
//!     `64`-byte `qe_report_sig`, `u16` LE `qe_auth_data_size` + `qe_auth_data`,
//!     and nested certification data (`type(2) || size(4) || data(size)`) fitting
//!     **exactly** to the end of the quote with zero trailing bytes
//! - Host-side verification ([`TdxEvidencePolicy`], [`TdxEvidenceVerifier`]) uses
//!   `aws-lc-rs` (`ECDSA_P256_SHA256_FIXED`) against a pinned QE attestation
//!   public key (uncompressed SEC1 P-256, 65 bytes), checking:
//!   - constant-time equality between `quote.attestation_pub_key` and pinned key
//!   - ECDSA P-256 SHA-256 signature over `quote[0x000..0x278]` (`632` bytes)
//!   - `seamattributes == 0`
//!   - `tdattributes` policy bits per Intel TDX Module v1.5 Base Architecture
//!     Spec & Linux `arch/x86/include/asm/shared/tdx.h`:
//!     - `DEBUG` (bit 0) `== 0`
//!     - `SEPT_VE_DISABLE` (bit 28) `== 1`
//!     - `MIGRATABLE` (bit 29) `== 0`
//!     - `PERFMON` (bit 63) `== 0`
//!   - component-wise **byte-by-byte** `tee_tcb_svn[i] >= min_tee_tcb_svn[i]`
//!     for every `i in 0..16` (so a higher byte can never mask a downgraded byte)
//!   - constant-time equality for `mrseam`, `mrtd`, and `reportdata`
//! - **Simulated QE trust anchor (`IT08a`):** [`TestTdxQeSigner`] and
//!   [`TdxKmsLoopback`] are **host-only test fixtures**
//!   (`cfg(not(target_os = "none"))`). `TestTdxQeSigner` emits valid type-6
//!   structural framing with placeholder `qe_report`, `qe_report_sig`,
//!   `qe_auth_data`, and nested PCK certification data contents. Full Intel PCS
//!   PCK / QE X.509 certificate-chain verification against the Intel Root CA,
//!   QE report/signature verification, CRL/TCB-Info collateral evaluation, and
//!   live TDX silicon quoting belong to `IT08b-tdx-bringup-hw`.

use core::fmt;

use crate::identity::{LaunchDigest, VerificationError, LAUNCH_DIGEST_LEN, REPORT_DATA_LEN};

/// Byte length of the Intel DCAP Quote v4 header (`0x000..0x030`).
pub const TDX_QUOTE_HEADER_LEN: usize = 48;

/// Byte length of the Intel TDX 1.0/1.5 TD Quote Body inside Quote v4 (`0x030..0x278`).
pub const TDX_QUOTE_BODY_LEN: usize = 584;

/// Byte length of the signed Quote v4 prefix (`header || body` = `0x000..0x278`).
pub const TDX_SIGNED_BODY_LEN: usize = TDX_QUOTE_HEADER_LEN + TDX_QUOTE_BODY_LEN;

/// Byte offset of `signature_data_len` (`u32` LE) immediately after the signed body.
pub const TDX_OFF_SIG_DATA_LEN: usize = TDX_SIGNED_BODY_LEN;

/// Byte offset of the variable-length `quote_signature_data` section.
pub const TDX_OFF_SIG_DATA: usize = TDX_OFF_SIG_DATA_LEN + 4;

/// Minimum wire length enforced for `EVIDENCE_KIND_TDX` (`700` bytes).
///
/// Full DCAP Quote v4 structural parsing additionally requires
/// [`TDX_QUOTE_V4_MIN_LEN`] (`1226` bytes) to carry the mandatory type-6 QE
/// Report Certification Data envelope (Intel DCAP API §§A.3.8–A.3.12).
pub const TDX_QUOTE_MIN_LEN: usize = 700;

/// Maximum wire length enforced for `EVIDENCE_KIND_TDX` (`64_512` bytes).
///
/// Leaves `1024` bytes of headroom inside `MAX_KMS_FRAME_PAYLOAD_LEN`
/// (`65_536` bytes) for the `ReleaseDeksWire` envelope, keys, nonce, tenant
/// list, signature, and placement grant.
pub const TDX_QUOTE_MAX_LEN: usize = 64 * 1024 - 1024;

/// Supported Intel DCAP Quote format version (`4`).
pub const TDX_QUOTE_VERSION_V4: u16 = 4;

/// Attestation key type for ECDSA-256-with-P-256 curve (`2`).
pub const TDX_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;

/// TEE type identifier for Intel TDX (`0x0000_0081`).
pub const TDX_TEE_TYPE_TDX: u32 = 0x0000_0081;

/// Canonical Intel QE Vendor ID (`939A7233-F79C-4CA9-940A-0DB3957F0607`).
pub const TDX_INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9A, 0x72, 0x33, 0xF7, 0x9C, 0x4C, 0xA9, 0x94, 0x0A, 0x0D, 0xB3, 0x95, 0x7F, 0x06, 0x07,
];

/// Byte length of `TEE_TCB_SVN` (`16` independent single-byte components).
pub const TDX_TCB_SVN_LEN: usize = 16;

/// Byte length of a TDX SHA-384 measurement register (`MRSEAM`, `MRTD`, `RTMR*`, etc.).
pub const TDX_MR_LEN: usize = 48;

/// Number of runtime-extendable measurement registers (`RTMR0..RTMR3`).
pub const TDX_RTMR_COUNT: usize = 4;

/// Byte length of `header.user_data`.
pub const TDX_HEADER_USER_DATA_LEN: usize = 20;

/// Byte length of a fixed big-endian ECDSA P-256 signature (`r[32] || s[32]`).
pub const TDX_P256_FIXED_SIG_LEN: usize = 64;

/// Byte length of raw ECDSA P-256 attestation public key coordinates (`X[32] || Y[32]`).
pub const TDX_P256_RAW_PUBKEY_LEN: usize = 64;

/// Byte length of an uncompressed SEC1 P-256 public key (`0x04 || X[32] || Y[32]`).
pub const TDX_P256_SEC1_UNCOMPRESSED_LEN: usize = 65;

/// Byte length of `quote_signature[64] + attestation_pub_key[64]`.
pub const TDX_MIN_SIG_DATA_LEN: usize = TDX_P256_FIXED_SIG_LEN + TDX_P256_RAW_PUBKEY_LEN;

/// Byte length of a `qe_certification_data` header (`cert_data_type: u16 LE || size: u32 LE`).
pub const TDX_QE_CERT_DATA_HDR_LEN: usize = 6;

/// Required outer `qe_certification_data.cert_data_type` for TD Quote v4
/// (`6` = `QE Report Certification Data`, Intel DCAP API §§A.3.8–A.3.12).
pub const TDX_QE_CERT_DATA_TYPE_QE_REPORT: u16 = 6;

/// Default nested certification data type emitted by [`TestTdxQeSigner`]
/// (`5` = concatenated PEM PCK certificate chain; placeholder payload in `IT08a`).
pub const TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN: u16 = 5;

/// Byte length of the SGX QE Report inside type-6 `QE Report Certification Data` (`384` B).
pub const TDX_QE_REPORT_LEN: usize = 384;

/// Byte length of the ECDSA P-256 QE Report signature (`64` B).
pub const TDX_QE_REPORT_SIG_LEN: usize = 64;

/// Byte length of the `qe_auth_data_size` field (`u16` LE).
pub const TDX_QE_AUTH_DATA_LEN_FIELD_LEN: usize = 2;

/// Minimum byte length of `quote_signature_data` for a structurally complete
/// Quote v4 carrying type-6 `QE Report Certification Data` (`590` B =
/// `64 + 64 + 6 + 384 + 64 + 2 + 6`).
pub const TDX_V4_MIN_SIG_DATA_LEN: usize = TDX_MIN_SIG_DATA_LEN
    + TDX_QE_CERT_DATA_HDR_LEN
    + TDX_QE_REPORT_LEN
    + TDX_QE_REPORT_SIG_LEN
    + TDX_QE_AUTH_DATA_LEN_FIELD_LEN
    + TDX_QE_CERT_DATA_HDR_LEN;

/// Minimum total byte length of a structurally complete Intel TDX DCAP Quote v4
/// with zero-length `qe_auth_data` and nested certification data (`1226` B =
/// `632 + 4 + 590`).
pub const TDX_QUOTE_V4_MIN_LEN: usize = TDX_OFF_SIG_DATA + TDX_V4_MIN_SIG_DATA_LEN;

// Quote header byte offsets (Intel DCAP Quoting Library API Appendix A.3.1).
/// Byte offset of header `version` (`u16` LE).
pub const TDX_OFF_VERSION: usize = 0x000;
/// Byte offset of header `att_key_type` (`u16` LE).
pub const TDX_OFF_ATT_KEY_TYPE: usize = 0x002;
/// Byte offset of header `tee_type` (`u32` LE).
pub const TDX_OFF_TEE_TYPE: usize = 0x004;
/// Byte offset of header `reserved` (`4` bytes, must be zero in Quote v4).
pub const TDX_OFF_HEADER_RESERVED: usize = 0x008;
/// Byte offset of header `qe_vendor_id` (`16` bytes).
pub const TDX_OFF_QE_VENDOR_ID: usize = 0x00C;
/// Byte offset of header `user_data` (`20` bytes).
pub const TDX_OFF_USER_DATA: usize = 0x01C;

// TD Quote Body byte offsets (absolute from Quote byte 0; Intel DCAP API Appendix A.3.2).
/// Byte offset of `TEE_TCB_SVN` (`16` bytes).
pub const TDX_OFF_TEE_TCB_SVN: usize = 0x030;
/// Byte offset of `MRSEAM` (`48` bytes).
pub const TDX_OFF_MRSEAM: usize = 0x040;
/// Byte offset of `MRSIGNER_SEAM` (`48` bytes).
pub const TDX_OFF_MRSIGNER_SEAM: usize = 0x070;
/// Byte offset of `SEAMATTRIBUTES` (`u64` LE; must be `0`).
pub const TDX_OFF_SEAMATTRIBUTES: usize = 0x0A0;
/// Byte offset of `TDATTRIBUTES` (`u64` LE).
pub const TDX_OFF_TDATTRIBUTES: usize = 0x0A8;
/// Byte offset of `XFAM` (`u64` LE).
pub const TDX_OFF_XFAM: usize = 0x0B0;
/// Byte offset of `MRTD` (`48` bytes).
pub const TDX_OFF_MRTD: usize = 0x0B8;
/// Byte offset of `MRCONFIGID` (`48` bytes).
pub const TDX_OFF_MRCONFIGID: usize = 0x0E8;
/// Byte offset of `MROWNER` (`48` bytes).
pub const TDX_OFF_MROWNER: usize = 0x118;
/// Byte offset of `MROWNERCONFIG` (`48` bytes).
pub const TDX_OFF_MROWNERCONFIG: usize = 0x148;
/// Byte offset of `RTMR0` (`4 × 48 = 192` bytes, `0x178..0x238`).
pub const TDX_OFF_RTMR0: usize = 0x178;
/// Byte offset of `REPORTDATA` (`64` bytes, `0x238..0x278`).
pub const TDX_OFF_REPORTDATA: usize = 0x238;

// `TDATTRIBUTES` policy bit positions per Intel TDX Module v1.5 Base Architecture Spec
// (confirmed against Linux `arch/x86/include/asm/shared/tdx.h`:
//  `TDX_TD_ATTR_DEBUG_BIT = 0`, `TDX_TD_ATTR_SEPT_VE_DISABLE_BIT = 28`,
//  `TDX_TD_ATTR_MIGRATABLE_BIT = 29`, `TDX_TD_ATTR_PERFMON_BIT = 63`).
/// `TDATTRIBUTES.DEBUG` (bit 0): when `1`, the host VMM may inspect/modify TD state (untrusted).
pub const TDX_TD_ATTR_DEBUG_BIT: u64 = 1 << 0;
/// `TDATTRIBUTES.SEPT_VE_DISABLE` (bit 28): must be `1` so pending-page S-EPT violations do not inject `#VE`.
pub const TDX_TD_ATTR_SEPT_VE_DISABLE_BIT: u64 = 1 << 28;
/// `TDATTRIBUTES.MIGRATABLE` (bit 29): when `1`, the TD may be migrated by a Migration TD (disallowed here).
pub const TDX_TD_ATTR_MIGRATABLE_BIT: u64 = 1 << 29;
/// `TDATTRIBUTES.PERFMON` (bit 63): when `1`, host/guest PMU exposure is enabled (disallowed here).
pub const TDX_TD_ATTR_PERFMON_BIT: u64 = 1 << 63;

/// Default valid production `TDATTRIBUTES` value (`SEPT_VE_DISABLE=1`, `DEBUG=0`, `MIGRATABLE=0`, `PERFMON=0`).
pub const TDX_TD_ATTR_DEFAULT_VALID: u64 = TDX_TD_ATTR_SEPT_VE_DISABLE_BIT;

/// Strict allow-list mask of permitted `TDATTRIBUTES` bits (`SEPT_VE_DISABLE` bit 28 only).
///
/// Every other bit — including `DEBUG` (0), the remaining TD-under-debug /
/// profiling group (bits 1–7 such as `HGS_PLUS_PROF`, `PERF_PROF`, `PMT_PROF`),
/// `MIGRATABLE` (29), `PERFMON` (63), and all reserved bits — fails closed.
pub const TDX_TD_ATTR_ALLOWED_MASK: u64 = TDX_TD_ATTR_SEPT_VE_DISABLE_BIT;

/// Default allowed `XFAM` bitmask (`x87` bit 0 + `SSE` bit 1 = `0x03`).
pub const TDX_XFAM_DEFAULT_ALLOWED_MASK: u64 = 0x03;

// Compile-time layout assertions against Intel TDX DCAP Quote v4 spec (§§A.3.1–A.3.12).
const _: () = {
    assert!(TDX_OFF_VERSION == 0x000);
    assert!(TDX_OFF_ATT_KEY_TYPE == 0x002);
    assert!(TDX_OFF_TEE_TYPE == 0x004);
    assert!(TDX_OFF_HEADER_RESERVED == 0x008);
    assert!(TDX_OFF_QE_VENDOR_ID == 0x00C);
    assert!(TDX_OFF_USER_DATA == 0x01C);
    assert!(TDX_OFF_USER_DATA + TDX_HEADER_USER_DATA_LEN == TDX_QUOTE_HEADER_LEN);
    assert!(TDX_QUOTE_HEADER_LEN == 0x030);

    assert!(TDX_OFF_TEE_TCB_SVN == 0x030);
    assert!(TDX_OFF_TEE_TCB_SVN + TDX_TCB_SVN_LEN == TDX_OFF_MRSEAM);
    assert!(TDX_OFF_MRSEAM + TDX_MR_LEN == TDX_OFF_MRSIGNER_SEAM);
    assert!(TDX_OFF_MRSIGNER_SEAM + TDX_MR_LEN == TDX_OFF_SEAMATTRIBUTES);
    assert!(TDX_OFF_SEAMATTRIBUTES + 8 == TDX_OFF_TDATTRIBUTES);
    assert!(TDX_OFF_TDATTRIBUTES + 8 == TDX_OFF_XFAM);
    assert!(TDX_OFF_XFAM + 8 == TDX_OFF_MRTD);
    assert!(TDX_OFF_MRTD + LAUNCH_DIGEST_LEN == TDX_OFF_MRCONFIGID);
    assert!(TDX_OFF_MRCONFIGID + TDX_MR_LEN == TDX_OFF_MROWNER);
    assert!(TDX_OFF_MROWNER + TDX_MR_LEN == TDX_OFF_MROWNERCONFIG);
    assert!(TDX_OFF_MROWNERCONFIG + TDX_MR_LEN == TDX_OFF_RTMR0);
    assert!(TDX_OFF_RTMR0 + TDX_RTMR_COUNT * TDX_MR_LEN == TDX_OFF_REPORTDATA);
    assert!(TDX_OFF_REPORTDATA + REPORT_DATA_LEN == TDX_SIGNED_BODY_LEN);
    assert!(TDX_SIGNED_BODY_LEN == 0x278);
    assert!(TDX_SIGNED_BODY_LEN == 632);
    assert!(TDX_OFF_SIG_DATA_LEN == 0x278);
    assert!(TDX_OFF_SIG_DATA == 0x27C);
    assert!(TDX_OFF_REPORTDATA + REPORT_DATA_LEN <= TDX_QUOTE_MIN_LEN);
    assert!(TDX_OFF_SIG_DATA + TDX_MIN_SIG_DATA_LEN == 764);
    assert!(TDX_V4_MIN_SIG_DATA_LEN == 590);
    assert!(TDX_QUOTE_V4_MIN_LEN == 1226);
    assert!(TDX_QUOTE_MIN_LEN <= TDX_QUOTE_V4_MIN_LEN);
    assert!(TDX_QUOTE_V4_MIN_LEN <= TDX_QUOTE_MAX_LEN);
    assert!(TDX_P256_SEC1_UNCOMPRESSED_LEN == 1 + TDX_P256_RAW_PUBKEY_LEN);
};

/// Errors produced by [`TdxQuoteV4::parse`], [`TdxEvidenceVerifier`], and
/// [`TestTdxQeSigner`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TdxEvidenceError {
    /// Quote byte length was outside `[TDX_QUOTE_MIN_LEN, TDX_QUOTE_MAX_LEN]`.
    InvalidLength {
        /// Actual byte length received.
        len: usize,
        /// Minimum allowed byte length (`700`).
        min: usize,
        /// Maximum allowed byte length (`64_512`).
        max: usize,
    },
    /// Header `version` was not `4`.
    UnsupportedVersion(u16),
    /// Header `att_key_type` was not `2` (ECDSA-256-with-P-256).
    UnsupportedAttKeyType(u16),
    /// Header `tee_type` was not `0x0000_0081` (Intel TDX).
    UnsupportedTeeType(u32),
    /// Header reserved bytes `0x008..0x00C` were non-zero.
    NonZeroHeaderReserved,
    /// `signature_data_len` did not fit cleanly inside the quote, or trailing
    /// padding beyond `signature_data_len` contained non-zero bytes.
    InvalidSignatureDataLength {
        /// Declared `signature_data_len`.
        declared: u32,
        /// Remaining bytes available after `0x27C`.
        available: usize,
    },
    /// `signature_data_len` was smaller than [`TDX_V4_MIN_SIG_DATA_LEN`] (`590` bytes).
    SignatureDataTooShort {
        /// Actual `signature_data_len`.
        len: usize,
        /// Minimum required length (`590`).
        min: usize,
    },
    /// Mandatory outer `qe_certification_data` envelope was missing or truncated.
    MissingQeCertData,
    /// Outer `qe_certification_data.cert_data_type` was not `6`
    /// ([`TDX_QE_CERT_DATA_TYPE_QE_REPORT`]).
    UnsupportedQeCertDataType(u16),
    /// Outer `qe_certification_data` header/size framing was malformed.
    InvalidCertDataLength {
        /// Declared `qe_certification_data.size`.
        declared: u32,
        /// Bytes available after the 6-byte cert data header.
        available: usize,
    },
    /// `qe_auth_data_size` exceeded the bytes available inside the type-6 envelope
    /// before the nested certification-data header.
    InvalidQeAuthDataLength {
        /// Declared `qe_auth_data_size`.
        declared: u16,
        /// Bytes available for `qe_auth_data`.
        available: usize,
    },
    /// Nested certification data header/size framing inside type-6 envelope was malformed.
    InvalidNestedCertDataLength {
        /// Declared nested `cert_data_size`.
        declared: u32,
        /// Bytes available after the nested 6-byte header.
        available: usize,
    },
    /// Pinned QE attestation public key was not a valid 65-byte uncompressed SEC1 P-256 key.
    InvalidQePublicKey,
    /// Quote `attestation_pub_key` did not match the pinned QE attestation public key.
    AttestationPublicKeyMismatch,
    /// ECDSA P-256 SHA-256 signature over `quote[0x000..0x278]` failed verification.
    InvalidSignature,
    /// Header `qe_vendor_id` did not match policy `allowed_qe_vendor_id`.
    QeVendorIdMismatch,
    /// `SEAMATTRIBUTES` was non-zero.
    NonZeroSeamAttributes(u64),
    /// `TDATTRIBUTES.DEBUG` (bit 0) is set.
    DebugEnabled,
    /// `TDATTRIBUTES.SEPT_VE_DISABLE` (bit 28) is not set.
    MissingSeptVeDisable,
    /// `TDATTRIBUTES.MIGRATABLE` (bit 29) is set.
    MigratableEnabled,
    /// `TDATTRIBUTES.PERFMON` (bit 63) is set.
    PerfmonEnabled,
    /// One or more disallowed bits were set in `TDATTRIBUTES`.
    DisallowedTdAttributes {
        /// Raw `TDATTRIBUTES` value from the quote.
        actual: u64,
        /// Subset of bits violating `TDX_TD_ATTR_ALLOWED_MASK`.
        disallowed_bits: u64,
    },
    /// One or more disallowed bits were set in `XFAM`.
    DisallowedXfam {
        /// Raw `XFAM` value from the quote.
        actual: u64,
        /// Subset of bits violating `policy.allowed_xfam_mask`.
        disallowed_bits: u64,
    },
    /// One byte component `index` of `TEE_TCB_SVN` was strictly below its minimum floor.
    TcbSvnTooLow {
        /// Component byte index in `0..16`.
        index: usize,
        /// Minimum acceptable byte value.
        min_required: u8,
        /// Actual byte value in the quote.
        actual: u8,
    },
    /// `MRSEAM` did not match policy `allowed_mrseam`.
    MrSeamMismatch,
    /// `MRSIGNER_SEAM` did not match policy `allowed_mrsigner_seam`.
    MrSignerSeamMismatch,
    /// `MRTD` did not match policy `allowed_mrtd`.
    MrTdMismatch,
    /// `MRCONFIGID` did not match policy `allowed_mrconfigid`.
    MrConfigIdMismatch,
    /// `MROWNER` did not match policy `allowed_mrowner`.
    MrOwnerMismatch,
    /// `MROWNERCONFIG` did not match policy `allowed_mrownerconfig`.
    MrOwnerConfigMismatch,
    /// Runtime measurement register `RTMR[index]` did not match policy `allowed_rtmr[index]`.
    RtmrMismatch {
        /// RTMR register index in `0..4`.
        index: usize,
    },
    /// `REPORTDATA` did not match expected SHA-512 binding digest.
    ReportDataMismatch,
    /// Host test QE key generation or signing failed.
    SigningFailed,
}

impl TdxEvidenceError {
    /// Converts this TDX evidence error into the crate's shared
    /// [`VerificationError`] taxonomy for KMS error reporting.
    #[must_use]
    pub const fn to_verification_error(self) -> VerificationError {
        match self {
            Self::DebugEnabled => VerificationError::DebugEnabled,
            Self::MrSeamMismatch
            | Self::MrSignerSeamMismatch
            | Self::MrTdMismatch
            | Self::MrConfigIdMismatch
            | Self::MrOwnerMismatch
            | Self::MrOwnerConfigMismatch
            | Self::RtmrMismatch { .. } => VerificationError::LaunchDigestMismatch,
            Self::TcbSvnTooLow {
                min_required,
                actual,
                ..
            } => VerificationError::TcbVersionTooLow {
                min_required: min_required as u64,
                actual: actual as u64,
            },
            Self::ReportDataMismatch => VerificationError::ReportDataMismatch,
            Self::InvalidLength { .. }
            | Self::UnsupportedVersion(_)
            | Self::UnsupportedAttKeyType(_)
            | Self::UnsupportedTeeType(_)
            | Self::NonZeroHeaderReserved
            | Self::InvalidSignatureDataLength { .. }
            | Self::SignatureDataTooShort { .. }
            | Self::MissingQeCertData
            | Self::UnsupportedQeCertDataType(_)
            | Self::InvalidCertDataLength { .. }
            | Self::InvalidQeAuthDataLength { .. }
            | Self::InvalidNestedCertDataLength { .. }
            | Self::InvalidQePublicKey
            | Self::AttestationPublicKeyMismatch
            | Self::InvalidSignature
            | Self::QeVendorIdMismatch
            | Self::NonZeroSeamAttributes(_)
            | Self::MissingSeptVeDisable
            | Self::MigratableEnabled
            | Self::PerfmonEnabled
            | Self::DisallowedTdAttributes { .. }
            | Self::DisallowedXfam { .. }
            | Self::SigningFailed => VerificationError::InvalidEvidenceSignature,
        }
    }
}

impl fmt::Display for TdxEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { len, min, max } => {
                write!(
                    f,
                    "invalid Intel TDX quote length {len} (expected {min}..={max})"
                )
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported TDX quote version {v} (expected 4)")
            }
            Self::UnsupportedAttKeyType(k) => {
                write!(
                    f,
                    "unsupported TDX attestation key type {k} (expected 2 = ECDSA-P256)"
                )
            }
            Self::UnsupportedTeeType(t) => {
                write!(f, "unsupported TDX TEE type {t:#x} (expected 0x81)")
            }
            Self::NonZeroHeaderReserved => {
                f.write_str("non-zero reserved bytes in TDX quote header 0x008..0x00C")
            }
            Self::InvalidSignatureDataLength {
                declared,
                available,
            } => write!(
                f,
                "invalid TDX quote signature_data_len {declared} (available {available})"
            ),
            Self::SignatureDataTooShort { len, min } => write!(
                f,
                "TDX quote signature_data too short ({len} bytes, minimum {min})"
            ),
            Self::MissingQeCertData => {
                f.write_str("missing required outer TDX QE certification data envelope")
            }
            Self::UnsupportedQeCertDataType(t) => write!(
                f,
                "unsupported outer TDX QE certification data type {t} (expected 6 = QE report cert data)"
            ),
            Self::InvalidCertDataLength {
                declared,
                available,
            } => write!(
                f,
                "invalid TDX QE certification data size {declared} (available {available})"
            ),
            Self::InvalidQeAuthDataLength {
                declared,
                available,
            } => write!(
                f,
                "invalid TDX QE authentication data size {declared} (available {available})"
            ),
            Self::InvalidNestedCertDataLength {
                declared,
                available,
            } => write!(
                f,
                "invalid TDX nested QE certification data size {declared} (available {available})"
            ),
            Self::InvalidQePublicKey => f.write_str(
                "invalid QE attestation public key (expected 65-byte uncompressed SEC1 P-256)",
            ),
            Self::AttestationPublicKeyMismatch => {
                f.write_str("TDX quote attestation_pub_key does not match pinned QE key")
            }
            Self::InvalidSignature => {
                f.write_str("invalid TDX ECDSA P-256 SHA-256 quote signature")
            }
            Self::QeVendorIdMismatch => {
                f.write_str("TDX quote header qe_vendor_id does not match policy pin")
            }
            Self::NonZeroSeamAttributes(attr) => {
                write!(f, "non-zero TDX SEAMATTRIBUTES: {attr:#x}")
            }
            Self::DebugEnabled => f.write_str("TDX TDATTRIBUTES.DEBUG (bit 0) is enabled"),
            Self::MissingSeptVeDisable => {
                f.write_str("TDX TDATTRIBUTES.SEPT_VE_DISABLE (bit 28) is not set")
            }
            Self::MigratableEnabled => {
                f.write_str("TDX TDATTRIBUTES.MIGRATABLE (bit 29) is enabled")
            }
            Self::PerfmonEnabled => f.write_str("TDX TDATTRIBUTES.PERFMON (bit 63) is enabled"),
            Self::DisallowedTdAttributes {
                actual,
                disallowed_bits,
            } => write!(
                f,
                "TDX TDATTRIBUTES contains disallowed bits: actual={actual:#x}, disallowed={disallowed_bits:#x}"
            ),
            Self::DisallowedXfam {
                actual,
                disallowed_bits,
            } => write!(
                f,
                "TDX XFAM contains disallowed bits: actual={actual:#x}, disallowed={disallowed_bits:#x}"
            ),
            Self::TcbSvnTooLow {
                index,
                min_required,
                actual,
            } => write!(
                f,
                "TDX TEE_TCB_SVN[{index}] too low (required >= {min_required}, got {actual})"
            ),
            Self::MrSeamMismatch => f.write_str("TDX MRSEAM mismatch"),
            Self::MrSignerSeamMismatch => f.write_str("TDX MRSIGNER_SEAM mismatch"),
            Self::MrTdMismatch => f.write_str("TDX MRTD mismatch"),
            Self::MrConfigIdMismatch => f.write_str("TDX MRCONFIGID mismatch"),
            Self::MrOwnerMismatch => f.write_str("TDX MROWNER mismatch"),
            Self::MrOwnerConfigMismatch => f.write_str("TDX MROWNERCONFIG mismatch"),
            Self::RtmrMismatch { index } => write!(f, "TDX RTMR[{index}] mismatch"),
            Self::ReportDataMismatch => f.write_str("TDX REPORTDATA mismatch"),
            Self::SigningFailed => f.write_str("TDX test QE signing operation failed"),
        }
    }
}

impl core::error::Error for TdxEvidenceError {}

/// Parsed Intel TDX DCAP Quote v4 structure (header + 584-byte TD Quote Body +
/// ECDSA P-256 signature data header).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TdxQuoteV4 {
    /// Quote version (validated `== 4`).
    pub version: u16,
    /// Attestation key type (validated `== 2`, ECDSA-256-with-P-256).
    pub att_key_type: u16,
    /// TEE type (validated `== 0x0000_0081`, TDX).
    pub tee_type: u32,
    /// QE Vendor ID (`0x00C..0x01C`).
    pub qe_vendor_id: [u8; 16],
    /// Header user data (`0x01C..0x030`).
    pub user_data: [u8; TDX_HEADER_USER_DATA_LEN],
    /// 16 independent single-byte TDX TCB SVN components (`0x030..0x040`).
    pub tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
    /// Measurement of the Intel TDX module (`0x040..0x070`).
    pub mrseam: [u8; TDX_MR_LEN],
    /// Signer measurement of the Intel TDX module (`0x070..0x0A0`).
    pub mrsigner_seam: [u8; TDX_MR_LEN],
    /// SEAM module attributes (`0x0A0..0x0A8`).
    pub seamattributes: u64,
    /// TD attributes (`0x0A8..0x0B0`).
    pub tdattributes: u64,
    /// Extended feature activation mask (`0x0B0..0x0B8`).
    pub xfam: u64,
    /// Measurement of initial TD contents (`0x0B8..0x0E8`).
    pub mrtd: LaunchDigest,
    /// Software-defined configuration ID (`0x0E8..0x118`).
    pub mrconfigid: [u8; TDX_MR_LEN],
    /// Software-defined owner ID (`0x118..0x148`).
    pub mrowner: [u8; TDX_MR_LEN],
    /// Software-defined owner config ID (`0x148..0x178`).
    pub mrownerconfig: [u8; TDX_MR_LEN],
    /// Runtime-extendable measurement registers `RTMR0..RTMR3` (`0x178..0x238`).
    pub rtmr: [[u8; TDX_MR_LEN]; TDX_RTMR_COUNT],
    /// Guest-supplied `REPORTDATA` (`0x238..0x278`).
    pub report_data: [u8; REPORT_DATA_LEN],
    /// Declared byte length of the `quote_signature_data` section.
    pub signature_data_len: u32,
    /// Fixed big-endian ECDSA P-256 signature (`r[32] || s[32]`) over `quote[0x000..0x278]`.
    pub quote_signature: [u8; TDX_P256_FIXED_SIG_LEN],
    /// Raw ECDSA P-256 attestation public key coordinates (`X[32] || Y[32]`).
    pub attestation_pub_key: [u8; TDX_P256_RAW_PUBKEY_LEN],
    /// Outer `qe_certification_data.cert_data_type` (validated `== 6`,
    /// `QE Report Certification Data`, Intel DCAP API §§A.3.8–A.3.12).
    pub qe_cert_data_type: u16,
    /// Byte length of outer `qe_certification_data.data` payload.
    pub qe_cert_data_len: u32,
    /// 384-byte SGX QE Report inside type-6 certification data.
    pub qe_report: [u8; TDX_QE_REPORT_LEN],
    /// 64-byte ECDSA P-256 signature over `qe_report`.
    pub qe_report_sig: [u8; TDX_QE_REPORT_SIG_LEN],
    /// Byte length of `qe_auth_data` following `qe_report_sig`.
    pub qe_auth_data_len: u16,
    /// Nested certification data type inside the type-6 envelope (e.g. `5` = PCK chain).
    pub nested_cert_data_type: u16,
    /// Byte length of the nested certification data payload.
    pub nested_cert_data_len: u32,
}

impl TdxQuoteV4 {
    /// Parses and structurally validates a raw Intel TDX DCAP Quote v4.
    pub fn parse(bytes: &[u8]) -> Result<Self, TdxEvidenceError> {
        if !(TDX_QUOTE_MIN_LEN..=TDX_QUOTE_MAX_LEN).contains(&bytes.len()) {
            return Err(TdxEvidenceError::InvalidLength {
                len: bytes.len(),
                min: TDX_QUOTE_MIN_LEN,
                max: TDX_QUOTE_MAX_LEN,
            });
        }

        let version = read_u16_le(bytes, TDX_OFF_VERSION);
        if version != TDX_QUOTE_VERSION_V4 {
            return Err(TdxEvidenceError::UnsupportedVersion(version));
        }
        let att_key_type = read_u16_le(bytes, TDX_OFF_ATT_KEY_TYPE);
        if att_key_type != TDX_ATT_KEY_TYPE_ECDSA_P256 {
            return Err(TdxEvidenceError::UnsupportedAttKeyType(att_key_type));
        }
        let tee_type = read_u32_le(bytes, TDX_OFF_TEE_TYPE);
        if tee_type != TDX_TEE_TYPE_TDX {
            return Err(TdxEvidenceError::UnsupportedTeeType(tee_type));
        }
        if !all_zero(&bytes[TDX_OFF_HEADER_RESERVED..TDX_OFF_QE_VENDOR_ID]) {
            return Err(TdxEvidenceError::NonZeroHeaderReserved);
        }

        let signature_data_len = read_u32_le(bytes, TDX_OFF_SIG_DATA_LEN);
        let available = bytes.len() - TDX_OFF_SIG_DATA;
        let declared_len = signature_data_len as usize;
        if declared_len > available {
            return Err(TdxEvidenceError::InvalidSignatureDataLength {
                declared: signature_data_len,
                available,
            });
        }
        let declared_end = TDX_OFF_SIG_DATA + declared_len;
        // Real Intel DCAP Quote v4 payloads may carry trailing zero padding
        // bytes beyond `signature_data_len`; accept strictly all-zero padding
        // and reject any non-zero trailing byte.
        if !all_zero(&bytes[declared_end..]) {
            return Err(TdxEvidenceError::InvalidSignatureDataLength {
                declared: signature_data_len,
                available,
            });
        }
        if declared_len < TDX_MIN_SIG_DATA_LEN {
            return Err(TdxEvidenceError::SignatureDataTooShort {
                len: declared_len,
                min: TDX_V4_MIN_SIG_DATA_LEN,
            });
        }

        // Intel DCAP Quote Library API §§A.3.8–A.3.12: outer certification data
        // envelope is mandatory for TD Quote v4 and must have type 6
        // (`QE Report Certification Data`).
        let sig_data = &bytes[TDX_OFF_SIG_DATA..declared_end];
        let tail = &sig_data[TDX_MIN_SIG_DATA_LEN..];
        if tail.is_empty() {
            return Err(TdxEvidenceError::MissingQeCertData);
        }
        if tail.len() < TDX_QE_CERT_DATA_HDR_LEN {
            return Err(TdxEvidenceError::InvalidCertDataLength {
                declared: 0,
                available: tail.len(),
            });
        }
        let qe_cert_data_type = read_u16_le(tail, 0);
        if qe_cert_data_type != TDX_QE_CERT_DATA_TYPE_QE_REPORT {
            return Err(TdxEvidenceError::UnsupportedQeCertDataType(
                qe_cert_data_type,
            ));
        }
        let qe_cert_data_len = read_u32_le(tail, 2);
        let cert_body = &tail[TDX_QE_CERT_DATA_HDR_LEN..];
        if (qe_cert_data_len as usize) != cert_body.len() {
            return Err(TdxEvidenceError::InvalidCertDataLength {
                declared: qe_cert_data_len,
                available: cert_body.len(),
            });
        }

        let min_cert_body = TDX_QE_REPORT_LEN
            + TDX_QE_REPORT_SIG_LEN
            + TDX_QE_AUTH_DATA_LEN_FIELD_LEN
            + TDX_QE_CERT_DATA_HDR_LEN;
        if cert_body.len() < min_cert_body {
            return Err(TdxEvidenceError::SignatureDataTooShort {
                len: declared_len,
                min: TDX_V4_MIN_SIG_DATA_LEN,
            });
        }

        let mut off = 0usize;
        let mut qe_report = [0u8; TDX_QE_REPORT_LEN];
        qe_report.copy_from_slice(&cert_body[off..off + TDX_QE_REPORT_LEN]);
        off += TDX_QE_REPORT_LEN;

        let mut qe_report_sig = [0u8; TDX_QE_REPORT_SIG_LEN];
        qe_report_sig.copy_from_slice(&cert_body[off..off + TDX_QE_REPORT_SIG_LEN]);
        off += TDX_QE_REPORT_SIG_LEN;

        let qe_auth_data_len = read_u16_le(cert_body, off);
        off += TDX_QE_AUTH_DATA_LEN_FIELD_LEN;
        let auth_avail = cert_body.len() - off;
        if (qe_auth_data_len as usize) > auth_avail {
            return Err(TdxEvidenceError::InvalidQeAuthDataLength {
                declared: qe_auth_data_len,
                available: auth_avail,
            });
        }
        let auth_end = off + (qe_auth_data_len as usize);
        let nested = &cert_body[auth_end..];
        if nested.len() < TDX_QE_CERT_DATA_HDR_LEN {
            return Err(TdxEvidenceError::InvalidNestedCertDataLength {
                declared: 0,
                available: nested.len(),
            });
        }
        let nested_cert_data_type = read_u16_le(nested, 0);
        let nested_cert_data_len = read_u32_le(nested, 2);
        let nested_avail = nested.len() - TDX_QE_CERT_DATA_HDR_LEN;
        if (nested_cert_data_len as usize) != nested_avail {
            return Err(TdxEvidenceError::InvalidNestedCertDataLength {
                declared: nested_cert_data_len,
                available: nested_avail,
            });
        }

        let mut qe_vendor_id = [0u8; 16];
        qe_vendor_id.copy_from_slice(&bytes[TDX_OFF_QE_VENDOR_ID..TDX_OFF_QE_VENDOR_ID + 16]);

        let mut user_data = [0u8; TDX_HEADER_USER_DATA_LEN];
        user_data.copy_from_slice(
            &bytes[TDX_OFF_USER_DATA..TDX_OFF_USER_DATA + TDX_HEADER_USER_DATA_LEN],
        );

        let mut tee_tcb_svn = [0u8; TDX_TCB_SVN_LEN];
        tee_tcb_svn
            .copy_from_slice(&bytes[TDX_OFF_TEE_TCB_SVN..TDX_OFF_TEE_TCB_SVN + TDX_TCB_SVN_LEN]);

        let mut mrseam = [0u8; TDX_MR_LEN];
        mrseam.copy_from_slice(&bytes[TDX_OFF_MRSEAM..TDX_OFF_MRSEAM + TDX_MR_LEN]);

        let mut mrsigner_seam = [0u8; TDX_MR_LEN];
        mrsigner_seam
            .copy_from_slice(&bytes[TDX_OFF_MRSIGNER_SEAM..TDX_OFF_MRSIGNER_SEAM + TDX_MR_LEN]);

        let seamattributes = read_u64_le(bytes, TDX_OFF_SEAMATTRIBUTES);
        let tdattributes = read_u64_le(bytes, TDX_OFF_TDATTRIBUTES);
        let xfam = read_u64_le(bytes, TDX_OFF_XFAM);

        let mut mrtd = [0u8; LAUNCH_DIGEST_LEN];
        mrtd.copy_from_slice(&bytes[TDX_OFF_MRTD..TDX_OFF_MRTD + LAUNCH_DIGEST_LEN]);

        let mut mrconfigid = [0u8; TDX_MR_LEN];
        mrconfigid.copy_from_slice(&bytes[TDX_OFF_MRCONFIGID..TDX_OFF_MRCONFIGID + TDX_MR_LEN]);

        let mut mrowner = [0u8; TDX_MR_LEN];
        mrowner.copy_from_slice(&bytes[TDX_OFF_MROWNER..TDX_OFF_MROWNER + TDX_MR_LEN]);

        let mut mrownerconfig = [0u8; TDX_MR_LEN];
        mrownerconfig
            .copy_from_slice(&bytes[TDX_OFF_MROWNERCONFIG..TDX_OFF_MROWNERCONFIG + TDX_MR_LEN]);

        let mut rtmr = [[0u8; TDX_MR_LEN]; TDX_RTMR_COUNT];
        for (idx, reg) in rtmr.iter_mut().enumerate() {
            let start = TDX_OFF_RTMR0 + idx * TDX_MR_LEN;
            reg.copy_from_slice(&bytes[start..start + TDX_MR_LEN]);
        }

        let mut report_data = [0u8; REPORT_DATA_LEN];
        report_data
            .copy_from_slice(&bytes[TDX_OFF_REPORTDATA..TDX_OFF_REPORTDATA + REPORT_DATA_LEN]);

        let mut quote_signature = [0u8; TDX_P256_FIXED_SIG_LEN];
        quote_signature.copy_from_slice(&sig_data[..TDX_P256_FIXED_SIG_LEN]);

        let mut attestation_pub_key = [0u8; TDX_P256_RAW_PUBKEY_LEN];
        attestation_pub_key
            .copy_from_slice(&sig_data[TDX_P256_FIXED_SIG_LEN..TDX_MIN_SIG_DATA_LEN]);

        Ok(Self {
            version,
            att_key_type,
            tee_type,
            qe_vendor_id,
            user_data,
            tee_tcb_svn,
            mrseam,
            mrsigner_seam,
            seamattributes,
            tdattributes,
            xfam,
            mrtd,
            mrconfigid,
            mrowner,
            mrownerconfig,
            rtmr,
            report_data,
            signature_data_len,
            quote_signature,
            attestation_pub_key,
            qe_cert_data_type,
            qe_cert_data_len,
            qe_report,
            qe_report_sig,
            qe_auth_data_len,
            nested_cert_data_type,
            nested_cert_data_len,
        })
    }

    /// Returns `true` if `TDATTRIBUTES.DEBUG` (bit 0) is set.
    #[inline]
    #[must_use]
    pub const fn debug_enabled(&self) -> bool {
        (self.tdattributes & TDX_TD_ATTR_DEBUG_BIT) != 0
    }

    /// Returns `true` if `TDATTRIBUTES.SEPT_VE_DISABLE` (bit 28) is set.
    #[inline]
    #[must_use]
    pub const fn sept_ve_disabled(&self) -> bool {
        (self.tdattributes & TDX_TD_ATTR_SEPT_VE_DISABLE_BIT) != 0
    }

    /// Returns `true` if `TDATTRIBUTES.MIGRATABLE` (bit 29) is set.
    #[inline]
    #[must_use]
    pub const fn migratable_enabled(&self) -> bool {
        (self.tdattributes & TDX_TD_ATTR_MIGRATABLE_BIT) != 0
    }

    /// Returns `true` if `TDATTRIBUTES.PERFMON` (bit 63) is set.
    #[inline]
    #[must_use]
    pub const fn perfmon_enabled(&self) -> bool {
        (self.tdattributes & TDX_TD_ATTR_PERFMON_BIT) != 0
    }

    /// Converts raw `X[32] || Y[32]` coordinates into an uncompressed SEC1
    /// P-256 public key (`0x04 || X || Y`, `65` bytes).
    #[must_use]
    pub fn attestation_pub_key_sec1(&self) -> [u8; TDX_P256_SEC1_UNCOMPRESSED_LEN] {
        let mut out = [0u8; TDX_P256_SEC1_UNCOMPRESSED_LEN];
        out[0] = 0x04;
        out[1..].copy_from_slice(&self.attestation_pub_key);
        out
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(raw)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(raw)
}

fn all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

#[cfg(not(target_os = "none"))]
mod host_verifier {
    use alloc::vec::Vec;
    use core::fmt;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    };

    use super::{
        TdxEvidenceError, TdxQuoteV4, TDX_ATT_KEY_TYPE_ECDSA_P256, TDX_HEADER_USER_DATA_LEN,
        TDX_INTEL_QE_VENDOR_ID, TDX_MR_LEN, TDX_OFF_ATT_KEY_TYPE, TDX_OFF_MRCONFIGID,
        TDX_OFF_MROWNER, TDX_OFF_MROWNERCONFIG, TDX_OFF_MRSEAM, TDX_OFF_MRSIGNER_SEAM,
        TDX_OFF_MRTD, TDX_OFF_QE_VENDOR_ID, TDX_OFF_REPORTDATA, TDX_OFF_RTMR0,
        TDX_OFF_SEAMATTRIBUTES, TDX_OFF_SIG_DATA, TDX_OFF_SIG_DATA_LEN, TDX_OFF_TDATTRIBUTES,
        TDX_OFF_TEE_TCB_SVN, TDX_OFF_TEE_TYPE, TDX_OFF_USER_DATA, TDX_OFF_VERSION, TDX_OFF_XFAM,
        TDX_P256_FIXED_SIG_LEN, TDX_P256_SEC1_UNCOMPRESSED_LEN, TDX_QUOTE_VERSION_V4,
        TDX_RTMR_COUNT, TDX_SIGNED_BODY_LEN, TDX_TCB_SVN_LEN, TDX_TD_ATTR_ALLOWED_MASK,
        TDX_TD_ATTR_DEFAULT_VALID, TDX_TEE_TYPE_TDX, TDX_XFAM_DEFAULT_ALLOWED_MASK,
    };
    use crate::identity::{LaunchDigest, LAUNCH_DIGEST_LEN, REPORT_DATA_LEN};

    /// Constant-time equality comparison for fixed-length slices.
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    /// Verifier policy pinned for Intel TDX DCAP Quote v4 verification.
    ///
    /// **Note (`IT08a` vs `IT08b`):** `IT08a` pins `qe_public_key_sec1` directly
    /// for host simulation tests. Full Intel PCS PCK/QE X.509 certificate-chain
    /// verification against the Intel Root CA, CRLs, TCB Info collateral, and
    /// real TDVF `RTMR0..RTMR3` measurement chain pins belong to
    /// `IT08b-tdx-bringup-hw`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TdxEvidencePolicy {
        /// Exact expected 48-byte `MRTD` initial TD measurement.
        pub allowed_mrtd: LaunchDigest,
        /// Exact expected 48-byte `MRSEAM` TDX module measurement.
        pub allowed_mrseam: [u8; TDX_MR_LEN],
        /// Exact expected 48-byte `MRSIGNER_SEAM` TDX module signer measurement.
        pub allowed_mrsigner_seam: [u8; TDX_MR_LEN],
        /// Exact expected 16-byte Quote header `qe_vendor_id`.
        pub allowed_qe_vendor_id: [u8; 16],
        /// Allowed `XFAM` bitmask (`(xfam & !allowed_xfam_mask) == 0`).
        pub allowed_xfam_mask: u64,
        /// Exact expected 48-byte `MRCONFIGID`.
        pub allowed_mrconfigid: [u8; TDX_MR_LEN],
        /// Exact expected 48-byte `MROWNER`.
        pub allowed_mrowner: [u8; TDX_MR_LEN],
        /// Exact expected 48-byte `MROWNERCONFIG`.
        pub allowed_mrownerconfig: [u8; TDX_MR_LEN],
        /// Exact expected 48-byte `RTMR0..RTMR3` registers.
        pub allowed_rtmr: [[u8; TDX_MR_LEN]; TDX_RTMR_COUNT],
        /// Component-wise minimum `TEE_TCB_SVN[0..16]` floor (`actual[i] >= min[i]` for every `i`).
        pub min_tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
        /// Pinned QE attestation public key in uncompressed SEC1 P-256 format
        /// (`0x04 || X || Y`, `65` bytes).
        pub qe_public_key_sec1: Vec<u8>,
    }

    impl TdxEvidencePolicy {
        /// Constructs a strict policy with Intel QE vendor ID, default `XFAM`
        /// allow-mask (`0x03` = x87 + SSE), and zero pins for `MRSIGNER_SEAM`,
        /// `MRCONFIGID`, `MROWNER`, `MROWNERCONFIG`, and `RTMR0..RTMR3`.
        #[must_use]
        pub fn new(
            allowed_mrtd: LaunchDigest,
            allowed_mrseam: [u8; TDX_MR_LEN],
            min_tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
            qe_public_key_sec1: Vec<u8>,
        ) -> Self {
            Self {
                allowed_mrtd,
                allowed_mrseam,
                allowed_mrsigner_seam: [0u8; TDX_MR_LEN],
                allowed_qe_vendor_id: TDX_INTEL_QE_VENDOR_ID,
                allowed_xfam_mask: TDX_XFAM_DEFAULT_ALLOWED_MASK,
                allowed_mrconfigid: [0u8; TDX_MR_LEN],
                allowed_mrowner: [0u8; TDX_MR_LEN],
                allowed_mrownerconfig: [0u8; TDX_MR_LEN],
                allowed_rtmr: [[0u8; TDX_MR_LEN]; TDX_RTMR_COUNT],
                min_tee_tcb_svn,
                qe_public_key_sec1,
            }
        }
    }

    /// Host-side Intel TDX DCAP Quote v4 verifier backed by `aws-lc-rs`
    /// ECDSA P-256 SHA-256 against a pinned QE attestation public key.
    ///
    /// Full PCK/QE certificate-chain verification against the Intel PCS root CA
    /// is deferred to `IT08b-tdx-bringup-hw`.
    #[derive(Clone, Debug)]
    pub struct TdxEvidenceVerifier {
        policy: TdxEvidencePolicy,
    }

    impl TdxEvidenceVerifier {
        /// Creates a new verifier after validating the pinned P-256 QE key encoding.
        pub fn new(policy: TdxEvidencePolicy) -> Result<Self, TdxEvidenceError> {
            if policy.qe_public_key_sec1.len() != TDX_P256_SEC1_UNCOMPRESSED_LEN
                || policy.qe_public_key_sec1[0] != 0x04
            {
                return Err(TdxEvidenceError::InvalidQePublicKey);
            }
            Ok(Self { policy })
        }

        /// Returns the pinned verifier policy.
        #[inline]
        #[must_use]
        pub const fn policy(&self) -> &TdxEvidencePolicy {
            &self.policy
        }

        /// Parses, cryptographically verifies, and policy-checks a raw Intel
        /// TDX DCAP Quote v4 against `expected_report_data`.
        ///
        /// Check order:
        /// 1. Structural Quote v4 parsing ([`TdxQuoteV4::parse`]).
        /// 2. Constant-time `attestation_pub_key == policy.qe_public_key_sec1`.
        /// 3. ECDSA P-256 SHA-256 signature over `quote[0x000..0x278]`.
        /// 4. Constant-time `qe_vendor_id == policy.allowed_qe_vendor_id`.
        /// 5. `seamattributes == 0`.
        /// 6. Strict `tdattributes` allow-list ([`TDX_TD_ATTR_ALLOWED_MASK`],
        ///    requiring `SEPT_VE_DISABLE == 1` and rejecting all other 63 bits).
        /// 7. `xfam` allow-list (`(xfam & !policy.allowed_xfam_mask) == 0`).
        /// 8. Component-wise byte-by-byte `tee_tcb_svn[i] >= min_tee_tcb_svn[i]`
        ///    for all `i in 0..16`.
        /// 9. Constant-time checks for `mrseam`, `mrsigner_seam`, `mrtd`,
        ///    `mrconfigid`, `mrowner`, `mrownerconfig`, `rtmr[0..4]`, and
        ///    `report_data`.
        pub fn verify(
            &self,
            quote_bytes: &[u8],
            expected_report_data: &[u8; REPORT_DATA_LEN],
        ) -> Result<TdxQuoteV4, TdxEvidenceError> {
            let quote = TdxQuoteV4::parse(quote_bytes)?;

            let quote_pk_sec1 = quote.attestation_pub_key_sec1();
            if !ct_eq(&quote_pk_sec1, &self.policy.qe_public_key_sec1) {
                return Err(TdxEvidenceError::AttestationPublicKeyMismatch);
            }

            let qe_key =
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.policy.qe_public_key_sec1);
            qe_key
                .verify(&quote_bytes[..TDX_SIGNED_BODY_LEN], &quote.quote_signature)
                .map_err(|_| TdxEvidenceError::InvalidSignature)?;

            if !ct_eq(&quote.qe_vendor_id, &self.policy.allowed_qe_vendor_id) {
                return Err(TdxEvidenceError::QeVendorIdMismatch);
            }
            if quote.seamattributes != 0 {
                return Err(TdxEvidenceError::NonZeroSeamAttributes(
                    quote.seamattributes,
                ));
            }
            if quote.debug_enabled() {
                return Err(TdxEvidenceError::DebugEnabled);
            }
            if !quote.sept_ve_disabled() {
                return Err(TdxEvidenceError::MissingSeptVeDisable);
            }
            if quote.migratable_enabled() {
                return Err(TdxEvidenceError::MigratableEnabled);
            }
            if quote.perfmon_enabled() {
                return Err(TdxEvidenceError::PerfmonEnabled);
            }
            let disallowed_attrs = quote.tdattributes & !TDX_TD_ATTR_ALLOWED_MASK;
            if disallowed_attrs != 0 {
                return Err(TdxEvidenceError::DisallowedTdAttributes {
                    actual: quote.tdattributes,
                    disallowed_bits: disallowed_attrs,
                });
            }
            let disallowed_xfam = quote.xfam & !self.policy.allowed_xfam_mask;
            if disallowed_xfam != 0 {
                return Err(TdxEvidenceError::DisallowedXfam {
                    actual: quote.xfam,
                    disallowed_bits: disallowed_xfam,
                });
            }

            // Byte-by-byte floor comparison so a high byte can never mask a downgraded byte.
            for idx in 0..TDX_TCB_SVN_LEN {
                let actual = quote.tee_tcb_svn[idx];
                let min_required = self.policy.min_tee_tcb_svn[idx];
                if actual < min_required {
                    return Err(TdxEvidenceError::TcbSvnTooLow {
                        index: idx,
                        min_required,
                        actual,
                    });
                }
            }

            if !ct_eq(&quote.mrseam, &self.policy.allowed_mrseam) {
                return Err(TdxEvidenceError::MrSeamMismatch);
            }
            if !ct_eq(&quote.mrsigner_seam, &self.policy.allowed_mrsigner_seam) {
                return Err(TdxEvidenceError::MrSignerSeamMismatch);
            }
            if !ct_eq(&quote.mrtd, &self.policy.allowed_mrtd) {
                return Err(TdxEvidenceError::MrTdMismatch);
            }
            if !ct_eq(&quote.mrconfigid, &self.policy.allowed_mrconfigid) {
                return Err(TdxEvidenceError::MrConfigIdMismatch);
            }
            if !ct_eq(&quote.mrowner, &self.policy.allowed_mrowner) {
                return Err(TdxEvidenceError::MrOwnerMismatch);
            }
            if !ct_eq(&quote.mrownerconfig, &self.policy.allowed_mrownerconfig) {
                return Err(TdxEvidenceError::MrOwnerConfigMismatch);
            }
            for idx in 0..TDX_RTMR_COUNT {
                if !ct_eq(&quote.rtmr[idx], &self.policy.allowed_rtmr[idx]) {
                    return Err(TdxEvidenceError::RtmrMismatch { index: idx });
                }
            }
            if !ct_eq(&quote.report_data, expected_report_data) {
                return Err(TdxEvidenceError::ReportDataMismatch);
            }

            Ok(quote)
        }
    }

    /// Parameters for minting a simulated Intel TDX DCAP Quote v4 via
    /// [`TestTdxQeSigner`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TdxQuoteParams {
        /// Quote header `version` (defaults to `4`).
        pub version: u16,
        /// Quote header `att_key_type` (defaults to `2`).
        pub att_key_type: u16,
        /// Quote header `tee_type` (defaults to `0x0000_0081`).
        pub tee_type: u32,
        /// Header `qe_vendor_id`.
        pub qe_vendor_id: [u8; 16],
        /// Header `user_data`.
        pub user_data: [u8; TDX_HEADER_USER_DATA_LEN],
        /// 16-byte `TEE_TCB_SVN`.
        pub tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
        /// 48-byte `MRSEAM`.
        pub mrseam: [u8; TDX_MR_LEN],
        /// 48-byte `MRSIGNER_SEAM`.
        pub mrsigner_seam: [u8; TDX_MR_LEN],
        /// `SEAMATTRIBUTES` (should be `0`).
        pub seamattributes: u64,
        /// `TDATTRIBUTES` (defaults to `SEPT_VE_DISABLE=1`).
        pub tdattributes: u64,
        /// `XFAM`.
        pub xfam: u64,
        /// 48-byte `MRTD`.
        pub mrtd: LaunchDigest,
        /// 48-byte `MRCONFIGID`.
        pub mrconfigid: [u8; TDX_MR_LEN],
        /// 48-byte `MROWNER`.
        pub mrowner: [u8; TDX_MR_LEN],
        /// 48-byte `MROWNERCONFIG`.
        pub mrownerconfig: [u8; TDX_MR_LEN],
        /// `RTMR0..RTMR3`.
        pub rtmr: [[u8; TDX_MR_LEN]; TDX_RTMR_COUNT],
        /// 64-byte `REPORTDATA`.
        pub report_data: [u8; REPORT_DATA_LEN],
    }

    impl TdxQuoteParams {
        /// Builds default valid Intel TDX Quote v4 parameters
        /// (`SEAMATTRIBUTES=0`, `SEPT_VE_DISABLE=1`, `DEBUG=0`, `MIGRATABLE=0`, `PERFMON=0`).
        #[must_use]
        pub const fn new(
            mrtd: LaunchDigest,
            mrseam: [u8; TDX_MR_LEN],
            tee_tcb_svn: [u8; TDX_TCB_SVN_LEN],
            report_data: [u8; REPORT_DATA_LEN],
        ) -> Self {
            Self {
                version: TDX_QUOTE_VERSION_V4,
                att_key_type: TDX_ATT_KEY_TYPE_ECDSA_P256,
                tee_type: TDX_TEE_TYPE_TDX,
                qe_vendor_id: TDX_INTEL_QE_VENDOR_ID,
                user_data: [0u8; TDX_HEADER_USER_DATA_LEN],
                tee_tcb_svn,
                mrseam,
                mrsigner_seam: [0u8; TDX_MR_LEN],
                seamattributes: 0,
                tdattributes: TDX_TD_ATTR_DEFAULT_VALID,
                xfam: 0x03,
                mrtd,
                mrconfigid: [0u8; TDX_MR_LEN],
                mrowner: [0u8; TDX_MR_LEN],
                mrownerconfig: [0u8; TDX_MR_LEN],
                rtmr: [[0u8; TDX_MR_LEN]; TDX_RTMR_COUNT],
                report_data,
            }
        }
    }

    /// **Host-only test fixture** (`cfg(not(target_os = "none"))`) minting real
    /// ECDSA P-256 SHA-256 signed Intel TDX DCAP Quote v4 payloads for simulation
    /// tests (`IT08a`). Does **not** carry a real Intel PCS PCK/QE certificate chain.
    pub struct TestTdxQeSigner {
        key_pair: EcdsaKeyPair,
        public_key_sec1: Vec<u8>,
        rng: SystemRandom,
    }

    impl TestTdxQeSigner {
        /// Generates a fresh random P-256 test QE attestation signing key.
        pub fn generate() -> Result<Self, TdxEvidenceError> {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| TdxEvidenceError::SigningFailed)?;
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                    .map_err(|_| TdxEvidenceError::SigningFailed)?;
            let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
            Ok(Self {
                key_pair,
                public_key_sec1,
                rng,
            })
        }

        /// Loads a P-256 test QE signer from PKCS#8 DER bytes.
        pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, TdxEvidenceError> {
            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
                .map_err(|_| TdxEvidenceError::SigningFailed)?;
            let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
            Ok(Self {
                key_pair,
                public_key_sec1,
                rng,
            })
        }

        /// Returns the uncompressed SEC1 P-256 public key (`65` bytes).
        #[inline]
        #[must_use]
        pub fn public_key_sec1(&self) -> &[u8] {
            &self.public_key_sec1
        }

        /// Signs an Intel TDX DCAP Quote v4 over `quote[0x000..0x278]` (`632` B)
        /// and appends `quote_signature[64] || attestation_pub_key[64]` plus a
        /// mandatory outer type-6 `QE Report Certification Data` envelope with
        /// zero-length `qe_auth_data` and nested type-5 PCK cert-chain header
        /// (total `1226` bytes; placeholder contents for `IT08a` sim).
        pub fn sign_quote(&self, params: &TdxQuoteParams) -> Result<Vec<u8>, TdxEvidenceError> {
            self.sign_quote_with_tail(params, &[], super::TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN, &[])
        }

        /// Signs an Intel TDX DCAP Quote v4 with caller-supplied variable-length
        /// `qe_auth_data` and nested certification data payload inside the
        /// mandatory outer type-6 `QE Report Certification Data` envelope.
        pub fn sign_quote_with_tail(
            &self,
            params: &TdxQuoteParams,
            qe_auth_data: &[u8],
            nested_cert_data_type: u16,
            nested_cert_data: &[u8],
        ) -> Result<Vec<u8>, TdxEvidenceError> {
            if self.public_key_sec1.len() != TDX_P256_SEC1_UNCOMPRESSED_LEN {
                return Err(TdxEvidenceError::InvalidQePublicKey);
            }
            let auth_len_u16 =
                u16::try_from(qe_auth_data.len()).map_err(|_| TdxEvidenceError::SigningFailed)?;
            let nested_len_u32 = u32::try_from(nested_cert_data.len())
                .map_err(|_| TdxEvidenceError::SigningFailed)?;
            let outer_body_len = super::TDX_QE_REPORT_LEN
                .checked_add(super::TDX_QE_REPORT_SIG_LEN)
                .and_then(|n| n.checked_add(super::TDX_QE_AUTH_DATA_LEN_FIELD_LEN))
                .and_then(|n| n.checked_add(qe_auth_data.len()))
                .and_then(|n| n.checked_add(super::TDX_QE_CERT_DATA_HDR_LEN))
                .and_then(|n| n.checked_add(nested_cert_data.len()))
                .ok_or(TdxEvidenceError::SigningFailed)?;
            let outer_body_len_u32 =
                u32::try_from(outer_body_len).map_err(|_| TdxEvidenceError::SigningFailed)?;
            let sig_data_len = super::TDX_MIN_SIG_DATA_LEN
                .checked_add(super::TDX_QE_CERT_DATA_HDR_LEN)
                .and_then(|n| n.checked_add(outer_body_len))
                .ok_or(TdxEvidenceError::SigningFailed)?;
            let total_len = TDX_OFF_SIG_DATA
                .checked_add(sig_data_len)
                .ok_or(TdxEvidenceError::SigningFailed)?;
            if total_len > super::TDX_QUOTE_MAX_LEN {
                return Err(TdxEvidenceError::InvalidLength {
                    len: total_len,
                    min: super::TDX_QUOTE_MIN_LEN,
                    max: super::TDX_QUOTE_MAX_LEN,
                });
            }
            let mut quote = alloc::vec![0u8; total_len];

            quote[TDX_OFF_VERSION..TDX_OFF_VERSION + 2]
                .copy_from_slice(&params.version.to_le_bytes());
            quote[TDX_OFF_ATT_KEY_TYPE..TDX_OFF_ATT_KEY_TYPE + 2]
                .copy_from_slice(&params.att_key_type.to_le_bytes());
            quote[TDX_OFF_TEE_TYPE..TDX_OFF_TEE_TYPE + 4]
                .copy_from_slice(&params.tee_type.to_le_bytes());
            // Bytes 0x008..0x00C remain zero (reserved in Quote v4).
            quote[TDX_OFF_QE_VENDOR_ID..TDX_OFF_QE_VENDOR_ID + 16]
                .copy_from_slice(&params.qe_vendor_id);
            quote[TDX_OFF_USER_DATA..TDX_OFF_USER_DATA + TDX_HEADER_USER_DATA_LEN]
                .copy_from_slice(&params.user_data);

            quote[TDX_OFF_TEE_TCB_SVN..TDX_OFF_TEE_TCB_SVN + TDX_TCB_SVN_LEN]
                .copy_from_slice(&params.tee_tcb_svn);
            quote[TDX_OFF_MRSEAM..TDX_OFF_MRSEAM + TDX_MR_LEN].copy_from_slice(&params.mrseam);
            quote[TDX_OFF_MRSIGNER_SEAM..TDX_OFF_MRSIGNER_SEAM + TDX_MR_LEN]
                .copy_from_slice(&params.mrsigner_seam);
            quote[TDX_OFF_SEAMATTRIBUTES..TDX_OFF_SEAMATTRIBUTES + 8]
                .copy_from_slice(&params.seamattributes.to_le_bytes());
            quote[TDX_OFF_TDATTRIBUTES..TDX_OFF_TDATTRIBUTES + 8]
                .copy_from_slice(&params.tdattributes.to_le_bytes());
            quote[TDX_OFF_XFAM..TDX_OFF_XFAM + 8].copy_from_slice(&params.xfam.to_le_bytes());
            quote[TDX_OFF_MRTD..TDX_OFF_MRTD + LAUNCH_DIGEST_LEN].copy_from_slice(&params.mrtd);
            quote[TDX_OFF_MRCONFIGID..TDX_OFF_MRCONFIGID + TDX_MR_LEN]
                .copy_from_slice(&params.mrconfigid);
            quote[TDX_OFF_MROWNER..TDX_OFF_MROWNER + TDX_MR_LEN].copy_from_slice(&params.mrowner);
            quote[TDX_OFF_MROWNERCONFIG..TDX_OFF_MROWNERCONFIG + TDX_MR_LEN]
                .copy_from_slice(&params.mrownerconfig);
            for (idx, reg) in params.rtmr.iter().enumerate() {
                let start = TDX_OFF_RTMR0 + idx * TDX_MR_LEN;
                quote[start..start + TDX_MR_LEN].copy_from_slice(reg);
            }
            quote[TDX_OFF_REPORTDATA..TDX_OFF_REPORTDATA + REPORT_DATA_LEN]
                .copy_from_slice(&params.report_data);

            quote[TDX_OFF_SIG_DATA_LEN..TDX_OFF_SIG_DATA_LEN + 4]
                .copy_from_slice(&(sig_data_len as u32).to_le_bytes());

            let sig = self
                .key_pair
                .sign(&self.rng, &quote[..TDX_SIGNED_BODY_LEN])
                .map_err(|_| TdxEvidenceError::SigningFailed)?;
            let sig_bytes = sig.as_ref();
            if sig_bytes.len() != TDX_P256_FIXED_SIG_LEN {
                return Err(TdxEvidenceError::SigningFailed);
            }
            let mut pos = TDX_OFF_SIG_DATA;
            quote[pos..pos + TDX_P256_FIXED_SIG_LEN].copy_from_slice(sig_bytes);
            pos += TDX_P256_FIXED_SIG_LEN;
            // Strip uncompressed SEC1 prefix byte `0x04` to store raw `X[32] || Y[32]`.
            quote[pos..pos + super::TDX_P256_RAW_PUBKEY_LEN]
                .copy_from_slice(&self.public_key_sec1[1..]);
            pos += super::TDX_P256_RAW_PUBKEY_LEN;

            // Mandatory outer type-6 `QE Report Certification Data` envelope (simulated placeholders).
            quote[pos..pos + 2]
                .copy_from_slice(&super::TDX_QE_CERT_DATA_TYPE_QE_REPORT.to_le_bytes());
            quote[pos + 2..pos + 6].copy_from_slice(&outer_body_len_u32.to_le_bytes());
            pos += super::TDX_QE_CERT_DATA_HDR_LEN;
            // Simulated 384-byte QE report & 64-byte QE report signature remain zeroed placeholders.
            pos += super::TDX_QE_REPORT_LEN + super::TDX_QE_REPORT_SIG_LEN;
            quote[pos..pos + 2].copy_from_slice(&auth_len_u16.to_le_bytes());
            pos += super::TDX_QE_AUTH_DATA_LEN_FIELD_LEN;
            quote[pos..pos + qe_auth_data.len()].copy_from_slice(qe_auth_data);
            pos += qe_auth_data.len();
            quote[pos..pos + 2].copy_from_slice(&nested_cert_data_type.to_le_bytes());
            quote[pos + 2..pos + 6].copy_from_slice(&nested_len_u32.to_le_bytes());
            pos += super::TDX_QE_CERT_DATA_HDR_LEN;
            quote[pos..pos + nested_cert_data.len()].copy_from_slice(nested_cert_data);
            Ok(quote)
        }
    }

    impl fmt::Debug for TestTdxQeSigner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TestTdxQeSigner")
                .field("public_key_len", &self.public_key_sec1.len())
                .field("key_pair", &"[REDACTED]")
                .finish()
        }
    }
}

#[cfg(not(target_os = "none"))]
pub use host_verifier::{TdxEvidencePolicy, TdxEvidenceVerifier, TdxQuoteParams, TestTdxQeSigner};

/// **Host-only test fixture** (`cfg(not(target_os = "none"))`): in-memory
/// TLS 1.3 loopback server (`UnbufferedServerConnection`, `ExporterSecretSlot`,
/// `KmsServerDispatcher`, and `smoltcp` L2 Ethernet) so cross-crate integration
/// tests (e.g. `linux-abi/tests/it08a_tdx_bringup_sim.rs`) can drive the real
/// `P0NetEndpoint` -> `KmsTransportClient` -> TLS 1.3 stack without adding
/// external crypto/network crates to downstream `Cargo.toml`s.
#[cfg(not(target_os = "none"))]
mod tdx_kms_loopback {
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::rc::Rc;
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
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

    use crate::identity::{EntropySource, IdentityError, TLS_EXPORTER_LEN};
    use crate::kms_transport::{
        derive_kms_server_exporter_from_slot, KmsConnState, KmsDispatchOutcome, KmsFrameDecoder,
        KmsServerDispatcher, KmsTransportConfig,
    };
    use crate::p0_net_tls::{
        ExporterKeyLog, ExporterSecretSlot, P0NetConfig, P0NetEndpoint, P0NetError, P0NetTransport,
        P0TlsConfig,
    };
    use crate::p0_tls_crypto::{
        p0_crypto_provider, seed_global_bytes, Ed25519SigningKey, P0TimeProvider, Tls13HashSuite,
        P0_KEY_PROVIDER, P0_SECURE_RANDOM, SUPPORTED_SIG_ALGS, TLS13_AES_256_GCM_SHA384,
    };

    const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x81];
    const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x82];
    const CLIENT_IP: [u8; 4] = [192, 0, 2, 80];
    const SERVER_IP: [u8; 4] = [192, 0, 2, 8];
    const SERVER_PORT: u16 = 8443;
    const SERVER_NAME: &str = "kms.tdx.skyuos.test";
    const NOW_UNIX_VALID: u64 = 1_781_481_600; // 2026-06-15 00:00:00 UTC
    const MIN_UNIX_FLOOR: u64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
    const ETH_HDR_LEN: usize = 14;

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

    struct MemEthDevice {
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
    }
    struct MemRx(Vec<u8>);
    impl RxToken for MemRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }
    struct MemTx<'a>(&'a mut VecDeque<Vec<u8>>);
    impl TxToken for MemTx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut buf = vec![0u8; len];
            let r = f(&mut buf);
            self.0.push_back(buf);
            r
        }
    }
    impl Device for MemEthDevice {
        type RxToken<'a> = MemRx;
        type TxToken<'a> = MemTx<'a>;
        fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let frame = self.rx.pop_front()?;
            Some((MemRx(frame), MemTx(&mut self.tx)))
        }
        fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
            Some(MemTx(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ethernet;
            caps.max_transmission_unit = 1500 + ETH_HDR_LEN;
            caps
        }
    }

    struct Inner {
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
        release_deks_received: usize,
        deks_released: usize,
        last_live_exporter: Option<[u8; TLS_EXPORTER_LEN]>,
        last_error_code: Option<crate::kms_transport::KmsServerErrorCode>,
    }

    impl Inner {
        fn reset_listener(&mut self) {
            self.exporter_slot.clear();
            self.incoming_tls.clear();
            self.outgoing_tls.clear();
            self.tx_plaintext.clear();
            self.decoder.clear();
            self.close_after_tx = false;
            self.sent_close_notify = false;
            self.saw_peer_close = false;
            self.conn = self.dispatcher.new_conn_state();
            let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
            sock.abort();
            let _ = sock.listen(SERVER_PORT);
            self.tls = UnbufferedServerConnection::new(self.server_cfg.clone()).ok();
        }

        fn handle_plaintext_frame(&mut self, frame: &[u8]) {
            let opcode = frame[5];
            if opcode == 0x02 {
                self.release_deks_received += 1;
            }
            let Ok(exp) =
                derive_kms_server_exporter_from_slot(Tls13HashSuite::Sha384, &self.exporter_slot)
            else {
                self.close_after_tx = true;
                return;
            };
            self.last_live_exporter = Some(*exp);
            let outcome = self.dispatcher.handle_frame(
                &mut self.conn,
                frame,
                &exp,
                &mut self.rng,
                self.now_ns,
            );
            match outcome {
                KmsDispatchOutcome::Reply(bytes) => {
                    if opcode == 0x02
                        && matches!(
                            crate::kms_transport::decode_kms_response_frame(&bytes),
                            Ok((_, crate::kms_transport::KmsRpcResponse::DeksReleased { .. }))
                        )
                    {
                        self.deks_released += 1;
                    }
                    self.tx_plaintext.extend(bytes);
                }
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    if let Ok((_, crate::kms_transport::KmsRpcResponse::Error { code })) =
                        crate::kms_transport::decode_kms_response_frame(&bytes)
                    {
                        self.last_error_code = Some(code);
                    }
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
                                Err(EncodeError::InsufficientSize(_)) | Err(_) => {
                                    keep_going = false
                                }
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

    /// Loopback [`P0NetTransport`] coupled directly to [`TdxKmsLoopback`].
    pub struct TdxLoopbackTransport {
        inner: Rc<RefCell<Inner>>,
    }

    impl P0NetTransport for TdxLoopbackTransport {
        fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
            let mut inner = self.inner.borrow_mut();
            inner.device.rx.push_back(frame.to_vec());
            inner.poll();
            Ok(true)
        }

        fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
            let mut inner = self.inner.borrow_mut();
            inner.poll();
            Ok(inner.device.tx.pop_front())
        }
    }

    /// **Host-only test fixture** (`cfg(not(target_os = "none"))`): self-contained
    /// in-memory TLS 1.3 KMS loopback server (`UnbufferedServerConnection` +
    /// live RFC 8446 §7.5 exporter binding + [`KmsServerDispatcher`]).
    pub struct TdxKmsLoopback {
        inner: Rc<RefCell<Inner>>,
        ca_cert: CertificateDer<'static>,
        provider: Arc<CryptoProvider>,
    }

    impl TdxKmsLoopback {
        /// Valid Unix timestamp inside the ephemeral test certificate's validity window.
        pub const VALID_UNIX_SECS: u64 = NOW_UNIX_VALID;

        /// Constructs a fresh TLS 1.3 KMS loopback server around `dispatcher`.
        pub fn new(dispatcher: KmsServerDispatcher, seed_tag: u8) -> Self {
            let mut seed = [0x7D; 32];
            seed[0] ^= seed_tag;
            let _ = seed_global_bytes(&seed);

            let ca_sk = Ed25519DalekSigningKey::from_bytes(&[seed_tag.wrapping_add(13); 32]);
            let leaf_sk = Ed25519DalekSigningKey::from_bytes(&[seed_tag.wrapping_add(41); 32]);
            let ca_cert = build_ed25519_cert(
                1,
                "SkyuOS TDX KMS Test CA",
                "SkyuOS TDX KMS Test CA",
                &ca_sk,
                &ca_sk,
                true,
                &[],
            );
            let leaf_cert = build_ed25519_cert(
                2,
                "SkyuOS TDX KMS Test CA",
                SERVER_NAME,
                &leaf_sk,
                &ca_sk,
                false,
                &[SERVER_NAME],
            );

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
                vec![leaf_cert],
                Arc::new(Ed25519SigningKey::from_bytes(leaf_sk.to_bytes())),
            );
            let mut server_cfg =
                ServerConfig::builder_with_details(provider.clone(), time_provider)
                    .with_safe_default_protocol_versions()
                    .expect("TLS 1.3 protocol versions")
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert_key)));
            server_cfg.key_log = Arc::new(ExporterKeyLog::new(exporter_slot.clone()));
            let server_cfg = Arc::new(server_cfg);

            let mut device = MemEthDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
            };
            let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(SERVER_MAC)));
            icfg.random_seed = 0x5EED_7D10_0000_0000 ^ (seed_tag as u64);
            let mut iface = Interface::new(icfg, &mut device, Instant::from_micros(0));
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::Ipv4(SmolIpv4Cidr::new(
                    Ipv4Address::from_octets(SERVER_IP),
                    24,
                )));
            });

            let mut sockets = SocketSet::new(vec![]);
            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
                TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
            );
            let _ = sock.listen(SERVER_PORT);
            let tcp_handle = sockets.add(sock);
            let tls = Some(
                UnbufferedServerConnection::new(server_cfg.clone())
                    .expect("UnbufferedServerConnection"),
            );
            let conn = dispatcher.new_conn_state();

            Self {
                inner: Rc::new(RefCell::new(Inner {
                    dispatcher,
                    conn,
                    rng: SplitMixRng::new(0xABCD_0000 + seed_tag as u64),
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
                    release_deks_received: 0,
                    deks_released: 0,
                    last_live_exporter: None,
                    last_error_code: None,
                })),
                ca_cert,
                provider,
            }
        }

        /// Builds a matching [`P0NetEndpoint`] configured for this loopback server.
        pub fn new_client_endpoint(&self) -> P0NetEndpoint<TdxLoopbackTransport> {
            let mut seed = [0xB8u8; 32];
            seed[0] ^= self.inner.borrow().release_deks_received as u8;
            let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
                .expect("P0NetConfig")
                .with_min_unix_secs(MIN_UNIX_FLOOR);
            let transport = TdxLoopbackTransport {
                inner: Rc::clone(&self.inner),
            };
            P0NetEndpoint::new(cfg, transport).expect("P0NetEndpoint")
        }

        /// Builds a strict TLS 1.3 client config anchored to this server's ephemeral CA.
        pub fn client_tls_config(&self) -> P0TlsConfig {
            let mut roots = RootCertStore::empty();
            roots.add(self.ca_cert.clone()).expect("add test CA");
            let time = Arc::new(P0TimeProvider::from_unix_secs(NOW_UNIX_VALID));
            P0TlsConfig::with_time_provider(roots, self.provider.clone(), time)
                .expect("P0TlsConfig")
        }

        /// Builds a matching [`KmsTransportConfig`] pointing at this loopback server.
        pub fn transport_config(&self) -> KmsTransportConfig {
            KmsTransportConfig::new(String::from(SERVER_NAME), SERVER_IP, SERVER_PORT)
                .expect("KmsTransportConfig")
        }

        /// Resets the server listener socket and TLS state for a fresh connection.
        pub fn reset_listener(&self) {
            self.inner.borrow_mut().reset_listener();
        }

        /// Returns the number of `ReleaseDeks` requests received by the server.
        pub fn release_deks_received(&self) -> usize {
            self.inner.borrow().release_deks_received
        }

        /// Returns the number of successful `DeksReleased` replies sent.
        pub fn deks_released(&self) -> usize {
            self.inner.borrow().deks_released
        }

        /// Returns the most recent live RFC 8446 §7.5 exporter derived on the server.
        pub fn last_live_exporter(&self) -> Option<[u8; TLS_EXPORTER_LEN]> {
            self.inner.borrow().last_live_exporter
        }

        /// Returns the server error code sent on the last rejected request, if any.
        pub fn last_error_code(&self) -> Option<crate::kms_transport::KmsServerErrorCode> {
            self.inner.borrow().last_error_code
        }

        /// Returns whether the server's TCP listener has left `Listen`.
        pub fn is_connected_or_closing(&self) -> bool {
            let inner = self.inner.borrow();
            inner.sockets.get::<TcpSocket>(inner.tcp_handle).state() != TcpState::Listen
        }
    }
}

#[cfg(not(target_os = "none"))]
pub use tdx_kms_loopback::{TdxKmsLoopback, TdxLoopbackTransport};

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use alloc::vec;

    use super::*;

    const TEST_MRTD: LaunchDigest = [0xD4; LAUNCH_DIGEST_LEN];
    const TEST_MRSEAM: [u8; TDX_MR_LEN] = [0xE2; TDX_MR_LEN];
    const TEST_REPORT_DATA: [u8; REPORT_DATA_LEN] = [0xC9; REPORT_DATA_LEN];
    const MIN_TCB_SVN: [u8; TDX_TCB_SVN_LEN] = [4, 2, 1, 5, 3, 2, 1, 1, 0, 0, 0, 0, 0, 0, 10, 20];

    fn make_verifier(signer: &TestTdxQeSigner) -> TdxEvidenceVerifier {
        TdxEvidenceVerifier::new(TdxEvidencePolicy::new(
            TEST_MRTD,
            TEST_MRSEAM,
            MIN_TCB_SVN,
            signer.public_key_sec1().to_vec(),
        ))
        .unwrap()
    }

    #[test]
    fn literal_offset_pins_match_dcap_v4_spec() {
        assert_eq!(TDX_OFF_VERSION, 0x000);
        assert_eq!(TDX_OFF_ATT_KEY_TYPE, 0x002);
        assert_eq!(TDX_OFF_TEE_TYPE, 0x004);
        assert_eq!(TDX_OFF_TEE_TCB_SVN, 0x030);
        assert_eq!(TDX_OFF_MRSEAM, 0x040);
        assert_eq!(TDX_OFF_MRSIGNER_SEAM, 0x070);
        assert_eq!(TDX_OFF_SEAMATTRIBUTES, 0x0A0);
        assert_eq!(TDX_OFF_TDATTRIBUTES, 0x0A8);
        assert_eq!(TDX_OFF_XFAM, 0x0B0);
        assert_eq!(TDX_OFF_MRTD, 0x0B8);
        assert_eq!(TDX_OFF_RTMR0, 0x178);
        assert_eq!(TDX_OFF_REPORTDATA, 0x238);
        assert_eq!(TDX_SIGNED_BODY_LEN, 632);
        assert_eq!(TDX_QUOTE_BODY_LEN, 584);
        assert_eq!(TDX_OFF_SIG_DATA_LEN, 0x278);
        assert_eq!(TDX_OFF_SIG_DATA, 0x27C);
        assert_eq!(TDX_V4_MIN_SIG_DATA_LEN, 590);
        assert_eq!(TDX_QUOTE_V4_MIN_LEN, 1226);
    }

    #[test]
    fn valid_quote_v4_verifies_with_empty_and_nonempty_type6_tail() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);

        // Zero-length variable fields: 764 + 6 + 384 + 64 + 2 + 6 = 1226 bytes.
        let raw = signer.sign_quote(&params).unwrap();
        assert_eq!(raw.len(), TDX_QUOTE_V4_MIN_LEN);
        let parsed = verifier.verify(&raw, &TEST_REPORT_DATA).unwrap();
        assert_eq!(parsed.version, TDX_QUOTE_VERSION_V4);
        assert_eq!(parsed.att_key_type, TDX_ATT_KEY_TYPE_ECDSA_P256);
        assert_eq!(parsed.tee_type, TDX_TEE_TYPE_TDX);
        assert_eq!(parsed.qe_vendor_id, TDX_INTEL_QE_VENDOR_ID);
        assert_eq!(parsed.tee_tcb_svn, MIN_TCB_SVN);
        assert_eq!(parsed.mrseam, TEST_MRSEAM);
        assert_eq!(parsed.mrtd, TEST_MRTD);
        assert_eq!(parsed.report_data, TEST_REPORT_DATA);
        assert_eq!(parsed.seamattributes, 0);
        assert!(!parsed.debug_enabled());
        assert!(parsed.sept_ve_disabled());
        assert!(!parsed.migratable_enabled());
        assert!(!parsed.perfmon_enabled());
        assert_eq!(parsed.qe_cert_data_type, TDX_QE_CERT_DATA_TYPE_QE_REPORT);
        assert_eq!(
            parsed.qe_cert_data_len as usize,
            TDX_QE_REPORT_LEN
                + TDX_QE_REPORT_SIG_LEN
                + TDX_QE_AUTH_DATA_LEN_FIELD_LEN
                + TDX_QE_CERT_DATA_HDR_LEN
        );
        assert_eq!(parsed.qe_auth_data_len, 0);
        assert_eq!(
            parsed.nested_cert_data_type,
            TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN
        );
        assert_eq!(parsed.nested_cert_data_len, 0);

        // Nonempty variable-length qe_auth_data and nested PCK cert-chain payload.
        let auth = vec![0xA5u8; 32];
        let nested = vec![0x5Cu8; 256];
        let raw_var = signer
            .sign_quote_with_tail(&params, &auth, TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN, &nested)
            .unwrap();
        assert_eq!(raw_var.len(), TDX_QUOTE_V4_MIN_LEN + 32 + 256);
        let parsed_var = verifier.verify(&raw_var, &TEST_REPORT_DATA).unwrap();
        assert_eq!(
            parsed_var.qe_cert_data_type,
            TDX_QE_CERT_DATA_TYPE_QE_REPORT
        );
        assert_eq!(parsed_var.qe_auth_data_len, 32);
        assert_eq!(
            parsed_var.nested_cert_data_type,
            TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN
        );
        assert_eq!(parsed_var.nested_cert_data_len, 256);
    }

    #[test]
    fn rejects_structural_violations() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);
        let base = signer.sign_quote(&params).unwrap();

        // Too short (< 700)
        assert_eq!(
            verifier.verify(&base[..TDX_QUOTE_MIN_LEN - 1], &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidLength {
                len: TDX_QUOTE_MIN_LEN - 1,
                min: TDX_QUOTE_MIN_LEN,
                max: TDX_QUOTE_MAX_LEN,
            })
        );

        // Wrong version
        let mut p_ver = params.clone();
        p_ver.version = 3;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_ver).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::UnsupportedVersion(3))
        );

        // Wrong att_key_type
        let mut p_ak = params.clone();
        p_ak.att_key_type = 3;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_ak).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::UnsupportedAttKeyType(3))
        );

        // Wrong TEE type (SGX = 0)
        let mut p_tee = params.clone();
        p_tee.tee_type = 0;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_tee).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::UnsupportedTeeType(0))
        );

        // Non-zero header reserved bytes
        let mut rsv = base.clone();
        rsv[TDX_OFF_HEADER_RESERVED] = 1;
        assert_eq!(
            verifier.verify(&rsv, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::NonZeroHeaderReserved)
        );

        // Trailing byte beyond signature_data_len
        let mut trailing = base.clone();
        trailing.push(0xAA);
        assert_eq!(
            verifier.verify(&trailing, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidSignatureDataLength {
                declared: TDX_V4_MIN_SIG_DATA_LEN as u32,
                available: TDX_V4_MIN_SIG_DATA_LEN + 1,
            })
        );

        // signature_data_len < 128
        let mut short_sig = base.clone();
        short_sig[TDX_OFF_SIG_DATA_LEN..TDX_OFF_SIG_DATA_LEN + 4]
            .copy_from_slice(&127u32.to_le_bytes());
        short_sig.truncate(TDX_OFF_SIG_DATA + 127);
        assert_eq!(
            verifier.verify(&short_sig, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::SignatureDataTooShort {
                len: 127,
                min: TDX_V4_MIN_SIG_DATA_LEN,
            })
        );

        // Missing outer qe_certification_data envelope (sig_data_len == 128, total 764 B)
        let mut missing_cert = base.clone();
        missing_cert[TDX_OFF_SIG_DATA_LEN..TDX_OFF_SIG_DATA_LEN + 4]
            .copy_from_slice(&(TDX_MIN_SIG_DATA_LEN as u32).to_le_bytes());
        missing_cert.truncate(TDX_OFF_SIG_DATA + TDX_MIN_SIG_DATA_LEN);
        assert_eq!(
            verifier.verify(&missing_cert, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MissingQeCertData)
        );

        // Truncated outer qe_certification_data header (< 6 B)
        let mut trunc_outer_hdr = base.clone();
        let trunc_sig_len = TDX_MIN_SIG_DATA_LEN + 4;
        trunc_outer_hdr[TDX_OFF_SIG_DATA_LEN..TDX_OFF_SIG_DATA_LEN + 4]
            .copy_from_slice(&(trunc_sig_len as u32).to_le_bytes());
        trunc_outer_hdr.truncate(TDX_OFF_SIG_DATA + trunc_sig_len);
        assert_eq!(
            verifier.verify(&trunc_outer_hdr, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidCertDataLength {
                declared: 0,
                available: 4,
            })
        );

        // Wrong outer qe_certification_data type (0 and 5 rejected; must be 6)
        let outer_off = TDX_OFF_SIG_DATA + TDX_MIN_SIG_DATA_LEN;
        for bad_type in [0u16, 5u16] {
            let mut wrong_type = base.clone();
            wrong_type[outer_off..outer_off + 2].copy_from_slice(&bad_type.to_le_bytes());
            assert_eq!(
                verifier.verify(&wrong_type, &TEST_REPORT_DATA),
                Err(TdxEvidenceError::UnsupportedQeCertDataType(bad_type))
            );
        }

        // Inconsistent outer qe_certification_data.size
        let mut bad_outer_size = base.clone();
        bad_outer_size[outer_off + 2..outer_off + 6].copy_from_slice(&123u32.to_le_bytes());
        assert_eq!(
            verifier.verify(&bad_outer_size, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidCertDataLength {
                declared: 123,
                available: TDX_V4_MIN_SIG_DATA_LEN
                    - TDX_MIN_SIG_DATA_LEN
                    - TDX_QE_CERT_DATA_HDR_LEN,
            })
        );

        // Truncated type-6 body (e.g. missing nested header / truncated QE report or sig)
        for short_body in [0usize, 383, 384, 384 + 63, 384 + 64, 384 + 64 + 2] {
            let mut trunc_body = base.clone();
            let new_sig_len = TDX_MIN_SIG_DATA_LEN + TDX_QE_CERT_DATA_HDR_LEN + short_body;
            trunc_body[TDX_OFF_SIG_DATA_LEN..TDX_OFF_SIG_DATA_LEN + 4]
                .copy_from_slice(&(new_sig_len as u32).to_le_bytes());
            trunc_body[outer_off + 2..outer_off + 6]
                .copy_from_slice(&(short_body as u32).to_le_bytes());
            trunc_body.truncate(TDX_OFF_SIG_DATA + new_sig_len);
            assert_eq!(
                verifier.verify(&trunc_body, &TEST_REPORT_DATA),
                Err(TdxEvidenceError::SignatureDataTooShort {
                    len: new_sig_len,
                    min: TDX_V4_MIN_SIG_DATA_LEN,
                })
            );
        }

        // qe_auth_data_size exceeds remaining bytes inside type-6 envelope
        let auth_len_off =
            outer_off + TDX_QE_CERT_DATA_HDR_LEN + TDX_QE_REPORT_LEN + TDX_QE_REPORT_SIG_LEN;
        let mut bad_auth = base.clone();
        bad_auth[auth_len_off..auth_len_off + 2].copy_from_slice(&10u16.to_le_bytes());
        assert_eq!(
            verifier.verify(&bad_auth, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidQeAuthDataLength {
                declared: 10,
                available: TDX_QE_CERT_DATA_HDR_LEN,
            })
        );

        // qe_auth_data consumes bytes leaving truncated nested certification-data header
        let mut trunc_nested_hdr = base.clone();
        trunc_nested_hdr[auth_len_off..auth_len_off + 2].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(
            verifier.verify(&trunc_nested_hdr, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidNestedCertDataLength {
                declared: 0,
                available: 2,
            })
        );

        // Inconsistent nested certification-data size (declared > available)
        let nested_hdr_off = auth_len_off + TDX_QE_AUTH_DATA_LEN_FIELD_LEN;
        let mut bad_nested_size = base.clone();
        bad_nested_size[nested_hdr_off + 2..nested_hdr_off + 6]
            .copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            verifier.verify(&bad_nested_size, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidNestedCertDataLength {
                declared: 4,
                available: 0,
            })
        );

        // Inconsistent nested certification-data size (declared < available / trailing byte)
        let mut raw_var = signer
            .sign_quote_with_tail(
                &params,
                &[0x11; 8],
                TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
                &[0x22; 16],
            )
            .unwrap();
        let var_nested_off = nested_hdr_off + 8;
        raw_var[var_nested_off + 2..var_nested_off + 6].copy_from_slice(&15u32.to_le_bytes());
        assert_eq!(
            verifier.verify(&raw_var, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidNestedCertDataLength {
                declared: 15,
                available: 16,
            })
        );
    }

    #[test]
    fn rejects_crypto_and_policy_violations() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let other = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);

        // Wrong QE key embedded in quote
        let wrong_qe_quote = other.sign_quote(&params).unwrap();
        assert_eq!(
            verifier.verify(&wrong_qe_quote, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::AttestationPublicKeyMismatch)
        );

        // Tampered body with valid pinned pubkey
        let mut tampered_body = signer.sign_quote(&params).unwrap();
        tampered_body[TDX_OFF_XFAM] ^= 0x01;
        assert_eq!(
            verifier.verify(&tampered_body, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidSignature)
        );

        // Tampered signature byte
        let mut tampered_sig = signer.sign_quote(&params).unwrap();
        tampered_sig[TDX_OFF_SIG_DATA] ^= 0x01;
        assert_eq!(
            verifier.verify(&tampered_sig, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidSignature)
        );

        // Non-zero SEAMATTRIBUTES
        let mut p_seam_attr = params.clone();
        p_seam_attr.seamattributes = 1;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_seam_attr).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::NonZeroSeamAttributes(1))
        );

        // DEBUG == 1
        let mut p_dbg = params.clone();
        p_dbg.tdattributes = TDX_TD_ATTR_DEFAULT_VALID | TDX_TD_ATTR_DEBUG_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_dbg).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::DebugEnabled)
        );

        // SEPT_VE_DISABLE == 0
        let mut p_sept = params.clone();
        p_sept.tdattributes = 0;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_sept).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MissingSeptVeDisable)
        );

        // MIGRATABLE == 1
        let mut p_mig = params.clone();
        p_mig.tdattributes = TDX_TD_ATTR_DEFAULT_VALID | TDX_TD_ATTR_MIGRATABLE_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_mig).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MigratableEnabled)
        );

        // PERFMON == 1
        let mut p_pmu = params.clone();
        p_pmu.tdattributes = TDX_TD_ATTR_DEFAULT_VALID | TDX_TD_ATTR_PERFMON_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_pmu).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::PerfmonEnabled)
        );

        // MRSEAM mismatch
        let mut p_mrseam = params.clone();
        p_mrseam.mrseam[0] ^= 0xFF;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_mrseam).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrSeamMismatch)
        );

        // MRTD mismatch
        let mut p_mrtd = params.clone();
        p_mrtd.mrtd[0] ^= 0xFF;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_mrtd).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrTdMismatch)
        );

        // REPORTDATA mismatch
        let mut wrong_rd = TEST_REPORT_DATA;
        wrong_rd[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&params).unwrap(), &wrong_rd),
            Err(TdxEvidenceError::ReportDataMismatch)
        );

        // Invalid pinned QE key length
        assert_eq!(
            TdxEvidenceVerifier::new(TdxEvidencePolicy::new(
                TEST_MRTD,
                TEST_MRSEAM,
                MIN_TCB_SVN,
                vec![0x04; 32],
            ))
            .unwrap_err(),
            TdxEvidenceError::InvalidQePublicKey
        );
    }

    #[test]
    fn tdattributes_allow_list_checks_all_64_bits() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let base_params =
            TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);

        // Zero attributes (missing SEPT_VE_DISABLE) fails closed.
        let mut p_zero = base_params.clone();
        p_zero.tdattributes = 0;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_zero).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MissingSeptVeDisable)
        );

        // Loop over every single bit 0..64: only bit 28 (SEPT_VE_DISABLE) is permitted.
        for bit in 0..64u32 {
            let mask = 1u64 << bit;
            let mut p = base_params.clone();
            p.tdattributes = TDX_TD_ATTR_SEPT_VE_DISABLE_BIT | mask;
            let res = verifier.verify(&signer.sign_quote(&p).unwrap(), &TEST_REPORT_DATA);
            if mask == TDX_TD_ATTR_SEPT_VE_DISABLE_BIT {
                assert!(res.is_ok(), "SEPT_VE_DISABLE alone must succeed");
            } else {
                assert!(
                    res.is_err(),
                    "TDATTRIBUTES bit {bit} must be rejected by strict allow-list"
                );
                if mask == TDX_TD_ATTR_DEBUG_BIT {
                    assert_eq!(res.unwrap_err(), TdxEvidenceError::DebugEnabled);
                } else if mask == TDX_TD_ATTR_MIGRATABLE_BIT {
                    assert_eq!(res.unwrap_err(), TdxEvidenceError::MigratableEnabled);
                } else if mask == TDX_TD_ATTR_PERFMON_BIT {
                    assert_eq!(res.unwrap_err(), TdxEvidenceError::PerfmonEnabled);
                } else {
                    assert_eq!(
                        res.unwrap_err(),
                        TdxEvidenceError::DisallowedTdAttributes {
                            actual: p.tdattributes,
                            disallowed_bits: mask,
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn trailing_zero_padding_accepted_and_nonzero_rejected() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);
        let base = signer.sign_quote(&params).unwrap();

        // 70 trailing zero bytes (matching real public DCAP Quote v4 samples) accepted.
        let mut padded_ok = base.clone();
        padded_ok.extend_from_slice(&[0u8; 70]);
        let parsed = verifier.verify(&padded_ok, &TEST_REPORT_DATA).unwrap();
        assert_eq!(parsed.signature_data_len as usize, TDX_V4_MIN_SIG_DATA_LEN);
        assert_eq!(parsed.qe_cert_data_type, TDX_QE_CERT_DATA_TYPE_QE_REPORT);

        // 69 zero bytes followed by a single non-zero byte rejected.
        let mut padded_bad = base;
        padded_bad.extend_from_slice(&[0u8; 69]);
        padded_bad.push(0x01);
        assert_eq!(
            verifier.verify(&padded_bad, &TEST_REPORT_DATA),
            Err(TdxEvidenceError::InvalidSignatureDataLength {
                declared: TDX_V4_MIN_SIG_DATA_LEN as u32,
                available: TDX_V4_MIN_SIG_DATA_LEN + 70,
            })
        );
    }

    #[test]
    fn rejects_all_pinned_signed_field_mismatches() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let base = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, MIN_TCB_SVN, TEST_REPORT_DATA);

        let mut p_vendor = base.clone();
        p_vendor.qe_vendor_id[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_vendor).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::QeVendorIdMismatch)
        );

        let mut p_xfam = base.clone();
        p_xfam.xfam = 0x07; // disallowed bit 2 (AVX)
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_xfam).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::DisallowedXfam {
                actual: 0x07,
                disallowed_bits: 0x04,
            })
        );

        let mut p_signer = base.clone();
        p_signer.mrsigner_seam[0] = 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_signer).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrSignerSeamMismatch)
        );

        let mut p_cfg = base.clone();
        p_cfg.mrconfigid[0] = 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_cfg).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrConfigIdMismatch)
        );

        let mut p_owner = base.clone();
        p_owner.mrowner[0] = 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_owner).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrOwnerMismatch)
        );

        let mut p_owner_cfg = base.clone();
        p_owner_cfg.mrownerconfig[0] = 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_quote(&p_owner_cfg).unwrap(), &TEST_REPORT_DATA),
            Err(TdxEvidenceError::MrOwnerConfigMismatch)
        );

        for idx in 0..TDX_RTMR_COUNT {
            let mut p_rtmr = base.clone();
            p_rtmr.rtmr[idx][0] = 0x42;
            assert_eq!(
                verifier.verify(&signer.sign_quote(&p_rtmr).unwrap(), &TEST_REPORT_DATA),
                Err(TdxEvidenceError::RtmrMismatch { index: idx })
            );
        }
    }

    #[test]
    fn byte_by_byte_tee_tcb_svn_floor_prevents_high_byte_masking() {
        let signer = TestTdxQeSigner::generate().unwrap();
        let verifier = make_verifier(&signer);

        // Check every single byte position 0..16: max out all other 15 bytes to 255
        // while dropping byte `i` by 1 below the floor (if floor > 0).
        for i in 0..TDX_TCB_SVN_LEN {
            if MIN_TCB_SVN[i] == 0 {
                continue;
            }
            let mut svn = [255u8; TDX_TCB_SVN_LEN];
            svn[i] = MIN_TCB_SVN[i] - 1;
            let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, svn, TEST_REPORT_DATA);
            assert_eq!(
                verifier.verify(&signer.sign_quote(&params).unwrap(), &TEST_REPORT_DATA),
                Err(TdxEvidenceError::TcbSvnTooLow {
                    index: i,
                    min_required: MIN_TCB_SVN[i],
                    actual: MIN_TCB_SVN[i] - 1,
                })
            );
        }

        // Exact floor and strictly higher bytes both pass.
        let mut higher = MIN_TCB_SVN;
        for b in &mut higher {
            *b = b.saturating_add(1);
        }
        let params = TdxQuoteParams::new(TEST_MRTD, TEST_MRSEAM, higher, TEST_REPORT_DATA);
        assert!(verifier
            .verify(&signer.sign_quote(&params).unwrap(), &TEST_REPORT_DATA)
            .is_ok());
    }
}
