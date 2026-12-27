//! AMD SEV-SNP ABI Table 22 `ATTESTATION_REPORT` (`1184` bytes = `0x4A0`) parser,
//! ECDSA P-384 SHA-384 verifier, and test VCEK signer (`IT07a-snp-bringup-sim`).
//!
//! # Scope and Security Notes
//!
//! - The parser ([`SnpAttestationReport`]) is `#![no_std]` and pure safe Rust
//!   (crate-level `#![forbid(unsafe_code)]`), validating every structural
//!   invariant required by AMD SEV-SNP ABI Table 22:
//!   - exact length `1184` bytes (`0x4A0`)
//!   - `version` in `2..=3`
//!   - `vmpl == 0` (`VMPL0`, reserved for `cvm-hv`)
//!   - `signature_algo == 1` (ECDSA P-384 with SHA-384)
//!   - `signature_r` (`0x2A0..0x2E8`): 48-byte LE scalar + 24 zero bytes
//!   - `signature_s` (`0x2E8..0x330`): 48-byte LE scalar + 24 zero bytes
//!   - reserved tail (`0x330..0x4A0`): all zero bytes
//! - Host-side verification ([`SnpEvidencePolicy`], [`SnpEvidenceVerifier`]) uses
//!   `aws-lc-rs` (`ECDSA_P384_SHA384_FIXED`) against a pinned VCEK public key
//!   (uncompressed SEC1 P-384, 97 bytes), checking signature validity over
//!   `report[0x000..0x2A0]`, `POLICY[SMT] == 0` (bit 16), `POLICY[DEBUG] == 0`
//!   (bit 19), `vmpl == 0`, `reported_tcb >= min_tcb && current_tcb >= min_tcb`,
//!   and constant-time equality for `measurement` (`0x090..0x0C0`) and
//!   `report_data` (`0x050..0x090`).
//! - **Simulated VCEK trust anchor (`IT07a`):** [`TestVcekSigner`] mints real
//!   ECDSA P-384 signed 1184-byte reports for host simulation tests. Full AMD
//!   ARK -> ASK -> VCEK X.509 certificate-chain verification and real PSP
//!   hardware reports belong to `IT07b-snp-bringup-hw`.

use core::fmt;

use crate::identity::{LaunchDigest, VerificationError, LAUNCH_DIGEST_LEN, REPORT_DATA_LEN};

/// Exact byte length of an AMD SEV-SNP ABI Table 22 `ATTESTATION_REPORT` (`0x4A0`).
pub const SNP_REPORT_LEN: usize = 1184;

/// Byte length of the signed report body (`0x000..0x2A0`).
pub const SNP_SIGNED_BODY_LEN: usize = 0x2A0;

/// Minimum supported `ATTESTATION_REPORT.VERSION` (`2`).
pub const SNP_REPORT_VERSION_MIN: u32 = 2;

/// Maximum supported `ATTESTATION_REPORT.VERSION` (`3`).
pub const SNP_REPORT_VERSION_MAX: u32 = 3;

/// `ATTESTATION_REPORT.SIGNATURE_ALGO` value for ECDSA P-384 with SHA-384 (`1`).
pub const SNP_SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;

/// `POLICY[SMT]` bit position (bit 16): `1` means SMT is allowed.
pub const SNP_POLICY_SMT_BIT: u64 = 1 << 16;

/// `POLICY[RESERVED]` bit position (bit 17): must be `1` per AMD SEV-SNP ABI §4.3.
pub const SNP_POLICY_RESERVED_BIT_17: u64 = 1 << 17;

/// `POLICY[MIGRATE_MA]` bit position (bit 18): `1` means migration agent association is allowed.
pub const SNP_POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;

/// `POLICY[DEBUG]` bit position (bit 19): `1` means debugging is allowed.
pub const SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;

/// Default valid guest policy flags (`SMT=0`, `RESERVED[17]=1`, `MIGRATE_MA=0`, `DEBUG=0`).
pub const SNP_POLICY_DEFAULT_VALID: u64 = SNP_POLICY_RESERVED_BIT_17;

/// Byte offset of `VERSION` (`u32` LE).
pub const SNP_OFF_VERSION: usize = 0x000;
/// Byte offset of `GUEST_SVN` (`u32` LE).
pub const SNP_OFF_GUEST_SVN: usize = 0x004;
/// Byte offset of `POLICY` (`u64` LE).
pub const SNP_OFF_POLICY: usize = 0x008;
/// Byte offset of `VMPL` (`u32` LE).
pub const SNP_OFF_VMPL: usize = 0x030;
/// Byte offset of `SIGNATURE_ALGO` (`u32` LE).
pub const SNP_OFF_SIG_ALGO: usize = 0x034;
/// Byte offset of `CURRENT_TCB` (`u64` LE).
pub const SNP_OFF_CURRENT_TCB: usize = 0x038;
/// Byte offset of `REPORT_DATA` (`64` bytes).
pub const SNP_OFF_REPORT_DATA: usize = 0x050;
/// Byte offset of `MEASUREMENT` (`48` bytes).
pub const SNP_OFF_MEASUREMENT: usize = 0x090;
/// Byte offset of `REPORTED_TCB` (`u64` LE).
pub const SNP_OFF_REPORTED_TCB: usize = 0x180;
/// Byte offset of `SIGNATURE.R` (`48` B LE + `24` B zero pad = `72` B).
pub const SNP_OFF_SIG_R: usize = 0x2A0;
/// Byte offset of `SIGNATURE.S` (`48` B LE + `24` B zero pad = `72` B).
pub const SNP_OFF_SIG_S: usize = 0x2E8;
/// Byte offset of reserved tail (`0x330..0x4A0`, must be all zero).
pub const SNP_OFF_RESERVED_TAIL: usize = 0x330;

/// Byte length of one P-384 signature scalar (`r` or `s`).
pub const SNP_SIG_COMPONENT_LEN: usize = 48;

/// Byte length of one `SIGNATURE.R` / `SIGNATURE.S` field in Table 22 (`48 + 24` zero pad).
pub const SNP_SIG_FIELD_LEN: usize = 72;

/// Byte length of a fixed big-endian ECDSA P-384 signature (`r || s`).
pub const SNP_P384_FIXED_SIG_LEN: usize = 96;

/// Byte length of an uncompressed SEC1 P-384 public key (`0x04 || X || Y`).
pub const SNP_P384_SEC1_UNCOMPRESSED_LEN: usize = 97;

// Compile-time layout assertions against AMD SEV-SNP ABI Table 22.
const _: () = {
    assert!(SNP_OFF_CURRENT_TCB == 0x038);
    assert!(SNP_OFF_REPORT_DATA + REPORT_DATA_LEN == SNP_OFF_MEASUREMENT);
    assert!(SNP_OFF_MEASUREMENT + LAUNCH_DIGEST_LEN == 0x0C0);
    assert!(SNP_OFF_REPORTED_TCB == 0x180);
    assert!(SNP_OFF_REPORTED_TCB + 8 == 0x188);
    assert!(SNP_OFF_SIG_R == SNP_SIGNED_BODY_LEN);
    assert!(SNP_OFF_SIG_R + SNP_SIG_FIELD_LEN == SNP_OFF_SIG_S);
    assert!(SNP_OFF_SIG_S + SNP_SIG_FIELD_LEN == SNP_OFF_RESERVED_TAIL);
    assert!(SNP_SIG_COMPONENT_LEN + 24 == SNP_SIG_FIELD_LEN);
    assert!(SNP_REPORT_LEN == 0x4A0);
    assert!(SNP_OFF_RESERVED_TAIL < SNP_REPORT_LEN);
};

/// Errors produced by [`SnpAttestationReport::parse`], [`SnpEvidenceVerifier`],
/// and [`TestVcekSigner`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SnpEvidenceError {
    /// Report slice length was not exactly [`SNP_REPORT_LEN`] (`1184`) bytes.
    InvalidLength {
        /// Actual byte length received.
        len: usize,
        /// Expected exact byte length (`1184`).
        expected: usize,
    },
    /// Report `VERSION` was outside `2..=3`.
    UnsupportedVersion(u32),
    /// Report `VMPL` was non-zero (not generated at `VMPL0`).
    InvalidVmpl(u32),
    /// Report `SIGNATURE_ALGO` was not `1` (ECDSA P-384 SHA-384).
    UnsupportedSignatureAlgo(u32),
    /// Unused upper 24 bytes of `SIGNATURE.R` or `SIGNATURE.S` were non-zero.
    NonZeroSignaturePadding {
        /// Component name (`"signature_r"` or `"signature_s"`).
        field: &'static str,
    },
    /// One or more reserved bytes in `0x330..0x4A0` were non-zero.
    NonZeroReservedTail,
    /// Pinned VCEK public key was not a valid 97-byte uncompressed SEC1 P-384 key.
    InvalidVcekPublicKey,
    /// ECDSA P-384 SHA-384 signature over `report[0x000..0x2A0]` failed verification.
    InvalidSignature,
    /// Report `POLICY[SMT]` (bit 16) is set.
    SmtEnabled,
    /// Report `POLICY[RESERVED]` (bit 17) is not `1` (AMD SEV-SNP ABI §4.3).
    InvalidPolicyReservedBit,
    /// Report `POLICY[MIGRATE_MA]` (bit 18) is set.
    MigrateMaEnabled,
    /// Report `POLICY[DEBUG]` (bit 19) is set.
    DebugEnabled,
    /// `reported_tcb` or `current_tcb` was strictly below policy `min_tcb`.
    TcbVersionTooLow {
        /// Field name (`"reported_tcb"` or `"current_tcb"`).
        field: &'static str,
        /// Minimum acceptable TCB version.
        min_required: u64,
        /// TCB version present in the report.
        actual: u64,
    },
    /// Report `MEASUREMENT` (`0x090..0x0C0`) did not match policy `allowed_launch_digest`.
    MeasurementMismatch,
    /// Report `REPORT_DATA` (`0x050..0x090`) did not match expected SHA-512 binding digest.
    ReportDataMismatch,
    /// Test VCEK key generation or signing failed.
    SigningFailed,
}

impl SnpEvidenceError {
    /// Converts this SNP evidence error into the crate's shared
    /// [`VerificationError`] taxonomy for KMS error reporting.
    #[must_use]
    pub const fn to_verification_error(self) -> VerificationError {
        match self {
            Self::SmtEnabled => VerificationError::SmtEnabled,
            Self::DebugEnabled => VerificationError::DebugEnabled,
            Self::MeasurementMismatch => VerificationError::LaunchDigestMismatch,
            Self::TcbVersionTooLow {
                min_required,
                actual,
                ..
            } => VerificationError::TcbVersionTooLow {
                min_required,
                actual,
            },
            Self::ReportDataMismatch => VerificationError::ReportDataMismatch,
            Self::InvalidLength { .. }
            | Self::UnsupportedVersion(_)
            | Self::InvalidVmpl(_)
            | Self::UnsupportedSignatureAlgo(_)
            | Self::NonZeroSignaturePadding { .. }
            | Self::NonZeroReservedTail
            | Self::InvalidVcekPublicKey
            | Self::InvalidSignature
            | Self::InvalidPolicyReservedBit
            | Self::MigrateMaEnabled
            | Self::SigningFailed => VerificationError::InvalidEvidenceSignature,
        }
    }
}

impl fmt::Display for SnpEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { len, expected } => {
                write!(
                    f,
                    "invalid SEV-SNP report length {len} (expected {expected})"
                )
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported SEV-SNP report version {v} (expected 2..=3)")
            }
            Self::InvalidVmpl(vmpl) => {
                write!(f, "invalid SEV-SNP report VMPL {vmpl} (expected 0)")
            }
            Self::UnsupportedSignatureAlgo(algo) => {
                write!(
                    f,
                    "unsupported SEV-SNP signature algorithm {algo} (expected 1)"
                )
            }
            Self::NonZeroSignaturePadding { field } => {
                write!(f, "non-zero padding bytes in SEV-SNP {field}")
            }
            Self::NonZeroReservedTail => {
                f.write_str("non-zero reserved bytes in SEV-SNP report 0x330..0x4A0")
            }
            Self::InvalidVcekPublicKey => {
                f.write_str("invalid VCEK public key (expected 97-byte uncompressed SEC1 P-384)")
            }
            Self::InvalidSignature => {
                f.write_str("invalid SEV-SNP ECDSA P-384 SHA-384 report signature")
            }
            Self::SmtEnabled => f.write_str("SEV-SNP POLICY[SMT] bit is enabled"),
            Self::InvalidPolicyReservedBit => {
                f.write_str("SEV-SNP POLICY[RESERVED] bit 17 must be 1")
            }
            Self::MigrateMaEnabled => f.write_str("SEV-SNP POLICY[MIGRATE_MA] bit 18 is enabled"),
            Self::DebugEnabled => f.write_str("SEV-SNP POLICY[DEBUG] bit is enabled"),
            Self::TcbVersionTooLow {
                field,
                min_required,
                actual,
            } => write!(
                f,
                "SEV-SNP {field} too low (required >= {min_required}, got {actual})"
            ),
            Self::MeasurementMismatch => f.write_str("SEV-SNP measurement mismatch"),
            Self::ReportDataMismatch => f.write_str("SEV-SNP REPORT_DATA mismatch"),
            Self::SigningFailed => f.write_str("SEV-SNP test VCEK signing operation failed"),
        }
    }
}

impl core::error::Error for SnpEvidenceError {}

/// Parsed AMD SEV-SNP ABI Table 22 `ATTESTATION_REPORT` (`1184` bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SnpAttestationReport {
    /// Report version (`2` or `3`).
    pub version: u32,
    /// Guest security version number (`0x004..0x008`).
    pub guest_svn: u32,
    /// Guest policy flags (`0x008..0x010`).
    pub policy: u64,
    /// VM privilege level that requested the report (validated `== 0`).
    pub vmpl: u32,
    /// Signature algorithm (`1` = ECDSA P-384 with SHA-384).
    pub signature_algo: u32,
    /// Platform current TCB version (`0x038..0x040`).
    pub current_tcb: u64,
    /// Guest-supplied `REPORT_DATA` (`0x050..0x090`, 64 bytes).
    pub report_data: [u8; REPORT_DATA_LEN],
    /// Launch `MEASUREMENT` digest (`0x090..0x0C0`, 48 bytes).
    pub measurement: LaunchDigest,
    /// Reported TCB version (`0x180..0x188`).
    pub reported_tcb: u64,
    /// ECDSA P-384 `r` component in little-endian (`0x2A0..0x2D0`).
    pub signature_r: [u8; SNP_SIG_COMPONENT_LEN],
    /// ECDSA P-384 `s` component in little-endian (`0x2E8..0x318`).
    pub signature_s: [u8; SNP_SIG_COMPONENT_LEN],
}

impl SnpAttestationReport {
    /// Parses and structurally validates a raw 1184-byte SEV-SNP report.
    pub fn parse(bytes: &[u8]) -> Result<Self, SnpEvidenceError> {
        if bytes.len() != SNP_REPORT_LEN {
            return Err(SnpEvidenceError::InvalidLength {
                len: bytes.len(),
                expected: SNP_REPORT_LEN,
            });
        }
        let version = read_u32_le(bytes, SNP_OFF_VERSION);
        if !(SNP_REPORT_VERSION_MIN..=SNP_REPORT_VERSION_MAX).contains(&version) {
            return Err(SnpEvidenceError::UnsupportedVersion(version));
        }
        let guest_svn = read_u32_le(bytes, SNP_OFF_GUEST_SVN);
        let policy = read_u64_le(bytes, SNP_OFF_POLICY);
        let vmpl = read_u32_le(bytes, SNP_OFF_VMPL);
        if vmpl != 0 {
            return Err(SnpEvidenceError::InvalidVmpl(vmpl));
        }
        let signature_algo = read_u32_le(bytes, SNP_OFF_SIG_ALGO);
        if signature_algo != SNP_SIG_ALGO_ECDSA_P384_SHA384 {
            return Err(SnpEvidenceError::UnsupportedSignatureAlgo(signature_algo));
        }
        let current_tcb = read_u64_le(bytes, SNP_OFF_CURRENT_TCB);
        let reported_tcb = read_u64_le(bytes, SNP_OFF_REPORTED_TCB);

        if !all_zero(&bytes[SNP_OFF_SIG_R + SNP_SIG_COMPONENT_LEN..SNP_OFF_SIG_S]) {
            return Err(SnpEvidenceError::NonZeroSignaturePadding {
                field: "signature_r",
            });
        }
        if !all_zero(&bytes[SNP_OFF_SIG_S + SNP_SIG_COMPONENT_LEN..SNP_OFF_RESERVED_TAIL]) {
            return Err(SnpEvidenceError::NonZeroSignaturePadding {
                field: "signature_s",
            });
        }
        if !all_zero(&bytes[SNP_OFF_RESERVED_TAIL..SNP_REPORT_LEN]) {
            return Err(SnpEvidenceError::NonZeroReservedTail);
        }

        let mut report_data = [0u8; REPORT_DATA_LEN];
        report_data
            .copy_from_slice(&bytes[SNP_OFF_REPORT_DATA..SNP_OFF_REPORT_DATA + REPORT_DATA_LEN]);

        let mut measurement = [0u8; LAUNCH_DIGEST_LEN];
        measurement
            .copy_from_slice(&bytes[SNP_OFF_MEASUREMENT..SNP_OFF_MEASUREMENT + LAUNCH_DIGEST_LEN]);

        let mut signature_r = [0u8; SNP_SIG_COMPONENT_LEN];
        signature_r.copy_from_slice(&bytes[SNP_OFF_SIG_R..SNP_OFF_SIG_R + SNP_SIG_COMPONENT_LEN]);

        let mut signature_s = [0u8; SNP_SIG_COMPONENT_LEN];
        signature_s.copy_from_slice(&bytes[SNP_OFF_SIG_S..SNP_OFF_SIG_S + SNP_SIG_COMPONENT_LEN]);

        Ok(Self {
            version,
            guest_svn,
            policy,
            vmpl,
            signature_algo,
            current_tcb,
            report_data,
            measurement,
            reported_tcb,
            signature_r,
            signature_s,
        })
    }

    /// Returns `true` if `POLICY[SMT]` (bit 16) is enabled.
    #[inline]
    #[must_use]
    pub const fn smt_enabled(&self) -> bool {
        (self.policy & SNP_POLICY_SMT_BIT) != 0
    }

    /// Returns `true` if `POLICY[RESERVED]` (bit 17) is set to `1` per AMD ABI §4.3.
    #[inline]
    #[must_use]
    pub const fn policy_reserved_bit17_set(&self) -> bool {
        (self.policy & SNP_POLICY_RESERVED_BIT_17) != 0
    }

    /// Returns `true` if `POLICY[MIGRATE_MA]` (bit 18) is enabled.
    #[inline]
    #[must_use]
    pub const fn migrate_ma_enabled(&self) -> bool {
        (self.policy & SNP_POLICY_MIGRATE_MA_BIT) != 0
    }

    /// Returns `true` if `POLICY[DEBUG]` (bit 19) is enabled.
    #[inline]
    #[must_use]
    pub const fn debug_enabled(&self) -> bool {
        (self.policy & SNP_POLICY_DEBUG_BIT) != 0
    }

    /// Converts little-endian `(signature_r, signature_s)` scalars into the
    /// fixed 96-byte big-endian `r || s` representation expected by
    /// `aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED`.
    #[must_use]
    pub fn signature_fixed_be(&self) -> [u8; SNP_P384_FIXED_SIG_LEN] {
        let mut out = [0u8; SNP_P384_FIXED_SIG_LEN];
        for i in 0..SNP_SIG_COMPONENT_LEN {
            out[i] = self.signature_r[SNP_SIG_COMPONENT_LEN - 1 - i];
            out[SNP_SIG_COMPONENT_LEN + i] = self.signature_s[SNP_SIG_COMPONENT_LEN - 1 - i];
        }
        out
    }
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
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED,
        ECDSA_P384_SHA384_FIXED_SIGNING,
    };

    use super::{
        SnpAttestationReport, SnpEvidenceError, SNP_OFF_CURRENT_TCB, SNP_OFF_GUEST_SVN,
        SNP_OFF_MEASUREMENT, SNP_OFF_POLICY, SNP_OFF_REPORTED_TCB, SNP_OFF_REPORT_DATA,
        SNP_OFF_SIG_ALGO, SNP_OFF_SIG_R, SNP_OFF_SIG_S, SNP_OFF_VERSION, SNP_OFF_VMPL,
        SNP_P384_FIXED_SIG_LEN, SNP_P384_SEC1_UNCOMPRESSED_LEN, SNP_POLICY_DEFAULT_VALID,
        SNP_REPORT_LEN, SNP_REPORT_VERSION_MIN, SNP_SIGNED_BODY_LEN,
        SNP_SIG_ALGO_ECDSA_P384_SHA384, SNP_SIG_COMPONENT_LEN,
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

    /// Supported `TCB_VERSION` bitfield layout pinned by verifier policy
    /// (AMD SEV-SNP ABI §2.2 / `TCBPartsLE`).
    ///
    /// Note: AMD EPYC Turin uses a different `TCB_VERSION` layout (e.g. FMC
    /// byte); Turin layout support belongs to `IT07b-snp-bringup-hw`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub enum SnpTcbLayout {
        /// Simulated Milan/Genoa layout:
        /// - bits `7:0` (byte 0): `boot_loader` SPL
        /// - bits `15:8` (byte 1): `tee` / PSP OS SPL
        /// - bits `47:16` (bytes 2..=5): reserved (not compared)
        /// - bits `55:48` (byte 6): `snp` firmware SPL
        /// - bits `63:56` (byte 7): `microcode` SPL
        #[default]
        MilanGenoaV1,
    }

    /// Decoded AMD SEV-SNP `TCB_VERSION` component SVNs (ABI §2.2 / `TCBPartsLE`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct SnpTcbParts {
        /// Boot loader SVN (`TCB_VERSION[7:0]`).
        pub boot_loader: u8,
        /// TEE / PSP OS SVN (`TCB_VERSION[15:8]`).
        pub tee: u8,
        /// SNP firmware SVN (`TCB_VERSION[55:48]`).
        pub snp: u8,
        /// Microcode patch SVN (`TCB_VERSION[63:56]`).
        pub microcode: u8,
    }

    impl SnpTcbParts {
        /// Constructs explicit component SVNs.
        #[inline]
        #[must_use]
        pub const fn new(boot_loader: u8, tee: u8, snp: u8, microcode: u8) -> Self {
            Self {
                boot_loader,
                tee,
                snp,
                microcode,
            }
        }

        /// Decodes a raw 64-bit `TCB_VERSION` under `layout`.
        #[inline]
        #[must_use]
        pub const fn decode(raw: u64, layout: SnpTcbLayout) -> Self {
            match layout {
                SnpTcbLayout::MilanGenoaV1 => {
                    let bytes = raw.to_le_bytes();
                    Self {
                        boot_loader: bytes[0],
                        tee: bytes[1],
                        snp: bytes[6],
                        microcode: bytes[7],
                    }
                }
            }
        }

        /// Encodes these component SVNs into a 64-bit `TCB_VERSION` word
        /// (zeroing reserved bytes `2..=5`).
        #[inline]
        #[must_use]
        pub const fn encode(self, layout: SnpTcbLayout) -> u64 {
            match layout {
                SnpTcbLayout::MilanGenoaV1 => u64::from_le_bytes([
                    self.boot_loader,
                    self.tee,
                    0,
                    0,
                    0,
                    0,
                    self.snp,
                    self.microcode,
                ]),
            }
        }

        /// Returns `true` iff **every** independent SVN component is `>=` the
        /// corresponding floor component (preventing a higher byte such as
        /// `microcode` from masking a lower-byte downgrade).
        #[inline]
        #[must_use]
        pub const fn meets_floor(self, floor: Self) -> bool {
            self.boot_loader >= floor.boot_loader
                && self.tee >= floor.tee
                && self.snp >= floor.snp
                && self.microcode >= floor.microcode
        }
    }

    /// Verifier policy pinned for AMD SEV-SNP attestation report verification.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SnpEvidencePolicy {
        /// Exact expected 48-byte launch `MEASUREMENT` digest.
        pub allowed_launch_digest: LaunchDigest,
        /// Pinned `TCB_VERSION` bitfield layout for component-wise comparison.
        pub tcb_layout: SnpTcbLayout,
        /// Minimum acceptable `reported_tcb` and `current_tcb` component floors
        /// (decoded according to `tcb_layout`).
        pub min_tcb: u64,
        /// Pinned VCEK public key in uncompressed SEC1 P-384 format (`0x04 || X || Y`, 97 bytes).
        pub vcek_public_key_sec1: Vec<u8>,
    }

    /// Host-side SEV-SNP report verifier backed by `aws-lc-rs` ECDSA P-384 SHA-384.
    #[derive(Clone, Debug)]
    pub struct SnpEvidenceVerifier {
        policy: SnpEvidencePolicy,
    }

    impl SnpEvidenceVerifier {
        /// Creates a new verifier after validating the pinned VCEK key encoding.
        pub fn new(policy: SnpEvidencePolicy) -> Result<Self, SnpEvidenceError> {
            if policy.vcek_public_key_sec1.len() != SNP_P384_SEC1_UNCOMPRESSED_LEN
                || policy.vcek_public_key_sec1[0] != 0x04
            {
                return Err(SnpEvidenceError::InvalidVcekPublicKey);
            }
            Ok(Self { policy })
        }

        /// Returns the pinned verifier policy.
        #[inline]
        #[must_use]
        pub const fn policy(&self) -> &SnpEvidencePolicy {
            &self.policy
        }

        /// Parses, cryptographically verifies, and policy-checks an 1184-byte
        /// AMD SEV-SNP `ATTESTATION_REPORT` against `expected_report_data`.
        ///
        /// Check order:
        /// 1. Structural Table 22 parsing (`len == 1184`, `version` in `2..=3`,
        ///    `vmpl == 0`, `signature_algo == 1`, zero signature padding & tail).
        /// 2. ECDSA P-384 SHA-384 signature over `report[0x000..0x2A0]` against
        ///    the pinned VCEK public key.
        /// 3. `POLICY[SMT] == 0` (bit 16).
        /// 4. `POLICY[DEBUG] == 0` (bit 19).
        /// 5. `vmpl == 0`.
        /// 6. Component-wise `TCB_VERSION` floor check for both `reported_tcb`
        ///    and `current_tcb` under `policy.tcb_layout`.
        /// 7. Constant-time `measurement == allowed_launch_digest`.
        /// 8. Constant-time `report_data == expected_report_data`.
        pub fn verify(
            &self,
            report_bytes: &[u8],
            expected_report_data: &[u8; REPORT_DATA_LEN],
        ) -> Result<SnpAttestationReport, SnpEvidenceError> {
            let report = SnpAttestationReport::parse(report_bytes)?;

            let sig_be = report.signature_fixed_be();
            let vcek =
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &self.policy.vcek_public_key_sec1);
            vcek.verify(&report_bytes[..SNP_SIGNED_BODY_LEN], &sig_be)
                .map_err(|_| SnpEvidenceError::InvalidSignature)?;

            if report.smt_enabled() {
                return Err(SnpEvidenceError::SmtEnabled);
            }
            if !report.policy_reserved_bit17_set() {
                return Err(SnpEvidenceError::InvalidPolicyReservedBit);
            }
            if report.migrate_ma_enabled() {
                return Err(SnpEvidenceError::MigrateMaEnabled);
            }
            if report.debug_enabled() {
                return Err(SnpEvidenceError::DebugEnabled);
            }
            if report.vmpl != 0 {
                return Err(SnpEvidenceError::InvalidVmpl(report.vmpl));
            }
            let min_parts = SnpTcbParts::decode(self.policy.min_tcb, self.policy.tcb_layout);
            let reported_parts = SnpTcbParts::decode(report.reported_tcb, self.policy.tcb_layout);
            if !reported_parts.meets_floor(min_parts) {
                return Err(SnpEvidenceError::TcbVersionTooLow {
                    field: "reported_tcb",
                    min_required: self.policy.min_tcb,
                    actual: report.reported_tcb,
                });
            }
            let current_parts = SnpTcbParts::decode(report.current_tcb, self.policy.tcb_layout);
            if !current_parts.meets_floor(min_parts) {
                return Err(SnpEvidenceError::TcbVersionTooLow {
                    field: "current_tcb",
                    min_required: self.policy.min_tcb,
                    actual: report.current_tcb,
                });
            }
            if !ct_eq(&report.measurement, &self.policy.allowed_launch_digest) {
                return Err(SnpEvidenceError::MeasurementMismatch);
            }
            if !ct_eq(&report.report_data, expected_report_data) {
                return Err(SnpEvidenceError::ReportDataMismatch);
            }
            Ok(report)
        }
    }

    /// Parameters for minting a simulated AMD SEV-SNP report with [`TestVcekSigner`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct SnpReportParams {
        /// Report version (defaults to `2`).
        pub version: u32,
        /// Guest SVN.
        pub guest_svn: u32,
        /// Guest policy flags (bit 16 = SMT, bit 17 = reserved `1`, bit 18 = MIGRATE_MA, bit 19 = DEBUG).
        pub policy: u64,
        /// VMPL level (should be `0` for valid reports).
        pub vmpl: u32,
        /// Signature algorithm (defaults to `1` = ECDSA P-384 SHA-384).
        pub signature_algo: u32,
        /// Platform `CURRENT_TCB`.
        pub current_tcb: u64,
        /// Reported `REPORTED_TCB`.
        pub reported_tcb: u64,
        /// 48-byte launch `MEASUREMENT`.
        pub measurement: LaunchDigest,
        /// 64-byte `REPORT_DATA`.
        pub report_data: [u8; REPORT_DATA_LEN],
    }

    impl SnpReportParams {
        /// Builds default valid `VMPL0` report parameters (`SMT=0`, `RESERVED[17]=1`, `MIGRATE_MA=0`, `DEBUG=0`).
        #[must_use]
        pub const fn new(
            measurement: LaunchDigest,
            tcb: u64,
            report_data: [u8; REPORT_DATA_LEN],
        ) -> Self {
            Self {
                version: SNP_REPORT_VERSION_MIN,
                guest_svn: 1,
                policy: SNP_POLICY_DEFAULT_VALID,
                vmpl: 0,
                signature_algo: SNP_SIG_ALGO_ECDSA_P384_SHA384,
                current_tcb: tcb,
                reported_tcb: tcb,
                measurement,
                report_data,
            }
        }
    }

    /// Host-only test fixture (`cfg(not(target_os = "none"))`) minting real
    /// ECDSA P-384 SHA-384 signed 1184-byte SEV-SNP reports for simulation tests.
    pub struct TestVcekSigner {
        key_pair: EcdsaKeyPair,
        public_key_sec1: Vec<u8>,
        rng: SystemRandom,
    }

    impl TestVcekSigner {
        /// Generates a fresh random P-384 VCEK test signing key.
        pub fn generate() -> Result<Self, SnpEvidenceError> {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .map_err(|_| SnpEvidenceError::SigningFailed)?;
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref())
                    .map_err(|_| SnpEvidenceError::SigningFailed)?;
            let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
            Ok(Self {
                key_pair,
                public_key_sec1,
                rng,
            })
        }

        /// Loads a P-384 VCEK test signer from PKCS#8 DER bytes.
        pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SnpEvidenceError> {
            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8)
                .map_err(|_| SnpEvidenceError::SigningFailed)?;
            let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
            Ok(Self {
                key_pair,
                public_key_sec1,
                rng,
            })
        }

        /// Returns the uncompressed SEC1 P-384 public key (`97` bytes).
        #[inline]
        #[must_use]
        pub fn public_key_sec1(&self) -> &[u8] {
            &self.public_key_sec1
        }

        /// Signs a 1184-byte AMD SEV-SNP ABI Table 22 `ATTESTATION_REPORT` over
        /// `report[0x000..0x2A0]`, writing little-endian `r`/`s` scalars with
        /// 24 zero padding bytes each and keeping `0x330..0x4A0` zeroed.
        pub fn sign_report(&self, params: &SnpReportParams) -> Result<Vec<u8>, SnpEvidenceError> {
            let mut report = vec![0u8; SNP_REPORT_LEN];
            report[SNP_OFF_VERSION..SNP_OFF_VERSION + 4]
                .copy_from_slice(&params.version.to_le_bytes());
            report[SNP_OFF_GUEST_SVN..SNP_OFF_GUEST_SVN + 4]
                .copy_from_slice(&params.guest_svn.to_le_bytes());
            report[SNP_OFF_POLICY..SNP_OFF_POLICY + 8]
                .copy_from_slice(&params.policy.to_le_bytes());
            report[SNP_OFF_VMPL..SNP_OFF_VMPL + 4].copy_from_slice(&params.vmpl.to_le_bytes());
            report[SNP_OFF_SIG_ALGO..SNP_OFF_SIG_ALGO + 4]
                .copy_from_slice(&params.signature_algo.to_le_bytes());
            report[SNP_OFF_CURRENT_TCB..SNP_OFF_CURRENT_TCB + 8]
                .copy_from_slice(&params.current_tcb.to_le_bytes());
            report[SNP_OFF_REPORT_DATA..SNP_OFF_REPORT_DATA + REPORT_DATA_LEN]
                .copy_from_slice(&params.report_data);
            report[SNP_OFF_MEASUREMENT..SNP_OFF_MEASUREMENT + LAUNCH_DIGEST_LEN]
                .copy_from_slice(&params.measurement);
            report[SNP_OFF_REPORTED_TCB..SNP_OFF_REPORTED_TCB + 8]
                .copy_from_slice(&params.reported_tcb.to_le_bytes());

            let sig = self
                .key_pair
                .sign(&self.rng, &report[..SNP_SIGNED_BODY_LEN])
                .map_err(|_| SnpEvidenceError::SigningFailed)?;
            let sig_bytes = sig.as_ref();
            if sig_bytes.len() != SNP_P384_FIXED_SIG_LEN {
                return Err(SnpEvidenceError::SigningFailed);
            }

            // Convert big-endian fixed `r || s` into AMD Table 22 little-endian scalars.
            for i in 0..SNP_SIG_COMPONENT_LEN {
                report[SNP_OFF_SIG_R + i] = sig_bytes[SNP_SIG_COMPONENT_LEN - 1 - i];
                report[SNP_OFF_SIG_S + i] = sig_bytes[SNP_P384_FIXED_SIG_LEN - 1 - i];
            }
            Ok(report)
        }
    }

    impl fmt::Debug for TestVcekSigner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TestVcekSigner")
                .field("public_key_len", &self.public_key_sec1.len())
                .field("key_pair", &"[REDACTED]")
                .finish()
        }
    }
}

#[cfg(not(target_os = "none"))]
pub use host_verifier::{
    SnpEvidencePolicy, SnpEvidenceVerifier, SnpReportParams, SnpTcbLayout, SnpTcbParts,
    TestVcekSigner,
};

/// Host-only in-memory TLS 1.3 loopback server (`UnbufferedServerConnection` +
/// `ExporterSecretSlot` + `KmsServerDispatcher` + `smoltcp` L2 Ethernet) so
/// cross-crate integration tests (e.g. `linux-abi/tests/it07a_snp_bringup_sim.rs`)
/// can drive the real `P0NetEndpoint` -> `KmsTransportClient` -> TLS 1.3 stack
/// without adding external crypto/network crates to downstream `Cargo.toml`s.
#[cfg(not(target_os = "none"))]
mod snp_kms_loopback {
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

    const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x71];
    const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x72];
    const CLIENT_IP: [u8; 4] = [192, 0, 2, 70];
    const SERVER_IP: [u8; 4] = [192, 0, 2, 7];
    const SERVER_PORT: u16 = 8443;
    const SERVER_NAME: &str = "kms.snp.skyuos.test";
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

    /// Loopback [`P0NetTransport`] coupled directly to [`SnpKmsLoopback`].
    pub struct SnpLoopbackTransport {
        inner: Rc<RefCell<Inner>>,
    }

    impl P0NetTransport for SnpLoopbackTransport {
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

    /// Host-only test fixture (`cfg(not(target_os = "none"))`): self-contained
    /// in-memory TLS 1.3 KMS loopback server (`UnbufferedServerConnection` +
    /// live RFC 8446 §7.5 exporter binding + [`KmsServerDispatcher`]).
    pub struct SnpKmsLoopback {
        inner: Rc<RefCell<Inner>>,
        ca_cert: CertificateDer<'static>,
        provider: Arc<CryptoProvider>,
    }

    impl SnpKmsLoopback {
        /// Valid Unix timestamp inside the ephemeral test certificate's validity window.
        pub const VALID_UNIX_SECS: u64 = NOW_UNIX_VALID;

        /// Constructs a fresh TLS 1.3 KMS loopback server around `dispatcher`.
        pub fn new(dispatcher: KmsServerDispatcher, seed_tag: u8) -> Self {
            let mut seed = [0x6B; 32];
            seed[0] ^= seed_tag;
            let _ = seed_global_bytes(&seed);

            let ca_sk = Ed25519DalekSigningKey::from_bytes(&[seed_tag.wrapping_add(11); 32]);
            let leaf_sk = Ed25519DalekSigningKey::from_bytes(&[seed_tag.wrapping_add(37); 32]);
            let ca_cert = build_ed25519_cert(
                1,
                "SkyuOS SNP KMS Test CA",
                "SkyuOS SNP KMS Test CA",
                &ca_sk,
                &ca_sk,
                true,
                &[],
            );
            let leaf_cert = build_ed25519_cert(
                2,
                "SkyuOS SNP KMS Test CA",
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
            icfg.random_seed = 0x5EED_5A90_0000_0000 ^ (seed_tag as u64);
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
                    rng: SplitMixRng::new(0x9876_0000 + seed_tag as u64),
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
        pub fn new_client_endpoint(&self) -> P0NetEndpoint<SnpLoopbackTransport> {
            let mut seed = [0xA7u8; 32];
            seed[0] ^= self.inner.borrow().release_deks_received as u8;
            let cfg = P0NetConfig::new(CLIENT_MAC, CLIENT_IP, 24, SERVER_IP, seed)
                .expect("P0NetConfig")
                .with_min_unix_secs(MIN_UNIX_FLOOR);
            let transport = SnpLoopbackTransport {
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
pub use snp_kms_loopback::{SnpKmsLoopback, SnpLoopbackTransport};

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use alloc::vec;

    use super::*;

    const TEST_MEASUREMENT: LaunchDigest = [0xAB; LAUNCH_DIGEST_LEN];
    const TEST_REPORT_DATA: [u8; REPORT_DATA_LEN] = [0xCD; REPORT_DATA_LEN];
    const MIN_TCB_PARTS: SnpTcbParts = SnpTcbParts::new(10, 4, 12, 100);
    const MIN_TCB: u64 = MIN_TCB_PARTS.encode(SnpTcbLayout::MilanGenoaV1);

    fn make_verifier(signer: &TestVcekSigner) -> SnpEvidenceVerifier {
        SnpEvidenceVerifier::new(SnpEvidencePolicy {
            allowed_launch_digest: TEST_MEASUREMENT,
            tcb_layout: SnpTcbLayout::MilanGenoaV1,
            min_tcb: MIN_TCB,
            vcek_public_key_sec1: signer.public_key_sec1().to_vec(),
        })
        .unwrap()
    }

    #[test]
    fn valid_v2_and_v3_reports_verify() {
        let signer = TestVcekSigner::generate().unwrap();
        let verifier = make_verifier(&signer);

        for version in [2u32, 3u32] {
            let mut params = SnpReportParams::new(TEST_MEASUREMENT, MIN_TCB, TEST_REPORT_DATA);
            params.version = version;
            let raw = signer.sign_report(&params).unwrap();
            assert_eq!(raw.len(), SNP_REPORT_LEN);
            let parsed = verifier.verify(&raw, &TEST_REPORT_DATA).unwrap();
            assert_eq!(parsed.version, version);
            assert_eq!(parsed.vmpl, 0);
            assert!(!parsed.smt_enabled());
            assert!(!parsed.debug_enabled());
            assert_eq!(parsed.measurement, TEST_MEASUREMENT);
            assert_eq!(parsed.report_data, TEST_REPORT_DATA);
            assert_eq!(parsed.current_tcb, MIN_TCB);
            assert_eq!(parsed.reported_tcb, MIN_TCB);
        }
    }

    #[test]
    fn rejects_structural_violations() {
        let signer = TestVcekSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = SnpReportParams::new(TEST_MEASUREMENT, MIN_TCB, TEST_REPORT_DATA);
        let base = signer.sign_report(&params).unwrap();

        // Wrong length
        assert_eq!(
            verifier.verify(&base[..SNP_REPORT_LEN - 1], &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidLength {
                len: SNP_REPORT_LEN - 1,
                expected: SNP_REPORT_LEN,
            })
        );

        // Unsupported version
        let mut p_ver = params;
        p_ver.version = 1;
        let r_ver = signer.sign_report(&p_ver).unwrap();
        assert_eq!(
            verifier.verify(&r_ver, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::UnsupportedVersion(1))
        );
        p_ver.version = 4;
        let r_ver4 = signer.sign_report(&p_ver).unwrap();
        assert_eq!(
            verifier.verify(&r_ver4, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::UnsupportedVersion(4))
        );

        // Non-zero VMPL
        let mut p_vmpl = params;
        p_vmpl.vmpl = 1;
        let r_vmpl = signer.sign_report(&p_vmpl).unwrap();
        assert_eq!(
            verifier.verify(&r_vmpl, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidVmpl(1))
        );

        // Unsupported signature_algo
        let mut p_algo = params;
        p_algo.signature_algo = 2;
        let r_algo = signer.sign_report(&p_algo).unwrap();
        assert_eq!(
            verifier.verify(&r_algo, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::UnsupportedSignatureAlgo(2))
        );

        // Non-zero signature_r padding
        let mut r_pad = base.clone();
        r_pad[SNP_OFF_SIG_R + SNP_SIG_COMPONENT_LEN] = 1;
        assert_eq!(
            verifier.verify(&r_pad, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::NonZeroSignaturePadding {
                field: "signature_r"
            })
        );

        // Non-zero signature_s padding
        let mut s_pad = base.clone();
        s_pad[SNP_OFF_SIG_S + SNP_SIG_FIELD_LEN - 1] = 1;
        assert_eq!(
            verifier.verify(&s_pad, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::NonZeroSignaturePadding {
                field: "signature_s"
            })
        );

        // Non-zero reserved tail
        let mut tail = base.clone();
        tail[SNP_REPORT_LEN - 1] = 0x01;
        assert_eq!(
            verifier.verify(&tail, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::NonZeroReservedTail)
        );
    }

    #[test]
    fn rejects_policy_and_crypto_violations() {
        let signer = TestVcekSigner::generate().unwrap();
        let other = TestVcekSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let params = SnpReportParams::new(TEST_MEASUREMENT, MIN_TCB, TEST_REPORT_DATA);

        // Bad VCEK key
        let wrong_key_report = other.sign_report(&params).unwrap();
        assert_eq!(
            verifier.verify(&wrong_key_report, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidSignature)
        );

        // Tampered signed body
        let mut tampered_body = signer.sign_report(&params).unwrap();
        tampered_body[SNP_OFF_GUEST_SVN] ^= 0x01;
        assert_eq!(
            verifier.verify(&tampered_body, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidSignature)
        );

        // Tampered signature
        let mut tampered_sig = signer.sign_report(&params).unwrap();
        tampered_sig[SNP_OFF_SIG_R] ^= 0x01;
        assert_eq!(
            verifier.verify(&tampered_sig, &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidSignature)
        );

        // SMT enabled
        let mut p_smt = params;
        p_smt.policy = SNP_POLICY_DEFAULT_VALID | SNP_POLICY_SMT_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_smt).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::SmtEnabled)
        );

        // Reserved bit 17 cleared (AMD SEV-SNP ABI §4.3 requires bit 17 == 1)
        let mut p_rsv = params;
        p_rsv.policy = 0;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_rsv).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::InvalidPolicyReservedBit)
        );

        // MIGRATE_MA enabled (bit 18 == 1)
        let mut p_mig = params;
        p_mig.policy = SNP_POLICY_DEFAULT_VALID | SNP_POLICY_MIGRATE_MA_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_mig).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::MigrateMaEnabled)
        );

        // DEBUG enabled
        let mut p_dbg = params;
        p_dbg.policy = SNP_POLICY_DEFAULT_VALID | SNP_POLICY_DEBUG_BIT;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_dbg).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::DebugEnabled)
        );

        // reported_tcb too low
        let mut p_rtcb = params;
        p_rtcb.reported_tcb = MIN_TCB - 1;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_rtcb).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::TcbVersionTooLow {
                field: "reported_tcb",
                min_required: MIN_TCB,
                actual: MIN_TCB - 1,
            })
        );

        // current_tcb too low
        let mut p_ctcb = params;
        p_ctcb.current_tcb = MIN_TCB - 1;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_ctcb).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::TcbVersionTooLow {
                field: "current_tcb",
                min_required: MIN_TCB,
                actual: MIN_TCB - 1,
            })
        );

        // Measurement mismatch
        let mut p_meas = params;
        p_meas.measurement[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_report(&p_meas).unwrap(), &TEST_REPORT_DATA),
            Err(SnpEvidenceError::MeasurementMismatch)
        );

        // REPORT_DATA mismatch
        let mut other_rd = TEST_REPORT_DATA;
        other_rd[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&signer.sign_report(&params).unwrap(), &other_rd),
            Err(SnpEvidenceError::ReportDataMismatch)
        );

        // Invalid VCEK key length / prefix
        assert_eq!(
            SnpEvidenceVerifier::new(SnpEvidencePolicy {
                allowed_launch_digest: TEST_MEASUREMENT,
                tcb_layout: SnpTcbLayout::MilanGenoaV1,
                min_tcb: MIN_TCB,
                vcek_public_key_sec1: vec![0x04; 32],
            })
            .unwrap_err(),
            SnpEvidenceError::InvalidVcekPublicKey
        );
    }

    #[test]
    fn mixed_tcb_component_floor_enforced_independently() {
        let signer = TestVcekSigner::generate().unwrap();
        let verifier = make_verifier(&signer);
        let base_params = SnpReportParams::new(TEST_MEASUREMENT, MIN_TCB, TEST_REPORT_DATA);

        // Each case has all other fields strictly above the floor (so naive u64 `<`
        // passes on boot_loader, tee, and snp when microcode = 255), yet one
        // independent component sits 1 below its floor.
        let bad_tcbs = [
            // Low boot_loader masked by high microcode/snp/tee
            SnpTcbParts::new(MIN_TCB_PARTS.boot_loader - 1, 255, 255, 255)
                .encode(SnpTcbLayout::MilanGenoaV1),
            // Low tee masked by high microcode/snp/boot_loader
            SnpTcbParts::new(255, MIN_TCB_PARTS.tee - 1, 255, 255)
                .encode(SnpTcbLayout::MilanGenoaV1),
            // Low snp masked by high microcode/tee/boot_loader
            SnpTcbParts::new(255, 255, MIN_TCB_PARTS.snp - 1, 255)
                .encode(SnpTcbLayout::MilanGenoaV1),
            // Low microcode with lower bytes maxed
            SnpTcbParts::new(255, 255, 255, MIN_TCB_PARTS.microcode - 1)
                .encode(SnpTcbLayout::MilanGenoaV1),
        ];

        for bad_tcb in bad_tcbs {
            // Must fail when in reported_tcb.
            let mut p_rep = base_params;
            p_rep.reported_tcb = bad_tcb;
            assert_eq!(
                verifier.verify(&signer.sign_report(&p_rep).unwrap(), &TEST_REPORT_DATA),
                Err(SnpEvidenceError::TcbVersionTooLow {
                    field: "reported_tcb",
                    min_required: MIN_TCB,
                    actual: bad_tcb,
                })
            );

            // Must fail when in current_tcb.
            let mut p_cur = base_params;
            p_cur.current_tcb = bad_tcb;
            assert_eq!(
                verifier.verify(&signer.sign_report(&p_cur).unwrap(), &TEST_REPORT_DATA),
                Err(SnpEvidenceError::TcbVersionTooLow {
                    field: "current_tcb",
                    min_required: MIN_TCB,
                    actual: bad_tcb,
                })
            );
        }

        // Reserved bytes 2..=5 are ignored, and all components >= floor passes.
        let mut p_ok = base_params;
        let ok_tcb = MIN_TCB | 0x0000_FFFF_0000_0000;
        p_ok.reported_tcb = ok_tcb;
        p_ok.current_tcb = ok_tcb;
        assert!(verifier
            .verify(&signer.sign_report(&p_ok).unwrap(), &TEST_REPORT_DATA)
            .is_ok());
    }
}
