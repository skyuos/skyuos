//! Intel TDX local attestation (`TDG.MR.REPORT`) and `GetQuote` relay for
//! Partition 0 only (`HV23-tdx-report-quote`, design §3.2, §8.1).
//!
//! # Security Invariants
//!
//! 1. **Strictly Partition 0 only (§3.2, §8.1):** Every entry point checks
//!    `caller_partition_id == PARTITION0_ID` (`0`) **and** verifies that
//!    `map.partition(PARTITION0_ID)` has `kind == PartitionKind::Partition0`
//!    before decoding request bytes, computing `REPORT_DATA`, issuing any
//!    `TDCALL`, or touching `L0_SWIOTLB`. Any agent partition is rejected with
//!    [`TdxReportError::NotPartition0`] (`HvStatus::Eperm`).
//! 2. **Domain-tagged `REPORT_DATA` (§8.1):** [`compute_report_data`] matches
//!    `crates/partition0-io/src/identity.rs` byte-for-byte:
//!    `SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`
//!    using a zero-dependency, pure-safe FIPS 180-4 SHA-512 implementation.
//! 3. **Private-memory confinement for `TDG.MR.REPORT` (leaf `4`):**
//!    `TDREPORT_STRUCT` (`1024` B, `1024`-B aligned) and `REPORTDATA` (`64` B,
//!    `64`-B aligned) must be non-overlapping, have `shared_gpa_bit == 0`, be
//!    strictly disjoint from `L0_SWIOTLB`, and lie strictly inside
//!    `StaticPartitionMap::hv_reserved`. After `TDG.MR.REPORT` succeeds, the
//!    returned `REPORTMACSTRUCT.REPORTDATA` at bytes `[128..192]` is verified
//!    against the input digest in constant time.
//! 4. **Confined `GetQuote` relay (`TDG.VP.VMCALL` `0x10002`, GHCI v1.5 §3.3):**
//!    Only the 1024-byte `TDREPORT_STRUCT` is copied into a 4 KiB-aligned
//!    bounce buffer strictly confined inside `StaticPartitionMap::swiotlb`
//!    (addressed with `shared_gpa_bit` set). L0-returned header fields are
//!    copied once into private stack memory and strictly validated (`version`,
//!    `status` allowlist, non-zero bounded `out_len`). `TDVMCALL_STATUS_RETRY`
//!    and `GET_QUOTE_IN_FLIGHT` loops are strictly bounded.
//! 5. **Mandatory scrubbing on exit:** Transient private buffers use
//!    `ZeroizingBuf` (`scrub_slice_volatile` on drop). Both private
//!    `TDG.MR.REPORT` staging GPAs and the `L0_SWIOTLB` bounce buffer are
//!    scrubbed on **every** exit path (success and error), failing closed if
//!    scrubbing reports an error.
//!
//! # Zero-`unsafe`, `#![no_std]`, Zero-Heap
//!
//! This module contains no `unsafe` code, no heap allocation, and no external
//! crates beyond `hv-abi`. Bare-metal wiring into `cvm-hv`'s boot path and live
//! Quoting Enclave tests remain in `IT08`.

use core::fmt;
use core::mem::{align_of, offset_of, size_of};

use hv_abi::{
    AttestationProtocolTag, AttestationReq, AttestationRespHeader, HvStatus, P0Call, TeeKind,
    ATTESTATION_MAX_PUBKEY_LEN, PAGE_SIZE,
};

use crate::bounce_io::{is_hpa_range_in_swiotlb, verify_swiotlb_disjoint, BounceMem};
use crate::context_switch::scrub_slice_volatile;
use crate::p0_gate::{NoP0Extension, P0ExtensionHandler, P0MemIo};
use crate::partition_map::{HpaRange, PartitionKind, PartitionMapError, StaticPartitionMap};
use crate::syscall::HypercallResult;
use crate::tdx::{
    has_shared_gpa_bit, is_valid_shared_gpa_bit, td_vmcall, tdx_status_code, TdcallArgs,
    TdcallBackend, TdxError, TDG_MR_REPORT, TDVMCALL_GET_QUOTE, TDVMCALL_REG_R10, TDVMCALL_REG_R11,
    TDVMCALL_REG_R12, TDVMCALL_REG_R13, TDVMCALL_STATUS_RETRY, TDVMCALL_STATUS_SUCCESS,
    TDX_OPERAND_BUSY, TDX_SUCCESS,
};

/// Numeric partition ID exclusively permitted to request TDX attestation reports/quotes.
pub const PARTITION0_ID: u16 = 0;

/// Byte length of an Intel TDX `TDREPORT_STRUCT` (TDX Module v1.5 ABI spec).
pub const TDREPORT_SIZE: usize = 1024;
/// Required GPA alignment of `TDREPORT_STRUCT` passed to `TDG.MR.REPORT`.
pub const TDREPORT_ALIGN: u64 = 1024;

/// Byte length of `REPORTDATA` passed to `TDG.MR.REPORT` (SHA-512 digest).
pub const REPORT_DATA_SIZE: usize = 64;
/// Required GPA alignment of `REPORTDATA` passed to `TDG.MR.REPORT`.
pub const REPORT_DATA_ALIGN: u64 = 64;

/// Standard `REPORT_SUBTYPE` (`0`) for `TDG.MR.REPORT` v1.0.
pub const TDREPORT_SUBTYPE_STANDARD: u64 = 0;

/// Byte offset of `REPORTMACSTRUCT.REPORTDATA` within `TDREPORT_STRUCT` (`[128..192]`).
pub const TDREPORT_REPORT_DATA_OFFSET: usize = 128;

/// Byte length of the GHCI v1.5 `GetQuote` shared-buffer header (`version`, `status`, `in_len`, `out_len`).
pub const GET_QUOTE_HEADER_LEN: usize = 24;
/// Required `GetQuote` shared-buffer header version (GHCI v1.5 Table 3-10).
pub const GET_QUOTE_HEADER_VERSION: u64 = 1;

/// `GetQuote` header status: quote generation succeeded.
pub const GET_QUOTE_SUCCESS: u64 = 0x0000_0000_0000_0000;
/// `GetQuote` header status: quote request accepted and still in flight.
pub const GET_QUOTE_IN_FLIGHT: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// `GetQuote` header status: general host/QE error.
pub const GET_QUOTE_ERROR: u64 = 0x8000_0000_0000_0000;
/// `GetQuote` header status: quoting service unavailable.
pub const GET_QUOTE_SERVICE_UNAVAILABLE: u64 = 0x8000_0000_0000_0001;
/// `GetQuote` header status: invalid request parameter reported by host/QE.
pub const GET_QUOTE_INVALID_PARAM: u64 = 0x8000_0000_0000_0002;

/// Minimum `GetQuote` shared bounce-buffer size in bytes (1 × 4 KiB page).
pub const MIN_GET_QUOTE_BUF_LEN: usize = PAGE_SIZE as usize;
/// Maximum `GetQuote` shared bounce-buffer size in bytes (`64` KiB).
pub const MAX_GET_QUOTE_BUF_LEN: usize = 64 * 1024;

/// Maximum `TDX_OPERAND_BUSY` retries issued for `TDG.MR.REPORT`.
pub const MAX_MR_REPORT_BUSY_RETRIES: usize = 16;
/// Maximum `TDVMCALL_STATUS_RETRY` retries issued for `TDG.VP.VMCALL<GetQuote>`.
pub const MAX_GET_QUOTE_RETRIES: usize = 8;
/// Maximum `GET_QUOTE_IN_FLIGHT` poll iterations before timing out fail-closed.
pub const MAX_GET_QUOTE_IN_FLIGHT_POLLS: usize = 64;

/// Exact encoded byte length of [`AttestationReq`] (`216` bytes).
pub const ATTESTATION_REQ_LEN: usize = size_of::<AttestationReq>();
/// Exact encoded byte length of [`AttestationRespHeader`] (`80` bytes).
pub const ATTESTATION_RESP_HEADER_LEN: usize = size_of::<AttestationRespHeader>();

/// Chunk size used when copying quote bytes from `L0_SWIOTLB` into Partition 0 memory.
const QUOTE_COPY_CHUNK_LEN: usize = 256;

const _: () = {
    assert!(ATTESTATION_REQ_LEN == 216);
    assert!(align_of::<AttestationReq>() == 4);
    assert!(offset_of!(AttestationReq, protocol_tag) == 0);
    assert!(offset_of!(AttestationReq, hpke_pubkey_len) == 4);
    assert!(offset_of!(AttestationReq, signing_pubkey_len) == 8);
    assert!(offset_of!(AttestationReq, reserved0) == 12);
    assert!(offset_of!(AttestationReq, hpke_pubkey) == 16);
    assert!(offset_of!(AttestationReq, signing_pubkey) == 81);
    assert!(offset_of!(AttestationReq, reserved1) == 146);
    assert!(offset_of!(AttestationReq, nonce) == 152);
    assert!(offset_of!(AttestationReq, tls_exporter) == 184);

    assert!(ATTESTATION_RESP_HEADER_LEN == 80);
    assert!(align_of::<AttestationRespHeader>() == 4);
    assert!(offset_of!(AttestationRespHeader, tee_kind) == 0);
    assert!(offset_of!(AttestationRespHeader, protocol_tag) == 4);
    assert!(offset_of!(AttestationRespHeader, evidence_len) == 8);
    assert!(offset_of!(AttestationRespHeader, reserved) == 12);
    assert!(offset_of!(AttestationRespHeader, report_data) == 16);

    assert!(TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE <= TDREPORT_SIZE);
    assert!(GET_QUOTE_HEADER_LEN + TDREPORT_SIZE <= MIN_GET_QUOTE_BUF_LEN);
    assert!(MIN_GET_QUOTE_BUF_LEN <= MAX_GET_QUOTE_BUF_LEN);
};

/// Scrubs `buf` using volatile writes and a `SeqCst` compiler fence so sensitive
/// transient attestation buffers are not dead-store-eliminated.
#[inline]
pub fn scrub_zeroize(buf: &mut [u8]) {
    scrub_slice_volatile(buf);
}

/// Fixed-size stack buffer that scrubs itself via [`scrub_zeroize`] on drop.
struct ZeroizingBuf<const N: usize>([u8; N]);

impl<const N: usize> ZeroizingBuf<N> {
    #[inline]
    const fn zeroed() -> Self {
        Self([0u8; N])
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingBuf<N> {
    fn drop(&mut self) {
        scrub_zeroize(&mut self.0);
    }
}

/// Constant-time equality comparison for 64-byte digests (`REPORT_DATA`).
#[must_use]
pub fn ct_eq_report_data(a: &[u8; REPORT_DATA_SIZE], b: &[u8; REPORT_DATA_SIZE]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < REPORT_DATA_SIZE {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-safe FIPS 180-4 SHA-512
// ---------------------------------------------------------------------------

const SHA512_BLOCK_LEN: usize = 128;

const SHA512_INIT: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

fn sha512_compress(state: &mut [u64; 8], block: &[u8; SHA512_BLOCK_LEN]) {
    let mut w = [0u64; 80];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let base = i * 8;
        *slot = u64::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
            block[base + 4],
            block[base + 5],
            block[base + 6],
            block[base + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

struct Sha512 {
    state: [u64; 8],
    block: [u8; SHA512_BLOCK_LEN],
    block_len: usize,
    total_len: u128,
}

impl Sha512 {
    const fn new() -> Self {
        Self {
            state: SHA512_INIT,
            block: [0u8; SHA512_BLOCK_LEN],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.block_len > 0 {
            let need = SHA512_BLOCK_LEN - self.block_len;
            let take = data.len().min(need);
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == SHA512_BLOCK_LEN {
                sha512_compress(&mut self.state, &self.block);
                self.block_len = 0;
            }
        }
        while data.len() >= SHA512_BLOCK_LEN {
            let mut full = [0u8; SHA512_BLOCK_LEN];
            full.copy_from_slice(&data[..SHA512_BLOCK_LEN]);
            sha512_compress(&mut self.state, &full);
            data = &data[SHA512_BLOCK_LEN..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; REPORT_DATA_SIZE] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > SHA512_BLOCK_LEN - 16 {
            self.block[self.block_len..SHA512_BLOCK_LEN].fill(0);
            sha512_compress(&mut self.state, &self.block);
            self.block = [0u8; SHA512_BLOCK_LEN];
            self.block_len = 0;
        }
        self.block[self.block_len..SHA512_BLOCK_LEN - 16].fill(0);
        self.block[SHA512_BLOCK_LEN - 16..].copy_from_slice(&bit_len.to_be_bytes());
        sha512_compress(&mut self.state, &self.block);

        let mut out = [0u8; REPORT_DATA_SIZE];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        scrub_zeroize(&mut self.block);
    }
}

/// Computes the FIPS 180-4 SHA-512 digest of `data`.
#[must_use]
pub fn sha512_digest(data: &[u8]) -> [u8; REPORT_DATA_SIZE] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Typed errors returned by `HV23` TDX attestation and `GetQuote` relay operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdxReportError {
    /// Non-Partition-0 caller attempted `TDG.MR.REPORT` or `GetQuote` (`HvStatus::Eperm`).
    NotPartition0 { caller_partition_id: u16 },
    /// `StaticPartitionMap` does not contain a `PartitionKind::Partition0` entry at ID `0`.
    MissingPartition0,
    /// Underlying [`StaticPartitionMap`] validation failed.
    InvalidPartitionMap(PartitionMapError),
    /// `L0_SWIOTLB` overlaps a private region in `StaticPartitionMap`.
    SwiotlbOverlap,
    /// Invalid TDX shared-GPA bit (`!= 1 << 47 && != 1 << 51`).
    InvalidSharedGpaBit(u64),
    /// `AttestationReq` failed ABI validation or decoding.
    InvalidAttestationReq(HvStatus),
    /// Invalid key length passed to [`compute_report_data`].
    InvalidPublicKeyLength,
    /// `TDG.MR.REPORT` buffer GPA is misaligned, overflows, shared, or outside `hv_reserved`.
    InvalidPrivateBuffer { gpa: u64, len: usize, align: u64 },
    /// `TDREPORT_STRUCT` and `REPORTDATA` private GPAs overlap each other.
    OverlappingPrivateBuffers,
    /// `GetQuote` bounce buffer offset/length is misaligned, out of bounds, or escapes `L0_SWIOTLB`.
    InvalidSwiotlbBuffer { offset: usize, len: usize },
    /// Partition 0 request or response buffer GPA is invalid, misaligned, read-only, or out of `R_0`.
    InvalidP0Buffer { gpa: u64, len: usize },
    /// Partition 0 request and response ranges overlap each other.
    OverlappingP0Buffers,
    /// `TDG.MR.REPORT` exceeded [`MAX_MR_REPORT_BUSY_RETRIES`] on `TDX_OPERAND_BUSY`.
    MrReportBusyLimitExceeded,
    /// Returned `TDREPORT_STRUCT.REPORTDATA` did not match the requested digest.
    ReportDataMismatch,
    /// `TDG.VP.VMCALL<GetQuote>` returned a non-zero status in `R10`.
    GetQuoteVmcallFailed { status: u64 },
    /// `TDG.VP.VMCALL<GetQuote>` exceeded [`MAX_GET_QUOTE_RETRIES`] on `TDVMCALL_STATUS_RETRY`.
    GetQuoteRetryLimitExceeded,
    /// Host/QE kept `GetQuote` in `GET_QUOTE_IN_FLIGHT` beyond [`MAX_GET_QUOTE_IN_FLIGHT_POLLS`].
    GetQuoteTimeout,
    /// A previous `GetQuote` request still owns the quarantined `L0_SWIOTLB` bounce buffer (`HvStatus::Ebusy`).
    QuoteSlotInFlight,
    /// Host/QE returned a documented `GET_QUOTE_*` error status in the shared header.
    GetQuoteHostError { status: u64 },
    /// L0 wrote an unexpected/tampered `version` field in the `GetQuote` header.
    InvalidQuoteHeaderVersion { version: u64 },
    /// L0 wrote an unknown/spoofed `status` field in the `GetQuote` header.
    InvalidQuoteStatus { status: u64 },
    /// L0 reported `GET_QUOTE_SUCCESS` with `out_len == 0`.
    EmptyQuote,
    /// L0 reported `out_len` exceeding the shared bounce buffer payload capacity.
    InvalidQuoteLength { out_len: u32, max_len: usize },
    /// Caller's output buffer is smaller than the validated quote (plus header when applicable).
    QuoteBufferTooSmall { required: usize, available: usize },
    /// Failed to scrub a private `TDG.MR.REPORT` staging GPA buffer.
    PrivateScrubFailed(HvStatus),
    /// Failed to scrub the `L0_SWIOTLB` `GetQuote` bounce buffer.
    BounceScrubFailed(HvStatus),
    /// Underlying `TDCALL` / `TDG.VP.VMCALL` error.
    Tdx(TdxError),
    /// Underlying memory-copy error (`P0MemIo`, `PrivateTdcallMem`, or `BounceMem`).
    Io(HvStatus),
}

impl fmt::Display for TdxReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for TdxReportError {}

impl From<PartitionMapError> for TdxReportError {
    fn from(err: PartitionMapError) -> Self {
        Self::InvalidPartitionMap(err)
    }
}

impl From<TdxError> for TdxReportError {
    fn from(err: TdxError) -> Self {
        Self::Tdx(err)
    }
}

impl From<TdxReportError> for HvStatus {
    fn from(err: TdxReportError) -> Self {
        match err {
            TdxReportError::NotPartition0 { .. } => Self::Eperm,
            TdxReportError::MrReportBusyLimitExceeded
            | TdxReportError::GetQuoteRetryLimitExceeded
            | TdxReportError::GetQuoteTimeout
            | TdxReportError::QuoteSlotInFlight => Self::Ebusy,
            TdxReportError::ReportDataMismatch
            | TdxReportError::GetQuoteVmcallFailed { .. }
            | TdxReportError::GetQuoteHostError { .. }
            | TdxReportError::InvalidQuoteHeaderVersion { .. }
            | TdxReportError::InvalidQuoteStatus { .. }
            | TdxReportError::EmptyQuote
            | TdxReportError::InvalidQuoteLength { .. }
            | TdxReportError::PrivateScrubFailed(_)
            | TdxReportError::BounceScrubFailed(_) => Self::Eio,
            TdxReportError::Tdx(inner) => inner.into(),
            TdxReportError::Io(status) => status,
            TdxReportError::MissingPartition0
            | TdxReportError::InvalidPartitionMap(_)
            | TdxReportError::SwiotlbOverlap
            | TdxReportError::InvalidSharedGpaBit(_)
            | TdxReportError::InvalidAttestationReq(_)
            | TdxReportError::InvalidPublicKeyLength
            | TdxReportError::InvalidPrivateBuffer { .. }
            | TdxReportError::OverlappingPrivateBuffers
            | TdxReportError::InvalidSwiotlbBuffer { .. }
            | TdxReportError::InvalidP0Buffer { .. }
            | TdxReportError::OverlappingP0Buffers
            | TdxReportError::QuoteBufferTooSmall { .. } => Self::Einval,
        }
    }
}

// ---------------------------------------------------------------------------
// Caller gate & memory seams
// ---------------------------------------------------------------------------

/// Enforces strictly Partition 0 caller authorization before any request
/// decoding, `TDCALL`, or `L0_SWIOTLB` access.
pub fn check_partition0_only(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
) -> Result<(), TdxReportError> {
    if caller_partition_id != PARTITION0_ID {
        return Err(TdxReportError::NotPartition0 {
            caller_partition_id,
        });
    }
    let slice = map
        .partition(PARTITION0_ID)
        .filter(|p| p.kind == PartitionKind::Partition0)
        .ok_or(TdxReportError::MissingPartition0)?;
    if slice.hpa.is_empty() {
        return Err(TdxReportError::MissingPartition0);
    }
    Ok(())
}

/// Memory access seam for private hypervisor-owned GPAs used by `TDG.MR.REPORT`.
///
/// Implementations must address private (unshared) memory confined to
/// `StaticPartitionMap::hv_reserved` and scrub using volatile writes in
/// [`Self::zero_private_bytes`].
pub trait PrivateTdcallMem {
    /// Writes `src` into private GPA `gpa`.
    fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus>;
    /// Reads `dst.len()` bytes from private GPA `gpa` into `dst`.
    fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus>;
    /// Volatile-zeroizes `len` bytes at private GPA `gpa`.
    fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus>;
}

// ---------------------------------------------------------------------------
// REPORT_DATA construction & Attestation ABI wire coding
// ---------------------------------------------------------------------------

/// Computes the exact §8.1 `REPORT_DATA` digest matching
/// `crates/partition0-io/src/identity.rs`:
///
/// `SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`
pub fn compute_report_data(
    tag: AttestationProtocolTag,
    hpke_pk: &[u8],
    sign_pk: &[u8],
    nonce: &[u8; 32],
    tls_exporter: &[u8; 32],
) -> Result<[u8; REPORT_DATA_SIZE], TdxReportError> {
    if hpke_pk.is_empty()
        || hpke_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
        || sign_pk.is_empty()
        || sign_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
    {
        return Err(TdxReportError::InvalidPublicKeyLength);
    }
    let hpke_len =
        u32::try_from(hpke_pk.len()).map_err(|_| TdxReportError::InvalidPublicKeyLength)?;
    let sign_len =
        u32::try_from(sign_pk.len()).map_err(|_| TdxReportError::InvalidPublicKeyLength)?;

    let mut hasher = Sha512::new();
    hasher.update(tag.domain_tag());
    hasher.update(&hpke_len.to_le_bytes());
    hasher.update(hpke_pk);
    hasher.update(&sign_len.to_le_bytes());
    hasher.update(sign_pk);
    hasher.update(nonce);
    hasher.update(tls_exporter);
    Ok(hasher.finalize())
}

/// Validates an [`AttestationReq`] and computes its §8.1 domain-tagged `REPORT_DATA`.
pub fn report_data_for_req(req: &AttestationReq) -> Result<[u8; REPORT_DATA_SIZE], TdxReportError> {
    req.validate()
        .map_err(TdxReportError::InvalidAttestationReq)?;
    let tag = req
        .protocol()
        .map_err(|_| TdxReportError::InvalidAttestationReq(HvStatus::Einval))?;
    let hpke_len = req.hpke_pubkey_len as usize;
    let sign_len = req.signing_pubkey_len as usize;
    compute_report_data(
        tag,
        &req.hpke_pubkey[..hpke_len],
        &req.signing_pubkey[..sign_len],
        &req.nonce,
        &req.tls_exporter,
    )
}

/// Decodes and validates an [`AttestationReq`] from its 216-byte little-endian wire encoding.
pub fn decode_attestation_req_le(
    raw: &[u8; ATTESTATION_REQ_LEN],
) -> Result<AttestationReq, TdxReportError> {
    let mut hpke_pubkey = [0u8; ATTESTATION_MAX_PUBKEY_LEN];
    let mut signing_pubkey = [0u8; ATTESTATION_MAX_PUBKEY_LEN];
    let mut reserved1 = [0u8; 6];
    let mut nonce = [0u8; 32];
    let mut tls_exporter = [0u8; 32];

    hpke_pubkey.copy_from_slice(&raw[16..81]);
    signing_pubkey.copy_from_slice(&raw[81..146]);
    reserved1.copy_from_slice(&raw[146..152]);
    nonce.copy_from_slice(&raw[152..184]);
    tls_exporter.copy_from_slice(&raw[184..216]);

    let req = AttestationReq {
        protocol_tag: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        hpke_pubkey_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        signing_pubkey_len: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        reserved0: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        hpke_pubkey,
        signing_pubkey,
        reserved1,
        nonce,
        tls_exporter,
    };
    req.validate()
        .map_err(TdxReportError::InvalidAttestationReq)?;
    Ok(req)
}

/// Encodes an [`AttestationRespHeader`] into its 80-byte little-endian wire representation.
#[must_use]
pub fn encode_attestation_resp_header_le(
    hdr: &AttestationRespHeader,
) -> [u8; ATTESTATION_RESP_HEADER_LEN] {
    let mut out = [0u8; ATTESTATION_RESP_HEADER_LEN];
    out[0..4].copy_from_slice(&hdr.tee_kind.to_le_bytes());
    out[4..8].copy_from_slice(&hdr.protocol_tag.to_le_bytes());
    out[8..12].copy_from_slice(&hdr.evidence_len.to_le_bytes());
    out[12..16].copy_from_slice(&hdr.reserved.to_le_bytes());
    out[16..80].copy_from_slice(&hdr.report_data);
    out
}

// ---------------------------------------------------------------------------
// GetQuote shared header (GHCI v1.5 Table 3-10)
// ---------------------------------------------------------------------------

/// Decoded GHCI v1.5 `GetQuote` shared-buffer header (`24` bytes, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetQuoteHeader {
    /// Header format version (must be [`GET_QUOTE_HEADER_VERSION`] = `1`).
    pub version: u64,
    /// `GET_QUOTE_*` status code.
    pub status: u64,
    /// Input payload byte length (`TDREPORT_SIZE` = `1024`).
    pub in_len: u32,
    /// Output Quote byte length written by the host/QE on `GET_QUOTE_SUCCESS`.
    pub out_len: u32,
}

impl GetQuoteHeader {
    /// Encodes this header into its 24-byte little-endian wire representation.
    #[must_use]
    pub const fn encode_le(self) -> [u8; GET_QUOTE_HEADER_LEN] {
        let v = self.version.to_le_bytes();
        let s = self.status.to_le_bytes();
        let i = self.in_len.to_le_bytes();
        let o = self.out_len.to_le_bytes();
        [
            v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7], i[0], i[1], i[2], i[3], o[0], o[1], o[2], o[3],
        ]
    }

    /// Decodes a [`GetQuoteHeader`] from its 24-byte little-endian wire representation.
    #[must_use]
    pub const fn decode_le(bytes: &[u8; GET_QUOTE_HEADER_LEN]) -> Self {
        Self {
            version: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            status: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            in_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            out_len: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        }
    }
}

// ---------------------------------------------------------------------------
// Confinement validators
// ---------------------------------------------------------------------------

/// Validates that `[gpa, gpa + len)` is aligned to `align`, has
/// `shared_gpa_bit == 0`, is strictly disjoint from `map.swiotlb`, and lies
/// strictly inside private `map.hv_reserved`.
pub fn validate_private_tdcall_buffer(
    map: &StaticPartitionMap,
    shared_bit: u64,
    gpa: u64,
    len: usize,
    align: u64,
) -> Result<HpaRange, TdxReportError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxReportError::InvalidSharedGpaBit(shared_bit));
    }
    if len == 0 || !align.is_power_of_two() || !gpa.is_multiple_of(align) {
        return Err(TdxReportError::InvalidPrivateBuffer { gpa, len, align });
    }
    if has_shared_gpa_bit(gpa, shared_bit) {
        return Err(TdxReportError::InvalidPrivateBuffer { gpa, len, align });
    }
    let len_u64 =
        u64::try_from(len).map_err(|_| TdxReportError::InvalidPrivateBuffer { gpa, len, align })?;
    let end = gpa
        .checked_add(len_u64)
        .ok_or(TdxReportError::InvalidPrivateBuffer { gpa, len, align })?;
    if end > shared_bit {
        return Err(TdxReportError::InvalidPrivateBuffer { gpa, len, align });
    }
    let range = HpaRange::new(gpa, len_u64);
    if map.swiotlb.overlaps(&range) || !map.hv_reserved.contains_range(&range) {
        return Err(TdxReportError::InvalidPrivateBuffer { gpa, len, align });
    }
    Ok(range)
}

/// Validates and computes the shared GPA for a `GetQuote` bounce buffer
/// strictly confined inside `StaticPartitionMap::swiotlb`.
pub fn validate_swiotlb_quote_buffer(
    map: &StaticPartitionMap,
    shared_bit: u64,
    swiotlb_offset: usize,
    buf_len: usize,
) -> Result<u64, TdxReportError> {
    if !is_valid_shared_gpa_bit(shared_bit) {
        return Err(TdxReportError::InvalidSharedGpaBit(shared_bit));
    }
    let page = PAGE_SIZE as usize;
    if !(MIN_GET_QUOTE_BUF_LEN..=MAX_GET_QUOTE_BUF_LEN).contains(&buf_len)
        || !buf_len.is_multiple_of(page)
        || buf_len < GET_QUOTE_HEADER_LEN + TDREPORT_SIZE
        || !swiotlb_offset.is_multiple_of(page)
    {
        return Err(TdxReportError::InvalidSwiotlbBuffer {
            offset: swiotlb_offset,
            len: buf_len,
        });
    }
    let off_u64 =
        u64::try_from(swiotlb_offset).map_err(|_| TdxReportError::InvalidSwiotlbBuffer {
            offset: swiotlb_offset,
            len: buf_len,
        })?;
    let len_u64 = u64::try_from(buf_len).map_err(|_| TdxReportError::InvalidSwiotlbBuffer {
        offset: swiotlb_offset,
        len: buf_len,
    })?;
    let gpa_priv =
        map.swiotlb
            .base
            .checked_add(off_u64)
            .ok_or(TdxReportError::InvalidSwiotlbBuffer {
                offset: swiotlb_offset,
                len: buf_len,
            })?;
    if has_shared_gpa_bit(gpa_priv, shared_bit) {
        return Err(TdxReportError::InvalidSwiotlbBuffer {
            offset: swiotlb_offset,
            len: buf_len,
        });
    }
    let end_priv = gpa_priv
        .checked_add(len_u64)
        .ok_or(TdxReportError::InvalidSwiotlbBuffer {
            offset: swiotlb_offset,
            len: buf_len,
        })?;
    if end_priv > shared_bit || !is_hpa_range_in_swiotlb(map.swiotlb, gpa_priv, len_u64) {
        return Err(TdxReportError::InvalidSwiotlbBuffer {
            offset: swiotlb_offset,
            len: buf_len,
        });
    }
    Ok(gpa_priv | shared_bit)
}

fn validate_p0_range(
    map: &StaticPartitionMap,
    gpa: u64,
    byte_len: usize,
    align: usize,
    min_gpa: u64,
) -> Result<(u64, u64), TdxReportError> {
    let p0 = map.p0_slice().ok_or(TdxReportError::MissingPartition0)?;
    if gpa < min_gpa {
        return Err(TdxReportError::InvalidP0Buffer { gpa, len: byte_len });
    }
    if align > 1 && !(gpa as usize).is_multiple_of(align) {
        return Err(TdxReportError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let len_u64 = u64::try_from(byte_len)
        .map_err(|_| TdxReportError::InvalidP0Buffer { gpa, len: byte_len })?;
    let end = gpa
        .checked_add(len_u64)
        .ok_or(TdxReportError::InvalidP0Buffer { gpa, len: byte_len })?;
    if end > p0.hpa.len {
        return Err(TdxReportError::InvalidP0Buffer { gpa, len: byte_len });
    }
    Ok((gpa, end))
}

// ---------------------------------------------------------------------------
// TDG.MR.REPORT (leaf 4)
// ---------------------------------------------------------------------------

/// Executes `TDG.MR.REPORT` (leaf `4`) strictly for Partition 0.
///
/// Validates caller identity, `StaticPartitionMap` disjointness, private-memory
/// confinement (`hv_reserved`, never `L0_SWIOTLB` or shared GPA), and required
/// alignments (`TDREPORT_STRUCT` 1024-byte aligned, `REPORTDATA` 64-byte
/// aligned). Retries `TDX_OPERAND_BUSY` up to [`MAX_MR_REPORT_BUSY_RETRIES`],
/// verifies the echoed `REPORTDATA` at offset `[128..192]` in constant time,
/// copies the 1024-byte report into `out_tdreport`, and scrubs both private
/// staging GPAs on every exit path.
#[allow(clippy::too_many_arguments)]
pub fn tdg_mr_report<B, P>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    shared_bit: u64,
    tdreport_gpa: u64,
    report_data_gpa: u64,
    report_data: &[u8; REPORT_DATA_SIZE],
    backend: &mut B,
    priv_mem: &mut P,
    out_tdreport: &mut [u8; TDREPORT_SIZE],
) -> Result<(), TdxReportError>
where
    B: TdcallBackend,
    P: PrivateTdcallMem + ?Sized,
{
    // 1. Strict Partition 0 authorization before touching anything.
    check_partition0_only(map, caller_partition_id)?;
    map.validate()?;
    if verify_swiotlb_disjoint(map).is_err() {
        return Err(TdxReportError::SwiotlbOverlap);
    }

    // 2. Validate private buffer alignment, non-shared GPA, disjointness, and non-overlap.
    let tdreport_range = validate_private_tdcall_buffer(
        map,
        shared_bit,
        tdreport_gpa,
        TDREPORT_SIZE,
        TDREPORT_ALIGN,
    )?;
    let rdata_range = validate_private_tdcall_buffer(
        map,
        shared_bit,
        report_data_gpa,
        REPORT_DATA_SIZE,
        REPORT_DATA_ALIGN,
    )?;
    if tdreport_range.overlaps(&rdata_range) {
        return Err(TdxReportError::OverlappingPrivateBuffers);
    }

    // 3. Stage REPORTDATA and clear TDREPORT output in private memory.
    let result = (|| -> Result<(), TdxReportError> {
        priv_mem
            .zero_private_bytes(tdreport_gpa, TDREPORT_SIZE)
            .map_err(TdxReportError::PrivateScrubFailed)?;
        priv_mem
            .write_private_bytes(report_data_gpa, report_data)
            .map_err(TdxReportError::Io)?;

        // 4. Invoke TDG.MR.REPORT with bounded TDX_OPERAND_BUSY retries.
        let mut ok = false;
        for attempt in 0..=MAX_MR_REPORT_BUSY_RETRIES {
            let mut args = TdcallArgs::zeroed();
            args.rcx = tdreport_gpa;
            args.rdx = report_data_gpa;
            args.r8 = TDREPORT_SUBTYPE_STANDARD;
            let status = backend.tdcall(TDG_MR_REPORT, &mut args);
            if status == TDX_SUCCESS {
                ok = true;
                break;
            }
            if tdx_status_code(status) == TDX_OPERAND_BUSY && attempt < MAX_MR_REPORT_BUSY_RETRIES {
                continue;
            }
            if tdx_status_code(status) == TDX_OPERAND_BUSY {
                return Err(TdxReportError::MrReportBusyLimitExceeded);
            }
            return Err(TdxReportError::Tdx(TdxError::TdcallFailed {
                leaf: TDG_MR_REPORT,
                status,
            }));
        }
        if !ok {
            return Err(TdxReportError::MrReportBusyLimitExceeded);
        }

        // 5. Copy out into a zeroizing stack buffer and verify echoed REPORTDATA.
        let mut report_buf = ZeroizingBuf::<TDREPORT_SIZE>::zeroed();
        priv_mem
            .read_private_bytes(tdreport_gpa, report_buf.as_mut_slice())
            .map_err(TdxReportError::Io)?;
        let mut echoed = ZeroizingBuf::<REPORT_DATA_SIZE>::zeroed();
        echoed.as_mut_slice().copy_from_slice(
            &report_buf.as_slice()
                [TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE],
        );
        let mut echoed_arr = [0u8; REPORT_DATA_SIZE];
        echoed_arr.copy_from_slice(echoed.as_slice());
        let matches = ct_eq_report_data(&echoed_arr, report_data);
        scrub_zeroize(&mut echoed_arr);
        if !matches {
            return Err(TdxReportError::ReportDataMismatch);
        }

        out_tdreport.copy_from_slice(report_buf.as_slice());
        Ok(())
    })();

    // 6. Unconditionally scrub both private staging buffers on exit.
    let scrub_rdata = priv_mem
        .zero_private_bytes(report_data_gpa, REPORT_DATA_SIZE)
        .map_err(TdxReportError::PrivateScrubFailed);
    let scrub_report = priv_mem
        .zero_private_bytes(tdreport_gpa, TDREPORT_SIZE)
        .map_err(TdxReportError::PrivateScrubFailed);

    if let Err(err) = result {
        scrub_zeroize(out_tdreport);
        return Err(err);
    }
    scrub_rdata?;
    scrub_report?;
    Ok(())
}

// ---------------------------------------------------------------------------
// GetQuote relay (TDG.VP.VMCALL 0x10002)
// ---------------------------------------------------------------------------

/// Tracks ownership of the `L0_SWIOTLB` `GetQuote` bounce buffer across calls.
///
/// Mirrors `HV18`'s `BounceArena` quarantine discipline: when a `GetQuote` poll
/// times out (or encounters a corrupted header or read failure) while the host
/// VMM/QE may still own the shared GPA buffer, the slot stays
/// [`QuoteBounceState::InFlight`] **without** calling `zero_swiotlb`, blocking
/// reuse with [`TdxReportError::QuoteSlotInFlight`] (`HvStatus::Ebusy`) until a
/// later probe observes `hdr.status != GET_QUOTE_IN_FLIGHT` and scrubs cleanly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuoteBounceState {
    /// Buffer is scrubbed and available for a new `GetQuote` request.
    #[default]
    Idle,
    /// Host VMM/QE still owns `[swiotlb_offset, swiotlb_offset + swiotlb_buf_len)`.
    InFlight {
        swiotlb_offset: usize,
        swiotlb_buf_len: usize,
    },
}

impl QuoteBounceState {
    /// Returns `true` iff the `L0_SWIOTLB` bounce buffer is currently quarantined.
    #[must_use]
    pub const fn is_in_flight(&self) -> bool {
        matches!(self, Self::InFlight { .. })
    }

    /// Attempts to reclaim a quarantined `L0_SWIOTLB` bounce buffer.
    ///
    /// - If [`Self::Idle`], returns `Ok(())`.
    /// - If [`Self::InFlight`], reads the 24-byte header once into stack memory:
    ///   - If `hdr.status == GET_QUOTE_IN_FLIGHT`, leaves the slot quarantined
    ///     without calling `zero_swiotlb` and returns
    ///     [`TdxReportError::QuoteSlotInFlight`] (`HvStatus::Ebusy`).
    ///   - If `hdr.status != GET_QUOTE_IN_FLIGHT`, scrubs the entire buffer via
    ///     `zero_swiotlb` and transitions back to [`Self::Idle`] only if
    ///     scrubbing succeeds (otherwise remains quarantined with
    ///     [`TdxReportError::BounceScrubFailed`]).
    pub fn try_reclaim_in_flight<M: BounceMem + ?Sized>(
        &mut self,
        bounce_mem: &mut M,
    ) -> Result<(), TdxReportError> {
        let (swiotlb_offset, swiotlb_buf_len) = match *self {
            Self::Idle => return Ok(()),
            Self::InFlight {
                swiotlb_offset,
                swiotlb_buf_len,
            } => (swiotlb_offset, swiotlb_buf_len),
        };
        let mut hdr_bytes = [0u8; GET_QUOTE_HEADER_LEN];
        bounce_mem
            .read_swiotlb(swiotlb_offset, &mut hdr_bytes)
            .map_err(TdxReportError::Io)?;
        let hdr = GetQuoteHeader::decode_le(&hdr_bytes);
        if hdr.status == GET_QUOTE_IN_FLIGHT {
            return Err(TdxReportError::QuoteSlotInFlight);
        }
        bounce_mem
            .zero_swiotlb(swiotlb_offset, swiotlb_buf_len)
            .map_err(TdxReportError::BounceScrubFailed)?;
        *self = Self::Idle;
        Ok(())
    }
}

/// Validates a decoded [`GetQuoteHeader`] returned from untrusted `L0_SWIOTLB`.
fn validate_quote_header_common(hdr: &GetQuoteHeader) -> Result<(), TdxReportError> {
    if hdr.version != GET_QUOTE_HEADER_VERSION {
        return Err(TdxReportError::InvalidQuoteHeaderVersion {
            version: hdr.version,
        });
    }
    Ok(())
}

/// Streams a `GetQuote` response from a validated `L0_SWIOTLB` bounce buffer
/// through `sink`, strictly for Partition 0.
///
/// Guarantees:
/// - Rejects non-Partition-0 callers before touching `bounce_state`, `L0_SWIOTLB`, or `TDCALL`.
/// - Reclaims any prior [`QuoteBounceState::InFlight`] quarantine first, returning
///   [`TdxReportError::QuoteSlotInFlight`] (`Ebusy`) without calling `zero_swiotlb`
///   if the host still holds the buffer.
/// - Re-zeros and re-stages canonical `req_hdr` and `tdreport` on **every**
///   `TDVMCALL_STATUS_RETRY` iteration so a hostile L0 cannot tamper inputs across retries.
/// - On `GET_QUOTE_IN_FLIGHT` timeout (or header-read I/O error or corrupted header
///   still carrying `GET_QUOTE_IN_FLIGHT`), keeps the slot quarantined in
///   [`QuoteBounceState::InFlight`] **without** calling `zero_swiotlb`.
/// - On completion (`Ok`), runs `bounce_mem.zero_swiotlb` **before** returning
///   `Ok(quote_len)`, keeping the slot quarantined if scrubbing fails so callers
///   never commit an `AttestationRespHeader` on scrub failure.
#[allow(clippy::too_many_arguments)]
pub fn tdx_get_quote_with_sink<B, M, W, S>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    shared_bit: u64,
    swiotlb_offset: usize,
    swiotlb_buf_len: usize,
    max_out_quote_len: usize,
    tdreport: &[u8; TDREPORT_SIZE],
    bounce_state: &mut QuoteBounceState,
    backend: &mut B,
    bounce_mem: &mut M,
    mut wait_poll: W,
    mut sink: S,
) -> Result<usize, TdxReportError>
where
    B: TdcallBackend,
    M: BounceMem + ?Sized,
    W: FnMut(usize),
    S: FnMut(usize, &[u8]) -> Result<(), TdxReportError>,
{
    // 1. Strict Partition 0 authorization before touching L0_SWIOTLB or issuing TDCALL.
    check_partition0_only(map, caller_partition_id)?;
    map.validate()?;
    if verify_swiotlb_disjoint(map).is_err() {
        return Err(TdxReportError::SwiotlbOverlap);
    }

    // 2. Validate strict L0_SWIOTLB confinement and compute shared GPA.
    let shared_gpa =
        validate_swiotlb_quote_buffer(map, shared_bit, swiotlb_offset, swiotlb_buf_len)?;
    let max_payload = swiotlb_buf_len - GET_QUOTE_HEADER_LEN;

    // 3. Reclaim any prior quarantined in-flight slot before touching the buffer.
    bounce_state.try_reclaim_in_flight(bounce_mem)?;

    // 4. Invoke TDG.VP.VMCALL<GetQuote>, re-zeroing and re-staging canonical inputs
    //    on every TDVMCALL_STATUS_RETRY attempt.
    let expose_mask = TDVMCALL_REG_R10 | TDVMCALL_REG_R11 | TDVMCALL_REG_R12 | TDVMCALL_REG_R13;
    let req_hdr = GetQuoteHeader {
        version: GET_QUOTE_HEADER_VERSION,
        status: GET_QUOTE_IN_FLIGHT,
        in_len: TDREPORT_SIZE as u32,
        out_len: 0,
    };
    let mut still_in_flight = false;
    let mut vmcall_issued = false;

    let result = (|| -> Result<usize, TdxReportError> {
        let mut vmcall_ok = false;
        for attempt in 0..=MAX_GET_QUOTE_RETRIES {
            bounce_mem
                .zero_swiotlb(swiotlb_offset, swiotlb_buf_len)
                .map_err(TdxReportError::BounceScrubFailed)?;
            bounce_mem
                .write_swiotlb(swiotlb_offset, &req_hdr.encode_le())
                .map_err(TdxReportError::Io)?;
            bounce_mem
                .write_swiotlb(swiotlb_offset + GET_QUOTE_HEADER_LEN, tdreport)
                .map_err(TdxReportError::Io)?;

            let mut args = TdcallArgs::zeroed();
            args.r11 = TDVMCALL_GET_QUOTE;
            args.r12 = shared_gpa;
            args.r13 = swiotlb_buf_len as u64;
            vmcall_issued = true;
            td_vmcall(backend, expose_mask, &mut args)?;
            match args.r10 {
                TDVMCALL_STATUS_SUCCESS => {
                    vmcall_ok = true;
                    break;
                }
                TDVMCALL_STATUS_RETRY if attempt < MAX_GET_QUOTE_RETRIES => {
                    continue;
                }
                TDVMCALL_STATUS_RETRY => {
                    return Err(TdxReportError::GetQuoteRetryLimitExceeded);
                }
                status => {
                    return Err(TdxReportError::GetQuoteVmcallFailed { status });
                }
            }
        }
        if !vmcall_ok {
            return Err(TdxReportError::GetQuoteRetryLimitExceeded);
        }

        // 5. Poll shared header once per iteration (single-pass copy into stack).
        let mut hdr_bytes = [0u8; GET_QUOTE_HEADER_LEN];
        let mut ready_hdr: Option<GetQuoteHeader> = None;
        for poll_idx in 0..=MAX_GET_QUOTE_IN_FLIGHT_POLLS {
            if let Err(err) = bounce_mem.read_swiotlb(swiotlb_offset, &mut hdr_bytes) {
                // Unknown host ownership state after TDVMCALL_STATUS_SUCCESS: quarantine.
                still_in_flight = true;
                return Err(TdxReportError::Io(err));
            }
            let hdr = GetQuoteHeader::decode_le(&hdr_bytes);
            if let Err(err) = validate_quote_header_common(&hdr) {
                if hdr.status == GET_QUOTE_IN_FLIGHT {
                    still_in_flight = true;
                }
                return Err(err);
            }
            match hdr.status {
                GET_QUOTE_SUCCESS => {
                    ready_hdr = Some(hdr);
                    break;
                }
                GET_QUOTE_IN_FLIGHT => {
                    if poll_idx == MAX_GET_QUOTE_IN_FLIGHT_POLLS {
                        still_in_flight = true;
                        return Err(TdxReportError::GetQuoteTimeout);
                    }
                    wait_poll(poll_idx);
                }
                GET_QUOTE_ERROR | GET_QUOTE_SERVICE_UNAVAILABLE | GET_QUOTE_INVALID_PARAM => {
                    return Err(TdxReportError::GetQuoteHostError { status: hdr.status });
                }
                status => {
                    return Err(TdxReportError::InvalidQuoteStatus { status });
                }
            }
        }
        let hdr = match ready_hdr {
            Some(h) => h,
            None => {
                still_in_flight = true;
                return Err(TdxReportError::GetQuoteTimeout);
            }
        };

        // 6. Validate returned quote length against bounce buffer and caller output capacity.
        if hdr.out_len == 0 {
            return Err(TdxReportError::EmptyQuote);
        }
        let quote_len = hdr.out_len as usize;
        if quote_len > max_payload {
            return Err(TdxReportError::InvalidQuoteLength {
                out_len: hdr.out_len,
                max_len: max_payload,
            });
        }
        if quote_len > max_out_quote_len {
            return Err(TdxReportError::QuoteBufferTooSmall {
                required: quote_len,
                available: max_out_quote_len,
            });
        }

        // 7. Stream quote payload into sink via a zeroizing scratch buffer.
        let mut chunk = ZeroizingBuf::<QUOTE_COPY_CHUNK_LEN>::zeroed();
        let mut copied = 0usize;
        while copied < quote_len {
            let take = (quote_len - copied).min(QUOTE_COPY_CHUNK_LEN);
            bounce_mem
                .read_swiotlb(
                    swiotlb_offset + GET_QUOTE_HEADER_LEN + copied,
                    &mut chunk.as_mut_slice()[..take],
                )
                .map_err(TdxReportError::Io)?;
            sink(copied, &chunk.as_slice()[..take])?;
            copied += take;
        }
        Ok(quote_len)
    })();

    // 8. Quarantine on unresolved IN_FLIGHT ownership; otherwise scrub L0_SWIOTLB
    //    **before** returning Ok so callers never commit a header on scrub failure.
    if still_in_flight {
        *bounce_state = QuoteBounceState::InFlight {
            swiotlb_offset,
            swiotlb_buf_len,
        };
        return result;
    }

    let scrub_res = bounce_mem
        .zero_swiotlb(swiotlb_offset, swiotlb_buf_len)
        .map_err(TdxReportError::BounceScrubFailed);
    match scrub_res {
        Ok(()) => {
            *bounce_state = QuoteBounceState::Idle;
            result
        }
        Err(scrub_err) => {
            if vmcall_issued {
                *bounce_state = QuoteBounceState::InFlight {
                    swiotlb_offset,
                    swiotlb_buf_len,
                };
            }
            match result {
                Ok(_) => Err(scrub_err),
                Err(err) => Err(err),
            }
        }
    }
}

/// Relays a 1024-byte `TDREPORT_STRUCT` to the host Quoting Enclave via
/// `TDG.VP.VMCALL<GetQuote>` (`0x10002`) strictly for Partition 0.
///
/// Thin wrapper around [`tdx_get_quote_with_sink`] copying the validated quote
/// into `out_quote` and scrubbing `out_quote` if `L0_SWIOTLB` scrubbing fails.
#[allow(clippy::too_many_arguments)]
pub fn tdx_get_quote<B, M, W>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    shared_bit: u64,
    swiotlb_offset: usize,
    swiotlb_buf_len: usize,
    tdreport: &[u8; TDREPORT_SIZE],
    bounce_state: &mut QuoteBounceState,
    backend: &mut B,
    bounce_mem: &mut M,
    wait_poll: W,
    out_quote: &mut [u8],
) -> Result<usize, TdxReportError>
where
    B: TdcallBackend,
    M: BounceMem + ?Sized,
    W: FnMut(usize),
{
    let max_out = out_quote.len();
    let res = tdx_get_quote_with_sink(
        map,
        caller_partition_id,
        shared_bit,
        swiotlb_offset,
        swiotlb_buf_len,
        max_out,
        tdreport,
        bounce_state,
        backend,
        bounce_mem,
        wait_poll,
        |offset, bytes| {
            out_quote[offset..offset + bytes.len()].copy_from_slice(bytes);
            Ok(())
        },
    );
    if matches!(res, Err(TdxReportError::BounceScrubFailed(_))) {
        scrub_zeroize(out_quote);
    }
    res
}

// ---------------------------------------------------------------------------
// End-to-end Partition 0 GetAttestationReport handler & P0ExtensionHandler
// ---------------------------------------------------------------------------

/// Configuration for serving `P0Call::GetAttestationReport` (`0x0100`) on TDX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdxReportConfig {
    /// GPAW-derived TDX shared-GPA selector bit (`1 << 47` or `1 << 51`).
    pub shared_gpa_bit: u64,
    /// Private, 1024-byte-aligned GPA inside `hv_reserved` for `TDREPORT_STRUCT`.
    pub tdreport_gpa: u64,
    /// Private, 64-byte-aligned GPA inside `hv_reserved` for `REPORTDATA`.
    pub report_data_gpa: u64,
    /// 4 KiB-aligned offset inside `StaticPartitionMap::swiotlb` for `GetQuote`.
    pub swiotlb_offset: usize,
    /// 4 KiB-aligned byte length of the `GetQuote` `L0_SWIOTLB` bounce buffer.
    pub swiotlb_buf_len: usize,
    /// Minimum writable GPA in Partition 0 (`p0_rodata_end`).
    pub p0_rodata_end: u64,
}

/// Handles `P0Call::GetAttestationReport` (`0x0100`) end-to-end using
/// `TDG.MR.REPORT` + `GetQuote` strictly for Partition 0.
///
/// Validates `L0_SWIOTLB` confinement and reclaims any prior quarantined
/// [`QuoteBounceState::InFlight`] slot **before** invoking `TDG.MR.REPORT`, and
/// commits the 80-byte [`AttestationRespHeader`] to `p0_mem` only **after**
/// [`tdx_get_quote_with_sink`] succeeds and finishes scrubbing `L0_SWIOTLB`.
///
/// Returns total bytes written into `resp_gpa`:
/// `ATTESTATION_RESP_HEADER_LEN + quote_len`.
#[allow(clippy::too_many_arguments)]
pub fn handle_tdx_get_attestation_report<P, T, M, B, W>(
    map: &StaticPartitionMap,
    cfg: &TdxReportConfig,
    caller_partition_id: u16,
    req_gpa: u64,
    resp_gpa: u64,
    resp_cap: u32,
    bounce_state: &mut QuoteBounceState,
    p0_mem: &mut P,
    backend: &mut T,
    priv_mem: &mut M,
    bounce_mem: &mut B,
    wait_poll: W,
) -> Result<usize, TdxReportError>
where
    P: P0MemIo + ?Sized,
    T: TdcallBackend,
    M: PrivateTdcallMem + ?Sized,
    B: BounceMem + ?Sized,
    W: FnMut(usize),
{
    // 1. Strict Partition 0 only check before any decode/read/TDCALL/SWIOTLB access.
    check_partition0_only(map, caller_partition_id)?;
    map.validate()?;
    if verify_swiotlb_disjoint(map).is_err() {
        return Err(TdxReportError::SwiotlbOverlap);
    }

    // 2. Validate Partition 0 request and response GPA bounds & non-overlap.
    let resp_cap_usize = resp_cap as usize;
    if resp_cap_usize < ATTESTATION_RESP_HEADER_LEN {
        return Err(TdxReportError::QuoteBufferTooSmall {
            required: ATTESTATION_RESP_HEADER_LEN,
            available: resp_cap_usize,
        });
    }
    let (req_start, req_end) = validate_p0_range(
        map,
        req_gpa,
        ATTESTATION_REQ_LEN,
        align_of::<AttestationReq>(),
        0,
    )?;
    let (resp_start, resp_end) = validate_p0_range(
        map,
        resp_gpa,
        resp_cap_usize,
        align_of::<AttestationRespHeader>(),
        cfg.p0_rodata_end,
    )?;
    if req_start < resp_end && resp_start < req_end {
        return Err(TdxReportError::OverlappingP0Buffers);
    }

    // 3. Validate L0_SWIOTLB confinement and reclaim/check quarantine *before*
    //    spending a TDG.MR.REPORT call.
    let _shared_gpa = validate_swiotlb_quote_buffer(
        map,
        cfg.shared_gpa_bit,
        cfg.swiotlb_offset,
        cfg.swiotlb_buf_len,
    )?;
    bounce_state.try_reclaim_in_flight(bounce_mem)?;

    // 4. Single-pass copy of AttestationReq into a zeroizing stack buffer.
    let mut raw_req = ZeroizingBuf::<ATTESTATION_REQ_LEN>::zeroed();
    p0_mem
        .read_p0_bytes(req_gpa, raw_req.as_mut_slice())
        .map_err(TdxReportError::Io)?;
    let mut raw_arr = [0u8; ATTESTATION_REQ_LEN];
    raw_arr.copy_from_slice(raw_req.as_slice());
    let req_res = decode_attestation_req_le(&raw_arr);
    scrub_zeroize(&mut raw_arr);
    let req = req_res?;

    // 5. Compute domain-tagged REPORT_DATA (§8.1) in a zeroizing buffer.
    let mut report_data = ZeroizingBuf::<REPORT_DATA_SIZE>::zeroed();
    let computed = report_data_for_req(&req)?;
    report_data.as_mut_slice().copy_from_slice(&computed);
    let mut report_data_arr = computed;

    // 6. Generate local TDREPORT via TDG.MR.REPORT.
    let mut tdreport_arr = [0u8; TDREPORT_SIZE];
    let mr_res = tdg_mr_report(
        map,
        caller_partition_id,
        cfg.shared_gpa_bit,
        cfg.tdreport_gpa,
        cfg.report_data_gpa,
        &report_data_arr,
        backend,
        priv_mem,
        &mut tdreport_arr,
    );
    scrub_zeroize(&mut report_data_arr);
    if let Err(err) = mr_res {
        scrub_zeroize(&mut tdreport_arr);
        return Err(err);
    }

    // 7. Stream quote payload into resp_gpa + header_len and scrub L0_SWIOTLB
    //    before committing the response header.
    let max_resp_quote = resp_cap_usize - ATTESTATION_RESP_HEADER_LEN;
    let quote_res = tdx_get_quote_with_sink(
        map,
        caller_partition_id,
        cfg.shared_gpa_bit,
        cfg.swiotlb_offset,
        cfg.swiotlb_buf_len,
        max_resp_quote,
        &tdreport_arr,
        bounce_state,
        backend,
        bounce_mem,
        wait_poll,
        |offset, bytes| {
            let dst_gpa = resp_gpa
                .checked_add((ATTESTATION_RESP_HEADER_LEN + offset) as u64)
                .ok_or(TdxReportError::InvalidP0Buffer {
                    gpa: resp_gpa,
                    len: resp_cap_usize,
                })?;
            p0_mem
                .write_p0_bytes(dst_gpa, bytes)
                .map_err(TdxReportError::Io)
        },
    );
    scrub_zeroize(&mut tdreport_arr);
    let quote_len = quote_res?;

    // 8. Commit AttestationRespHeader only after L0_SWIOTLB scrubbing succeeded.
    let mut report_data_copy = [0u8; REPORT_DATA_SIZE];
    report_data_copy.copy_from_slice(report_data.as_slice());
    let resp_hdr = AttestationRespHeader {
        tee_kind: TeeKind::Tdx.as_u32(),
        protocol_tag: req.protocol_tag,
        evidence_len: quote_len as u32,
        reserved: 0,
        report_data: report_data_copy,
    };
    scrub_zeroize(&mut report_data_copy);
    let wire_hdr = encode_attestation_resp_header_le(&resp_hdr);
    p0_mem
        .write_p0_bytes(resp_gpa, &wire_hdr)
        .map_err(TdxReportError::Io)?;

    Ok(ATTESTATION_RESP_HEADER_LEN + quote_len)
}

/// [`P0ExtensionHandler`] adapter wiring `P0Call::GetAttestationReport` (`0x0100`)
/// into `p0_gate::dispatch_p0_call` while delegating all other calls to `inner`.
pub struct TdxReportExtHandler<'a, P, T, M, B, W, E = NoP0Extension>
where
    P: P0MemIo + ?Sized,
    T: TdcallBackend,
    M: PrivateTdcallMem + ?Sized,
    B: BounceMem + ?Sized,
    W: FnMut(usize),
    E: P0ExtensionHandler + ?Sized,
{
    map: &'a StaticPartitionMap,
    cfg: TdxReportConfig,
    bounce_state: &'a mut QuoteBounceState,
    p0_mem: &'a mut P,
    backend: &'a mut T,
    priv_mem: &'a mut M,
    bounce_mem: &'a mut B,
    wait_poll: W,
    inner: &'a mut E,
}

impl<'a, P, T, M, B, W, E> TdxReportExtHandler<'a, P, T, M, B, W, E>
where
    P: P0MemIo + ?Sized,
    T: TdcallBackend,
    M: PrivateTdcallMem + ?Sized,
    B: BounceMem + ?Sized,
    W: FnMut(usize),
    E: P0ExtensionHandler + ?Sized,
{
    /// Constructs an extension handler serving `P0Call::GetAttestationReport`
    /// for Partition 0 and delegating all other calls to `inner`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        map: &'a StaticPartitionMap,
        cfg: TdxReportConfig,
        bounce_state: &'a mut QuoteBounceState,
        p0_mem: &'a mut P,
        backend: &'a mut T,
        priv_mem: &'a mut M,
        bounce_mem: &'a mut B,
        wait_poll: W,
        inner: &'a mut E,
    ) -> Self {
        Self {
            map,
            cfg,
            bounce_state,
            p0_mem,
            backend,
            priv_mem,
            bounce_mem,
            wait_poll,
            inner,
        }
    }
}

impl<P, T, M, B, W, E> P0ExtensionHandler for TdxReportExtHandler<'_, P, T, M, B, W, E>
where
    P: P0MemIo + ?Sized,
    T: TdcallBackend,
    M: PrivateTdcallMem + ?Sized,
    B: BounceMem + ?Sized,
    W: FnMut(usize),
    E: P0ExtensionHandler + ?Sized,
{
    fn handle_extension(&mut self, worker_id: u16, call: P0Call) -> Option<HypercallResult> {
        match call {
            P0Call::GetAttestationReport {
                req_gpa,
                resp_gpa,
                resp_cap,
            } => match handle_tdx_get_attestation_report(
                self.map,
                &self.cfg,
                PARTITION0_ID, // caller_partition_id already verified == 0 by dispatch_p0_call
                req_gpa,
                resp_gpa,
                resp_cap,
                self.bounce_state,
                self.p0_mem,
                self.backend,
                self.priv_mem,
                self.bounce_mem,
                &mut self.wait_poll,
            ) {
                Ok(total) => Some(HypercallResult::with_outputs(
                    HvStatus::Ok,
                    total as u64,
                    0,
                    0,
                )),
                Err(err) => Some(HypercallResult::status(err.into())),
            },
            other => self.inner.handle_extension(worker_id, other),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::p0_gate::{
        dispatch_p0_call, ActiveUserTracker, EventIpiSender, P0GateError, SnapAckQueueTable,
    };
    use crate::partition_map::{PartitionSlice, PtFramePool, MAX_P0_WORKERS, MAX_PARTITIONS};
    use crate::syscall::HypercallRegs;
    use crate::tdx::{TDX_GPAW_48, TDX_OPERAND_INVALID};

    const HV_BASE: u64 = 0x0020_0000;
    const HV_LEN: u64 = 8 * 1024 * 1024;
    const SWIOTLB_BASE: u64 = 0x00A0_0000;
    const SWIOTLB_LEN: u64 = 64 * 1024 * 1024;
    const PT_POOL_BASE: u64 = 0x04A0_0000;
    const PT_POOL_LEN: u64 = 6 * 1024 * 1024;
    const P0_BASE: u64 = 0x0500_0000;
    const P0_LEN: u64 = 16 * 1024 * 1024;
    const AGENT1_BASE: u64 = 0x0600_0000;
    const AGENT1_LEN: u64 = 64 * 1024 * 1024;
    const SHARED_BIT_48: u64 = 1u64 << (TDX_GPAW_48 - 1);
    const TDREPORT_GPA: u64 = HV_BASE + 0x1000;
    const REPORT_DATA_GPA: u64 = HV_BASE + 0x2000;
    const QUOTE_SWIOTLB_OFF: usize = 0x2000;
    const QUOTE_SWIOTLB_LEN: usize = 8192;

    fn test_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(P0_BASE, P0_LEN),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(AGENT1_BASE, AGENT1_LEN),
            dma_offset: crate::partition_map::AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: crate::partition_map::AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        StaticPartitionMap {
            hv_reserved: HpaRange::new(HV_BASE, HV_LEN),
            swiotlb: HpaRange::new(SWIOTLB_BASE, SWIOTLB_LEN),
            pt_pool: PtFramePool::new(HpaRange::new(PT_POOL_BASE, PT_POOL_LEN)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        }
    }

    fn test_cfg() -> TdxReportConfig {
        TdxReportConfig {
            shared_gpa_bit: SHARED_BIT_48,
            tdreport_gpa: TDREPORT_GPA,
            report_data_gpa: REPORT_DATA_GPA,
            swiotlb_offset: QUOTE_SWIOTLB_OFF,
            swiotlb_buf_len: QUOTE_SWIOTLB_LEN,
            p0_rodata_end: 0x1000,
        }
    }

    fn sample_req(tag: AttestationProtocolTag) -> AttestationReq {
        let mut req = AttestationReq {
            protocol_tag: tag.as_u32(),
            hpke_pubkey_len: 32,
            signing_pubkey_len: 32,
            nonce: [0x11; 32],
            tls_exporter: [0x22; 32],
            ..AttestationReq::default()
        };
        req.hpke_pubkey[..32].fill(0xAA);
        req.signing_pubkey[..32].fill(0xBB);
        req
    }

    fn encode_attestation_req_le(req: &AttestationReq) -> [u8; ATTESTATION_REQ_LEN] {
        let mut raw = [0u8; ATTESTATION_REQ_LEN];
        raw[0..4].copy_from_slice(&req.protocol_tag.to_le_bytes());
        raw[4..8].copy_from_slice(&req.hpke_pubkey_len.to_le_bytes());
        raw[8..12].copy_from_slice(&req.signing_pubkey_len.to_le_bytes());
        raw[12..16].copy_from_slice(&req.reserved0.to_le_bytes());
        raw[16..81].copy_from_slice(&req.hpke_pubkey);
        raw[81..146].copy_from_slice(&req.signing_pubkey);
        raw[146..152].copy_from_slice(&req.reserved1);
        raw[152..184].copy_from_slice(&req.nonce);
        raw[184..216].copy_from_slice(&req.tls_exporter);
        raw
    }

    struct MockPrivateMem {
        mem: BTreeMap<u64, u8>,
        scrub_calls: Vec<(u64, usize)>,
        fail_zero: bool,
    }

    impl MockPrivateMem {
        fn new() -> Self {
            Self {
                mem: BTreeMap::new(),
                scrub_calls: Vec::new(),
                fail_zero: false,
            }
        }
    }

    impl PrivateTdcallMem for MockPrivateMem {
        fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            for (i, &b) in src.iter().enumerate() {
                self.mem.insert(gpa + i as u64, b);
            }
            Ok(())
        }

        fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            for (i, slot) in dst.iter_mut().enumerate() {
                *slot = *self.mem.get(&(gpa + i as u64)).unwrap_or(&0);
            }
            Ok(())
        }

        fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
            self.scrub_calls.push((gpa, len));
            if self.fail_zero {
                return Err(HvStatus::Eio);
            }
            for i in 0..len {
                self.mem.insert(gpa + i as u64, 0);
            }
            Ok(())
        }
    }

    struct MockBounceMem {
        data: Vec<u8>,
        zero_calls: Vec<(usize, usize)>,
        read_hdr_count: usize,
        in_flight_polls_before_ready: usize,
        host_hdr_override: Option<GetQuoteHeader>,
        host_quote_payload: Vec<u8>,
        fail_zero: bool,
        saw_nonzero_before_vmcall: bool,
    }

    impl MockBounceMem {
        fn new(len: usize) -> Self {
            Self {
                data: vec![0xCC; len],
                zero_calls: Vec::new(),
                read_hdr_count: 0,
                in_flight_polls_before_ready: 0,
                host_hdr_override: None,
                host_quote_payload: Vec::new(),
                fail_zero: false,
                saw_nonzero_before_vmcall: false,
            }
        }

        fn apply_host_quote_response(&mut self, offset: usize) {
            self.saw_nonzero_before_vmcall = self.data
                [offset + GET_QUOTE_HEADER_LEN..offset + GET_QUOTE_HEADER_LEN + TDREPORT_SIZE]
                .iter()
                .any(|&b| b != 0);
            if let Some(hdr) = self.host_hdr_override {
                self.data[offset..offset + GET_QUOTE_HEADER_LEN].copy_from_slice(&hdr.encode_le());
            } else {
                let hdr = GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: if self.in_flight_polls_before_ready > 0 {
                        GET_QUOTE_IN_FLIGHT
                    } else {
                        GET_QUOTE_SUCCESS
                    },
                    in_len: TDREPORT_SIZE as u32,
                    out_len: self.host_quote_payload.len() as u32,
                };
                self.data[offset..offset + GET_QUOTE_HEADER_LEN].copy_from_slice(&hdr.encode_le());
            }
            if !self.host_quote_payload.is_empty() {
                let dst = offset + GET_QUOTE_HEADER_LEN;
                let end = (dst + self.host_quote_payload.len()).min(self.data.len());
                let take = end - dst;
                self.data[dst..end].copy_from_slice(&self.host_quote_payload[..take]);
            }
        }
    }

    impl BounceMem for MockBounceMem {
        fn read_swiotlb(&self, swiotlb_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
            let end = swiotlb_offset
                .checked_add(dst.len())
                .ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            if dst.len() == GET_QUOTE_HEADER_LEN && self.in_flight_polls_before_ready > 0 {
                let mut hdr =
                    GetQuoteHeader::decode_le(self.data[swiotlb_offset..end].try_into().unwrap());
                if self.read_hdr_count >= self.in_flight_polls_before_ready {
                    hdr.status = GET_QUOTE_SUCCESS;
                }
                dst.copy_from_slice(&hdr.encode_le());
                return Ok(());
            }
            dst.copy_from_slice(&self.data[swiotlb_offset..end]);
            Ok(())
        }

        fn write_swiotlb(&mut self, swiotlb_offset: usize, src: &[u8]) -> Result<(), HvStatus> {
            let end = swiotlb_offset
                .checked_add(src.len())
                .ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            self.data[swiotlb_offset..end].copy_from_slice(src);
            Ok(())
        }

        fn zero_swiotlb(&mut self, swiotlb_offset: usize, len: usize) -> Result<(), HvStatus> {
            self.zero_calls.push((swiotlb_offset, len));
            if self.fail_zero {
                return Err(HvStatus::Eio);
            }
            let end = swiotlb_offset.checked_add(len).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            self.data[swiotlb_offset..end].fill(0);
            Ok(())
        }
    }

    struct MockP0Mem {
        data: Vec<u8>,
    }

    impl MockP0Mem {
        fn new(len: usize) -> Self {
            Self {
                data: vec![0u8; len],
            }
        }
    }

    impl P0MemIo for MockP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let off = gpa as usize;
            let end = off.checked_add(dst.len()).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            dst.copy_from_slice(&self.data[off..end]);
            Ok(())
        }

        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            let off = gpa as usize;
            let end = off.checked_add(src.len()).ok_or(HvStatus::Einval)?;
            if end > self.data.len() {
                return Err(HvStatus::Einval);
            }
            self.data[off..end].copy_from_slice(src);
            Ok(())
        }
    }

    struct MockTdcall<F> {
        calls: Vec<(u64, TdcallArgs)>,
        handler: F,
    }

    impl<F: FnMut(u64, &mut TdcallArgs) -> u64> MockTdcall<F> {
        fn new(handler: F) -> Self {
            Self {
                calls: Vec::new(),
                handler,
            }
        }
    }

    impl<F: FnMut(u64, &mut TdcallArgs) -> u64> TdcallBackend for MockTdcall<F> {
        fn tdcall(&mut self, leaf: u64, args: &mut TdcallArgs) -> u64 {
            self.calls.push((leaf, *args));
            (self.handler)(leaf, args)
        }
    }

    struct NoopIpi;
    impl EventIpiSender for NoopIpi {
        fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
            Ok(())
        }
    }

    fn hex(bytes: &[u8]) -> std::string::String {
        use std::fmt::Write;
        let mut s = std::string::String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn sha512_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex(&sha512_digest(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512_digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&sha512_digest(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                  ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn report_data_matches_domain_tagged_formula() {
        let req_kms = sample_req(AttestationProtocolTag::P0KmsV1);
        let req_coord = sample_req(AttestationProtocolTag::P0CoordV1);
        let rd_kms = report_data_for_req(&req_kms).unwrap();
        let rd_coord = report_data_for_req(&req_coord).unwrap();
        assert_ne!(rd_kms, rd_coord);

        let mut expected_input = Vec::new();
        expected_input.extend_from_slice(b"skyuos/p0-kms/v1");
        expected_input.extend_from_slice(&32u32.to_le_bytes());
        expected_input.extend_from_slice(&req_kms.hpke_pubkey[..32]);
        expected_input.extend_from_slice(&32u32.to_le_bytes());
        expected_input.extend_from_slice(&req_kms.signing_pubkey[..32]);
        expected_input.extend_from_slice(&req_kms.nonce);
        expected_input.extend_from_slice(&req_kms.tls_exporter);
        assert_eq!(rd_kms, sha512_digest(&expected_input));
        assert!(ct_eq_report_data(&rd_kms, &rd_kms));
        assert!(!ct_eq_report_data(&rd_kms, &rd_coord));
    }

    #[test]
    fn agent_partition_rejected_before_any_tdcall_or_swiotlb_touch() {
        let map = test_map();
        let cfg = test_cfg();
        let rd = [0x5Au8; REPORT_DATA_SIZE];
        let mut tdreport = [0u8; TDREPORT_SIZE];
        let mut priv_mem = MockPrivateMem::new();
        let mut bounce = MockBounceMem::new(0x10_000);
        let mut p0_mem = MockP0Mem::new(0x10_000);
        let mut tdcall = MockTdcall::new(|_, _| panic!("must not issue tdcall for agent"));

        for agent_id in [1u16, 2, 64, u16::MAX] {
            let err = tdg_mr_report(
                &map,
                agent_id,
                SHARED_BIT_48,
                TDREPORT_GPA,
                REPORT_DATA_GPA,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport,
            )
            .unwrap_err();
            assert_eq!(
                err,
                TdxReportError::NotPartition0 {
                    caller_partition_id: agent_id
                }
            );
            assert_eq!(HvStatus::from(err), HvStatus::Eperm);

            let mut quote_out = [0u8; 256];
            let mut bounce_state = QuoteBounceState::Idle;
            let err = tdx_get_quote(
                &map,
                agent_id,
                SHARED_BIT_48,
                QUOTE_SWIOTLB_OFF,
                QUOTE_SWIOTLB_LEN,
                &tdreport,
                &mut bounce_state,
                &mut tdcall,
                &mut bounce,
                |_| {},
                &mut quote_out,
            )
            .unwrap_err();
            assert_eq!(
                err,
                TdxReportError::NotPartition0 {
                    caller_partition_id: agent_id
                }
            );

            let err = handle_tdx_get_attestation_report(
                &map,
                &cfg,
                agent_id,
                0,
                0x2000,
                4096,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            )
            .unwrap_err();
            assert_eq!(
                err,
                TdxReportError::NotPartition0 {
                    caller_partition_id: agent_id
                }
            );
        }

        assert!(tdcall.calls.is_empty());
        assert!(priv_mem.scrub_calls.is_empty());
        assert!(bounce.zero_calls.is_empty());
    }

    #[test]
    fn mr_report_rejects_misaligned_shared_swiotlb_and_overlapping_buffers() {
        let map = test_map();
        let rd = [0x33u8; REPORT_DATA_SIZE];
        let mut tdreport = [0u8; TDREPORT_SIZE];
        let mut priv_mem = MockPrivateMem::new();
        let mut tdcall = MockTdcall::new(|_, _| panic!("must not call tdcall"));

        // Misaligned TDREPORT (not 1024-byte aligned).
        assert!(matches!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                TDREPORT_GPA + 512,
                REPORT_DATA_GPA,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::InvalidPrivateBuffer { .. })
        ));
        // Misaligned REPORTDATA (not 64-byte aligned).
        assert!(matches!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                TDREPORT_GPA,
                REPORT_DATA_GPA + 32,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::InvalidPrivateBuffer { .. })
        ));
        // Shared GPA bit set.
        assert!(matches!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                TDREPORT_GPA | SHARED_BIT_48,
                REPORT_DATA_GPA,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::InvalidPrivateBuffer { .. })
        ));
        // Pointing into L0_SWIOTLB.
        assert!(matches!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                SWIOTLB_BASE,
                REPORT_DATA_GPA,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::InvalidPrivateBuffer { .. })
        ));
        // Overlapping TDREPORT and REPORTDATA.
        assert_eq!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                TDREPORT_GPA,
                TDREPORT_GPA + 128,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::OverlappingPrivateBuffers)
        );
        // Pointing into agent slice.
        assert!(matches!(
            tdg_mr_report(
                &map,
                0,
                SHARED_BIT_48,
                AGENT1_BASE,
                REPORT_DATA_GPA,
                &rd,
                &mut tdcall,
                &mut priv_mem,
                &mut tdreport
            ),
            Err(TdxReportError::InvalidPrivateBuffer { .. })
        ));
        assert!(tdcall.calls.is_empty());
    }

    #[test]
    fn mr_report_success_busy_retry_error_and_mismatch_scrub() {
        let map = test_map();
        let rd = [0x44u8; REPORT_DATA_SIZE];
        let mut tdreport = [0u8; TDREPORT_SIZE];
        let mut priv_mem = MockPrivateMem::new();
        let mut attempts = 0usize;

        let mut tdcall = MockTdcall::new(|leaf, args| {
            assert_eq!(leaf, TDG_MR_REPORT);
            assert_eq!(args.rcx, TDREPORT_GPA);
            assert_eq!(args.rdx, REPORT_DATA_GPA);
            assert_eq!(args.r8, TDREPORT_SUBTYPE_STANDARD);
            attempts += 1;
            if attempts == 1 {
                return TDX_OPERAND_BUSY;
            }
            TDX_SUCCESS
        });

        // Pre-seed the expected TDREPORT that the firmware would write.
        let mut fake_report = [0x99u8; TDREPORT_SIZE];
        fake_report[TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE]
            .copy_from_slice(&rd);
        struct SeededPrivMem {
            inner: MockPrivateMem,
            report: [u8; TDREPORT_SIZE],
            corrupt_report_data: bool,
        }
        impl PrivateTdcallMem for SeededPrivMem {
            fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                self.inner.write_private_bytes(gpa, src)
            }
            fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                if gpa == TDREPORT_GPA && dst.len() == TDREPORT_SIZE {
                    dst.copy_from_slice(&self.report);
                    if self.corrupt_report_data {
                        dst[TDREPORT_REPORT_DATA_OFFSET] ^= 0xFF;
                    }
                    return Ok(());
                }
                self.inner.read_private_bytes(gpa, dst)
            }
            fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
                self.inner.zero_private_bytes(gpa, len)
            }
        }

        let mut seeded = SeededPrivMem {
            inner: MockPrivateMem::new(),
            report: fake_report,
            corrupt_report_data: false,
        };
        tdg_mr_report(
            &map,
            0,
            SHARED_BIT_48,
            TDREPORT_GPA,
            REPORT_DATA_GPA,
            &rd,
            &mut tdcall,
            &mut seeded,
            &mut tdreport,
        )
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(tdreport, fake_report);
        // Both private staging buffers were scrubbed on exit.
        assert!(seeded
            .inner
            .scrub_calls
            .contains(&(REPORT_DATA_GPA, REPORT_DATA_SIZE)));
        assert!(seeded
            .inner
            .scrub_calls
            .contains(&(TDREPORT_GPA, TDREPORT_SIZE)));

        // Corrupt echoed REPORTDATA -> ReportDataMismatch & output scrubbed.
        seeded.corrupt_report_data = true;
        let mut tdcall_ok = MockTdcall::new(|_, _| TDX_SUCCESS);
        let err = tdg_mr_report(
            &map,
            0,
            SHARED_BIT_48,
            TDREPORT_GPA,
            REPORT_DATA_GPA,
            &rd,
            &mut tdcall_ok,
            &mut seeded,
            &mut tdreport,
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::ReportDataMismatch);
        assert!(tdreport.iter().all(|&b| b == 0));

        // Hard TDCALL failure -> TdcallFailed & private buffers scrubbed.
        let mut tdcall_err = MockTdcall::new(|_, _| TDX_OPERAND_INVALID);
        priv_mem.scrub_calls.clear();
        let err = tdg_mr_report(
            &map,
            0,
            SHARED_BIT_48,
            TDREPORT_GPA,
            REPORT_DATA_GPA,
            &rd,
            &mut tdcall_err,
            &mut priv_mem,
            &mut tdreport,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            TdxReportError::Tdx(TdxError::TdcallFailed { .. })
        ));
        assert!(priv_mem
            .scrub_calls
            .contains(&(REPORT_DATA_GPA, REPORT_DATA_SIZE)));
    }

    #[test]
    fn get_quote_confinement_rejects_unaligned_and_oob_swiotlb() {
        let map = test_map();
        // Unaligned offset.
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, 0x100, 4096),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Unaligned length.
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, 0, 4097),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Too small (< 4096).
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, 0, 2048),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Too large (> MAX_GET_QUOTE_BUF_LEN).
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, 0, MAX_GET_QUOTE_BUF_LEN + 4096),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Escapes L0_SWIOTLB end.
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, SWIOTLB_LEN as usize - 4096, 8192),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Overflowing offset.
        assert!(matches!(
            validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, usize::MAX - 0xFFF, 4096),
            Err(TdxReportError::InvalidSwiotlbBuffer { .. })
        ));
        // Valid shared GPA sets shared bit accurately.
        let shared = validate_swiotlb_quote_buffer(&map, SHARED_BIT_48, 0x2000, 8192).unwrap();
        assert_eq!(shared, (SWIOTLB_BASE + 0x2000) | SHARED_BIT_48);
    }

    #[test]
    fn get_quote_handles_success_in_flight_and_hostile_l0_with_scrub() {
        let map = test_map();
        let tdreport = [0xABu8; TDREPORT_SIZE];
        let fake_quote = vec![0x77u8; 512];

        // 1. Success after 2 GET_QUOTE_IN_FLIGHT polls.
        let mut polls = 0usize;
        let mut out_quote = [0u8; 1024];
        let bounce_cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        {
            let mut b = bounce_cell.borrow_mut();
            b.host_quote_payload = fake_quote.clone();
            b.in_flight_polls_before_ready = 2;
        }
        struct CellBounce<'a>(&'a core::cell::RefCell<MockBounceMem>);
        impl BounceMem for CellBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }
        let mut cell_bounce = CellBounce(&bounce_cell);
        let mut tdcall = MockTdcall::new(|leaf, args| {
            assert_eq!(leaf, 0);
            assert_eq!(args.r11, TDVMCALL_GET_QUOTE);
            assert_eq!(
                args.r12,
                (SWIOTLB_BASE + QUOTE_SWIOTLB_OFF as u64) | SHARED_BIT_48
            );
            assert_eq!(args.r13, QUOTE_SWIOTLB_LEN as u64);
            bounce_cell
                .borrow_mut()
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });
        let mut bounce_state = QuoteBounceState::Idle;
        let qlen = tdx_get_quote(
            &map,
            0,
            SHARED_BIT_48,
            QUOTE_SWIOTLB_OFF,
            QUOTE_SWIOTLB_LEN,
            &tdreport,
            &mut bounce_state,
            &mut tdcall,
            &mut cell_bounce,
            |_| {
                polls += 1;
                bounce_cell.borrow_mut().read_hdr_count += 1;
            },
            &mut out_quote,
        )
        .unwrap();
        assert_eq!(qlen, fake_quote.len());
        assert_eq!(&out_quote[..qlen], fake_quote.as_slice());
        assert_eq!(polls, 2);
        assert!(bounce_cell.borrow().saw_nonzero_before_vmcall);
        assert_eq!(bounce_state, QuoteBounceState::Idle);
        // Bounce buffer scrubbed both before and after.
        assert!(bounce_cell.borrow().zero_calls.len() >= 2);
        assert!(bounce_cell.borrow().data
            [QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
            .iter()
            .all(|&b| b == 0));

        // 2. Hostile L0 oversized out_len / tampered header / error / timeout.
        type QuoteCase = (GetQuoteHeader, bool, fn(&TdxReportError) -> bool);
        let cases: Vec<QuoteCase> = vec![
            (
                GetQuoteHeader {
                    version: 99,
                    status: GET_QUOTE_SUCCESS,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 16,
                },
                false,
                |e| matches!(e, TdxReportError::InvalidQuoteHeaderVersion { version: 99 }),
            ),
            (
                GetQuoteHeader {
                    version: 99,
                    status: GET_QUOTE_IN_FLIGHT,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 0,
                },
                true,
                |e| matches!(e, TdxReportError::InvalidQuoteHeaderVersion { version: 99 }),
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: 0xDEAD_BEEF,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 16,
                },
                false,
                |e| {
                    matches!(
                        e,
                        TdxReportError::InvalidQuoteStatus {
                            status: 0xDEAD_BEEF
                        }
                    )
                },
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: GET_QUOTE_ERROR,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 0,
                },
                false,
                |e| {
                    matches!(
                        e,
                        TdxReportError::GetQuoteHostError {
                            status: GET_QUOTE_ERROR
                        }
                    )
                },
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: GET_QUOTE_SUCCESS,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 0,
                },
                false,
                |e| matches!(e, TdxReportError::EmptyQuote),
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: GET_QUOTE_SUCCESS,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: u32::MAX,
                },
                false,
                |e| {
                    matches!(
                        e,
                        TdxReportError::InvalidQuoteLength {
                            out_len: u32::MAX,
                            ..
                        }
                    )
                },
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: GET_QUOTE_SUCCESS,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 2048,
                },
                false,
                |e| {
                    matches!(
                        e,
                        TdxReportError::QuoteBufferTooSmall {
                            required: 2048,
                            available: 1024
                        }
                    )
                },
            ),
            (
                GetQuoteHeader {
                    version: GET_QUOTE_HEADER_VERSION,
                    status: GET_QUOTE_IN_FLIGHT,
                    in_len: TDREPORT_SIZE as u32,
                    out_len: 0,
                },
                true,
                |e| matches!(e, TdxReportError::GetQuoteTimeout),
            ),
        ];

        for (hdr, expect_quarantine, check) in cases {
            let cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
            cell.borrow_mut().host_hdr_override = Some(hdr);
            let mut cb = CellBounce(&cell);
            let mut state = QuoteBounceState::Idle;
            let mut td = MockTdcall::new(|_, args| {
                cell.borrow_mut()
                    .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
                args.r10 = TDVMCALL_STATUS_SUCCESS;
                TDX_SUCCESS
            });
            let err = tdx_get_quote(
                &map,
                0,
                SHARED_BIT_48,
                QUOTE_SWIOTLB_OFF,
                QUOTE_SWIOTLB_LEN,
                &tdreport,
                &mut state,
                &mut td,
                &mut cb,
                |_| {},
                &mut out_quote,
            )
            .unwrap_err();
            assert!(check(&err), "unexpected error {err:?} for header {hdr:?}");
            if expect_quarantine {
                assert_eq!(
                    state,
                    QuoteBounceState::InFlight {
                        swiotlb_offset: QUOTE_SWIOTLB_OFF,
                        swiotlb_buf_len: QUOTE_SWIOTLB_LEN,
                    }
                );
                // Must NOT have overwritten GET_QUOTE_IN_FLIGHT status to zero.
                assert_eq!(cell.borrow().zero_calls.len(), 1);
                let raw_hdr = &cell.borrow().data
                    [QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN];
                let observed = GetQuoteHeader::decode_le(raw_hdr.try_into().unwrap());
                assert_eq!(observed.status, GET_QUOTE_IN_FLIGHT);
            } else {
                assert_eq!(state, QuoteBounceState::Idle);
                assert!(cell.borrow().data
                    [QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
                    .iter()
                    .all(|&b| b == 0));
            }
        }

        // 3. Scrub failure fails closed.
        let mut fail_scrub = MockBounceMem::new(0x10_000);
        fail_scrub.fail_zero = true;
        let mut fail_state = QuoteBounceState::Idle;
        let mut td_never =
            MockTdcall::new(|_, _| panic!("must not call tdcall if pre-scrub fails"));
        let err = tdx_get_quote(
            &map,
            0,
            SHARED_BIT_48,
            QUOTE_SWIOTLB_OFF,
            QUOTE_SWIOTLB_LEN,
            &tdreport,
            &mut fail_state,
            &mut td_never,
            &mut fail_scrub,
            |_| {},
            &mut out_quote,
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::BounceScrubFailed(HvStatus::Eio));
    }

    #[test]
    fn p0_extension_handler_dispatches_get_attestation_report_and_blocks_agents() {
        let map = test_map();
        let cfg = test_cfg();
        let req = sample_req(AttestationProtocolTag::P0KmsV1);
        let expected_rd = report_data_for_req(&req).unwrap();
        let fake_quote = vec![0x5Eu8; 128];

        let mut p0_mem = MockP0Mem::new(0x10_000);
        p0_mem
            .write_p0_bytes(0, &encode_attestation_req_le(&req))
            .unwrap();

        let bounce_cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        bounce_cell.borrow_mut().host_quote_payload = fake_quote.clone();

        struct CellBounce<'a>(&'a core::cell::RefCell<MockBounceMem>);
        impl BounceMem for CellBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }

        let mut report_bytes = [0x12u8; TDREPORT_SIZE];
        report_bytes[TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE]
            .copy_from_slice(&expected_rd);

        struct FixedPrivMem {
            inner: MockPrivateMem,
            report: [u8; TDREPORT_SIZE],
        }
        impl PrivateTdcallMem for FixedPrivMem {
            fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                self.inner.write_private_bytes(gpa, src)
            }
            fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                if gpa == TDREPORT_GPA && dst.len() == TDREPORT_SIZE {
                    dst.copy_from_slice(&self.report);
                    return Ok(());
                }
                self.inner.read_private_bytes(gpa, dst)
            }
            fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
                self.inner.zero_private_bytes(gpa, len)
            }
        }

        let mut priv_mem = FixedPrivMem {
            inner: MockPrivateMem::new(),
            report: report_bytes,
        };
        let mut cb = CellBounce(&bounce_cell);
        let mut tdcall = MockTdcall::new(|leaf, args| {
            if leaf == TDG_MR_REPORT {
                return TDX_SUCCESS;
            }
            bounce_cell
                .borrow_mut()
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });
        let mut bounce_state = QuoteBounceState::Idle;
        let mut inner = NoP0Extension;
        let mut ext = TdxReportExtHandler::new(
            &map,
            cfg,
            &mut bounce_state,
            &mut p0_mem,
            &mut tdcall,
            &mut priv_mem,
            &mut cb,
            |_| {},
            &mut inner,
        );

        let active_users = ActiveUserTracker::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut dummy_p0_mem = MockP0Mem::new(0x1000);
        let mut ipi = NoopIpi;
        let regs = HypercallRegs {
            rax: P0Call::GetAttestationReport {
                req_gpa: 0,
                resp_gpa: 0x2000,
                resp_cap: 4096,
            }
            .to_raw_regs()[0],
            rdi: 0,
            rsi: 0x2000,
            rdx: 4096,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };
        let agent_shared: [&[&crate::events_timer::AtomicVcpuSharedState]; 2] = [&[], &[]];
        #[cfg(feature = "test-console")]
        struct DropConsole;
        #[cfg(feature = "test-console")]
        impl crate::p0_gate::ConsoleSink for DropConsole {
            fn write_console(
                &mut self,
                _agent_partition: u16,
                _bytes: &[u8],
            ) -> Result<(), HvStatus> {
                Ok(())
            }
        }
        #[cfg(feature = "test-console")]
        let mut drop_console = DropConsole;

        // Agent partition 1 is blocked uniformly with Eperm before reaching ext.
        let denied = dispatch_p0_call(
            &map,
            1,
            1,
            0,
            0x1000,
            &regs,
            &agent_shared,
            None,
            &active_users,
            &ack_queues,
            &mut dummy_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut drop_console,
        );
        assert_eq!(denied, HypercallResult::status(HvStatus::Eperm));

        // Partition 0 succeeds and receives header + quote bytes.
        let ok = dispatch_p0_call(
            &map,
            0,
            0,
            0,
            0x1000,
            &regs,
            &agent_shared,
            None,
            &active_users,
            &ack_queues,
            &mut dummy_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut drop_console,
        );
        assert_eq!(
            ok,
            HypercallResult::with_outputs(
                HvStatus::Ok,
                (ATTESTATION_RESP_HEADER_LEN + fake_quote.len()) as u64,
                0,
                0
            )
        );
        let mut resp_buf = [0u8; ATTESTATION_RESP_HEADER_LEN + 128];
        p0_mem.read_p0_bytes(0x2000, &mut resp_buf).unwrap();
        assert_eq!(
            u32::from_le_bytes(resp_buf[0..4].try_into().unwrap()),
            TeeKind::Tdx.as_u32()
        );
        assert_eq!(
            u32::from_le_bytes(resp_buf[4..8].try_into().unwrap()),
            AttestationProtocolTag::P0KmsV1.as_u32()
        );
        assert_eq!(
            u32::from_le_bytes(resp_buf[8..12].try_into().unwrap()),
            fake_quote.len() as u32
        );
        assert_eq!(&resp_buf[16..80], &expected_rd);
        assert_eq!(&resp_buf[80..], fake_quote.as_slice());
        assert!(bounce_cell.borrow().data
            [QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn vmcall_retry_exhaustion_and_mr_report_busy_exhaustion_scrub() {
        let map = test_map();
        let tdreport = [0xCDu8; TDREPORT_SIZE];
        let mut out_quote = [0u8; 512];

        // 1. GetQuote TDVMCALL_STATUS_RETRY succeeds on retry #2.
        let cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        cell.borrow_mut().host_quote_payload = vec![0x3Eu8; 64];
        struct CellBounce<'a>(&'a core::cell::RefCell<MockBounceMem>);
        impl BounceMem for CellBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }
        let mut cb = CellBounce(&cell);
        let mut tries = 0usize;
        let expected_mask =
            TDVMCALL_REG_R10 | TDVMCALL_REG_R11 | TDVMCALL_REG_R12 | TDVMCALL_REG_R13;
        let mut td = MockTdcall::new(|leaf, args| {
            assert_eq!(leaf, 0);
            assert_eq!(args.rcx, expected_mask);
            // Non-exposed registers must be zeroed by sanitize_vmcall_args.
            assert_eq!(args.r8, 0);
            assert_eq!(args.r9, 0);
            assert_eq!(args.r14, 0);
            assert_eq!(args.r15, 0);
            assert_eq!(args.rdx, 0);
            assert_eq!(args.rbx, 0);
            assert_eq!(args.rdi, 0);
            assert_eq!(args.rsi, 0);
            tries += 1;
            if tries <= 2 {
                args.r10 = TDVMCALL_STATUS_RETRY;
                return TDX_SUCCESS;
            }
            cell.borrow_mut()
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });
        let mut state1 = QuoteBounceState::Idle;
        let n = tdx_get_quote(
            &map,
            0,
            SHARED_BIT_48,
            QUOTE_SWIOTLB_OFF,
            QUOTE_SWIOTLB_LEN,
            &tdreport,
            &mut state1,
            &mut td,
            &mut cb,
            |_| {},
            &mut out_quote,
        )
        .unwrap();
        assert_eq!(n, 64);
        assert_eq!(tries, 3);
        assert_eq!(state1, QuoteBounceState::Idle);

        // 2. GetQuote TDVMCALL_STATUS_RETRY exhausted -> GetQuoteRetryLimitExceeded + scrub.
        let cell2 = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        let mut cb2 = CellBounce(&cell2);
        let mut state2 = QuoteBounceState::Idle;
        let mut td_retry_forever = MockTdcall::new(|_, args| {
            args.r10 = TDVMCALL_STATUS_RETRY;
            TDX_SUCCESS
        });
        let err = tdx_get_quote(
            &map,
            0,
            SHARED_BIT_48,
            QUOTE_SWIOTLB_OFF,
            QUOTE_SWIOTLB_LEN,
            &tdreport,
            &mut state2,
            &mut td_retry_forever,
            &mut cb2,
            |_| {},
            &mut out_quote,
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::GetQuoteRetryLimitExceeded);
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);
        assert_eq!(td_retry_forever.calls.len(), MAX_GET_QUOTE_RETRIES + 1);
        assert_eq!(state2, QuoteBounceState::Idle);
        assert!(
            cell2.borrow().data[QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
                .iter()
                .all(|&b| b == 0)
        );

        // 3. TDG.MR.REPORT TDX_OPERAND_BUSY exhausted -> MrReportBusyLimitExceeded + scrub.
        let rd = [0x66u8; REPORT_DATA_SIZE];
        let mut out_rep = [0xFFu8; TDREPORT_SIZE];
        let mut priv_mem = MockPrivateMem::new();
        let mut td_busy = MockTdcall::new(|_, _| TDX_OPERAND_BUSY);
        let err = tdg_mr_report(
            &map,
            0,
            SHARED_BIT_48,
            TDREPORT_GPA,
            REPORT_DATA_GPA,
            &rd,
            &mut td_busy,
            &mut priv_mem,
            &mut out_rep,
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::MrReportBusyLimitExceeded);
        assert_eq!(td_busy.calls.len(), MAX_MR_REPORT_BUSY_RETRIES + 1);
        assert!(out_rep.iter().all(|&b| b == 0));
        assert!(priv_mem
            .scrub_calls
            .contains(&(REPORT_DATA_GPA, REPORT_DATA_SIZE)));
    }

    #[test]
    fn handle_attestation_rejects_bad_p0_buffers_and_invalid_req() {
        let map = test_map();
        let cfg = test_cfg();
        let mut bounce_state = QuoteBounceState::Idle;
        let mut p0_mem = MockP0Mem::new(0x10_000);
        let mut priv_mem = MockPrivateMem::new();
        let mut bounce = MockBounceMem::new(0x10_000);
        let mut tdcall =
            MockTdcall::new(|_, _| panic!("must not issue tdcall on invalid P0 input"));

        // Response smaller than AttestationRespHeader (80 bytes).
        assert!(matches!(
            handle_tdx_get_attestation_report(
                &map,
                &cfg,
                0,
                0,
                0x2000,
                79,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            ),
            Err(TdxReportError::QuoteBufferTooSmall { .. })
        ));
        // Response inside read-only region (< p0_rodata_end).
        assert!(matches!(
            handle_tdx_get_attestation_report(
                &map,
                &cfg,
                0,
                0,
                0x0800,
                4096,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            ),
            Err(TdxReportError::InvalidP0Buffer { .. })
        ));
        // Overlapping request and response ranges.
        assert_eq!(
            handle_tdx_get_attestation_report(
                &map,
                &cfg,
                0,
                0x2000,
                0x2040,
                4096,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            ),
            Err(TdxReportError::OverlappingP0Buffers)
        );
        // Misaligned request GPA.
        assert!(matches!(
            handle_tdx_get_attestation_report(
                &map,
                &cfg,
                0,
                2,
                0x2000,
                4096,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            ),
            Err(TdxReportError::InvalidP0Buffer { .. })
        ));
        // Invalid AttestationReq (unknown protocol tag / zero key len).
        let mut bad_req = sample_req(AttestationProtocolTag::P0KmsV1);
        bad_req.protocol_tag = 99;
        p0_mem
            .write_p0_bytes(0, &encode_attestation_req_le(&bad_req))
            .unwrap();
        assert!(matches!(
            handle_tdx_get_attestation_report(
                &map,
                &cfg,
                0,
                0,
                0x2000,
                4096,
                &mut bounce_state,
                &mut p0_mem,
                &mut tdcall,
                &mut priv_mem,
                &mut bounce,
                |_| {},
            ),
            Err(TdxReportError::InvalidAttestationReq(HvStatus::Einval))
        ));
        assert!(tdcall.calls.is_empty());
        assert!(bounce.zero_calls.is_empty());
    }

    #[test]
    fn timeout_quarantine_blocks_reuse_until_late_completion_scrubs_and_reclaims() {
        let map = test_map();
        let cfg = test_cfg();
        let req = sample_req(AttestationProtocolTag::P0KmsV1);
        let expected_rd = report_data_for_req(&req).unwrap();
        let late_quote = vec![0xA5u8; 96];

        let mut p0_mem = MockP0Mem::new(0x10_000);
        p0_mem
            .write_p0_bytes(0, &encode_attestation_req_le(&req))
            .unwrap();

        let bounce_cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        bounce_cell.borrow_mut().host_hdr_override = Some(GetQuoteHeader {
            version: GET_QUOTE_HEADER_VERSION,
            status: GET_QUOTE_IN_FLIGHT,
            in_len: TDREPORT_SIZE as u32,
            out_len: 0,
        });

        struct CellBounce<'a>(&'a core::cell::RefCell<MockBounceMem>);
        impl BounceMem for CellBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }

        let mut report_bytes = [0x12u8; TDREPORT_SIZE];
        report_bytes[TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE]
            .copy_from_slice(&expected_rd);
        struct FixedPrivMem {
            inner: MockPrivateMem,
            report: [u8; TDREPORT_SIZE],
        }
        impl PrivateTdcallMem for FixedPrivMem {
            fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                self.inner.write_private_bytes(gpa, src)
            }
            fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                if gpa == TDREPORT_GPA && dst.len() == TDREPORT_SIZE {
                    dst.copy_from_slice(&self.report);
                    return Ok(());
                }
                self.inner.read_private_bytes(gpa, dst)
            }
            fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
                self.inner.zero_private_bytes(gpa, len)
            }
        }

        let mut priv_mem = FixedPrivMem {
            inner: MockPrivateMem::new(),
            report: report_bytes,
        };
        let mut cb = CellBounce(&bounce_cell);
        let mut bounce_state = QuoteBounceState::Idle;

        // 1. First request times out with GET_QUOTE_IN_FLIGHT -> quarantined, NO post-timeout scrub.
        let mut td1 = MockTdcall::new(|leaf, args| {
            if leaf == TDG_MR_REPORT {
                return TDX_SUCCESS;
            }
            bounce_cell
                .borrow_mut()
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });
        let err = handle_tdx_get_attestation_report(
            &map,
            &cfg,
            0,
            0,
            0x2000,
            4096,
            &mut bounce_state,
            &mut p0_mem,
            &mut td1,
            &mut priv_mem,
            &mut cb,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::GetQuoteTimeout);
        assert!(bounce_state.is_in_flight());
        assert_eq!(bounce_cell.borrow().zero_calls.len(), 1);
        {
            let b = bounce_cell.borrow();
            let raw_hdr = &b.data[QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN];
            assert_eq!(
                GetQuoteHeader::decode_le(raw_hdr.try_into().unwrap()).status,
                GET_QUOTE_IN_FLIGHT
            );
        }

        // 2. While still IN_FLIGHT, second request returns Ebusy (QuoteSlotInFlight)
        //    without issuing TDG.MR.REPORT or calling zero_swiotlb.
        let mut td_never =
            MockTdcall::new(|_, _| panic!("must not issue tdcall while slot is quarantined"));
        let err2 = handle_tdx_get_attestation_report(
            &map,
            &cfg,
            0,
            0,
            0x2000,
            4096,
            &mut bounce_state,
            &mut p0_mem,
            &mut td_never,
            &mut priv_mem,
            &mut cb,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err2, TdxReportError::QuoteSlotInFlight);
        assert_eq!(HvStatus::from(err2), HvStatus::Ebusy);
        assert!(bounce_state.is_in_flight());
        assert_eq!(bounce_cell.borrow().zero_calls.len(), 1);

        // 3. Host finally completes late quote (status != GET_QUOTE_IN_FLIGHT).
        //    Next request scrubs & reclaims the old slot, then succeeds cleanly.
        {
            let mut b = bounce_cell.borrow_mut();
            b.host_hdr_override = None;
            b.host_quote_payload = late_quote.clone();
            b.apply_host_quote_response(QUOTE_SWIOTLB_OFF);
        }
        let mut td3 = MockTdcall::new(|leaf, args| {
            if leaf == TDG_MR_REPORT {
                return TDX_SUCCESS;
            }
            bounce_cell
                .borrow_mut()
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });
        let total = handle_tdx_get_attestation_report(
            &map,
            &cfg,
            0,
            0,
            0x2000,
            4096,
            &mut bounce_state,
            &mut p0_mem,
            &mut td3,
            &mut priv_mem,
            &mut cb,
            |_| {},
        )
        .unwrap();
        assert_eq!(total, ATTESTATION_RESP_HEADER_LEN + late_quote.len());
        assert_eq!(bounce_state, QuoteBounceState::Idle);
        // Reclaim scrub + pre-vmcall scrub + post-success scrub >= 3 calls.
        assert!(bounce_cell.borrow().zero_calls.len() >= 4);
        assert!(bounce_cell.borrow().data
            [QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn vmcall_retry_restages_canonical_inputs_after_host_tampering() {
        let map = test_map();
        let tdreport = [0x42u8; TDREPORT_SIZE];
        let expected_req_hdr = GetQuoteHeader {
            version: GET_QUOTE_HEADER_VERSION,
            status: GET_QUOTE_IN_FLIGHT,
            in_len: TDREPORT_SIZE as u32,
            out_len: 0,
        }
        .encode_le();
        let fake_quote = vec![0x9Du8; 48];
        let cell = core::cell::RefCell::new(MockBounceMem::new(0x10_000));
        cell.borrow_mut().host_quote_payload = fake_quote.clone();

        struct CellBounce<'a>(&'a core::cell::RefCell<MockBounceMem>);
        impl BounceMem for CellBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }

        let mut cb = CellBounce(&cell);
        let mut state = QuoteBounceState::Idle;
        let mut attempt = 0usize;
        let mut td = MockTdcall::new(|_, args| {
            attempt += 1;
            {
                let mut b = cell.borrow_mut();
                // Every invocation must see canonical untampered req_hdr and tdreport.
                assert_eq!(
                    &b.data[QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN],
                    &expected_req_hdr
                );
                assert_eq!(
                    &b.data[QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN
                        ..QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN + TDREPORT_SIZE],
                    &tdreport
                );
                // Trailing bytes after TDREPORT must be clean zeroes.
                assert!(
                    b.data[QUOTE_SWIOTLB_OFF + GET_QUOTE_HEADER_LEN + TDREPORT_SIZE
                        ..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN]
                        .iter()
                        .all(|&x| x == 0)
                );

                if attempt == 1 {
                    // Hostile L0 corrupts entire bounce buffer before returning RETRY.
                    b.data[QUOTE_SWIOTLB_OFF..QUOTE_SWIOTLB_OFF + QUOTE_SWIOTLB_LEN].fill(0xEE);
                    args.r10 = TDVMCALL_STATUS_RETRY;
                    return TDX_SUCCESS;
                }
                b.apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            }
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });

        let mut out_quote = [0u8; 256];
        let qlen = tdx_get_quote(
            &map,
            0,
            SHARED_BIT_48,
            QUOTE_SWIOTLB_OFF,
            QUOTE_SWIOTLB_LEN,
            &tdreport,
            &mut state,
            &mut td,
            &mut cb,
            |_| {},
            &mut out_quote,
        )
        .unwrap();
        assert_eq!(attempt, 2);
        assert_eq!(qlen, fake_quote.len());
        assert_eq!(&out_quote[..qlen], fake_quote.as_slice());
        assert_eq!(state, QuoteBounceState::Idle);
    }

    #[test]
    fn invalid_swiotlb_short_circuits_before_mr_report_and_scrub_fail_hides_header() {
        let map = test_map();
        let req = sample_req(AttestationProtocolTag::P0KmsV1);
        let expected_rd = report_data_for_req(&req).unwrap();
        let mut p0_mem = MockP0Mem::new(0x10_000);
        p0_mem
            .write_p0_bytes(0, &encode_attestation_req_le(&req))
            .unwrap();
        let mut priv_mem = MockPrivateMem::new();
        let mut bounce = MockBounceMem::new(0x10_000);
        let mut state = QuoteBounceState::Idle;

        // 1. Invalid SWIOTLB config short-circuits before TDG.MR.REPORT.
        let mut bad_cfg = test_cfg();
        bad_cfg.swiotlb_offset = 0x100; // misaligned
        let mut td_never =
            MockTdcall::new(|_, _| panic!("must not issue TDG.MR.REPORT for invalid SWIOTLB"));
        let err = handle_tdx_get_attestation_report(
            &map,
            &bad_cfg,
            0,
            0,
            0x2000,
            4096,
            &mut state,
            &mut p0_mem,
            &mut td_never,
            &mut priv_mem,
            &mut bounce,
            |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, TdxReportError::InvalidSwiotlbBuffer { .. }));
        assert!(td_never.calls.is_empty());

        // 2. Post-quote BounceScrubFailed leaves NO valid AttestationRespHeader in p0_mem
        //    and quarantines the bounce slot.
        let cfg = test_cfg();
        let mut report_bytes = [0x12u8; TDREPORT_SIZE];
        report_bytes[TDREPORT_REPORT_DATA_OFFSET..TDREPORT_REPORT_DATA_OFFSET + REPORT_DATA_SIZE]
            .copy_from_slice(&expected_rd);
        struct FixedPrivMem {
            inner: MockPrivateMem,
            report: [u8; TDREPORT_SIZE],
        }
        impl PrivateTdcallMem for FixedPrivMem {
            fn write_private_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
                self.inner.write_private_bytes(gpa, src)
            }
            fn read_private_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
                if gpa == TDREPORT_GPA && dst.len() == TDREPORT_SIZE {
                    dst.copy_from_slice(&self.report);
                    return Ok(());
                }
                self.inner.read_private_bytes(gpa, dst)
            }
            fn zero_private_bytes(&mut self, gpa: u64, len: usize) -> Result<(), HvStatus> {
                self.inner.zero_private_bytes(gpa, len)
            }
        }
        struct FailSecondZeroBounce {
            inner: MockBounceMem,
            zero_attempts: usize,
        }
        impl BounceMem for FailSecondZeroBounce {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.inner.read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.inner.write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.zero_attempts += 1;
                if self.zero_attempts >= 2 {
                    return Err(HvStatus::Eio);
                }
                self.inner.zero_swiotlb(off, len)
            }
        }

        let inner_b = {
            let mut b = MockBounceMem::new(0x10_000);
            b.host_quote_payload = vec![0x7Au8; 64];
            b
        };
        let bounce_cell = core::cell::RefCell::new(FailSecondZeroBounce {
            inner: inner_b,
            zero_attempts: 0,
        });
        struct CellFailBounce<'a>(&'a core::cell::RefCell<FailSecondZeroBounce>);
        impl BounceMem for CellFailBounce<'_> {
            fn read_swiotlb(&self, off: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                self.0.borrow().read_swiotlb(off, dst)
            }
            fn write_swiotlb(&mut self, off: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.0.borrow_mut().write_swiotlb(off, src)
            }
            fn zero_swiotlb(&mut self, off: usize, len: usize) -> Result<(), HvStatus> {
                self.0.borrow_mut().zero_swiotlb(off, len)
            }
        }
        let mut cfb = CellFailBounce(&bounce_cell);
        let mut fpriv = FixedPrivMem {
            inner: MockPrivateMem::new(),
            report: report_bytes,
        };
        let mut td_ok = MockTdcall::new(|leaf, args| {
            if leaf == TDG_MR_REPORT {
                return TDX_SUCCESS;
            }
            bounce_cell
                .borrow_mut()
                .inner
                .apply_host_quote_response(QUOTE_SWIOTLB_OFF);
            args.r10 = TDVMCALL_STATUS_SUCCESS;
            TDX_SUCCESS
        });

        // Pre-fill response header area with zeroes to verify no header is committed on scrub failure.
        p0_mem
            .write_p0_bytes(0x2000, &[0u8; ATTESTATION_RESP_HEADER_LEN])
            .unwrap();
        let err = handle_tdx_get_attestation_report(
            &map,
            &cfg,
            0,
            0,
            0x2000,
            4096,
            &mut state,
            &mut p0_mem,
            &mut td_ok,
            &mut fpriv,
            &mut cfb,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err, TdxReportError::BounceScrubFailed(HvStatus::Eio));
        assert!(state.is_in_flight());
        let mut hdr_check = [0u8; ATTESTATION_RESP_HEADER_LEN];
        p0_mem.read_p0_bytes(0x2000, &mut hdr_check).unwrap();
        assert!(hdr_check.iter().all(|&b| b == 0));
    }

    #[test]
    fn ext_handler_delegates_unhandled_p0_calls_to_inner() {
        let map = test_map();
        let cfg = test_cfg();
        let mut bounce_state = QuoteBounceState::Idle;
        let mut p0_mem = MockP0Mem::new(0x10_000);
        let mut priv_mem = MockPrivateMem::new();
        let mut bounce = MockBounceMem::new(0x10_000);
        let mut tdcall = MockTdcall::new(|_, _| panic!("must not issue tdcall on delegated call"));

        struct RecordingExt {
            seen: Vec<(u16, P0Call)>,
        }
        impl P0ExtensionHandler for RecordingExt {
            fn handle_extension(
                &mut self,
                worker_id: u16,
                call: P0Call,
            ) -> Option<HypercallResult> {
                self.seen.push((worker_id, call));
                Some(HypercallResult::with_outputs(HvStatus::Ok, 0xCAFE, 0, 0))
            }
        }
        let mut inner = RecordingExt { seen: Vec::new() };
        let mut ext = TdxReportExtHandler::new(
            &map,
            cfg,
            &mut bounce_state,
            &mut p0_mem,
            &mut tdcall,
            &mut priv_mem,
            &mut bounce,
            |_| {},
            &mut inner,
        );

        let poll_call = P0Call::BounceIoPoll {
            comp_gpa: 0x2000,
            cap: 4,
        };
        let active_users = ActiveUserTracker::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut dummy_p0 = MockP0Mem::new(0x1000);
        let mut ipi = NoopIpi;
        let raw = poll_call.to_raw_regs();
        let regs = HypercallRegs {
            rax: raw[0],
            rdi: raw[1],
            rsi: raw[2],
            rdx: raw[3],
            r10: raw[4],
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };
        let agent_shared: [&[&crate::events_timer::AtomicVcpuSharedState]; 2] = [&[], &[]];
        #[cfg(feature = "test-console")]
        struct DropConsole;
        #[cfg(feature = "test-console")]
        impl crate::p0_gate::ConsoleSink for DropConsole {
            fn write_console(
                &mut self,
                _agent_partition: u16,
                _bytes: &[u8],
            ) -> Result<(), HvStatus> {
                Ok(())
            }
        }
        #[cfg(feature = "test-console")]
        let mut drop_console = DropConsole;

        let res = dispatch_p0_call(
            &map,
            0,
            0,
            3,
            0x1000,
            &regs,
            &agent_shared,
            None,
            &active_users,
            &ack_queues,
            &mut dummy_p0,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut drop_console,
        );
        assert_eq!(
            res,
            HypercallResult::with_outputs(HvStatus::Ok, 0xCAFE, 0, 0)
        );
        assert_eq!(inner.seen, vec![(3, poll_call)]);
        assert!(tdcall.calls.is_empty());
    }
}
