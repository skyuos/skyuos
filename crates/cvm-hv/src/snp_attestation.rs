//! AMD SEV-SNP attestation report requests over the VMPCK guest-request channel
//! for Partition 0 only, with §8.1 domain-tagged `REPORT_DATA`
//! (`HV21-snp-attestation`, design §3.2, §3.3, §8.1).
//!
//! # Security Invariants
//!
//! 1. **Partition 0 only (§3.2, §8.1):** Every report-request entrypoint checks
//!    `caller_partition_id == PARTITION0_ID` (`0`) **before** validating keys,
//!    advancing `msg_seqno`, calling [`VmpckAead`], touching GHCB, or writing
//!    `L0_SWIOTLB`. Agent partitions always receive
//!    [`SnpAttestationError::NotPartition0`] ([`HvStatus::Eperm`]).
//! 2. **Domain-tagged `REPORT_DATA` (§8.1):** Computes the exact SHA-512 digest
//!    shared with `crates/partition0-io/src/identity.rs`:
//!    `SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`
//!    for [`AttestationProtocolTag::P0KmsV1`] (`"skyuos/p0-kms/v1"`) and
//!    [`AttestationProtocolTag::P0CoordV1`] (`"skyuos/p0-coord/v1"`), and
//!    verifies in constant time that the returned SNP `ATTESTATION_REPORT`
//!    echoes that exact digest at offset `0x50..0x90`.
//! 3. **Strictly monotonic `msg_seqno` (no nonce/IV reuse):** Sequence numbers
//!    advance by `2` per request (matching AMD #56860: request uses `s`, PSP
//!    responds with `s + 1`, next request uses `s + 2`). The sequence counter is
//!    advanced **before** invoking `VmpckAead::seal` or `VMGEXIT`, so any crypto,
//!    transport, or forged-response error permanently burns `s` and never reuses
//!    a GCM IV. Overflow/exhaustion fails closed with
//!    [`SnpAttestationError::SeqnoExhausted`].
//! 4. **Sole shared-RMP region (§3.3 Invariant 4):** Both the 4 KiB request and
//!    4 KiB response pages passed to `SVM_VMGEXIT_GUEST_REQUEST` (`0x8000_0011`)
//!    must be distinct, 4 KiB-aligned pages passing
//!    [`verify_shared_range_in_swiotlb`].
//! 5. **Single-read response parsing & volatile scrubbing:** The shared response
//!    page is copied **once** into a private stack buffer before validation
//!    (preventing TOCTOU double fetches from untrusted L0 memory). Both shared
//!    pages, the GHCB page, and all private stack buffers are scrubbed on both
//!    success and error via [`scrub_slice_volatile`] /
//!    [`SnpGuestPageMem::scrub_shared_page`] / [`SnpHardwareOps::ghcb_zeroize`].
//! 6. **Pure safe Rust:** Zero `unsafe` code, `#![no_std]`, zero heap
//!    allocation, and zero external crate dependencies.
//!
//! # Hardware Integration Scope (`IT07`)
//!
//! This module implements the protocol framing, validation, confinement,
//! sequence tracking, SHA-512 `REPORT_DATA` computation, and
//! [`P0ExtensionHandler`] adapter against pluggable [`VmpckAead`] and
//! [`SnpGuestPageMem`] traits (tested on host with deterministic mock
//! backends). Production hardware AES-256-GCM bound to real `VMPCK0` from the
//! SNP secrets page, live shared-page `PSC` setup, cached-ciphertext retry for
//! transient `SNP_GUEST_VMM_ERR_BUSY`, PSP-signed report chain verification,
//! and live `bin/cvm-hv.rs` wiring wait on `IT07`.

use core::fmt;
use core::mem::{align_of, offset_of, size_of};

use hv_abi::p0::{
    AttestationProtocolTag, AttestationReq, AttestationRespHeader, ATTESTATION_MAX_PUBKEY_LEN,
};
use hv_abi::{HvStatus, P0Call, TeeKind, PAGE_SIZE};

use crate::context_switch::scrub_slice_volatile;
use crate::p0_gate::{NoP0Extension, P0ExtensionHandler, P0MemIo};
use crate::partition_map::{HpaRange, StaticPartitionMap};
use crate::snp::{
    verify_shared_range_in_swiotlb, GhcbRequest, SnpError, SnpHardwareOps, GHCB_OFF_SW_EXIT_INFO_2,
    GHCB_PROTOCOL_VERSION_MAX,
};
use crate::syscall::HypercallResult;

/// Partition identifier reserved exclusively for Partition 0 (matches `p0_gate.rs`).
pub const PARTITION0_ID: u16 = 0;

/// GHCB v2 NAE exit code for `SNP_GUEST_REQUEST` (`0x8000_0011`).
pub const SVM_VMGEXIT_GUEST_REQUEST: u64 = 0x8000_0011;

/// Size of an SNP guest request or response communication page (`4096` bytes).
pub const SNP_GUEST_MSG_PAGE_SIZE: usize = PAGE_SIZE as usize;

/// Byte length of the AMD SEV-SNP `MSG_HDR` (`snp_guest_msg_hdr`, `96` bytes).
pub const SNP_GUEST_MSG_HDR_LEN: usize = 0x60;

/// Maximum payload bytes fitting after `MSG_HDR` in a 4 KiB message page.
pub const SNP_GUEST_MSG_MAX_PAYLOAD_LEN: usize = SNP_GUEST_MSG_PAGE_SIZE - SNP_GUEST_MSG_HDR_LEN;

/// Byte offset of the authenticated associated data (AAD) inside `MSG_HDR`.
pub const SNP_GUEST_MSG_AAD_OFFSET: usize = 0x30;

/// Byte length of the authenticated associated data (AAD) (`0x30..0x60`).
pub const SNP_GUEST_MSG_AAD_LEN: usize = 0x30;

/// Byte length of the `AUTHTAG` field in `MSG_HDR` (`32` bytes).
pub const SNP_AUTHTAG_LEN: usize = 32;

/// Active AES-256-GCM authentication tag length inside `AUTHTAG` (`16` bytes).
pub const SNP_GCM_TAG_LEN: usize = 16;

/// AES-256-GCM IV length derived from the low bytes of `MSG_SEQNO` (`12` bytes).
pub const SNP_GCM_IV_LEN: usize = 12;

/// Byte length of `MSG_SEQNO` in `MSG_HDR` (`16` bytes, little-endian).
pub const SNP_MSG_SEQNO_LEN: usize = 16;

/// Byte length of an SNP VMPCK key (`256` bits = `32` bytes).
pub const SNP_VMPCK_KEY_LEN: usize = 32;

/// `MSG_HDR.ALGO` value for AES-256-GCM (`1`).
pub const SNP_AEAD_AES_256_GCM: u8 = 1;

/// `MSG_HDR.HDR_VERSION` value required by AMD #56860 (`1`).
pub const SNP_GUEST_MSG_HDR_VERSION: u8 = 1;

/// `MSG_HDR.MSG_TYPE` value for `MSG_REPORT_REQ` (`5`).
pub const SNP_MSG_REPORT_REQ: u8 = 5;

/// `MSG_HDR.MSG_TYPE` value for `MSG_REPORT_RSP` (`6`).
pub const SNP_MSG_REPORT_RSP: u8 = 6;

/// `MSG_HDR.MSG_VERSION` value for `MSG_REPORT_REQ` / `MSG_REPORT_RSP` (`1`).
pub const SNP_MSG_REPORT_VERSION: u8 = 1;

/// `MSG_HDR.MSG_VMPCK` selector for `VMPCK0` (reserved for `VMPL0` / `cvm-hv`).
pub const SNP_VMPCK0_INDEX: u8 = 0;

/// Byte length of `MSG_REPORT_REQ` plaintext payload (`96` bytes).
pub const SNP_REPORT_REQ_LEN: usize = 96;

/// Byte length of the `MSG_REPORT_RSP` header prefix before `REPORT` (`32` bytes).
pub const SNP_REPORT_RSP_HDR_LEN: usize = 32;

/// Byte length of a standard AMD SEV-SNP `ATTESTATION_REPORT` (`1184` bytes).
pub const SNP_ATTESTATION_REPORT_LEN: usize = 1184;

/// Total byte length of `MSG_REPORT_RSP` plaintext (`32 + 1184 = 1216` bytes).
pub const SNP_REPORT_RSP_LEN: usize = SNP_REPORT_RSP_HDR_LEN + SNP_ATTESTATION_REPORT_LEN;

/// Byte length of `REPORT_DATA` (`64` bytes, SHA-512 digest).
pub const SNP_REPORT_DATA_LEN: usize = 64;

/// Byte offset of `REPORT_DATA` inside `ATTESTATION_REPORT` (`0x50` = `80`).
pub const SNP_REPORT_DATA_OFFSET_IN_REPORT: usize = 0x50;

/// Architectural VMPL level `0` requested by `cvm-hv` (`VMPL0`).
pub const SNP_VMPL0: u32 = 0;

/// Default initial `MSG_SEQNO` for a fresh VMPCK channel (`1`).
pub const DEFAULT_INITIAL_MSG_SEQNO: u64 = 1;

/// Maximum bounded in-place retries when L0 returns `SNP_GUEST_VMM_ERR_BUSY`
/// (`2`), re-sending the identical already-sealed request frame without calling
/// `VmpckAead::seal` again.
pub const MAX_SNP_GUEST_BUSY_RETRIES: usize = 16;

/// Serialized byte length of [`AttestationReq`] (`216` bytes).
pub const ATTESTATION_REQ_WIRE_LEN: usize = size_of::<AttestationReq>();

/// Serialized byte length of [`AttestationRespHeader`] (`80` bytes).
pub const ATTESTATION_RESP_HDR_WIRE_LEN: usize = size_of::<AttestationRespHeader>();

/// Minimum `resp_cap` required for a full SNP attestation response (`80 + 1184 = 1264` bytes).
pub const SNP_ATTESTATION_RESP_TOTAL_LEN: usize =
    ATTESTATION_RESP_HDR_WIRE_LEN + SNP_ATTESTATION_REPORT_LEN;

/// GHCB `SNP_GUEST_REQUEST` `sw_exit_info_2[63:32]`: VMM success (`0`).
pub const SNP_GUEST_VMM_ERR_OK: u32 = 0;
/// GHCB `SNP_GUEST_REQUEST` `sw_exit_info_2[63:32]`: invalid length (`1`).
pub const SNP_GUEST_VMM_ERR_INVALID_LEN: u32 = 1;
/// GHCB `SNP_GUEST_REQUEST` `sw_exit_info_2[63:32]`: busy / rate-limited (`2`).
pub const SNP_GUEST_VMM_ERR_BUSY: u32 = 2;

/// PSP firmware error code: success (`0`).
pub const SNP_GUEST_FW_ERR_OK: u32 = 0;
/// PSP firmware error code: `INVALID_PARAMETERS` (`0x16`).
pub const SNP_GUEST_FW_ERR_INVALID_PARAM: u32 = 0x16;
/// PSP firmware error code: `AEAD_OFLOW` (`0x1D`).
pub const SNP_GUEST_FW_ERR_AEAD_OFLOW: u32 = 0x1D;

// Compile-time ABI checks against `hv-abi` and AMD SEV-SNP #56860.
const _: () = {
    assert!(SNP_GUEST_MSG_PAGE_SIZE == 4096);
    assert!(SNP_GUEST_MSG_HDR_LEN == 96);
    assert!(SNP_GUEST_MSG_AAD_OFFSET == 0x30);
    assert!(SNP_GUEST_MSG_AAD_OFFSET + SNP_GUEST_MSG_AAD_LEN == SNP_GUEST_MSG_HDR_LEN);
    assert!(SNP_REPORT_REQ_LEN == 96);
    assert!(SNP_REPORT_RSP_LEN == 1216);
    assert!(SNP_REPORT_RSP_LEN <= SNP_GUEST_MSG_MAX_PAYLOAD_LEN);
    assert!(SNP_REPORT_DATA_OFFSET_IN_REPORT + SNP_REPORT_DATA_LEN <= SNP_ATTESTATION_REPORT_LEN);
    assert!(ATTESTATION_REQ_WIRE_LEN == 216);
    assert!(ATTESTATION_RESP_HDR_WIRE_LEN == 80);
    assert!(SNP_ATTESTATION_RESP_TOTAL_LEN == 1264);
    assert!(offset_of!(AttestationRespHeader, report_data) == 16);
    assert!(size_of::<[u8; SNP_REPORT_DATA_LEN]>() == 64);
};

/// FIPS 180-4 SHA-512 initial hash values (`H_0`).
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

/// FIPS 180-4 SHA-512 round constants (`K_0..K_79`).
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

/// Streaming pure-safe `#![no_std]` FIPS 180-4 SHA-512 hasher.
#[derive(Clone)]
struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    block_len: usize,
    total_len: u128,
}

impl Sha512 {
    const fn new() -> Self {
        Self {
            state: SHA512_INIT,
            block: [0u8; 128],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.block_len > 0 {
            let need = 128 - self.block_len;
            let take = data.len().min(need);
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 128 {
                let blk = self.block;
                self.compress(&blk);
                self.block_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[..128]);
            self.compress(&blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; SNP_REPORT_DATA_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 112 {
            self.block[self.block_len..].fill(0);
            let blk = self.block;
            self.compress(&blk);
            self.block.fill(0);
        } else {
            self.block[self.block_len..112].fill(0);
        }
        self.block[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut out = [0u8; SNP_REPORT_DATA_LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        scrub_slice_volatile(&mut self.block);
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&block[i * 8..(i + 1) * 8]);
            w[i] = u64::from_be_bytes(bytes);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Constant-time equality comparison for fixed-length byte slices.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes the exact §8.1 domain-tagged `REPORT_DATA` digest:
///
/// `SHA-512(tag.domain_tag() || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`
///
/// Matches `crates/partition0-io/src/identity.rs::compute_report_data`.
pub fn compute_report_data(
    tag: AttestationProtocolTag,
    hpke_pk: &[u8],
    sign_pk: &[u8],
    nonce: &[u8; 32],
    tls_exporter: &[u8; 32],
) -> Result<[u8; SNP_REPORT_DATA_LEN], SnpAttestationError> {
    if hpke_pk.is_empty()
        || hpke_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
        || sign_pk.is_empty()
        || sign_pk.len() > ATTESTATION_MAX_PUBKEY_LEN
    {
        return Err(SnpAttestationError::InvalidAttestationRequest);
    }
    let hpke_len =
        u32::try_from(hpke_pk.len()).map_err(|_| SnpAttestationError::InvalidAttestationRequest)?;
    let sign_len =
        u32::try_from(sign_pk.len()).map_err(|_| SnpAttestationError::InvalidAttestationRequest)?;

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
pub fn report_data_for_req(
    req: &AttestationReq,
) -> Result<[u8; SNP_REPORT_DATA_LEN], SnpAttestationError> {
    req.validate()
        .map_err(|_| SnpAttestationError::InvalidAttestationRequest)?;
    let tag = req
        .protocol()
        .map_err(|_| SnpAttestationError::InvalidAttestationRequest)?;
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

/// Typed errors returned by SEV-SNP attestation report operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnpAttestationError {
    /// Non-Partition-0 caller attempted an SNP attestation request (`Eperm`).
    NotPartition0 { caller_partition_id: u16 },
    /// [`AttestationReq`] failed ABI validation or had invalid key/tag fields.
    InvalidAttestationRequest,
    /// `MSG_SEQNO` is zero, exhausted, or would overflow `u64`.
    SeqnoExhausted,
    /// `VMPCK0` channel was permanently poisoned/disabled after
    /// `FirmwareAeadOverflow` (`0x1D`) or an ambiguous post-`VMGEXIT` error.
    ChannelPoisoned,
    /// Shared request/response GPA lies outside `L0_SWIOTLB`, is unaligned,
    /// zero, overflows, or overlaps private memory (§3.3 Invariant 4).
    SharedBufferOutsideSwiotlb { gpa: u64 },
    /// Shared request and response GPAs refer to the same 4 KiB page.
    OverlappingSharedBuffers { req_gpa: u64, rsp_gpa: u64 },
    /// Partition 0 request and response GPA ranges overlap.
    OverlappingP0Buffers { req_gpa: u64, resp_gpa: u64 },
    /// Partition 0 input/output buffer GPA is invalid, misaligned, read-only,
    /// or smaller than required.
    InvalidP0Buffer { gpa: u64, len: usize },
    /// `MSG_REPORT_REQ` carried a non-zero `vmpl` or reserved field.
    InvalidReportRequest,
    /// `MSG_HDR` failed wire validation (algo, version, size, type, VMPCK, or reserved bytes).
    MalformedGuestMsgHeader,
    /// `MSG_HDR.MSG_SEQNO` did not equal `expected_seqno`.
    InvalidResponseSeqno { expected: u64, actual: u64 },
    /// AEAD sealing or authentication failed (e.g., corrupted/forged `authtag`).
    AeadAuthFailed,
    /// Hypervisor reported `SNP_GUEST_VMM_ERR_BUSY` (`2`) / rate-limited.
    HypervisorBusy,
    /// Hypervisor reported `SNP_GUEST_VMM_ERR_INVALID_LEN` (`1`).
    HypervisorInvalidLen,
    /// Hypervisor reported another non-zero VMM error code in `sw_exit_info_2[63:32]`.
    HypervisorError { vmm_code: u32 },
    /// PSP firmware reported `INVALID_PARAMETERS` (`0x16`).
    FirmwareInvalidParam,
    /// PSP firmware reported `AEAD_OFLOW` (`0x1D`).
    FirmwareAeadOverflow,
    /// PSP firmware reported another non-zero error code in `sw_exit_info_2[31:0]`
    /// or `MSG_REPORT_RSP.status`.
    FirmwareError { fw_code: u32 },
    /// `MSG_REPORT_RSP` had non-zero reserved bytes, truncated payload, or
    /// `report_size != SNP_ATTESTATION_REPORT_LEN`.
    MalformedReportResponse { report_size: u32, msg_sz: u16 },
    /// Returned `ATTESTATION_REPORT.REPORT_DATA` (`0x50..0x90`) did not match
    /// our computed §8.1 domain-tagged `REPORT_DATA`.
    ReportDataMismatch,
    /// Underlying [`SnpError`] from GHCB / `L0_SWIOTLB` validation.
    Snp(SnpError),
    /// Underlying Partition 0 memory read/write fault.
    P0Mem(HvStatus),
    /// Shared-page read/write/scrub backend failure.
    SharedPageIoFailed { gpa: u64 },
}

impl From<SnpError> for SnpAttestationError {
    fn from(err: SnpError) -> Self {
        Self::Snp(err)
    }
}

impl From<SnpAttestationError> for HvStatus {
    fn from(err: SnpAttestationError) -> Self {
        match err {
            SnpAttestationError::NotPartition0 { .. }
            | SnpAttestationError::SharedBufferOutsideSwiotlb { .. } => Self::Eperm,
            SnpAttestationError::SeqnoExhausted | SnpAttestationError::HypervisorBusy => {
                Self::Ebusy
            }
            SnpAttestationError::InvalidAttestationRequest
            | SnpAttestationError::OverlappingSharedBuffers { .. }
            | SnpAttestationError::OverlappingP0Buffers { .. }
            | SnpAttestationError::InvalidP0Buffer { .. }
            | SnpAttestationError::InvalidReportRequest
            | SnpAttestationError::HypervisorInvalidLen
            | SnpAttestationError::FirmwareInvalidParam => Self::Einval,
            SnpAttestationError::P0Mem(status) => status,
            SnpAttestationError::Snp(inner) => inner.into(),
            SnpAttestationError::ChannelPoisoned
            | SnpAttestationError::MalformedGuestMsgHeader
            | SnpAttestationError::InvalidResponseSeqno { .. }
            | SnpAttestationError::AeadAuthFailed
            | SnpAttestationError::HypervisorError { .. }
            | SnpAttestationError::FirmwareAeadOverflow
            | SnpAttestationError::FirmwareError { .. }
            | SnpAttestationError::MalformedReportResponse { .. }
            | SnpAttestationError::ReportDataMismatch
            | SnpAttestationError::SharedPageIoFailed { .. } => Self::Eio,
        }
    }
}

impl fmt::Display for SnpAttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for SnpAttestationError {}

/// Decoded AMD SEV-SNP `MSG_HDR` (`snp_guest_msg_hdr`, `96` bytes, #56860 Table 97).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnpGuestMsgHeader {
    /// AES-256-GCM authentication tag in `[0..16]`; `[16..32]` must be zero.
    pub authtag: [u8; SNP_AUTHTAG_LEN],
    /// Monotonic 128-bit little-endian message sequence number (low 12 bytes = GCM IV).
    pub msg_seqno: u64,
    /// AEAD algorithm identifier (`1` = AES-256-GCM).
    pub algo: u8,
    /// Header format version (`1`).
    pub hdr_version: u8,
    /// Header size in bytes (`96` = `0x60`).
    pub hdr_sz: u16,
    /// Message type (`5` = `MSG_REPORT_REQ`, `6` = `MSG_REPORT_RSP`).
    pub msg_type: u8,
    /// Message payload version (`1`).
    pub msg_version: u8,
    /// Payload size in bytes (`<= SNP_GUEST_MSG_MAX_PAYLOAD_LEN`).
    pub msg_sz: u16,
    /// VMPCK selector (`0` = `VMPCK0`, reserved for `VMPL0` / `cvm-hv`).
    pub msg_vmpck: u8,
}

impl SnpGuestMsgHeader {
    /// Builds a valid outgoing `MSG_HDR` for `msg_type` with `msg_sz` payload bytes.
    #[must_use]
    pub const fn new_vmpck0(msg_seqno: u64, msg_type: u8, msg_sz: u16) -> Self {
        Self {
            authtag: [0u8; SNP_AUTHTAG_LEN],
            msg_seqno,
            algo: SNP_AEAD_AES_256_GCM,
            hdr_version: SNP_GUEST_MSG_HDR_VERSION,
            hdr_sz: SNP_GUEST_MSG_HDR_LEN as u16,
            msg_type,
            msg_version: SNP_MSG_REPORT_VERSION,
            msg_sz,
            msg_vmpck: SNP_VMPCK0_INDEX,
        }
    }

    /// Returns the 12-byte AES-256-GCM IV corresponding to `self.msg_seqno`.
    #[must_use]
    pub fn gcm_iv(&self) -> [u8; SNP_GCM_IV_LEN] {
        let mut iv = [0u8; SNP_GCM_IV_LEN];
        iv[..8].copy_from_slice(&self.msg_seqno.to_le_bytes());
        iv
    }

    /// Returns the 16-byte active AES-256-GCM tag (`authtag[0..16]`).
    #[must_use]
    pub fn gcm_tag(&self) -> [u8; SNP_GCM_TAG_LEN] {
        let mut tag = [0u8; SNP_GCM_TAG_LEN];
        tag.copy_from_slice(&self.authtag[..SNP_GCM_TAG_LEN]);
        tag
    }

    /// Encodes this header into its 96-byte little-endian wire representation.
    pub fn encode_le(&self, out: &mut [u8; SNP_GUEST_MSG_HDR_LEN]) {
        out.fill(0);
        out[0x00..0x20].copy_from_slice(&self.authtag);
        out[0x20..0x28].copy_from_slice(&self.msg_seqno.to_le_bytes());
        // Bytes 0x28..0x30 stay 0 so upper 64 bits of msg_seqno (including upper 32 bits of IV) are 0.
        out[0x30] = self.algo;
        out[0x31] = self.hdr_version;
        out[0x32..0x34].copy_from_slice(&self.hdr_sz.to_le_bytes());
        out[0x34] = self.msg_type;
        out[0x35] = self.msg_version;
        out[0x36..0x38].copy_from_slice(&self.msg_sz.to_le_bytes());
        // Bytes 0x38..0x3C (reserved2) stay 0.
        out[0x3C] = self.msg_vmpck;
        // Bytes 0x3D..0x60 (reserved3) stay 0.
    }

    /// Decodes and strictly validates a 96-byte `MSG_HDR`, checking all
    /// version/size/algorithm/VMPCK/reserved fields and exact `expected_type`.
    pub fn decode_and_validate_le(
        bytes: &[u8; SNP_GUEST_MSG_HDR_LEN],
        expected_type: u8,
        expected_seqno: u64,
    ) -> Result<Self, SnpAttestationError> {
        if bytes[0x10..0x20].iter().any(|&b| b != 0)
            || bytes[0x28..0x30].iter().any(|&b| b != 0)
            || bytes[0x38..0x3C].iter().any(|&b| b != 0)
            || bytes[0x3D..0x60].iter().any(|&b| b != 0)
        {
            return Err(SnpAttestationError::MalformedGuestMsgHeader);
        }

        let mut authtag = [0u8; SNP_AUTHTAG_LEN];
        authtag.copy_from_slice(&bytes[0x00..0x20]);

        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&bytes[0x20..0x28]);
        let msg_seqno = u64::from_le_bytes(seq_bytes);

        let algo = bytes[0x30];
        let hdr_version = bytes[0x31];
        let hdr_sz = u16::from_le_bytes([bytes[0x32], bytes[0x33]]);
        let msg_type = bytes[0x34];
        let msg_version = bytes[0x35];
        let msg_sz = u16::from_le_bytes([bytes[0x36], bytes[0x37]]);
        let msg_vmpck = bytes[0x3C];

        if algo != SNP_AEAD_AES_256_GCM
            || hdr_version != SNP_GUEST_MSG_HDR_VERSION
            || hdr_sz != SNP_GUEST_MSG_HDR_LEN as u16
            || msg_type != expected_type
            || msg_version != SNP_MSG_REPORT_VERSION
            || msg_vmpck != SNP_VMPCK0_INDEX
            || usize::from(msg_sz) > SNP_GUEST_MSG_MAX_PAYLOAD_LEN
        {
            return Err(SnpAttestationError::MalformedGuestMsgHeader);
        }

        if msg_seqno != expected_seqno {
            return Err(SnpAttestationError::InvalidResponseSeqno {
                expected: expected_seqno,
                actual: msg_seqno,
            });
        }

        Ok(Self {
            authtag,
            msg_seqno,
            algo,
            hdr_version,
            hdr_sz,
            msg_type,
            msg_version,
            msg_sz,
            msg_vmpck,
        })
    }
}

/// AMD SEV-SNP `MSG_REPORT_REQ` plaintext payload (`96` bytes, #56860 Table 20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnpReportReq {
    /// Domain-tagged §8.1 `REPORT_DATA` (`64` bytes).
    pub user_data: [u8; SNP_REPORT_DATA_LEN],
    /// Architectural VMPL (`0` for `cvm-hv`).
    pub vmpl: u32,
}

impl SnpReportReq {
    /// Builds a `VMPL0` `MSG_REPORT_REQ` carrying `report_data`.
    #[must_use]
    pub const fn new_vmpl0(report_data: [u8; SNP_REPORT_DATA_LEN]) -> Self {
        Self {
            user_data: report_data,
            vmpl: SNP_VMPL0,
        }
    }

    /// Encodes `MSG_REPORT_REQ` into 96 little-endian bytes (`reserved` zeroed).
    pub fn encode_le(&self, out: &mut [u8; SNP_REPORT_REQ_LEN]) -> Result<(), SnpAttestationError> {
        if self.vmpl != SNP_VMPL0 {
            return Err(SnpAttestationError::InvalidReportRequest);
        }
        out.fill(0);
        out[0x00..0x40].copy_from_slice(&self.user_data);
        out[0x40..0x44].copy_from_slice(&self.vmpl.to_le_bytes());
        Ok(())
    }

    /// Decodes and validates a 96-byte `MSG_REPORT_REQ` payload.
    pub fn decode_le(bytes: &[u8; SNP_REPORT_REQ_LEN]) -> Result<Self, SnpAttestationError> {
        let vmpl = u32::from_le_bytes([bytes[0x40], bytes[0x41], bytes[0x42], bytes[0x43]]);
        if vmpl != SNP_VMPL0 || bytes[0x44..0x60].iter().any(|&b| b != 0) {
            return Err(SnpAttestationError::InvalidReportRequest);
        }
        let mut user_data = [0u8; SNP_REPORT_DATA_LEN];
        user_data.copy_from_slice(&bytes[0x00..0x40]);
        Ok(Self { user_data, vmpl })
    }
}

/// Validates and copies the `1184`-byte `ATTESTATION_REPORT` from a decrypted
/// `MSG_REPORT_RSP` payload, checking `status`, `report_size`, reserved bytes,
/// exact `msg_sz`, and constant-time `REPORT_DATA` binding.
pub fn decode_report_response(
    plaintext: &[u8],
    msg_sz: u16,
    expected_report_data: &[u8; SNP_REPORT_DATA_LEN],
    report_out: &mut [u8; SNP_ATTESTATION_REPORT_LEN],
) -> Result<(), SnpAttestationError> {
    if usize::from(msg_sz) != SNP_REPORT_RSP_LEN || plaintext.len() < SNP_REPORT_RSP_LEN {
        return Err(SnpAttestationError::MalformedReportResponse {
            report_size: 0,
            msg_sz,
        });
    }
    let rsp = &plaintext[..SNP_REPORT_RSP_LEN];
    let status = u32::from_le_bytes([rsp[0x00], rsp[0x01], rsp[0x02], rsp[0x03]]);
    let report_size = u32::from_le_bytes([rsp[0x04], rsp[0x05], rsp[0x06], rsp[0x07]]);
    if status != SNP_GUEST_FW_ERR_OK {
        return Err(classify_fw_error(status));
    }
    if report_size != SNP_ATTESTATION_REPORT_LEN as u32
        || rsp[0x08..SNP_REPORT_RSP_HDR_LEN].iter().any(|&b| b != 0)
    {
        return Err(SnpAttestationError::MalformedReportResponse {
            report_size,
            msg_sz,
        });
    }
    let report_slice = &rsp[SNP_REPORT_RSP_HDR_LEN..SNP_REPORT_RSP_LEN];
    let echoed = &report_slice
        [SNP_REPORT_DATA_OFFSET_IN_REPORT..SNP_REPORT_DATA_OFFSET_IN_REPORT + SNP_REPORT_DATA_LEN];
    if !ct_eq_bytes(echoed, expected_report_data) {
        return Err(SnpAttestationError::ReportDataMismatch);
    }
    report_out.copy_from_slice(report_slice);
    Ok(())
}

/// Classifies a non-zero PSP firmware status code.
#[must_use]
pub const fn classify_fw_error(fw_code: u32) -> SnpAttestationError {
    match fw_code {
        SNP_GUEST_FW_ERR_INVALID_PARAM => SnpAttestationError::FirmwareInvalidParam,
        SNP_GUEST_FW_ERR_AEAD_OFLOW => SnpAttestationError::FirmwareAeadOverflow,
        other => SnpAttestationError::FirmwareError { fw_code: other },
    }
}

/// Classifies `sw_exit_info_2` returned by GHCB `SNP_GUEST_REQUEST` (`0x8000_0011`).
///
/// Upper 32 bits encode VMM error status (`0` = OK, `1` = `INVALID_LEN`, `2` = `BUSY`);
/// lower 32 bits encode PSP firmware error status (`0` = OK, `0x16` = `INVALID_PARAMETERS`,
/// `0x1D` = `AEAD_OFLOW`).
pub const fn check_guest_request_exit_info2(info2: u64) -> Result<(), SnpAttestationError> {
    let vmm_code = (info2 >> 32) as u32;
    let fw_code = info2 as u32;
    match vmm_code {
        SNP_GUEST_VMM_ERR_OK => {}
        SNP_GUEST_VMM_ERR_INVALID_LEN => return Err(SnpAttestationError::HypervisorInvalidLen),
        SNP_GUEST_VMM_ERR_BUSY => return Err(SnpAttestationError::HypervisorBusy),
        other => return Err(SnpAttestationError::HypervisorError { vmm_code: other }),
    }
    if fw_code != SNP_GUEST_FW_ERR_OK {
        return Err(classify_fw_error(fw_code));
    }
    Ok(())
}

/// Pluggable AES-256-GCM VMPCK backend for `MSG_REPORT_REQ` / `MSG_REPORT_RSP`.
///
/// Host unit tests supply a deterministic mock backend; production `IT07`
/// supplies hardware AES-256-GCM bound to `VMPCK0` from the SNP secrets page.
pub trait VmpckAead {
    /// Encrypts `plaintext` into `ciphertext_out` (same length) under VMPCK
    /// `vmpck_idx`, `iv`, and `aad`, returning the 16-byte authentication tag.
    fn seal(
        &mut self,
        vmpck_idx: u8,
        iv: &[u8; SNP_GCM_IV_LEN],
        aad: &[u8; SNP_GUEST_MSG_AAD_LEN],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
    ) -> Result<[u8; SNP_GCM_TAG_LEN], SnpAttestationError>;

    /// Authenticates `tag` and `aad` and decrypts `ciphertext` into
    /// `plaintext_out` (same length) under VMPCK `vmpck_idx` and `iv`.
    fn open(
        &mut self,
        vmpck_idx: u8,
        iv: &[u8; SNP_GCM_IV_LEN],
        aad: &[u8; SNP_GUEST_MSG_AAD_LEN],
        tag: &[u8; SNP_GCM_TAG_LEN],
        ciphertext: &[u8],
        plaintext_out: &mut [u8],
    ) -> Result<(), SnpAttestationError>;

    /// Permanently disables and volatile-zeroizes `VMPCK0` (matching Linux
    /// `snp_disable_vmpck`), invoked fail-closed on `FirmwareAeadOverflow`
    /// (`0x1D`) or ambiguous post-`VMGEXIT` protocol failures.
    fn disable(&mut self);
}

/// Shared 4 KiB `L0_SWIOTLB` page I/O backend for `SNP_GUEST_REQUEST`.
pub trait SnpGuestPageMem {
    /// Copies an encrypted 4 KiB request page into shared GPA `gpa`.
    fn write_shared_page(
        &mut self,
        gpa: u64,
        page: &[u8; SNP_GUEST_MSG_PAGE_SIZE],
    ) -> Result<(), SnpAttestationError>;

    /// Copies the entire 4 KiB response page from shared GPA `gpa` once into `out`.
    fn read_shared_page(
        &self,
        gpa: u64,
        out: &mut [u8; SNP_GUEST_MSG_PAGE_SIZE],
    ) -> Result<(), SnpAttestationError>;

    /// Volatile-zeroizes the shared 4 KiB page at `gpa`.
    fn scrub_shared_page(&mut self, gpa: u64) -> Result<(), SnpAttestationError>;
}

/// Validates that `req_gpa` and `rsp_gpa` are distinct 4 KiB-aligned pages
/// strictly inside `map.swiotlb` (§3.3 Invariant 4).
pub fn validate_guest_request_shared_pages(
    map: &StaticPartitionMap,
    req_gpa: u64,
    rsp_gpa: u64,
) -> Result<(), SnpAttestationError> {
    if req_gpa == rsp_gpa {
        return Err(SnpAttestationError::OverlappingSharedBuffers { req_gpa, rsp_gpa });
    }
    verify_shared_range_in_swiotlb(HpaRange::new(req_gpa, PAGE_SIZE), map)
        .map_err(|_| SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: req_gpa })?;
    verify_shared_range_in_swiotlb(HpaRange::new(rsp_gpa, PAGE_SIZE), map)
        .map_err(|_| SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: rsp_gpa })?;
    Ok(())
}

/// Stateful Partition 0 SEV-SNP attestation service owning the strictly
/// monotonic `VMPCK0` message sequence number, fail-closed `poisoned` latch,
/// `L0_SWIOTLB` bounce GPAs, and reusable off-stack staging buffers.
///
/// Storing `page_buf` (`4096` B) and `rsp_plain_buf` (`1216` B) directly inside
/// this service (placed in static/per-VM storage on bare metal) keeps `9.3 KiB`
/// off `cvm-hv`'s guard-flanked `16 KiB` `SYSCALL` entry stack
/// (`entry_area::STACK_SIZE`). Both buffers are volatile-scrubbed on both
/// success and error, and redacted from [`fmt::Debug`].
pub struct SnpAttestationService {
    next_seqno: u64,
    exhausted: bool,
    poisoned: bool,
    req_shared_gpa: u64,
    rsp_shared_gpa: u64,
    page_buf: [u8; SNP_GUEST_MSG_PAGE_SIZE],
    rsp_plain_buf: [u8; SNP_REPORT_RSP_LEN],
}

impl fmt::Debug for SnpAttestationService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnpAttestationService")
            .field("next_seqno", &self.next_seqno)
            .field("exhausted", &self.exhausted)
            .field("poisoned", &self.poisoned)
            .field("req_shared_gpa", &self.req_shared_gpa)
            .field("rsp_shared_gpa", &self.rsp_shared_gpa)
            .field("page_buf", &"[REDACTED]")
            .field("rsp_plain_buf", &"[REDACTED]")
            .finish()
    }
}

impl SnpAttestationService {
    /// Creates a service starting at [`DEFAULT_INITIAL_MSG_SEQNO`] (`1`) using
    /// validated `L0_SWIOTLB` pages `req_shared_gpa` and `rsp_shared_gpa`.
    pub fn new(
        map: &StaticPartitionMap,
        req_shared_gpa: u64,
        rsp_shared_gpa: u64,
    ) -> Result<Self, SnpAttestationError> {
        Self::with_initial_seqno(
            map,
            req_shared_gpa,
            rsp_shared_gpa,
            DEFAULT_INITIAL_MSG_SEQNO,
        )
    }

    /// Creates a service starting at an explicit non-zero `initial_seqno`.
    pub fn with_initial_seqno(
        map: &StaticPartitionMap,
        req_shared_gpa: u64,
        rsp_shared_gpa: u64,
        initial_seqno: u64,
    ) -> Result<Self, SnpAttestationError> {
        validate_guest_request_shared_pages(map, req_shared_gpa, rsp_shared_gpa)?;
        if initial_seqno == 0 || initial_seqno.checked_add(1).is_none() {
            return Err(SnpAttestationError::SeqnoExhausted);
        }
        Ok(Self {
            next_seqno: initial_seqno,
            exhausted: false,
            poisoned: false,
            req_shared_gpa,
            rsp_shared_gpa,
            page_buf: [0u8; SNP_GUEST_MSG_PAGE_SIZE],
            rsp_plain_buf: [0u8; SNP_REPORT_RSP_LEN],
        })
    }

    /// Returns the next `MSG_SEQNO` that will be assigned, or `None` if
    /// exhausted or permanently poisoned.
    #[must_use]
    pub const fn next_seqno(&self) -> Option<u64> {
        if self.exhausted || self.poisoned {
            None
        } else {
            Some(self.next_seqno)
        }
    }

    /// Returns `true` if `VMPCK0` has been permanently poisoned/disabled.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Fails closed by permanently disabling `VMPCK0` and rejecting future calls.
    fn poison<A: VmpckAead + ?Sized>(&mut self, aead: &mut A) {
        self.poisoned = true;
        self.exhausted = true;
        aead.disable();
    }

    /// Returns `(req_seqno, expected_rsp_seqno)` without advancing `next_seqno`.
    fn peek_seqno_pair(&mut self) -> Result<(u64, u64), SnpAttestationError> {
        if self.poisoned {
            return Err(SnpAttestationError::ChannelPoisoned);
        }
        if self.exhausted {
            return Err(SnpAttestationError::SeqnoExhausted);
        }
        let req_seqno = self.next_seqno;
        let Some(rsp_seqno) = req_seqno.checked_add(1) else {
            self.exhausted = true;
            return Err(SnpAttestationError::SeqnoExhausted);
        };
        Ok((req_seqno, rsp_seqno))
    }

    /// Advances `next_seqno` by `2` after the PSP processed `req_seqno`
    /// (marking exhausted on `u64` overflow without wrapping).
    fn commit_seqno_pair(&mut self, req_seqno: u64) {
        match req_seqno.checked_add(2) {
            Some(next) => self.next_seqno = next,
            None => self.exhausted = true,
        }
    }

    /// Requests a raw `1184`-byte SEV-SNP `ATTESTATION_REPORT` over `VMPCK0`
    /// for a validated [`AttestationReq`], enforcing Partition 0 caller-only,
    /// `StaticPartitionMap` + `p0_slice()` validity, §8.1 domain-tagged
    /// `REPORT_DATA`, `L0_SWIOTLB` confinement, exact `msg_seqno` sync with
    /// fail-closed `VMPCK0` poisoning, and volatile scrubbing on both success
    /// and error.
    ///
    /// **Sequence-number & poison policy (strict AES-256-GCM IV uniqueness):**
    /// - Pre-seal failures (`NotPartition0`, `ChannelPoisoned`, invalid map or
    ///   `L0_SWIOTLB`, invalid `AttestationReq`, `SeqnoExhausted`, `encode_le`,
    ///   and `aead.seal` returning `Err`) leave `next_seqno` unchanged and do
    ///   not poison (no IV/ciphertext was emitted).
    /// - Once `aead.seal` succeeds, the exact sealed request frame stays in
    ///   `self.page_buf`. Transient `HypervisorBusy` (`VMM_ERR_BUSY`) responses
    ///   are retried in place up to [`MAX_SNP_GUEST_BUSY_RETRIES`] times by
    ///   re-staging and re-sending those **identical** sealed bytes without
    ///   calling `aead.seal` again.
    /// - Exhausting `HypervisorBusy` retries, `HypervisorInvalidLen`, and
    ///   **every** post-seal failure (`write_shared_page`, pre-call
    ///   `scrub_shared_page`, `ghcb_write_request`, `vmgexit_ghcb`,
    ///   `GhcbResponseMissingBits`, `HypervisorError`, `FirmwareInvalidParam`,
    ///   `FirmwareAeadOverflow`, `FirmwareError`, `read_shared_page`,
    ///   `MalformedGuestMsgHeader`, `InvalidResponseSeqno`, `AeadAuthFailed`,
    ///   `MalformedReportResponse`, `ReportDataMismatch`) permanently poison
    ///   this service and invoke [`VmpckAead::disable`] so `(VMPCK0, req_seqno)`
    ///   can never be reused on a different plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn request_report<O, A, S>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        req: &AttestationReq,
        ops: &mut O,
        aead: &mut A,
        shared_mem: &mut S,
        report_out: &mut [u8; SNP_ATTESTATION_REPORT_LEN],
    ) -> Result<[u8; SNP_REPORT_DATA_LEN], SnpAttestationError>
    where
        O: SnpHardwareOps + ?Sized,
        A: VmpckAead + ?Sized,
        S: SnpGuestPageMem + ?Sized,
    {
        // 1. Strictly Partition 0 only — reject before touching seqno, VMPCK, GHCB, or SWIOTLB.
        if caller_partition_id != PARTITION0_ID {
            return Err(SnpAttestationError::NotPartition0 {
                caller_partition_id,
            });
        }

        // 2. Fail closed if VMPCK0 was already poisoned/disabled.
        if self.poisoned {
            return Err(SnpAttestationError::ChannelPoisoned);
        }

        // 3. Enforce map integrity, Partition 0 slice presence, and SWIOTLB confinement.
        map.validate().map_err(SnpError::from)?;
        if map.p0_slice().is_none() {
            return Err(SnpAttestationError::InvalidP0Buffer { gpa: 0, len: 0 });
        }
        validate_guest_request_shared_pages(map, self.req_shared_gpa, self.rsp_shared_gpa)?;

        // 4. Validate request and derive §8.1 domain-tagged REPORT_DATA.
        let mut report_data = report_data_for_req(req)?;

        // 5. Inspect `(req_seqno, expected_rsp_seqno)` without advancing yet.
        let (req_seqno, expected_rsp_seqno) = self.peek_seqno_pair()?;

        // 6. Execute protocol using off-stack `self.page_buf` (reused for request
        //    then response) and `self.rsp_plain_buf` so the 16 KiB SYSCALL stack
        //    holds only small headers/IV/AAD/tag locals.
        let mut req_plain = [0u8; SNP_REPORT_REQ_LEN];
        let mut hdr_bytes = [0u8; SNP_GUEST_MSG_HDR_LEN];
        let mut iv = [0u8; SNP_GCM_IV_LEN];
        let mut aad = [0u8; SNP_GUEST_MSG_AAD_LEN];
        let mut tag = [0u8; SNP_GCM_TAG_LEN];
        let mut should_poison = false;
        let mut vmgexit_succeeded = false;

        let req_shared_gpa = self.req_shared_gpa;
        let rsp_shared_gpa = self.rsp_shared_gpa;

        let outcome = (|| -> Result<(), SnpAttestationError> {
            let report_req = SnpReportReq::new_vmpl0(report_data);
            report_req.encode_le(&mut req_plain)?;

            let mut hdr = SnpGuestMsgHeader::new_vmpck0(
                req_seqno,
                SNP_MSG_REPORT_REQ,
                SNP_REPORT_REQ_LEN as u16,
            );
            hdr.encode_le(&mut hdr_bytes);
            iv = hdr.gcm_iv();
            aad.copy_from_slice(&hdr_bytes[SNP_GUEST_MSG_AAD_OFFSET..SNP_GUEST_MSG_HDR_LEN]);

            let ct_slice = &mut self.page_buf
                [SNP_GUEST_MSG_HDR_LEN..SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_REQ_LEN];
            tag = aead.seal(SNP_VMPCK0_INDEX, &iv, &aad, &req_plain, ct_slice)?;
            // From this point on, IV `req_seqno` has been used under `VMPCK0`.
            // Any non-retriable failure (or exhausted `BUSY` retries) MUST poison
            // `VMPCK0` so `(VMPCK0, req_seqno)` is never reused on new plaintext.
            hdr.authtag[..SNP_GCM_TAG_LEN].copy_from_slice(&tag);
            hdr.encode_le(&mut hdr_bytes);
            self.page_buf[..SNP_GUEST_MSG_HDR_LEN].copy_from_slice(&hdr_bytes);
            scrub_slice_volatile(&mut hdr_bytes);

            let mut busy_attempts = 0usize;
            loop {
                if let Err(err) = shared_mem.write_shared_page(req_shared_gpa, &self.page_buf) {
                    should_poison = true;
                    return Err(err);
                }
                if let Err(err) = shared_mem.scrub_shared_page(rsp_shared_gpa) {
                    should_poison = true;
                    return Err(err);
                }

                let mut ghcb_req = GhcbRequest::new(SVM_VMGEXIT_GUEST_REQUEST);
                ghcb_req.sw_exit_info_1 = req_shared_gpa;
                ghcb_req.sw_exit_info_2 = rsp_shared_gpa;
                ghcb_req.ghcb_protocol_version = GHCB_PROTOCOL_VERSION_MAX;
                if let Err(err) = ops.ghcb_write_request(&ghcb_req) {
                    should_poison = true;
                    return Err(err.into());
                }

                if let Err(err) = ops.vmgexit_ghcb() {
                    should_poison = true;
                    return Err(err.into());
                }

                let snap = ops.ghcb_read_snapshot();
                if let Err(err) =
                    snap.require_valid(SVM_VMGEXIT_GUEST_REQUEST, GHCB_OFF_SW_EXIT_INFO_2)
                {
                    should_poison = true;
                    return Err(err.into());
                }
                match check_guest_request_exit_info2(snap.sw_exit_info_2) {
                    Ok(()) => break,
                    Err(SnpAttestationError::HypervisorBusy) => {
                        if busy_attempts >= MAX_SNP_GUEST_BUSY_RETRIES {
                            should_poison = true;
                            return Err(SnpAttestationError::HypervisorBusy);
                        }
                        busy_attempts += 1;
                    }
                    Err(err) => {
                        should_poison = true;
                        return Err(err);
                    }
                }
            }

            // Done retrying: scrub request ciphertext before reusing `self.page_buf`.
            scrub_slice_volatile(&mut self.page_buf);

            // Single-read copy of the full 4 KiB response page before any inspection.
            if let Err(err) = shared_mem.read_shared_page(rsp_shared_gpa, &mut self.page_buf) {
                should_poison = true;
                return Err(err);
            }

            hdr_bytes.copy_from_slice(&self.page_buf[..SNP_GUEST_MSG_HDR_LEN]);
            let rsp_hdr = match SnpGuestMsgHeader::decode_and_validate_le(
                &hdr_bytes,
                SNP_MSG_REPORT_RSP,
                expected_rsp_seqno,
            ) {
                Ok(h) => h,
                Err(err) => {
                    should_poison = true;
                    return Err(err);
                }
            };
            if usize::from(rsp_hdr.msg_sz) != SNP_REPORT_RSP_LEN {
                should_poison = true;
                return Err(SnpAttestationError::MalformedReportResponse {
                    report_size: 0,
                    msg_sz: rsp_hdr.msg_sz,
                });
            }

            iv = rsp_hdr.gcm_iv();
            aad.copy_from_slice(&hdr_bytes[SNP_GUEST_MSG_AAD_OFFSET..SNP_GUEST_MSG_HDR_LEN]);
            tag = rsp_hdr.gcm_tag();
            scrub_slice_volatile(&mut hdr_bytes);

            let rsp_ct =
                &self.page_buf[SNP_GUEST_MSG_HDR_LEN..SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_RSP_LEN];
            if let Err(err) = aead.open(
                SNP_VMPCK0_INDEX,
                &iv,
                &aad,
                &tag,
                rsp_ct,
                &mut self.rsp_plain_buf,
            ) {
                should_poison = true;
                return Err(err);
            }

            if let Err(err) = decode_report_response(
                &self.rsp_plain_buf,
                rsp_hdr.msg_sz,
                &report_data,
                report_out,
            ) {
                should_poison = true;
                return Err(err);
            }
            vmgexit_succeeded = true;
            Ok(())
        })();

        // Unconditional volatile scrubbing on BOTH success and error paths.
        let scrub_req_res = shared_mem.scrub_shared_page(req_shared_gpa);
        let scrub_rsp_res = shared_mem.scrub_shared_page(rsp_shared_gpa);
        let scrub_ghcb_res = ops.ghcb_zeroize();

        scrub_slice_volatile(&mut req_plain);
        scrub_slice_volatile(&mut hdr_bytes);
        scrub_slice_volatile(&mut self.page_buf);
        scrub_slice_volatile(&mut self.rsp_plain_buf);
        scrub_slice_volatile(&mut iv);
        scrub_slice_volatile(&mut aad);
        scrub_slice_volatile(&mut tag);

        if should_poison {
            self.poison(aead);
        } else if vmgexit_succeeded {
            self.commit_seqno_pair(req_seqno);
        }

        if let Err(err) = outcome {
            scrub_slice_volatile(report_out);
            scrub_slice_volatile(&mut report_data);
            return Err(err);
        }
        scrub_req_res?;
        scrub_rsp_res?;
        scrub_ghcb_res?;
        Ok(report_data)
    }
}

fn validate_p0_range(
    map: &StaticPartitionMap,
    gpa: u64,
    byte_len: usize,
    align: usize,
    min_gpa: u64,
) -> Result<(), SnpAttestationError> {
    let p0 = map
        .p0_slice()
        .ok_or(SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len })?;
    if gpa < min_gpa {
        return Err(SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len });
    }
    if align > 1 && !(gpa as usize).is_multiple_of(align) {
        return Err(SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let len_u64 = u64::try_from(byte_len)
        .map_err(|_| SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len })?;
    let end = gpa
        .checked_add(len_u64)
        .ok_or(SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len })?;
    if end > p0.hpa.len {
        return Err(SnpAttestationError::InvalidP0Buffer { gpa, len: byte_len });
    }
    Ok(())
}

/// Decodes an [`AttestationReq`] from its 216-byte little-endian wire layout.
pub fn decode_attestation_req_le(bytes: &[u8; ATTESTATION_REQ_WIRE_LEN]) -> AttestationReq {
    let protocol_tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let hpke_pubkey_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let signing_pubkey_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let reserved0 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

    let mut hpke_pubkey = [0u8; ATTESTATION_MAX_PUBKEY_LEN];
    hpke_pubkey.copy_from_slice(&bytes[16..81]);

    let mut signing_pubkey = [0u8; ATTESTATION_MAX_PUBKEY_LEN];
    signing_pubkey.copy_from_slice(&bytes[81..146]);

    let mut reserved1 = [0u8; 6];
    reserved1.copy_from_slice(&bytes[146..152]);

    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&bytes[152..184]);

    let mut tls_exporter = [0u8; 32];
    tls_exporter.copy_from_slice(&bytes[184..216]);

    AttestationReq {
        protocol_tag,
        hpke_pubkey_len,
        signing_pubkey_len,
        reserved0,
        hpke_pubkey,
        signing_pubkey,
        reserved1,
        nonce,
        tls_exporter,
    }
}

/// Encodes an [`AttestationReq`] into its 216-byte little-endian wire layout.
pub fn encode_attestation_req_le(req: &AttestationReq, out: &mut [u8; ATTESTATION_REQ_WIRE_LEN]) {
    out[0..4].copy_from_slice(&req.protocol_tag.to_le_bytes());
    out[4..8].copy_from_slice(&req.hpke_pubkey_len.to_le_bytes());
    out[8..12].copy_from_slice(&req.signing_pubkey_len.to_le_bytes());
    out[12..16].copy_from_slice(&req.reserved0.to_le_bytes());
    out[16..81].copy_from_slice(&req.hpke_pubkey);
    out[81..146].copy_from_slice(&req.signing_pubkey);
    out[146..152].copy_from_slice(&req.reserved1);
    out[152..184].copy_from_slice(&req.nonce);
    out[184..216].copy_from_slice(&req.tls_exporter);
}

/// Encodes an [`AttestationRespHeader`] into its 80-byte little-endian wire layout.
pub fn encode_attestation_resp_hdr_le(
    hdr: &AttestationRespHeader,
    out: &mut [u8; ATTESTATION_RESP_HDR_WIRE_LEN],
) {
    out[0..4].copy_from_slice(&hdr.tee_kind.to_le_bytes());
    out[4..8].copy_from_slice(&hdr.protocol_tag.to_le_bytes());
    out[8..12].copy_from_slice(&hdr.evidence_len.to_le_bytes());
    out[12..16].copy_from_slice(&hdr.reserved.to_le_bytes());
    out[16..80].copy_from_slice(&hdr.report_data);
}

/// Handles `P0Call::GetAttestationReport { req_gpa, resp_gpa, resp_cap }` for
/// Partition 0 using [`SnpAttestationService`].
#[allow(clippy::too_many_arguments)]
pub fn handle_get_snp_attestation_report<O, A, S, P>(
    service: &mut SnpAttestationService,
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    p0_rodata_end: u64,
    req_gpa: u64,
    resp_gpa: u64,
    resp_cap: u32,
    ops: &mut O,
    aead: &mut A,
    shared_mem: &mut S,
    p0_mem: &mut P,
) -> Result<usize, SnpAttestationError>
where
    O: SnpHardwareOps + ?Sized,
    A: VmpckAead + ?Sized,
    S: SnpGuestPageMem + ?Sized,
    P: P0MemIo + ?Sized,
{
    if caller_partition_id != PARTITION0_ID {
        return Err(SnpAttestationError::NotPartition0 {
            caller_partition_id,
        });
    }
    let resp_cap_usize =
        usize::try_from(resp_cap).map_err(|_| SnpAttestationError::InvalidP0Buffer {
            gpa: resp_gpa,
            len: resp_cap as usize,
        })?;
    if resp_cap_usize < SNP_ATTESTATION_RESP_TOTAL_LEN {
        return Err(SnpAttestationError::InvalidP0Buffer {
            gpa: resp_gpa,
            len: resp_cap_usize,
        });
    }

    validate_p0_range(
        map,
        req_gpa,
        ATTESTATION_REQ_WIRE_LEN,
        align_of::<AttestationReq>(),
        0,
    )?;
    validate_p0_range(
        map,
        resp_gpa,
        resp_cap_usize,
        align_of::<AttestationRespHeader>(),
        p0_rodata_end,
    )?;

    // Reject overlapping request and response buffers in Partition 0 RAM.
    let req_end = req_gpa.checked_add(ATTESTATION_REQ_WIRE_LEN as u64).ok_or(
        SnpAttestationError::InvalidP0Buffer {
            gpa: req_gpa,
            len: ATTESTATION_REQ_WIRE_LEN,
        },
    )?;
    let resp_end = resp_gpa.checked_add(resp_cap_usize as u64).ok_or(
        SnpAttestationError::InvalidP0Buffer {
            gpa: resp_gpa,
            len: resp_cap_usize,
        },
    )?;
    if req_gpa < resp_end && resp_gpa < req_end {
        return Err(SnpAttestationError::OverlappingP0Buffers { req_gpa, resp_gpa });
    }

    // Single-pass copy of AttestationReq from Partition 0 memory.
    let mut req_bytes = [0u8; ATTESTATION_REQ_WIRE_LEN];
    p0_mem
        .read_p0_bytes(req_gpa, &mut req_bytes)
        .map_err(SnpAttestationError::P0Mem)?;
    let req = decode_attestation_req_le(&req_bytes);
    scrub_slice_volatile(&mut req_bytes);

    let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
    let report_data = service.request_report(
        map,
        caller_partition_id,
        &req,
        ops,
        aead,
        shared_mem,
        &mut report,
    )?;

    let resp_hdr = AttestationRespHeader {
        tee_kind: TeeKind::SevSnp.as_u32(),
        protocol_tag: req.protocol_tag,
        evidence_len: SNP_ATTESTATION_REPORT_LEN as u32,
        reserved: 0,
        report_data,
    };
    let mut hdr_bytes = [0u8; ATTESTATION_RESP_HDR_WIRE_LEN];
    encode_attestation_resp_hdr_le(&resp_hdr, &mut hdr_bytes);

    // Commit report payload FIRST and AttestationRespHeader LAST so a partial
    // write fault never leaves a valid header over stale/unwritten bytes.
    let write_res = resp_gpa
        .checked_add(ATTESTATION_RESP_HDR_WIRE_LEN as u64)
        .ok_or(SnpAttestationError::InvalidP0Buffer {
            gpa: resp_gpa,
            len: SNP_ATTESTATION_RESP_TOTAL_LEN,
        })
        .and_then(|off| {
            p0_mem
                .write_p0_bytes(off, &report)
                .map_err(SnpAttestationError::P0Mem)
        })
        .and_then(|()| {
            p0_mem
                .write_p0_bytes(resp_gpa, &hdr_bytes)
                .map_err(SnpAttestationError::P0Mem)
        });

    scrub_slice_volatile(&mut hdr_bytes);
    scrub_slice_volatile(&mut report);
    write_res?;

    Ok(SNP_ATTESTATION_RESP_TOTAL_LEN)
}

/// [`P0ExtensionHandler`] adapter wiring `P0Call::GetAttestationReport` (`0x0100`)
/// into `p0_gate::dispatch_p0_call`, delegating all other calls to `inner`.
pub struct SnpAttestationExtHandler<
    'a,
    O: SnpHardwareOps + ?Sized,
    A: VmpckAead + ?Sized,
    S: SnpGuestPageMem + ?Sized,
    P: P0MemIo + ?Sized,
    E: P0ExtensionHandler + ?Sized = NoP0Extension,
> {
    service: &'a mut SnpAttestationService,
    map: &'a StaticPartitionMap,
    p0_rodata_end: u64,
    ops: &'a mut O,
    aead: &'a mut A,
    shared_mem: &'a mut S,
    p0_mem: &'a mut P,
    inner: &'a mut E,
}

impl<
        'a,
        O: SnpHardwareOps + ?Sized,
        A: VmpckAead + ?Sized,
        S: SnpGuestPageMem + ?Sized,
        P: P0MemIo + ?Sized,
        E: P0ExtensionHandler + ?Sized,
    > SnpAttestationExtHandler<'a, O, A, S, P, E>
{
    /// Constructs a new [`SnpAttestationExtHandler`] wrapping `inner`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        service: &'a mut SnpAttestationService,
        map: &'a StaticPartitionMap,
        p0_rodata_end: u64,
        ops: &'a mut O,
        aead: &'a mut A,
        shared_mem: &'a mut S,
        p0_mem: &'a mut P,
        inner: &'a mut E,
    ) -> Self {
        Self {
            service,
            map,
            p0_rodata_end,
            ops,
            aead,
            shared_mem,
            p0_mem,
            inner,
        }
    }
}

impl<
        O: SnpHardwareOps + ?Sized,
        A: VmpckAead + ?Sized,
        S: SnpGuestPageMem + ?Sized,
        P: P0MemIo + ?Sized,
        E: P0ExtensionHandler + ?Sized,
    > P0ExtensionHandler for SnpAttestationExtHandler<'_, O, A, S, P, E>
{
    fn handle_extension(&mut self, worker_id: u16, call: P0Call) -> Option<HypercallResult> {
        match call {
            P0Call::GetAttestationReport {
                req_gpa,
                resp_gpa,
                resp_cap,
            } => {
                match handle_get_snp_attestation_report(
                    self.service,
                    self.map,
                    PARTITION0_ID, // dispatch_p0_call already enforced caller == 0
                    self.p0_rodata_end,
                    req_gpa,
                    resp_gpa,
                    resp_cap,
                    self.ops,
                    self.aead,
                    self.shared_mem,
                    self.p0_mem,
                ) {
                    Ok(total_len) => Some(HypercallResult::with_outputs(
                        HvStatus::Ok,
                        total_len as u64,
                        0,
                        0,
                    )),
                    Err(err) => Some(HypercallResult::status(err.into())),
                }
            }
            other => self.inner.handle_extension(worker_id, other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events_timer::AtomicVcpuSharedState;
    use crate::p0_gate::{
        dispatch_p0_call, ActiveUserTracker, EventIpiSender, P0GateError, SnapAckQueueTable,
    };
    use crate::partition_map::{HV_CODE_DATA_SIZE, SWIOTLB_DEFAULT_SIZE};
    use crate::smp::CpuidResult;
    use crate::snp::{GhcbResponseSnapshot, PvalidateHwResult, PvalidatePageSize};
    use crate::syscall::HypercallRegs;
    use hv_abi::p0::P0CallNumber;

    const BASE_HPA: u64 = 0x0020_0000;
    const SWIOTLB_BASE: u64 = BASE_HPA + HV_CODE_DATA_SIZE;
    const SWIOTLB_LEN: u64 = SWIOTLB_DEFAULT_SIZE;
    const REQ_SHARED_GPA: u64 = SWIOTLB_BASE + PAGE_SIZE;
    const RSP_SHARED_GPA: u64 = SWIOTLB_BASE + 2 * PAGE_SIZE;
    const P0_RODATA_END: u64 = 0x2000;
    const P0_RAM_LEN: u64 = 0x1_0000;

    fn test_map() -> StaticPartitionMap {
        let map = StaticPartitionMap::reference_64_agent_layout(BASE_HPA);
        map.validate().unwrap();
        map
    }

    fn sample_req(tag: AttestationProtocolTag) -> AttestationReq {
        let mut req = AttestationReq {
            protocol_tag: tag.as_u32(),
            hpke_pubkey_len: 32,
            signing_pubkey_len: 32,
            nonce: [0xA5; 32],
            tls_exporter: [0x5A; 32],
            ..AttestationReq::default()
        };
        req.hpke_pubkey[..32].copy_from_slice(&[0x11; 32]);
        req.signing_pubkey[..32].copy_from_slice(&[0x22; 32]);
        req
    }

    /// Deterministic keyed stream cipher + keyed MAC mock for unit testing VMPCK AEAD.
    #[derive(Clone)]
    struct MockVmpckAead {
        key: [u8; SNP_VMPCK_KEY_LEN],
        seal_calls: usize,
        open_calls: usize,
        disable_calls: usize,
        fail_seal: bool,
        fail_open: bool,
    }

    impl MockVmpckAead {
        fn new(key: [u8; SNP_VMPCK_KEY_LEN]) -> Self {
            Self {
                key,
                seal_calls: 0,
                open_calls: 0,
                disable_calls: 0,
                fail_seal: false,
                fail_open: false,
            }
        }

        fn keystream_byte(&self, vmpck_idx: u8, iv: &[u8; SNP_GCM_IV_LEN], i: usize) -> u8 {
            self.key[i % SNP_VMPCK_KEY_LEN]
                ^ iv[i % SNP_GCM_IV_LEN]
                ^ vmpck_idx.wrapping_mul(17)
                ^ (i as u8).wrapping_mul(31)
        }

        fn compute_tag(
            &self,
            vmpck_idx: u8,
            iv: &[u8; SNP_GCM_IV_LEN],
            aad: &[u8; SNP_GUEST_MSG_AAD_LEN],
            ct: &[u8],
        ) -> [u8; SNP_GCM_TAG_LEN] {
            let mut hasher = Sha512::new();
            hasher.update(b"mock-vmpck-tag");
            hasher.update(&[vmpck_idx]);
            hasher.update(&self.key);
            hasher.update(iv);
            hasher.update(aad);
            hasher.update(&(ct.len() as u64).to_le_bytes());
            hasher.update(ct);
            let digest = hasher.finalize();
            let mut tag = [0u8; SNP_GCM_TAG_LEN];
            tag.copy_from_slice(&digest[..SNP_GCM_TAG_LEN]);
            tag
        }
    }

    impl VmpckAead for MockVmpckAead {
        fn seal(
            &mut self,
            vmpck_idx: u8,
            iv: &[u8; SNP_GCM_IV_LEN],
            aad: &[u8; SNP_GUEST_MSG_AAD_LEN],
            plaintext: &[u8],
            ciphertext_out: &mut [u8],
        ) -> Result<[u8; SNP_GCM_TAG_LEN], SnpAttestationError> {
            self.seal_calls += 1;
            if self.fail_seal || plaintext.len() != ciphertext_out.len() {
                return Err(SnpAttestationError::AeadAuthFailed);
            }
            for (i, (&p, c)) in plaintext.iter().zip(ciphertext_out.iter_mut()).enumerate() {
                *c = p ^ self.keystream_byte(vmpck_idx, iv, i);
            }
            Ok(self.compute_tag(vmpck_idx, iv, aad, ciphertext_out))
        }

        fn open(
            &mut self,
            vmpck_idx: u8,
            iv: &[u8; SNP_GCM_IV_LEN],
            aad: &[u8; SNP_GUEST_MSG_AAD_LEN],
            tag: &[u8; SNP_GCM_TAG_LEN],
            ciphertext: &[u8],
            plaintext_out: &mut [u8],
        ) -> Result<(), SnpAttestationError> {
            self.open_calls += 1;
            if self.fail_open || ciphertext.len() != plaintext_out.len() {
                return Err(SnpAttestationError::AeadAuthFailed);
            }
            let expected = self.compute_tag(vmpck_idx, iv, aad, ciphertext);
            if !ct_eq_bytes(&expected, tag) {
                return Err(SnpAttestationError::AeadAuthFailed);
            }
            for (i, (&c, p)) in ciphertext.iter().zip(plaintext_out.iter_mut()).enumerate() {
                *p = c ^ self.keystream_byte(vmpck_idx, iv, i);
            }
            Ok(())
        }

        fn disable(&mut self) {
            self.disable_calls += 1;
            scrub_slice_volatile(&mut self.key);
        }
    }

    struct MockSharedMem {
        req_page: [u8; SNP_GUEST_MSG_PAGE_SIZE],
        rsp_page: [u8; SNP_GUEST_MSG_PAGE_SIZE],
        req_scrubs: usize,
        rsp_scrubs: usize,
        writes: usize,
        reads: usize,
        fail_write: bool,
        fail_read: bool,
    }

    impl MockSharedMem {
        fn new() -> Self {
            Self {
                req_page: [0u8; SNP_GUEST_MSG_PAGE_SIZE],
                rsp_page: [0u8; SNP_GUEST_MSG_PAGE_SIZE],
                req_scrubs: 0,
                rsp_scrubs: 0,
                writes: 0,
                reads: 0,
                fail_write: false,
                fail_read: false,
            }
        }

        fn page_mut(&mut self, gpa: u64) -> Option<&mut [u8; SNP_GUEST_MSG_PAGE_SIZE]> {
            if gpa == REQ_SHARED_GPA {
                Some(&mut self.req_page)
            } else if gpa == RSP_SHARED_GPA {
                Some(&mut self.rsp_page)
            } else {
                None
            }
        }
    }

    impl SnpGuestPageMem for MockSharedMem {
        fn write_shared_page(
            &mut self,
            gpa: u64,
            page: &[u8; SNP_GUEST_MSG_PAGE_SIZE],
        ) -> Result<(), SnpAttestationError> {
            self.writes += 1;
            if self.fail_write {
                return Err(SnpAttestationError::SharedPageIoFailed { gpa });
            }
            let dst = self
                .page_mut(gpa)
                .ok_or(SnpAttestationError::SharedBufferOutsideSwiotlb { gpa })?;
            dst.copy_from_slice(page);
            Ok(())
        }

        fn read_shared_page(
            &self,
            gpa: u64,
            out: &mut [u8; SNP_GUEST_MSG_PAGE_SIZE],
        ) -> Result<(), SnpAttestationError> {
            let _ = self.reads;
            if self.fail_read {
                return Err(SnpAttestationError::SharedPageIoFailed { gpa });
            }
            if gpa == REQ_SHARED_GPA {
                out.copy_from_slice(&self.req_page);
                Ok(())
            } else if gpa == RSP_SHARED_GPA {
                out.copy_from_slice(&self.rsp_page);
                Ok(())
            } else {
                Err(SnpAttestationError::SharedBufferOutsideSwiotlb { gpa })
            }
        }

        fn scrub_shared_page(&mut self, gpa: u64) -> Result<(), SnpAttestationError> {
            if gpa == REQ_SHARED_GPA {
                self.req_scrubs += 1;
                self.req_page.fill(0);
                Ok(())
            } else if gpa == RSP_SHARED_GPA {
                self.rsp_scrubs += 1;
                self.rsp_page.fill(0);
                Ok(())
            } else {
                Err(SnpAttestationError::SharedBufferOutsideSwiotlb { gpa })
            }
        }
    }

    struct MockPspOps {
        aead: MockVmpckAead,
        last_req: Option<GhcbRequest>,
        vmgexit_calls: usize,
        ghcb_zeroizes: usize,
        exit_info2: u64,
        active_exit_info2: u64,
        busy_remaining: usize,
        omit_info2_valid: bool,
        fail_vmgexit: bool,
        fail_ghcb_write: bool,
        /// Optional hook transforming the decrypted request into a response page.
        response_mode: ResponseMode,
        last_req_page: [u8; SNP_GUEST_MSG_PAGE_SIZE],
        seen_req_frames: [[u8; SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_REQ_LEN]; 2],
        seen_req_count: usize,
        pending_rsp_page: [u8; SNP_GUEST_MSG_PAGE_SIZE],
    }

    #[derive(Clone, Copy)]
    enum ResponseMode {
        Valid,
        BadSeqno(u64),
        BadMsgType(u8),
        BadMsgVersion(u8),
        BadAuthtag,
        TruncatedMsgSz(u16),
        OversizedReportSize(u32),
        TruncatedReportSize(u32),
        NonzeroRspReserved,
        FirmwareStatus(u32),
        WrongReportData,
        NonzeroHeaderReserved,
        WrongVmpck(u8),
    }

    impl MockPspOps {
        fn new(key: [u8; SNP_VMPCK_KEY_LEN]) -> Self {
            Self {
                aead: MockVmpckAead::new(key),
                last_req: None,
                vmgexit_calls: 0,
                ghcb_zeroizes: 0,
                exit_info2: 0,
                active_exit_info2: 0,
                busy_remaining: 0,
                omit_info2_valid: false,
                fail_vmgexit: false,
                fail_ghcb_write: false,
                response_mode: ResponseMode::Valid,
                last_req_page: [0u8; SNP_GUEST_MSG_PAGE_SIZE],
                seen_req_frames: [[0u8; SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_REQ_LEN]; 2],
                seen_req_count: 0,
                pending_rsp_page: [0u8; SNP_GUEST_MSG_PAGE_SIZE],
            }
        }

        fn process_guest_request(&mut self, shared: &mut MockSharedMem) {
            self.last_req_page.copy_from_slice(&shared.req_page);
            if self.seen_req_count < self.seen_req_frames.len() {
                self.seen_req_frames[self.seen_req_count].copy_from_slice(
                    &shared.req_page[..SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_REQ_LEN],
                );
                self.seen_req_count += 1;
            }
            if self.busy_remaining > 0 {
                self.busy_remaining -= 1;
                self.active_exit_info2 = u64::from(SNP_GUEST_VMM_ERR_BUSY) << 32;
                // Simulate hostile L0 corrupting the shared request page on BUSY
                // to verify the guest re-stages the identical sealed bytes.
                shared.req_page[SNP_GUEST_MSG_HDR_LEN] ^= 0xFF;
                return;
            }
            self.active_exit_info2 = self.exit_info2;
            if self.exit_info2 != 0 || self.fail_vmgexit {
                return;
            }
            let mut req_hdr_bytes = [0u8; SNP_GUEST_MSG_HDR_LEN];
            req_hdr_bytes.copy_from_slice(&shared.req_page[..SNP_GUEST_MSG_HDR_LEN]);
            let seq = u64::from_le_bytes(req_hdr_bytes[0x20..0x28].try_into().unwrap());
            let req_hdr =
                SnpGuestMsgHeader::decode_and_validate_le(&req_hdr_bytes, SNP_MSG_REPORT_REQ, seq)
                    .expect("valid outgoing MSG_REPORT_REQ header");
            let mut req_aad = [0u8; SNP_GUEST_MSG_AAD_LEN];
            req_aad
                .copy_from_slice(&req_hdr_bytes[SNP_GUEST_MSG_AAD_OFFSET..SNP_GUEST_MSG_HDR_LEN]);
            let mut req_plain = [0u8; SNP_REPORT_REQ_LEN];
            self.aead
                .open(
                    req_hdr.msg_vmpck,
                    &req_hdr.gcm_iv(),
                    &req_aad,
                    &req_hdr.gcm_tag(),
                    &shared.req_page
                        [SNP_GUEST_MSG_HDR_LEN..SNP_GUEST_MSG_HDR_LEN + SNP_REPORT_REQ_LEN],
                    &mut req_plain,
                )
                .expect("valid outgoing AEAD tag");
            let parsed = SnpReportReq::decode_le(&req_plain).expect("valid MSG_REPORT_REQ payload");

            // Build plaintext MSG_REPORT_RSP.
            let mut rsp_plain = [0u8; SNP_REPORT_RSP_LEN];
            let fw_status = match self.response_mode {
                ResponseMode::FirmwareStatus(s) => s,
                _ => SNP_GUEST_FW_ERR_OK,
            };
            let report_size = match self.response_mode {
                ResponseMode::OversizedReportSize(sz) => sz,
                ResponseMode::TruncatedReportSize(sz) => sz,
                _ => SNP_ATTESTATION_REPORT_LEN as u32,
            };
            rsp_plain[0x00..0x04].copy_from_slice(&fw_status.to_le_bytes());
            rsp_plain[0x04..0x08].copy_from_slice(&report_size.to_le_bytes());
            if matches!(self.response_mode, ResponseMode::NonzeroRspReserved) {
                rsp_plain[0x0F] = 1;
            }
            // Populate deterministic report marker + REPORT_DATA at offset 0x50.
            let rep = &mut rsp_plain[SNP_REPORT_RSP_HDR_LEN..SNP_REPORT_RSP_LEN];
            rep[0..4].copy_from_slice(&2u32.to_le_bytes()); // report version 2
            rep[SNP_REPORT_DATA_OFFSET_IN_REPORT..SNP_REPORT_DATA_OFFSET_IN_REPORT + 64]
                .copy_from_slice(&parsed.user_data);
            if matches!(self.response_mode, ResponseMode::WrongReportData) {
                rep[SNP_REPORT_DATA_OFFSET_IN_REPORT] ^= 0xFF;
            }
            rep[SNP_ATTESTATION_REPORT_LEN - 1] = 0xEE;

            let rsp_seq = match self.response_mode {
                ResponseMode::BadSeqno(s) => s,
                _ => req_hdr.msg_seqno + 1,
            };
            let rsp_type = match self.response_mode {
                ResponseMode::BadMsgType(t) => t,
                _ => SNP_MSG_REPORT_RSP,
            };
            let rsp_ver = match self.response_mode {
                ResponseMode::BadMsgVersion(v) => v,
                _ => SNP_MSG_REPORT_VERSION,
            };
            let rsp_sz = match self.response_mode {
                ResponseMode::TruncatedMsgSz(sz) => sz,
                _ => SNP_REPORT_RSP_LEN as u16,
            };
            let rsp_vmpck = match self.response_mode {
                ResponseMode::WrongVmpck(v) => v,
                _ => SNP_VMPCK0_INDEX,
            };

            let mut rsp_hdr = SnpGuestMsgHeader::new_vmpck0(rsp_seq, rsp_type, rsp_sz);
            rsp_hdr.msg_version = rsp_ver;
            rsp_hdr.msg_vmpck = rsp_vmpck;
            let mut rsp_hdr_bytes = [0u8; SNP_GUEST_MSG_HDR_LEN];
            rsp_hdr.encode_le(&mut rsp_hdr_bytes);
            if matches!(self.response_mode, ResponseMode::NonzeroHeaderReserved) {
                rsp_hdr_bytes[0x39] = 0x01;
            }
            let mut rsp_aad = [0u8; SNP_GUEST_MSG_AAD_LEN];
            rsp_aad
                .copy_from_slice(&rsp_hdr_bytes[SNP_GUEST_MSG_AAD_OFFSET..SNP_GUEST_MSG_HDR_LEN]);

            let enc_len = usize::from(rsp_sz).min(SNP_REPORT_RSP_LEN);
            let mut rsp_page = [0u8; SNP_GUEST_MSG_PAGE_SIZE];
            let mut tag = self
                .aead
                .seal(
                    rsp_vmpck,
                    &rsp_hdr.gcm_iv(),
                    &rsp_aad,
                    &rsp_plain[..enc_len],
                    &mut rsp_page[SNP_GUEST_MSG_HDR_LEN..SNP_GUEST_MSG_HDR_LEN + enc_len],
                )
                .expect("mock PSP seal");
            if matches!(self.response_mode, ResponseMode::BadAuthtag) {
                tag[0] ^= 0x80;
            }
            rsp_hdr_bytes[..SNP_GCM_TAG_LEN].copy_from_slice(&tag);
            rsp_page[..SNP_GUEST_MSG_HDR_LEN].copy_from_slice(&rsp_hdr_bytes);
            self.pending_rsp_page.copy_from_slice(&rsp_page);
            shared.rsp_page.copy_from_slice(&rsp_page);
        }
    }

    // Tests use HarnessOps + RefCell so mock wiring stays 100% safe Rust.
    struct MockOpsOnly {
        last_req: Option<GhcbRequest>,
        vmgexit_calls: usize,
        ghcb_zeroizes: usize,
        exit_info2: u64,
        omit_info2_valid: bool,
        fail_vmgexit: bool,
    }

    impl MockOpsOnly {
        fn new() -> Self {
            Self {
                last_req: None,
                vmgexit_calls: 0,
                ghcb_zeroizes: 0,
                exit_info2: 0,
                omit_info2_valid: false,
                fail_vmgexit: false,
            }
        }
    }

    impl SnpHardwareOps for MockOpsOnly {
        fn cpuid(&self, _leaf: u32, _subleaf: u32) -> CpuidResult {
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
        fn rdmsr(&mut self, _msr: u32) -> Result<u64, SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn wrmsr(&mut self, _msr: u32, _val: u64) -> Result<(), SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn pvalidate(
            &mut self,
            _gpa: u64,
            _size: PvalidatePageSize,
            _validate: bool,
        ) -> PvalidateHwResult {
            PvalidateHwResult::ok()
        }
        fn vmgexit_msr(&mut self, _req: u64) -> Result<u64, SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError> {
            self.last_req = Some(*req);
            Ok(())
        }
        fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
            self.vmgexit_calls += 1;
            if self.fail_vmgexit {
                Err(SnpError::GhcbNotInitialized)
            } else {
                Ok(())
            }
        }
        fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
            let mut snap = GhcbResponseSnapshot {
                sw_exit_info_2: self.exit_info2,
                ..GhcbResponseSnapshot::default()
            };
            if !self.omit_info2_valid {
                let bit = GHCB_OFF_SW_EXIT_INFO_2 / 8;
                snap.valid_bitmap[bit / 8] |= 1u8 << (bit & 7);
            }
            snap
        }
        fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
            self.ghcb_zeroizes += 1;
            Ok(())
        }
        fn zeroize_range(&mut self, _range: HpaRange) -> Result<(), SnpError> {
            Ok(())
        }
    }

    // Use a RefCell-free shared-page wrapper so tests stay 100% safe Rust.
    struct HostHarness {
        psp: core::cell::RefCell<MockPspOps>,
    }

    struct HarnessOps<'a> {
        h: &'a HostHarness,
        shared: &'a core::cell::RefCell<MockSharedMem>,
    }

    struct HarnessShared<'a> {
        shared: &'a core::cell::RefCell<MockSharedMem>,
    }

    impl SnpGuestPageMem for HarnessShared<'_> {
        fn write_shared_page(
            &mut self,
            gpa: u64,
            page: &[u8; SNP_GUEST_MSG_PAGE_SIZE],
        ) -> Result<(), SnpAttestationError> {
            self.shared.borrow_mut().write_shared_page(gpa, page)
        }
        fn read_shared_page(
            &self,
            gpa: u64,
            out: &mut [u8; SNP_GUEST_MSG_PAGE_SIZE],
        ) -> Result<(), SnpAttestationError> {
            self.shared.borrow().read_shared_page(gpa, out)
        }
        fn scrub_shared_page(&mut self, gpa: u64) -> Result<(), SnpAttestationError> {
            self.shared.borrow_mut().scrub_shared_page(gpa)
        }
    }

    impl SnpHardwareOps for HarnessOps<'_> {
        fn cpuid(&self, _leaf: u32, _subleaf: u32) -> CpuidResult {
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
        fn rdmsr(&mut self, _msr: u32) -> Result<u64, SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn wrmsr(&mut self, _msr: u32, _val: u64) -> Result<(), SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn pvalidate(
            &mut self,
            _gpa: u64,
            _size: PvalidatePageSize,
            _validate: bool,
        ) -> PvalidateHwResult {
            PvalidateHwResult::ok()
        }
        fn vmgexit_msr(&mut self, _req: u64) -> Result<u64, SnpError> {
            Err(SnpError::GhcbNotInitialized)
        }
        fn ghcb_write_request(&mut self, req: &GhcbRequest) -> Result<(), SnpError> {
            let mut psp = self.h.psp.borrow_mut();
            if psp.fail_ghcb_write {
                return Err(SnpError::GhcbNotInitialized);
            }
            psp.last_req = Some(*req);
            Ok(())
        }
        fn vmgexit_ghcb(&mut self) -> Result<(), SnpError> {
            let mut psp = self.h.psp.borrow_mut();
            psp.vmgexit_calls += 1;
            psp.process_guest_request(&mut self.shared.borrow_mut());
            if psp.fail_vmgexit {
                Err(SnpError::GhcbNotInitialized)
            } else {
                Ok(())
            }
        }
        fn ghcb_read_snapshot(&self) -> GhcbResponseSnapshot {
            let psp = self.h.psp.borrow();
            let mut snap = GhcbResponseSnapshot {
                sw_exit_info_2: psp.active_exit_info2,
                ..GhcbResponseSnapshot::default()
            };
            if !psp.omit_info2_valid {
                let bit = GHCB_OFF_SW_EXIT_INFO_2 / 8;
                snap.valid_bitmap[bit / 8] |= 1u8 << (bit & 7);
            }
            snap
        }
        fn ghcb_zeroize(&mut self) -> Result<(), SnpError> {
            self.h.psp.borrow_mut().ghcb_zeroizes += 1;
            Ok(())
        }
        fn zeroize_range(&mut self, _range: HpaRange) -> Result<(), SnpError> {
            Ok(())
        }
    }

    struct MockP0Mem {
        ram: [u8; P0_RAM_LEN as usize],
        fail_read: bool,
        fail_write: bool,
        fail_write_at: Option<u64>,
        write_order: [u64; 8],
        write_count: usize,
    }

    impl MockP0Mem {
        fn new() -> Self {
            Self {
                ram: [0u8; P0_RAM_LEN as usize],
                fail_read: false,
                fail_write: false,
                fail_write_at: None,
                write_order: [0; 8],
                write_count: 0,
            }
        }
    }

    impl P0MemIo for MockP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            if self.fail_read {
                return Err(HvStatus::Efault);
            }
            let start = gpa as usize;
            let end = start.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            let src = self.ram.get(start..end).ok_or(HvStatus::Efault)?;
            dst.copy_from_slice(src);
            Ok(())
        }
        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            if self.fail_write || self.fail_write_at == Some(gpa) {
                return Err(HvStatus::Efault);
            }
            let start = gpa as usize;
            let end = start.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            let dst = self.ram.get_mut(start..end).ok_or(HvStatus::Efault)?;
            dst.copy_from_slice(src);
            if self.write_count < self.write_order.len() {
                self.write_order[self.write_count] = gpa;
                self.write_count += 1;
            }
            Ok(())
        }
    }

    struct NoopEventIpi;
    impl EventIpiSender for NoopEventIpi {
        fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
            Ok(())
        }
    }

    fn hex(bytes: &[u8]) -> [u8; 128] {
        const TABLE: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 128];
        for (i, &b) in bytes.iter().enumerate() {
            out[i * 2] = TABLE[(b >> 4) as usize];
            out[i * 2 + 1] = TABLE[(b & 0xF) as usize];
        }
        out
    }

    #[test]
    fn sha512_matches_fips_180_4_vectors() {
        let empty = Sha512::new();
        let d_empty = empty.finalize();
        assert_eq!(
            &hex(&d_empty)[..],
            b"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );

        let mut h_abc = Sha512::new();
        h_abc.update(b"abc");
        let d_abc = h_abc.finalize();
        assert_eq!(
            &hex(&d_abc)[..],
            b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // Two-block 112-byte FIPS 180-4 test vector.
        let mut h_multi = Sha512::new();
        h_multi.update(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu");
        let d_multi = h_multi.finalize();
        assert_eq!(
            &hex(&d_multi)[..],
            b"8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn domain_tagged_report_data_separates_kms_and_coord_tags() {
        let kms_req = sample_req(AttestationProtocolTag::P0KmsV1);
        let coord_req = sample_req(AttestationProtocolTag::P0CoordV1);
        let d_kms = report_data_for_req(&kms_req).unwrap();
        let d_coord = report_data_for_req(&coord_req).unwrap();
        assert_ne!(d_kms, d_coord);

        // Verify exact byte-for-byte formula:
        // SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)
        let mut manual = Sha512::new();
        manual.update(b"skyuos/p0-kms/v1");
        manual.update(&32u32.to_le_bytes());
        manual.update(&[0x11; 32]);
        manual.update(&32u32.to_le_bytes());
        manual.update(&[0x22; 32]);
        manual.update(&[0xA5; 32]);
        manual.update(&[0x5A; 32]);
        assert_eq!(d_kms, manual.finalize());
    }

    #[test]
    fn rejects_non_partition0_before_touching_seqno_vmpck_or_swiotlb() {
        let map = test_map();
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let mut ops = MockOpsOnly::new();
        let mut aead = MockVmpckAead::new([0x42; 32]);
        let mut shared = MockSharedMem::new();
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        for agent_id in [1u16, 2, 64, u16::MAX] {
            let err = svc
                .request_report(
                    &map,
                    agent_id,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared,
                    &mut report,
                )
                .unwrap_err();
            assert_eq!(
                err,
                SnpAttestationError::NotPartition0 {
                    caller_partition_id: agent_id
                }
            );
            assert_eq!(HvStatus::from(err), HvStatus::Eperm);
        }
        assert_eq!(svc.next_seqno(), Some(1));
        assert_eq!(aead.seal_calls, 0);
        assert_eq!(aead.open_calls, 0);
        assert_eq!(ops.vmgexit_calls, 0);
        assert_eq!(shared.writes, 0);
    }

    #[test]
    fn rejects_misaligned_overlapping_private_and_oob_shared_pages() {
        let map = test_map();
        // Same page.
        assert_eq!(
            SnpAttestationService::new(&map, REQ_SHARED_GPA, REQ_SHARED_GPA).unwrap_err(),
            SnpAttestationError::OverlappingSharedBuffers {
                req_gpa: REQ_SHARED_GPA,
                rsp_gpa: REQ_SHARED_GPA,
            }
        );
        // Unaligned.
        assert_eq!(
            SnpAttestationService::new(&map, REQ_SHARED_GPA + 16, RSP_SHARED_GPA).unwrap_err(),
            SnpAttestationError::SharedBufferOutsideSwiotlb {
                gpa: REQ_SHARED_GPA + 16
            }
        );
        // Private P0 memory.
        let p0_base = map.p0_slice().unwrap().hpa.base;
        assert_eq!(
            SnpAttestationService::new(&map, p0_base, RSP_SHARED_GPA).unwrap_err(),
            SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: p0_base }
        );
        // Out of bounds / zero.
        assert_eq!(
            SnpAttestationService::new(&map, 0, RSP_SHARED_GPA).unwrap_err(),
            SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: 0 }
        );
        // Private agent slice.
        let agent_base = map.partition(1).unwrap().hpa.base;
        assert_eq!(
            SnpAttestationService::new(&map, REQ_SHARED_GPA, agent_base).unwrap_err(),
            SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: agent_base }
        );
        // Past end of SWIOTLB.
        assert_eq!(
            SnpAttestationService::new(&map, REQ_SHARED_GPA, SWIOTLB_BASE + SWIOTLB_LEN)
                .unwrap_err(),
            SnpAttestationError::SharedBufferOutsideSwiotlb {
                gpa: SWIOTLB_BASE + SWIOTLB_LEN
            }
        );
    }

    #[test]
    fn happy_path_report_request_scrubs_and_advances_seqno() {
        let map = test_map();
        let key = [0x77; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        let expected_rd = report_data_for_req(&req).unwrap();
        let got_rd = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &req,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            )
            .unwrap();
        assert_eq!(got_rd, expected_rd);
        assert_eq!(
            &report[SNP_REPORT_DATA_OFFSET_IN_REPORT..SNP_REPORT_DATA_OFFSET_IN_REPORT + 64],
            &expected_rd
        );
        assert_eq!(report[SNP_ATTESTATION_REPORT_LEN - 1], 0xEE);
        assert_eq!(svc.next_seqno(), Some(3));

        // Both shared pages and GHCB were scrubbed.
        let s = shared.borrow();
        assert!(s.req_page.iter().all(|&b| b == 0));
        assert!(s.rsp_page.iter().all(|&b| b == 0));
        assert_eq!(s.req_scrubs, 1);
        assert_eq!(s.rsp_scrubs, 2); // pre-call scrub + post-call scrub
        drop(s);
        assert_eq!(h.psp.borrow().ghcb_zeroizes, 1);
        assert_eq!(
            h.psp.borrow().last_req.unwrap().sw_exit_code,
            SVM_VMGEXIT_GUEST_REQUEST
        );
        assert_eq!(
            h.psp.borrow().last_req.unwrap().sw_exit_info_1,
            REQ_SHARED_GPA
        );
        assert_eq!(
            h.psp.borrow().last_req.unwrap().sw_exit_info_2,
            RSP_SHARED_GPA
        );

        // Second request uses strictly incremented seqno (3, expects 4) -> next 5.
        let mut report2 = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req2 = sample_req(AttestationProtocolTag::P0CoordV1);
        let got_rd2 = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &req2,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report2,
            )
            .unwrap();
        assert_ne!(got_rd2, got_rd);
        assert_eq!(svc.next_seqno(), Some(5));
    }

    #[test]
    fn seqno_exhaustion_and_overflow_protection() {
        let map = test_map();
        let key = [0x33; SNP_VMPCK_KEY_LEN];

        // 0 and u64::MAX rejected at construction.
        assert_eq!(
            SnpAttestationService::with_initial_seqno(&map, REQ_SHARED_GPA, RSP_SHARED_GPA, 0)
                .err(),
            Some(SnpAttestationError::SeqnoExhausted)
        );
        assert_eq!(
            SnpAttestationService::with_initial_seqno(
                &map,
                REQ_SHARED_GPA,
                RSP_SHARED_GPA,
                u64::MAX
            )
            .err(),
            Some(SnpAttestationError::SeqnoExhausted)
        );

        // Starting at u64::MAX - 1 allows exactly one request (seq u64::MAX - 1, rsp u64::MAX)
        // then permanently exhausts without wrapping.
        let mut svc = SnpAttestationService::with_initial_seqno(
            &map,
            REQ_SHARED_GPA,
            RSP_SHARED_GPA,
            u64::MAX - 1,
        )
        .unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        svc.request_report(
            &map,
            PARTITION0_ID,
            &req,
            &mut ops,
            &mut aead,
            &mut shared_mem,
            &mut report,
        )
        .unwrap();
        assert_eq!(svc.next_seqno(), None);

        let err = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &req,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            )
            .unwrap_err();
        assert_eq!(err, SnpAttestationError::SeqnoExhausted);
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);
        assert_eq!(h.psp.borrow().vmgexit_calls, 1);
    }

    #[test]
    fn guest_request_exit_errors_and_forged_responses_fail_closed_and_scrub() {
        let map = test_map();
        let key = [0x99; SNP_VMPCK_KEY_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        let cases: &[(u64, ResponseMode, SnpAttestationError)] = &[
            (
                (u64::from(SNP_GUEST_VMM_ERR_BUSY) << 32),
                ResponseMode::Valid,
                SnpAttestationError::HypervisorBusy,
            ),
            (
                (u64::from(SNP_GUEST_VMM_ERR_INVALID_LEN) << 32),
                ResponseMode::Valid,
                SnpAttestationError::HypervisorInvalidLen,
            ),
            (
                (9u64 << 32),
                ResponseMode::Valid,
                SnpAttestationError::HypervisorError { vmm_code: 9 },
            ),
            (
                u64::from(SNP_GUEST_FW_ERR_INVALID_PARAM),
                ResponseMode::Valid,
                SnpAttestationError::FirmwareInvalidParam,
            ),
            (
                u64::from(SNP_GUEST_FW_ERR_AEAD_OFLOW),
                ResponseMode::Valid,
                SnpAttestationError::FirmwareAeadOverflow,
            ),
            (
                0x25,
                ResponseMode::Valid,
                SnpAttestationError::FirmwareError { fw_code: 0x25 },
            ),
            (
                0,
                ResponseMode::BadSeqno(1), // stale seqno
                SnpAttestationError::InvalidResponseSeqno {
                    expected: 2,
                    actual: 1,
                },
            ),
            (
                0,
                ResponseMode::BadMsgType(SNP_MSG_REPORT_REQ),
                SnpAttestationError::MalformedGuestMsgHeader,
            ),
            (
                0,
                ResponseMode::BadMsgVersion(2),
                SnpAttestationError::MalformedGuestMsgHeader,
            ),
            (
                0,
                ResponseMode::NonzeroHeaderReserved,
                SnpAttestationError::MalformedGuestMsgHeader,
            ),
            (
                0,
                ResponseMode::WrongVmpck(1),
                SnpAttestationError::MalformedGuestMsgHeader,
            ),
            (
                0,
                ResponseMode::BadAuthtag,
                SnpAttestationError::AeadAuthFailed,
            ),
            (
                0,
                ResponseMode::TruncatedMsgSz(100),
                SnpAttestationError::MalformedReportResponse {
                    report_size: 0,
                    msg_sz: 100,
                },
            ),
            (
                0,
                ResponseMode::OversizedReportSize(SNP_ATTESTATION_REPORT_LEN as u32 + 1),
                SnpAttestationError::MalformedReportResponse {
                    report_size: SNP_ATTESTATION_REPORT_LEN as u32 + 1,
                    msg_sz: SNP_REPORT_RSP_LEN as u16,
                },
            ),
            (
                0,
                ResponseMode::TruncatedReportSize(SNP_ATTESTATION_REPORT_LEN as u32 - 1),
                SnpAttestationError::MalformedReportResponse {
                    report_size: SNP_ATTESTATION_REPORT_LEN as u32 - 1,
                    msg_sz: SNP_REPORT_RSP_LEN as u16,
                },
            ),
            (
                0,
                ResponseMode::NonzeroRspReserved,
                SnpAttestationError::MalformedReportResponse {
                    report_size: SNP_ATTESTATION_REPORT_LEN as u32,
                    msg_sz: SNP_REPORT_RSP_LEN as u16,
                },
            ),
            (
                0,
                ResponseMode::FirmwareStatus(SNP_GUEST_FW_ERR_INVALID_PARAM),
                SnpAttestationError::FirmwareInvalidParam,
            ),
            (
                0,
                ResponseMode::WrongReportData,
                SnpAttestationError::ReportDataMismatch,
            ),
        ];

        for &(exit_info2, mode, expected_err) in cases {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let mut psp = MockPspOps::new(key);
            psp.exit_info2 = exit_info2;
            psp.response_mode = mode;
            let h = HostHarness {
                psp: core::cell::RefCell::new(psp),
            };
            let shared = core::cell::RefCell::new(MockSharedMem::new());
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            let mut report = [0xCC; SNP_ATTESTATION_REPORT_LEN];

            let err = svc
                .request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report,
                )
                .unwrap_err();
            assert_eq!(err, expected_err);
            assert!(svc.is_poisoned());
            assert_eq!(svc.next_seqno(), None);
            assert_eq!(aead.disable_calls, 1);
            assert!(aead.key.iter().all(|&b| b == 0));
            if err == SnpAttestationError::HypervisorBusy {
                assert_eq!(h.psp.borrow().vmgexit_calls, MAX_SNP_GUEST_BUSY_RETRIES + 1);
                assert_eq!(aead.seal_calls, 1);
            }
            let calls_before = aead.seal_calls;
            let other_req = sample_req(AttestationProtocolTag::P0CoordV1);
            let retry_err = svc
                .request_report(
                    &map,
                    PARTITION0_ID,
                    &other_req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report,
                )
                .unwrap_err();
            assert_eq!(retry_err, SnpAttestationError::ChannelPoisoned);
            assert_eq!(aead.seal_calls, calls_before);
            assert!(report.iter().all(|&b| b == 0));
            let s = shared.borrow();
            assert!(s.req_page.iter().all(|&b| b == 0));
            assert!(s.rsp_page.iter().all(|&b| b == 0));
            assert_eq!(s.req_scrubs, 1);
            assert_eq!(h.psp.borrow().ghcb_zeroizes, 1);
        }
    }

    #[test]
    fn missing_sw_exit_info2_valid_bit_rejected_and_scrubbed() {
        let map = test_map();
        let key = [0x55; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let mut psp = MockPspOps::new(key);
        psp.omit_info2_valid = true;
        let h = HostHarness {
            psp: core::cell::RefCell::new(psp),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut report = [0xDD; SNP_ATTESTATION_REPORT_LEN];

        let err = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &sample_req(AttestationProtocolTag::P0KmsV1),
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            )
            .unwrap_err();
        assert!(matches!(err, SnpAttestationError::Snp(_)));
        assert!(svc.is_poisoned());
        assert_eq!(svc.next_seqno(), None);
        assert_eq!(aead.disable_calls, 1);
        assert!(aead.key.iter().all(|&b| b == 0));
        assert!(report.iter().all(|&b| b == 0));
        assert!(shared.borrow().req_page.iter().all(|&b| b == 0));
        assert!(shared.borrow().rsp_page.iter().all(|&b| b == 0));
        assert_eq!(h.psp.borrow().ghcb_zeroizes, 1);
    }

    #[test]
    fn p0_extension_handler_dispatch_integration_and_agent_rejection() {
        let map = test_map();
        let key = [0xAB; SNP_VMPCK_KEY_LEN];
        let req_gpa = P0_RODATA_END + 0x100;
        let resp_gpa = P0_RODATA_END + 0x1000;
        let req = sample_req(AttestationProtocolTag::P0CoordV1);
        let expected_rd = report_data_for_req(&req).unwrap();

        let mut p0_mem = MockP0Mem::new();
        let mut req_wire = [0u8; ATTESTATION_REQ_WIRE_LEN];
        encode_attestation_req_le(&req, &mut req_wire);
        p0_mem.write_p0_bytes(req_gpa, &req_wire).unwrap();

        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut ext_p0_mem = MockP0Mem::new();
        ext_p0_mem.ram.copy_from_slice(&p0_mem.ram);

        let mut gate_p0_mem = MockP0Mem::new();
        let active = ActiveUserTracker::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut ipi = NoopEventIpi;
        let agent_shared: [Option<&AtomicVcpuSharedState>; 2] = [None, None];
        #[cfg(feature = "test-console")]
        let mut console_sink = {
            struct Sink;
            impl crate::p0_gate::ConsoleSink for Sink {
                fn write_console(&mut self, _pid: u16, _bytes: &[u8]) -> Result<(), HvStatus> {
                    Ok(())
                }
            }
            Sink
        };

        let regs = HypercallRegs {
            rax: P0CallNumber::GetAttestationReport as u64,
            rdi: req_gpa,
            rsi: resp_gpa,
            rdx: SNP_ATTESTATION_RESP_TOTAL_LEN as u64,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };

        let mut inner_ext = NoP0Extension;
        let mut ext = SnpAttestationExtHandler::new(
            &mut svc,
            &map,
            P0_RODATA_END,
            &mut ops,
            &mut aead,
            &mut shared_mem,
            &mut ext_p0_mem,
            &mut inner_ext,
        );

        // Agent partition 1 is rejected with Eperm by dispatch_p0_call BEFORE reaching handler.
        let agent_res = dispatch_p0_call(
            &map,
            1,
            1,
            0,
            P0_RODATA_END,
            &regs,
            &agent_shared,
            None,
            &active,
            &ack_queues,
            &mut gate_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console_sink,
        );
        assert_eq!(agent_res.rax, HvStatus::Eperm as u64);
        assert_eq!(agent_res.rdx, 0);
        assert_eq!(ext.service.next_seqno(), Some(1));

        // Partition 0 succeeds and receives header + 1184-byte report.
        let p0_res = dispatch_p0_call(
            &map,
            PARTITION0_ID,
            0,
            0,
            P0_RODATA_END,
            &regs,
            &agent_shared,
            None,
            &active,
            &ack_queues,
            &mut gate_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console_sink,
        );
        assert_eq!(p0_res.rax, HvStatus::Ok as u64);
        assert_eq!(p0_res.rdx, SNP_ATTESTATION_RESP_TOTAL_LEN as u64);
        assert_eq!(ext.service.next_seqno(), Some(3));

        // Reject writing response into P0 read-only prefix.
        let ro_regs = HypercallRegs {
            rax: P0CallNumber::GetAttestationReport as u64,
            rdi: req_gpa,
            rsi: 0x100, // < P0_RODATA_END
            rdx: SNP_ATTESTATION_RESP_TOTAL_LEN as u64,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };
        let ro_res = dispatch_p0_call(
            &map,
            PARTITION0_ID,
            0,
            0,
            P0_RODATA_END,
            &ro_regs,
            &agent_shared,
            None,
            &active,
            &ack_queues,
            &mut gate_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console_sink,
        );
        assert_eq!(ro_res.rax, HvStatus::Einval as u64);
        assert_eq!(ext.service.next_seqno(), Some(3));

        // Reject undersized resp_cap.
        let small_regs = HypercallRegs {
            rax: P0CallNumber::GetAttestationReport as u64,
            rdi: req_gpa,
            rsi: resp_gpa,
            rdx: (SNP_ATTESTATION_RESP_TOTAL_LEN - 1) as u64,
            r10: 0,
            r8: 0,
            r9: 0,
            rcx: 0,
            r11: 0,
        };
        let small_res = dispatch_p0_call(
            &map,
            PARTITION0_ID,
            0,
            0,
            P0_RODATA_END,
            &small_regs,
            &agent_shared,
            None,
            &active,
            &ack_queues,
            &mut gate_p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console_sink,
        );
        assert_eq!(small_res.rax, HvStatus::Einval as u64);

        let mut out_hdr_bytes = [0u8; ATTESTATION_RESP_HDR_WIRE_LEN];
        ext_p0_mem
            .read_p0_bytes(resp_gpa, &mut out_hdr_bytes)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(out_hdr_bytes[0..4].try_into().unwrap()),
            TeeKind::SevSnp.as_u32()
        );
        assert_eq!(
            u32::from_le_bytes(out_hdr_bytes[4..8].try_into().unwrap()),
            AttestationProtocolTag::P0CoordV1.as_u32()
        );
        assert_eq!(
            u32::from_le_bytes(out_hdr_bytes[8..12].try_into().unwrap()),
            SNP_ATTESTATION_REPORT_LEN as u32
        );
        assert_eq!(
            u32::from_le_bytes(out_hdr_bytes[12..16].try_into().unwrap()),
            0
        );
        assert_eq!(&out_hdr_bytes[16..80], &expected_rd);

        let mut out_rep = [0u8; SNP_ATTESTATION_REPORT_LEN];
        ext_p0_mem
            .read_p0_bytes(
                resp_gpa + ATTESTATION_RESP_HDR_WIRE_LEN as u64,
                &mut out_rep,
            )
            .unwrap();
        assert_eq!(
            &out_rep[SNP_REPORT_DATA_OFFSET_IN_REPORT..SNP_REPORT_DATA_OFFSET_IN_REPORT + 64],
            &expected_rd
        );
    }

    #[test]
    fn wire_roundtrip_and_invalid_report_req_rejected() {
        let rd = [0x42; SNP_REPORT_DATA_LEN];
        let req = SnpReportReq::new_vmpl0(rd);
        let mut buf = [0u8; SNP_REPORT_REQ_LEN];
        req.encode_le(&mut buf).unwrap();
        assert_eq!(SnpReportReq::decode_le(&buf).unwrap(), req);

        // Non-zero VMPL rejected.
        let mut bad_vmpl = buf;
        bad_vmpl[0x40] = 1;
        assert_eq!(
            SnpReportReq::decode_le(&bad_vmpl).unwrap_err(),
            SnpAttestationError::InvalidReportRequest
        );
        // Non-zero reserved byte rejected.
        let mut bad_rsvd = buf;
        bad_rsvd[0x5F] = 1;
        assert_eq!(
            SnpReportReq::decode_le(&bad_rsvd).unwrap_err(),
            SnpAttestationError::InvalidReportRequest
        );

        // AttestationReq roundtrip.
        let areq = sample_req(AttestationProtocolTag::P0KmsV1);
        let mut awire = [0u8; ATTESTATION_REQ_WIRE_LEN];
        encode_attestation_req_le(&areq, &mut awire);
        assert_eq!(decode_attestation_req_le(&awire), areq);
    }

    #[test]
    fn invalid_guest_msg_header_fields_rejected() {
        let hdr = SnpGuestMsgHeader::new_vmpck0(2, SNP_MSG_REPORT_RSP, SNP_REPORT_RSP_LEN as u16);
        let mut raw = [0u8; SNP_GUEST_MSG_HDR_LEN];
        hdr.encode_le(&mut raw);
        assert!(SnpGuestMsgHeader::decode_and_validate_le(&raw, SNP_MSG_REPORT_RSP, 2).is_ok());

        // Non-zero authtag[16..32].
        let mut m = raw;
        m[0x15] = 1;
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
        // Non-zero msg_seqno upper 64 bits.
        let mut m = raw;
        m[0x2C] = 1;
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
        // Wrong algo.
        let mut m = raw;
        m[0x30] = 2;
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
        // Wrong hdr_version.
        let mut m = raw;
        m[0x31] = 2;
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
        // Wrong hdr_sz.
        let mut m = raw;
        m[0x32] = 0x50;
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
        // Oversized msg_sz (> SNP_GUEST_MSG_MAX_PAYLOAD_LEN).
        let mut m = raw;
        m[0x36..0x38].copy_from_slice(&((SNP_GUEST_MSG_MAX_PAYLOAD_LEN as u16) + 1).to_le_bytes());
        assert_eq!(
            SnpGuestMsgHeader::decode_and_validate_le(&m, SNP_MSG_REPORT_RSP, 2).unwrap_err(),
            SnpAttestationError::MalformedGuestMsgHeader
        );
    }

    #[test]
    fn seal_io_and_vmgexit_failure_seqno_and_poison_semantics() {
        let map = test_map();
        let key = [0x61; SNP_VMPCK_KEY_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        // Pre-PSP seal failure: next_seqno preserved, channel NOT poisoned.
        {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let h = HostHarness {
                psp: core::cell::RefCell::new(MockPspOps::new(key)),
            };
            let shared = core::cell::RefCell::new(MockSharedMem::new());
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            aead.fail_seal = true;
            let mut report = [0xAA; SNP_ATTESTATION_REPORT_LEN];
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::AeadAuthFailed
            );
            assert_eq!(svc.next_seqno(), Some(1));
            assert!(!svc.is_poisoned());
            assert_eq!(aead.disable_calls, 0);
            assert!(report.iter().all(|&b| b == 0));
            assert_eq!(h.psp.borrow().vmgexit_calls, 0);
            assert_eq!(h.psp.borrow().ghcb_zeroizes, 1);
        }

        // Post-seal write shared page failure: VMPCK0 poisoned (IV already used).
        {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let h = HostHarness {
                psp: core::cell::RefCell::new(MockPspOps::new(key)),
            };
            let mut inner = MockSharedMem::new();
            inner.fail_write = true;
            let shared = core::cell::RefCell::new(inner);
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            let mut report = [0xBB; SNP_ATTESTATION_REPORT_LEN];
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::SharedPageIoFailed {
                    gpa: REQ_SHARED_GPA
                }
            );
            assert!(svc.is_poisoned());
            assert_eq!(svc.next_seqno(), None);
            assert_eq!(aead.disable_calls, 1);
            assert!(aead.key.iter().all(|&b| b == 0));
            assert!(report.iter().all(|&b| b == 0));
            assert_eq!(shared.borrow().req_scrubs, 1);
            assert_eq!(shared.borrow().rsp_scrubs, 1);
            // Second call with different report_data MUST be rejected without sealing.
            let other_req = sample_req(AttestationProtocolTag::P0CoordV1);
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &other_req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::ChannelPoisoned
            );
            assert_eq!(aead.seal_calls, 1);
        }

        // Post-seal ghcb_write_request failure: VMPCK0 poisoned (IV already used).
        {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let mut psp = MockPspOps::new(key);
            psp.fail_ghcb_write = true;
            let h = HostHarness {
                psp: core::cell::RefCell::new(psp),
            };
            let shared = core::cell::RefCell::new(MockSharedMem::new());
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            let mut report = [0xEE; SNP_ATTESTATION_REPORT_LEN];
            assert!(matches!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                ),
                Err(SnpAttestationError::Snp(_))
            ));
            assert!(svc.is_poisoned());
            assert_eq!(svc.next_seqno(), None);
            assert_eq!(aead.disable_calls, 1);
            assert!(aead.key.iter().all(|&b| b == 0));
            assert!(report.iter().all(|&b| b == 0));
            let other_req = sample_req(AttestationProtocolTag::P0CoordV1);
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &other_req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::ChannelPoisoned
            );
            assert_eq!(aead.seal_calls, 1);
        }

        // Post-VMGEXIT read shared page failure: channel poisoned & VMPCK0 disabled.
        {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let h = HostHarness {
                psp: core::cell::RefCell::new(MockPspOps::new(key)),
            };
            let mut inner = MockSharedMem::new();
            inner.fail_read = true;
            let shared = core::cell::RefCell::new(inner);
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            let mut report = [0xCC; SNP_ATTESTATION_REPORT_LEN];
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::SharedPageIoFailed {
                    gpa: RSP_SHARED_GPA
                }
            );
            assert!(svc.is_poisoned());
            assert_eq!(svc.next_seqno(), None);
            assert_eq!(aead.disable_calls, 1);
            assert!(aead.key.iter().all(|&b| b == 0));
            assert!(report.iter().all(|&b| b == 0));
            assert_eq!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                )
                .unwrap_err(),
                SnpAttestationError::ChannelPoisoned
            );
        }

        // vmgexit_ghcb failure (ambiguous): channel poisoned & VMPCK0 disabled.
        {
            let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
            let mut psp = MockPspOps::new(key);
            psp.fail_vmgexit = true;
            let h = HostHarness {
                psp: core::cell::RefCell::new(psp),
            };
            let shared = core::cell::RefCell::new(MockSharedMem::new());
            let mut ops = HarnessOps {
                h: &h,
                shared: &shared,
            };
            let mut shared_mem = HarnessShared { shared: &shared };
            let mut aead = MockVmpckAead::new(key);
            let mut report = [0xDD; SNP_ATTESTATION_REPORT_LEN];
            assert!(matches!(
                svc.request_report(
                    &map,
                    PARTITION0_ID,
                    &req,
                    &mut ops,
                    &mut aead,
                    &mut shared_mem,
                    &mut report
                ),
                Err(SnpAttestationError::Snp(_))
            ));
            assert!(svc.is_poisoned());
            assert_eq!(svc.next_seqno(), None);
            assert_eq!(aead.disable_calls, 1);
            assert!(aead.key.iter().all(|&b| b == 0));
            assert!(report.iter().all(|&b| b == 0));
            assert!(shared.borrow().req_page.iter().all(|&b| b == 0));
            assert_eq!(h.psp.borrow().ghcb_zeroizes, 1);
        }
    }

    #[test]
    fn invalid_attestation_req_does_not_burn_seqno() {
        let map = test_map();
        let key = [0x22; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let mut ops = MockOpsOnly::new();
        let mut aead = MockVmpckAead::new(key);
        let mut shared = MockSharedMem::new();
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];

        let mut bad_tag = sample_req(AttestationProtocolTag::P0KmsV1);
        bad_tag.protocol_tag = 99;
        assert_eq!(
            svc.request_report(
                &map,
                PARTITION0_ID,
                &bad_tag,
                &mut ops,
                &mut aead,
                &mut shared,
                &mut report
            )
            .unwrap_err(),
            SnpAttestationError::InvalidAttestationRequest
        );

        let mut trailing_key = sample_req(AttestationProtocolTag::P0KmsV1);
        trailing_key.hpke_pubkey[40] = 1;
        assert_eq!(
            svc.request_report(
                &map,
                PARTITION0_ID,
                &trailing_key,
                &mut ops,
                &mut aead,
                &mut shared,
                &mut report
            )
            .unwrap_err(),
            SnpAttestationError::InvalidAttestationRequest
        );

        assert_eq!(svc.next_seqno(), Some(1));
        assert_eq!(aead.seal_calls, 0);
        assert_eq!(ops.vmgexit_calls, 0);
    }

    #[test]
    fn direct_handle_rejects_agent_and_p0_mem_faults() {
        let map = test_map();
        let key = [0x88; SNP_VMPCK_KEY_LEN];
        let req_gpa = P0_RODATA_END + 0x100;
        let resp_gpa = P0_RODATA_END + 0x1000;
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut p0_mem = MockP0Mem::new();
        let mut req_wire = [0u8; ATTESTATION_REQ_WIRE_LEN];
        encode_attestation_req_le(&req, &mut req_wire);
        p0_mem.write_p0_bytes(req_gpa, &req_wire).unwrap();

        // Direct agent rejection.
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                2,
                P0_RODATA_END,
                req_gpa,
                resp_gpa,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap_err(),
            SnpAttestationError::NotPartition0 {
                caller_partition_id: 2
            }
        );

        // Read fault.
        p0_mem.fail_read = true;
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                PARTITION0_ID,
                P0_RODATA_END,
                req_gpa,
                resp_gpa,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap_err(),
            SnpAttestationError::P0Mem(HvStatus::Efault)
        );
        p0_mem.fail_read = false;

        // Write fault.
        p0_mem.fail_write = true;
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                PARTITION0_ID,
                P0_RODATA_END,
                req_gpa,
                resp_gpa,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap_err(),
            SnpAttestationError::P0Mem(HvStatus::Efault)
        );
    }

    #[test]
    fn error_status_mapping_and_plaintext_not_leaked_on_shared_req_page() {
        assert_eq!(
            HvStatus::from(SnpAttestationError::NotPartition0 {
                caller_partition_id: 1
            }),
            HvStatus::Eperm
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::SharedBufferOutsideSwiotlb { gpa: 0 }),
            HvStatus::Eperm
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::SeqnoExhausted),
            HvStatus::Ebusy
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::HypervisorBusy),
            HvStatus::Ebusy
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::FirmwareInvalidParam),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::AeadAuthFailed),
            HvStatus::Eio
        );
        assert_eq!(
            HvStatus::from(SnpAttestationError::ReportDataMismatch),
            HvStatus::Eio
        );

        let map = test_map();
        let key = [0x44; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);
        let rd = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &req,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            )
            .unwrap();
        // Verify plaintext REPORT_DATA was encrypted before leaving private memory.
        let wire = h.psp.borrow().last_req_page;
        assert!(!wire.windows(SNP_REPORT_DATA_LEN).any(|w| w == rd));
    }

    #[test]
    fn overlapping_p0_buffers_payload_write_order_and_invalid_map_rejected() {
        let map = test_map();
        let key = [0x91; SNP_VMPCK_KEY_LEN];
        let req_gpa = P0_RODATA_END + 0x100;
        let resp_gpa = P0_RODATA_END + 0x1000;
        let req = sample_req(AttestationProtocolTag::P0KmsV1);

        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut p0_mem = MockP0Mem::new();
        let mut req_wire = [0u8; ATTESTATION_REQ_WIRE_LEN];
        encode_attestation_req_le(&req, &mut req_wire);
        p0_mem.write_p0_bytes(req_gpa, &req_wire).unwrap();
        p0_mem.write_count = 0;

        // Overlapping req and resp buffers rejected before touching VMPCK/seqno.
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                PARTITION0_ID,
                P0_RODATA_END,
                req_gpa,
                req_gpa + 0x40,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap_err(),
            SnpAttestationError::OverlappingP0Buffers {
                req_gpa,
                resp_gpa: req_gpa + 0x40,
            }
        );
        assert_eq!(svc.next_seqno(), Some(1));
        assert_eq!(aead.seal_calls, 0);

        // Partial write fault on report payload leaves header unwritten (zeroed).
        let report_gpa = resp_gpa + ATTESTATION_RESP_HDR_WIRE_LEN as u64;
        p0_mem.fail_write_at = Some(report_gpa);
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                PARTITION0_ID,
                P0_RODATA_END,
                req_gpa,
                resp_gpa,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap_err(),
            SnpAttestationError::P0Mem(HvStatus::Efault)
        );
        assert_eq!(p0_mem.write_count, 0);
        let mut hdr_check = [0u8; ATTESTATION_RESP_HDR_WIRE_LEN];
        p0_mem.read_p0_bytes(resp_gpa, &mut hdr_check).unwrap();
        assert!(hdr_check.iter().all(|&b| b == 0));
        p0_mem.fail_write_at = None;

        // Successful write commits report payload FIRST, AttestationRespHeader LAST.
        assert_eq!(
            handle_get_snp_attestation_report(
                &mut svc,
                &map,
                PARTITION0_ID,
                P0_RODATA_END,
                req_gpa,
                resp_gpa,
                SNP_ATTESTATION_RESP_TOTAL_LEN as u32,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut p0_mem,
            )
            .unwrap(),
            SNP_ATTESTATION_RESP_TOTAL_LEN
        );
        assert_eq!(p0_mem.write_count, 2);
        assert_eq!(p0_mem.write_order[0], report_gpa);
        assert_eq!(p0_mem.write_order[1], resp_gpa);

        // Direct request_report rejects invalid StaticPartitionMap / missing p0_slice.
        let mut bad_map = test_map();
        bad_map.partitions[0] = None;
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        assert!(matches!(
            svc.request_report(
                &bad_map,
                PARTITION0_ID,
                &req,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            ),
            Err(SnpAttestationError::Snp(_)) | Err(SnpAttestationError::InvalidP0Buffer { .. })
        ));
    }

    #[test]
    fn ext_handler_delegates_unhandled_p0_calls_to_inner() {
        struct RecordingInner {
            calls: usize,
        }
        impl P0ExtensionHandler for RecordingInner {
            fn handle_extension(
                &mut self,
                _worker_id: u16,
                call: P0Call,
            ) -> Option<HypercallResult> {
                if matches!(call, P0Call::BounceIoPoll { .. }) {
                    self.calls += 1;
                    Some(HypercallResult::with_outputs(HvStatus::Ok, 7, 0, 0))
                } else {
                    None
                }
            }
        }

        let map = test_map();
        let key = [0x12; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let h = HostHarness {
            psp: core::cell::RefCell::new(MockPspOps::new(key)),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut p0_mem = MockP0Mem::new();
        let mut inner = RecordingInner { calls: 0 };

        let mut ext = SnpAttestationExtHandler::new(
            &mut svc,
            &map,
            P0_RODATA_END,
            &mut ops,
            &mut aead,
            &mut shared_mem,
            &mut p0_mem,
            &mut inner,
        );

        let res = ext
            .handle_extension(
                0,
                P0Call::BounceIoPoll {
                    comp_gpa: P0_RODATA_END,
                    cap: 4,
                },
            )
            .expect("delegated to inner");
        assert_eq!(res.rax, HvStatus::Ok as u64);
        assert_eq!(res.rdx, 7);

        // Unhandled by inner as well returns None.
        assert!(ext
            .handle_extension(
                0,
                P0Call::BounceIoSubmit {
                    desc_gpa: P0_RODATA_END,
                    count: 1,
                },
            )
            .is_none());
        assert_eq!(inner.calls, 1);
    }

    #[test]
    fn off_stack_staging_buffers_and_redacted_debug() {
        let map = test_map();
        let svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        assert!(size_of::<SnpAttestationService>() >= SNP_GUEST_MSG_PAGE_SIZE + SNP_REPORT_RSP_LEN);
        struct Buf([u8; 256], usize);
        impl fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let b = s.as_bytes();
                let take = b.len().min(self.0.len() - self.1);
                self.0[self.1..self.1 + take].copy_from_slice(&b[..take]);
                self.1 += take;
                Ok(())
            }
        }
        let mut out = Buf([0; 256], 0);
        use core::fmt::Write;
        write!(&mut out, "{svc:?}").unwrap();
        let text = core::str::from_utf8(&out.0[..out.1]).unwrap();
        assert!(text.contains("REDACTED"));
        assert!(text.contains("poisoned: false"));
    }

    #[test]
    fn busy_retry_resends_identical_sealed_bytes_and_seals_once() {
        let map = test_map();
        let key = [0xD4; SNP_VMPCK_KEY_LEN];
        let mut svc = SnpAttestationService::new(&map, REQ_SHARED_GPA, RSP_SHARED_GPA).unwrap();
        let mut psp = MockPspOps::new(key);
        psp.busy_remaining = 1; // Return BUSY once (mutating shared req_page), then succeed.
        let h = HostHarness {
            psp: core::cell::RefCell::new(psp),
        };
        let shared = core::cell::RefCell::new(MockSharedMem::new());
        let mut ops = HarnessOps {
            h: &h,
            shared: &shared,
        };
        let mut shared_mem = HarnessShared { shared: &shared };
        let mut aead = MockVmpckAead::new(key);
        let mut report = [0u8; SNP_ATTESTATION_REPORT_LEN];
        let req = sample_req(AttestationProtocolTag::P0KmsV1);
        let expected_rd = report_data_for_req(&req).unwrap();

        let got_rd = svc
            .request_report(
                &map,
                PARTITION0_ID,
                &req,
                &mut ops,
                &mut aead,
                &mut shared_mem,
                &mut report,
            )
            .unwrap();
        assert_eq!(got_rd, expected_rd);
        assert_eq!(
            &report[SNP_REPORT_DATA_OFFSET_IN_REPORT..SNP_REPORT_DATA_OFFSET_IN_REPORT + 64],
            &expected_rd
        );
        assert!(!svc.is_poisoned());
        assert_eq!(svc.next_seqno(), Some(3));
        assert_eq!(aead.seal_calls, 1);
        assert_eq!(aead.disable_calls, 0);
        let p = h.psp.borrow();
        assert_eq!(p.vmgexit_calls, 2);
        assert_eq!(p.seen_req_count, 2);
        assert_eq!(p.seen_req_frames[0], p.seen_req_frames[1]);
    }
}
