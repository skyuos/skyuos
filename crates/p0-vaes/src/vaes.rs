//! `x86_64` `#![no_std]` CPUID/XGETBV feature probe and 8-block interleaved
//! AVX-512F + VAES encrypt-then-decrypt kernel with in-register comparison.
//!
//! All `unsafe` intrinsics remain strictly private to this module.

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m128i, __m512i, _mm512_aesdec_epi128, _mm512_aesdeclast_epi128,
    _mm512_aesenc_epi128, _mm512_aesenclast_epi128, _mm512_broadcast_i32x4, _mm512_loadu_si512,
    _mm512_setzero_si512, _mm512_storeu_si512, _mm512_test_epi64_mask, _mm512_xor_si512,
    _mm_loadu_si128, _xgetbv,
};
use core::sync::atomic::{AtomicU8, Ordering};

use crate::aes::{AES256_ROUNDS, AES256_ROUND_KEYS, AES_BLOCK_LEN};

/// Cached probe state: `0` = unprobed, `1` = unavailable, `2` = available.
static AVX512_VAES_STATE: AtomicU8 = AtomicU8::new(0);

/// `CPUID.(EAX=01H):ECX` feature bits.
const CPUID_1_ECX_XSAVE: u32 = 1 << 26;
const CPUID_1_ECX_OSXSAVE: u32 = 1 << 27;
const CPUID_1_ECX_AVX: u32 = 1 << 28;

/// `CPUID.(EAX=07H, ECX=00H)` feature bits.
const CPUID_7_EBX_AVX512F: u32 = 1 << 16;
const CPUID_7_ECX_VAES: u32 = 1 << 9;

/// Required `XCR0` state bits for AVX-512 ZMM/opmask context saving:
/// SSE (bit 1) | AVX (bit 2) | opmask (bit 5) | ZMM_Hi256 (bit 6) | Hi16_ZMM (bit 7).
const XCR0_AVX512_MASK: u64 = 0xE6;

/// Returns `true` iff both CPU and OS support AVX-512F + VAES with ZMM/opmask
/// state saving enabled in `XCR0`.
///
/// The result is cached atomically after the first probe.
#[inline]
pub fn has_avx512_vaes() -> bool {
    match AVX512_VAES_STATE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let supported = probe_avx512_vaes();
            AVX512_VAES_STATE.store(if supported { 2 } else { 1 }, Ordering::Relaxed);
            supported
        }
    }
}

/// Probes CPUID and XGETBV(0) directly without using `std`.
#[cfg(not(target_env = "sgx"))]
fn probe_avx512_vaes() -> bool {
    // SAFETY: `x86_64` mandates `CPUID` support. We verify the maximum basic
    // leaf before reading leaves 1 and 7, and we read `XCR0` via `_xgetbv(0)`
    // strictly after confirming `CPUID.01H:ECX.OSXSAVE == 1`.
    unsafe {
        let leaf0 = __cpuid(0);
        if leaf0.eax < 7 {
            return false;
        }
        let leaf1 = __cpuid(1);
        let required_ecx1 = CPUID_1_ECX_XSAVE | CPUID_1_ECX_OSXSAVE | CPUID_1_ECX_AVX;
        if (leaf1.ecx & required_ecx1) != required_ecx1 {
            return false;
        }
        let xcr0 = _xgetbv(0);
        if (xcr0 & XCR0_AVX512_MASK) != XCR0_AVX512_MASK {
            return false;
        }
        let leaf7 = __cpuid_count(7, 0);
        (leaf7.ebx & CPUID_7_EBX_AVX512F) != 0 && (leaf7.ecx & CPUID_7_ECX_VAES) != 0
    }
}

#[cfg(target_env = "sgx")]
fn probe_avx512_vaes() -> bool {
    false
}

/// Computes `v_broadcast_i32x4(rk)` inside an AVX-512F/VAES context.
///
/// # Safety
/// Caller must ensure `avx512f` and `vaes` are enabled and supported.
#[target_feature(enable = "avx512f,vaes")]
#[inline]
unsafe fn broadcast_rk(rk: &[u8; AES_BLOCK_LEN]) -> __m512i {
    // SAFETY: `rk` points to 16 readable bytes; unaligned load accepts any
    // alignment and target features are guaranteed by the caller.
    let v128: __m128i = _mm_loadu_si128(rk.as_ptr().cast::<__m128i>());
    _mm512_broadcast_i32x4(v128)
}

/// Executes an 8-block (128-byte) interleaved AVX-512 `VAES` XTS-AES-256
/// encrypt-then-decrypt with **in-register compare** across two 512-bit ZMM
/// registers (`vpxorq` + `vptestmq`).
///
/// Ciphertext is written to `out_ct` **only** if all 8 blocks and all 8
/// independent tweaks pass verification. On any mismatch, returns
/// `Err(first_bad_block_index)` (in `0..8`) without touching `out_ct`.
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true` on the
/// current CPU/OS.
#[target_feature(enable = "avx512f,vaes")]
pub unsafe fn encrypt_8_checked(
    enc_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    pt: &[[u8; AES_BLOCK_LEN]; 8],
    fwd_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    ver_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    out_ct: &mut [[u8; AES_BLOCK_LEN]; 8],
) -> Result<(), usize> {
    // SAFETY: All slice/array pointers cover 64 contiguous readable/writable
    // bytes per ZMM half (8 × 16 = 128 B total), and `avx512f,vaes` are
    // verified by the caller.
    let mut pt0 = _mm512_loadu_si512(pt[0].as_ptr().cast::<__m512i>());
    let mut pt1 = _mm512_loadu_si512(pt[4].as_ptr().cast::<__m512i>());
    let mut tw0 = _mm512_loadu_si512(fwd_tweaks[0].as_ptr().cast::<__m512i>());
    let mut tw1 = _mm512_loadu_si512(fwd_tweaks[4].as_ptr().cast::<__m512i>());
    let mut vtw0 = _mm512_loadu_si512(ver_tweaks[0].as_ptr().cast::<__m512i>());
    let mut vtw1 = _mm512_loadu_si512(ver_tweaks[4].as_ptr().cast::<__m512i>());

    // Forward 8-block interleaved XTS-AES-256 encryption in ZMM registers.
    let erk0 = broadcast_rk(&enc_data_rk[0]);
    let mut ct0 = _mm512_xor_si512(_mm512_xor_si512(pt0, tw0), erk0);
    let mut ct1 = _mm512_xor_si512(_mm512_xor_si512(pt1, tw1), erk0);
    for rk in &enc_data_rk[1..AES256_ROUNDS] {
        let rkz = broadcast_rk(rk);
        ct0 = _mm512_aesenc_epi128(ct0, rkz);
        ct1 = _mm512_aesenc_epi128(ct1, rkz);
    }
    let erkl = broadcast_rk(&enc_data_rk[AES256_ROUNDS]);
    ct0 = _mm512_xor_si512(_mm512_aesenclast_epi128(ct0, erkl), tw0);
    ct1 = _mm512_xor_si512(_mm512_aesenclast_epi128(ct1, erkl), tw1);

    // Check independent tweak consistency in-register.
    let tw_diff0 = _mm512_xor_si512(tw0, vtw0);
    let tw_diff1 = _mm512_xor_si512(tw1, vtw1);

    // Immediate 8-block interleaved inverse pass using independent dec_data_rk
    // and ver_tweaks while ciphertext remains strictly in ZMM registers.
    let drk0 = broadcast_rk(&dec_data_rk[0]);
    let mut rec0 = _mm512_xor_si512(_mm512_xor_si512(ct0, vtw0), drk0);
    let mut rec1 = _mm512_xor_si512(_mm512_xor_si512(ct1, vtw1), drk0);
    for rk in &dec_data_rk[1..AES256_ROUNDS] {
        let rkz = broadcast_rk(rk);
        rec0 = _mm512_aesdec_epi128(rec0, rkz);
        rec1 = _mm512_aesdec_epi128(rec1, rkz);
    }
    let drkl = broadcast_rk(&dec_data_rk[AES256_ROUNDS]);
    rec0 = _mm512_xor_si512(_mm512_aesdeclast_epi128(rec0, drkl), vtw0);
    rec1 = _mm512_xor_si512(_mm512_aesdeclast_epi128(rec1, drkl), vtw1);

    // In-register compare across all 8 128-bit blocks (vpxorq + vptestmq).
    let diff0 = _mm512_xor_si512(pt0, rec0);
    let diff1 = _mm512_xor_si512(pt1, rec1);
    let mask0 = _mm512_test_epi64_mask(diff0, diff0) | _mm512_test_epi64_mask(tw_diff0, tw_diff0);
    let mask1 = _mm512_test_epi64_mask(diff1, diff1) | _mm512_test_epi64_mask(tw_diff1, tw_diff1);

    let result = if (mask0 | mask1) == 0 {
        _mm512_storeu_si512(out_ct[0].as_mut_ptr().cast::<__m512i>(), ct0);
        _mm512_storeu_si512(out_ct[4].as_mut_ptr().cast::<__m512i>(), ct1);
        Ok(())
    } else {
        // Each 64-bit quadword maps to one mask bit (2 bits per 128-bit block).
        let bad_idx = if mask0 != 0 {
            (mask0.trailing_zeros() / 2) as usize
        } else {
            4 + (mask1.trailing_zeros() / 2) as usize
        };
        Err(bad_idx)
    };

    // Best-effort scrub of sensitive ZMM register state before returning.
    let zero = _mm512_setzero_si512();
    pt0 = zero;
    pt1 = zero;
    tw0 = zero;
    tw1 = zero;
    vtw0 = zero;
    vtw1 = zero;
    ct0 = zero;
    ct1 = zero;
    rec0 = zero;
    rec1 = zero;
    core::hint::black_box((pt0, pt1, tw0, tw1, vtw0, vtw1, ct0, ct1, rec0, rec1));

    result
}

/// Executes an 8-block (128-byte) interleaved AVX-512 `VAES` XTS-AES-256
/// decrypt in place inside `buf`.
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true` on the
/// current CPU/OS.
#[target_feature(enable = "avx512f,vaes")]
pub unsafe fn decrypt_8(
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    buf: &mut [[u8; AES_BLOCK_LEN]; 8],
) {
    // SAFETY: `buf` and `tweaks` each cover 128 contiguous bytes (2 × 64 B),
    // and `avx512f,vaes` are verified by the caller.
    let mut tw0 = _mm512_loadu_si512(tweaks[0].as_ptr().cast::<__m512i>());
    let mut tw1 = _mm512_loadu_si512(tweaks[4].as_ptr().cast::<__m512i>());
    let drk0 = broadcast_rk(&dec_data_rk[0]);
    let mut st0 = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_loadu_si512(buf[0].as_ptr().cast::<__m512i>()), tw0),
        drk0,
    );
    let mut st1 = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_loadu_si512(buf[4].as_ptr().cast::<__m512i>()), tw1),
        drk0,
    );
    for rk in &dec_data_rk[1..AES256_ROUNDS] {
        let rkz = broadcast_rk(rk);
        st0 = _mm512_aesdec_epi128(st0, rkz);
        st1 = _mm512_aesdec_epi128(st1, rkz);
    }
    let drkl = broadcast_rk(&dec_data_rk[AES256_ROUNDS]);
    st0 = _mm512_xor_si512(_mm512_aesdeclast_epi128(st0, drkl), tw0);
    st1 = _mm512_xor_si512(_mm512_aesdeclast_epi128(st1, drkl), tw1);
    _mm512_storeu_si512(buf[0].as_mut_ptr().cast::<__m512i>(), st0);
    _mm512_storeu_si512(buf[4].as_mut_ptr().cast::<__m512i>(), st1);

    let zero = _mm512_setzero_si512();
    tw0 = zero;
    tw1 = zero;
    st0 = zero;
    st1 = zero;
    core::hint::black_box((tw0, tw1, st0, st1));
}
