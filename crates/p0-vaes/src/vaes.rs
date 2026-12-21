//! `x86_64` `#![no_std]` CPUID/XGETBV feature probe and 8-block interleaved
//! AVX-512F + VAES encrypt-then-decrypt kernel with in-register comparison.
//!
//! All `unsafe` intrinsics remain strictly private to this module.

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m128i, __m512i, _mm512_aesdec_epi128, _mm512_aesdeclast_epi128,
    _mm512_aesenc_epi128, _mm512_aesenclast_epi128, _mm512_broadcast_i32x4, _mm512_castsi512_si128,
    _mm512_loadu_si512, _mm512_setzero_si512, _mm512_storeu_si512, _mm512_test_epi64_mask,
    _mm512_xor_si512, _mm_loadu_si128, _mm_storeu_si128, _xgetbv,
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

/// Encrypts a single 16-byte block (used for XTS tweak encryption) using
/// AVX-512F + VAES so the `Avx512Vaes` backend never falls back to scalar AES.
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true` on the
/// current CPU/OS.
#[target_feature(enable = "avx512f,vaes")]
pub unsafe fn encrypt_block_vaes(
    rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    block: &mut [u8; AES_BLOCK_LEN],
) {
    // SAFETY: `blk_ptr` is derived from the full 16-byte `&mut [u8; 16]` array,
    // used for one unaligned load and one unaligned store; `avx512f,vaes`
    // (implying `sse2`) are verified by the caller.
    let blk_ptr = block.as_mut_ptr().cast::<__m128i>();
    let v128 = _mm_loadu_si128(blk_ptr);
    let mut rk_z = broadcast_rk(&rk[0]);
    let mut st = _mm512_xor_si512(_mm512_broadcast_i32x4(v128), rk_z);
    for round_key in &rk[1..AES256_ROUNDS] {
        rk_z = broadcast_rk(round_key);
        st = _mm512_aesenc_epi128(st, rk_z);
    }
    rk_z = broadcast_rk(&rk[AES256_ROUNDS]);
    st = _mm512_aesenclast_epi128(st, rk_z);
    _mm_storeu_si128(blk_ptr, _mm512_castsi512_si128(st));

    let zero = _mm512_setzero_si512();
    st = zero;
    rk_z = zero;
    core::hint::black_box((st, rk_z));
}

/// Core 8-block interleaved AVX-512F + VAES encrypt-then-decrypt kernel with
/// in-register comparison (`vpxorq` + `vptestmq`) across two ZMM registers.
///
/// Ciphertext is written through `out_ptr` (128 bytes) **only** if all 8 blocks
/// and all 8 independent tweaks pass verification.
///
/// # Safety
/// - Caller must have verified [`has_avx512_vaes()`] returns `true`.
/// - `pt_ptr`, `fwd_tw_ptr`, `ver_tw_ptr` must each be valid for 128 readable
///   contiguous bytes with provenance covering the full 128-byte object.
/// - `out_ptr` must be valid for 128 writable contiguous bytes with provenance
///   covering the full 128-byte object (and may equal `pt_ptr` since `pt0`/`pt1`
///   are loaded into registers before any write).
#[cfg(test)]
type CtHook<'a, 'b> = &'a mut (dyn FnMut(usize, &mut [u8; AES_BLOCK_LEN]) + 'b);

#[target_feature(enable = "avx512f,vaes")]
#[allow(clippy::too_many_arguments)]
unsafe fn encrypt_8_checked_raw(
    enc_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    pt_ptr: *const __m512i,
    fwd_tw_ptr: *const __m512i,
    ver_tw_ptr: *const __m512i,
    out_ptr: *mut __m512i,
    #[cfg(test)] ct_hook: Option<CtHook<'_, '_>>,
    #[cfg(test)] active: usize,
    #[cfg(test)] block_offset_idx: usize,
) -> Result<(), usize> {
    // SAFETY: Caller guarantees each base pointer has provenance over the full
    // 128-byte object, so unaligned loads at offset 0 and `.add(1)` (byte 64)
    // stay strictly in bounds and preserve Stacked Borrows provenance.
    let mut pt0 = _mm512_loadu_si512(pt_ptr);
    let mut pt1 = _mm512_loadu_si512(pt_ptr.add(1));
    let mut tw0 = _mm512_loadu_si512(fwd_tw_ptr);
    let mut tw1 = _mm512_loadu_si512(fwd_tw_ptr.add(1));
    let mut vtw0 = _mm512_loadu_si512(ver_tw_ptr);
    let mut vtw1 = _mm512_loadu_si512(ver_tw_ptr.add(1));

    // Forward 8-block interleaved XTS-AES-256 encryption in ZMM registers.
    let mut rk_z = broadcast_rk(&enc_data_rk[0]);
    let mut ct0 = _mm512_xor_si512(_mm512_xor_si512(pt0, tw0), rk_z);
    let mut ct1 = _mm512_xor_si512(_mm512_xor_si512(pt1, tw1), rk_z);
    for rk in &enc_data_rk[1..AES256_ROUNDS] {
        rk_z = broadcast_rk(rk);
        ct0 = _mm512_aesenc_epi128(ct0, rk_z);
        ct1 = _mm512_aesenc_epi128(ct1, rk_z);
    }
    rk_z = broadcast_rk(&enc_data_rk[AES256_ROUNDS]);
    ct0 = _mm512_xor_si512(_mm512_aesenclast_epi128(ct0, rk_z), tw0);
    ct1 = _mm512_xor_si512(_mm512_aesenclast_epi128(ct1, rk_z), tw1);

    // Test-only ciphertext fault injection before the in-register inverse check.
    #[cfg(test)]
    if let Some(hook) = ct_hook {
        let mut tmp = [[0u8; AES_BLOCK_LEN]; 8];
        let tmp_ptr = tmp.as_flattened_mut().as_mut_ptr().cast::<__m512i>();
        _mm512_storeu_si512(tmp_ptr, ct0);
        _mm512_storeu_si512(tmp_ptr.add(1), ct1);
        for (lane, blk) in tmp.iter_mut().enumerate().take(active) {
            hook(block_offset_idx + lane, blk);
        }
        let tmp_rd = tmp.as_flattened().as_ptr().cast::<__m512i>();
        ct0 = _mm512_loadu_si512(tmp_rd);
        ct1 = _mm512_loadu_si512(tmp_rd.add(1));
        crate::aes::volatile_zeroize_blocks(&mut tmp);
    }

    // Check independent tweak consistency in-register.
    let tw_diff0 = _mm512_xor_si512(tw0, vtw0);
    let tw_diff1 = _mm512_xor_si512(tw1, vtw1);

    // Immediate 8-block interleaved inverse pass using independent dec_data_rk
    // and ver_tweaks while ciphertext remains strictly in ZMM registers.
    rk_z = broadcast_rk(&dec_data_rk[0]);
    let mut rec0 = _mm512_xor_si512(_mm512_xor_si512(ct0, vtw0), rk_z);
    let mut rec1 = _mm512_xor_si512(_mm512_xor_si512(ct1, vtw1), rk_z);
    for rk in &dec_data_rk[1..AES256_ROUNDS] {
        rk_z = broadcast_rk(rk);
        rec0 = _mm512_aesdec_epi128(rec0, rk_z);
        rec1 = _mm512_aesdec_epi128(rec1, rk_z);
    }
    rk_z = broadcast_rk(&dec_data_rk[AES256_ROUNDS]);
    rec0 = _mm512_xor_si512(_mm512_aesdeclast_epi128(rec0, rk_z), vtw0);
    rec1 = _mm512_xor_si512(_mm512_aesdeclast_epi128(rec1, rk_z), vtw1);

    // In-register compare across all 8 128-bit blocks (vpxorq + vptestmq).
    let diff0 = _mm512_xor_si512(pt0, rec0);
    let diff1 = _mm512_xor_si512(pt1, rec1);
    let mask0 = _mm512_test_epi64_mask(diff0, diff0) | _mm512_test_epi64_mask(tw_diff0, tw_diff0);
    let mask1 = _mm512_test_epi64_mask(diff1, diff1) | _mm512_test_epi64_mask(tw_diff1, tw_diff1);

    let result = if (mask0 | mask1) == 0 {
        _mm512_storeu_si512(out_ptr, ct0);
        _mm512_storeu_si512(out_ptr.add(1), ct1);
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

    // Best-effort scrub of sensitive ZMM register locals (including the last
    // broadcast round-key register) before returning. Note: compiler register
    // allocation may still retain transient copies in other ZMM registers.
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
    rk_z = zero;
    core::hint::black_box((pt0, pt1, tw0, tw1, vtw0, vtw1, ct0, ct1, rec0, rec1, rk_z));

    result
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
#[allow(clippy::too_many_arguments)]
pub unsafe fn encrypt_8_checked(
    enc_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    pt: &[[u8; AES_BLOCK_LEN]; 8],
    fwd_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    ver_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    out_ct: &mut [[u8; AES_BLOCK_LEN]; 8],
    #[cfg(test)] ct_hook: Option<CtHook<'_, '_>>,
    #[cfg(test)] active: usize,
    #[cfg(test)] block_offset_idx: usize,
) -> Result<(), usize> {
    // SAFETY: Every pointer is derived from its full 128-byte flattened array
    // (`8 × 16 = 128 B`), preserving provenance across both 64-byte ZMM halves.
    encrypt_8_checked_raw(
        enc_data_rk,
        dec_data_rk,
        pt.as_flattened().as_ptr().cast::<__m512i>(),
        fwd_tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        ver_tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        out_ct.as_flattened_mut().as_mut_ptr().cast::<__m512i>(),
        #[cfg(test)]
        ct_hook,
        #[cfg(test)]
        active,
        #[cfg(test)]
        block_offset_idx,
    )
}

/// Executes an 8-block (128-byte) interleaved AVX-512 `VAES` XTS-AES-256
/// encrypt-then-decrypt directly over a 128-byte caller slice with zero
/// intermediate plaintext/ciphertext copying.
///
/// Ciphertext is written back to `data` **only** if all 8 blocks and all 8
/// independent tweaks pass the in-register compare (`vpxorq` + `vptestmq`).
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true` on the
/// current CPU/OS.
#[cfg(any(not(test), all(target_arch = "x86_64", target_feature = "sse")))]
#[target_feature(enable = "avx512f,vaes")]
pub unsafe fn encrypt_8_checked_in_place(
    enc_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    data: &mut [u8; 128],
    fwd_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    ver_tweaks: &[[u8; AES_BLOCK_LEN]; 8],
) -> Result<(), usize> {
    // SAFETY: `data_ptr` is derived from the full 128-byte `&mut [u8; 128]`
    // slice; plaintext is loaded into registers before any store occurs, and
    // tweak pointers come from their full 128-byte flattened arrays.
    let data_ptr = data.as_mut_ptr().cast::<__m512i>();
    encrypt_8_checked_raw(
        enc_data_rk,
        dec_data_rk,
        data_ptr.cast_const(),
        fwd_tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        ver_tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        data_ptr,
        #[cfg(test)]
        None,
        #[cfg(test)]
        8,
        #[cfg(test)]
        0,
    )
}

/// Core 8-block interleaved AVX-512F + VAES XTS-AES-256 decrypt over 128 bytes.
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true`, and both
/// pointers must have provenance covering 128 contiguous bytes.
#[target_feature(enable = "avx512f,vaes")]
unsafe fn decrypt_8_raw(
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    tw_ptr: *const __m512i,
    buf_ptr: *mut __m512i,
) {
    // SAFETY: Both pointers cover 128 contiguous bytes (offsets 0 and 64 B),
    // and `buf_ptr` is used as a single mutable pointer for load-then-store.
    let mut tw0 = _mm512_loadu_si512(tw_ptr);
    let mut tw1 = _mm512_loadu_si512(tw_ptr.add(1));
    let mut rk_z = broadcast_rk(&dec_data_rk[0]);
    let mut st0 = _mm512_xor_si512(_mm512_xor_si512(_mm512_loadu_si512(buf_ptr), tw0), rk_z);
    let mut st1 = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_loadu_si512(buf_ptr.add(1)), tw1),
        rk_z,
    );
    for rk in &dec_data_rk[1..AES256_ROUNDS] {
        rk_z = broadcast_rk(rk);
        st0 = _mm512_aesdec_epi128(st0, rk_z);
        st1 = _mm512_aesdec_epi128(st1, rk_z);
    }
    rk_z = broadcast_rk(&dec_data_rk[AES256_ROUNDS]);
    st0 = _mm512_xor_si512(_mm512_aesdeclast_epi128(st0, rk_z), tw0);
    st1 = _mm512_xor_si512(_mm512_aesdeclast_epi128(st1, rk_z), tw1);
    _mm512_storeu_si512(buf_ptr, st0);
    _mm512_storeu_si512(buf_ptr.add(1), st1);

    let zero = _mm512_setzero_si512();
    tw0 = zero;
    tw1 = zero;
    st0 = zero;
    st1 = zero;
    rk_z = zero;
    core::hint::black_box((tw0, tw1, st0, st1, rk_z));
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
    // SAFETY: Pointers are derived from the full 128-byte flattened arrays.
    decrypt_8_raw(
        dec_data_rk,
        tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        buf.as_flattened_mut().as_mut_ptr().cast::<__m512i>(),
    );
}

/// Executes an 8-block (128-byte) interleaved AVX-512 `VAES` XTS-AES-256
/// decrypt directly over a 128-byte caller slice with zero intermediate copying.
///
/// # Safety
/// Caller must have verified [`has_avx512_vaes()`] returns `true` on the
/// current CPU/OS.
#[target_feature(enable = "avx512f,vaes")]
pub unsafe fn decrypt_8_in_place(
    dec_data_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
    tweaks: &[[u8; AES_BLOCK_LEN]; 8],
    data: &mut [u8; 128],
) {
    // SAFETY: Pointers are derived from the full 128-byte tweak array and data slice.
    decrypt_8_raw(
        dec_data_rk,
        tweaks.as_flattened().as_ptr().cast::<__m512i>(),
        data.as_mut_ptr().cast::<__m512i>(),
    );
}
