//! Self-contained `#![no_std]` AES-256 primitives, GF(2^128) XTS tweak math,
//! constant-time byte comparison, and volatile zeroization.
//!
//! Zero external crate dependencies are used so `p0-vaes` stays strictly
//! standalone across both host tests and `x86_64-unknown-none`.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

/// AES block length in bytes (128 bits).
pub const AES_BLOCK_LEN: usize = 16;

/// AES-256 key length in bytes (256 bits).
pub const AES256_KEY_LEN: usize = 32;

/// Number of AES-256 cipher rounds.
pub const AES256_ROUNDS: usize = 14;

/// Number of 128-bit round keys in an expanded AES-256 schedule (`14 + 1`).
pub const AES256_ROUND_KEYS: usize = AES256_ROUNDS + 1;

/// IEEE P1619 GF(2^128) irreducible polynomial feedback byte (`x^7 + x^2 + x + 1`).
const GF128_REDUCTION: u8 = 0x87;

/// Expands a 32-byte AES-256 key into 15 forward 128-bit round keys using the
/// constant-time algebraic S-box (zero lookup tables).
pub fn expand_enc_keys(key: &[u8; AES256_KEY_LEN]) -> [[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS] {
    let mut words = [0u8; AES256_ROUND_KEYS * AES_BLOCK_LEN];
    words[..AES256_KEY_LEN].copy_from_slice(key);

    let mut rcon = 0x01u8;
    let mut pos = AES256_KEY_LEN;
    while pos < words.len() {
        let mut temp = [
            words[pos - 4],
            words[pos - 3],
            words[pos - 2],
            words[pos - 1],
        ];
        if pos.is_multiple_of(AES256_KEY_LEN) {
            temp = [
                sbox_ct(temp[1]) ^ rcon,
                sbox_ct(temp[2]),
                sbox_ct(temp[3]),
                sbox_ct(temp[0]),
            ];
            rcon = xtime(rcon);
        } else if pos % AES256_KEY_LEN == 16 {
            temp = [
                sbox_ct(temp[0]),
                sbox_ct(temp[1]),
                sbox_ct(temp[2]),
                sbox_ct(temp[3]),
            ];
        }
        for i in 0..4 {
            words[pos + i] = words[pos - AES256_KEY_LEN + i] ^ temp[i];
        }
        pos += 4;
    }

    let mut rk = [[0u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS];
    for (i, slot) in rk.iter_mut().enumerate() {
        let start = i * AES_BLOCK_LEN;
        slot.copy_from_slice(&words[start..start + AES_BLOCK_LEN]);
    }
    volatile_zeroize_bytes(&mut words);
    rk
}

/// Expands a 32-byte AES-256 key into 15 Equivalent Inverse Cipher round keys
/// directly compatible with both scalar equivalent-inverse decrypt and x86-64
/// `VAESDEC` / `VAESDECLAST`.
///
/// The intermediate forward schedule is wiped with volatile writes before
/// returning.
pub fn expand_dec_keys(key: &[u8; AES256_KEY_LEN]) -> [[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS] {
    let mut enc = expand_enc_keys(key);
    let mut dec = [[0u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS];
    dec[0] = enc[AES256_ROUNDS];
    for r in 1..AES256_ROUNDS {
        let mut k = enc[AES256_ROUNDS - r];
        inv_mix_columns(&mut k);
        dec[r] = k;
    }
    dec[AES256_ROUNDS] = enc[0];
    volatile_zeroize_round_keys(&mut enc);
    dec
}

/// Encrypts a single 16-byte block using pure-Rust AES-256 forward round keys.
pub fn encrypt_block_scalar(
    state: &mut [u8; AES_BLOCK_LEN],
    rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
) {
    xor_block(state, &rk[0]);
    for round_key in &rk[1..AES256_ROUNDS] {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        xor_block(state, round_key);
    }
    sub_bytes(state);
    shift_rows(state);
    xor_block(state, &rk[AES256_ROUNDS]);
}

/// Decrypts a single 16-byte block using pure-Rust Equivalent Inverse Cipher
/// round keys (matching `VAESDEC`/`VAESDECLAST` semantics).
pub fn decrypt_block_scalar(
    state: &mut [u8; AES_BLOCK_LEN],
    dec_rk: &[[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS],
) {
    xor_block(state, &dec_rk[0]);
    for round_key in &dec_rk[1..AES256_ROUNDS] {
        inv_sub_bytes(state);
        inv_shift_rows(state);
        inv_mix_columns(state);
        xor_block(state, round_key);
    }
    inv_sub_bytes(state);
    inv_shift_rows(state);
    xor_block(state, &dec_rk[AES256_ROUNDS]);
}

#[inline]
pub fn xor_block(dst: &mut [u8; AES_BLOCK_LEN], mask: &[u8; AES_BLOCK_LEN]) {
    for (d, m) in dst.iter_mut().zip(mask.iter()) {
        *d ^= *m;
    }
}

/// Constant-time OR-reduction of `a ^ b` over 16 bytes (returns `0` iff equal).
#[inline]
pub fn ct_diff_block(a: &[u8; AES_BLOCK_LEN], b: &[u8; AES_BLOCK_LEN]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff
}

/// Multiplies a 128-bit little-endian GF(2^128) element by the primitive
/// element `α` modulo `x^128 + x^7 + x^2 + x + 1` in constant time.
#[inline]
pub fn gf128_mul_alpha(tweak: &mut [u8; AES_BLOCK_LEN]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    let mask = 0u8.wrapping_sub(carry);
    tweak[0] ^= GF128_REDUCTION & mask;
}

/// Zeroizes `buf` via volatile byte writes followed by a `SeqCst` compiler
/// fence so the optimizer cannot eliminate the wipe.
#[inline]
pub fn volatile_zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is derived from a valid exclusive `&mut [u8]` slice.
        unsafe {
            write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizes an AES-256 expanded round-key schedule via volatile writes.
#[inline]
pub fn volatile_zeroize_round_keys(rk: &mut [[u8; AES_BLOCK_LEN]; AES256_ROUND_KEYS]) {
    for key in rk.iter_mut() {
        for byte in key.iter_mut() {
            // SAFETY: `byte` is derived from a valid exclusive `&mut` array.
            unsafe {
                write_volatile(byte, 0);
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizes an 8-block scratch array via volatile writes.
#[inline]
pub fn volatile_zeroize_blocks<const N: usize>(blocks: &mut [[u8; AES_BLOCK_LEN]; N]) {
    for blk in blocks.iter_mut() {
        for byte in blk.iter_mut() {
            // SAFETY: `byte` is derived from a valid exclusive `&mut` array.
            unsafe {
                write_volatile(byte, 0);
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn xtime(x: u8) -> u8 {
    let hi = x >> 7;
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(hi))
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// Constant-time multiplicative inverse in `GF(2^8)` modulo
/// `x^8 + x^4 + x^3 + x + 1` via Fermat's little theorem (`x^254`), mapping
/// `0 -> 0` with zero branches and zero lookup tables.
#[inline]
fn gf256_inv(x: u8) -> u8 {
    let x2 = gmul(x, x);
    let x3 = gmul(x2, x);
    let x6 = gmul(x3, x3);
    let x7 = gmul(x6, x);
    let x14 = gmul(x7, x7);
    let x15 = gmul(x14, x);
    let x30 = gmul(x15, x15);
    let x60 = gmul(x30, x30);
    let x63 = gmul(x60, x3);
    let x126 = gmul(x63, x63);
    let x127 = gmul(x126, x);
    gmul(x127, x127)
}

/// Constant-time forward AES S-box (FIPS 197 §5.1.1) using only bitwise ops.
#[inline]
fn sbox_ct(x: u8) -> u8 {
    let inv = gf256_inv(x);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

/// Constant-time inverse AES S-box (FIPS 197 §5.3.2) using only bitwise ops.
#[inline]
fn inv_sbox_ct(x: u8) -> u8 {
    let aff = x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
    gf256_inv(aff)
}

#[inline]
fn sub_bytes(s: &mut [u8; AES_BLOCK_LEN]) {
    for b in s.iter_mut() {
        *b = sbox_ct(*b);
    }
}

#[inline]
fn inv_sub_bytes(s: &mut [u8; AES_BLOCK_LEN]) {
    for b in s.iter_mut() {
        *b = inv_sbox_ct(*b);
    }
}

#[inline]
fn shift_rows(s: &mut [u8; AES_BLOCK_LEN]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

#[inline]
fn inv_shift_rows(s: &mut [u8; AES_BLOCK_LEN]) {
    let t = *s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
}

#[inline]
fn mix_columns(s: &mut [u8; AES_BLOCK_LEN]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let xor_all = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ xor_all ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ xor_all ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ xor_all ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ xor_all ^ xtime(a3 ^ a0);
    }
}

#[inline]
fn inv_mix_columns(s: &mut [u8; AES_BLOCK_LEN]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
        s[i + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
        s[i + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
        s[i + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 197 §5.1.1 forward S-box reference table (test-only).
    #[rustfmt::skip]
    const SBOX_REF: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ];

    /// FIPS 197 §5.3.2 inverse S-box reference table (test-only).
    #[rustfmt::skip]
    const INV_SBOX_REF: [u8; 256] = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
    ];

    #[test]
    fn algebraic_sbox_and_inv_sbox_match_fips_197_exhaustively() {
        for x in 0u8..=255 {
            assert_eq!(
                sbox_ct(x),
                SBOX_REF[x as usize],
                "sbox mismatch at {x:#04x}"
            );
            assert_eq!(
                inv_sbox_ct(x),
                INV_SBOX_REF[x as usize],
                "inv_sbox mismatch at {x:#04x}"
            );
            assert_eq!(inv_sbox_ct(sbox_ct(x)), x, "roundtrip mismatch at {x:#04x}");
        }
    }
}
