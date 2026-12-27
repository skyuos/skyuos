//! Constant-time, `#![no_std]` X25519 with 128-bit additive group-order scalar
//! blinding, randomized projective-coordinate blinding, and dual-execution
//! differential fault attack (DFA) verification.
//!
//! Designed for bare-metal (`x86_64-unknown-none`) Partition 0 targets where
//! `aws-lc-sys` cannot be built because it requires C libc / `std`.
//!
//! # Countermeasures
//! - **Constant-time `GF(2^255 - 19)` 5x51-bit arithmetic:** overflow-free
//!   `u64`/`u128` field operations, Fermat `p - 2` inversion, canonical RFC 7748
//!   reduction (bit 255 cleared on decode), arithmetic-mask `cswap`, and zero
//!   secret-dependent branches or table indexing.
//! - **128-bit additive group-order scalar blinding:** computes the Legendre
//!   symbol of `u^3 + 486662 u^2 + u (mod p)` in constant time to select the
//!   exact group order — `8 * l` on Curve25519 (`E(F_p)`) or `4 * l'` on its
//!   quadratic twist (`E'(F_p)`) — then forms `k_blind = clamp(k) + r * order`
//!   in 384-bit (`[u64; 6]`) arithmetic using a fresh non-zero 128-bit mask
//!   `r` (independent `r_a != r_b` across the two dual-execution passes, without
//!   forcing the LSB of `r` so bits `3..=254` are all randomized). Preserves
//!   exact RFC 7748 parity on **both** Curve25519 and its quadratic twist.
//! - **Randomized projective-coordinate blinding:** initializes the 384-bit
//!   RFC 7748 Montgomery ladder with `(X_2, Z_2) = (r_2, 0)` and
//!   `(X_3, Z_3) = (r_3 * u, r_3)` using non-zero `F_p^*` masks (constant-time
//!   `0 -> 1` fallback), and re-randomizes `(X_2, Z_2, X_3, Z_3)` at bit 192
//!   with independent non-zero masks derived via domain-separated SHA-512.
//! - **Dual-execution DFA verification:** [`x25519_blinded_dual_check`] and
//!   [`x25519_basepoint_blinded_dual_check`] execute the blinded 384-bit ladder
//!   twice with independent scalar and projective masks, compare outputs in
//!   constant time (zeroizing explicit output buffers and returning
//!   [`X25519BlindedError::FaultDetected`] on mismatch), and reject
//!   non-contributory (all-zero) shared secrets in constant time with
//!   [`X25519BlindedError::DegenerateKey`]. **Limit:** dual execution compares
//!   two passes over the same input scalar, so it cannot detect a scalar
//!   corrupted in memory before both passes begin.
//! - **Memory hygiene:** explicit scalar, limb, mask, and output buffers are
//!   wiped via `Zeroize`/`Zeroizing` (software zeroization does not guarantee
//!   erasure of compiler-spilled registers or copied stack temporaries).

use core::fmt;
use core::hint::black_box;

use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Byte length of an X25519 scalar, u-coordinate point, or shared secret.
pub const X25519_FIELD_LEN: usize = 32;

/// Byte length of a blinding mask seed passed to one blinded ladder execution.
pub const X25519_BLINDING_MASK_LEN: usize = 64;

/// RFC 7748 basepoint `u = 9`.
pub const X25519_BASEPOINT: [u8; X25519_FIELD_LEN] = {
    let mut bp = [0u8; X25519_FIELD_LEN];
    bp[0] = 9;
    bp
};

/// Domain separator for expanding a 64-byte blinding mask into independent
/// bit-192 projective re-randomization factors.
const MID_MASK_DOMAIN: &[u8] = b"skyuos/x25519-mid-mask/v1";

/// Domain separator for deriving an independent 128-bit additive scalar
/// blinding multiplier `r` from a 64-byte blinding mask.
const SCALAR_MASK_DOMAIN: &[u8] = b"skyuos/x25519-scalar-mask/v1";

/// Full order of Curve25519 `E(F_p)`:
/// `8 * l = 0x80000000000000000000000000000000a6f7cef517bce6b2c09318d2e7ae9f68`
/// in little-endian `u64` limbs.
const ORDER_CURVE: [u64; 4] = [
    0xc093_18d2_e7ae_9f68,
    0xa6f7_cef5_17bc_e6b2,
    0x0000_0000_0000_0000,
    0x8000_0000_0000_0000,
];

/// Full order of the quadratic twist `E'(F_p)`:
/// `4 * l' = 0x7fffffffffffffffffffffffffffffff5908310ae843194d3f6ce72d18516074`
/// in little-endian `u64` limbs.
const ORDER_TWIST: [u64; 4] = [
    0x3f6c_e72d_1851_6074,
    0x5908_310a_e843_194d,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

/// Canonical little-endian encoding of `p - 1 = 2^255 - 20` (Legendre symbol `-1`).
const P_MINUS_1_BYTES: [u8; X25519_FIELD_LEN] = {
    let mut b = [0xffu8; X25519_FIELD_LEN];
    b[0] = 0xec;
    b[31] = 0x7f;
    b
};

/// Montgomery curve constant `A = 486662` in 5x51-bit limbs.
const MONTGOMERY_A: Fe = Fe([486_662, 0, 0, 0, 0]);

/// Errors returned by blinded, dual-checked X25519 operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum X25519BlindedError {
    /// The two independently blinded Montgomery ladder executions disagreed,
    /// indicating a transient or differential fault attack (DFA).
    FaultDetected,
    /// The resulting X25519 output was all-zero (non-contributory / low-order).
    DegenerateKey,
}

impl fmt::Display for X25519BlindedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FaultDetected => {
                f.write_str("blinded X25519 dual-execution mismatch (fault detected)")
            }
            Self::DegenerateKey => f.write_str("non-contributory or all-zero X25519 output"),
        }
    }
}

impl core::error::Error for X25519BlindedError {}

// -----------------------------------------------------------------------------
// GF(2^255 - 19) in 5x51-bit limbs (constant-time, overflow-free)
// -----------------------------------------------------------------------------

/// Bitmask for a single 51-bit radix limb (`2^51 - 1`).
const MASK51: u64 = (1u64 << 51) - 1;

/// `2 * p = 2 * (2^255 - 19)` split into 5x51-bit limbs.
///
/// Every limb satisfies `TWOP[i] >= 2^51`, so for any weakly reduced `Fe` whose
/// limbs satisfy `0 <= b[i] <= 2^51`, `a[i] + TWOP[i] - b[i] > 0` never underflows.
const TWOP: [u64; 5] = [
    2 * ((1u64 << 51) - 19),
    2 * MASK51,
    2 * MASK51,
    2 * MASK51,
    2 * MASK51,
];

/// RFC 7748 Montgomery curve constant `a24 = (486662 - 2) / 4 = 121665`.
const A24: u128 = 121_665;

/// Element of `GF(2^255 - 19)` represented as 5 little-endian 51-bit limbs.
///
/// Invariant after every public constructor and arithmetic method:
/// `0 <= self.0[i] <= 2^51` for all `i`.
#[derive(Copy, Clone, Zeroize)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    #[cfg(test)]
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Decodes a 32-byte little-endian RFC 7748 u-coordinate, clearing bit 255.
    #[inline]
    fn from_bytes(bytes: &[u8; X25519_FIELD_LEN]) -> Self {
        let mut w = [0u8; 8];

        w.copy_from_slice(&bytes[0..8]);
        let l0 = u64::from_le_bytes(w) & MASK51;

        w.copy_from_slice(&bytes[6..14]);
        let l1 = (u64::from_le_bytes(w) >> 3) & MASK51;

        w.copy_from_slice(&bytes[12..20]);
        let l2 = (u64::from_le_bytes(w) >> 6) & MASK51;

        w.copy_from_slice(&bytes[19..27]);
        let l3 = (u64::from_le_bytes(w) >> 1) & MASK51;

        w.copy_from_slice(&bytes[24..32]);
        let l4 = (u64::from_le_bytes(w) >> 12) & MASK51;

        w.zeroize();
        Self([l0, l1, l2, l3, l4])
    }

    /// Decodes a 32-byte mask into a guaranteed non-zero element of `F_p^*`.
    ///
    /// Reduces canonically mod `p` (clearing bit 255) and maps `0 -> 1` in
    /// constant time with no secret-dependent branches.
    fn from_bytes_nonzero(bytes: &[u8; X25519_FIELD_LEN]) -> Self {
        let raw = Self::from_bytes(bytes);
        let canonical = Zeroizing::new(raw.to_bytes());
        let is_zero = ct_is_zero_bit(&*canonical) as u64;
        let mask = 0u64.wrapping_sub(is_zero);

        let mut out = Self::from_bytes(&canonical);
        out.0[0] = (out.0[0] & !mask) | (1u64 & mask);
        out.0[1] &= !mask;
        out.0[2] &= !mask;
        out.0[3] &= !mask;
        out.0[4] &= !mask;
        out
    }

    /// Weakly reduces limbs so every limb satisfies `0 <= r[i] <= 2^51`.
    #[inline]
    fn reduce_weak(mut r: [u64; 5]) -> Self {
        let mut c = r[0] >> 51;
        r[0] &= MASK51;
        r[1] += c;

        c = r[1] >> 51;
        r[1] &= MASK51;
        r[2] += c;

        c = r[2] >> 51;
        r[2] &= MASK51;
        r[3] += c;

        c = r[3] >> 51;
        r[3] &= MASK51;
        r[4] += c;

        c = r[4] >> 51;
        r[4] &= MASK51;
        r[0] += c * 19;

        c = r[0] >> 51;
        r[0] &= MASK51;
        r[1] += c;

        Self(r)
    }

    #[inline]
    fn add(&self, rhs: &Self) -> Self {
        Self::reduce_weak([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(&self, rhs: &Self) -> Self {
        Self::reduce_weak([
            self.0[0] + TWOP[0] - rhs.0[0],
            self.0[1] + TWOP[1] - rhs.0[1],
            self.0[2] + TWOP[2] - rhs.0[2],
            self.0[3] + TWOP[3] - rhs.0[3],
            self.0[4] + TWOP[4] - rhs.0[4],
        ])
    }

    #[inline]
    fn mul_a24(&self) -> Self {
        let mut t = [
            (self.0[0] as u128) * A24,
            (self.0[1] as u128) * A24,
            (self.0[2] as u128) * A24,
            (self.0[3] as u128) * A24,
            (self.0[4] as u128) * A24,
        ];
        Self::carry_u128(&mut t)
    }

    #[inline]
    fn carry_u128(t: &mut [u128; 5]) -> Self {
        let m = MASK51 as u128;

        let c0 = t[0] >> 51;
        let mut r0 = (t[0] & m) as u64;
        t[1] += c0;

        let c1 = t[1] >> 51;
        let mut r1 = (t[1] & m) as u64;
        t[2] += c1;

        let c2 = t[2] >> 51;
        let r2 = (t[2] & m) as u64;
        t[3] += c2;

        let c3 = t[3] >> 51;
        let r3 = (t[3] & m) as u64;
        t[4] += c3;

        let c4 = t[4] >> 51;
        let r4 = (t[4] & m) as u64;

        let wrap = (r0 as u128) + c4 * 19;
        let c0_wrap = (wrap >> 51) as u64;
        r0 = (wrap & m) as u64;
        r1 += c0_wrap;

        // `r1` can exceed `2^51` after adding a multi-bit `c0_wrap` from `mul`;
        // finish with `reduce_weak` so every limb obeys `<= 2^51`.
        Self::reduce_weak([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn mul(&self, rhs: &Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        // Max term is `2^51 * 19 * 2^51 < 2^107`; max sum of 5 terms is `< 2^110`.
        let mut t = [
            a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19,
            a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19,
            a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19,
            a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19,
            a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0,
        ];
        Self::carry_u128(&mut t)
    }

    #[inline]
    fn square(&self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let a0_2 = a0 * 2;
        let a1_2 = a1 * 2;

        let a3_38 = a3 * 38;
        let a4_19 = a4 * 19;
        let a4_38 = a4 * 38;

        let mut t = [
            a0 * a0 + a1 * a4_38 + a2 * a3_38,
            a0_2 * a1 + a2 * a4_38 + a3 * a3 * 19,
            a0_2 * a2 + a1 * a1 + a3 * a4_38,
            a0_2 * a3 + a1_2 * a2 + a4 * a4_19,
            a0_2 * a4 + a1_2 * a3 + a2 * a2,
        ];
        Self::carry_u128(&mut t)
    }

    #[inline]
    fn sq_n(&self, n: usize) -> Self {
        let mut r = *self;
        for _ in 0..n {
            r = r.square();
        }
        r
    }

    /// Computes `self^(p - 2) = self^(2^255 - 21) mod p` in constant time.
    ///
    /// Returns `0` when `self == 0`, matching RFC 7748 §5.
    fn invert(&self) -> Self {
        let s2 = self.square(); // 2
        let x2 = s2.mul(self); // 3 = 2^2 - 1
        let x3 = x2.square().mul(self); // 7 = 2^3 - 1
        let x5 = x3.sq_n(2).mul(&x2); // 31 = 2^5 - 1
        let x10 = x5.sq_n(5).mul(&x5); // 2^10 - 1
        let x20 = x10.sq_n(10).mul(&x10); // 2^20 - 1
        let x40 = x20.sq_n(20).mul(&x20); // 2^40 - 1
        let x50 = x40.sq_n(10).mul(&x10); // 2^50 - 1
        let x100 = x50.sq_n(50).mul(&x50); // 2^100 - 1
        let x200 = x100.sq_n(100).mul(&x100); // 2^200 - 1
        let x250 = x200.sq_n(50).mul(&x50); // 2^250 - 1
        let x11 = s2.mul(&x2).square().mul(self); // ((2 + 3) * 2) + 1 = 11
        x250.sq_n(5).mul(&x11) // 2^255 - 32 + 11 = 2^255 - 21
    }

    /// Computes the Legendre symbol `self^((p - 1) / 2) = self^(2^254 - 10) mod p`
    /// in constant time (`0`, `1`, or `p - 1`).
    fn legendre(&self) -> Self {
        let x2 = self.square().mul(self); // 2^2 - 1 = 3
        let x3 = x2.square().mul(self); // 2^3 - 1 = 7
        let x5 = x3.sq_n(2).mul(&x2); // 2^5 - 1 = 31
        let x10 = x5.sq_n(5).mul(&x5); // 2^10 - 1
        let x20 = x10.sq_n(10).mul(&x10); // 2^20 - 1
        let x40 = x20.sq_n(20).mul(&x20); // 2^40 - 1
        let x50 = x40.sq_n(10).mul(&x10); // 2^50 - 1
        let x100 = x50.sq_n(50).mul(&x50); // 2^100 - 1
        let x200 = x100.sq_n(100).mul(&x100); // 2^200 - 1
        let x250 = x200.sq_n(50).mul(&x50); // 2^250 - 1
        let x6 = x2.square(); // 6
        x250.sq_n(4).mul(&x6) // (2^250 - 1) * 2^4 + 6 = 2^254 - 10
    }

    /// Canonically reduces mod `p = 2^255 - 19` and encodes as 32 LE bytes.
    fn to_bytes(self) -> [u8; X25519_FIELD_LEN] {
        let mut h = self.0;

        // First full carry pass ensures `h < 2^255 + 19`.
        for _ in 0..2 {
            let mut c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;

            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;

            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;

            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;

            c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }

        // `q == 1` iff `h >= 2^255 - 19 == p`, else `0`.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        // Conditionally subtract `p` by adding `19` and dropping `2^255`.
        h[0] += q * 19;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;

        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;

        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;

        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; X25519_FIELD_LEN];
        out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
        out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
        out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
        out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
        h.zeroize();
        out
    }

    /// Constant-time conditional swap: swaps `a` and `b` iff `swap == 1`.
    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = black_box(0u64.wrapping_sub(swap));
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

/// Returns `1` iff `bytes` is all-zero, else `0`, without secret-dependent branches.
#[inline]
fn ct_is_zero_bit(bytes: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    let acc = black_box(acc) as u16;
    ((acc.wrapping_sub(1)) >> 15) as u8
}

/// Returns `true` iff `a` and `b` are byte-for-byte equal in constant time.
#[inline]
fn ct_eq_32(a: &[u8; X25519_FIELD_LEN], b: &[u8; X25519_FIELD_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..X25519_FIELD_LEN {
        diff |= a[i] ^ b[i];
    }
    black_box(diff) == 0
}

/// Returns `u64::MAX` iff `a == b`, else `0`, without secret-dependent branches.
#[inline]
fn ct_eq_mask_32(a: &[u8; X25519_FIELD_LEN], b: &[u8; X25519_FIELD_LEN]) -> u64 {
    let mut diff = 0u8;
    for i in 0..X25519_FIELD_LEN {
        diff |= a[i] ^ b[i];
    }
    let diff = black_box(diff) as u16;
    let is_eq = ((diff.wrapping_sub(1)) >> 15) as u64;
    0u64.wrapping_sub(is_eq)
}

/// Returns `1` iff `x == 0`, else `0`, in constant time.
#[inline]
fn is_zero_u128(x: u128) -> u128 {
    let nz = black_box(x) | black_box(x).wrapping_neg();
    (nz >> 127) ^ 1
}

/// Maps `0 -> 1` in constant time without forcing bit 0 (so all bits of `r`
/// remain uniformly distributed over non-zero 128-bit integers).
#[inline]
fn nonzero_u128(x: u128) -> u128 {
    black_box(x) | black_box(is_zero_u128(x))
}

/// Clamps a 32-byte X25519 scalar per RFC 7748 §5.
#[inline]
fn clamp_scalar(sk: &[u8; X25519_FIELD_LEN]) -> Zeroizing<[u8; X25519_FIELD_LEN]> {
    let mut k = Zeroizing::new(*sk);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Selects the exact group order (`8 * l` for `E(F_p)`, `4 * l'` for its
/// quadratic twist `E'(F_p)`) in constant time from the Legendre symbol of
/// `u^3 + 486662 u^2 + u (mod p)`.
fn select_group_order(x_1: &Fe) -> [u64; 4] {
    let rhs = x_1.mul(&x_1.mul(&x_1.add(&MONTGOMERY_A))).add(x_1);
    let leg = rhs.legendre().to_bytes();
    let is_twist = ct_eq_mask_32(&leg, &P_MINUS_1_BYTES);

    let mut order = [0u64; 4];
    for i in 0..4 {
        order[i] = (ORDER_CURVE[i] & !is_twist) | (ORDER_TWIST[i] & is_twist);
    }
    order
}

/// Derives an independent, non-zero 128-bit additive scalar blinding multiplier
/// `r` from a 64-byte blinding mask seed.
fn derive_scalar_mask(mask: &[u8; X25519_BLINDING_MASK_LEN]) -> Zeroizing<u128> {
    let mut digest = Zeroizing::new([0u8; X25519_BLINDING_MASK_LEN]);
    let mut hash = Sha512::new()
        .chain_update(SCALAR_MASK_DOMAIN)
        .chain_update(mask.as_slice())
        .finalize();
    digest.copy_from_slice(&hash);
    hash.zeroize();

    let mut r_bytes = Zeroizing::new([0u8; 16]);
    r_bytes.copy_from_slice(&digest[..16]);
    Zeroizing::new(nonzero_u128(u128::from_le_bytes(*r_bytes)))
}

/// Derives an independent pair `(r_a, r_b)` of non-zero, distinct 128-bit
/// scalar blinding multipliers for dual-execution DFA verification.
fn derive_distinct_scalar_mask_pair(
    mask_a: &[u8; X25519_BLINDING_MASK_LEN],
    mask_b: &[u8; X25519_BLINDING_MASK_LEN],
) -> (Zeroizing<u128>, Zeroizing<u128>) {
    let r_a = derive_scalar_mask(mask_a);
    let mut r_b = *derive_scalar_mask(mask_b);

    // Ensure `r_a != r_b` in constant time; if `r_a == r_b == 1`, XOR 1 gives
    // `0`, which is lifted to `2` (non-zero and distinct from `1`).
    let eq_zero = is_zero_u128(*r_a ^ r_b);
    r_b ^= black_box(eq_zero);
    let b_zero = is_zero_u128(r_b);
    r_b |= black_box(b_zero) << 1;

    (r_a, Zeroizing::new(r_b))
}

/// Computes `k_blind = clamp(k) + r * order` in 384-bit (`[u64; 6]`) arithmetic.
///
/// Overflow-free since `clamp(k) < 2^255`, `r < 2^128`, and
/// `max(ORDER_CURVE, ORDER_TWIST) < 2^255 + 2^128`, giving
/// `k_blind < 2^383 + 2^256 + 2^255 < 2^384`.
fn blind_scalar_384(
    k_clamped: &[u8; X25519_FIELD_LEN],
    order: &[u64; 4],
    r: u128,
) -> Zeroizing<[u64; 6]> {
    let mut r0 = r as u64;
    let mut r1 = (r >> 64) as u64;
    let mut prod = Zeroizing::new([0u64; 6]);

    // 4x2 -> 6 limb schoolbook multiplication: prod = r * order.
    let mut carry: u128 = 0;
    for (i, &ord_i) in order.iter().enumerate() {
        let p = (ord_i as u128) * (r0 as u128) + carry;
        prod[i] = p as u64;
        carry = p >> 64;
    }
    prod[4] = carry as u64;

    carry = 0;
    for (i, &ord_i) in order.iter().enumerate() {
        let p = (ord_i as u128) * (r1 as u128) + (prod[i + 1] as u128) + carry;
        prod[i + 1] = p as u64;
        carry = p >> 64;
    }
    prod[5] = carry as u64;

    // Add clamped scalar (4 LE u64 limbs) into prod.
    let mut k_limbs = Zeroizing::new([0u64; 4]);
    let mut w = [0u8; 8];
    for i in 0..4 {
        w.copy_from_slice(&k_clamped[i * 8..(i + 1) * 8]);
        k_limbs[i] = u64::from_le_bytes(w);
    }
    w.zeroize();

    carry = 0;
    for i in 0..6 {
        let kl = if i < 4 { k_limbs[i] as u128 } else { 0 };
        let s = (prod[i] as u128) + kl + carry;
        prod[i] = s as u64;
        carry = s >> 64;
    }
    debug_assert_eq!(carry, 0);

    r0.zeroize();
    r1.zeroize();
    prod
}

/// Expands a 64-byte mask seed into 4 non-zero `F_p^*` projective blinding
/// factors: `(r2_init, r3_init, r2_mid, r3_mid)`.
fn expand_blinding_masks(mask: &[u8; X25519_BLINDING_MASK_LEN]) -> (Fe, Fe, Fe, Fe) {
    let mut r2_bytes = Zeroizing::new([0u8; X25519_FIELD_LEN]);
    let mut r3_bytes = Zeroizing::new([0u8; X25519_FIELD_LEN]);
    r2_bytes.copy_from_slice(&mask[..32]);
    r3_bytes.copy_from_slice(&mask[32..64]);

    let r2_init = Fe::from_bytes_nonzero(&r2_bytes);
    let r3_init = Fe::from_bytes_nonzero(&r3_bytes);

    let mut mid_digest = Zeroizing::new([0u8; X25519_BLINDING_MASK_LEN]);
    let mut hash = Sha512::new()
        .chain_update(MID_MASK_DOMAIN)
        .chain_update(mask.as_slice())
        .finalize();
    mid_digest.copy_from_slice(&hash);
    hash.zeroize();

    r2_bytes.copy_from_slice(&mid_digest[..32]);
    r3_bytes.copy_from_slice(&mid_digest[32..64]);
    let r2_mid = Fe::from_bytes_nonzero(&r2_bytes);
    let r3_mid = Fe::from_bytes_nonzero(&r3_bytes);

    (r2_init, r3_init, r2_mid, r3_mid)
}

/// Test-only trace verifying that both ladder passes, non-trivial initial
/// projective blinding, and bit-192 mid-ladder re-randomization executed.
#[cfg(test)]
#[derive(Default)]
struct LadderTrace {
    passes: usize,
    init_blinded: bool,
    rerand_at_192: bool,
    distinct_k_blind: bool,
}

/// Executes one 384-bit RFC 7748 Montgomery ladder with **both**:
/// 1. 128-bit additive group-order scalar blinding (`k_blind = clamp(k) + r * order`),
///    selecting `8 * l` on `E(F_p)` or `4 * l'` on `E'(F_p)` in constant time.
/// 2. Randomized projective-coordinate blinding at initialization and bit 192.
#[cfg(test)]
fn x25519_ladder_blinded(
    scalar: &[u8; X25519_FIELD_LEN],
    u_coord: &[u8; X25519_FIELD_LEN],
    scalar_r: u128,
    proj_mask: &[u8; X25519_BLINDING_MASK_LEN],
) -> [u8; X25519_FIELD_LEN] {
    x25519_ladder_blinded_traced(
        scalar,
        u_coord,
        scalar_r,
        proj_mask,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
}

fn x25519_ladder_blinded_traced(
    scalar: &[u8; X25519_FIELD_LEN],
    u_coord: &[u8; X25519_FIELD_LEN],
    scalar_r: u128,
    proj_mask: &[u8; X25519_BLINDING_MASK_LEN],
    #[cfg(test)] fault_flip_mid: Option<u8>,
    #[cfg(test)] mut obs: Option<&mut ([u64; 6], bool, bool)>,
) -> [u8; X25519_FIELD_LEN] {
    let k_clamped = clamp_scalar(scalar);
    let x_1 = Fe::from_bytes(u_coord);
    let order = Zeroizing::new(select_group_order(&x_1));
    let k_blind = blind_scalar_384(&k_clamped, &order, scalar_r);

    let (mut r2_init, mut r3_init, mut r2_mid, mut r3_mid) = expand_blinding_masks(proj_mask);

    // Randomized projective initialization:
    //   P_2 = O = (r2_init : 0)
    //   P_3 = P = (r3_init * x_1 : r3_init)
    let mut x_2 = r2_init;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = r3_init.mul(&x_1);
    let mut z_3 = r3_init;
    let mut swap: u64 = 0;

    #[cfg(test)]
    let init_blinded = r2_init.0 != Fe::ONE.0 || r3_init.0 != Fe::ONE.0;
    #[cfg(test)]
    let mut rerand_at_192 = false;

    for t in (0..384).rev() {
        let k_t = (k_blind[t >> 6] >> (t & 63)) & 1;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        // Mid-ladder projective coordinate re-randomization at bit 192.
        if t == 192 {
            #[cfg(test)]
            let (before_x2, before_z3) = (x_2.0, z_3.0);
            x_2 = x_2.mul(&r2_mid);
            z_2 = z_2.mul(&r2_mid);
            x_3 = x_3.mul(&r3_mid);
            z_3 = z_3.mul(&r3_mid);
            #[cfg(test)]
            {
                rerand_at_192 = x_2.0 != before_x2 || z_3.0 != before_z3;
                if let Some(bit) = fault_flip_mid {
                    x_2.0[0] ^= 1u64 << (bit & 7);
                }
            }
        }

        let a = x_2.add(&z_2);
        let aa = a.square();
        let b = x_2.sub(&z_2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x_3.add(&z_3);
        let d = x_3.sub(&z_3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        let x_3_next = da.add(&cb).square();
        let z_3_next = x_1.mul(&da.sub(&cb).square());
        let x_2_next = aa.mul(&bb);
        let z_2_next = e.mul(&aa.add(&e.mul_a24()));

        x_2 = x_2_next;
        z_2 = z_2_next;
        x_3 = x_3_next;
        z_3 = z_3_next;
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    let mut inv = z_2.invert();
    let mut res = x_2.mul(&inv);
    let out = res.to_bytes();

    #[cfg(test)]
    if let Some(o) = obs.as_mut() {
        **o = (*k_blind, init_blinded, rerand_at_192);
    }

    r2_init.zeroize();
    r3_init.zeroize();
    r2_mid.zeroize();
    r3_mid.zeroize();
    x_2.zeroize();
    z_2.zeroize();
    x_3.zeroize();
    z_3.zeroize();
    inv.zeroize();
    res.zeroize();

    out
}

/// Shared dual-execution comparator that wipes explicit output buffers on fault
/// or non-contributory (all-zero) result.
fn verify_dual_outputs(
    mut out_a: [u8; X25519_FIELD_LEN],
    mut out_b: [u8; X25519_FIELD_LEN],
) -> Result<Zeroizing<[u8; X25519_FIELD_LEN]>, X25519BlindedError> {
    let matched = ct_eq_32(&out_a, &out_b);
    out_b.zeroize();
    if !matched {
        out_a.zeroize();
        return Err(X25519BlindedError::FaultDetected);
    }
    if ct_is_zero_bit(&out_a) == 1 {
        out_a.zeroize();
        return Err(X25519BlindedError::DegenerateKey);
    }
    Ok(Zeroizing::new(out_a))
}

fn x25519_blinded_dual_check_impl(
    scalar: &[u8; X25519_FIELD_LEN],
    peer_u: &[u8; X25519_FIELD_LEN],
    mask_a: &[u8; X25519_BLINDING_MASK_LEN],
    mask_b: &[u8; X25519_BLINDING_MASK_LEN],
    #[cfg(test)] fault_at_pass2_mid: Option<u8>,
    #[cfg(test)] fault_at_out_b: Option<(usize, u8)>,
    #[cfg(test)] trace: Option<&mut LadderTrace>,
) -> Result<Zeroizing<[u8; X25519_FIELD_LEN]>, X25519BlindedError> {
    let (r_a, r_b) = derive_distinct_scalar_mask_pair(mask_a, mask_b);
    #[cfg(test)]
    let (mut obs_a, mut obs_b) = (([0u64; 6], false, false), ([0u64; 6], false, false));

    let out_a = x25519_ladder_blinded_traced(
        scalar,
        peer_u,
        *r_a,
        mask_a,
        #[cfg(test)]
        None,
        #[cfg(test)]
        Some(&mut obs_a),
    );
    #[cfg(test)]
    let mut out_b = x25519_ladder_blinded_traced(
        scalar,
        peer_u,
        *r_b,
        mask_b,
        fault_at_pass2_mid,
        Some(&mut obs_b),
    );
    #[cfg(not(test))]
    let out_b = x25519_ladder_blinded_traced(scalar, peer_u, *r_b, mask_b);

    #[cfg(test)]
    {
        if let Some((byte, bit)) = fault_at_out_b {
            out_b[byte % X25519_FIELD_LEN] ^= 1u8 << (bit & 7);
        }
        if let Some(t) = trace {
            t.passes = 2;
            t.init_blinded = obs_a.1 && obs_b.1;
            t.rerand_at_192 = obs_a.2 && obs_b.2;
            t.distinct_k_blind = obs_a.0 != obs_b.0;
        }
    }

    verify_dual_outputs(out_a, out_b)
}

/// Computes X25519 scalar multiplication twice with independent 128-bit
/// group-order scalar blinding multipliers (`r_a != r_b`) and projective
/// coordinate blinding masks, verifies equality in constant time, and rejects
/// non-contributory (all-zero) shared secrets.
pub fn x25519_blinded_dual_check(
    scalar: &[u8; X25519_FIELD_LEN],
    peer_u: &[u8; X25519_FIELD_LEN],
    mask_a: &[u8; X25519_BLINDING_MASK_LEN],
    mask_b: &[u8; X25519_BLINDING_MASK_LEN],
) -> Result<Zeroizing<[u8; X25519_FIELD_LEN]>, X25519BlindedError> {
    x25519_blinded_dual_check_impl(
        scalar,
        peer_u,
        mask_a,
        mask_b,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
}

/// Computes the X25519 public key from `scalar` against [`X25519_BASEPOINT`]
/// twice with independent scalar and projective blinding masks, verifying
/// equality in constant time and rejecting all-zero output.
pub fn x25519_basepoint_blinded_dual_check(
    scalar: &[u8; X25519_FIELD_LEN],
    mask_a: &[u8; X25519_BLINDING_MASK_LEN],
    mask_b: &[u8; X25519_BLINDING_MASK_LEN],
) -> Result<[u8; X25519_FIELD_LEN], X25519BlindedError> {
    let pk = x25519_blinded_dual_check(scalar, &X25519_BASEPOINT, mask_a, mask_b)?;
    Ok(*pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_32(s: &str) -> [u8; 32] {
        assert_eq!(s.len(), 64);
        let bytes = s.as_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = (bytes[i * 2] as char).to_digit(16).expect("hex") as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).expect("hex") as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_det(state: &mut u64, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = splitmix64(state).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    #[test]
    fn scalar_blinding_randomizes_every_bit_3_through_254_on_curve_and_twist() {
        let sk = hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let k_clamped = clamp_scalar(&sk);
        let mut k_limbs = [0u64; 4];
        for i in 0..4 {
            k_limbs[i] = u64::from_le_bytes(k_clamped[i * 8..(i + 1) * 8].try_into().unwrap());
        }

        // Verify constant-time `0 -> 1` fallback and distinctness on identical masks.
        assert_eq!(nonzero_u128(0), 1);
        assert_eq!(nonzero_u128(42), 42);
        let identical = [0x00u8; X25519_BLINDING_MASK_LEN];
        let (ra, rb) = derive_distinct_scalar_mask_pair(&identical, &identical);
        assert_ne!(*ra, 0);
        assert_ne!(*rb, 0);
        assert_ne!(*ra, *rb);

        let mut twist_u2 = [0u8; 32];
        twist_u2[0] = 2;

        // Verify constant-time group order selector picks ORDER_CURVE for u=9 and ORDER_TWIST for u=2.
        assert_eq!(
            select_group_order(&Fe::from_bytes(&X25519_BASEPOINT)),
            ORDER_CURVE
        );
        assert_eq!(select_group_order(&Fe::from_bytes(&twist_u2)), ORDER_TWIST);

        for (label, peer_u, expected_order) in [
            ("curve", X25519_BASEPOINT, ORDER_CURVE),
            ("twist", twist_u2, ORDER_TWIST),
        ] {
            let order = select_group_order(&Fe::from_bytes(&peer_u));
            assert_eq!(order, expected_order, "{label} order mismatch");

            let mut rng = 0x5CA1_A4B1_1AD1_0000_u64;
            let mut seen_zero = [false; 255];
            let mut seen_one = [false; 255];

            for _ in 0..200 {
                let mut mask = [0u8; X25519_BLINDING_MASK_LEN];
                fill_det(&mut rng, &mut mask);
                let r = derive_scalar_mask(&mask);
                let k_blind = blind_scalar_384(&k_clamped, &order, *r);
                assert_ne!(
                    &k_blind[..4],
                    &k_limbs[..],
                    "{label}: k_blind must differ from clamp(k)"
                );
                for bit in 3..=254 {
                    let b = (k_blind[bit >> 6] >> (bit & 63)) & 1;
                    if b == 0 {
                        seen_zero[bit] = true;
                    } else {
                        seen_one[bit] = true;
                    }
                }
            }

            for bit in 3..=254 {
                assert!(
                    seen_zero[bit] && seen_one[bit],
                    "{label}: bit {bit} did not vary across 200 scalar masks"
                );
            }
        }
    }

    #[test]
    fn rfc7748_section_5_2_test_vectors() {
        let mask_a = [0x11u8; X25519_BLINDING_MASK_LEN];
        let mask_b = [0x22u8; X25519_BLINDING_MASK_LEN];

        // TV1
        let k1 = hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected1 = hex_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(
            *x25519_blinded_dual_check(&k1, &u1, &mask_a, &mask_b).unwrap(),
            expected1
        );

        // TV2 (high bit 255 of u is set!)
        let k2 = hex_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let expected2 = hex_32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(u2[31] & 0x80, 0x80);
        assert_eq!(
            *x25519_blinded_dual_check(&k2, &u2, &mask_a, &mask_b).unwrap(),
            expected2
        );

        // Iterative RFC 7748 §5.2 vectors: 1 iteration and 1000 iterations.
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        let expected_iter1 =
            hex_32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
        let expected_iter1000 =
            hex_32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");

        let r_iter = *derive_scalar_mask(&mask_a);
        for iter in 1..=1000 {
            let next = x25519_ladder_blinded(&k, &u, r_iter, &mask_a);
            u = k;
            k = next;
            if iter == 1 {
                assert_eq!(k, expected_iter1);
            }
            if iter == 1000 {
                assert_eq!(k, expected_iter1000);
            }
        }
    }

    #[test]
    fn non_canonical_u_and_bit_255_handling() {
        let mask_a = [0x33u8; X25519_BLINDING_MASK_LEN];
        let mask_b = [0x44u8; X25519_BLINDING_MASK_LEN];
        let sk = hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");

        // u = 9 vs u = 9 + p (non-canonical >= p)
        let u_canon = X25519_BASEPOINT;
        let mut u_non_canon = [0u8; 32];
        // p = 2^255 - 19 = 0x7fff...ffed; 9 + p = 0x7fff...fff6
        u_non_canon.fill(0xff);
        u_non_canon[0] = 0xf6;
        u_non_canon[31] = 0x7f;

        let mut u_bit255 = u_canon;
        u_bit255[31] |= 0x80;

        let mut u_both = u_non_canon;
        u_both[31] |= 0x80;

        let expected = x25519_basepoint_blinded_dual_check(&sk, &mask_a, &mask_b).unwrap();
        assert_eq!(
            *x25519_blinded_dual_check(&sk, &u_non_canon, &mask_a, &mask_b).unwrap(),
            expected
        );
        assert_eq!(
            *x25519_blinded_dual_check(&sk, &u_bit255, &mask_a, &mask_b).unwrap(),
            expected
        );
        assert_eq!(
            *x25519_blinded_dual_check(&sk, &u_both, &mask_a, &mask_b).unwrap(),
            expected
        );
    }

    #[test]
    fn all_12_rfc7748_small_order_points_rejected() {
        // Canonical RFC 7748 / Wycheproof low-order encodings (including
        // non-canonical u >= p and high-bit variants).
        let small_order: [[u8; 32]; 14] = [
            // 0
            hex_32("0000000000000000000000000000000000000000000000000000000000000000"),
            // 0 with bit 255
            hex_32("0000000000000000000000000000000000000000000000000000000000000080"),
            // 1
            hex_32("0100000000000000000000000000000000000000000000000000000000000000"),
            // 1 with bit 255
            hex_32("0100000000000000000000000000000000000000000000000000000000000080"),
            // order 8 (point 1)
            hex_32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            // order 8 (point 1) with bit 255
            hex_32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"),
            // order 8 (point 2)
            hex_32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            // order 8 (point 2) with bit 255
            hex_32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7"),
            // p - 1 (order 4 on twist: [2](p - 1) = 0, [4](p - 1) = O)
            hex_32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // p (0 mod p)
            hex_32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // p + 1 (1 mod p)
            hex_32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // p - 1 with bit 255
            hex_32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            // p with bit 255
            hex_32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            // p + 1 with bit 255
            hex_32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ];

        let sk = hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let mask_a = [0x55u8; X25519_BLINDING_MASK_LEN];
        let mask_b = [0x66u8; X25519_BLINDING_MASK_LEN];
        let r_a = *derive_scalar_mask(&mask_a);

        for (idx, pt) in small_order.iter().enumerate() {
            let raw = x25519_ladder_blinded(&sk, pt, r_a, &mask_a);
            assert_eq!(raw, [0u8; 32], "small-order point #{idx} must yield 0");
            assert_eq!(
                x25519_blinded_dual_check(&sk, pt, &mask_a, &mask_b),
                Err(X25519BlindedError::DegenerateKey),
                "small-order point #{idx} must be rejected"
            );
        }
    }

    #[test]
    fn blinding_invariance_and_zero_mask_fallback() {
        let mut rng = 0xB11D_1951_CAFE_BABEu64;
        let mut sk = [0u8; 32];
        let mut u = [0u8; 32];
        fill_det(&mut rng, &mut sk);
        fill_det(&mut rng, &mut u);

        let zero_mask = [0u8; X25519_BLINDING_MASK_LEN];
        let mut p_mask = [0u8; X25519_BLINDING_MASK_LEN];
        for half in p_mask.chunks_mut(32) {
            half.fill(0xff);
            half[0] = 0xed;
            half[31] = 0x7f;
        }
        let baseline = x25519_ladder_blinded(&sk, &u, 1, &zero_mask);
        assert_eq!(x25519_ladder_blinded(&sk, &u, 1, &p_mask), baseline);

        for _ in 0..32 {
            let mut m1 = [0u8; X25519_BLINDING_MASK_LEN];
            let mut m2 = [0u8; X25519_BLINDING_MASK_LEN];
            fill_det(&mut rng, &mut m1);
            fill_det(&mut rng, &mut m2);
            let out = x25519_blinded_dual_check(&sk, &u, &m1, &m2).unwrap();
            assert_eq!(*out, baseline);
        }
    }

    #[test]
    fn fault_injection_and_countermeasure_trace_on_real_dual_check() {
        let sk = hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let u = hex_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let mask_a = [0xAAu8; X25519_BLINDING_MASK_LEN];
        let mask_b = [0xBBu8; X25519_BLINDING_MASK_LEN];

        // Clean run exercises both passes, distinct blinded scalars, non-trivial init blinding, and bit-192 re-rand.
        let mut trace = LadderTrace::default();
        let ok =
            x25519_blinded_dual_check_impl(&sk, &u, &mask_a, &mask_b, None, None, Some(&mut trace));
        assert!(ok.is_ok());
        assert_eq!(trace.passes, 2);
        assert!(trace.distinct_k_blind);
        assert!(trace.init_blinded);
        assert!(trace.rerand_at_192);

        // Single-bit fault injected inside the second ladder at bit 192 triggers FaultDetected.
        for bit in [0u8, 3, 7] {
            assert_eq!(
                x25519_blinded_dual_check_impl(&sk, &u, &mask_a, &mask_b, Some(bit), None, None),
                Err(X25519BlindedError::FaultDetected)
            );
        }

        // Single-bit fault injected into the second pass output triggers FaultDetected.
        for byte in [0, 1, 15, 31] {
            for bit in [0, 3, 7] {
                assert_eq!(
                    x25519_blinded_dual_check_impl(
                        &sk,
                        &u,
                        &mask_a,
                        &mask_b,
                        None,
                        Some((byte, bit)),
                        None,
                    ),
                    Err(X25519BlindedError::FaultDetected)
                );
            }
        }
    }

    #[test]
    fn differential_parity_vs_dalek_and_aws_lc_including_twist_points() {
        let mut rng = 0xD1FF_7748_2551_9000u64;
        let mut twist_count = 0usize;

        for i in 0..256 {
            let mut sk = [0u8; 32];
            let mut pk = [0u8; 32];
            let mut mask_a = [0u8; X25519_BLINDING_MASK_LEN];
            let mut mask_b = [0u8; X25519_BLINDING_MASK_LEN];
            fill_det(&mut rng, &mut sk);
            fill_det(&mut rng, &mut pk);
            fill_det(&mut rng, &mut mask_a);
            fill_det(&mut rng, &mut mask_b);

            if i == 0 {
                pk = [0u8; 32];
                pk[0] = 2; // u = 2 is on the quadratic twist of Curve25519
            } else if i == 1 {
                pk = hex_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
            }

            let u_fe = Fe::from_bytes(&pk);
            if select_group_order(&u_fe) == ORDER_TWIST {
                twist_count += 1;
            }

            let ours_bp = x25519_basepoint_blinded_dual_check(&sk, &mask_a, &mask_b).unwrap();
            let ours_dh = x25519_blinded_dual_check(&sk, &pk, &mask_a, &mask_b).unwrap();

            // x25519-dalek
            let d_sk = x25519_dalek::StaticSecret::from(sk);
            let d_pk = x25519_dalek::PublicKey::from(&d_sk);
            let d_dh = d_sk.diffie_hellman(&x25519_dalek::PublicKey::from(pk));
            assert_eq!(ours_bp, *d_pk.as_bytes());
            assert_eq!(*ours_dh, *d_dh.as_bytes());

            // aws-lc-rs
            #[cfg(not(target_os = "none"))]
            {
                let lc_sk = aws_lc_rs::agreement::PrivateKey::from_private_key(
                    &aws_lc_rs::agreement::X25519,
                    &sk,
                )
                .unwrap();
                let lc_pk = lc_sk.compute_public_key().unwrap();
                assert_eq!(ours_bp.as_slice(), lc_pk.as_ref());

                let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(
                    &aws_lc_rs::agreement::X25519,
                    &pk,
                );
                let lc_dh: [u8; 32] =
                    aws_lc_rs::agreement::agree(&lc_sk, peer, (), |s| Ok(s.try_into().unwrap()))
                        .unwrap();
                assert_eq!(*ours_dh, lc_dh);
            }
        }

        assert!(
            twist_count >= 80,
            "expected substantial twist coverage in 256 random pairs, got {twist_count}"
        );
    }

    #[test]
    fn fe_mul_matches_inversion_identity() {
        let mut rng = 0x0FE2_5519_1234_u64;
        for _ in 0..64 {
            let mut b = [0u8; 32];
            fill_det(&mut rng, &mut b);
            let x = Fe::from_bytes_nonzero(&b);
            let inv = x.invert();
            let prod = x.mul(&inv).to_bytes();
            assert_eq!(prod, Fe::ONE.to_bytes());
        }
        assert_eq!(Fe::ZERO.invert().to_bytes(), [0u8; 32]);
    }
}
