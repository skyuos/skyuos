//! Partition 0 eight-block interleaved AVX-512 `VAES` XTS-AES-256 dual-check
//! engine behind a safe `#![no_std]` interface.
//!
//! Implements `IO08-vaes-dual-check` per `docs/skyuos-design.md` §4.3 and §7.1:
//! - **Zero external dependencies, `#![no_std]`:** Self-contained pure-Rust
//!   AES-256 key expansion, equivalent inverse cipher, table-free constant-time
//!   scalar fallback (algebraic `GF(2^8)` Fermat inversion S-box/inverse S-box
//!   with zero secret-dependent indexing or branches), and volatile zeroization.
//! - **Runtime-dispatched AVX-512F + VAES:** On `x86_64`, a `#![no_std]`
//!   `CPUID` + `XGETBV(0)` probe confirms `OSXSAVE`, ZMM/opmask state saving
//!   (`XCR0 & 0xE6 == 0xE6`), `AVX512F`, and `VAES` before executing the
//!   8-block interleaved `VAES` encrypt-then-decrypt kernel with in-register
//!   compare (`vpxorq` + `vptestmq`). On CPUs without verified support, the
//!   engine transparently runs the 8-block interleaved pure-Rust scalar
//!   fallback.
//! - **Independent verification & zeroize-on-mismatch:** Forward and inverse
//!   `K1` round-key schedules and forward/verify `K2` tweak schedules are
//!   expanded independently. Ciphertext is never released to the caller buffer
//!   until all 8 blocks pass decrypt-and-compare. Any mismatch volatile-wipes
//!   scratch buffers, caller output, and all key schedules, latches the engine
//!   halted, and returns [`DualCheckError::Mismatch`].
//! - **Safe public API:** Zero `unsafe` is exposed outside this crate.

#![no_std]

mod aes;

#[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
mod vaes;

use core::fmt;

use aes::{
    ct_diff_block, decrypt_block_scalar, encrypt_block_scalar, expand_dec_keys, expand_enc_keys,
    gf128_mul_alpha, volatile_zeroize_blocks, volatile_zeroize_bytes, volatile_zeroize_round_keys,
    xor_block, AES256_ROUND_KEYS,
};

/// Total XTS-AES-256 key length in bytes (`K1 || K2`).
pub const XTS_KEY_LEN: usize = 64;

/// Single AES-256 subkey length in bytes (`K1` or `K2`).
pub const XTS_AES_KEY_LEN: usize = 32;

/// AES block size in bytes.
pub const XTS_BLOCK_LEN: usize = aes::AES_BLOCK_LEN;

/// Virtio block sector size in bytes (`512`).
pub const XTS_SECTOR_SIZE: usize = 512;

/// Canonical SkyuOS 4 KiB volume encryption data-unit size in bytes.
pub const XTS_DATA_UNIT_SIZE: usize = 4096;

/// Number of 128-bit AES blocks processed per interleaved batch (`2 × ZMM`).
pub const INTERLEAVE_BLOCKS: usize = 8;

/// Number of bytes processed per interleaved batch (`8 × 16 = 128`).
pub const INTERLEAVE_BYTES: usize = INTERLEAVE_BLOCKS * XTS_BLOCK_LEN;

/// Active execution backend selected at runtime.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    /// 8-block interleaved `x86_64` AVX-512F + VAES with in-register compare.
    Avx512Vaes,
    /// Pure-Rust 8-block interleaved scalar XTS-AES-256 fallback.
    ScalarFallback,
}

/// Returns `true` if the current CPU and OS expose verified AVX-512F + VAES
/// support (`OSXSAVE`, `XCR0 & 0xE6 == 0xE6`, `AVX512F`, and `VAES`).
///
/// Always returns `false` on non-`x86_64` targets or soft-float `x86_64`
/// targets (where Rust forbids enabling `sse`/`avx512f`/`vaes` via
/// `#[target_feature]` due to `x86_softfloat_sse`).
#[inline]
#[must_use]
pub fn has_avx512_vaes() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
    {
        vaes::has_avx512_vaes()
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse")))]
    {
        false
    }
}

/// Returns the active runtime backend chosen by CPU/OS feature detection.
#[inline]
#[must_use]
pub fn backend() -> Backend {
    if has_avx512_vaes() {
        Backend::Avx512Vaes
    } else {
        Backend::ScalarFallback
    }
}

/// Summary returned after a successful dual-checked encryption call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DualCheckResult {
    /// Total number of 16-byte AES blocks encrypted and verified.
    pub blocks_verified: usize,
    /// Backend that executed the dual-check pass.
    pub backend: Backend,
}

/// Errors returned by [`XtsDualCheck`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DualCheckError {
    /// Input buffer was empty (XTS requires at least one 16-byte block).
    EmptyBuffer,
    /// Buffer length was not a multiple of `alignment` (`16` or `4096`).
    UnalignedLength {
        /// Actual buffer length in bytes.
        len: usize,
        /// Required alignment in bytes.
        alignment: usize,
    },
    /// Advancing the 4 KiB block LBA across a multi-block buffer overflowed `u64`.
    LbaOverflow,
    /// Encrypt-then-decrypt comparison failed at `block_offset` bytes from the
    /// start of the buffer.
    ///
    /// Fatal: the caller buffer and all key schedules have been volatile-zeroized
    /// and the engine is latched halted.
    Mismatch {
        /// Byte offset of the first mismatched 16-byte AES block.
        block_offset: usize,
    },
    /// Engine was halted by a prior dual-check mismatch or explicit zeroize.
    Halted,
}

impl fmt::Display for DualCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBuffer => f.write_str("XTS buffer must not be empty"),
            Self::UnalignedLength { len, alignment } => {
                write!(
                    f,
                    "XTS buffer length {len} is not a multiple of {alignment} bytes"
                )
            }
            Self::LbaOverflow => f.write_str("block LBA overflow across multi-block buffer"),
            Self::Mismatch { block_offset } => {
                write!(
                    f,
                    "VAES dual-check mismatch at byte offset {block_offset}; keys zeroized and halted"
                )
            }
            Self::Halted => f.write_str("p0-vaes engine halted after prior dual-check failure"),
        }
    }
}

impl core::error::Error for DualCheckError {}

#[cfg(test)]
type FaultHook<'a> = &'a mut dyn FnMut(usize, &mut [u8; XTS_BLOCK_LEN]);

#[cfg(test)]
#[derive(Default)]
struct TestFaults<'a> {
    ct_hook: Option<FaultHook<'a>>,
    tweak_hook: Option<FaultHook<'a>>,
}

/// Safe IEEE P1619 XTS-AES-256 dual-check engine.
///
/// Holds independent encryption and decryption round-key schedules for `K1` and
/// independent tweak schedules for `K2`. All key schedules are volatile-zeroized
/// on [`Self::halt_and_zeroize`], on any [`DualCheckError::Mismatch`], and on
/// [`Drop`].
pub struct XtsDualCheck {
    enc_data_rk: [[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: [[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    enc_tweak_rk: [[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    ver_tweak_rk: [[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    backend: Backend,
    halted: bool,
}

impl XtsDualCheck {
    /// Initializes an XTS-AES-256 dual-check engine from a 64-byte `(K1 || K2)`
    /// key, selecting [`Backend::Avx512Vaes`] when verified at runtime and
    /// [`Backend::ScalarFallback`] otherwise.
    #[must_use]
    pub fn new(key: &[u8; XTS_KEY_LEN]) -> Self {
        Self::build(key, backend())
    }

    /// Initializes an engine forced to [`Backend::ScalarFallback`], useful for
    /// differential testing on AVX-512 hosts.
    #[must_use]
    pub fn new_scalar(key: &[u8; XTS_KEY_LEN]) -> Self {
        Self::build(key, Backend::ScalarFallback)
    }

    fn build(key: &[u8; XTS_KEY_LEN], selected: Backend) -> Self {
        let mut k1 = [0u8; XTS_AES_KEY_LEN];
        let mut k2 = [0u8; XTS_AES_KEY_LEN];
        k1.copy_from_slice(&key[..XTS_AES_KEY_LEN]);
        k2.copy_from_slice(&key[XTS_AES_KEY_LEN..]);

        // Expand forward and verification schedules independently so a fault in
        // one key expansion cannot silently mask itself.
        let enc_data_rk = expand_enc_keys(&k1);
        let dec_data_rk = expand_dec_keys(&k1);
        let enc_tweak_rk = expand_enc_keys(&k2);
        let ver_tweak_rk = expand_enc_keys(&k2);

        volatile_zeroize_bytes(&mut k1);
        volatile_zeroize_bytes(&mut k2);

        Self {
            enc_data_rk,
            dec_data_rk,
            enc_tweak_rk,
            ver_tweak_rk,
            backend: selected,
            halted: false,
        }
    }

    /// Returns the backend selected for this engine instance.
    #[inline]
    #[must_use]
    pub const fn backend(&self) -> Backend {
        self.backend
    }

    /// Returns `true` if the engine has latched halted and zeroized its keys.
    #[inline]
    #[must_use]
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// Immediately volatile-zeroizes all four round-key schedules and latches
    /// the halted state.
    pub fn halt_and_zeroize(&mut self) {
        self.halted = true;
        volatile_zeroize_round_keys(&mut self.enc_data_rk);
        volatile_zeroize_round_keys(&mut self.dec_data_rk);
        volatile_zeroize_round_keys(&mut self.enc_tweak_rk);
        volatile_zeroize_round_keys(&mut self.ver_tweak_rk);
    }

    /// Encrypts and dual-checks one IEEE P1619 data unit in place under
    /// little-endian 128-bit `tweak`.
    ///
    /// `data.len()` must be nonzero and a multiple of [`XTS_BLOCK_LEN`] (16 B).
    /// Ciphertext is written back to `data` strictly after each 8-block batch
    /// passes decrypt-and-compare. On mismatch, `data` and all key schedules
    /// are volatile-zeroized, `self` latches halted, and
    /// [`DualCheckError::Mismatch`] is returned.
    pub fn encrypt_data_unit(
        &mut self,
        tweak: u128,
        data: &mut [u8],
    ) -> Result<DualCheckResult, DualCheckError> {
        #[cfg(test)]
        {
            self.encrypt_data_unit_inner(tweak, data, &mut TestFaults::default())
        }
        #[cfg(not(test))]
        {
            self.encrypt_data_unit_inner(tweak, data)
        }
    }

    fn encrypt_data_unit_inner(
        &mut self,
        tweak: u128,
        data: &mut [u8],
        #[cfg(test)] faults: &mut TestFaults<'_>,
    ) -> Result<DualCheckResult, DualCheckError> {
        if self.halted {
            return Err(DualCheckError::Halted);
        }
        validate_aligned_len(data.len(), XTS_BLOCK_LEN)?;

        let mut fwd_tweak = tweak.to_le_bytes();
        let mut ver_tweak = tweak.to_le_bytes();
        encrypt_block_scalar(&mut fwd_tweak, &self.enc_tweak_rk);
        encrypt_block_scalar(&mut ver_tweak, &self.ver_tweak_rk);

        let total_blocks = data.len() / XTS_BLOCK_LEN;
        let mut block_offset_idx = 0usize;
        let mut mismatch_offset: Option<usize> = None;

        while block_offset_idx < total_blocks {
            let active = (total_blocks - block_offset_idx).min(INTERLEAVE_BLOCKS);
            let byte_start = block_offset_idx * XTS_BLOCK_LEN;
            let byte_len = active * XTS_BLOCK_LEN;

            let mut pt_batch = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];
            let mut ct_batch = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];
            let mut fwd_tw_batch = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];
            let mut ver_tw_batch = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];

            for lane in 0..INTERLEAVE_BLOCKS {
                if lane < active {
                    let s = byte_start + lane * XTS_BLOCK_LEN;
                    pt_batch[lane].copy_from_slice(&data[s..s + XTS_BLOCK_LEN]);
                }
                fwd_tw_batch[lane] = fwd_tweak;
                ver_tw_batch[lane] = ver_tweak;
                #[cfg(test)]
                if let Some(hook) = faults.tweak_hook.as_deref_mut() {
                    if lane < active {
                        hook(block_offset_idx + lane, &mut fwd_tw_batch[lane]);
                    }
                }
                gf128_mul_alpha(&mut fwd_tweak);
                gf128_mul_alpha(&mut ver_tweak);
            }

            let batch_res = match self.backend {
                Backend::Avx512Vaes => {
                    #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
                    {
                        // SAFETY: `Backend::Avx512Vaes` is only constructed when
                        // `has_avx512_vaes()` returned `true`.
                        unsafe {
                            vaes::encrypt_8_checked(
                                &self.enc_data_rk,
                                &self.dec_data_rk,
                                &pt_batch,
                                &fwd_tw_batch,
                                &ver_tw_batch,
                                &mut ct_batch,
                            )
                        }
                    }
                    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse")))]
                    {
                        unreachable!("Avx512Vaes backend is only selectable on x86_64")
                    }
                }
                Backend::ScalarFallback => {
                    #[cfg(test)]
                    let res = scalar_encrypt_8_checked(
                        &self.enc_data_rk,
                        &self.dec_data_rk,
                        &pt_batch,
                        &fwd_tw_batch,
                        &ver_tw_batch,
                        &mut ct_batch,
                        active,
                        block_offset_idx,
                        &mut faults.ct_hook,
                    );
                    #[cfg(not(test))]
                    let res = scalar_encrypt_8_checked(
                        &self.enc_data_rk,
                        &self.dec_data_rk,
                        &pt_batch,
                        &fwd_tw_batch,
                        &ver_tw_batch,
                        &mut ct_batch,
                    );
                    res
                }
            };

            match batch_res {
                Ok(()) => {
                    for (lane, block) in ct_batch.iter().enumerate().take(active) {
                        let d = byte_start + lane * XTS_BLOCK_LEN;
                        data[d..d + XTS_BLOCK_LEN].copy_from_slice(block);
                    }
                }
                Err(bad_lane) => {
                    let clamped_lane = bad_lane.min(active - 1);
                    mismatch_offset = Some((block_offset_idx + clamped_lane) * XTS_BLOCK_LEN);
                }
            }

            // Volatile-zeroize per-batch plaintext, ciphertext, and tweaks.
            volatile_zeroize_blocks(&mut pt_batch);
            volatile_zeroize_blocks(&mut ct_batch);
            volatile_zeroize_blocks(&mut fwd_tw_batch);
            volatile_zeroize_blocks(&mut ver_tw_batch);

            if mismatch_offset.is_some() {
                break;
            }
            debug_assert_eq!(byte_len, active * XTS_BLOCK_LEN);
            block_offset_idx += active;
        }

        volatile_zeroize_bytes(&mut fwd_tweak);
        volatile_zeroize_bytes(&mut ver_tweak);

        if let Some(block_offset) = mismatch_offset {
            volatile_zeroize_bytes(data);
            self.halt_and_zeroize();
            return Err(DualCheckError::Mismatch { block_offset });
        }

        Ok(DualCheckResult {
            blocks_verified: total_blocks,
            backend: self.backend,
        })
    }

    /// Decrypts one IEEE P1619 data unit in place under little-endian 128-bit
    /// `tweak`.
    ///
    /// `data.len()` must be nonzero and a multiple of [`XTS_BLOCK_LEN`] (16 B).
    pub fn decrypt_data_unit(&self, tweak: u128, data: &mut [u8]) -> Result<(), DualCheckError> {
        if self.halted {
            return Err(DualCheckError::Halted);
        }
        validate_aligned_len(data.len(), XTS_BLOCK_LEN)?;

        let mut tw = tweak.to_le_bytes();
        encrypt_block_scalar(&mut tw, &self.enc_tweak_rk);

        let total_blocks = data.len() / XTS_BLOCK_LEN;
        let mut block_offset_idx = 0usize;

        while block_offset_idx < total_blocks {
            let active = (total_blocks - block_offset_idx).min(INTERLEAVE_BLOCKS);
            let byte_start = block_offset_idx * XTS_BLOCK_LEN;

            let mut buf = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];
            let mut tw_batch = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];
            for lane in 0..INTERLEAVE_BLOCKS {
                if lane < active {
                    let s = byte_start + lane * XTS_BLOCK_LEN;
                    buf[lane].copy_from_slice(&data[s..s + XTS_BLOCK_LEN]);
                }
                tw_batch[lane] = tw;
                gf128_mul_alpha(&mut tw);
            }

            match self.backend {
                Backend::Avx512Vaes => {
                    #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
                    {
                        // SAFETY: `Backend::Avx512Vaes` is only constructed when
                        // `has_avx512_vaes()` returned `true`.
                        unsafe {
                            vaes::decrypt_8(&self.dec_data_rk, &tw_batch, &mut buf);
                        }
                    }
                    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse")))]
                    {
                        unreachable!("Avx512Vaes backend is only selectable on x86_64")
                    }
                }
                Backend::ScalarFallback => {
                    for lane in 0..active {
                        xor_block(&mut buf[lane], &tw_batch[lane]);
                        decrypt_block_scalar(&mut buf[lane], &self.dec_data_rk);
                        xor_block(&mut buf[lane], &tw_batch[lane]);
                    }
                }
            }

            for (lane, block) in buf.iter().enumerate().take(active) {
                let d = byte_start + lane * XTS_BLOCK_LEN;
                data[d..d + XTS_BLOCK_LEN].copy_from_slice(block);
            }

            volatile_zeroize_blocks(&mut buf);
            volatile_zeroize_blocks(&mut tw_batch);
            block_offset_idx += active;
        }

        volatile_zeroize_bytes(&mut tw);
        Ok(())
    }

    /// Encrypts and dual-checks one or more contiguous 4 KiB blocks in place,
    /// using each block's LBA (`start_block_lba + i`) as the XTS tweak.
    pub fn encrypt_blocks(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<DualCheckResult, DualCheckError> {
        #[cfg(test)]
        {
            self.encrypt_blocks_inner(start_block_lba, data, &mut TestFaults::default())
        }
        #[cfg(not(test))]
        {
            self.encrypt_blocks_inner(start_block_lba, data)
        }
    }

    fn encrypt_blocks_inner(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        #[cfg(test)] faults: &mut TestFaults<'_>,
    ) -> Result<DualCheckResult, DualCheckError> {
        if self.halted {
            return Err(DualCheckError::Halted);
        }
        let unit_count = validate_block_buffer(start_block_lba, data.len())?;
        let mut total_verified = 0usize;

        for unit_idx in 0..unit_count {
            let lba = start_block_lba + unit_idx as u64;
            let start = unit_idx * XTS_DATA_UNIT_SIZE;
            let unit = &mut data[start..start + XTS_DATA_UNIT_SIZE];
            #[cfg(test)]
            let res = self.encrypt_data_unit_inner(u128::from(lba), unit, faults);
            #[cfg(not(test))]
            let res = self.encrypt_data_unit_inner(u128::from(lba), unit);
            match res {
                Ok(res) => total_verified += res.blocks_verified,
                Err(DualCheckError::Mismatch { block_offset }) => {
                    // Wipe the entire multi-block caller buffer so no earlier
                    // unit's ciphertext leaks on a later unit's mismatch.
                    volatile_zeroize_bytes(data);
                    return Err(DualCheckError::Mismatch {
                        block_offset: start + block_offset,
                    });
                }
                Err(err) => return Err(err),
            }
        }

        Ok(DualCheckResult {
            blocks_verified: total_verified,
            backend: self.backend,
        })
    }

    /// Decrypts one or more contiguous 4 KiB blocks in place, using each
    /// block's LBA (`start_block_lba + i`) as the XTS tweak.
    pub fn decrypt_blocks(
        &self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), DualCheckError> {
        if self.halted {
            return Err(DualCheckError::Halted);
        }
        let unit_count = validate_block_buffer(start_block_lba, data.len())?;
        for unit_idx in 0..unit_count {
            let lba = start_block_lba + unit_idx as u64;
            let start = unit_idx * XTS_DATA_UNIT_SIZE;
            let unit = &mut data[start..start + XTS_DATA_UNIT_SIZE];
            self.decrypt_data_unit(u128::from(lba), unit)?;
        }
        Ok(())
    }
}

impl Drop for XtsDualCheck {
    fn drop(&mut self) {
        self.halt_and_zeroize();
    }
}

impl fmt::Debug for XtsDualCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XtsDualCheck")
            .field("backend", &self.backend)
            .field("halted", &self.halted)
            .finish()
    }
}

/// 8-block interleaved pure-Rust scalar XTS-AES-256 encrypt-then-decrypt with
/// constant-time compare across all 8 lanes.
#[cfg_attr(test, allow(clippy::too_many_arguments))]
fn scalar_encrypt_8_checked(
    enc_data_rk: &[[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    dec_data_rk: &[[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS],
    pt: &[[u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS],
    fwd_tw: &[[u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS],
    ver_tw: &[[u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS],
    out_ct: &mut [[u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS],
    #[cfg(test)] active: usize,
    #[cfg(test)] block_offset_idx: usize,
    #[cfg(test)] ct_hook: &mut Option<FaultHook<'_>>,
) -> Result<(), usize> {
    let mut ct = *pt;
    let mut rec = [[0u8; XTS_BLOCK_LEN]; INTERLEAVE_BLOCKS];

    // Forward 8-block pass.
    for lane in 0..INTERLEAVE_BLOCKS {
        xor_block(&mut ct[lane], &fwd_tw[lane]);
        encrypt_block_scalar(&mut ct[lane], enc_data_rk);
        xor_block(&mut ct[lane], &fwd_tw[lane]);
        #[cfg(test)]
        if let Some(hook) = ct_hook.as_deref_mut() {
            if lane < active {
                hook(block_offset_idx + lane, &mut ct[lane]);
            }
        }
    }

    // Immediate inverse pass with independent round keys and tweaks.
    let mut any_diff = 0u8;
    let mut lane_diffs = [0u8; INTERLEAVE_BLOCKS];
    for lane in 0..INTERLEAVE_BLOCKS {
        let mut r = ct[lane];
        xor_block(&mut r, &ver_tw[lane]);
        decrypt_block_scalar(&mut r, dec_data_rk);
        xor_block(&mut r, &ver_tw[lane]);
        let d = ct_diff_block(&pt[lane], &r) | ct_diff_block(&fwd_tw[lane], &ver_tw[lane]);
        lane_diffs[lane] = d;
        any_diff |= d;
        rec[lane] = r;
    }

    let result = if any_diff == 0 {
        *out_ct = ct;
        Ok(())
    } else {
        let mut bad = 0usize;
        for (lane, &d) in lane_diffs.iter().enumerate() {
            if d != 0 {
                bad = lane;
                break;
            }
        }
        Err(bad)
    };

    volatile_zeroize_blocks(&mut ct);
    volatile_zeroize_blocks(&mut rec);
    result
}

#[inline]
const fn validate_aligned_len(len: usize, alignment: usize) -> Result<(), DualCheckError> {
    if len == 0 {
        return Err(DualCheckError::EmptyBuffer);
    }
    if !len.is_multiple_of(alignment) {
        return Err(DualCheckError::UnalignedLength { len, alignment });
    }
    Ok(())
}

#[inline]
fn validate_block_buffer(start_block_lba: u64, len: usize) -> Result<usize, DualCheckError> {
    validate_aligned_len(len, XTS_DATA_UNIT_SIZE)?;
    let unit_count = len / XTS_DATA_UNIT_SIZE;
    let last_offset = (unit_count - 1) as u64;
    if start_block_lba.checked_add(last_offset).is_none() {
        return Err(DualCheckError::LbaOverflow);
    }
    Ok(unit_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode_into(s: &str, out: &mut [u8]) {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), out.len() * 2);
        for (i, dst) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            *dst = (hi << 4) | lo;
        }
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex byte"),
        }
    }

    fn sequential_key() -> [u8; XTS_KEY_LEN] {
        core::array::from_fn(|i| i as u8)
    }

    fn all_zero_rk(rk: &[[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS]) -> bool {
        rk.iter().flatten().all(|&b| b == 0)
    }

    #[test]
    fn backend_probe_is_deterministic_and_consistent() {
        let b1 = backend();
        let b2 = backend();
        assert_eq!(b1, b2);
        assert_eq!(
            b1,
            if has_avx512_vaes() {
                Backend::Avx512Vaes
            } else {
                Backend::ScalarFallback
            }
        );
    }

    #[test]
    fn ieee_p1619_vector_10_all_zero() {
        let key = [0u8; XTS_KEY_LEN];
        let mut engine = XtsDualCheck::new(&key);
        let mut buf = [0u8; 32];
        let res = engine.encrypt_data_unit(0, &mut buf).expect("encrypt");
        assert_eq!(res.blocks_verified, 2);
        let mut expected = [0u8; 32];
        hex_decode_into(
            "d456b4fc2e620bba6ffbed27b956c9543454dd49ebd8d8ee6f94b65cbe158f73",
            &mut expected,
        );
        assert_eq!(buf, expected);

        engine.decrypt_data_unit(0, &mut buf).expect("decrypt");
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn ieee_p1619_vector_11() {
        let mut key = [0u8; XTS_KEY_LEN];
        key[..32].fill(0x11);
        key[32..].fill(0x22);
        let mut engine = XtsDualCheck::new(&key);
        let mut buf = [0x44u8; 32];
        let res = engine
            .encrypt_data_unit(0x33_3333_3333, &mut buf)
            .expect("encrypt");
        assert_eq!(res.blocks_verified, 2);
        let mut expected = [0u8; 32];
        hex_decode_into(
            "e622334f184bbce129a25b2ac76b3d92abf98e22df5bdd15af471f3db8946a85",
            &mut expected,
        );
        assert_eq!(buf, expected);

        engine
            .decrypt_data_unit(0x33_3333_3333, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, [0x44u8; 32]);
    }

    #[test]
    fn gf128_carry_reduction_64_bytes_matches_io07() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new(&key);
        let mut buf = [0xa5u8; 64];
        engine.encrypt_data_unit(0, &mut buf).expect("encrypt");
        let mut expected = [0u8; 64];
        hex_decode_into(
            "d6a290ff40b9dc21cbd017a910fa1856bf9c78899438da09b537863ba23040b9\
             a8179c2199da19d56b43d0f194e4a2eaa20f5dc67beea9bc5fea33ed846aa529",
            &mut expected,
        );
        assert_eq!(buf, expected);

        engine.decrypt_data_unit(0, &mut buf).expect("decrypt");
        assert_eq!(buf, [0xa5u8; 64]);
    }

    #[test]
    fn vector_512_byte_sector_matches_io07() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new(&key);
        let mut buf: [u8; XTS_SECTOR_SIZE] = core::array::from_fn(|i| (i & 0xff) as u8);
        let orig = buf;
        let res = engine
            .encrypt_data_unit(0x9a_7856_3412, &mut buf)
            .expect("encrypt");
        assert_eq!(res.blocks_verified, XTS_SECTOR_SIZE / XTS_BLOCK_LEN);

        let mut head = [0u8; 32];
        hex_decode_into(
            "45c0a837d949f5a49688c950eab30b42a4e0063e8a06b07d446666bd20fd238a",
            &mut head,
        );
        let mut tail = [0u8; 32];
        hex_decode_into(
            "9096b6d15b637f9292834743a76ded0791413ca7fd32f1e8e59b4cc382a715fe",
            &mut tail,
        );
        assert_eq!(&buf[..32], &head[..]);
        assert_eq!(&buf[buf.len() - 32..], &tail[..]);

        engine
            .decrypt_data_unit(0x9a_7856_3412, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, orig);
    }

    #[test]
    fn vector_4096_byte_block_matches_io07() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new(&key);
        let mut buf: [u8; XTS_DATA_UNIT_SIZE] =
            core::array::from_fn(|i| ((i * 37 + 13) & 0xff) as u8);
        let orig = buf;
        let res = engine
            .encrypt_blocks(0x0001_0203_0405_0607, &mut buf)
            .expect("encrypt");
        assert_eq!(res.blocks_verified, XTS_DATA_UNIT_SIZE / XTS_BLOCK_LEN);

        let mut head = [0u8; 32];
        hex_decode_into(
            "3ef62a4d552e30a46b486eb45f3753ab8cfe18bbb5aa5584854090229af67954",
            &mut head,
        );
        let mut tail = [0u8; 32];
        hex_decode_into(
            "8fc07a07895a5a88aad6b6f3b98ae18c258be4de05941471beb26eba3c066392",
            &mut tail,
        );
        assert_eq!(&buf[..32], &head[..]);
        assert_eq!(&buf[buf.len() - 32..], &tail[..]);

        engine
            .decrypt_blocks(0x0001_0203_0405_0607, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, orig);
    }

    #[test]
    fn handles_exact_8_block_and_non_8_multiple_tails() {
        let key = sequential_key();
        for num_blocks in [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 23, 32, 33] {
            let len = num_blocks * XTS_BLOCK_LEN;
            let mut buf = [0u8; 33 * XTS_BLOCK_LEN];
            for (i, b) in buf[..len].iter_mut().enumerate() {
                *b = ((i * 29 + 7) & 0xff) as u8;
            }
            let mut orig = [0u8; 33 * XTS_BLOCK_LEN];
            orig[..len].copy_from_slice(&buf[..len]);

            let mut engine = XtsDualCheck::new(&key);
            let res = engine
                .encrypt_data_unit(0x55aa_1234, &mut buf[..len])
                .expect("encrypt tail");
            assert_eq!(res.blocks_verified, num_blocks);
            assert_ne!(&buf[..len], &orig[..len]);

            engine
                .decrypt_data_unit(0x55aa_1234, &mut buf[..len])
                .expect("decrypt tail");
            assert_eq!(&buf[..len], &orig[..len]);
        }
    }

    #[test]
    fn rejects_empty_unaligned_and_lba_overflow() {
        let mut engine = XtsDualCheck::new(&sequential_key());
        let mut empty = [];
        assert_eq!(
            engine.encrypt_data_unit(0, &mut empty).unwrap_err(),
            DualCheckError::EmptyBuffer
        );
        assert_eq!(
            engine.decrypt_data_unit(0, &mut empty).unwrap_err(),
            DualCheckError::EmptyBuffer
        );

        let mut bad = [0u8; 17];
        assert_eq!(
            engine.encrypt_data_unit(0, &mut bad).unwrap_err(),
            DualCheckError::UnalignedLength {
                len: 17,
                alignment: XTS_BLOCK_LEN,
            }
        );

        let mut sector = [0u8; XTS_SECTOR_SIZE];
        assert_eq!(
            engine.encrypt_blocks(0, &mut sector).unwrap_err(),
            DualCheckError::UnalignedLength {
                len: XTS_SECTOR_SIZE,
                alignment: XTS_DATA_UNIT_SIZE,
            }
        );

        let mut two_units = [0u8; XTS_DATA_UNIT_SIZE * 2];
        assert_eq!(
            engine.encrypt_blocks(u64::MAX, &mut two_units).unwrap_err(),
            DualCheckError::LbaOverflow
        );
        assert_eq!(
            engine.decrypt_blocks(u64::MAX, &mut two_units).unwrap_err(),
            DualCheckError::LbaOverflow
        );
    }

    #[test]
    fn ciphertext_fault_zeroizes_output_and_all_key_schedules_and_halts() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new_scalar(&key);
        let mut buf: [u8; 19 * XTS_BLOCK_LEN] =
            core::array::from_fn(|i| ((i * 13 + 3) & 0xff) as u8);

        let mut hook = |idx: usize, blk: &mut [u8; XTS_BLOCK_LEN]| {
            if idx == 11 {
                blk[5] ^= 0x01;
            }
        };
        let mut faults = TestFaults {
            ct_hook: Some(&mut hook),
            tweak_hook: None,
        };
        let err = engine
            .encrypt_data_unit_inner(0x42, &mut buf, &mut faults)
            .unwrap_err();
        assert_eq!(
            err,
            DualCheckError::Mismatch {
                block_offset: 11 * XTS_BLOCK_LEN
            }
        );
        assert!(buf.iter().all(|&b| b == 0), "output buffer must be zeroed");
        assert!(engine.is_halted());
        assert!(all_zero_rk(&engine.enc_data_rk));
        assert!(all_zero_rk(&engine.dec_data_rk));
        assert!(all_zero_rk(&engine.enc_tweak_rk));
        assert!(all_zero_rk(&engine.ver_tweak_rk));
        assert_eq!(
            engine.encrypt_data_unit(0x42, &mut buf).unwrap_err(),
            DualCheckError::Halted
        );
        assert_eq!(
            engine.decrypt_data_unit(0x42, &mut buf).unwrap_err(),
            DualCheckError::Halted
        );
    }

    #[test]
    fn tweak_fault_zeroizes_and_halts() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new(&key);
        let mut buf = [0xabu8; 12 * XTS_BLOCK_LEN];

        let mut hook = |idx: usize, tw: &mut [u8; XTS_BLOCK_LEN]| {
            if idx == 9 {
                tw[15] ^= 0x80;
            }
        };
        let mut faults = TestFaults {
            ct_hook: None,
            tweak_hook: Some(&mut hook),
        };
        let err = engine
            .encrypt_data_unit_inner(7, &mut buf, &mut faults)
            .unwrap_err();
        assert_eq!(
            err,
            DualCheckError::Mismatch {
                block_offset: 9 * XTS_BLOCK_LEN
            }
        );
        assert!(buf.iter().all(|&b| b == 0));
        assert!(engine.is_halted());
        assert!(all_zero_rk(&engine.enc_data_rk));
        assert!(all_zero_rk(&engine.dec_data_rk));
        assert!(all_zero_rk(&engine.enc_tweak_rk));
        assert!(all_zero_rk(&engine.ver_tweak_rk));
    }

    #[test]
    fn encrypt_key_schedule_fault_is_caught_by_independent_decrypt_schedule() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new(&key);
        // Flip a single bit in an internal forward encryption round key.
        engine.enc_data_rk[7][3] ^= 0x04;
        let mut buf = [0x7eu8; 8 * XTS_BLOCK_LEN];
        let err = engine.encrypt_data_unit(123, &mut buf).unwrap_err();
        assert_eq!(err, DualCheckError::Mismatch { block_offset: 0 });
        assert!(buf.iter().all(|&b| b == 0));
        assert!(engine.is_halted());
        assert!(all_zero_rk(&engine.enc_data_rk));
        assert!(all_zero_rk(&engine.dec_data_rk));
        assert!(all_zero_rk(&engine.enc_tweak_rk));
        assert!(all_zero_rk(&engine.ver_tweak_rk));
    }

    #[test]
    fn avx512_vaes_symbol_compiles_and_matches_scalar_when_available() {
        // Assert the x86_64 AVX-512F/VAES kernels compile and link cleanly even
        // on hosts that lack those extensions.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
        {
            type RoundKeys = [[u8; XTS_BLOCK_LEN]; AES256_ROUND_KEYS];
            type Block8 = [[u8; XTS_BLOCK_LEN]; 8];
            type Enc8Fn = unsafe fn(
                &RoundKeys,
                &RoundKeys,
                &Block8,
                &Block8,
                &Block8,
                &mut Block8,
            ) -> Result<(), usize>;
            type Dec8Fn = unsafe fn(&RoundKeys, &Block8, &mut Block8);
            let _enc_fn: Enc8Fn = vaes::encrypt_8_checked;
            let _dec_fn: Dec8Fn = vaes::decrypt_8;
        }

        if !has_avx512_vaes() {
            return;
        }

        let key = sequential_key();
        let mut scalar = XtsDualCheck::new_scalar(&key);
        let mut vaes_eng = XtsDualCheck::new(&key);
        assert_eq!(vaes_eng.backend(), Backend::Avx512Vaes);

        for num_blocks in [1usize, 7, 8, 9, 32, 33] {
            let len = num_blocks * XTS_BLOCK_LEN;
            let mut s_buf = [0u8; 33 * XTS_BLOCK_LEN];
            let mut v_buf = [0u8; 33 * XTS_BLOCK_LEN];
            for i in 0..len {
                let b = ((i * 31 + 11) & 0xff) as u8;
                s_buf[i] = b;
                v_buf[i] = b;
            }
            let s_res = scalar
                .encrypt_data_unit(0x0102_0304_0506_0708, &mut s_buf[..len])
                .expect("scalar encrypt");
            let v_res = vaes_eng
                .encrypt_data_unit(0x0102_0304_0506_0708, &mut v_buf[..len])
                .expect("vaes encrypt");
            assert_eq!(s_res.blocks_verified, v_res.blocks_verified);
            assert_eq!(&s_buf[..len], &v_buf[..len]);

            vaes_eng
                .decrypt_data_unit(0x0102_0304_0506_0708, &mut v_buf[..len])
                .expect("vaes decrypt");
            scalar
                .decrypt_data_unit(0x0102_0304_0506_0708, &mut s_buf[..len])
                .expect("scalar decrypt");
            assert_eq!(&s_buf[..len], &v_buf[..len]);
        }
    }

    #[test]
    fn multi_block_mismatch_zeroizes_earlier_units_and_halts() {
        let key = sequential_key();
        let mut engine = XtsDualCheck::new_scalar(&key);
        let mut buf = [0x5au8; XTS_DATA_UNIT_SIZE * 2];
        let mut call = 0usize;
        let mut hook = |idx: usize, blk: &mut [u8; XTS_BLOCK_LEN]| {
            call += 1;
            // Corrupt a block inside the second 4 KiB unit.
            if idx == 12 && call > (XTS_DATA_UNIT_SIZE / XTS_BLOCK_LEN) {
                blk[0] ^= 0x40;
            }
        };
        let mut faults = TestFaults {
            ct_hook: Some(&mut hook),
            tweak_hook: None,
        };

        let err = engine
            .encrypt_blocks_inner(10, &mut buf, &mut faults)
            .unwrap_err();
        assert_eq!(
            err,
            DualCheckError::Mismatch {
                block_offset: XTS_DATA_UNIT_SIZE + 12 * XTS_BLOCK_LEN
            }
        );
        assert!(buf.iter().all(|&b| b == 0));
        assert!(engine.is_halted());
        assert!(all_zero_rk(&engine.enc_data_rk));
        assert!(all_zero_rk(&engine.dec_data_rk));
        assert!(all_zero_rk(&engine.enc_tweak_rk));
        assert!(all_zero_rk(&engine.ver_tweak_rk));
    }

    #[test]
    fn debug_redacts_key_material_and_halt_wipes_keys() {
        struct StackFmt {
            buf: [u8; 256],
            len: usize,
        }
        impl fmt::Write for StackFmt {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.buf.len() - self.len);
                self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                self.len += take;
                Ok(())
            }
        }

        let mut engine = XtsDualCheck::new(&sequential_key());
        let mut out = StackFmt {
            buf: [0u8; 256],
            len: 0,
        };
        fmt::write(&mut out, format_args!("{engine:?}")).expect("fmt debug");
        let text = core::str::from_utf8(&out.buf[..out.len]).expect("utf8");
        assert!(text.contains("XtsDualCheck"));
        assert!(text.contains("halted: false"));
        assert!(!text.contains("enc_data_rk"));
        assert!(!text.contains("dec_data_rk"));

        assert!(!engine.is_halted());
        engine.halt_and_zeroize();
        assert!(engine.is_halted());
        assert!(all_zero_rk(&engine.enc_data_rk));
        assert!(all_zero_rk(&engine.dec_data_rk));
        assert!(all_zero_rk(&engine.enc_tweak_rk));
        assert!(all_zero_rk(&engine.ver_tweak_rk));
    }
}
