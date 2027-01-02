//! Per-volume IEEE P1619 XTS-AES-256 disk encryption with HKDF-SHA256 key
//! derivation, [`VolumeKeyTable`] abstraction, and optional DFA dual-check.
//!
//! Implements `IO07-xts-volume-crypto` per `docs/skyuos-design.md` §7.1 and §8:
//! - **Cipher & data unit (§7.1):** XTS-AES-256 over 4 KiB blocks
//!   ([`XTS_DATA_UNIT_SIZE`] = [`VIRTIO_BLK_BLOCK_SIZE`] = 8 × 512-byte
//!   sectors), matching `SnapFS` blocks and `VolumeExtent` alignment. Each
//!   4 KiB block uses its little-endian 128-bit block LBA (`sector / 8`) as the
//!   IEEE P1619 tweak. The low-level [`XtsAes256::encrypt_data_unit`] /
//!   [`XtsAes256::decrypt_data_unit`] methods accept any 16-byte-aligned buffer
//!   of at least 16 bytes (e.g., 32 B / 512 B IEEE P1619 test vectors or 4 KiB
//!   blocks).
//! - **Per-volume keying (§7.1):** [`derive_volume_xts_key`] derives an
//!   independent 64-byte XTS key `(K1, K2)` from `(tenant_dek, volume_id)` via
//!   RFC 5869 HKDF-SHA256 using domain-separated salt/info labels and reusing
//!   the crate's existing `sha2 0.11` dependency. Intermediate PRK/OKM and
//!   derived keys are zeroized on drop.
//! - **Key-table seam (`KM03` / `IT02`):** DEKs are retrieved through the
//!   [`VolumeKeyTable`] trait. [`FixedKeyTestProvider`] supplies fixed test
//!   DEKs for unit tests and `IT02` fixtures until `KM03` lands.
//! - **DFA dual-check feature (`dual-check-crypto`):** Default-off so plain
//!   VMs omit the extra pass (`docs/skyuos-design.md` §2.2). Confidential VM
//!   builds enable `--features dual-check-crypto`, which performs a scalar
//!   decrypt-and-compare in constant time immediately after encrypting every
//!   block. On any mismatch, the ciphertext buffer and all key material
//!   (derived XTS key schedule and backing [`VolumeKeyTable`]) are zeroized
//!   immediately, a halted/compromised state is latched refusing all subsequent
//!   crypto operations, and [`VolumeCryptoError::DualCheckMismatch`] is
//!   returned.
//!
//! No ciphertext stealing is implemented because all SkyuOS volume data units
//! are multiples of 16 bytes (4 KiB blocks / 512-byte sectors).

use alloc::collections::BTreeMap;
use core::fmt;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes256, Aes256Enc, Block};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::blk_backend::{
    VIRTIO_BLK_BLOCK_SIZE, VIRTIO_BLK_SECTORS_PER_BLOCK, VIRTIO_BLK_SECTOR_SIZE,
};
use crate::mock_kms::{PlaintextDek, DEK_LEN};

/// Total XTS-AES-256 key length in bytes (`K1 || K2`, two 256-bit keys).
pub const XTS_KEY_LEN: usize = 64;

/// Single AES-256 subkey length in bytes (`K1` or `K2`).
pub const XTS_AES_KEY_LEN: usize = 32;

/// AES block size in bytes.
pub const XTS_BLOCK_LEN: usize = 16;

/// Virtio block sector size in bytes (`512`).
pub const XTS_SECTOR_SIZE: usize = VIRTIO_BLK_SECTOR_SIZE;

/// Canonical SkyuOS volume encryption data-unit size in bytes (`4096` = 8 × 512 B).
///
/// Matches `docs/skyuos-design.md` §7.1 ("with the 4 KiB block's LBA as the
/// tweak") and `VolumeExtent`'s 8-sector alignment requirement.
pub const XTS_DATA_UNIT_SIZE: usize = VIRTIO_BLK_BLOCK_SIZE;

/// Tenant DEK length in bytes (`32`), matching [`crate::mock_kms::DEK_LEN`].
pub const XTS_DEK_LEN: usize = DEK_LEN;

/// Domain-separation salt for per-volume HKDF-SHA256 XTS key derivation.
pub const XTS_HKDF_SALT: &[u8] = b"skyuos/xts-volume-key/v1";

/// Domain-separation `info` prefix for per-volume HKDF-SHA256 XTS key derivation.
///
/// Followed immediately by `volume_id.to_le_bytes()` (8 bytes).
pub const XTS_HKDF_INFO_DOMAIN: &[u8] = b"skyuos/xts-aes-256/volume/v1";

/// SHA-256 internal block size in bytes (RFC 2104 / FIPS 180-4).
const SHA256_BLOCK_LEN: usize = 64;

/// SHA-256 digest length in bytes.
const SHA256_DIGEST_LEN: usize = 32;

/// IEEE P1619 GF(2^128) irreducible polynomial feedback byte (`x^7 + x^2 + x + 1`).
const GF128_REDUCTION: u128 = 0x87;

/// Number of AES blocks that go to the cipher in one call.
///
/// The constant-time software cipher of Partition 0 takes about as long for one block as for four.
const XTS_BATCH_BLOCKS: usize = 32;

const _: () = {
    assert!(XTS_KEY_LEN == XTS_AES_KEY_LEN * 2);
    assert!(XTS_DEK_LEN == 32);
    assert!(XTS_SECTOR_SIZE == 512);
    assert!(XTS_DATA_UNIT_SIZE == XTS_SECTOR_SIZE * VIRTIO_BLK_SECTORS_PER_BLOCK as usize);
    assert!(XTS_DATA_UNIT_SIZE.is_multiple_of(XTS_BLOCK_LEN));
    assert!(XTS_SECTOR_SIZE.is_multiple_of(XTS_BLOCK_LEN));
};

/// Returns `true` if the `dual-check-crypto` DFA verification feature is compiled in.
#[inline]
#[must_use]
pub const fn dual_check_enabled() -> bool {
    cfg!(feature = "dual-check-crypto")
}

/// Errors returned by per-volume XTS-AES-256 crypto and [`VolumeKeyTable`] operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VolumeCryptoError {
    /// Input buffer was empty (XTS requires at least one 16-byte block).
    EmptyBuffer,
    /// Buffer length was not a multiple of the required block/unit alignment.
    UnalignedLength {
        /// Actual buffer length in bytes.
        len: usize,
        /// Required alignment in bytes (`16` or `4096`).
        alignment: usize,
    },
    /// Sector offset was not aligned to a 4 KiB block boundary (8 sectors).
    UnalignedStartSector {
        /// Unaligned 512-byte starting sector offset.
        start_sector: u64,
    },
    /// Advancing the block LBA across a multi-block buffer overflowed `u64`.
    LbaOverflow,
    /// Tenant DEK was all-zero, or HKDF produced identical `K1` and `K2` subkeys.
    DegenerateKey,
    /// No DEK is present in the [`VolumeKeyTable`] for `volume_id`.
    UnknownVolume {
        /// Volume identifier whose lookup failed.
        volume_id: u64,
    },
    /// A DEK for `volume_id` is temporarily or permanently unavailable.
    KeyUnavailable {
        /// Volume identifier whose DEK could not be retrieved.
        volume_id: u64,
    },
    /// Scalar decrypt-and-compare detected a mismatch after encryption.
    ///
    /// Fatal: the output buffer and key material have been zeroized and the
    /// crypto engine/provider is latched halted.
    DualCheckMismatch,
    /// Operation refused because a prior dual-check mismatch latched a halt.
    CryptoHalted,
}

impl fmt::Display for VolumeCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBuffer => f.write_str("XTS buffer must not be empty"),
            Self::UnalignedLength { len, alignment } => {
                write!(
                    f,
                    "XTS buffer length {len} is not a multiple of {alignment} bytes"
                )
            }
            Self::UnalignedStartSector { start_sector } => {
                write!(
                    f,
                    "start sector {start_sector} is not aligned to {VIRTIO_BLK_SECTORS_PER_BLOCK} sectors (4 KiB)"
                )
            }
            Self::LbaOverflow => f.write_str("block LBA overflow across multi-block buffer"),
            Self::DegenerateKey => {
                f.write_str("degenerate key material (all-zero DEK or K1 == K2)")
            }
            Self::UnknownVolume { volume_id } => {
                write!(f, "no DEK configured for volume {volume_id}")
            }
            Self::KeyUnavailable { volume_id } => {
                write!(f, "DEK unavailable for volume {volume_id}")
            }
            Self::DualCheckMismatch => {
                f.write_str("XTS dual-check decrypt-and-compare mismatch; keys zeroized and halted")
            }
            Self::CryptoHalted => {
                f.write_str("volume crypto halted after prior dual-check failure")
            }
        }
    }
}

impl core::error::Error for VolumeCryptoError {}

/// Zeroizing, `Debug`-redacted 32-byte tenant DEK returned by [`VolumeKeyTable`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VolumeDek([u8; XTS_DEK_LEN]);

impl VolumeDek {
    /// Wraps raw 32-byte tenant DEK material.
    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; XTS_DEK_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies DEK material from a [`PlaintextDek`] into a zeroizing [`VolumeDek`].
    #[inline]
    #[must_use]
    pub fn from_plaintext_dek(dek: &PlaintextDek) -> Self {
        Self(*dek.as_bytes())
    }

    /// Returns the raw 32-byte DEK material.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; XTS_DEK_LEN] {
        &self.0
    }
}

impl fmt::Debug for VolumeDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VolumeDek").field(&"[REDACTED]").finish()
    }
}

/// Zeroizing, `Debug`-redacted 64-byte XTS-AES-256 key pair `(K1, K2)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VolumeXtsKey([u8; XTS_KEY_LEN]);

impl VolumeXtsKey {
    /// Wraps a raw 64-byte `(K1 || K2)` XTS-AES-256 key.
    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; XTS_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the concatenated 64-byte `(K1 || K2)` key material.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; XTS_KEY_LEN] {
        &self.0
    }

    /// Returns the 32-byte data-encryption key `K1`.
    #[inline]
    #[must_use]
    pub fn k1(&self) -> &[u8; XTS_AES_KEY_LEN] {
        self.0[..XTS_AES_KEY_LEN]
            .try_into()
            .expect("XTS_KEY_LEN is 64")
    }

    /// Returns the 32-byte tweak-encryption key `K2`.
    #[inline]
    #[must_use]
    pub fn k2(&self) -> &[u8; XTS_AES_KEY_LEN] {
        self.0[XTS_AES_KEY_LEN..]
            .try_into()
            .expect("XTS_KEY_LEN is 64")
    }
}

impl fmt::Debug for VolumeXtsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VolumeXtsKey").field(&"[REDACTED]").finish()
    }
}

/// Trait implemented by tenant DEK tables (`KM03` in production,
/// [`FixedKeyTestProvider`] in tests and `IT02`).
pub trait VolumeKeyTable {
    /// Looks up the zeroizing 32-byte tenant DEK bound to `volume_id`.
    ///
    /// Implementations must return [`VolumeCryptoError::CryptoHalted`] once
    /// [`Self::halt_and_zeroize`] has been called.
    fn get_volume_dek(&self, volume_id: u64) -> Result<VolumeDek, VolumeCryptoError>;

    /// Immediately zeroizes all held key material and latches a halted state
    /// refusing all future lookups.
    fn halt_and_zeroize(&mut self);

    /// Returns `true` if [`Self::halt_and_zeroize`] has been triggered.
    fn is_halted(&self) -> bool;
}

/// Fixed-key [`VolumeKeyTable`] provider for unit tests and `IT02` fixtures
/// until `KM03` lands.
///
/// Supports either a single default tenant DEK shared across all `volume_id`s
/// (each volume still gets a distinct XTS key via HKDF with `volume_id`) or
/// explicit per-volume tenant DEK overrides via [`Self::insert_volume`].
pub struct FixedKeyTestProvider {
    default_dek: Option<VolumeDek>,
    per_volume: BTreeMap<u64, VolumeDek>,
    halted: bool,
}

impl FixedKeyTestProvider {
    /// Creates a provider serving `dek` for any volume without an explicit
    /// per-volume override. Rejects an all-zero DEK.
    pub fn new(dek: [u8; XTS_DEK_LEN]) -> Result<Self, VolumeCryptoError> {
        if is_all_zero(&dek) {
            return Err(VolumeCryptoError::DegenerateKey);
        }
        Ok(Self {
            default_dek: Some(VolumeDek::new(dek)),
            per_volume: BTreeMap::new(),
            halted: false,
        })
    }

    /// Creates an empty provider with no default DEK; populate volumes with
    /// [`Self::insert_volume`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            default_dek: None,
            per_volume: BTreeMap::new(),
            halted: false,
        }
    }

    /// Registers or replaces the tenant DEK for a specific `volume_id`.
    ///
    /// Rejects all-zero DEKs and refuses mutations once halted.
    pub fn insert_volume(
        &mut self,
        volume_id: u64,
        dek: [u8; XTS_DEK_LEN],
    ) -> Result<(), VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        if is_all_zero(&dek) {
            return Err(VolumeCryptoError::DegenerateKey);
        }
        self.per_volume.insert(volume_id, VolumeDek::new(dek));
        Ok(())
    }

    /// Returns `true` if any live DEK material is still held (always `false`
    /// after [`Self::halt_and_zeroize`]).
    #[must_use]
    pub fn has_live_keys(&self) -> bool {
        self.default_dek.is_some() || !self.per_volume.is_empty()
    }
}

impl VolumeKeyTable for FixedKeyTestProvider {
    fn get_volume_dek(&self, volume_id: u64) -> Result<VolumeDek, VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let dek = self
            .per_volume
            .get(&volume_id)
            .or(self.default_dek.as_ref())
            .ok_or(VolumeCryptoError::UnknownVolume { volume_id })?;
        if is_all_zero(dek.as_bytes()) {
            return Err(VolumeCryptoError::DegenerateKey);
        }
        Ok(VolumeDek::new(*dek.as_bytes()))
    }

    fn halt_and_zeroize(&mut self) {
        self.halted = true;
        // Dropping `VolumeDek` invokes `ZeroizeOnDrop` on every stored key.
        self.default_dek = None;
        for dek in self.per_volume.values_mut() {
            dek.zeroize();
        }
        self.per_volume.clear();
    }

    fn is_halted(&self) -> bool {
        self.halted
    }
}

impl Drop for FixedKeyTestProvider {
    fn drop(&mut self) {
        self.halt_and_zeroize();
    }
}

impl fmt::Debug for FixedKeyTestProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedKeyTestProvider")
            .field("has_default_dek", &self.default_dek.is_some())
            .field("per_volume_count", &self.per_volume.len())
            .field("halted", &self.halted)
            .finish()
    }
}

/// Derives a 64-byte per-volume XTS-AES-256 key `(K1 || K2)` from a 32-byte
/// `tenant_dek` and `volume_id` using RFC 5869 HKDF-SHA256 with domain
/// separation (`XTS_HKDF_SALT`, `XTS_HKDF_INFO_DOMAIN || volume_id_le`).
///
/// Rejects all-zero tenant DEKs and degenerate `K1 == K2` outputs. All
/// intermediate PRK and OKM buffers are zeroized before returning.
pub fn derive_volume_xts_key(
    tenant_dek: &[u8; XTS_DEK_LEN],
    volume_id: u64,
) -> Result<VolumeXtsKey, VolumeCryptoError> {
    if is_all_zero(tenant_dek) {
        return Err(VolumeCryptoError::DegenerateKey);
    }

    let prk = hkdf_sha256_extract(XTS_HKDF_SALT, tenant_dek);

    let mut info = [0u8; 28 + 8];
    debug_assert_eq!(XTS_HKDF_INFO_DOMAIN.len(), 28);
    info[..XTS_HKDF_INFO_DOMAIN.len()].copy_from_slice(XTS_HKDF_INFO_DOMAIN);
    info[XTS_HKDF_INFO_DOMAIN.len()..].copy_from_slice(&volume_id.to_le_bytes());

    let mut okm = Zeroizing::new([0u8; XTS_KEY_LEN]);
    hkdf_sha256_expand(&prk, &info, &mut *okm);

    if ct_eq(&okm[..XTS_AES_KEY_LEN], &okm[XTS_AES_KEY_LEN..]) {
        return Err(VolumeCryptoError::DegenerateKey);
    }

    Ok(VolumeXtsKey::new(*okm))
}

type FaultHook<'a> = &'a mut dyn FnMut(usize, &mut [u8; XTS_BLOCK_LEN]);
#[cfg(feature = "dual-check-crypto")]
type TweakFaultHook<'a, 'b> = &'a mut (dyn FnMut(&mut [u8; XTS_BLOCK_LEN]) + 'b);

struct XtsKeySchedule {
    data_cipher: Aes256,
    tweak_cipher: Aes256Enc,
    /// Independently instantiated key schedules used only for the DFA
    /// decrypt-and-compare verification pass so a fault in the forward `K1` or
    /// `K2` schedule cannot silently mask itself.
    #[cfg(feature = "dual-check-crypto")]
    verify_data_cipher: aes::Aes256Dec,
    #[cfg(feature = "dual-check-crypto")]
    verify_tweak_cipher: Aes256Enc,
}

// `Aes256`, `Aes256Enc`, and `Aes256Dec` (with `aes/zeroize`) wipe their
// expanded key schedules via `zeroize::zeroize_flat_type` inside `Drop`.
impl ZeroizeOnDrop for XtsKeySchedule {}

/// IEEE P1619 XTS-AES-256 cipher instance with zeroizing key schedules and
/// fail-closed dual-check latching when `--features dual-check-crypto` is on.
pub struct XtsAes256 {
    schedule: Option<XtsKeySchedule>,
    halted: bool,
}

impl XtsAes256 {
    /// Initializes an XTS-AES-256 cipher from a 64-byte `(K1 || K2)` key.
    ///
    /// Accepts arbitrary 64-byte keys (including equal/zero subkeys) so
    /// official IEEE P1619 test vectors can be exercised directly. Callers
    /// deriving per-volume keys should use [`derive_volume_xts_key`] (which
    /// rejects all-zero DEKs and `K1 == K2`).
    #[must_use]
    pub fn new(key: &[u8; XTS_KEY_LEN]) -> Self {
        let mut k1 = Zeroizing::new([0u8; XTS_AES_KEY_LEN]);
        let mut k2 = Zeroizing::new([0u8; XTS_AES_KEY_LEN]);
        k1.copy_from_slice(&key[..XTS_AES_KEY_LEN]);
        k2.copy_from_slice(&key[XTS_AES_KEY_LEN..]);
        let data_cipher = Aes256::new((&*k1).into());
        let tweak_cipher = Aes256Enc::new((&*k2).into());
        #[cfg(feature = "dual-check-crypto")]
        let verify_data_cipher = aes::Aes256Dec::new((&*k1).into());
        #[cfg(feature = "dual-check-crypto")]
        let verify_tweak_cipher = Aes256Enc::new((&*k2).into());
        Self {
            schedule: Some(XtsKeySchedule {
                data_cipher,
                tweak_cipher,
                #[cfg(feature = "dual-check-crypto")]
                verify_data_cipher,
                #[cfg(feature = "dual-check-crypto")]
                verify_tweak_cipher,
            }),
            halted: false,
        }
    }

    /// Initializes an XTS-AES-256 cipher from a derived [`VolumeXtsKey`].
    #[inline]
    #[must_use]
    pub fn from_volume_key(key: &VolumeXtsKey) -> Self {
        Self::new(key.as_bytes())
    }

    /// Returns `true` if a dual-check failure or explicit halt has latched.
    #[inline]
    #[must_use]
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// Returns `true` if live AES key schedules are still held.
    #[inline]
    #[must_use]
    pub const fn has_key_material(&self) -> bool {
        self.schedule.is_some()
    }

    /// Immediately zeroizes and drops the AES key schedules and latches halted.
    pub fn halt_and_zeroize(&mut self) {
        self.halted = true;
        self.schedule = None;
    }

    /// Encrypts one IEEE P1619 data unit in place under `tweak` (encoded as
    /// little-endian 128-bit integer).
    ///
    /// `data.len()` must be nonzero and a multiple of [`XTS_BLOCK_LEN`] (16 B).
    /// Under `--features dual-check-crypto`, every block is immediately
    /// decrypted with the scalar path and compared in constant time against the
    /// original plaintext; on any mismatch, `data` and this cipher's key
    /// schedules are zeroized, `self` latches halted, and
    /// [`VolumeCryptoError::DualCheckMismatch`] is returned.
    pub fn encrypt_data_unit(
        &mut self,
        tweak: u128,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        #[cfg(feature = "dual-check-crypto")]
        {
            self.encrypt_data_unit_inner(tweak, data, None, None)
        }
        #[cfg(not(feature = "dual-check-crypto"))]
        {
            self.encrypt_data_unit_inner(tweak, data, None)
        }
    }

    /// Test/fault-injection variant of [`Self::encrypt_data_unit`].
    ///
    /// Invokes `fault_hook(block_index, &mut ciphertext_block)` immediately
    /// after encrypting each 16-byte block and before the scalar
    /// decrypt-and-compare check. **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_data_unit_with_fault_hook<F>(
        &mut self,
        tweak: u128,
        data: &mut [u8],
        mut fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(usize, &mut [u8; XTS_BLOCK_LEN]),
    {
        self.encrypt_data_unit_inner(tweak, data, Some(&mut fault_hook), None)
    }

    /// Test/fault-injection variant of [`Self::encrypt_data_unit`] that injects
    /// a fault directly into the forward `K2`-encrypted tweak block before the
    /// forward encryption pass.
    ///
    /// Proves that the independent verification tweak computation catches `K2`
    /// / tweak-register faults. **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_data_unit_with_tweak_fault_hook<F>(
        &mut self,
        tweak: u128,
        data: &mut [u8],
        mut tweak_fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(&mut [u8; XTS_BLOCK_LEN]),
    {
        self.encrypt_data_unit_inner(tweak, data, None, Some(&mut tweak_fault_hook))
    }

    fn encrypt_data_unit_inner(
        &mut self,
        tweak: u128,
        data: &mut [u8],
        #[cfg(feature = "dual-check-crypto")] mut fault_hook: Option<FaultHook<'_>>,
        #[cfg(feature = "dual-check-crypto")] tweak_fault_hook: Option<TweakFaultHook<'_, '_>>,
        #[cfg(not(feature = "dual-check-crypto"))] _fault_hook: Option<FaultHook<'_>>,
    ) -> Result<(), VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let schedule = self
            .schedule
            .as_ref()
            .ok_or(VolumeCryptoError::CryptoHalted)?;
        validate_aligned_len(data.len(), XTS_BLOCK_LEN)?;

        let mut tweak_bytes = Zeroizing::new(tweak.to_le_bytes());
        schedule
            .tweak_cipher
            .encrypt_block((&mut *tweak_bytes).into());

        #[cfg(feature = "dual-check-crypto")]
        let mut verify_tweaks = {
            if let Some(hook) = tweak_fault_hook {
                hook(&mut tweak_bytes);
            }
            let mut vt = Zeroizing::new(tweak.to_le_bytes());
            schedule
                .verify_tweak_cipher
                .encrypt_block((&mut *vt).into());
            TweakBatch::new(&vt)
        };
        let mut tweaks = TweakBatch::new(&tweak_bytes);

        #[cfg(feature = "dual-check-crypto")]
        let mut diff = 0u8;

        let (blocks, _remainder) = data.as_chunks_mut::<XTS_BLOCK_LEN>();
        for (batch_idx, batch) in blocks.chunks_mut(XTS_BATCH_BLOCKS).enumerate() {
            #[cfg(feature = "dual-check-crypto")]
            let mut orig = Zeroizing::new([[0u8; XTS_BLOCK_LEN]; XTS_BATCH_BLOCKS]);
            #[cfg(feature = "dual-check-crypto")]
            orig[..batch.len()].copy_from_slice(batch);

            tweaks.fill(batch.len());
            tweaks.apply(batch);
            schedule
                .data_cipher
                .encrypt_blocks(Block::cast_slice_from_core_mut(batch));
            tweaks.apply(batch);

            #[cfg(feature = "dual-check-crypto")]
            {
                if let Some(hook) = fault_hook.as_deref_mut() {
                    for (idx, block) in batch.iter_mut().enumerate() {
                        hook(batch_idx * XTS_BATCH_BLOCKS + idx, block);
                    }
                }
                let mut recovered = Zeroizing::new([[0u8; XTS_BLOCK_LEN]; XTS_BATCH_BLOCKS]);
                let recovered = &mut recovered[..batch.len()];
                recovered.copy_from_slice(batch);
                verify_tweaks.fill(batch.len());
                diff |= tweaks.diff(&verify_tweaks);
                verify_tweaks.apply(recovered);
                schedule
                    .verify_data_cipher
                    .decrypt_blocks(Block::cast_slice_from_core_mut(recovered));
                verify_tweaks.apply(recovered);
                diff |= ct_diff(orig[..batch.len()].as_flattened(), recovered.as_flattened());
            }
            #[cfg(not(feature = "dual-check-crypto"))]
            let _ = batch_idx;
        }

        #[cfg(feature = "dual-check-crypto")]
        if diff != 0 {
            data.zeroize();
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::DualCheckMismatch);
        }

        Ok(())
    }

    /// Decrypts one IEEE P1619 data unit in place under `tweak` (little-endian
    /// 128-bit integer).
    ///
    /// `data.len()` must be nonzero and a multiple of [`XTS_BLOCK_LEN`] (16 B).
    pub fn decrypt_data_unit(&self, tweak: u128, data: &mut [u8]) -> Result<(), VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let schedule = self
            .schedule
            .as_ref()
            .ok_or(VolumeCryptoError::CryptoHalted)?;
        validate_aligned_len(data.len(), XTS_BLOCK_LEN)?;

        let mut tweak_bytes = Zeroizing::new(tweak.to_le_bytes());
        schedule
            .tweak_cipher
            .encrypt_block((&mut *tweak_bytes).into());

        let mut tweaks = TweakBatch::new(&tweak_bytes);
        let (blocks, _remainder) = data.as_chunks_mut::<XTS_BLOCK_LEN>();
        for batch in blocks.chunks_mut(XTS_BATCH_BLOCKS) {
            tweaks.fill(batch.len());
            tweaks.apply(batch);
            schedule
                .data_cipher
                .decrypt_blocks(Block::cast_slice_from_core_mut(batch));
            tweaks.apply(batch);
        }

        Ok(())
    }

    /// Encrypts one or more contiguous 4 KiB blocks in place, using each
    /// block's LBA (`start_block_lba + i`) as the XTS tweak.
    pub fn encrypt_blocks(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        #[cfg(feature = "dual-check-crypto")]
        {
            self.encrypt_blocks_inner(start_block_lba, data, None, None)
        }
        #[cfg(not(feature = "dual-check-crypto"))]
        {
            self.encrypt_blocks_inner(start_block_lba, data, None)
        }
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`].
    ///
    /// Invokes `fault_hook(global_block_index, &mut ciphertext_block)` across
    /// the entire multi-block buffer after encryption and before decrypt-and-compare.
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_fault_hook<F>(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        mut fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(usize, &mut [u8; XTS_BLOCK_LEN]),
    {
        self.encrypt_blocks_inner(start_block_lba, data, Some(&mut fault_hook), None)
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`] that injects a
    /// fault into the forward `K2`-encrypted tweak block for each 4 KiB unit.
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_tweak_fault_hook<F>(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        mut tweak_fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(&mut [u8; XTS_BLOCK_LEN]),
    {
        self.encrypt_blocks_inner(start_block_lba, data, None, Some(&mut tweak_fault_hook))
    }

    fn encrypt_blocks_inner(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        mut fault_hook: Option<FaultHook<'_>>,
        #[cfg(feature = "dual-check-crypto")] mut tweak_fault_hook: Option<TweakFaultHook<'_, '_>>,
    ) -> Result<(), VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        if !self.has_key_material() {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let unit_count = validate_block_buffer(start_block_lba, data.len())?;

        #[cfg(feature = "dual-check-crypto")]
        let blocks_per_unit = XTS_DATA_UNIT_SIZE / XTS_BLOCK_LEN;

        let (units, _remainder) = data.as_chunks_mut::<XTS_DATA_UNIT_SIZE>();
        let mut failed_mismatch = false;
        for (unit_idx, unit) in units.iter_mut().enumerate() {
            let lba = start_block_lba + unit_idx as u64;
            let res = {
                #[cfg(feature = "dual-check-crypto")]
                {
                    let base = unit_idx * blocks_per_unit;
                    let mut adapted = fault_hook.as_deref_mut().map(|hook| {
                        move |idx: usize, blk: &mut [u8; XTS_BLOCK_LEN]| {
                            hook(base + idx, blk);
                        }
                    });
                    let hook_ref = adapted.as_mut().map(|f| f as FaultHook<'_>);
                    let tweak_ref = tweak_fault_hook.as_deref_mut();
                    self.encrypt_data_unit_inner(u128::from(lba), unit, hook_ref, tweak_ref)
                }
                #[cfg(not(feature = "dual-check-crypto"))]
                {
                    let _ = &mut fault_hook;
                    self.encrypt_data_unit_inner(u128::from(lba), unit, None)
                }
            };
            if let Err(err) = res {
                if err == VolumeCryptoError::DualCheckMismatch {
                    failed_mismatch = true;
                    break;
                }
                return Err(err);
            }
        }
        if failed_mismatch {
            // Zeroize the entire caller buffer so no partial/corrupt
            // ciphertext escapes on a later-block dual-check mismatch.
            data.zeroize();
            return Err(VolumeCryptoError::DualCheckMismatch);
        }
        let _ = unit_count;
        Ok(())
    }

    /// Decrypts one or more contiguous 4 KiB blocks in place, using each
    /// block's LBA (`start_block_lba + i`) as the XTS tweak.
    pub fn decrypt_blocks(
        &self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        if !self.has_key_material() {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let _unit_count = validate_block_buffer(start_block_lba, data.len())?;

        let (units, _remainder) = data.as_chunks_mut::<XTS_DATA_UNIT_SIZE>();
        for (unit_idx, unit) in units.iter_mut().enumerate() {
            let lba = start_block_lba + unit_idx as u64;
            self.decrypt_data_unit(u128::from(lba), unit)?;
        }
        Ok(())
    }

    /// Encrypts an 8-sector-aligned buffer expressed in 512-byte sectors,
    /// translating `start_sector` to its 4 KiB block LBA tweak per §7.1.
    pub fn encrypt_sectors(
        &mut self,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.encrypt_blocks(start_block_lba, data)
    }

    /// Decrypts an 8-sector-aligned buffer expressed in 512-byte sectors,
    /// translating `start_sector` to its 4 KiB block LBA tweak per §7.1.
    pub fn decrypt_sectors(
        &self,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.decrypt_blocks(start_block_lba, data)
    }
}

impl Drop for XtsAes256 {
    fn drop(&mut self) {
        self.halt_and_zeroize();
    }
}

impl fmt::Debug for XtsAes256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XtsAes256")
            .field("has_key_material", &self.has_key_material())
            .field("halted", &self.halted)
            .field("dual_check_enabled", &dual_check_enabled())
            .finish()
    }
}

/// Multi-volume encryption engine backed by a [`VolumeKeyTable`].
///
/// Derives per-volume XTS-AES-256 keys on demand via HKDF-SHA256 so key
/// rotations in `KM03` take effect immediately with zero stale cached keys.
/// On any dual-check mismatch, the engine immediately zeroizes the caller
/// buffer, zeroizes the derived cipher handle, calls
/// [`VolumeKeyTable::halt_and_zeroize`], and latches `halted = true` across
/// all volumes.
pub struct VolumeCrypto<K: VolumeKeyTable> {
    key_table: K,
    halted: bool,
}

impl<K: VolumeKeyTable> VolumeCrypto<K> {
    /// Creates a new volume crypto engine backed by `key_table`.
    #[must_use]
    pub const fn new(key_table: K) -> Self {
        Self {
            key_table,
            halted: false,
        }
    }

    /// Returns `true` if either this engine or its backing [`VolumeKeyTable`]
    /// has latched the halted state.
    #[inline]
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted || self.key_table.is_halted()
    }

    /// Immediately zeroizes the backing [`VolumeKeyTable`] and latches halted.
    pub fn halt_and_zeroize(&mut self) {
        self.halted = true;
        self.key_table.halt_and_zeroize();
    }

    /// Returns a shared reference to the backing [`VolumeKeyTable`].
    #[inline]
    #[must_use]
    pub const fn key_table(&self) -> &K {
        &self.key_table
    }

    /// Returns a mutable reference to the backing [`VolumeKeyTable`].
    #[inline]
    #[must_use]
    pub const fn key_table_mut(&mut self) -> &mut K {
        &mut self.key_table
    }

    /// Consumes this engine and returns the backing [`VolumeKeyTable`].
    #[inline]
    #[must_use]
    pub fn into_key_table(self) -> K {
        self.key_table
    }

    fn derive_cipher(&self, volume_id: u64) -> Result<XtsAes256, VolumeCryptoError> {
        if self.is_halted() {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let dek = self.key_table.get_volume_dek(volume_id)?;
        let xts_key = derive_volume_xts_key(dek.as_bytes(), volume_id)?;
        Ok(XtsAes256::from_volume_key(&xts_key))
    }

    /// Opens a scoped, borrowing [`VolumeGuard`] for `volume_id` so hot-path
    /// callers (such as `IO09`) can reuse one derived XTS key schedule across a
    /// sweep without ever detaching from the engine's global halt/zeroize latch.
    ///
    /// Any [`VolumeCryptoError::DualCheckMismatch`] observed through the guard
    /// immediately zeroizes the guard's key schedule, calls
    /// [`VolumeKeyTable::halt_and_zeroize`], and latches this engine halted
    /// across all volumes.
    pub fn open_volume(&mut self, volume_id: u64) -> Result<VolumeGuard<'_, K>, VolumeCryptoError> {
        let cipher = self.derive_cipher(volume_id)?;
        Ok(VolumeGuard {
            crypto: self,
            volume_id,
            cipher,
        })
    }

    /// Encrypts one or more 4 KiB blocks for `volume_id` in place.
    pub fn encrypt_blocks(
        &mut self,
        volume_id: u64,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let mut guard = self.open_volume(volume_id)?;
        guard.encrypt_blocks(start_block_lba, data)
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`].
    ///
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_fault_hook<F>(
        &mut self,
        volume_id: u64,
        start_block_lba: u64,
        data: &mut [u8],
        fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(usize, &mut [u8; XTS_BLOCK_LEN]),
    {
        let mut guard = self.open_volume(volume_id)?;
        guard.encrypt_blocks_with_fault_hook(start_block_lba, data, fault_hook)
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`] that corrupts
    /// the forward `K2`-encrypted tweak block before encryption.
    ///
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_tweak_fault_hook<F>(
        &mut self,
        volume_id: u64,
        start_block_lba: u64,
        data: &mut [u8],
        tweak_fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(&mut [u8; XTS_BLOCK_LEN]),
    {
        let mut guard = self.open_volume(volume_id)?;
        guard.encrypt_blocks_with_tweak_fault_hook(start_block_lba, data, tweak_fault_hook)
    }

    /// Decrypts one or more 4 KiB blocks for `volume_id` in place.
    pub fn decrypt_blocks(
        &self,
        volume_id: u64,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let cipher = self.derive_cipher(volume_id)?;
        cipher.decrypt_blocks(start_block_lba, data)
    }

    /// Encrypts an 8-sector-aligned buffer for `volume_id` in place, using each
    /// 4 KiB block's LBA (`start_sector / 8 + i`) as the XTS tweak.
    pub fn encrypt_sectors(
        &mut self,
        volume_id: u64,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.encrypt_blocks(volume_id, start_block_lba, data)
    }

    /// Decrypts an 8-sector-aligned buffer for `volume_id` in place, using each
    /// 4 KiB block's LBA (`start_sector / 8 + i`) as the XTS tweak.
    pub fn decrypt_sectors(
        &self,
        volume_id: u64,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.decrypt_blocks(volume_id, start_block_lba, data)
    }
}

impl<K: VolumeKeyTable + fmt::Debug> fmt::Debug for VolumeCrypto<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeCrypto")
            .field("key_table", &self.key_table)
            .field("halted", &self.is_halted())
            .finish()
    }
}

/// Scoped, borrowing handle returned by [`VolumeCrypto::open_volume`].
///
/// Reuses one derived [`XtsAes256`] key schedule for the duration of a single
/// volume sweep while guaranteeing that any dual-check failure immediately
/// zeroizes the schedule, calls [`VolumeKeyTable::halt_and_zeroize`], and
/// latches the parent [`VolumeCrypto`] halted across all volumes.
pub struct VolumeGuard<'a, K: VolumeKeyTable> {
    crypto: &'a mut VolumeCrypto<K>,
    volume_id: u64,
    cipher: XtsAes256,
}

impl<K: VolumeKeyTable> VolumeGuard<'_, K> {
    /// Returns the `volume_id` bound to this guard.
    #[inline]
    #[must_use]
    pub const fn volume_id(&self) -> u64 {
        self.volume_id
    }

    /// Returns `true` if this guard or its parent engine has latched halted.
    #[inline]
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.cipher.is_halted() || self.crypto.is_halted()
    }

    /// Returns `true` if live AES key schedules are still held.
    #[inline]
    #[must_use]
    pub const fn has_key_material(&self) -> bool {
        self.cipher.has_key_material()
    }

    /// Immediately zeroizes this guard's schedules and halts the parent engine
    /// and backing [`VolumeKeyTable`].
    pub fn halt_and_zeroize(&mut self) {
        self.cipher.halt_and_zeroize();
        self.crypto.halt_and_zeroize();
    }

    fn propagate_halt(
        &mut self,
        res: Result<(), VolumeCryptoError>,
    ) -> Result<(), VolumeCryptoError> {
        if matches!(
            res,
            Err(VolumeCryptoError::DualCheckMismatch | VolumeCryptoError::CryptoHalted)
        ) {
            self.halt_and_zeroize();
        }
        res
    }

    /// Encrypts one or more 4 KiB blocks for [`Self::volume_id`] in place.
    pub fn encrypt_blocks(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        if self.is_halted() {
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let res = self.cipher.encrypt_blocks(start_block_lba, data);
        self.propagate_halt(res)
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`].
    ///
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_fault_hook<F>(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(usize, &mut [u8; XTS_BLOCK_LEN]),
    {
        if self.is_halted() {
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let res = self
            .cipher
            .encrypt_blocks_with_fault_hook(start_block_lba, data, fault_hook);
        self.propagate_halt(res)
    }

    /// Test/fault-injection variant of [`Self::encrypt_blocks`] that corrupts
    /// the forward `K2`-encrypted tweak block before encryption.
    ///
    /// **For DFA fault-injection testing only.**
    #[cfg(feature = "dual-check-crypto")]
    pub fn encrypt_blocks_with_tweak_fault_hook<F>(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
        tweak_fault_hook: F,
    ) -> Result<(), VolumeCryptoError>
    where
        F: FnMut(&mut [u8; XTS_BLOCK_LEN]),
    {
        if self.is_halted() {
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let res = self.cipher.encrypt_blocks_with_tweak_fault_hook(
            start_block_lba,
            data,
            tweak_fault_hook,
        );
        self.propagate_halt(res)
    }

    /// Decrypts one or more 4 KiB blocks for [`Self::volume_id`] in place.
    pub fn decrypt_blocks(
        &mut self,
        start_block_lba: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        if self.is_halted() {
            self.halt_and_zeroize();
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let res = self.cipher.decrypt_blocks(start_block_lba, data);
        self.propagate_halt(res)
    }

    /// Encrypts an 8-sector-aligned buffer for [`Self::volume_id`] in place.
    pub fn encrypt_sectors(
        &mut self,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.encrypt_blocks(start_block_lba, data)
    }

    /// Decrypts an 8-sector-aligned buffer for [`Self::volume_id`] in place.
    pub fn decrypt_sectors(
        &mut self,
        start_sector: u64,
        data: &mut [u8],
    ) -> Result<(), VolumeCryptoError> {
        let start_block_lba = sector_to_block_lba(start_sector)?;
        self.decrypt_blocks(start_block_lba, data)
    }
}

impl<K: VolumeKeyTable> Drop for VolumeGuard<'_, K> {
    fn drop(&mut self) {
        if self.cipher.is_halted() {
            self.crypto.halt_and_zeroize();
        }
        self.cipher.halt_and_zeroize();
    }
}

impl<K: VolumeKeyTable> fmt::Debug for VolumeGuard<'_, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeGuard")
            .field("volume_id", &self.volume_id)
            .field("has_key_material", &self.has_key_material())
            .field("halted", &self.is_halted())
            .finish()
    }
}

#[inline]
const fn sector_to_block_lba(start_sector: u64) -> Result<u64, VolumeCryptoError> {
    if !start_sector.is_multiple_of(VIRTIO_BLK_SECTORS_PER_BLOCK) {
        return Err(VolumeCryptoError::UnalignedStartSector { start_sector });
    }
    Ok(start_sector / VIRTIO_BLK_SECTORS_PER_BLOCK)
}

#[inline]
const fn validate_aligned_len(len: usize, alignment: usize) -> Result<(), VolumeCryptoError> {
    if len == 0 {
        return Err(VolumeCryptoError::EmptyBuffer);
    }
    if !len.is_multiple_of(alignment) {
        return Err(VolumeCryptoError::UnalignedLength { len, alignment });
    }
    Ok(())
}

#[inline]
fn validate_block_buffer(start_block_lba: u64, len: usize) -> Result<usize, VolumeCryptoError> {
    validate_aligned_len(len, XTS_DATA_UNIT_SIZE)?;
    let unit_count = len / XTS_DATA_UNIT_SIZE;
    let last_offset = (unit_count - 1) as u64;
    if start_block_lba.checked_add(last_offset).is_none() {
        return Err(VolumeCryptoError::LbaOverflow);
    }
    Ok(unit_count)
}

/// Tweaks of consecutive AES blocks in a data unit.
struct TweakBatch {
    /// Little-endian tweaks of the current batch.
    tweaks: Zeroizing<[u128; XTS_BATCH_BLOCKS]>,
    /// Tweak of the first block after the batch.
    next: Zeroizing<u128>,
}

impl TweakBatch {
    /// Starts at the first block of a data unit, whose encrypted tweak is `first`.
    fn new(first: &[u8; XTS_BLOCK_LEN]) -> Self {
        Self {
            tweaks: Zeroizing::new([0; XTS_BATCH_BLOCKS]),
            next: Zeroizing::new(u128::from_le_bytes(*first)),
        }
    }

    /// Sets the tweaks for the next `blocks` blocks.
    fn fill(&mut self, blocks: usize) {
        for tweak in &mut self.tweaks[..blocks] {
            *tweak = *self.next;
            *self.next = gf128_mul_alpha(*self.next);
        }
    }

    /// XORs each block with its tweak.
    fn apply(&self, blocks: &mut [[u8; XTS_BLOCK_LEN]]) {
        for (block, tweak) in blocks.iter_mut().zip(self.tweaks.iter()) {
            *block = (u128::from_le_bytes(*block) ^ tweak).to_le_bytes();
        }
    }

    /// Returns 0 if `other` has the same tweaks, in constant time.
    #[cfg(feature = "dual-check-crypto")]
    fn diff(&self, other: &Self) -> u8 {
        let differing = (self.tweaks.iter().zip(other.tweaks.iter()))
            .fold(0, |differing, (a, b)| differing | (a ^ b));
        ct_diff(&differing.to_le_bytes(), &[0; XTS_BLOCK_LEN])
    }
}

/// Multiplies a 128-bit little-endian GF(2^128) element by the primitive
/// element `α` modulo `x^128 + x^7 + x^2 + x + 1` in constant time.
#[inline]
const fn gf128_mul_alpha(tweak: u128) -> u128 {
    (tweak << 1) ^ (GF128_REDUCTION & 0u128.wrapping_sub(tweak >> 127))
}

/// RFC 2104 HMAC-SHA256 returning a zeroizing 32-byte digest.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut hashed = Sha256::digest(key);
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_digest = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(message)
        .finalize();
    let mut inner = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    inner.copy_from_slice(&inner_digest);
    inner_digest.zeroize();

    let mut outer_digest = Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner.as_slice())
        .finalize();
    let mut out = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.zeroize();
    out
}

/// RFC 5869 HKDF-Extract using HMAC-SHA256.
fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let empty_salt = [0u8; SHA256_DIGEST_LEN];
    let effective_salt = if salt.is_empty() { &empty_salt } else { salt };
    hmac_sha256(effective_salt, ikm)
}

/// RFC 5869 HKDF-Expand using HMAC-SHA256 with zero heap allocation.
fn hkdf_sha256_expand(prk: &[u8; SHA256_DIGEST_LEN], info: &[u8], out: &mut [u8]) {
    debug_assert!(out.len() <= 255 * SHA256_DIGEST_LEN);
    let mut prev = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    let mut has_prev = false;
    let mut counter = 1u8;

    for chunk in out.chunks_mut(SHA256_DIGEST_LEN) {
        let mut t = hmac_sha256_expand_step(
            prk,
            if has_prev { prev.as_slice() } else { &[] },
            info,
            counter,
        );
        chunk.copy_from_slice(&t[..chunk.len()]);
        prev.copy_from_slice(&*t);
        t.zeroize();
        has_prev = true;
        counter = counter.wrapping_add(1);
    }
}

fn hmac_sha256_expand_step(
    prk: &[u8; SHA256_DIGEST_LEN],
    prev: &[u8],
    info: &[u8],
    counter: u8,
) -> Zeroizing<[u8; SHA256_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    key_block[..SHA256_DIGEST_LEN].copy_from_slice(prk);

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_digest = Sha256::new()
        .chain_update(ipad.as_slice())
        .chain_update(prev)
        .chain_update(info)
        .chain_update([counter])
        .finalize();
    let mut inner = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    inner.copy_from_slice(&inner_digest);
    inner_digest.zeroize();

    let mut outer_digest = Sha256::new()
        .chain_update(opad.as_slice())
        .chain_update(inner.as_slice())
        .finalize();
    let mut out = Zeroizing::new([0u8; SHA256_DIGEST_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.zeroize();
    out
}

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

#[inline]
fn ct_diff(a: &[u8], b: &[u8]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && ct_diff(a, b) == 0
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = hex_nibble(bytes[i]);
            let lo = hex_nibble(bytes[i + 1]);
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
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

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    #[test]
    fn rfc5869_hkdf_sha256_appendix_a1_vector() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info: [u8; 10] = core::array::from_fn(|i| 0xf0 + i as u8);
        let prk = hkdf_sha256_extract(&salt, &ikm);
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm);
        let expected = hex_decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        assert_eq!(&okm[..], expected.as_slice());
    }

    #[test]
    fn derive_volume_xts_key_matches_reference_vector() {
        let dek: [u8; XTS_DEK_LEN] = core::array::from_fn(|i| (i + 1) as u8);
        let key = derive_volume_xts_key(&dek, 0x0102_0304_0506_0708).expect("derive");
        let expected = hex_decode(
            "0b5cd16c5508be553801e40ace4736933e7737c58a83b52139e2308359a96291\
             a52d0f7859b2cd3aaa868ad37a6b5dc0f6cf2a5a344e0c2f28bd1749526bc4a1",
        );
        assert_eq!(key.as_bytes().as_slice(), expected.as_slice());
        assert_ne!(key.k1(), key.k2());
    }

    #[test]
    fn derive_volume_xts_key_separates_volume_ids_and_deks() {
        let dek_a = [0x11u8; XTS_DEK_LEN];
        let dek_b = [0x22u8; XTS_DEK_LEN];

        let k_a0 = derive_volume_xts_key(&dek_a, 0).expect("a0");
        let k_a1 = derive_volume_xts_key(&dek_a, 1).expect("a1");
        let k_b0 = derive_volume_xts_key(&dek_b, 0).expect("b0");

        assert_ne!(k_a0.as_bytes(), k_a1.as_bytes());
        assert_ne!(k_a0.k1(), k_a1.k1());
        assert_ne!(k_a0.k2(), k_a1.k2());
        assert_ne!(k_a0.as_bytes(), k_b0.as_bytes());
        assert_eq!(
            derive_volume_xts_key(&[0u8; XTS_DEK_LEN], 0).unwrap_err(),
            VolumeCryptoError::DegenerateKey
        );
    }

    #[test]
    fn xts_aes_256_ieee_p1619_vector_10_all_zero() {
        let key = [0u8; XTS_KEY_LEN];
        let mut cipher = XtsAes256::new(&key);
        let mut buf = [0u8; 32];
        cipher.encrypt_data_unit(0, &mut buf).expect("encrypt");
        let expected =
            hex_decode("d456b4fc2e620bba6ffbed27b956c9543454dd49ebd8d8ee6f94b65cbe158f73");
        assert_eq!(&buf[..], expected.as_slice());

        cipher.decrypt_data_unit(0, &mut buf).expect("decrypt");
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn xts_aes_256_ieee_p1619_vector_11() {
        let mut key = [0u8; XTS_KEY_LEN];
        key[..32].fill(0x11);
        key[32..].fill(0x22);
        let mut cipher = XtsAes256::new(&key);
        let mut buf = [0x44u8; 32];
        cipher
            .encrypt_data_unit(0x33_3333_3333, &mut buf)
            .expect("encrypt");
        let expected =
            hex_decode("e622334f184bbce129a25b2ac76b3d92abf98e22df5bdd15af471f3db8946a85");
        assert_eq!(&buf[..], expected.as_slice());

        cipher
            .decrypt_data_unit(0x33_3333_3333, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, [0x44u8; 32]);
    }

    #[test]
    fn xts_aes_256_gf128_carry_reduction_64_bytes() {
        let key = sequential_key();
        let mut cipher = XtsAes256::new(&key);
        let mut buf = [0xa5u8; 64];
        cipher.encrypt_data_unit(0, &mut buf).expect("encrypt");
        let expected = hex_decode(
            "d6a290ff40b9dc21cbd017a910fa1856bf9c78899438da09b537863ba23040b9\
             a8179c2199da19d56b43d0f194e4a2eaa20f5dc67beea9bc5fea33ed846aa529",
        );
        assert_eq!(&buf[..], expected.as_slice());

        cipher.decrypt_data_unit(0, &mut buf).expect("decrypt");
        assert_eq!(buf, [0xa5u8; 64]);
    }

    #[test]
    fn xts_aes_256_512_byte_sector_vector() {
        let key = sequential_key();
        let mut cipher = XtsAes256::new(&key);
        let mut buf: [u8; XTS_SECTOR_SIZE] = core::array::from_fn(|i| (i & 0xff) as u8);
        let orig = buf;
        cipher
            .encrypt_data_unit(0x9a_7856_3412, &mut buf)
            .expect("encrypt");
        assert_eq!(
            &buf[..32],
            hex_decode("45c0a837d949f5a49688c950eab30b42a4e0063e8a06b07d446666bd20fd238a")
                .as_slice()
        );
        assert_eq!(
            &buf[buf.len() - 32..],
            hex_decode("9096b6d15b637f9292834743a76ded0791413ca7fd32f1e8e59b4cc382a715fe")
                .as_slice()
        );
        assert_eq!(
            sha256_bytes(&buf).as_slice(),
            hex_decode("dc98e68385f2ea9f385994451cdbbe1f0071c28171b5e6e88d42b426c786a8d6")
                .as_slice()
        );

        cipher
            .decrypt_data_unit(0x9a_7856_3412, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, orig);
    }

    /// Encrypts one block at a time, as IEEE P1619 describes it.
    fn encrypt_simply(key: &[u8; XTS_KEY_LEN], tweak: u128, data: &mut [u8]) {
        let data_cipher = Aes256::new_from_slice(&key[..XTS_AES_KEY_LEN]).unwrap();
        let tweak_cipher = Aes256::new_from_slice(&key[XTS_AES_KEY_LEN..]).unwrap();
        let mut tweak = Block::from(tweak.to_le_bytes());
        tweak_cipher.encrypt_block(&mut tweak);
        for block in data.as_chunks_mut::<XTS_BLOCK_LEN>().0 {
            let mut state = Block::default();
            for i in 0..XTS_BLOCK_LEN {
                state[i] = block[i] ^ tweak[i];
            }
            data_cipher.encrypt_block(&mut state);
            for i in 0..XTS_BLOCK_LEN {
                block[i] = state[i] ^ tweak[i];
            }
            let mut carry = 0;
            for byte in tweak.iter_mut() {
                (*byte, carry) = (*byte << 1 | carry, *byte >> 7);
            }
            tweak[0] ^= carry * 0x87;
        }
    }

    #[test]
    fn batches_of_all_lengths_match_single_blocks() {
        let key = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let mut cipher = XtsAes256::new(&key);
        for blocks in 1..=2 * XTS_BATCH_BLOCKS + 1 {
            let plain: Vec<u8> = (0..blocks * XTS_BLOCK_LEN)
                .map(|i| (i * 31 + blocks) as u8)
                .collect();
            let tweak = u128::from(u64::MAX) + blocks as u128;
            let mut expected = plain.clone();
            encrypt_simply(&key, tweak, &mut expected);

            let mut data = plain.clone();
            cipher.encrypt_data_unit(tweak, &mut data).unwrap();
            assert_eq!(data, expected, "{blocks} blocks");
            cipher.decrypt_data_unit(tweak, &mut data).unwrap();
            assert_eq!(data, plain, "{blocks} blocks");
        }
    }

    #[test]
    fn xts_aes_256_4096_byte_block_vector() {
        let key = sequential_key();
        let mut cipher = XtsAes256::new(&key);
        let mut buf: [u8; XTS_DATA_UNIT_SIZE] =
            core::array::from_fn(|i| ((i * 37 + 13) & 0xff) as u8);
        let orig = buf;
        cipher
            .encrypt_blocks(0x0001_0203_0405_0607, &mut buf)
            .expect("encrypt");
        assert_eq!(
            &buf[..32],
            hex_decode("3ef62a4d552e30a46b486eb45f3753ab8cfe18bbb5aa5584854090229af67954")
                .as_slice()
        );
        assert_eq!(
            &buf[buf.len() - 32..],
            hex_decode("8fc07a07895a5a88aad6b6f3b98ae18c258be4de05941471beb26eba3c066392")
                .as_slice()
        );
        assert_eq!(
            sha256_bytes(&buf).as_slice(),
            hex_decode("9acbaa516408d52bb7c946b506fa406f7e2cd0d2e8894714d40d9e2ac4bd0582")
                .as_slice()
        );

        cipher
            .decrypt_blocks(0x0001_0203_0405_0607, &mut buf)
            .expect("decrypt");
        assert_eq!(buf, orig);
    }

    #[test]
    fn lba_tweak_independence_and_multisector_roundtrip() {
        let provider = FixedKeyTestProvider::new([0x5au8; XTS_DEK_LEN]).expect("provider");
        let mut crypto = VolumeCrypto::new(provider);

        let pt = vec![0x3cu8; XTS_DATA_UNIT_SIZE];
        let mut ct0 = pt.clone();
        let mut ct1 = pt.clone();

        crypto.encrypt_blocks(42, 0, &mut ct0).expect("lba 0");
        crypto.encrypt_blocks(42, 1, &mut ct1).expect("lba 1");
        assert_ne!(ct0, pt);
        assert_ne!(ct0, ct1);

        // Wrong LBA does not recover plaintext.
        let mut wrong_lba = ct0.clone();
        crypto
            .decrypt_blocks(42, 1, &mut wrong_lba)
            .expect("wrong lba decrypt");
        assert_ne!(wrong_lba, pt);

        // Multi-block buffer (3 × 4 KiB = 24 sectors) round-trip through sector API.
        let multi_pt: Vec<u8> = (0..(XTS_DATA_UNIT_SIZE * 3))
            .map(|i| ((i * 17 + 5) & 0xff) as u8)
            .collect();
        let mut multi_buf = multi_pt.clone();
        crypto
            .encrypt_sectors(42, 16, &mut multi_buf)
            .expect("encrypt sectors");
        assert_ne!(multi_buf, multi_pt);
        // Each 4 KiB slice matches encrypting individually with block LBA = 2, 3, 4.
        for i in 0..3 {
            let mut single =
                multi_pt[i * XTS_DATA_UNIT_SIZE..(i + 1) * XTS_DATA_UNIT_SIZE].to_vec();
            crypto
                .encrypt_blocks(42, 2 + i as u64, &mut single)
                .expect("single");
            assert_eq!(
                &multi_buf[i * XTS_DATA_UNIT_SIZE..(i + 1) * XTS_DATA_UNIT_SIZE],
                single.as_slice()
            );
        }

        crypto
            .decrypt_sectors(42, 16, &mut multi_buf)
            .expect("decrypt sectors");
        assert_eq!(multi_buf, multi_pt);
    }

    #[test]
    fn rejects_invalid_lengths_alignment_and_lba_overflow() {
        let mut cipher = XtsAes256::new(&sequential_key());
        let mut empty = [];
        assert_eq!(
            cipher.encrypt_data_unit(0, &mut empty).unwrap_err(),
            VolumeCryptoError::EmptyBuffer
        );
        assert_eq!(
            cipher.decrypt_data_unit(0, &mut empty).unwrap_err(),
            VolumeCryptoError::EmptyBuffer
        );

        let mut short = [0u8; 15];
        assert_eq!(
            cipher.encrypt_data_unit(0, &mut short).unwrap_err(),
            VolumeCryptoError::UnalignedLength {
                len: 15,
                alignment: XTS_BLOCK_LEN,
            }
        );

        let mut bad_block_len = [0u8; XTS_SECTOR_SIZE];
        assert_eq!(
            cipher.encrypt_blocks(0, &mut bad_block_len).unwrap_err(),
            VolumeCryptoError::UnalignedLength {
                len: XTS_SECTOR_SIZE,
                alignment: XTS_DATA_UNIT_SIZE,
            }
        );

        let mut block = [0u8; XTS_DATA_UNIT_SIZE];
        assert_eq!(
            cipher.encrypt_sectors(1, &mut block).unwrap_err(),
            VolumeCryptoError::UnalignedStartSector { start_sector: 1 }
        );
        assert_eq!(
            cipher.decrypt_sectors(7, &mut block).unwrap_err(),
            VolumeCryptoError::UnalignedStartSector { start_sector: 7 }
        );

        let mut two_blocks = [0u8; XTS_DATA_UNIT_SIZE * 2];
        assert_eq!(
            cipher
                .encrypt_blocks(u64::MAX, &mut two_blocks)
                .unwrap_err(),
            VolumeCryptoError::LbaOverflow
        );
        assert_eq!(
            cipher
                .decrypt_blocks(u64::MAX, &mut two_blocks)
                .unwrap_err(),
            VolumeCryptoError::LbaOverflow
        );
    }

    #[test]
    fn fixed_key_provider_and_debug_redaction() {
        assert_eq!(
            FixedKeyTestProvider::new([0u8; XTS_DEK_LEN]).unwrap_err(),
            VolumeCryptoError::DegenerateKey
        );

        let mut provider = FixedKeyTestProvider::empty();
        assert_eq!(
            provider.get_volume_dek(7).unwrap_err(),
            VolumeCryptoError::UnknownVolume { volume_id: 7 }
        );
        provider
            .insert_volume(7, [0x77u8; XTS_DEK_LEN])
            .expect("insert");
        provider
            .insert_volume(8, [0x88u8; XTS_DEK_LEN])
            .expect("insert");
        assert_eq!(
            provider.insert_volume(9, [0u8; XTS_DEK_LEN]).unwrap_err(),
            VolumeCryptoError::DegenerateKey
        );
        assert!(provider.has_live_keys());

        let dek7 = provider.get_volume_dek(7).expect("get 7");
        let dek8 = provider.get_volume_dek(8).expect("get 8");
        assert_ne!(dek7.as_bytes(), dek8.as_bytes());
        assert!(format!("{dek7:?}").contains("REDACTED"));

        let xts_key = derive_volume_xts_key(dek7.as_bytes(), 7).expect("derive");
        assert!(format!("{xts_key:?}").contains("REDACTED"));
        assert!(!format!("{provider:?}").contains("77"));

        provider.halt_and_zeroize();
        assert!(provider.is_halted());
        assert!(!provider.has_live_keys());
        assert_eq!(
            provider.get_volume_dek(7).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            provider
                .insert_volume(10, [0xaau8; XTS_DEK_LEN])
                .unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
    }

    #[test]
    fn feature_flag_reports_compile_time_state() {
        assert_eq!(dual_check_enabled(), cfg!(feature = "dual-check-crypto"));
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_mismatch_zeroizes_output_keys_and_halts_volume_crypto() {
        // 1. Direct XtsAes256 mismatch test on a single data unit.
        let mut cipher = XtsAes256::new(&sequential_key());
        let mut unit = [0xabu8; XTS_DATA_UNIT_SIZE];
        let err = cipher
            .encrypt_data_unit_with_fault_hook(99, &mut unit, |idx, blk| {
                if idx == 12 {
                    blk[7] ^= 0x01;
                }
            })
            .unwrap_err();
        assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
        assert!(unit.iter().all(|&b| b == 0), "ciphertext buffer zeroized");
        assert!(cipher.is_halted());
        assert!(!cipher.has_key_material());
        assert_eq!(
            cipher.encrypt_data_unit(99, &mut unit).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            cipher.decrypt_data_unit(99, &mut unit).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );

        // 2. VolumeCrypto + FixedKeyTestProvider mismatch across a multi-block write.
        let mut provider = FixedKeyTestProvider::new([0x33u8; XTS_DEK_LEN]).expect("provider");
        provider
            .insert_volume(101, [0x44u8; XTS_DEK_LEN])
            .expect("insert 101");
        let mut crypto = VolumeCrypto::new(provider);

        let mut buf = vec![0xcdu8; XTS_DATA_UNIT_SIZE * 2];
        // Inject a single-bit flip in the second 4 KiB block (AES block index 300).
        let err = crypto
            .encrypt_blocks_with_fault_hook(101, 10, &mut buf, |idx, blk| {
                if idx == 300 {
                    blk[15] ^= 0x80;
                }
            })
            .unwrap_err();
        assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
        assert!(
            buf.iter().all(|&b| b == 0),
            "entire multi-block buffer zeroized on later-block mismatch"
        );
        assert!(crypto.is_halted());
        assert!(crypto.key_table().is_halted());
        assert!(!crypto.key_table().has_live_keys());

        // Subsequent operations on both the faulted volume AND other volumes are refused.
        assert_eq!(
            crypto.encrypt_blocks(101, 10, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.encrypt_blocks(202, 0, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.decrypt_blocks(202, 0, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.open_volume(202).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.key_table().get_volume_dek(101).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_clean_path_succeeds_without_halting() {
        let provider = FixedKeyTestProvider::new([0x99u8; XTS_DEK_LEN]).expect("provider");
        let mut crypto = VolumeCrypto::new(provider);
        let orig = vec![0x42u8; XTS_DATA_UNIT_SIZE * 2];
        let mut buf = orig.clone();
        crypto
            .encrypt_blocks_with_fault_hook(5, 0, &mut buf, |_idx, _blk| {})
            .expect("clean encrypt");
        assert!(!crypto.is_halted());
        assert_ne!(buf, orig);
        crypto.decrypt_blocks(5, 0, &mut buf).expect("decrypt");
        assert_eq!(buf, orig);
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_tweak_fault_zeroizes_and_halts() {
        // 1. Direct XtsAes256 tweak-encryption fault detection.
        let mut cipher = XtsAes256::new(&sequential_key());
        let mut unit = [0x55u8; XTS_DATA_UNIT_SIZE];
        let err = cipher
            .encrypt_data_unit_with_tweak_fault_hook(77, &mut unit, |tweak_blk| {
                tweak_blk[0] ^= 0x01;
            })
            .unwrap_err();
        assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
        assert!(unit.iter().all(|&b| b == 0), "output buffer zeroized");
        assert!(cipher.is_halted());
        assert!(!cipher.has_key_material());
        assert_eq!(
            cipher.encrypt_data_unit(77, &mut unit).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );

        // 2. VolumeCrypto tweak fault halts engine and zeroizes VolumeKeyTable.
        let mut provider = FixedKeyTestProvider::new([0x66u8; XTS_DEK_LEN]).expect("provider");
        provider
            .insert_volume(301, [0x77u8; XTS_DEK_LEN])
            .expect("insert 301");
        let mut crypto = VolumeCrypto::new(provider);
        let mut buf = vec![0x88u8; XTS_DATA_UNIT_SIZE * 2];
        let mut call = 0usize;
        let err = crypto
            .encrypt_blocks_with_tweak_fault_hook(301, 4, &mut buf, |tweak_blk| {
                call += 1;
                if call == 2 {
                    tweak_blk[15] ^= 0x80;
                }
            })
            .unwrap_err();
        assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
        assert!(buf.iter().all(|&b| b == 0));
        assert!(crypto.is_halted());
        assert!(crypto.key_table().is_halted());
        assert!(!crypto.key_table().has_live_keys());
        assert_eq!(
            crypto.encrypt_blocks(302, 0, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
    }

    #[cfg(feature = "dual-check-crypto")]
    #[test]
    fn dual_check_volume_guard_mismatch_halts_engine_globally() {
        let mut provider = FixedKeyTestProvider::new([0x12u8; XTS_DEK_LEN]).expect("provider");
        provider
            .insert_volume(101, [0x34u8; XTS_DEK_LEN])
            .expect("insert 101");
        provider
            .insert_volume(202, [0x56u8; XTS_DEK_LEN])
            .expect("insert 202");
        let mut crypto = VolumeCrypto::new(provider);

        let mut buf = vec![0xaau8; XTS_DATA_UNIT_SIZE];
        {
            let mut guard = crypto.open_volume(101).expect("open 101");
            assert_eq!(guard.volume_id(), 101);
            assert!(guard.has_key_material());
            let err = guard
                .encrypt_blocks_with_fault_hook(3, &mut buf, |idx, blk| {
                    if idx == 5 {
                        blk[2] ^= 0x04;
                    }
                })
                .unwrap_err();
            assert_eq!(err, VolumeCryptoError::DualCheckMismatch);
            assert!(buf.iter().all(|&b| b == 0));
            assert!(guard.is_halted());
            assert!(!guard.has_key_material());
            assert_eq!(
                guard.encrypt_blocks(3, &mut buf).unwrap_err(),
                VolumeCryptoError::CryptoHalted
            );
        }

        // Dropping the guard leaves the parent engine and VolumeKeyTable halted.
        assert!(crypto.is_halted());
        assert!(crypto.key_table().is_halted());
        assert!(!crypto.key_table().has_live_keys());
        assert_eq!(
            crypto.open_volume(202).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.encrypt_blocks(202, 0, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            crypto.decrypt_blocks(202, 0, &mut buf).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
    }
}
