//! Measured launch-image provenance verification and loading for Partition 0
//! (`HV24-measured-p0-image`, design §8.1).
//!
//! # Guarantees
//!
//! - **Measured launch image only:** Partition 0 (`partition_id == 0`) is part
//!   of the initial read-only launch image (`PT_LOAD` `PF_R` `.rodata.p0_image`
//!   section bounded by `__measured_p0_image_start..__measured_p0_image_end`
//!   inside `__measured_rodata_start..__measured_rodata_end`).
//! - **Provenance + integrity check:** Before delegating to `HV09`'s ELF loader
//!   ([`crate::elf_loader`]), [`MeasuredP0Descriptor::verify_p0_bytes`] enforces
//!   that the candidate byte slice is strictly contained within the measured
//!   region (rejecting disjoint copies on stack/heap/RAM/mutable buffers and
//!   partially overlapping slices), matches the pinned SHA-256 digest in
//!   constant time, and passes [`validate_elf64`].
//! - **No bypass path:** Public `HV09` entrypoints
//!   ([`crate::elf_loader::stage_elf_into_ram`] and
//!   [`crate::elf_loader::load_elf_image`]) reject `boot_info.partition_id == 0`
//!   with [`ElfError::Partition0RequiresMeasuredImage`], so Partition 0 can be
//!   loaded exclusively through [`stage_partition0_image`] or
//!   [`load_partition0_image`].
//! - **Minimal `unsafe` surface:** All SHA-256 hashing, bounds checks, and
//!   ELF loading are pure safe `#![no_std]` Rust with zero heap allocation.
//!   Only the bare-metal linker-symbol helper in `arch` uses `unsafe`.

use core::fmt;

use hv_abi::{BootInfo, HvStatus, PAGE_SIZE};

use crate::elf_loader::{
    load_elf_image, load_elf_image_inner, stage_elf_into_ram_inner, validate_elf64, ElfError,
    LoadedPartition, PartitionRam, ValidatedElf,
};
use crate::page_table::PageTableMemory;
use crate::partition_map::{HpaRange, PartitionMapError, StaticPartitionMap};

/// Byte length of a SHA-256 Partition 0 launch-image digest (`32` bytes).
pub const P0_IMAGE_DIGEST_LEN: usize = 32;

/// SHA-256 digest pinning the measured Partition 0 ELF image bytes.
pub type P0ImageDigest = [u8; P0_IMAGE_DIGEST_LEN];

/// Read-only linker section holding the measured Partition 0 ELF image inside
/// `cvm-hv`'s `PF_R` `.rodata` `PT_LOAD` segment.
pub const MEASURED_P0_SECTION: &str = ".rodata.p0_image";

/// FIPS 180-4 SHA-256 initial hash values (`H_0`).
const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants (`K_0..K_63`).
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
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

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data` in pure `#![no_std]` Rust
/// with zero heap allocation and zero `unsafe`.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> P0ImageDigest {
    let mut state = SHA256_INIT;
    let mut offset = 0usize;
    let mut block = [0u8; 64];

    while offset + 64 <= data.len() {
        block.copy_from_slice(&data[offset..offset + 64]);
        sha256_compress(&mut state, &block);
        offset += 64;
    }

    let rem = data.len() - offset;
    block = [0u8; 64];
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] = 0x80;

    if rem >= 56 {
        sha256_compress(&mut state, &block);
        block = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &block);

    let mut out = [0u8; P0_IMAGE_DIGEST_LEN];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Constant-time equality comparison for two [`P0ImageDigest`] values.
#[must_use]
pub fn ct_eq_digest(a: &P0ImageDigest, b: &P0ImageDigest) -> bool {
    let mut diff = 0u8;
    for i in 0..P0_IMAGE_DIGEST_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Error returned when verifying or loading a measured Partition 0 image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasuredP0Error {
    /// A measured region descriptor is null (`0`), empty, inverted, misaligned,
    /// or overflows `usize`.
    InvalidMeasuredRegion,
    /// The Partition 0 image region is not contained inside the read-only
    /// `.rodata` section or overlaps a writable `.data`/`.bss` section.
    RegionNotContained,
    /// The supplied Partition 0 image slice is empty.
    EmptyImage,
    /// The supplied buffer lies completely outside the measured Partition 0
    /// launch-image region (e.g., external, stack, heap, mutable, or host RAM).
    UnmeasuredSource,
    /// The supplied slice partially overlaps the measured region or overflows
    /// address arithmetic.
    OutOfMeasuredBounds,
    /// The SHA-256 digest of the candidate image does not match the pinned
    /// expected digest.
    DigestMismatch {
        expected: P0ImageDigest,
        actual: P0ImageDigest,
    },
    /// A non-zero `partition_id` was passed to a Partition 0-only loader.
    WrongPartitionId { expected: u32, actual: u32 },
    /// The [`StaticPartitionMap`] failed validation.
    PartitionMap(PartitionMapError),
    /// The measured Partition 0 region lies outside `hv_reserved` or overlaps
    /// `swiotlb`, `pt_pool`, Partition 0 writable RAM, or an agent slice.
    OverlapsPartitionRam,
    /// `HV09`'s ELF loader rejected the image or placement.
    Elf(ElfError),
}

impl From<ElfError> for MeasuredP0Error {
    fn from(err: ElfError) -> Self {
        Self::Elf(err)
    }
}

impl From<PartitionMapError> for MeasuredP0Error {
    fn from(err: PartitionMapError) -> Self {
        Self::PartitionMap(err)
    }
}

impl From<MeasuredP0Error> for HvStatus {
    fn from(err: MeasuredP0Error) -> Self {
        match err {
            MeasuredP0Error::UnmeasuredSource
            | MeasuredP0Error::OutOfMeasuredBounds
            | MeasuredP0Error::DigestMismatch { .. }
            | MeasuredP0Error::RegionNotContained
            | MeasuredP0Error::OverlapsPartitionRam => HvStatus::Eperm,
            MeasuredP0Error::InvalidMeasuredRegion
            | MeasuredP0Error::EmptyImage
            | MeasuredP0Error::WrongPartitionId { .. }
            | MeasuredP0Error::PartitionMap(_)
            | MeasuredP0Error::Elf(_) => HvStatus::Einval,
        }
    }
}

impl fmt::Display for MeasuredP0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMeasuredRegion => write!(f, "invalid measured launch-image region"),
            Self::RegionNotContained => {
                write!(
                    f,
                    "measured Partition 0 region is not confined to read-only .rodata"
                )
            }
            Self::EmptyImage => write!(f, "measured Partition 0 image slice is empty"),
            Self::UnmeasuredSource => {
                write!(
                    f,
                    "Partition 0 image buffer lies outside the measured launch image"
                )
            }
            Self::OutOfMeasuredBounds => {
                write!(
                    f,
                    "Partition 0 image slice extends outside the measured region bounds"
                )
            }
            Self::DigestMismatch { .. } => {
                write!(f, "measured Partition 0 image SHA-256 digest mismatch")
            }
            Self::WrongPartitionId { expected, actual } => {
                write!(f, "expected partition_id {expected}, got {actual}")
            }
            Self::PartitionMap(err) => write!(f, "invalid static partition map: {err:?}"),
            Self::OverlapsPartitionRam => {
                write!(
                    f,
                    "measured Partition 0 region must lie within hv_reserved and not overlap partition RAM"
                )
            }
            Self::Elf(err) => write!(f, "ELF validation/load error: {err:?}"),
        }
    }
}

impl core::error::Error for MeasuredP0Error {}

/// Half-open address range `[start, end)` representing an immutable measured
/// launch-image region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasuredRegion {
    start: usize,
    end: usize,
}

impl MeasuredRegion {
    /// Validates and constructs a nonzero, non-empty `[start, end)` region.
    pub const fn new(start: usize, end: usize) -> Result<Self, MeasuredP0Error> {
        if start == 0 || end <= start {
            return Err(MeasuredP0Error::InvalidMeasuredRegion);
        }
        Ok(Self { start, end })
    }

    /// Constructs a [`MeasuredRegion`] exactly spanning `slice`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, MeasuredP0Error> {
        if slice.is_empty() {
            return Err(MeasuredP0Error::EmptyImage);
        }
        let start = slice.as_ptr() as usize;
        let end = start
            .checked_add(slice.len())
            .ok_or(MeasuredP0Error::InvalidMeasuredRegion)?;
        Self::new(start, end)
    }

    /// Inclusive starting address of the region.
    #[must_use]
    pub const fn start(&self) -> usize {
        self.start
    }

    /// Exclusive ending address of the region.
    #[must_use]
    pub const fn end(&self) -> usize {
        self.end
    }

    /// Region length in bytes (always nonzero).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end - self.start
    }

    /// Always returns `false` because [`MeasuredRegion`] cannot be constructed empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Returns `true` if `start` and `end` are both 4 KiB page-aligned.
    #[must_use]
    pub const fn is_page_aligned(&self) -> bool {
        let mask = (PAGE_SIZE - 1) as usize;
        (self.start & mask) == 0 && (self.end & mask) == 0
    }

    /// Returns `true` if `inner` lies completely within `[self.start, self.end)`.
    #[must_use]
    pub const fn contains_region(&self, inner: Self) -> bool {
        inner.start >= self.start && inner.end <= self.end
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub const fn overlaps(&self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Verifies that `candidate` is non-empty and lies completely within this
    /// measured region.
    ///
    /// - Returns [`MeasuredP0Error::UnmeasuredSource`] if completely disjoint.
    /// - Returns [`MeasuredP0Error::OutOfMeasuredBounds`] if partially overlapping
    ///   or if `start + len` overflows.
    pub fn classify_slice(&self, candidate: &[u8]) -> Result<(), MeasuredP0Error> {
        if candidate.is_empty() {
            return Err(MeasuredP0Error::EmptyImage);
        }
        let cand_start = candidate.as_ptr() as usize;
        if cand_start == 0 {
            return Err(MeasuredP0Error::UnmeasuredSource);
        }
        let cand_end = cand_start
            .checked_add(candidate.len())
            .ok_or(MeasuredP0Error::OutOfMeasuredBounds)?;
        if cand_start >= self.start && cand_end <= self.end {
            return Ok(());
        }
        if cand_start < self.end && self.start < cand_end {
            return Err(MeasuredP0Error::OutOfMeasuredBounds);
        }
        Err(MeasuredP0Error::UnmeasuredSource)
    }
}

/// Trusted, opaque descriptor of the immutable measured Partition 0 launch-image
/// region and its pinned SHA-256 integrity digest (design §8.1).
///
/// External callers cannot construct this type directly from raw addresses,
/// stack/heap buffers, or leaked allocations; outside `#[cfg(test)]`, the only
/// constructors are the bare-metal linker-authenticated helpers
/// `measured_p0_descriptor_from_linker` and `embedded_p0_bytes_from_linker`,
/// which validate read-only `.rodata` containment, `.data`/`.bss` disjointness,
/// and [`StaticPartitionMap`] `hv_reserved`/RAM isolation.
///
/// ```compile_fail
/// use cvm_hv::{sha256_digest, MeasuredP0Descriptor, MeasuredRegion};
/// let buf = Box::leak(vec![0u8; 4096].into_boxed_slice());
/// let reg = MeasuredRegion::from_slice(buf).unwrap();
/// let _ = MeasuredP0Descriptor::new(reg, reg, sha256_digest(buf));
/// ```
///
/// ```compile_fail
/// use cvm_hv::{sha256_digest, MeasuredP0Descriptor};
/// let buf: &'static [u8] = Box::leak(vec![0u8; 4096].into_boxed_slice());
/// let _ = MeasuredP0Descriptor::from_static_slice(buf, sha256_digest(buf));
/// ```
///
/// ```compile_fail
/// use cvm_hv::{MeasuredP0Descriptor, MeasuredRegion};
/// let reg = MeasuredRegion::new(0x1000, 0x2000).unwrap();
/// let _ = MeasuredP0Descriptor {
///     rodata_region: reg,
///     p0_region: reg,
///     expected_digest: [0; 32],
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasuredP0Descriptor {
    rodata_region: MeasuredRegion,
    p0_region: MeasuredRegion,
    expected_digest: P0ImageDigest,
}

impl MeasuredP0Descriptor {
    /// Private constructor used strictly by `arch::measured_p0_descriptor_from_linker`
    /// and unit tests after verifying read-only launch-image provenance.
    #[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
    const fn new(
        rodata_region: MeasuredRegion,
        p0_region: MeasuredRegion,
        expected_digest: P0ImageDigest,
    ) -> Result<Self, MeasuredP0Error> {
        if !rodata_region.contains_region(p0_region) {
            return Err(MeasuredP0Error::RegionNotContained);
        }
        Ok(Self {
            rodata_region,
            p0_region,
            expected_digest,
        })
    }

    /// Test-only helper bound to an immutable `'static` slice after checking
    /// that its SHA-256 digest matches `expected_digest`.
    #[cfg(test)]
    fn from_static_slice(
        slice: &'static [u8],
        expected_digest: P0ImageDigest,
    ) -> Result<Self, MeasuredP0Error> {
        let region = MeasuredRegion::from_slice(slice)?;
        let actual = sha256_digest(slice);
        if !ct_eq_digest(&actual, &expected_digest) {
            return Err(MeasuredP0Error::DigestMismatch {
                expected: expected_digest,
                actual,
            });
        }
        Self::new(region, region, expected_digest)
    }

    /// Returns the enclosing read-only `.rodata` measured region.
    #[must_use]
    pub const fn rodata_region(&self) -> MeasuredRegion {
        self.rodata_region
    }

    /// Returns the dedicated Partition 0 image region inside `.rodata`.
    #[must_use]
    pub const fn p0_region(&self) -> MeasuredRegion {
        self.p0_region
    }

    /// Returns the pinned expected SHA-256 digest for the Partition 0 image.
    #[must_use]
    pub const fn expected_digest(&self) -> &P0ImageDigest {
        &self.expected_digest
    }

    fn p0_hpa_range(&self) -> Result<HpaRange, MeasuredP0Error> {
        let start = u64::try_from(self.p0_region.start())
            .map_err(|_| MeasuredP0Error::InvalidMeasuredRegion)?;
        let len = u64::try_from(self.p0_region.len())
            .map_err(|_| MeasuredP0Error::InvalidMeasuredRegion)?;
        let range = HpaRange::new(start, len);
        if range.end().is_none() {
            return Err(MeasuredP0Error::InvalidMeasuredRegion);
        }
        Ok(range)
    }

    /// Verifies that `self.p0_region` (interpreted as an identity-mapped HPA
    /// range inside `cvm-hv`) lies completely within `map.hv_reserved` and does
    /// not overlap `swiotlb`, `pt_pool`, Partition 0 writable RAM, or any agent
    /// partition slice.
    pub fn verify_disjoint_from_ram(
        &self,
        map: &StaticPartitionMap,
    ) -> Result<(), MeasuredP0Error> {
        map.validate()?;
        let p0_hpa = self.p0_hpa_range()?;
        if !map.hv_reserved.contains_range(&p0_hpa) {
            return Err(MeasuredP0Error::OverlapsPartitionRam);
        }
        if p0_hpa.overlaps(&map.swiotlb) || p0_hpa.overlaps(&map.pt_pool.hpa) {
            return Err(MeasuredP0Error::OverlapsPartitionRam);
        }
        for part in map.partitions.iter().flatten() {
            if p0_hpa.overlaps(&part.hpa) {
                return Err(MeasuredP0Error::OverlapsPartitionRam);
            }
        }
        Ok(())
    }

    /// Verifies both [`Self::verify_disjoint_from_ram`] and that the
    /// destination Partition 0 slice `[slice_base_hpa, slice_base_hpa + ram_len)`
    /// lies strictly inside `map.p0_slice().hpa` without aliasing `self.p0_region`.
    fn verify_dest_slice_disjoint(
        &self,
        map: &StaticPartitionMap,
        slice_base_hpa: u64,
        ram_len: u64,
    ) -> Result<(), MeasuredP0Error> {
        self.verify_disjoint_from_ram(map)?;
        let p0_hpa = self.p0_hpa_range()?;
        let p0_slice = map
            .p0_slice()
            .ok_or(MeasuredP0Error::InvalidMeasuredRegion)?;
        let dest = HpaRange::new(slice_base_hpa, ram_len);
        if dest.end().is_none() || !p0_slice.hpa.contains_range(&dest) || p0_hpa.overlaps(&dest) {
            return Err(MeasuredP0Error::OverlapsPartitionRam);
        }
        Ok(())
    }

    /// Verifies that `candidate` lies strictly inside `self.p0_region`, matches
    /// `self.expected_digest` in constant time, and passes `HV09`'s
    /// [`validate_elf64`].
    pub fn verify_p0_bytes<'a>(
        &self,
        candidate: &'a [u8],
    ) -> Result<ValidatedElf<'a>, MeasuredP0Error> {
        self.p0_region.classify_slice(candidate)?;
        let actual = sha256_digest(candidate);
        if !ct_eq_digest(&actual, &self.expected_digest) {
            return Err(MeasuredP0Error::DigestMismatch {
                expected: self.expected_digest,
                actual,
            });
        }
        let elf = validate_elf64(candidate)?;
        Ok(elf)
    }
}

/// Verifies Partition 0 launch-image provenance, [`StaticPartitionMap`]
/// `hv_reserved`/RAM disjointness, and SHA-256 digest, then stages the ELF
/// segments and encoded [`BootInfo`] page into `ram` using `HV09`'s loader.
///
/// Rejects:
/// - `boot_info.partition_id != 0` ([`MeasuredP0Error::WrongPartitionId`])
/// - invalid `map` ([`MeasuredP0Error::PartitionMap`])
/// - measured source outside `hv_reserved` or overlapping `swiotlb`, `pt_pool`,
///   or any partition RAM slice ([`MeasuredP0Error::OverlapsPartitionRam`])
/// - any external, mutable, stack/heap, or out-of-bounds buffer
///   ([`MeasuredP0Error::UnmeasuredSource`] / [`MeasuredP0Error::OutOfMeasuredBounds`])
/// - digest mismatches ([`MeasuredP0Error::DigestMismatch`])
/// - malformed ELF images or invalid placement ([`MeasuredP0Error::Elf`])
pub fn stage_partition0_image<R: PartitionRam>(
    descriptor: &MeasuredP0Descriptor,
    map: &StaticPartitionMap,
    candidate_bytes: &[u8],
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    ram: &mut R,
) -> Result<LoadedPartition, MeasuredP0Error> {
    if boot_info.partition_id != 0 {
        return Err(MeasuredP0Error::WrongPartitionId {
            expected: 0,
            actual: boot_info.partition_id,
        });
    }
    descriptor.verify_disjoint_from_ram(map)?;
    let elf = descriptor.verify_p0_bytes(candidate_bytes)?;
    let loaded = stage_elf_into_ram_inner(&elf, boot_info, boot_info_gpa, initial_rsp, ram)?;
    Ok(loaded)
}

/// Verifies Partition 0 launch-image provenance, [`StaticPartitionMap`]
/// `hv_reserved`/RAM disjointness, destination slice bounds, and SHA-256
/// digest, then maps and loads the ELF segments and read-only [`BootInfo`] page
/// using `HV09`'s loader.
///
/// Rejects:
/// - `boot_info.partition_id != 0` ([`MeasuredP0Error::WrongPartitionId`])
/// - invalid `map` ([`MeasuredP0Error::PartitionMap`])
/// - measured source outside `hv_reserved`, overlapping `swiotlb`/`pt_pool`/any
///   partition RAM slice, or destination `[slice_base_hpa, slice_base_hpa + boot_info.ram_len)`
///   outside `map.p0_slice().hpa` or aliasing the measured source
///   ([`MeasuredP0Error::OverlapsPartitionRam`])
/// - any external, mutable, stack/heap, or out-of-bounds buffer
///   ([`MeasuredP0Error::UnmeasuredSource`] / [`MeasuredP0Error::OutOfMeasuredBounds`])
/// - digest mismatches ([`MeasuredP0Error::DigestMismatch`])
/// - malformed ELF images, invalid placement, or page-table errors
///   ([`MeasuredP0Error::Elf`])
#[allow(clippy::too_many_arguments)]
pub fn load_partition0_image<M: PageTableMemory, R: PartitionRam>(
    descriptor: &MeasuredP0Descriptor,
    map: &StaticPartitionMap,
    candidate_bytes: &[u8],
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    pt_mem: &mut M,
    ram: &mut R,
    root_hpa: u64,
    slice_base_hpa: u64,
) -> Result<LoadedPartition, MeasuredP0Error> {
    if boot_info.partition_id != 0 {
        return Err(MeasuredP0Error::WrongPartitionId {
            expected: 0,
            actual: boot_info.partition_id,
        });
    }
    descriptor.verify_dest_slice_disjoint(map, slice_base_hpa, boot_info.ram_len)?;
    let elf = descriptor.verify_p0_bytes(candidate_bytes)?;
    let loaded = load_elf_image_inner(
        &elf,
        boot_info,
        boot_info_gpa,
        initial_rsp,
        pt_mem,
        ram,
        root_hpa,
        slice_base_hpa,
    )?;
    Ok(loaded)
}

/// Unified partition-image loader that enforces measured launch-image loading
/// and mandatory [`StaticPartitionMap`] disjointness for Partition 0
/// (`boot_info.partition_id == 0`), and delegates agent partitions
/// (`boot_info.partition_id != 0`) directly to `HV09`'s [`load_elf_image`].
#[allow(clippy::too_many_arguments)]
pub fn load_partition_image_checked<M: PageTableMemory, R: PartitionRam>(
    p0_descriptor: &MeasuredP0Descriptor,
    map: &StaticPartitionMap,
    candidate_bytes: &[u8],
    boot_info: &BootInfo,
    boot_info_gpa: u64,
    initial_rsp: u64,
    pt_mem: &mut M,
    ram: &mut R,
    root_hpa: u64,
    slice_base_hpa: u64,
) -> Result<LoadedPartition, MeasuredP0Error> {
    if boot_info.partition_id == 0 {
        return load_partition0_image(
            p0_descriptor,
            map,
            candidate_bytes,
            boot_info,
            boot_info_gpa,
            initial_rsp,
            pt_mem,
            ram,
            root_hpa,
            slice_base_hpa,
        );
    }
    let elf = validate_elf64(candidate_bytes)?;
    let loaded = load_elf_image(
        &elf,
        boot_info,
        boot_info_gpa,
        initial_rsp,
        pt_mem,
        ram,
        root_hpa,
        slice_base_hpa,
    )?;
    Ok(loaded)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use crate::partition_map::StaticPartitionMap;

    use super::{MeasuredP0Descriptor, MeasuredP0Error, MeasuredRegion, P0ImageDigest};

    extern "C" {
        static __measured_rodata_start: u8;
        static __measured_rodata_end: u8;
        static __measured_p0_image_start: u8;
        static __measured_p0_image_end: u8;
        static __data_start: u8;
        static __data_end: u8;
        static __bss_start: u8;
        static __bss_end: u8;
    }

    fn linker_range(
        start_ptr: *const u8,
        end_ptr: *const u8,
    ) -> Result<MeasuredRegion, MeasuredP0Error> {
        MeasuredRegion::new(start_ptr as usize, end_ptr as usize)
    }

    /// Reads the page-aligned `.rodata.p0_image` bounds exported by
    /// `crates/cvm-hv/linker.ld`, verifies containment inside read-only
    /// `.rodata`, disjointness from writable `.data`/`.bss`, and
    /// [`StaticPartitionMap`] `hv_reserved`/RAM isolation, and constructs an
    /// unforgeable [`MeasuredP0Descriptor`] pinned to `expected_digest`.
    pub fn measured_p0_descriptor_from_linker(
        map: &StaticPartitionMap,
        expected_digest: P0ImageDigest,
    ) -> Result<MeasuredP0Descriptor, MeasuredP0Error> {
        let (rodata_start, rodata_end, p0_start, p0_end, data_start, data_end, bss_start, bss_end) = (
            core::ptr::addr_of!(__measured_rodata_start),
            core::ptr::addr_of!(__measured_rodata_end),
            core::ptr::addr_of!(__measured_p0_image_start),
            core::ptr::addr_of!(__measured_p0_image_end),
            core::ptr::addr_of!(__data_start),
            core::ptr::addr_of!(__data_end),
            core::ptr::addr_of!(__bss_start),
            core::ptr::addr_of!(__bss_end),
        );

        let rodata = linker_range(rodata_start, rodata_end)?;
        let p0 = linker_range(p0_start, p0_end)?;
        if !p0.is_page_aligned() {
            return Err(MeasuredP0Error::InvalidMeasuredRegion);
        }
        let desc = MeasuredP0Descriptor::new(rodata, p0, expected_digest)?;

        if let Ok(data) = linker_range(data_start, data_end) {
            if p0.overlaps(data) {
                return Err(MeasuredP0Error::RegionNotContained);
            }
        }
        if let Ok(bss) = linker_range(bss_start, bss_end) {
            if p0.overlaps(bss) {
                return Err(MeasuredP0Error::RegionNotContained);
            }
        }
        desc.verify_disjoint_from_ram(map)?;
        Ok(desc)
    }

    /// Returns the validated [`MeasuredP0Descriptor`] and immutable `'static`
    /// slice backing `.rodata.p0_image` in the linked `cvm-hv` launch image.
    ///
    /// Pass the exact unpadded ELF slice `&raw[..elf_len]` into
    /// [`super::load_partition0_image`] if the ELF image is smaller than the
    /// 4 KiB-padded linker region.
    pub fn embedded_p0_bytes_from_linker(
        map: &StaticPartitionMap,
        expected_digest: P0ImageDigest,
    ) -> Result<(MeasuredP0Descriptor, &'static [u8]), MeasuredP0Error> {
        let desc = measured_p0_descriptor_from_linker(map, expected_digest)?;
        let len = desc.p0_region().len();
        if len > (isize::MAX as usize) {
            return Err(MeasuredP0Error::InvalidMeasuredRegion);
        }
        // Safety: `desc.p0_region()` was validated non-empty, page-aligned,
        // confined to read-only `PF_R` `.rodata`, disjoint from `.data`/`.bss`
        // and all partition RAM slices in `map`, and bounded by `isize::MAX`.
        let bytes =
            unsafe { core::slice::from_raw_parts(desc.p0_region().start() as *const u8, len) };
        Ok((desc, bytes))
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use arch::{embedded_p0_bytes_from_linker, measured_p0_descriptor_from_linker};

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::format;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, STATIC_DMA_ARENA_SIZE};

    use super::*;
    use crate::elf_loader::{
        decode_boot_info_page, stage_elf_into_ram, BOOT_INFO_PAGE_LEN, EI_CLASS, EI_DATA,
        EI_VERSION, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC,
        EM_X86_64, ET_EXEC, EV_CURRENT, PF_R, PF_W, PF_X, PT_LOAD,
    };
    use crate::page_table::{FrameId, PageTableRoot, PTE_HUGE, PTE_NX, PTE_USER, PTE_WRITABLE};
    use crate::partition_map::{
        PartitionKind, PartitionSlice, PtFramePool, AGENT_FIXED_KERNEL_MEM, MAX_P0_WORKERS,
        MAX_PARTITIONS,
    };

    const TEXT_BYTES: &[u8] = b"\xf3\x0f\x1e\xfa\xc3"; // endbr64; ret
    const RODATA_BYTES: &[u8] = b"SKYU_P0_RO!";
    const DATA_BYTES: &[u8] = b"P0DATA01";
    const SAMPLE_ELF_LEN: usize = 0x4000;

    fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn build_sample_elf_into(buf: &mut [u8]) {
        buf.fill(0);
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[EI_CLASS] = ELFCLASS64;
        buf[EI_DATA] = ELFDATA2LSB;
        buf[EI_VERSION] = EV_CURRENT;
        write_u16_le(buf, 16, ET_EXEC);
        write_u16_le(buf, 18, EM_X86_64);
        write_u32_le(buf, 20, u32::from(EV_CURRENT));
        write_u64_le(buf, 24, 0x10_0000);
        write_u64_le(buf, 32, ELF64_EHDR_SIZE as u64);
        write_u16_le(buf, 52, ELF64_EHDR_SIZE as u16);
        write_u16_le(buf, 54, ELF64_PHDR_SIZE as u16);
        write_u16_le(buf, 56, 3);

        let phdrs = [
            (
                PT_LOAD,
                PF_R | PF_X,
                0x1000u64,
                0x10_0000u64,
                TEXT_BYTES.len() as u64,
                TEXT_BYTES.len() as u64,
            ),
            (
                PT_LOAD,
                PF_R,
                0x2000u64,
                0x10_1000u64,
                RODATA_BYTES.len() as u64,
                RODATA_BYTES.len() as u64,
            ),
            (
                PT_LOAD,
                PF_R | PF_W,
                0x3000u64,
                0x10_2000u64,
                DATA_BYTES.len() as u64,
                0x1000u64,
            ),
        ];
        for (i, (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)) in
            phdrs.into_iter().enumerate()
        {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            write_u32_le(buf, off, p_type);
            write_u32_le(buf, off + 4, p_flags);
            write_u64_le(buf, off + 8, p_offset);
            write_u64_le(buf, off + 16, p_vaddr);
            write_u64_le(buf, off + 24, p_vaddr);
            write_u64_le(buf, off + 32, p_filesz);
            write_u64_le(buf, off + 40, p_memsz);
            write_u64_le(buf, off + 48, PAGE_SIZE);
        }

        buf[0x1000..0x1000 + TEXT_BYTES.len()].copy_from_slice(TEXT_BYTES);
        buf[0x2000..0x2000 + RODATA_BYTES.len()].copy_from_slice(RODATA_BYTES);
        buf[0x3000..0x3000 + DATA_BYTES.len()].copy_from_slice(DATA_BYTES);
    }

    fn sample_elf_bytes() -> Vec<u8> {
        let mut buf = vec![0u8; SAMPLE_ELF_LEN];
        build_sample_elf_into(&mut buf);
        buf
    }

    fn boot_info_for(partition_id: u32, ram_len: u64, kernel_len: u64) -> BootInfo {
        let dma_len = STATIC_DMA_ARENA_SIZE as u64;
        let user_len = ram_len - kernel_len - dma_len;
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = partition_id;
        bi.ram_len = ram_len;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = kernel_len;
        bi.dma_arena_base = kernel_len;
        bi.dma_arena_len = dma_len;
        bi.user_untyped_base = kernel_len + dma_len;
        bi.user_untyped_len = user_len;
        bi.vcpu_shared_state_gpa = 0x1000;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.tsc_mult = 1_000_000;
        bi.tsc_shift = 20;
        bi.tsc_khz = 3_000_000;
        bi
    }

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; 512]>,
        live: BTreeMap<FrameId, u16>,
        next_frame: FrameId,
    }

    impl TestPtMem {
        fn new() -> Self {
            Self {
                frames: BTreeMap::new(),
                live: BTreeMap::new(),
                next_frame: 0x0010_0000,
            }
        }
    }

    impl PageTableMemory for TestPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let frame = self.next_frame;
            self.next_frame += PAGE_SIZE;
            self.frames.insert(frame, [0u64; 512]);
            self.live.insert(frame, 0);
            Ok(frame)
        }

        fn free_frame(&mut self, frame: FrameId) {
            self.frames.remove(&frame);
            self.live.remove(&frame);
        }

        fn read_entry(&self, table: FrameId, index: usize) -> u64 {
            self.frames[&table][index]
        }

        fn write_entry(&mut self, table: FrameId, index: usize, value: u64) {
            self.frames.get_mut(&table).expect("table exists")[index] = value;
        }

        fn live_count(&self, table: FrameId) -> u16 {
            self.live[&table]
        }

        fn set_live_count(&mut self, table: FrameId, count: u16) {
            *self.live.get_mut(&table).expect("live exists") = count;
        }
    }

    struct VecRam {
        bytes: Vec<u8>,
    }

    impl VecRam {
        fn filled(size: usize, fill: u8) -> Self {
            Self {
                bytes: vec![fill; size],
            }
        }
    }

    impl PartitionRam for VecRam {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn zero_range(&mut self, gpa: u64, len: u64) -> Result<(), ElfError> {
            let start = usize::try_from(gpa).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let count = usize::try_from(len).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let end = start
                .checked_add(count)
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            self.bytes
                .get_mut(start..end)
                .ok_or(ElfError::RamWriteOutOfBounds)?
                .fill(0);
            Ok(())
        }

        fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), ElfError> {
            let start = usize::try_from(gpa).map_err(|_| ElfError::RamWriteOutOfBounds)?;
            let end = start
                .checked_add(src.len())
                .ok_or(ElfError::RamWriteOutOfBounds)?;
            self.bytes
                .get_mut(start..end)
                .ok_or(ElfError::RamWriteOutOfBounds)?
                .copy_from_slice(src);
            Ok(())
        }
    }

    fn hex(bytes: &[u8]) -> std::string::String {
        let mut s = std::string::String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn small_map(hv_reserved: HpaRange) -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0500_0000, 16 * 1024 * 1024),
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
            hpa: HpaRange::new(0x0600_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });

        StaticPartitionMap {
            hv_reserved,
            swiotlb: HpaRange::new(0x00A0_0000, 64 * 1024 * 1024),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, 4 * 1024 * 1024)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        }
    }

    fn host_map_for_measured_buf(backing: &[u8], ram_len: u64) -> StaticPartitionMap {
        let align = LARGE_PAGE_SIZE;
        let mask = align - 1;
        let start = backing.as_ptr() as u64;
        let end = start.checked_add(backing.len() as u64).unwrap();
        let hv_base = start & !mask;
        let hv_end = (end + mask) & !mask;
        let hv_len = hv_end - hv_base;
        let p0_len = (ram_len + mask) & !mask;

        let swiotlb_base = hv_end;
        let swiotlb_len = 64 * 1024 * 1024;
        let pt_base = swiotlb_base + swiotlb_len;
        let pt_len = 4 * 1024 * 1024;
        let p0_base = pt_base + pt_len;
        let agent_base = p0_base + p0_len;
        let agent_len = 64 * 1024 * 1024;

        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(p0_base, p0_len),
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
            hpa: HpaRange::new(agent_base, agent_len),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });

        let map = StaticPartitionMap {
            hv_reserved: HpaRange::new(hv_base, hv_len),
            swiotlb: HpaRange::new(swiotlb_base, swiotlb_len),
            pt_pool: PtFramePool::new(HpaRange::new(pt_base, pt_len)),
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 2,
        };
        assert_eq!(map.validate(), Ok(()));
        map
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha256_digest(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );

        let a = sha256_digest(b"abc");
        let mut b = a;
        assert!(ct_eq_digest(&a, &b));
        b[31] ^= 0x01;
        assert!(!ct_eq_digest(&a, &b));
    }

    #[test]
    fn measured_region_and_descriptor_validate_bounds() {
        assert_eq!(
            MeasuredRegion::new(0, 0x1000),
            Err(MeasuredP0Error::InvalidMeasuredRegion)
        );
        assert_eq!(
            MeasuredRegion::new(0x2000, 0x2000),
            Err(MeasuredP0Error::InvalidMeasuredRegion)
        );
        assert_eq!(
            MeasuredRegion::new(0x3000, 0x2000),
            Err(MeasuredP0Error::InvalidMeasuredRegion)
        );
        assert_eq!(
            MeasuredRegion::from_slice(&[]),
            Err(MeasuredP0Error::EmptyImage)
        );

        let rodata = MeasuredRegion::new(0x1000, 0x5000).unwrap();
        let inner = MeasuredRegion::new(0x2000, 0x4000).unwrap();
        let outside = MeasuredRegion::new(0x4000, 0x6000).unwrap();
        let digest = sha256_digest(b"p0");

        assert!(inner.is_page_aligned());
        assert!(!MeasuredRegion::new(0x2001, 0x4000)
            .unwrap()
            .is_page_aligned());
        assert!(MeasuredP0Descriptor::new(rodata, inner, digest).is_ok());
        assert_eq!(
            MeasuredP0Descriptor::new(rodata, outside, digest),
            Err(MeasuredP0Error::RegionNotContained)
        );
    }

    #[test]
    fn valid_measured_p0_image_loads_and_maps_wx_pages() {
        let backing = sample_elf_bytes();
        let digest = sha256_digest(&backing);
        let region = MeasuredRegion::from_slice(&backing).unwrap();
        let desc = MeasuredP0Descriptor::new(region, region, digest).unwrap();

        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 4 * LARGE_PAGE_SIZE;
        let map = host_map_for_measured_buf(&backing, ram_len);
        let boot_info = boot_info_for(0, ram_len, kernel_len);
        let boot_info_gpa = 0x2000u64;
        let initial_rsp = 0x20_0000u64;
        let slice_base_hpa = map.p0_slice().unwrap().hpa.base;

        let mut pt_mem = TestPtMem::new();
        let root_hpa = pt_mem.alloc_zeroed_frame().unwrap();
        let mut ram = VecRam::filled(ram_len as usize, 0xCC);

        let loaded = load_partition0_image(
            &desc,
            &map,
            &backing,
            &boot_info,
            boot_info_gpa,
            initial_rsp,
            &mut pt_mem,
            &mut ram,
            root_hpa,
            slice_base_hpa,
        )
        .expect("measured P0 load succeeds");

        assert_eq!(loaded.segment_count, 3);
        assert_eq!(loaded.mapped_pages, 4);
        assert_eq!(loaded.boot_info_va, boot_info_gpa);
        assert_eq!(loaded.entry_point, 0x10_0000);
        assert_eq!(
            &ram.bytes[0x10_0000..0x10_0000 + TEXT_BYTES.len()],
            TEXT_BYTES
        );
        assert!(ram.bytes[0x10_0000 + TEXT_BYTES.len()..0x10_1000]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(
            &ram.bytes[0x10_1000..0x10_1000 + RODATA_BYTES.len()],
            RODATA_BYTES
        );
        assert_eq!(
            &ram.bytes[0x10_2000..0x10_2000 + DATA_BYTES.len()],
            DATA_BYTES
        );
        assert!(ram.bytes[0x10_2000 + DATA_BYTES.len()..0x10_3000]
            .iter()
            .all(|&b| b == 0));

        let (_, f_text) = PageTableRoot::translate(&pt_mem, root_hpa, 0x10_0000).unwrap();
        assert_eq!(
            f_text & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER
        );
        let (_, f_ro) = PageTableRoot::translate(&pt_mem, root_hpa, 0x10_1000).unwrap();
        assert_eq!(
            f_ro & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );
        let (_, f_rw) = PageTableRoot::translate(&pt_mem, root_hpa, 0x10_2000).unwrap();
        assert_eq!(
            f_rw & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_WRITABLE | PTE_NX
        );
        let (_, f_bi) = PageTableRoot::translate(&pt_mem, root_hpa, boot_info_gpa).unwrap();
        assert_eq!(
            f_bi & (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_HUGE),
            PTE_USER | PTE_NX
        );

        let raw_bi: &[u8; BOOT_INFO_PAGE_LEN] = ram.bytes
            [boot_info_gpa as usize..boot_info_gpa as usize + BOOT_INFO_PAGE_LEN]
            .try_into()
            .unwrap();
        assert_eq!(decode_boot_info_page(raw_bi), Ok(boot_info));
    }

    #[test]
    fn stage_partition0_image_succeeds_for_measured_slice_and_rejects_external_copy() {
        let measured = sample_elf_bytes();
        let digest = sha256_digest(&measured);
        let region = MeasuredRegion::from_slice(&measured).unwrap();
        let desc = MeasuredP0Descriptor::new(region, region, digest).unwrap();

        // Identical byte-for-byte copy in an unmeasured external buffer.
        let external_copy = measured.clone();
        assert_eq!(sha256_digest(&external_copy), digest);

        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 4 * LARGE_PAGE_SIZE;
        let map = host_map_for_measured_buf(&measured, ram_len);
        let boot_info = boot_info_for(0, ram_len, kernel_len);
        let mut ram = VecRam::filled(ram_len as usize, 0xAA);

        // External copy must be rejected even though its digest and ELF are valid.
        let err = stage_partition0_image(
            &desc,
            &map,
            &external_copy,
            &boot_info,
            0x2000,
            0x20_0000,
            &mut ram,
        );
        assert_eq!(err, Err(MeasuredP0Error::UnmeasuredSource));
        assert!(ram.bytes.iter().all(|&b| b == 0xAA));

        // Authentic measured slice succeeds.
        let loaded = stage_partition0_image(
            &desc, &map, &measured, &boot_info, 0x2000, 0x20_0000, &mut ram,
        )
        .expect("stage measured P0 succeeds");
        assert_eq!(loaded.mapped_pages, 0);
        assert_eq!(loaded.segment_count, 3);
    }

    #[test]
    fn overlapping_out_of_bounds_and_empty_slices_are_rejected() {
        // Reserve leading and trailing guard bytes around the measured P0 image.
        let mut outer = vec![0u8; SAMPLE_ELF_LEN + 0x2000];
        build_sample_elf_into(&mut outer[0x1000..0x1000 + SAMPLE_ELF_LEN]);
        let rodata = MeasuredRegion::from_slice(&outer).unwrap();
        let p0_slice = &outer[0x1000..0x1000 + SAMPLE_ELF_LEN];
        let p0_region = MeasuredRegion::from_slice(p0_slice).unwrap();
        let digest = sha256_digest(p0_slice);
        let desc = MeasuredP0Descriptor::new(rodata, p0_region, digest).unwrap();

        // Empty slice.
        assert_eq!(
            desc.verify_p0_bytes(&[]).err(),
            Some(MeasuredP0Error::EmptyImage)
        );
        // Extends before start.
        assert_eq!(
            desc.verify_p0_bytes(&outer[0x0FFF..0x1000 + SAMPLE_ELF_LEN])
                .err(),
            Some(MeasuredP0Error::OutOfMeasuredBounds)
        );
        // Extends past end.
        assert_eq!(
            desc.verify_p0_bytes(&outer[0x1000..0x1000 + SAMPLE_ELF_LEN + 1])
                .err(),
            Some(MeasuredP0Error::OutOfMeasuredBounds)
        );
        // Completely inside leading guard (disjoint from p0_region).
        assert_eq!(
            desc.verify_p0_bytes(&outer[..0x1000]).err(),
            Some(MeasuredP0Error::UnmeasuredSource)
        );
        // Exact measured slice succeeds.
        assert!(desc.verify_p0_bytes(p0_slice).is_ok());
    }

    #[test]
    fn tampered_digest_and_malformed_elf_are_rejected() {
        let mut buf = sample_elf_bytes();
        let expected_digest = sha256_digest(&buf);
        let region = MeasuredRegion::from_slice(&buf).unwrap();
        let desc = MeasuredP0Descriptor::new(region, region, expected_digest).unwrap();

        // Flip one byte inside the measured buffer -> digest mismatch.
        buf[0x1000] ^= 0xFF;
        let actual_digest = sha256_digest(&buf);
        assert_eq!(
            desc.verify_p0_bytes(&buf).err(),
            Some(MeasuredP0Error::DigestMismatch {
                expected: expected_digest,
                actual: actual_digest,
            })
        );

        // Even if the digest matches malformed bytes, HV09 ELF validation rejects it.
        let garbage = [0x42u8; 128];
        let garbage_region = MeasuredRegion::from_slice(&garbage).unwrap();
        let garbage_desc =
            MeasuredP0Descriptor::new(garbage_region, garbage_region, sha256_digest(&garbage))
                .unwrap();
        assert_eq!(
            garbage_desc.verify_p0_bytes(&garbage).err(),
            Some(MeasuredP0Error::Elf(ElfError::BadMagic))
        );
    }

    #[test]
    fn partition_id_gating_blocks_bypass_and_delegates_agents() {
        let measured = sample_elf_bytes();
        let digest = sha256_digest(&measured);
        let region = MeasuredRegion::from_slice(&measured).unwrap();
        let desc = MeasuredP0Descriptor::new(region, region, digest).unwrap();
        let agent_elf_bytes = sample_elf_bytes();
        let agent_elf = validate_elf64(&agent_elf_bytes).unwrap();

        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 4 * LARGE_PAGE_SIZE;
        let map = host_map_for_measured_buf(&measured, ram_len);
        let p0_base = map.p0_slice().unwrap().hpa.base;
        let agent_base = map.partition(1).unwrap().hpa.base;
        let p0_info = boot_info_for(0, ram_len, kernel_len);
        let agent_info = boot_info_for(1, ram_len, kernel_len);

        let mut pt_mem = TestPtMem::new();
        let root_hpa = pt_mem.alloc_zeroed_frame().unwrap();
        let mut ram = VecRam::filled(ram_len as usize, 0xBB);

        // Direct HV09 calls must reject partition_id == 0.
        assert_eq!(
            stage_elf_into_ram(&agent_elf, &p0_info, 0x2000, 0x20_0000, &mut ram),
            Err(ElfError::Partition0RequiresMeasuredImage)
        );
        assert_eq!(
            load_elf_image(
                &agent_elf,
                &p0_info,
                0x2000,
                0x20_0000,
                &mut pt_mem,
                &mut ram,
                root_hpa,
                p0_base,
            ),
            Err(ElfError::Partition0RequiresMeasuredImage)
        );

        // P0-only loaders must reject non-zero agent partition_id.
        assert_eq!(
            stage_partition0_image(
                &desc,
                &map,
                &measured,
                &agent_info,
                0x2000,
                0x20_0000,
                &mut ram
            ),
            Err(MeasuredP0Error::WrongPartitionId {
                expected: 0,
                actual: 1,
            })
        );
        assert_eq!(
            load_partition0_image(
                &desc,
                &map,
                &measured,
                &agent_info,
                0x2000,
                0x20_0000,
                &mut pt_mem,
                &mut ram,
                root_hpa,
                agent_base,
            ),
            Err(MeasuredP0Error::WrongPartitionId {
                expected: 0,
                actual: 1,
            })
        );

        // Unified dispatcher rejects external copy for P0, delegates external ELF for agents.
        assert_eq!(
            load_partition_image_checked(
                &desc,
                &map,
                &agent_elf_bytes,
                &p0_info,
                0x2000,
                0x20_0000,
                &mut pt_mem,
                &mut ram,
                root_hpa,
                p0_base,
            ),
            Err(MeasuredP0Error::UnmeasuredSource)
        );
        let agent_loaded = load_partition_image_checked(
            &desc,
            &map,
            &agent_elf_bytes,
            &agent_info,
            0x2000,
            0x20_0000,
            &mut pt_mem,
            &mut ram,
            root_hpa,
            agent_base,
        )
        .expect("agent load delegates cleanly to HV09");
        assert_eq!(agent_loaded.mapped_pages, 4);
    }

    #[test]
    fn load_and_stage_reject_measured_region_overlapping_destination_ram() {
        let backing = sample_elf_bytes();
        let digest = sha256_digest(&backing);
        let region = MeasuredRegion::from_slice(&backing).unwrap();
        let desc = MeasuredP0Descriptor::new(region, region, digest).unwrap();

        let kernel_len = 16 * 1024 * 1024;
        let ram_len = kernel_len + STATIC_DMA_ARENA_SIZE as u64 + 4 * LARGE_PAGE_SIZE;
        let valid_map = host_map_for_measured_buf(&backing, ram_len);
        let p0_base = valid_map.p0_slice().unwrap().hpa.base;
        let boot_info = boot_info_for(0, ram_len, kernel_len);

        let mut pt_mem = TestPtMem::new();
        let root_hpa = pt_mem.alloc_zeroed_frame().unwrap();
        let mut ram = VecRam::filled(ram_len as usize, 0xDD);

        // 1. Descriptor whose p0_region overlaps Partition 0's destination RAM slice.
        let p0_slice = valid_map.p0_slice().unwrap().hpa;
        let overlap_region =
            MeasuredRegion::new(p0_slice.base as usize, (p0_slice.base + 0x4000) as usize).unwrap();
        let overlap_desc =
            MeasuredP0Descriptor::new(overlap_region, overlap_region, digest).unwrap();
        assert_eq!(
            stage_partition0_image(
                &overlap_desc,
                &valid_map,
                &backing,
                &boot_info,
                0x2000,
                0x20_0000,
                &mut ram,
            ),
            Err(MeasuredP0Error::OverlapsPartitionRam)
        );
        assert_eq!(
            load_partition0_image(
                &overlap_desc,
                &valid_map,
                &backing,
                &boot_info,
                0x2000,
                0x20_0000,
                &mut pt_mem,
                &mut ram,
                root_hpa,
                p0_base,
            ),
            Err(MeasuredP0Error::OverlapsPartitionRam)
        );
        assert!(ram.bytes.iter().all(|&b| b == 0xDD));
        assert_eq!(pt_mem.frames.len(), 1); // Only root frame allocated.

        // 2. Valid descriptor, but caller passes a destination slice_base_hpa aliasing hv_reserved / measured source.
        assert_eq!(
            load_partition0_image(
                &desc,
                &valid_map,
                &backing,
                &boot_info,
                0x2000,
                0x20_0000,
                &mut pt_mem,
                &mut ram,
                root_hpa,
                valid_map.hv_reserved.base,
            ),
            Err(MeasuredP0Error::OverlapsPartitionRam)
        );
        // 3. Valid descriptor, but caller passes an invalid StaticPartitionMap (overlapping hv_reserved & P0 RAM).
        let mut bad_map = valid_map.clone();
        bad_map.hv_reserved = bad_map.p0_slice().unwrap().hpa;
        assert!(matches!(
            stage_partition0_image(
                &desc, &bad_map, &backing, &boot_info, 0x2000, 0x20_0000, &mut ram,
            ),
            Err(MeasuredP0Error::PartitionMap(_))
        ));
        assert!(ram.bytes.iter().all(|&b| b == 0xDD));
        assert_eq!(pt_mem.frames.len(), 1);
    }

    #[test]
    fn verify_disjoint_from_ram_enforces_hv_reserved_confinement() {
        let digest = sha256_digest(b"p0");
        let map = small_map(HpaRange::new(0x0020_0000, 8 * 1024 * 1024));

        // Inside hv_reserved [0x0020_0000, 0x00A0_0000) -> ok.
        let ok_region = MeasuredRegion::new(0x0030_0000, 0x0030_4000).unwrap();
        let ok_desc = MeasuredP0Descriptor::new(ok_region, ok_region, digest).unwrap();
        assert_eq!(ok_desc.verify_disjoint_from_ram(&map), Ok(()));

        // Inside Partition 0 writable RAM -> rejected.
        let p0_ram = MeasuredRegion::new(0x0500_0000, 0x0500_4000).unwrap();
        let p0_desc = MeasuredP0Descriptor::new(p0_ram, p0_ram, digest).unwrap();
        assert_eq!(
            p0_desc.verify_disjoint_from_ram(&map),
            Err(MeasuredP0Error::OverlapsPartitionRam)
        );

        // Inside swiotlb -> rejected.
        let swiotlb = MeasuredRegion::new(0x00A0_0000, 0x00A0_4000).unwrap();
        let sw_desc = MeasuredP0Descriptor::new(swiotlb, swiotlb, digest).unwrap();
        assert_eq!(
            sw_desc.verify_disjoint_from_ram(&map),
            Err(MeasuredP0Error::OverlapsPartitionRam)
        );
    }

    #[test]
    fn from_static_slice_verifies_digest_and_rejects_mismatch() {
        static STATIC_P0: [u8; 4] = [0x7f, b'E', b'L', b'F'];
        let good_digest = sha256_digest(&STATIC_P0);
        let desc = MeasuredP0Descriptor::from_static_slice(&STATIC_P0, good_digest)
            .expect("matching static digest succeeds");
        assert_eq!(desc.expected_digest(), &good_digest);
        assert_eq!(desc.rodata_region(), desc.p0_region());
        assert!(!desc.p0_region().is_empty());

        let mut bad_digest = good_digest;
        bad_digest[0] ^= 0x80;
        assert_eq!(
            MeasuredP0Descriptor::from_static_slice(&STATIC_P0, bad_digest),
            Err(MeasuredP0Error::DigestMismatch {
                expected: bad_digest,
                actual: good_digest,
            })
        );
    }

    #[test]
    fn error_display_and_hv_status_mapping() {
        assert_eq!(
            HvStatus::from(MeasuredP0Error::UnmeasuredSource),
            HvStatus::Eperm
        );
        assert_eq!(
            HvStatus::from(MeasuredP0Error::OutOfMeasuredBounds),
            HvStatus::Eperm
        );
        assert_eq!(
            HvStatus::from(MeasuredP0Error::DigestMismatch {
                expected: [0; 32],
                actual: [1; 32],
            }),
            HvStatus::Eperm
        );
        assert_eq!(
            HvStatus::from(MeasuredP0Error::WrongPartitionId {
                expected: 0,
                actual: 1,
            }),
            HvStatus::Einval
        );
        assert_eq!(
            format!(
                "{}",
                MeasuredP0Error::WrongPartitionId {
                    expected: 0,
                    actual: 2
                }
            ),
            "expected partition_id 0, got 2"
        );
        assert!(!format!("{}", MeasuredP0Error::UnmeasuredSource).is_empty());
    }
}
