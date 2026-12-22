//! Static guest physical address (GPA) split parsed from [`BootInfo`].
//!
//! This module is pure safe Rust (`#![forbid(unsafe_code)]`) and fully testable
//! on the host.

#![forbid(unsafe_code)]

use core::fmt;

use hv_abi::{
    BootInfo, BootInfoError, VcpuSharedState, LARGE_PAGE_SIZE, PAGE_SIZE, STATIC_DMA_ARENA_SIZE,
};

const _: () = {
    assert!(core::mem::size_of::<usize>() <= core::mem::size_of::<u64>());
};

/// Error returned while validating [`BootInfo`] and initializing [`GpaSplit`] / [`crate::boot::OstdFrame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameBootError {
    /// Underlying [`BootInfo::validate`] check failed.
    BootInfo(BootInfoError),
    /// Segment layout failed `ostd-hv` non-overlap, alignment, or bounds checks.
    InvalidLayout,
}

impl From<BootInfoError> for FrameBootError {
    fn from(err: BootInfoError) -> Self {
        Self::BootInfo(err)
    }
}

impl fmt::Display for FrameBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BootInfo(err) => write!(f, "invalid BootInfo: {err:?}"),
            Self::InvalidLayout => f.write_str("invalid static GPA segment layout"),
        }
    }
}

impl core::error::Error for FrameBootError {}

impl From<FrameBootError> for frame_api::FrameError {
    fn from(err: FrameBootError) -> Self {
        match err {
            FrameBootError::BootInfo(_) | FrameBootError::InvalidLayout => Self::InvalidRange,
        }
    }
}

/// Validated three-way static GPA partition for an agent microVM (design §4.2).
///
/// All three segments (`kernel_typed`, `dma_arena`, `user_untyped`) are guaranteed
/// non-empty, 4 KiB-aligned, non-overflowing, contained within `ram_len`, and
/// pairwise disjoint. `dma_arena` is additionally 2 MiB-aligned and exactly
/// [`STATIC_DMA_ARENA_SIZE`] (16 MiB) bytes long. `vcpu_shared_state_gpa` is
/// 64-byte aligned, fits within `ram_len`, and does not overlap `dma_arena` or
/// `user_untyped`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpaSplit {
    ram_len: u64,
    kernel_typed: (u64, u64),
    dma_arena: (u64, u64),
    user_untyped: (u64, u64),
    vcpu_shared_state_gpa: u64,
}

impl GpaSplit {
    /// Parses and validates `boot_info` into a disjoint [`GpaSplit`].
    pub fn from_boot_info(boot_info: &BootInfo) -> Result<Self, FrameBootError> {
        boot_info.validate()?;

        Self::from_validated_segments(
            boot_info.ram_len,
            (boot_info.kernel_typed_base, boot_info.kernel_typed_len),
            (boot_info.dma_arena_base, boot_info.dma_arena_len),
            (boot_info.user_untyped_base, boot_info.user_untyped_len),
            boot_info.vcpu_shared_state_gpa,
        )
    }

    /// Defense-in-depth three-way GPA segment validator shared by
    /// [`Self::from_boot_info`] and crate-local Kani harnesses.
    pub(crate) fn from_validated_segments(
        ram_len: u64,
        kernel_typed: (u64, u64),
        dma_arena: (u64, u64),
        user_untyped: (u64, u64),
        vcpu_shared_state_gpa: u64,
    ) -> Result<Self, FrameBootError> {
        if ram_len == 0 || !ram_len.is_multiple_of(PAGE_SIZE) || ram_len > hv_abi::USER_VA_LIMIT {
            return Err(FrameBootError::InvalidLayout);
        }

        // Defense-in-depth layout verification matching BootInfo invariants.
        let kernel_end = checked_segment_end(kernel_typed, ram_len)?;
        let dma_end = checked_segment_end(dma_arena, ram_len)?;
        let user_end = checked_segment_end(user_untyped, ram_len)?;

        if !dma_arena.0.is_multiple_of(LARGE_PAGE_SIZE)
            || dma_arena.1 != STATIC_DMA_ARENA_SIZE as u64
        {
            return Err(FrameBootError::InvalidLayout);
        }

        if ranges_overlap(kernel_typed.0, kernel_end, dma_arena.0, dma_end)
            || ranges_overlap(kernel_typed.0, kernel_end, user_untyped.0, user_end)
            || ranges_overlap(dma_arena.0, dma_end, user_untyped.0, user_end)
        {
            return Err(FrameBootError::InvalidLayout);
        }

        let state_align = core::mem::align_of::<VcpuSharedState>() as u64;
        let state_size = core::mem::size_of::<VcpuSharedState>() as u64;
        if !vcpu_shared_state_gpa.is_multiple_of(state_align) {
            return Err(FrameBootError::InvalidLayout);
        }
        let state_end = vcpu_shared_state_gpa
            .checked_add(state_size)
            .ok_or(FrameBootError::InvalidLayout)?;
        if state_end > ram_len
            || ranges_overlap(vcpu_shared_state_gpa, state_end, dma_arena.0, dma_end)
            || ranges_overlap(vcpu_shared_state_gpa, state_end, user_untyped.0, user_end)
        {
            return Err(FrameBootError::InvalidLayout);
        }

        Ok(Self {
            ram_len,
            kernel_typed,
            dma_arena,
            user_untyped,
            vcpu_shared_state_gpa,
        })
    }

    /// Total guest physical RAM length in bytes.
    pub const fn ram_len(&self) -> u64 {
        self.ram_len
    }

    /// Returns `(base_gpa, len_bytes)` for `[KERNEL_TYPED_MEM]`.
    pub const fn kernel_typed(&self) -> (u64, u64) {
        self.kernel_typed
    }

    /// Returns `(base_gpa, len_bytes)` for `[STATIC_DMA_ARENA]` (16 MiB, 2 MiB-aligned).
    pub const fn dma_arena(&self) -> (u64, u64) {
        self.dma_arena
    }

    /// Returns `(base_gpa, len_bytes)` for `[USER_AND_CACHE_UNTYPED]`.
    pub const fn user_untyped(&self) -> (u64, u64) {
        self.user_untyped
    }

    /// Returns the GPA of the 64-byte [`VcpuSharedState`] page entry.
    pub const fn vcpu_shared_state_gpa(&self) -> u64 {
        self.vcpu_shared_state_gpa
    }

    /// Returns `true` if `[gpa, gpa + len)` fits completely within `[USER_AND_CACHE_UNTYPED]`
    /// without integer overflow.
    pub const fn gpa_in_user_untyped(&self, gpa: u64, len: u64) -> bool {
        range_within(self.user_untyped, gpa, len)
    }

    /// Returns `true` if `[gpa, gpa + len)` fits completely within `[STATIC_DMA_ARENA]`
    /// without integer overflow.
    pub const fn gpa_in_dma_arena(&self, gpa: u64, len: u64) -> bool {
        range_within(self.dma_arena, gpa, len)
    }

    /// Returns `true` if `[gpa, gpa + len)` fits completely within `[KERNEL_TYPED_MEM]`
    /// without integer overflow.
    pub const fn gpa_in_kernel_typed(&self, gpa: u64, len: u64) -> bool {
        range_within(self.kernel_typed, gpa, len)
    }

    /// Translates an arena-relative byte range `[off, off + len)` into a guest physical address.
    ///
    /// Returns `None` if `off + len` overflows or extends past the end of `[STATIC_DMA_ARENA]`.
    pub const fn dma_off_to_gpa(&self, off: usize, len: usize) -> Option<u64> {
        let off_u64 = off as u64;
        let len_u64 = len as u64;
        let Some(rel_end) = off_u64.checked_add(len_u64) else {
            return None;
        };
        if rel_end > self.dma_arena.1 {
            return None;
        }
        self.dma_arena.0.checked_add(off_u64)
    }
}

pub(crate) const fn checked_segment_end(
    seg: (u64, u64),
    ram_len: u64,
) -> Result<u64, FrameBootError> {
    if seg.1 == 0 || !seg.0.is_multiple_of(PAGE_SIZE) || !seg.1.is_multiple_of(PAGE_SIZE) {
        return Err(FrameBootError::InvalidLayout);
    }
    let Some(end) = seg.0.checked_add(seg.1) else {
        return Err(FrameBootError::InvalidLayout);
    };
    if end > ram_len {
        return Err(FrameBootError::InvalidLayout);
    }
    Ok(end)
}

pub(crate) const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

pub(crate) const fn range_within(range: (u64, u64), addr: u64, len: u64) -> bool {
    let Some(range_end) = range.0.checked_add(range.1) else {
        return false;
    };
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    addr >= range.0 && end <= range_end
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use hv_abi::{BootInfo, BOOT_INFO_MAGIC, BOOT_INFO_VERSION, STATIC_DMA_ARENA_SIZE};

    pub(crate) fn valid_boot_info() -> BootInfo {
        let kernel_len = 16 * 1024 * 1024;
        let dma_len = STATIC_DMA_ARENA_SIZE as u64;
        let user_len = 64 * 1024 * 1024;
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = 1;
        bi.ram_len = kernel_len + dma_len + user_len;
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
        bi.blk_capacity_sectors = 131_072;
        bi.hold_reserve_blocks = 1024;
        bi.tsc_mult = 1_000_000;
        bi.tsc_shift = 20;
        bi.tsc_khz = 3_000_000;
        let cmd = b"/bin/init\0";
        bi.init_cmdline_len = cmd.len() as u32;
        bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        bi
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::valid_boot_info;
    use super::*;

    #[test]
    fn from_boot_info_parses_valid_split() {
        let bi = valid_boot_info();
        let split = GpaSplit::from_boot_info(&bi).expect("valid boot info");
        assert_eq!(split.ram_len(), bi.ram_len);
        assert_eq!(split.kernel_typed(), (0, 16 * 1024 * 1024));
        assert_eq!(split.dma_arena(), (16 * 1024 * 1024, 16 * 1024 * 1024));
        assert_eq!(split.user_untyped(), (32 * 1024 * 1024, 64 * 1024 * 1024));
        assert_eq!(split.vcpu_shared_state_gpa(), 0x1000);
        assert_eq!(split.dma_arena().0 % LARGE_PAGE_SIZE, 0);
    }

    #[test]
    fn from_boot_info_rejects_invalid_boot_info() {
        let mut bad_magic = valid_boot_info();
        bad_magic.magic = 0;
        assert_eq!(
            GpaSplit::from_boot_info(&bad_magic),
            Err(FrameBootError::BootInfo(BootInfoError::BadMagic))
        );

        let mut overlap = valid_boot_info();
        overlap.dma_arena_base = overlap.kernel_typed_len - LARGE_PAGE_SIZE;
        assert_eq!(
            GpaSplit::from_boot_info(&overlap),
            Err(FrameBootError::BootInfo(BootInfoError::OverlappingSegments))
        );

        let mut unaligned_dma = valid_boot_info();
        unaligned_dma.dma_arena_base = 16 * 1024 * 1024 + PAGE_SIZE;
        unaligned_dma.user_untyped_base =
            unaligned_dma.dma_arena_base + unaligned_dma.dma_arena_len;
        unaligned_dma.user_untyped_len = unaligned_dma.ram_len - unaligned_dma.user_untyped_base;
        assert_eq!(
            GpaSplit::from_boot_info(&unaligned_dma),
            Err(FrameBootError::BootInfo(
                BootInfoError::InvalidSegmentBounds
            ))
        );

        let mut bad_dma_size = valid_boot_info();
        bad_dma_size.dma_arena_len -= PAGE_SIZE;
        assert_eq!(
            GpaSplit::from_boot_info(&bad_dma_size),
            Err(FrameBootError::BootInfo(BootInfoError::InvalidDmaArenaSize))
        );

        let mut state_in_user = valid_boot_info();
        state_in_user.vcpu_shared_state_gpa = state_in_user.user_untyped_base;
        assert_eq!(
            GpaSplit::from_boot_info(&state_in_user),
            Err(FrameBootError::BootInfo(
                BootInfoError::InvalidSharedStateGpa
            ))
        );
    }

    #[test]
    fn bounds_checks_enforce_disjointness_and_overflow_safety() {
        let split = GpaSplit::from_boot_info(&valid_boot_info()).unwrap();
        let (k_base, k_len) = split.kernel_typed();
        let (d_base, d_len) = split.dma_arena();
        let (u_base, u_len) = split.user_untyped();

        // Kernel typed bounds
        assert!(split.gpa_in_kernel_typed(k_base, k_len));
        assert!(!split.gpa_in_kernel_typed(k_base, k_len + 1));
        assert!(!split.gpa_in_kernel_typed(d_base, PAGE_SIZE));
        assert!(!split.gpa_in_kernel_typed(u_base, PAGE_SIZE));

        // DMA arena bounds
        assert!(split.gpa_in_dma_arena(d_base, 0));
        assert!(split.gpa_in_dma_arena(d_base + d_len, 0));
        assert!(split.gpa_in_dma_arena(d_base, d_len));
        assert!(!split.gpa_in_dma_arena(d_base - 1, 1));
        assert!(!split.gpa_in_dma_arena(d_base, d_len + 1));
        assert!(!split.gpa_in_dma_arena(u_base, 1));
        assert!(!split.gpa_in_dma_arena(k_base, 1));
        assert!(!split.gpa_in_dma_arena(u64::MAX, 1));

        // User untyped bounds
        assert!(split.gpa_in_user_untyped(u_base, 0));
        assert!(split.gpa_in_user_untyped(u_base + u_len, 0));
        assert!(split.gpa_in_user_untyped(u_base, u_len));
        assert!(split.gpa_in_user_untyped(u_base + PAGE_SIZE, PAGE_SIZE));
        assert!(!split.gpa_in_user_untyped(u_base - 1, 1));
        assert!(!split.gpa_in_user_untyped(u_base, u_len + 1));
        assert!(!split.gpa_in_user_untyped(d_base, 1));
        assert!(!split.gpa_in_user_untyped(k_base, 1));
        assert!(!split.gpa_in_user_untyped(u64::MAX, 1));

        // Disjointness sanity: no segment start lies in another segment.
        assert!(!split.gpa_in_dma_arena(k_base, 1));
        assert!(!split.gpa_in_user_untyped(k_base, 1));
        assert!(!split.gpa_in_kernel_typed(d_base, 1));
        assert!(!split.gpa_in_user_untyped(d_base, 1));
        assert!(!split.gpa_in_kernel_typed(u_base, 1));
        assert!(!split.gpa_in_dma_arena(u_base, 1));
    }

    #[test]
    fn dma_off_to_gpa_checks_bounds_and_overflow() {
        let split = GpaSplit::from_boot_info(&valid_boot_info()).unwrap();
        let (d_base, d_len) = split.dma_arena();

        assert_eq!(split.dma_off_to_gpa(0, 0), Some(d_base));
        assert_eq!(split.dma_off_to_gpa(0, d_len as usize), Some(d_base));
        assert_eq!(split.dma_off_to_gpa(0x1000, 64), Some(d_base + 0x1000));
        assert_eq!(
            split.dma_off_to_gpa(d_len as usize, 0),
            Some(d_base + d_len)
        );
        assert_eq!(split.dma_off_to_gpa(d_len as usize, 1), None);
        assert_eq!(split.dma_off_to_gpa(0, d_len as usize + 1), None);
        assert_eq!(split.dma_off_to_gpa(usize::MAX, 1), None);
        assert_eq!(split.dma_off_to_gpa(1, usize::MAX), None);
    }

    #[test]
    fn checked_segment_end_rejects_invalid_cases() {
        assert_eq!(
            checked_segment_end((0, 0), PAGE_SIZE),
            Err(FrameBootError::InvalidLayout)
        );
        assert_eq!(
            checked_segment_end((1, PAGE_SIZE), 2 * PAGE_SIZE),
            Err(FrameBootError::InvalidLayout)
        );
        assert_eq!(
            checked_segment_end((0, PAGE_SIZE + 1), 2 * PAGE_SIZE),
            Err(FrameBootError::InvalidLayout)
        );
        assert_eq!(
            checked_segment_end((u64::MAX - PAGE_SIZE + 1, PAGE_SIZE), u64::MAX),
            Err(FrameBootError::InvalidLayout)
        );
        assert_eq!(
            checked_segment_end((PAGE_SIZE, 2 * PAGE_SIZE), 2 * PAGE_SIZE),
            Err(FrameBootError::InvalidLayout)
        );
        assert_eq!(
            checked_segment_end((0, PAGE_SIZE), PAGE_SIZE),
            Ok(PAGE_SIZE)
        );
        assert_eq!(
            frame_api::FrameError::from(FrameBootError::InvalidLayout),
            frame_api::FrameError::InvalidRange
        );
    }
}
