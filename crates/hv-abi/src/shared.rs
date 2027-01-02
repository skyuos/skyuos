//! Per-vCPU shared event/time page (`VcpuSharedState`), event bit constants, and the
//! 4 KiB [`BootInfo`] page layout.
//!
//! Settled in `WS05-hv-abi-shared-pages` (design §3.1, §4.2, §5).

use crate::arena::STATIC_DMA_ARENA_SIZE;
use crate::hypercall::{LARGE_PAGE_SIZE, PAGE_SIZE, USER_VA_LIMIT};

/// Guest monotonic timer expired (`HvCall::SetTimer`).
pub const EV_TIMER: u32 = 1 << 0;

/// `virtio-blk` completion queue has new used entries.
pub const EV_VIRTIO_BLK: u32 = 1 << 1;

/// `virtio-net` RX or TX completion queue has new used entries.
pub const EV_VIRTIO_NET: u32 = 1 << 2;

/// Snapshot control doorbell (checkpoint tick from Partition 0 or `SnapRelease` queued).
pub const EV_SNAP_DOORBELL: u32 = 1 << 3;

/// Another vCPU of the partition wants the attention of this one (`HvCall::InterruptVcpu`).
pub const EV_VCPU: u32 = 1 << 4;

/// Bitmask of all valid guest event bits (`0x1F`).
pub const EV_ALL_VALID: u32 = EV_TIMER | EV_VIRTIO_BLK | EV_VIRTIO_NET | EV_SNAP_DOORBELL | EV_VCPU;

/// The most vCPUs that an agent partition can have.
pub const MAX_AGENT_VCPUS: usize = 4;

/// Magic value stored in [`BootInfo::magic`] (`"SKYUBOOT"` in big-endian byte order).
pub const BOOT_INFO_MAGIC: u64 = 0x534B_5955_424F_4F54;

/// Current [`BootInfo`] format version.
pub const BOOT_INFO_VERSION: u32 = 1;

/// Maximum byte length of [`BootInfo::init_cmdline`].
pub const INIT_CMDLINE_MAX: usize = 512;

/// Exact byte length of [`BootInfo::reserved1`] padding to fill one 4 KiB page.
pub const BOOT_INFO_RESERVED1_LEN: usize = (PAGE_SIZE as usize) - 664;

/// Minimum accepted IPv4 interface MTU (RFC 791 minimum reassembly buffer size).
pub const MIN_EXT_MTU: u16 = 576;

/// Combined IPv4 + TCP base header length subtracted from `ext_mtu` to bound `ext_mss`.
const IPV4_TCP_HEADER_LEN: u16 = 40;

/// Cache-line-aligned per-vCPU event and paravirtual time state shared with `cvm-hv`.
///
/// Each vCPU of an agent partition and each Partition 0 worker core has its own instance
/// (design §3.1, §4.2, §7.1).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuSharedState {
    /// Bitmask of pending events (`EV_TIMER | EV_VIRTIO_BLK | EV_VIRTIO_NET | EV_SNAP_DOORBELL`).
    pub pending_events: u32,
    /// Nonzero while the guest masks guest event delivery (does not mask the host quantum).
    pub evt_masked: u32,
    /// Nonzero while a Partition 0 worker is hot-polling (`cvm-hv` elides the doorbell IPI).
    pub poll_active: u32,
    /// In the state of vCPU 0 of an agent: the vCPU that gets the events of devices. The guest can
    /// change it at any time. Otherwise reserved; must be zero.
    pub device_event_vcpu: u32,
    /// Fixed-point multiplier converting `RDTSC` deltas to nanoseconds.
    pub tsc_mult: u32,
    /// Right-shift exponent paired with `tsc_mult` (must be `< 64`).
    pub tsc_shift: u32,
    /// Raw `RDTSC` baseline corresponding to `monotonic_epoch_ns`.
    pub tsc_epoch_raw: u64,
    /// Monotonic timestamp (nanoseconds) at `tsc_epoch_raw`.
    pub monotonic_epoch_ns: u64,
    /// Signed offset (nanoseconds) added to monotonic time to obtain wall-clock time.
    pub wall_offset_ns: i64,
    /// Seqlock counter incremented before and after `cvm-hv` updates the time parameters.
    pub seq: u32,
    /// Reserved padding; must be zero.
    pub reserved1: [u32; 3],
}

impl Default for VcpuSharedState {
    fn default() -> Self {
        Self::new()
    }
}

impl VcpuSharedState {
    /// Returns a zero-initialized [`VcpuSharedState`].
    pub const fn new() -> Self {
        Self {
            pending_events: 0,
            evt_masked: 0,
            poll_active: 0,
            device_event_vcpu: 0,
            tsc_mult: 0,
            tsc_shift: 0,
            tsc_epoch_raw: 0,
            monotonic_epoch_ns: 0,
            wall_offset_ns: 0,
            seq: 0,
            reserved1: [0; 3],
        }
    }

    /// Converts a raw `RDTSC` reading to monotonic nanoseconds using overflow-safe `u128` math.
    ///
    /// If `tsc < self.tsc_epoch_raw` (for example, slight cross-core TSC skew), the elapsed
    /// delta saturates to `0` and `self.monotonic_epoch_ns` is returned. Returns `None` if
    /// `self.tsc_shift >= 64` or the scaled result overflows `u64`.
    pub const fn monotonic_ns_from_tsc(&self, tsc: u64) -> Option<u64> {
        if self.tsc_shift >= 64 {
            return None;
        }
        let delta = tsc.saturating_sub(self.tsc_epoch_raw) as u128;
        let scaled = (delta * (self.tsc_mult as u128)) >> self.tsc_shift;
        if scaled > (u64::MAX as u128) {
            return None;
        }
        self.monotonic_epoch_ns.checked_add(scaled as u64)
    }
}

/// Validation failure returned by [`BootInfo::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootInfoError {
    /// `magic` does not equal [`BOOT_INFO_MAGIC`].
    BadMagic,
    /// `version` does not equal [`BOOT_INFO_VERSION`].
    BadVersion,
    /// A reserved or padding field contains nonzero bytes.
    NonZeroReserved,
    /// There are more than [`MAX_AGENT_VCPUS`] vCPUs.
    TooManyVcpus,
    /// `ipv4_prefix_len` exceeds `32`.
    InvalidPrefixLen,
    /// `ext_mtu` is below [`MIN_EXT_MTU`].
    InvalidMtu,
    /// `ext_mss` is `0` or exceeds `ext_mtu - 40`.
    InvalidMss,
    /// `tsc_mult` is `0`.
    InvalidTscMult,
    /// `tsc_shift` is `>= 64`.
    InvalidTscShift,
    /// `init_cmdline_len` exceeds [`INIT_CMDLINE_MAX`], or trailing bytes are nonzero.
    InvalidCmdline,
    /// `ram_len` is zero, not 4 KiB page-aligned, or exceeds [`USER_VA_LIMIT`].
    InvalidRamLen,
    /// A memory segment is empty, misaligned (including `dma_arena_base` not 2 MiB-aligned),
    /// overflows, or extends past `ram_len`.
    InvalidSegmentBounds,
    /// `dma_arena_len` does not equal [`STATIC_DMA_ARENA_SIZE`].
    InvalidDmaArenaSize,
    /// Two of the three static GPA segments overlap.
    OverlappingSegments,
    /// `vcpu_shared_state_gpa` is misaligned, overflows, extends past `ram_len`, or overlaps
    /// `user_untyped` / `dma_arena`.
    InvalidSharedStateGpa,
}

/// Page-aligned 4 KiB boot-info page mapped for each guest agent at partition creation.
///
/// Specifies static GPA segment boundaries, L3 IPv4 configuration, MTU/MSS, block device
/// capacity, snapshot hold reserve, TSC calibration, and the NUL-separated `init` argv.
#[repr(C, align(4096))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootInfo {
    /// Format magic ([`BOOT_INFO_MAGIC`]).
    pub magic: u64,
    /// Format version ([`BOOT_INFO_VERSION`]).
    pub version: u32,
    /// Static partition identifier assigned by `cvm-hv`.
    pub partition_id: u32,
    /// Total guest physical RAM length in bytes (page-aligned).
    pub ram_len: u64,
    /// Base GPA of `[KERNEL_TYPED_MEM]`.
    pub kernel_typed_base: u64,
    /// Length in bytes of `[KERNEL_TYPED_MEM]`.
    pub kernel_typed_len: u64,
    /// Base GPA of `[STATIC_DMA_ARENA]`.
    pub dma_arena_base: u64,
    /// Length in bytes of `[STATIC_DMA_ARENA]` (must equal [`STATIC_DMA_ARENA_SIZE`]).
    pub dma_arena_len: u64,
    /// Base GPA of `[USER_AND_CACHE_UNTYPED]`.
    pub user_untyped_base: u64,
    /// Length in bytes of `[USER_AND_CACHE_UNTYPED]`.
    pub user_untyped_len: u64,
    /// GPA of an array with the 64-byte [`VcpuSharedState`] of each vCPU (must not overlap user or
    /// DMA regions).
    pub vcpu_shared_state_gpa: u64,
    /// Guest point-to-point IPv4 address (e.g., `[10, 0, 2, 2]`).
    pub ipv4_addr: [u8; 4],
    /// IPv4 subnet prefix length (`0..=32`, e.g., `30`).
    pub ipv4_prefix_len: u8,
    /// Reserved padding; must be zero.
    pub ipv4_pad: [u8; 3],
    /// Point-to-point IPv4 gateway address (e.g., `[10, 0, 2, 1]`).
    pub ipv4_gateway: [u8; 4],
    /// External path MTU in bytes (e.g., `1500`; must be `>= MIN_EXT_MTU`).
    pub ext_mtu: u16,
    /// External TCP MSS in bytes (`1..=ext_mtu - 40`, e.g., `1460`).
    pub ext_mss: u16,
    /// `virtio-blk` capacity in 512-byte sectors.
    pub blk_capacity_sectors: u64,
    /// Maximum blocks retained solely by snapshot send holds (design §6.3).
    pub hold_reserve_blocks: u64,
    /// Fixed-point multiplier converting `RDTSC` deltas to nanoseconds.
    pub tsc_mult: u32,
    /// Right-shift exponent paired with `tsc_mult` (must be `< 64`).
    pub tsc_shift: u32,
    /// Nominal TSC frequency in kHz.
    pub tsc_khz: u64,
    /// Number of valid bytes in `init_cmdline` (`0..=INIT_CMDLINE_MAX`).
    pub init_cmdline_len: u32,
    /// Number of vCPUs besides vCPU 0, which [`HvCall::StartVcpu`](crate::HvCall::StartVcpu)
    /// starts.
    pub extra_vcpus: u32,
    /// NUL-separated `argv` bytes for the guest `init` process (trailing unused bytes zero).
    pub init_cmdline: [u8; INIT_CMDLINE_MAX],
    /// Snapshot lineage identifier for this partition's checkpoint stream (§6.3).
    pub lineage_id: [u8; 16],
    /// Reserved zero-filled tail padding out to 4096 bytes.
    pub reserved1: [u8; BOOT_INFO_RESERVED1_LEN],
}

impl Default for BootInfo {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl BootInfo {
    /// Returns a zero-initialized [`BootInfo`] page.
    pub const fn zeroed() -> Self {
        Self {
            magic: 0,
            version: 0,
            partition_id: 0,
            ram_len: 0,
            kernel_typed_base: 0,
            kernel_typed_len: 0,
            dma_arena_base: 0,
            dma_arena_len: 0,
            user_untyped_base: 0,
            user_untyped_len: 0,
            vcpu_shared_state_gpa: 0,
            ipv4_addr: [0; 4],
            ipv4_prefix_len: 0,
            ipv4_pad: [0; 3],
            ipv4_gateway: [0; 4],
            ext_mtu: 0,
            ext_mss: 0,
            blk_capacity_sectors: 0,
            hold_reserve_blocks: 0,
            tsc_mult: 0,
            tsc_shift: 0,
            tsc_khz: 0,
            init_cmdline_len: 0,
            extra_vcpus: 0,
            init_cmdline: [0; INIT_CMDLINE_MAX],
            lineage_id: [0; 16],
            reserved1: [0; BOOT_INFO_RESERVED1_LEN],
        }
    }

    /// Returns the number of vCPUs of this partition.
    pub const fn vcpu_count(&self) -> usize {
        1 + self.extra_vcpus as usize
    }

    /// Validates all header, reserved-field, network, TSC, command-line, and GPA layout
    /// invariants of this [`BootInfo`] page.
    pub fn validate(&self) -> Result<(), BootInfoError> {
        if self.magic != BOOT_INFO_MAGIC {
            return Err(BootInfoError::BadMagic);
        }
        if self.version != BOOT_INFO_VERSION {
            return Err(BootInfoError::BadVersion);
        }
        if self.ipv4_pad != [0; 3] {
            return Err(BootInfoError::NonZeroReserved);
        }
        if self.extra_vcpus as usize >= MAX_AGENT_VCPUS {
            return Err(BootInfoError::TooManyVcpus);
        }
        if self.reserved1.iter().any(|&b| b != 0) {
            return Err(BootInfoError::NonZeroReserved);
        }
        if self.ipv4_prefix_len > 32 {
            return Err(BootInfoError::InvalidPrefixLen);
        }
        if self.ext_mtu < MIN_EXT_MTU {
            return Err(BootInfoError::InvalidMtu);
        }
        if self.ext_mss == 0 || self.ext_mss > self.ext_mtu.saturating_sub(IPV4_TCP_HEADER_LEN) {
            return Err(BootInfoError::InvalidMss);
        }
        if self.tsc_mult == 0 {
            return Err(BootInfoError::InvalidTscMult);
        }
        if self.tsc_shift >= 64 {
            return Err(BootInfoError::InvalidTscShift);
        }

        let cmd_len = self.init_cmdline_len as usize;
        if cmd_len > INIT_CMDLINE_MAX {
            return Err(BootInfoError::InvalidCmdline);
        }
        if self.init_cmdline[cmd_len..].iter().any(|&b| b != 0) {
            return Err(BootInfoError::InvalidCmdline);
        }

        if self.ram_len == 0
            || (self.ram_len & (PAGE_SIZE - 1)) != 0
            || self.ram_len > USER_VA_LIMIT
        {
            return Err(BootInfoError::InvalidRamLen);
        }

        let kernel_end =
            validate_segment(self.kernel_typed_base, self.kernel_typed_len, self.ram_len)?;
        let dma_end = validate_segment(self.dma_arena_base, self.dma_arena_len, self.ram_len)?;
        let user_end =
            validate_segment(self.user_untyped_base, self.user_untyped_len, self.ram_len)?;

        if !self.dma_arena_base.is_multiple_of(LARGE_PAGE_SIZE) {
            return Err(BootInfoError::InvalidSegmentBounds);
        }
        if self.dma_arena_len != STATIC_DMA_ARENA_SIZE as u64 {
            return Err(BootInfoError::InvalidDmaArenaSize);
        }

        if ranges_overlap(
            self.kernel_typed_base,
            kernel_end,
            self.dma_arena_base,
            dma_end,
        ) || ranges_overlap(
            self.kernel_typed_base,
            kernel_end,
            self.user_untyped_base,
            user_end,
        ) || ranges_overlap(
            self.dma_arena_base,
            dma_end,
            self.user_untyped_base,
            user_end,
        ) {
            return Err(BootInfoError::OverlappingSegments);
        }

        let state_align = core::mem::align_of::<VcpuSharedState>() as u64;
        let state_size = core::mem::size_of::<VcpuSharedState>() as u64 * self.vcpu_count() as u64;
        if (self.vcpu_shared_state_gpa & (state_align - 1)) != 0 {
            return Err(BootInfoError::InvalidSharedStateGpa);
        }
        let state_end = self
            .vcpu_shared_state_gpa
            .checked_add(state_size)
            .ok_or(BootInfoError::InvalidSharedStateGpa)?;
        if state_end > self.ram_len {
            return Err(BootInfoError::InvalidSharedStateGpa);
        }
        if ranges_overlap(
            self.vcpu_shared_state_gpa,
            state_end,
            self.user_untyped_base,
            user_end,
        ) || ranges_overlap(
            self.vcpu_shared_state_gpa,
            state_end,
            self.dma_arena_base,
            dma_end,
        ) {
            return Err(BootInfoError::InvalidSharedStateGpa);
        }

        Ok(())
    }

    /// Returns an iterator over the NUL-separated argument slices in `init_cmdline`.
    ///
    /// Caps inspection at [`INIT_CMDLINE_MAX`] so calling on an unvalidated page never panics.
    /// A single trailing NUL terminator is stripped, while empty arguments before or between
    /// NUL separators (e.g. `b"a\0\0"` -> `[b"a", b""]`) are preserved uniformly.
    pub fn init_args(&self) -> InitArgs<'_> {
        let len = (self.init_cmdline_len as usize).min(INIT_CMDLINE_MAX);
        let mut slice = &self.init_cmdline[..len];
        if let Some(stripped) = slice.strip_suffix(&[0]) {
            slice = stripped;
        }
        let inner = if slice.is_empty() {
            None
        } else {
            Some(slice.split(is_nul as fn(&u8) -> bool))
        };
        InitArgs { inner }
    }
}

type NulPred = fn(&u8) -> bool;

fn is_nul(b: &u8) -> bool {
    *b == 0
}

/// Iterator yielding NUL-separated `argv` byte slices from [`BootInfo::init_cmdline`].
#[derive(Clone, Debug)]
pub struct InitArgs<'a> {
    inner: Option<core::slice::Split<'a, u8, NulPred>>,
}

impl<'a> Iterator for InitArgs<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.as_mut()?.next()
    }
}

fn validate_segment(base: u64, len: u64, ram_len: u64) -> Result<u64, BootInfoError> {
    if len == 0 || (base & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
        return Err(BootInfoError::InvalidSegmentBounds);
    }
    let end = base
        .checked_add(len)
        .ok_or(BootInfoError::InvalidSegmentBounds)?;
    if end > ram_len {
        return Err(BootInfoError::InvalidSegmentBounds);
    }
    Ok(end)
}

const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

const _: () = {
    assert!(core::mem::size_of::<VcpuSharedState>() == 64);
    assert!(core::mem::align_of::<VcpuSharedState>() == 64);
    assert!(core::mem::size_of::<BootInfo>() == PAGE_SIZE as usize);
    assert!(core::mem::align_of::<BootInfo>() == PAGE_SIZE as usize);
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    extern crate std;
    use std::vec::Vec;

    use super::*;

    fn valid_boot_info() -> BootInfo {
        let dma_len = STATIC_DMA_ARENA_SIZE as u64;
        let kernel_len = 16 * 1024 * 1024;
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
        let cmd = b"/bin/init\0--flag\0val\0";
        bi.init_cmdline_len = cmd.len() as u32;
        bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        bi.lineage_id = [0x11; 16];
        bi
    }

    #[test]
    fn event_bits_are_distinct_and_match_spec() {
        assert_eq!(EV_TIMER, 1 << 0);
        assert_eq!(EV_VIRTIO_BLK, 1 << 1);
        assert_eq!(EV_VIRTIO_NET, 1 << 2);
        assert_eq!(EV_SNAP_DOORBELL, 1 << 3);
        assert_eq!(EV_VCPU, 1 << 4);
        assert_eq!(EV_ALL_VALID, 0x1F);
        assert_eq!(EV_TIMER & EV_VIRTIO_BLK, 0);
        assert_eq!(EV_VIRTIO_NET & EV_SNAP_DOORBELL, 0);
    }

    #[test]
    fn layout_vcpu_shared_state() {
        assert_eq!(size_of::<VcpuSharedState>(), 64);
        assert_eq!(align_of::<VcpuSharedState>(), 64);
        assert_eq!(offset_of!(VcpuSharedState, pending_events), 0);
        assert_eq!(offset_of!(VcpuSharedState, evt_masked), 4);
        assert_eq!(offset_of!(VcpuSharedState, poll_active), 8);
        assert_eq!(offset_of!(VcpuSharedState, device_event_vcpu), 12);
        assert_eq!(offset_of!(VcpuSharedState, tsc_mult), 16);
        assert_eq!(offset_of!(VcpuSharedState, tsc_shift), 20);
        assert_eq!(offset_of!(VcpuSharedState, tsc_epoch_raw), 24);
        assert_eq!(offset_of!(VcpuSharedState, monotonic_epoch_ns), 32);
        assert_eq!(offset_of!(VcpuSharedState, wall_offset_ns), 40);
        assert_eq!(offset_of!(VcpuSharedState, seq), 48);
        assert_eq!(offset_of!(VcpuSharedState, reserved1), 52);
    }

    #[test]
    fn layout_boot_info() {
        assert_eq!(size_of::<BootInfo>(), 4096);
        assert_eq!(align_of::<BootInfo>(), 4096);
        assert_eq!(offset_of!(BootInfo, magic), 0);
        assert_eq!(offset_of!(BootInfo, version), 8);
        assert_eq!(offset_of!(BootInfo, partition_id), 12);
        assert_eq!(offset_of!(BootInfo, ram_len), 16);
        assert_eq!(offset_of!(BootInfo, kernel_typed_base), 24);
        assert_eq!(offset_of!(BootInfo, kernel_typed_len), 32);
        assert_eq!(offset_of!(BootInfo, dma_arena_base), 40);
        assert_eq!(offset_of!(BootInfo, dma_arena_len), 48);
        assert_eq!(offset_of!(BootInfo, user_untyped_base), 56);
        assert_eq!(offset_of!(BootInfo, user_untyped_len), 64);
        assert_eq!(offset_of!(BootInfo, vcpu_shared_state_gpa), 72);
        assert_eq!(offset_of!(BootInfo, ipv4_addr), 80);
        assert_eq!(offset_of!(BootInfo, ipv4_prefix_len), 84);
        assert_eq!(offset_of!(BootInfo, ipv4_pad), 85);
        assert_eq!(offset_of!(BootInfo, ipv4_gateway), 88);
        assert_eq!(offset_of!(BootInfo, ext_mtu), 92);
        assert_eq!(offset_of!(BootInfo, ext_mss), 94);
        assert_eq!(offset_of!(BootInfo, blk_capacity_sectors), 96);
        assert_eq!(offset_of!(BootInfo, hold_reserve_blocks), 104);
        assert_eq!(offset_of!(BootInfo, tsc_mult), 112);
        assert_eq!(offset_of!(BootInfo, tsc_shift), 116);
        assert_eq!(offset_of!(BootInfo, tsc_khz), 120);
        assert_eq!(offset_of!(BootInfo, init_cmdline_len), 128);
        assert_eq!(offset_of!(BootInfo, extra_vcpus), 132);
        assert_eq!(offset_of!(BootInfo, init_cmdline), 136);
        assert_eq!(offset_of!(BootInfo, lineage_id), 648);
        assert_eq!(offset_of!(BootInfo, reserved1), 664);
        assert_eq!(BOOT_INFO_RESERVED1_LEN, 3432);
    }

    #[test]
    fn monotonic_ns_from_tsc_math_and_guards() {
        let mut s = VcpuSharedState::new();
        s.tsc_epoch_raw = 1_000;
        s.monotonic_epoch_ns = 5_000;
        // 0.5 ns per cycle: mult = 1 << 31, shift = 32
        s.tsc_mult = 1u32 << 31;
        s.tsc_shift = 32;

        assert_eq!(s.monotonic_ns_from_tsc(1_000), Some(5_000));
        assert_eq!(s.monotonic_ns_from_tsc(1_200), Some(5_100));
        // Slight skew below epoch saturates to epoch baseline.
        assert_eq!(s.monotonic_ns_from_tsc(900), Some(5_000));

        // Large delta must not overflow intermediate u64 multiplication.
        assert_eq!(
            s.monotonic_ns_from_tsc(1_000 + (1u64 << 40)),
            Some(5_000 + (1u64 << 39))
        );

        // Shift >= 64 is rejected.
        s.tsc_shift = 64;
        assert_eq!(s.monotonic_ns_from_tsc(1_200), None);

        // Result overflowing u64 is rejected.
        s.tsc_shift = 0;
        s.tsc_mult = 2;
        assert_eq!(s.monotonic_ns_from_tsc(u64::MAX), None);
    }

    #[test]
    fn boot_info_validate_accepts_valid_and_rejects_invalid() {
        let base = valid_boot_info();
        assert_eq!(base.validate(), Ok(()));

        // Last valid 64-byte slot inside kernel_typed is accepted.
        let mut end_state = base;
        end_state.vcpu_shared_state_gpa = base.kernel_typed_base + base.kernel_typed_len - 64;
        assert_eq!(end_state.validate(), Ok(()));

        let mut bi = base;
        bi.magic = 0;
        assert_eq!(bi.validate(), Err(BootInfoError::BadMagic));

        let mut bi = base;
        bi.version = 2;
        assert_eq!(bi.validate(), Err(BootInfoError::BadVersion));

        let mut bi = base;
        bi.ipv4_pad[1] = 1;
        assert_eq!(bi.validate(), Err(BootInfoError::NonZeroReserved));

        let mut bi = base;
        bi.extra_vcpus = MAX_AGENT_VCPUS as u32 - 1;
        assert_eq!(bi.validate(), Ok(()));
        assert_eq!(bi.vcpu_count(), MAX_AGENT_VCPUS);
        bi.vcpu_shared_state_gpa = bi.kernel_typed_len - 64;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.extra_vcpus = MAX_AGENT_VCPUS as u32;
        assert_eq!(bi.validate(), Err(BootInfoError::TooManyVcpus));

        let mut bi = base;
        bi.reserved1[BOOT_INFO_RESERVED1_LEN - 1] = 0xAA;
        assert_eq!(bi.validate(), Err(BootInfoError::NonZeroReserved));

        let mut bi = base;
        bi.ipv4_prefix_len = 33;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidPrefixLen));

        let mut bi = base;
        bi.ext_mtu = 575;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidMtu));

        let mut bi = base;
        bi.ext_mss = 0;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidMss));

        let mut bi = base;
        bi.ext_mss = 1461;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidMss));

        let mut bi = base;
        bi.tsc_mult = 0;
        bi.tsc_shift = 1;
        bi.tsc_khz = 2_000_000;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidTscMult));

        let mut bi = base;
        bi.tsc_shift = 64;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidTscShift));

        let mut bi = base;
        bi.init_cmdline_len = (INIT_CMDLINE_MAX + 1) as u32;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidCmdline));

        let mut bi = base;
        bi.init_cmdline[bi.init_cmdline_len as usize] = b'x';
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidCmdline));

        let mut bi = base;
        bi.ram_len = 0;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidRamLen));

        let mut bi = base;
        bi.ram_len += 1;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidRamLen));

        let mut bi = base;
        bi.ram_len = USER_VA_LIMIT + PAGE_SIZE;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidRamLen));

        let mut bi = base;
        bi.kernel_typed_base = 1;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSegmentBounds));

        let mut bi = base;
        bi.user_untyped_len += 4096;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSegmentBounds));

        // 4 KiB-aligned but not 2 MiB-aligned dma_arena_base is rejected.
        let mut bi = base;
        bi.dma_arena_base = 16 * 1024 * 1024 + PAGE_SIZE;
        bi.user_untyped_base = bi.dma_arena_base + bi.dma_arena_len;
        bi.user_untyped_len = bi.ram_len - bi.user_untyped_base;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSegmentBounds));

        let mut bi = base;
        bi.dma_arena_len -= 4096;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidDmaArenaSize));

        let mut bi = base;
        bi.dma_arena_base = bi.kernel_typed_len - LARGE_PAGE_SIZE;
        assert_eq!(bi.validate(), Err(BootInfoError::OverlappingSegments));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = 0x1020;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = bi.user_untyped_base;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = bi.dma_arena_base;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = base.ram_len;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = 0xFFFF_FFFF_FFFF_FF00;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));

        let mut bi = base;
        bi.vcpu_shared_state_gpa = !63u64;
        assert_eq!(bi.validate(), Err(BootInfoError::InvalidSharedStateGpa));
    }

    #[test]
    fn boot_info_init_args_iteration() {
        let bi = valid_boot_info();
        let args: Vec<&[u8]> = bi.init_args().collect();
        assert_eq!(
            args,
            std::vec![&b"/bin/init"[..], &b"--flag"[..], &b"val"[..]]
        );

        let empty = BootInfo::zeroed();
        assert_eq!(empty.init_args().count(), 0);

        let mut single_nul = BootInfo::zeroed();
        single_nul.init_cmdline_len = 1;
        assert_eq!(single_nul.init_args().count(), 0);

        let mut one_arg = BootInfo::zeroed();
        let cmd = b"a\0";
        one_arg.init_cmdline_len = cmd.len() as u32;
        one_arg.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        let args: Vec<&[u8]> = one_arg.init_args().collect();
        assert_eq!(args, std::vec![&b"a"[..]]);

        let mut trailing_empty = BootInfo::zeroed();
        let cmd = b"a\0\0";
        trailing_empty.init_cmdline_len = cmd.len() as u32;
        trailing_empty.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        let args: Vec<&[u8]> = trailing_empty.init_args().collect();
        assert_eq!(args, std::vec![&b"a"[..], &b""[..]]);

        let mut no_trailing_nul = BootInfo::zeroed();
        let cmd = b"/app\0arg1";
        no_trailing_nul.init_cmdline_len = cmd.len() as u32;
        no_trailing_nul.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        let args: Vec<&[u8]> = no_trailing_nul.init_args().collect();
        assert_eq!(args, std::vec![&b"/app"[..], &b"arg1"[..]]);

        let mut mid_empty = BootInfo::zeroed();
        let cmd = b"a\0\0b\0";
        mid_empty.init_cmdline_len = cmd.len() as u32;
        mid_empty.init_cmdline[..cmd.len()].copy_from_slice(cmd);
        let args: Vec<&[u8]> = mid_empty.init_args().collect();
        assert_eq!(args, std::vec![&b"a"[..], &b""[..], &b"b"[..]]);
    }
}
