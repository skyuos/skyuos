//! Fixed `[STATIC_DMA_ARENA]` region map and ring header layouts.
//!
//! Settled in `WS05-hv-abi-shared-pages` (design §4.2, §5, §6.3).

use crate::hypercall::{MmuOp, MMU_WORK_BUDGET, PAGE_SIZE};

/// Total size of each agent partition's `[STATIC_DMA_ARENA]` (16 MiB).
pub const STATIC_DMA_ARENA_SIZE: usize = 16 * 1024 * 1024;

/// Maximum number of `MmuOp` entries staged in [`MMU_BATCH_STAGING`].
pub const MMU_BATCH_STAGING_CAPACITY: usize = MMU_WORK_BUDGET as usize;

/// Size of the fixed header at the start of each snapshot control SPSC ring.
pub const SNAP_CTRL_RING_HEADER_LEN: usize = 64;

/// Usable byte capacity of each unidirectional snapshot control SPSC ring.
pub const SNAP_CTRL_RING_DATA_LEN: usize = 0x0000_2000 - SNAP_CTRL_RING_HEADER_LEN;

/// Size of the fixed header at the start of [`CONSOLE_RING`].
pub const CONSOLE_RING_HEADER_LEN: usize = 64;

/// Usable byte capacity of the console output ring buffer.
pub const CONSOLE_RING_DATA_LEN: usize = 0x0001_0000 - CONSOLE_RING_HEADER_LEN;

/// Size of each `virtio-net` 64 KiB super-frame slot in the DMA arena.
pub const ARENA_NET_SLOT_SIZE: usize = 65_536;

/// Number of `virtio-net` RX slots in [`VIRTIO_NET_RX_DATA`] (6 MiB / 64 KiB).
pub const ARENA_NET_RX_SLOTS: usize = 96;

/// Number of `virtio-net` TX slots in [`VIRTIO_NET_TX_DATA`] (6 MiB / 64 KiB).
pub const ARENA_NET_TX_SLOTS: usize = 96;

/// A contiguous byte range within `[STATIC_DMA_ARENA]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaRegion {
    /// Byte offset from the start of `[STATIC_DMA_ARENA]`.
    pub offset: usize,
    /// Length of the region in bytes.
    pub len: usize,
}

impl ArenaRegion {
    /// Creates a new [`ArenaRegion`].
    pub const fn new(offset: usize, len: usize) -> Self {
        Self { offset, len }
    }

    /// Returns the exclusive end offset (`offset + len`).
    pub const fn end(&self) -> usize {
        self.offset + self.len
    }

    /// Returns `true` if `[offset, offset + len)` lies completely within this region
    /// without integer overflow.
    pub const fn contains_range(&self, offset: usize, len: usize) -> bool {
        match offset.checked_add(len) {
            Some(end) => offset >= self.offset && end <= self.end(),
            None => false,
        }
    }
}

/// 4 KiB staging page for up to 64 [`MmuOp`] entries (`64 * 24 = 1536` bytes).
pub const MMU_BATCH_STAGING: ArenaRegion = ArenaRegion::new(0x0000_0000, 0x0000_1000);

/// 16 KiB bidirectional snapshot control queue (`G2P` + `P2G` SPSC rings).
pub const SNAP_CTRL_QUEUE: ArenaRegion = ArenaRegion::new(0x0000_1000, 0x0000_4000);

/// 8 KiB guest-to-Partition-0 snapshot control ring (`SnapAck`, `SnapRevoke`).
pub const SNAP_CTRL_G2P_RING: ArenaRegion = ArenaRegion::new(0x0000_1000, 0x0000_2000);

/// 8 KiB Partition-0-to-guest snapshot control ring (`SnapRelease`).
pub const SNAP_CTRL_P2G_RING: ArenaRegion = ArenaRegion::new(0x0000_3000, 0x0000_2000);

/// 64 KiB console output ring (`ConsoleRingHeader` + `CONSOLE_RING_DATA_LEN` bytes).
pub const CONSOLE_RING: ArenaRegion = ArenaRegion::new(0x0000_5000, 0x0001_0000);

/// 44 KiB virtio configuration page and 256-slot split ring metadata area.
pub const VIRTIO_QUEUE_META: ArenaRegion = ArenaRegion::new(0x0001_5000, 0x0000_B000);

/// 4 KiB virtio device configuration page within [`VIRTIO_QUEUE_META`].
pub const VIRTIO_CONFIG_PAGE: ArenaRegion = ArenaRegion::new(0x0001_5000, 0x0000_1000);

/// 12 KiB `virtio-blk` 256-slot split ring metadata within [`VIRTIO_QUEUE_META`].
pub const VIRTIO_BLK_RING: ArenaRegion = ArenaRegion::new(0x0001_6000, 0x0000_3000);

/// 12 KiB `virtio-net` RX 256-slot split ring metadata within [`VIRTIO_QUEUE_META`].
pub const VIRTIO_NET_RX_RING: ArenaRegion = ArenaRegion::new(0x0001_9000, 0x0000_3000);

/// 12 KiB `virtio-net` TX 256-slot split ring metadata within [`VIRTIO_QUEUE_META`].
pub const VIRTIO_NET_TX_RING: ArenaRegion = ArenaRegion::new(0x0001_C000, 0x0000_3000);

/// 4 KiB reserved trailing page within [`VIRTIO_QUEUE_META`].
pub const VIRTIO_QUEUE_META_RESERVED: ArenaRegion = ArenaRegion::new(0x0001_F000, 0x0000_1000);

/// 3,968 KiB `virtio-blk` DMA data buffer area.
pub const VIRTIO_BLK_DATA: ArenaRegion = ArenaRegion::new(0x0002_0000, 0x003E_0000);

/// 6 MiB `virtio-net` RX buffer pool (`96 * 64 KiB` slots).
pub const VIRTIO_NET_RX_DATA: ArenaRegion = ArenaRegion::new(0x0040_0000, 0x0060_0000);

/// 6 MiB `virtio-net` TX buffer pool (`96 * 64 KiB` slots).
pub const VIRTIO_NET_TX_DATA: ArenaRegion = ArenaRegion::new(0x00A0_0000, 0x0060_0000);

/// Top-level non-overlapping regions tiling `[0, STATIC_DMA_ARENA_SIZE)`.
pub const ALL_ARENA_REGIONS: &[ArenaRegion] = &[
    MMU_BATCH_STAGING,
    SNAP_CTRL_QUEUE,
    CONSOLE_RING,
    VIRTIO_QUEUE_META,
    VIRTIO_BLK_DATA,
    VIRTIO_NET_RX_DATA,
    VIRTIO_NET_TX_DATA,
];

/// Fixed 64-byte header at the start of [`SNAP_CTRL_G2P_RING`] and [`SNAP_CTRL_P2G_RING`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapCtrlRingHeader {
    /// Producer byte cursor (wrapping `u32`).
    pub head: u32,
    /// Consumer byte cursor (wrapping `u32`).
    pub tail: u32,
    /// Reserved for future use; must be zero.
    pub reserved: [u32; 14],
}

/// Fixed 64-byte header at the start of [`CONSOLE_RING`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleRingHeader {
    /// Producer byte cursor (wrapping `u32`).
    pub head: u32,
    /// Consumer byte cursor (wrapping `u32`).
    pub tail: u32,
    /// Set to `1` once `init`'s exit status has been published in `exit_status`.
    pub exit_status_valid: u32,
    /// `init` process exit status (meaningful only when `exit_status_valid == 1`).
    pub exit_status: i32,
    /// Reserved for future use; must be zero.
    pub reserved: [u32; 12],
}

const _: () = {
    assert!(core::mem::size_of::<SnapCtrlRingHeader>() == SNAP_CTRL_RING_HEADER_LEN);
    assert!(core::mem::size_of::<ConsoleRingHeader>() == CONSOLE_RING_HEADER_LEN);
    assert!(MMU_BATCH_STAGING_CAPACITY * core::mem::size_of::<MmuOp>() <= MMU_BATCH_STAGING.len);
    assert!(ARENA_NET_RX_SLOTS * ARENA_NET_SLOT_SIZE == VIRTIO_NET_RX_DATA.len);
    assert!(ARENA_NET_TX_SLOTS * ARENA_NET_SLOT_SIZE == VIRTIO_NET_TX_DATA.len);
    assert!(SNAP_CTRL_G2P_RING.len + SNAP_CTRL_P2G_RING.len == SNAP_CTRL_QUEUE.len);
    assert!(
        VIRTIO_CONFIG_PAGE.len
            + VIRTIO_BLK_RING.len
            + VIRTIO_NET_RX_RING.len
            + VIRTIO_NET_TX_RING.len
            + VIRTIO_QUEUE_META_RESERVED.len
            == VIRTIO_QUEUE_META.len
    );
    assert!(STATIC_DMA_ARENA_SIZE.is_multiple_of(PAGE_SIZE as usize));
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn arena_regions_tile_exactly_and_are_page_aligned() {
        let page = PAGE_SIZE as usize;
        let mut cursor = 0usize;
        for region in ALL_ARENA_REGIONS {
            assert_eq!(region.offset % page, 0, "region offset not page-aligned");
            assert_eq!(region.len % page, 0, "region len not page-aligned");
            assert!(region.len > 0, "region must be non-empty");
            assert_eq!(region.offset, cursor, "gap or overlap in arena map");
            cursor = region.end();
        }
        assert_eq!(cursor, STATIC_DMA_ARENA_SIZE);
        assert_eq!(STATIC_DMA_ARENA_SIZE, 16 * 1024 * 1024);
    }

    #[test]
    fn snap_ctrl_subregions_tile_exactly() {
        assert_eq!(SNAP_CTRL_G2P_RING.offset, SNAP_CTRL_QUEUE.offset);
        assert_eq!(SNAP_CTRL_P2G_RING.offset, SNAP_CTRL_G2P_RING.end());
        assert_eq!(SNAP_CTRL_P2G_RING.end(), SNAP_CTRL_QUEUE.end());
        assert_eq!(SNAP_CTRL_RING_DATA_LEN, 8192 - 64);
    }

    #[test]
    fn virtio_meta_subregions_tile_exactly() {
        let subs = [
            VIRTIO_CONFIG_PAGE,
            VIRTIO_BLK_RING,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_TX_RING,
            VIRTIO_QUEUE_META_RESERVED,
        ];
        let mut cursor = VIRTIO_QUEUE_META.offset;
        for sub in subs {
            assert_eq!(sub.offset % (PAGE_SIZE as usize), 0);
            assert_eq!(sub.len % (PAGE_SIZE as usize), 0);
            assert_eq!(sub.offset, cursor);
            cursor = sub.end();
        }
        assert_eq!(cursor, VIRTIO_QUEUE_META.end());
    }

    #[test]
    fn region_contains_range_checks_bounds_and_overflow() {
        assert!(CONSOLE_RING.contains_range(CONSOLE_RING.offset, 64));
        assert!(CONSOLE_RING.contains_range(CONSOLE_RING.offset, CONSOLE_RING.len));
        assert!(!CONSOLE_RING.contains_range(CONSOLE_RING.offset - 1, 1));
        assert!(!CONSOLE_RING.contains_range(CONSOLE_RING.offset, CONSOLE_RING.len + 1));
        assert!(!CONSOLE_RING.contains_range(CONSOLE_RING.end(), 1));
        assert!(!CONSOLE_RING.contains_range(usize::MAX, 1));
    }

    #[test]
    fn layout_ring_headers() {
        assert_eq!(size_of::<SnapCtrlRingHeader>(), 64);
        assert_eq!(align_of::<SnapCtrlRingHeader>(), 4);
        assert_eq!(offset_of!(SnapCtrlRingHeader, head), 0);
        assert_eq!(offset_of!(SnapCtrlRingHeader, tail), 4);
        assert_eq!(offset_of!(SnapCtrlRingHeader, reserved), 8);

        assert_eq!(size_of::<ConsoleRingHeader>(), 64);
        assert_eq!(align_of::<ConsoleRingHeader>(), 4);
        assert_eq!(offset_of!(ConsoleRingHeader, head), 0);
        assert_eq!(offset_of!(ConsoleRingHeader, tail), 4);
        assert_eq!(offset_of!(ConsoleRingHeader, exit_status_valid), 8);
        assert_eq!(offset_of!(ConsoleRingHeader, exit_status), 12);
        assert_eq!(offset_of!(ConsoleRingHeader, reserved), 16);
        assert_eq!(CONSOLE_RING_DATA_LEN, 65_536 - 64);
    }

    #[test]
    fn net_slots_and_mmu_staging_match_spec() {
        assert_eq!(MMU_BATCH_STAGING_CAPACITY, 64);
        assert_eq!(MMU_BATCH_STAGING_CAPACITY * size_of::<MmuOp>(), 1536);
        const {
            assert!(1536 <= MMU_BATCH_STAGING.len);
        }
        assert_eq!(ARENA_NET_SLOT_SIZE, 65_536);
        assert_eq!(ARENA_NET_RX_SLOTS, 96);
        assert_eq!(ARENA_NET_TX_SLOTS, 96);
        assert_eq!(VIRTIO_BLK_DATA.len, 3968 * 1024);
    }
}
