//! Fixed `[STATIC_DMA_ARENA]` region map and ring header layouts.
//!
//! Settled in `WS05-hv-abi-shared-pages` (design §4.2, §5, §6.3).

use crate::hypercall::{MmuOp, MMU_WORK_BUDGET, PAGE_SIZE};
use crate::snap_ctrl::{SNAP_ACK_LEN, SNAP_RELEASE_LEN, SNAP_REVOKE_LEN};

/// Total size of each agent partition's `[STATIC_DMA_ARENA]` (16 MiB).
pub const STATIC_DMA_ARENA_SIZE: usize = 16 * 1024 * 1024;

/// Maximum number of `MmuOp` entries staged in [`MMU_BATCH_STAGING`].
pub const MMU_BATCH_STAGING_CAPACITY: usize = MMU_WORK_BUDGET as usize;

/// Size of the fixed header at the start of each snapshot control SPSC ring.
pub const SNAP_CTRL_RING_HEADER_LEN: usize = 64;

/// Offset of the power-of-two data region within [`SNAP_CTRL_G2P_RING`].
pub const SNAP_CTRL_G2P_DATA_OFFSET: usize = 0x0000_1000;

/// Byte length of the data region within [`SNAP_CTRL_G2P_RING`] (4 KiB, power of two).
pub const SNAP_CTRL_G2P_DATA_LEN: usize = 0x0000_1000;

/// Fixed slot size within [`SNAP_CTRL_G2P_DATA`] (128 bytes; holds `SnapAck` or zero-padded `SnapRevoke`).
pub const SNAP_CTRL_G2P_SLOT_SIZE: usize = 128;

/// Number of fixed slots in [`SNAP_CTRL_G2P_DATA`] (`4096 / 128 = 32`, power of two).
pub const SNAP_CTRL_G2P_SLOTS: usize = SNAP_CTRL_G2P_DATA_LEN / SNAP_CTRL_G2P_SLOT_SIZE;

/// Offset of the power-of-two data region within [`SNAP_CTRL_P2G_RING`].
pub const SNAP_CTRL_P2G_DATA_OFFSET: usize = 0x0000_1000;

/// Byte length of the data region within [`SNAP_CTRL_P2G_RING`] (4 KiB, power of two).
pub const SNAP_CTRL_P2G_DATA_LEN: usize = 0x0000_1000;

/// Fixed slot size within [`SNAP_CTRL_P2G_DATA`] (32 bytes; holds `SnapRelease`).
pub const SNAP_CTRL_P2G_SLOT_SIZE: usize = 32;

/// Number of fixed slots in [`SNAP_CTRL_P2G_DATA`] (`4096 / 32 = 128`, power of two).
pub const SNAP_CTRL_P2G_SLOTS: usize = SNAP_CTRL_P2G_DATA_LEN / SNAP_CTRL_P2G_SLOT_SIZE;

/// Size of the fixed header at the start of [`CONSOLE_RING`].
pub const CONSOLE_RING_HEADER_LEN: usize = 64;

/// Offset of the power-of-two byte ring buffer within [`CONSOLE_RING`].
pub const CONSOLE_RING_DATA_OFFSET: usize = 0x0000_8000;

/// Usable byte capacity of the console output ring buffer (32 KiB, power of two).
pub const CONSOLE_RING_DATA_LEN: usize = 0x0000_8000;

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

/// 8 KiB guest-to-Partition-0 snapshot control ring (`SnapAck`, zero-padded `SnapRevoke`).
///
/// Layout relative to ring start:
/// - `+0x0000..0x0040`: [`SnapCtrlRingHeader`] (64 B; `head`/`tail` are wrapping `u32` slot indices)
/// - `+0x0040..0x1000`: reserved zeros
/// - `+0x1000..0x2000`: [`SNAP_CTRL_G2P_DATA`] (32 × 128 B fixed slots)
pub const SNAP_CTRL_G2P_RING: ArenaRegion = ArenaRegion::new(0x0000_1000, 0x0000_2000);

/// 4 KiB power-of-two slot array within [`SNAP_CTRL_G2P_RING`] (32 × 128 B slots).
pub const SNAP_CTRL_G2P_DATA: ArenaRegion = ArenaRegion::new(
    SNAP_CTRL_G2P_RING.offset + SNAP_CTRL_G2P_DATA_OFFSET,
    SNAP_CTRL_G2P_DATA_LEN,
);

/// 8 KiB Partition-0-to-guest snapshot control ring (`SnapRelease`).
///
/// Layout relative to ring start:
/// - `+0x0000..0x0040`: [`SnapCtrlRingHeader`] (64 B; `head`/`tail` are wrapping `u32` slot indices)
/// - `+0x0040..0x1000`: reserved zeros
/// - `+0x1000..0x2000`: [`SNAP_CTRL_P2G_DATA`] (128 × 32 B fixed slots)
pub const SNAP_CTRL_P2G_RING: ArenaRegion = ArenaRegion::new(0x0000_3000, 0x0000_2000);

/// 4 KiB power-of-two slot array within [`SNAP_CTRL_P2G_RING`] (128 × 32 B slots).
pub const SNAP_CTRL_P2G_DATA: ArenaRegion = ArenaRegion::new(
    SNAP_CTRL_P2G_RING.offset + SNAP_CTRL_P2G_DATA_OFFSET,
    SNAP_CTRL_P2G_DATA_LEN,
);

/// 64 KiB console output ring.
///
/// Layout relative to ring start:
/// - `+0x0000..0x0040`: [`ConsoleRingHeader`] (64 B; `head`/`tail` are wrapping `u32` byte offsets)
/// - `+0x0040..0x8000`: reserved zeros
/// - `+0x8000..0x10000`: [`CONSOLE_RING_DATA`] (32 KiB power-of-two byte ring)
pub const CONSOLE_RING: ArenaRegion = ArenaRegion::new(0x0000_5000, 0x0001_0000);

/// 32 KiB power-of-two byte buffer within [`CONSOLE_RING`].
pub const CONSOLE_RING_DATA: ArenaRegion = ArenaRegion::new(
    CONSOLE_RING.offset + CONSOLE_RING_DATA_OFFSET,
    CONSOLE_RING_DATA_LEN,
);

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

/// Pinned Virtio 1.2 split-ring depth (design §5).
pub const VRING_QUEUE_SIZE: usize = 256;

/// Bitmask for modular split-ring indexing (`idx & VRING_RING_MASK`).
pub const VRING_RING_MASK: u16 = 0xFF;

/// Size in bytes of one Virtio 1.2 descriptor entry (`struct virtq_desc`).
pub const VRING_DESC_SIZE: usize = 16;

/// Size in bytes of one Virtio 1.2 used-ring element (`struct virtq_used_elem`).
pub const VRING_USED_ELEM_SIZE: usize = 8;

/// Required alignment in bytes for each 12 KiB Virtio queue slot base offset.
pub const VRING_BASE_ALIGN: usize = 16;

/// Byte offset of the descriptor table within a 12 KiB `VIRTIO_QUEUE_META` slot.
pub const VRING_DESC_OFFSET: usize = 0x0000;

/// Byte size of the 256-entry descriptor table (`256 * 16 = 4096` bytes).
pub const VRING_DESC_TABLE_SIZE: usize = VRING_QUEUE_SIZE * VRING_DESC_SIZE;

/// Byte offset of the available ring within a 12 KiB `VIRTIO_QUEUE_META` slot.
///
/// Placed on its own 4 KiB page (`+0x1000`) to satisfy Virtio alignment and avoid
/// false sharing with the descriptor table and device-written used ring.
pub const VRING_AVAIL_OFFSET: usize = 0x1000;

/// Relative offset of `avail.flags` (`u16`) within the queue slot.
pub const VRING_AVAIL_FLAGS_OFFSET: usize = VRING_AVAIL_OFFSET;

/// Relative offset of `avail.idx` (`u16`) within the queue slot.
pub const VRING_AVAIL_IDX_OFFSET: usize = VRING_AVAIL_OFFSET + 2;

/// Relative offset of `avail.ring[0]` (`[u16; 256]`) within the queue slot.
pub const VRING_AVAIL_RING_OFFSET: usize = VRING_AVAIL_OFFSET + 4;

/// Relative offset of `avail.used_event` (`u16`) within the queue slot.
pub const VRING_AVAIL_USED_EVENT_OFFSET: usize = VRING_AVAIL_RING_OFFSET + 2 * VRING_QUEUE_SIZE;

/// Unpadded byte size of `struct virtq_avail` (`2 + 2 + 512 + 2 = 518` bytes).
pub const VRING_AVAIL_SIZE: usize = 6 + 2 * VRING_QUEUE_SIZE;

/// Byte offset of the used ring within a 12 KiB `VIRTIO_QUEUE_META` slot.
///
/// Placed on its own 4 KiB page (`+0x2000`) to satisfy Virtio 4-byte alignment
/// and isolate device writes from the guest-written available ring.
pub const VRING_USED_OFFSET: usize = 0x2000;

/// Relative offset of `used.flags` (`u16`) within the queue slot.
pub const VRING_USED_FLAGS_OFFSET: usize = VRING_USED_OFFSET;

/// Relative offset of `used.idx` (`u16`) within the queue slot.
pub const VRING_USED_IDX_OFFSET: usize = VRING_USED_OFFSET + 2;

/// Relative offset of `used.ring[0]` (`[virtq_used_elem; 256]`) within the queue slot.
pub const VRING_USED_RING_OFFSET: usize = VRING_USED_OFFSET + 4;

/// Relative offset of `used.avail_event` (`u16`) within the queue slot.
pub const VRING_USED_AVAIL_EVENT_OFFSET: usize =
    VRING_USED_RING_OFFSET + VRING_USED_ELEM_SIZE * VRING_QUEUE_SIZE;

/// Unpadded byte size of `struct virtq_used` (`2 + 2 + 2048 + 2 = 2054` bytes).
pub const VRING_USED_SIZE: usize = 6 + VRING_USED_ELEM_SIZE * VRING_QUEUE_SIZE;

/// Total byte size of each Virtio queue metadata slot (12 KiB = 3 × 4 KiB pages).
pub const VRING_QUEUE_META_SIZE: usize = 0x3000;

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
    /// Producer slot index (wrapping `u32`, masked with `SLOTS - 1`).
    pub head: u32,
    /// Consumer slot index (wrapping `u32`, masked with `SLOTS - 1`).
    pub tail: u32,
    /// Reserved for future use; must be zero.
    pub reserved: [u32; 14],
}

/// Fixed 64-byte header at the start of [`CONSOLE_RING`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleRingHeader {
    /// Producer byte cursor (wrapping `u32`, masked with `CONSOLE_RING_DATA_LEN - 1`).
    pub head: u32,
    /// Consumer byte cursor (wrapping `u32`, masked with `CONSOLE_RING_DATA_LEN - 1`).
    pub tail: u32,
    /// Set to `1` once `init`'s exit status has been published in `exit_status`.
    pub exit_status_valid: u32,
    /// `init` process exit status (meaningful only when `exit_status_valid == 1`).
    pub exit_status: i32,
    /// Reserved for future use; must be zero.
    pub reserved: [u32; 12],
}

/// Returns the DMA arena byte offset for the `G2P` slot indexed by wrapping cursor `idx`.
///
/// The returned offset is guaranteed contiguous and 128-byte aligned within [`SNAP_CTRL_G2P_DATA`].
pub const fn snap_ctrl_g2p_slot_offset(idx: u32) -> usize {
    SNAP_CTRL_G2P_DATA.offset
        + ((idx as usize) & (SNAP_CTRL_G2P_SLOTS - 1)) * SNAP_CTRL_G2P_SLOT_SIZE
}

/// Returns the DMA arena byte offset for the `P2G` slot indexed by wrapping cursor `idx`.
///
/// The returned offset is guaranteed contiguous and 32-byte aligned within [`SNAP_CTRL_P2G_DATA`].
pub const fn snap_ctrl_p2g_slot_offset(idx: u32) -> usize {
    SNAP_CTRL_P2G_DATA.offset
        + ((idx as usize) & (SNAP_CTRL_P2G_SLOTS - 1)) * SNAP_CTRL_P2G_SLOT_SIZE
}

const _: () = {
    assert!(core::mem::size_of::<SnapCtrlRingHeader>() == SNAP_CTRL_RING_HEADER_LEN);
    assert!(core::mem::size_of::<ConsoleRingHeader>() == CONSOLE_RING_HEADER_LEN);
    assert!(MMU_BATCH_STAGING_CAPACITY * core::mem::size_of::<MmuOp>() <= MMU_BATCH_STAGING.len);
    assert!(ARENA_NET_RX_SLOTS * ARENA_NET_SLOT_SIZE == VIRTIO_NET_RX_DATA.len);
    assert!(ARENA_NET_TX_SLOTS * ARENA_NET_SLOT_SIZE == VIRTIO_NET_TX_DATA.len);
    assert!(SNAP_CTRL_G2P_RING.len + SNAP_CTRL_P2G_RING.len == SNAP_CTRL_QUEUE.len);

    assert!(SNAP_CTRL_G2P_DATA_OFFSET >= SNAP_CTRL_RING_HEADER_LEN);
    assert!(SNAP_CTRL_G2P_DATA_OFFSET + SNAP_CTRL_G2P_DATA_LEN == SNAP_CTRL_G2P_RING.len);
    assert!(SNAP_CTRL_G2P_DATA_LEN.is_power_of_two());
    assert!(SNAP_CTRL_G2P_SLOTS.is_power_of_two());
    assert!(SNAP_CTRL_G2P_SLOTS * SNAP_CTRL_G2P_SLOT_SIZE == SNAP_CTRL_G2P_DATA_LEN);
    assert!(SNAP_CTRL_G2P_SLOT_SIZE >= SNAP_ACK_LEN);
    assert!(SNAP_CTRL_G2P_SLOT_SIZE >= SNAP_REVOKE_LEN);
    assert!(SNAP_CTRL_G2P_DATA
        .offset
        .is_multiple_of(SNAP_CTRL_G2P_SLOT_SIZE));

    assert!(SNAP_CTRL_P2G_DATA_OFFSET >= SNAP_CTRL_RING_HEADER_LEN);
    assert!(SNAP_CTRL_P2G_DATA_OFFSET + SNAP_CTRL_P2G_DATA_LEN == SNAP_CTRL_P2G_RING.len);
    assert!(SNAP_CTRL_P2G_DATA_LEN.is_power_of_two());
    assert!(SNAP_CTRL_P2G_SLOTS.is_power_of_two());
    assert!(SNAP_CTRL_P2G_SLOTS * SNAP_CTRL_P2G_SLOT_SIZE == SNAP_CTRL_P2G_DATA_LEN);
    assert!(SNAP_CTRL_P2G_SLOT_SIZE >= SNAP_RELEASE_LEN);
    assert!(SNAP_CTRL_P2G_DATA
        .offset
        .is_multiple_of(SNAP_CTRL_P2G_SLOT_SIZE));

    assert!(CONSOLE_RING_DATA_OFFSET >= CONSOLE_RING_HEADER_LEN);
    assert!(CONSOLE_RING_DATA_OFFSET + CONSOLE_RING_DATA_LEN == CONSOLE_RING.len);
    assert!(CONSOLE_RING_DATA_LEN.is_power_of_two());

    assert!(
        VIRTIO_CONFIG_PAGE.len
            + VIRTIO_BLK_RING.len
            + VIRTIO_NET_RX_RING.len
            + VIRTIO_NET_TX_RING.len
            + VIRTIO_QUEUE_META_RESERVED.len
            == VIRTIO_QUEUE_META.len
    );
    assert!(VRING_QUEUE_SIZE == 256);
    assert!(VRING_QUEUE_SIZE.is_power_of_two());
    assert!(VRING_RING_MASK as usize == VRING_QUEUE_SIZE - 1);
    assert!(VRING_DESC_OFFSET.is_multiple_of(VRING_BASE_ALIGN));
    assert!(VRING_AVAIL_OFFSET.is_multiple_of(2));
    assert!(VRING_AVAIL_IDX_OFFSET.is_multiple_of(2));
    assert!(VRING_AVAIL_RING_OFFSET.is_multiple_of(2));
    assert!(VRING_AVAIL_USED_EVENT_OFFSET.is_multiple_of(2));
    assert!(VRING_USED_OFFSET.is_multiple_of(4));
    assert!(VRING_USED_IDX_OFFSET.is_multiple_of(2));
    assert!(VRING_USED_RING_OFFSET.is_multiple_of(4));
    assert!(VRING_USED_AVAIL_EVENT_OFFSET.is_multiple_of(2));
    assert!(VRING_DESC_TABLE_SIZE == 4096);
    assert!(VRING_AVAIL_SIZE == 518);
    assert!(VRING_USED_SIZE == 2054);
    assert!(VRING_DESC_OFFSET + VRING_DESC_TABLE_SIZE <= VRING_AVAIL_OFFSET);
    assert!(VRING_AVAIL_OFFSET + VRING_AVAIL_SIZE <= VRING_USED_OFFSET);
    assert!(VRING_USED_OFFSET + VRING_USED_SIZE <= VRING_QUEUE_META_SIZE);
    assert!(VIRTIO_BLK_RING.len == VRING_QUEUE_META_SIZE);
    assert!(VIRTIO_NET_RX_RING.len == VRING_QUEUE_META_SIZE);
    assert!(VIRTIO_NET_TX_RING.len == VRING_QUEUE_META_SIZE);
    assert!(VIRTIO_QUEUE_META.contains_range(VIRTIO_BLK_RING.offset, VRING_QUEUE_META_SIZE));
    assert!(VIRTIO_QUEUE_META.contains_range(VIRTIO_NET_RX_RING.offset, VRING_QUEUE_META_SIZE));
    assert!(VIRTIO_QUEUE_META.contains_range(VIRTIO_NET_TX_RING.offset, VRING_QUEUE_META_SIZE));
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
    fn ring_data_capacities_are_powers_of_two_and_aligned() {
        assert_eq!(SNAP_CTRL_G2P_RING.offset, SNAP_CTRL_QUEUE.offset);
        assert_eq!(SNAP_CTRL_P2G_RING.offset, SNAP_CTRL_G2P_RING.end());
        assert_eq!(SNAP_CTRL_P2G_RING.end(), SNAP_CTRL_QUEUE.end());

        assert_eq!(SNAP_CTRL_G2P_DATA.offset, 0x0000_2000);
        assert_eq!(SNAP_CTRL_G2P_DATA.len, 4096);
        assert_eq!(SNAP_CTRL_G2P_SLOT_SIZE, 128);
        assert_eq!(SNAP_CTRL_G2P_SLOTS, 32);
        assert!(SNAP_CTRL_G2P_DATA_LEN.is_power_of_two());
        assert!(SNAP_CTRL_G2P_SLOTS.is_power_of_two());

        assert_eq!(SNAP_CTRL_P2G_DATA.offset, 0x0000_4000);
        assert_eq!(SNAP_CTRL_P2G_DATA.len, 4096);
        assert_eq!(SNAP_CTRL_P2G_SLOT_SIZE, 32);
        assert_eq!(SNAP_CTRL_P2G_SLOTS, 128);
        assert!(SNAP_CTRL_P2G_DATA_LEN.is_power_of_two());
        assert!(SNAP_CTRL_P2G_SLOTS.is_power_of_two());

        assert_eq!(CONSOLE_RING_DATA.offset, 0x0000_D000);
        assert_eq!(CONSOLE_RING_DATA_LEN, 32_768);
        assert!(CONSOLE_RING_DATA_LEN.is_power_of_two());
        assert_eq!(CONSOLE_RING_DATA.end(), CONSOLE_RING.end());

        // Wrapping cursor transitions seamlessly across u32::MAX -> 0.
        assert_eq!(
            snap_ctrl_g2p_slot_offset(u32::MAX),
            SNAP_CTRL_G2P_DATA.offset + 31 * SNAP_CTRL_G2P_SLOT_SIZE
        );
        assert_eq!(snap_ctrl_g2p_slot_offset(0), SNAP_CTRL_G2P_DATA.offset);
        assert!(
            SNAP_CTRL_G2P_DATA.contains_range(snap_ctrl_g2p_slot_offset(u32::MAX), SNAP_ACK_LEN)
        );
        assert_eq!(snap_ctrl_g2p_slot_offset(u32::MAX) % 128, 0);

        assert_eq!(
            snap_ctrl_p2g_slot_offset(u32::MAX),
            SNAP_CTRL_P2G_DATA.offset + 127 * SNAP_CTRL_P2G_SLOT_SIZE
        );
        assert_eq!(snap_ctrl_p2g_slot_offset(0), SNAP_CTRL_P2G_DATA.offset);
        assert!(SNAP_CTRL_P2G_DATA
            .contains_range(snap_ctrl_p2g_slot_offset(u32::MAX), SNAP_RELEASE_LEN));
        assert_eq!(snap_ctrl_p2g_slot_offset(u32::MAX) % 32, 0);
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
