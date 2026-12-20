//! 64 KiB Rx/Tx super-frame `virtio-net` driver over [`SplitRing`] and [`UntypedSliceOps`].
//!
//! Implements the pinned Virtio 1.2 `virtio-net` profile specified in
//! `docs/skyuos-design.md` §5 and §7.1:
//! - Hardcoded 256-slot split rings (`VIRTIO_NET_RX_RING`, `VIRTIO_NET_TX_RING`) with
//!   `EVENT_IDX` notification suppression and halt re-check safety (`VG02`).
//! - Fixed 64 KiB ([`NET_TOKEN_BUF_SIZE`]) Rx and Tx token buffers in
//!   `VIRTIO_NET_RX_DATA` and `VIRTIO_NET_TX_DATA` (`96` slots each by default), each
//!   carrying a 12-byte [`VirtioNetHdr`] followed directly by the L3 packet payload
//!   (no Ethernet header on Hop 1).
//! - Strict pinned feature negotiation requiring `VIRTIO_F_VERSION_1`,
//!   `VIRTIO_RING_F_EVENT_IDX`, and the four offload bits from §5:
//!   [`VIRTIO_NET_F_CSUM`], [`VIRTIO_NET_F_GUEST_CSUM`],
//!   [`VIRTIO_NET_F_HOST_TSO4`], and [`VIRTIO_NET_F_GUEST_TSO4`].
//! - Zero heap allocation and strict in-flight slot ownership: a token slot cannot be
//!   reused until `pop_used` completes it and (for Rx) the caller releases it.

use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    ArenaRegion, ARENA_NET_RX_SLOTS, ARENA_NET_SLOT_SIZE, ARENA_NET_TX_SLOTS, VIRTIO_NET_RX_DATA,
    VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
};

use crate::event_idx::HaltCheck;
use crate::split_ring::{
    Desc, SplitRing, VirtioError, QUEUE_META_SIZE, QUEUE_SIZE, VRING_DESC_F_WRITE,
};

pub use crate::split_ring::{
    negotiate_net_features, REQUIRED_COMMON_FEATURES, REQUIRED_NET_FEATURES, VIRTIO_F_VERSION_1,
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_HOST_TSO4,
    VIRTIO_RING_F_EVENT_IDX,
};

/// The four `virtio-net` offload feature bits pinned by `docs/skyuos-design.md` §5.
pub const REQUIRED_NET_OFFLOAD_FEATURES: u64 =
    VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;

/// Size in bytes of the Virtio 1.2 `struct virtio_net_hdr` (with `VIRTIO_F_VERSION_1`).
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Virtio 1.2 §5.1.6: packet needs partial checksum completion (`csum_start`/`csum_offset`).
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

/// Virtio 1.2 §5.1.6: device verified packet checksum (Rx only).
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;

/// Virtio 1.2 §5.1.6: header carries receive-side coalescing metadata (not negotiated).
pub const VIRTIO_NET_HDR_F_RSC_INFO: u8 = 4;

/// Virtio 1.2 §5.1.6: no generic segmentation offload.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;

/// Virtio 1.2 §5.1.6: TCPv4 segmentation offload.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;

/// Virtio 1.2 §5.1.6: UDP segmentation offload (not negotiated in pinned profile).
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;

/// Virtio 1.2 §5.1.6: TCPv6 segmentation offload (not negotiated in pinned profile).
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

/// Virtio 1.2 §5.1.6: UDP L4 segmentation offload (not negotiated in pinned profile).
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;

/// Virtio 1.2 §5.1.6: ECN bit OR'd into `gso_type` (not negotiated in pinned profile).
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// Fixed size of each `virtio-net` Rx and Tx DMA token buffer (64 KiB).
pub const NET_TOKEN_BUF_SIZE: usize = ARENA_NET_SLOT_SIZE;

/// Maximum L3 packet payload bytes carried after [`VirtioNetHdr`] in one 64 KiB token.
pub const NET_MAX_PAYLOAD_LEN: usize = NET_TOKEN_BUF_SIZE - VIRTIO_NET_HDR_LEN;

/// Default number of 64 KiB Rx token slots in `VIRTIO_NET_RX_DATA`.
pub const NET_RX_SLOTS: usize = ARENA_NET_RX_SLOTS;

/// Default number of 64 KiB Tx token slots in `VIRTIO_NET_TX_DATA`.
pub const NET_TX_SLOTS: usize = ARENA_NET_TX_SLOTS;

/// Minimum IPv4 (20 B) + TCP (20 B) header length for Hop-1 `GSO_TCPV4` frames (§7.1).
pub const MIN_IPV4_TCP_HDR_LEN: u16 = 40;

/// Mask of `virtio_net_hdr.flags` bits permitted by the pinned profile.
const ALLOWED_HDR_FLAGS: u8 = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;

/// Sentinel stored in `desc_to_slot` when a descriptor does not own a token slot.
const SLOT_NONE: u16 = u16::MAX;

const _: () = {
    assert!(VIRTIO_NET_HDR_LEN == 12);
    assert!(NET_TOKEN_BUF_SIZE == 65_536);
    assert!(NET_MAX_PAYLOAD_LEN == 65_524);
    assert!(REQUIRED_NET_FEATURES == (REQUIRED_COMMON_FEATURES | REQUIRED_NET_OFFLOAD_FEATURES));
    assert!(NET_RX_SLOTS <= QUEUE_SIZE);
    assert!(NET_TX_SLOTS <= QUEUE_SIZE);
    assert!(QUEUE_SIZE < SLOT_NONE as usize);
};

/// Errors returned by [`VirtioNetHdr`], [`NetTokenPool`], and [`VirtioNetDevice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetError {
    /// Underlying split-ring or feature-negotiation error.
    Virtio(VirtioError),
    /// Underlying DMA access error.
    Frame(FrameError),
    /// Data region is empty, unaligned/overflowing, or overlaps another queue region.
    InvalidDataRegion,
    /// Slot count is `0`, exceeds [`QUEUE_SIZE`], or exceeds the backing data region.
    InvalidSlotCount(usize),
    /// Slot index is outside `0..slot_count`.
    InvalidSlotIndex(u16),
    /// Operation rejected because the slot is currently owned by the device (`InFlight`).
    SlotInFlight(u16),
    /// Operation rejected because the slot is not in the expected ownership state.
    InvalidSlotState {
        /// Slot index involved in the rejected transition.
        slot: u16,
        /// State required by the operation.
        expected: SlotState,
        /// Actual state observed.
        actual: SlotState,
    },
    /// No free token slots remain in the pool.
    NoFreeTokens,
    /// Encoded header buffer is shorter than [`VIRTIO_NET_HDR_LEN`] (12 bytes).
    HeaderTooShort {
        /// Observed slice length in bytes.
        observed: usize,
    },
    /// Frame or payload exceeds the maximum permitted length.
    FrameTooLarge {
        /// Requested or received length in bytes.
        len: usize,
        /// Maximum allowed length in bytes.
        max: usize,
    },
    /// `virtio_net_hdr.flags` contains invalid, unsupported, or conflicting bits.
    InvalidHeaderFlags(u8),
    /// `virtio_net_hdr.gso_type` is not supported in the pinned profile (`NONE` or `TCPV4`).
    UnsupportedGsoType(u8),
    /// `virtio_net_hdr.hdr_len` is invalid for `gso_type` or exceeds `payload_len`.
    InvalidHeaderLen {
        /// Header length from `virtio_net_hdr`.
        hdr_len: u16,
        /// Payload length in bytes (excluding the 12-byte `virtio_net_hdr`).
        payload_len: usize,
    },
    /// `virtio_net_hdr.gso_size` disagrees with `gso_type`.
    InvalidGsoSize {
        /// Segmentation type from `virtio_net_hdr`.
        gso_type: u8,
        /// Segmentation size from `virtio_net_hdr`.
        gso_size: u16,
    },
    /// `virtio_net_hdr.csum_start` or `csum_offset` is invalid or out of bounds.
    InvalidChecksumOffsets {
        /// Checksum start offset from `virtio_net_hdr`.
        csum_start: u16,
        /// Relative offset of the 16-bit checksum field from `csum_start`.
        csum_offset: u16,
        /// Upper exclusive byte bound that `csum_start + csum_offset + 2` must not exceed.
        limit: usize,
    },
    /// `virtio_net_hdr.num_buffers` is nonzero on Tx or exceeds `1` on Rx.
    InvalidNumBuffers(u16),
    /// Device reported `used.len` shorter than [`VIRTIO_NET_HDR_LEN`] or larger than [`NET_TOKEN_BUF_SIZE`].
    InvalidUsedLength {
        /// Raw `used.len` reported by the device.
        observed: u32,
        /// Maximum allowed byte count ([`NET_TOKEN_BUF_SIZE`]).
        max: usize,
    },
    /// Used descriptor ID is not mapped to an in-flight token slot.
    UnknownUsedDescriptor(u16),
    /// Token generation does not match the pool slot's current generation (stale or foreign token).
    StaleToken(u16),
}

impl From<VirtioError> for NetError {
    fn from(err: VirtioError) -> Self {
        Self::Virtio(err)
    }
}

impl From<FrameError> for NetError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Virtio(err) => write!(f, "virtio-net ring error: {err}"),
            Self::Frame(err) => write!(f, "virtio-net DMA frame error: {err}"),
            Self::InvalidDataRegion => {
                f.write_str("invalid or overlapping virtio-net DMA ring/data region")
            }
            Self::InvalidSlotCount(n) => write!(f, "invalid virtio-net token slot count: {n}"),
            Self::InvalidSlotIndex(idx) => write!(f, "virtio-net slot index out of range: {idx}"),
            Self::SlotInFlight(idx) => write!(f, "virtio-net slot is currently in flight: {idx}"),
            Self::InvalidSlotState {
                slot,
                expected,
                actual,
            } => write!(
                f,
                "virtio-net slot {slot} in state {actual:?}, expected {expected:?}"
            ),
            Self::NoFreeTokens => f.write_str("virtio-net token pool exhausted"),
            Self::HeaderTooShort { observed } => write!(
                f,
                "virtio_net_hdr buffer too short: observed={observed}, required={VIRTIO_NET_HDR_LEN}"
            ),
            Self::FrameTooLarge { len, max } => {
                write!(f, "virtio-net frame too large: len={len}, max={max}")
            }
            Self::InvalidHeaderFlags(flags) => {
                write!(f, "invalid virtio_net_hdr.flags: {flags:#x}")
            }
            Self::UnsupportedGsoType(gso) => {
                write!(f, "unsupported virtio_net_hdr.gso_type: {gso:#x}")
            }
            Self::InvalidHeaderLen {
                hdr_len,
                payload_len,
            } => write!(
                f,
                "invalid virtio_net_hdr.hdr_len: hdr_len={hdr_len}, payload_len={payload_len}"
            ),
            Self::InvalidGsoSize { gso_type, gso_size } => write!(
                f,
                "invalid virtio_net_hdr.gso_size: gso_type={gso_type:#x}, gso_size={gso_size}"
            ),
            Self::InvalidChecksumOffsets {
                csum_start,
                csum_offset,
                limit,
            } => write!(
                f,
                "invalid virtio_net_hdr checksum offsets: start={csum_start}, offset={csum_offset}, limit={limit}"
            ),
            Self::InvalidNumBuffers(n) => {
                write!(f, "invalid virtio_net_hdr.num_buffers: {n}")
            }
            Self::InvalidUsedLength { observed, max } => write!(
                f,
                "invalid virtio-net used.len: observed={observed}, min={VIRTIO_NET_HDR_LEN}, max={max}"
            ),
            Self::UnknownUsedDescriptor(id) => {
                write!(f, "virtio-net used descriptor has no in-flight token: {id}")
            }
            Self::StaleToken(slot) => {
                write!(f, "virtio-net token is stale or foreign for slot: {slot}")
            }
        }
    }
}

impl core::error::Error for NetError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Virtio(err) => Some(err),
            Self::Frame(err) => Some(err),
            _ => None,
        }
    }
}

/// Virtio 1.2 §5.1.6 `struct virtio_net_hdr` (12 bytes little-endian, `VIRTIO_F_VERSION_1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    /// Offload flags ([`VIRTIO_NET_HDR_F_NEEDS_CSUM`], [`VIRTIO_NET_HDR_F_DATA_VALID`]).
    pub flags: u8,
    /// Segmentation offload type ([`VIRTIO_NET_HDR_GSO_NONE`], [`VIRTIO_NET_HDR_GSO_TCPV4`]).
    pub gso_type: u8,
    /// Length of protocol headers (IPv4 + TCP on Hop 1) when GSO is enabled.
    pub hdr_len: u16,
    /// Maximum segment size (MSS) for segmentation offload.
    pub gso_size: u16,
    /// Byte offset from start of payload where partial checksumming begins.
    pub csum_start: u16,
    /// Byte offset from `csum_start` of the 16-bit checksum field.
    pub csum_offset: u16,
    /// Number of merged Rx buffers (must be `0` on Tx; `0` or `1` without `MRG_RXBUF`).
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    /// Creates a plain header with no checksum or segmentation offloads.
    pub const fn plain() -> Self {
        Self {
            flags: 0,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 0,
        }
    }

    /// Creates a Tx header requesting partial TCP checksum offload and IPv4 TSO segmentation.
    pub const fn tcpv4_gso(hdr_len: u16, gso_size: u16, csum_start: u16, csum_offset: u16) -> Self {
        Self {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len,
            gso_size,
            csum_start,
            csum_offset,
            num_buffers: 0,
        }
    }

    /// Encodes this header into its 12-byte little-endian wire representation.
    pub const fn encode(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let hdr_len = self.hdr_len.to_le_bytes();
        let gso_size = self.gso_size.to_le_bytes();
        let csum_start = self.csum_start.to_le_bytes();
        let csum_offset = self.csum_offset.to_le_bytes();
        let num_buffers = self.num_buffers.to_le_bytes();
        [
            self.flags,
            self.gso_type,
            hdr_len[0],
            hdr_len[1],
            gso_size[0],
            gso_size[1],
            csum_start[0],
            csum_start[1],
            csum_offset[0],
            csum_offset[1],
            num_buffers[0],
            num_buffers[1],
        ]
    }

    /// Encodes this header into the leading 12 bytes of `dst`.
    pub fn encode_into(self, dst: &mut [u8]) -> Result<(), NetError> {
        let observed = dst.len();
        let out = dst
            .get_mut(..VIRTIO_NET_HDR_LEN)
            .ok_or(NetError::HeaderTooShort { observed })?;
        out.copy_from_slice(&self.encode());
        Ok(())
    }

    /// Decodes a 12-byte little-endian wire header and validates `flags` and `gso_type`.
    pub const fn decode_array(raw: [u8; VIRTIO_NET_HDR_LEN]) -> Result<Self, NetError> {
        let flags = raw[0];
        let gso_type = raw[1];
        if let Err(err) = validate_flags_and_gso_type(flags, gso_type) {
            return Err(err);
        }
        Ok(Self {
            flags,
            gso_type,
            hdr_len: u16::from_le_bytes([raw[2], raw[3]]),
            gso_size: u16::from_le_bytes([raw[4], raw[5]]),
            csum_start: u16::from_le_bytes([raw[6], raw[7]]),
            csum_offset: u16::from_le_bytes([raw[8], raw[9]]),
            num_buffers: u16::from_le_bytes([raw[10], raw[11]]),
        })
    }

    /// Decodes a `virtio_net_hdr` from the leading 12 bytes of `src` and validates
    /// `flags` and `gso_type`.
    pub fn decode(src: &[u8]) -> Result<Self, NetError> {
        let bytes = src
            .get(..VIRTIO_NET_HDR_LEN)
            .ok_or(NetError::HeaderTooShort {
                observed: src.len(),
            })?;
        let mut raw = [0u8; VIRTIO_NET_HDR_LEN];
        raw.copy_from_slice(bytes);
        Self::decode_array(raw)
    }

    /// Validates this header for an outbound (driver → device) frame of `payload_len` bytes.
    ///
    /// Enforces:
    /// - `VIRTIO_NET_HDR_LEN + payload_len <= NET_TOKEN_BUF_SIZE`
    /// - Only `0` or [`VIRTIO_NET_HDR_F_NEEDS_CSUM`] in `flags` (`DATA_VALID` is Rx-only)
    /// - `gso_type` strictly in `{NONE, TCPV4}` (no `UDP`, `TCPV6`, `UDP_L4`, or `ECN`)
    /// - `num_buffers == 0`
    /// - For `GSO_TCPV4`: `NEEDS_CSUM` set, `40 <= hdr_len <= payload_len`, `gso_size > 0`
    /// - For `GSO_NONE`: `gso_size == 0`, `hdr_len <= payload_len`
    /// - If `NEEDS_CSUM`: `csum_start < limit` and `csum_start + csum_offset + 2 <= limit`
    ///   (where `limit = hdr_len` for `GSO_TCPV4`, else `payload_len`)
    /// - If `NEEDS_CSUM` is clear: `csum_start == 0` and `csum_offset == 0`
    pub fn validate_tx(self, payload_len: usize) -> Result<(), NetError> {
        check_payload_len(payload_len)?;
        validate_flags_and_gso_type(self.flags, self.gso_type)?;
        if (self.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0 {
            return Err(NetError::InvalidHeaderFlags(self.flags));
        }
        if self.num_buffers != 0 {
            return Err(NetError::InvalidNumBuffers(self.num_buffers));
        }
        validate_gso_and_csum(self, payload_len, true, true)
    }

    /// Validates this header for an inbound (device → driver) frame of `payload_len` bytes.
    ///
    /// Permits `flags` in `{0, NEEDS_CSUM, DATA_VALID}` (rejecting `NEEDS_CSUM | DATA_VALID`,
    /// `RSC_INFO`, and unknown bits), `gso_type` in `{NONE, TCPV4}`, and `num_buffers <= 1`
    /// (since `MRG_RXBUF` is not negotiated). Validates `hdr_len`, `gso_size`, and (when
    /// `NEEDS_CSUM` is set) overflow-safe checksum bounds against `payload_len`/`hdr_len`.
    pub fn validate_rx(self, payload_len: usize) -> Result<(), NetError> {
        check_payload_len(payload_len)?;
        validate_flags_and_gso_type(self.flags, self.gso_type)?;
        if self.num_buffers > 1 {
            return Err(NetError::InvalidNumBuffers(self.num_buffers));
        }
        validate_gso_and_csum(self, payload_len, false, false)
    }
}

const fn validate_flags_and_gso_type(flags: u8, gso_type: u8) -> Result<(), NetError> {
    if (flags & !ALLOWED_HDR_FLAGS) != 0 || (flags & ALLOWED_HDR_FLAGS) == ALLOWED_HDR_FLAGS {
        return Err(NetError::InvalidHeaderFlags(flags));
    }
    if gso_type != VIRTIO_NET_HDR_GSO_NONE && gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        return Err(NetError::UnsupportedGsoType(gso_type));
    }
    Ok(())
}

const fn check_payload_len(payload_len: usize) -> Result<(), NetError> {
    match VIRTIO_NET_HDR_LEN.checked_add(payload_len) {
        Some(total) if total <= NET_TOKEN_BUF_SIZE => Ok(()),
        Some(total) => Err(NetError::FrameTooLarge {
            len: total,
            max: NET_TOKEN_BUF_SIZE,
        }),
        None => Err(NetError::FrameTooLarge {
            len: usize::MAX,
            max: NET_TOKEN_BUF_SIZE,
        }),
    }
}

const fn validate_gso_and_csum(
    hdr: VirtioNetHdr,
    payload_len: usize,
    require_csum_for_gso: bool,
    require_zero_csum_without_flag: bool,
) -> Result<(), NetError> {
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    let limit = if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.gso_size != 0 {
            return Err(NetError::InvalidGsoSize {
                gso_type: hdr.gso_type,
                gso_size: hdr.gso_size,
            });
        }
        if (hdr.hdr_len as usize) > payload_len {
            return Err(NetError::InvalidHeaderLen {
                hdr_len: hdr.hdr_len,
                payload_len,
            });
        }
        payload_len
    } else {
        if require_csum_for_gso && !needs_csum {
            return Err(NetError::InvalidHeaderFlags(hdr.flags));
        }
        if hdr.hdr_len < MIN_IPV4_TCP_HDR_LEN || (hdr.hdr_len as usize) > payload_len {
            return Err(NetError::InvalidHeaderLen {
                hdr_len: hdr.hdr_len,
                payload_len,
            });
        }
        if hdr.gso_size == 0 {
            return Err(NetError::InvalidGsoSize {
                gso_type: hdr.gso_type,
                gso_size: hdr.gso_size,
            });
        }
        hdr.hdr_len as usize
    };

    if needs_csum {
        let start = hdr.csum_start as usize;
        let offset = hdr.csum_offset as usize;
        let valid = match start.checked_add(offset) {
            Some(v) => match v.checked_add(2) {
                Some(end) => start < limit && end <= limit,
                None => false,
            },
            None => false,
        };
        if !valid {
            return Err(NetError::InvalidChecksumOffsets {
                csum_start: hdr.csum_start,
                csum_offset: hdr.csum_offset,
                limit,
            });
        }
    } else if require_zero_csum_without_flag && (hdr.csum_start != 0 || hdr.csum_offset != 0) {
        return Err(NetError::InvalidChecksumOffsets {
            csum_start: hdr.csum_start,
            csum_offset: hdr.csum_offset,
            limit: 0,
        });
    }

    Ok(())
}

/// Ownership state of a single 64 KiB DMA token slot inside [`NetTokenPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotState {
    /// Available for allocation.
    Free,
    /// Owned locally by the guest driver (preparing Tx or reading completed Rx).
    Allocated,
    /// Published on the split ring and owned by the device until `pop_used` returns it.
    InFlight,
}

/// Fixed-capacity, zero-heap allocator and in-flight ownership tracker for 64 KiB
/// `virtio-net` DMA token buffers.
///
/// Each slot `s` in `0..slot_count` maps to byte range
/// `[data_base + s * 65_536, data_base + (s + 1) * 65_536)` inside the DMA arena.
/// Intentionally not `Clone` so two handles cannot alias the same DMA slots.
#[derive(Debug)]
pub struct NetTokenPool {
    data_base: usize,
    slot_count: usize,
    free_stack: [u16; QUEUE_SIZE],
    free_len: usize,
    states: [SlotState; QUEUE_SIZE],
    slot_gen: [u64; QUEUE_SIZE],
    desc_to_slot: [u16; QUEUE_SIZE],
    in_flight_count: usize,
}

impl NetTokenPool {
    /// Creates a new pool covering `slot_count` contiguous 64 KiB buffers inside
    /// `data_region`.
    pub fn new(data_region: ArenaRegion, slot_count: usize) -> Result<Self, NetError> {
        if slot_count == 0 || slot_count > QUEUE_SIZE {
            return Err(NetError::InvalidSlotCount(slot_count));
        }
        let needed_bytes = slot_count
            .checked_mul(NET_TOKEN_BUF_SIZE)
            .ok_or(NetError::InvalidDataRegion)?;
        if data_region.len < needed_bytes
            || data_region.offset.checked_add(needed_bytes).is_none()
            || data_region.offset.checked_add(data_region.len).is_none()
        {
            return Err(NetError::InvalidDataRegion);
        }

        let mut free_stack = [0u16; QUEUE_SIZE];
        let mut i = 0;
        while i < slot_count {
            // Push in reverse so slot 0 is allocated first (deterministic order).
            free_stack[i] = (slot_count - 1 - i) as u16;
            i += 1;
        }

        Ok(Self {
            data_base: data_region.offset,
            slot_count,
            free_stack,
            free_len: slot_count,
            states: [SlotState::Free; QUEUE_SIZE],
            slot_gen: [0u64; QUEUE_SIZE],
            desc_to_slot: [SLOT_NONE; QUEUE_SIZE],
            in_flight_count: 0,
        })
    }

    /// Creates a pool using the maximal number of 64 KiB slots fitting inside `data_region`.
    pub fn from_region(data_region: ArenaRegion) -> Result<Self, NetError> {
        let max_slots = data_region.len / NET_TOKEN_BUF_SIZE;
        let slot_count = max_slots.min(QUEUE_SIZE);
        Self::new(data_region, slot_count)
    }

    /// Resets all slot ownership metadata to `Free` and bumps per-slot generations so
    /// any previously issued [`RxToken`] is invalidated.
    ///
    /// Callers must ensure the associated split ring has been quiesced and reset first.
    pub fn reset(&mut self) {
        for i in 0..self.slot_count {
            self.free_stack[i] = (self.slot_count - 1 - i) as u16;
            self.slot_gen[i] = self.slot_gen[i].wrapping_add(1);
        }
        self.free_len = self.slot_count;
        self.states.fill(SlotState::Free);
        self.desc_to_slot.fill(SLOT_NONE);
        self.in_flight_count = 0;
    }

    /// Returns the base DMA offset of this pool.
    pub const fn data_base(&self) -> usize {
        self.data_base
    }

    /// Returns the total number of 64 KiB slots managed by this pool.
    pub const fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Returns the number of currently free slots.
    pub const fn free_count(&self) -> usize {
        self.free_len
    }

    /// Returns the number of slots currently owned by the device (`InFlight`).
    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    /// Returns the current [`SlotState`] of `slot`, or `None` if out of range.
    pub const fn slot_state(&self, slot: u16) -> Option<SlotState> {
        let i = slot as usize;
        if i < self.slot_count {
            Some(self.states[i])
        } else {
            None
        }
    }

    /// Returns the DMA arena byte offset for `slot`.
    pub const fn slot_offset(&self, slot: u16) -> Result<usize, NetError> {
        let i = slot as usize;
        if i >= self.slot_count {
            return Err(NetError::InvalidSlotIndex(slot));
        }
        Ok(self.data_base + i * NET_TOKEN_BUF_SIZE)
    }

    /// Allocates a free slot, transitioning it from [`SlotState::Free`] to
    /// [`SlotState::Allocated`].
    pub fn alloc(&mut self) -> Result<u16, NetError> {
        if self.free_len == 0 {
            return Err(NetError::NoFreeTokens);
        }
        let next_len = self.free_len - 1;
        let slot = self.free_stack[next_len];
        let i = slot as usize;
        debug_assert!(i < self.slot_count && self.states[i] == SlotState::Free);
        self.free_len = next_len;
        self.states[i] = SlotState::Allocated;
        Ok(slot)
    }

    /// Marks an [`SlotState::Allocated`] slot as [`SlotState::InFlight`], bound to `desc_id`.
    pub fn mark_in_flight(&mut self, slot: u16, desc_id: u16) -> Result<(), NetError> {
        let i = self.check_slot_index(slot)?;
        if (desc_id as usize) >= QUEUE_SIZE {
            return Err(NetError::Virtio(VirtioError::InvalidDescriptorIndex(
                desc_id,
            )));
        }
        match self.states[i] {
            SlotState::Allocated => {}
            SlotState::InFlight => return Err(NetError::SlotInFlight(slot)),
            other => {
                return Err(NetError::InvalidSlotState {
                    slot,
                    expected: SlotState::Allocated,
                    actual: other,
                });
            }
        }
        if self.desc_to_slot[desc_id as usize] != SLOT_NONE {
            return Err(NetError::SlotInFlight(self.desc_to_slot[desc_id as usize]));
        }
        self.states[i] = SlotState::InFlight;
        self.desc_to_slot[desc_id as usize] = slot;
        self.in_flight_count += 1;
        Ok(())
    }

    /// Completes the in-flight slot bound to `desc_id`, transitioning it to
    /// [`SlotState::Allocated`] so callers can inspect Rx payload bytes before releasing
    /// the slot back to [`SlotState::Free`].
    pub fn complete_desc(&mut self, desc_id: u16) -> Result<u16, NetError> {
        let d = desc_id as usize;
        if d >= QUEUE_SIZE {
            return Err(NetError::UnknownUsedDescriptor(desc_id));
        }
        let slot = self.desc_to_slot[d];
        if slot == SLOT_NONE || (slot as usize) >= self.slot_count {
            return Err(NetError::UnknownUsedDescriptor(desc_id));
        }
        let i = slot as usize;
        if self.states[i] != SlotState::InFlight {
            return Err(NetError::InvalidSlotState {
                slot,
                expected: SlotState::InFlight,
                actual: self.states[i],
            });
        }
        self.desc_to_slot[d] = SLOT_NONE;
        self.states[i] = SlotState::Allocated;
        self.slot_gen[i] = self.slot_gen[i].wrapping_add(1);
        self.in_flight_count -= 1;
        Ok(slot)
    }

    /// Returns the current generation counter for `slot`, or `None` if out of range.
    pub const fn slot_generation(&self, slot: u16) -> Option<u64> {
        let i = slot as usize;
        if i < self.slot_count {
            Some(self.slot_gen[i])
        } else {
            None
        }
    }

    /// Releases an [`SlotState::Allocated`] slot back to [`SlotState::Free`].
    ///
    /// Rejects in-flight slots with [`NetError::SlotInFlight`] so a DMA buffer cannot be
    /// overwritten while still owned by the device.
    pub fn release(&mut self, slot: u16) -> Result<(), NetError> {
        let i = self.check_slot_index(slot)?;
        match self.states[i] {
            SlotState::Allocated => {}
            SlotState::InFlight => return Err(NetError::SlotInFlight(slot)),
            other => {
                return Err(NetError::InvalidSlotState {
                    slot,
                    expected: SlotState::Allocated,
                    actual: other,
                });
            }
        }
        self.states[i] = SlotState::Free;
        self.free_stack[self.free_len] = slot;
        self.free_len += 1;
        Ok(())
    }

    const fn check_slot_index(&self, slot: u16) -> Result<usize, NetError> {
        let i = slot as usize;
        if i >= self.slot_count {
            Err(NetError::InvalidSlotIndex(slot))
        } else {
            Ok(i)
        }
    }
}

/// Summary returned after pre-posting free Rx buffers via [`VirtioNetDevice::fill_rx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxFillOutcome {
    /// Number of newly posted 64 KiB Rx token buffers.
    pub posted: usize,
    /// `true` if `EVENT_IDX` requires ringing `HvCall::DmaNotify` for the Rx queue.
    pub should_notify: bool,
}

/// Completed, header-validated Rx token held out of the pool until the caller reads its
/// payload and consumes it via [`VirtioNetDevice::release_rx_token`] or
/// [`VirtioNetDevice::repost_rx_token`].
///
/// Intentionally neither `Clone` nor `Copy`, with private fields and a per-slot
/// generation counter, so safe callers cannot duplicate, forge, or reuse a token after
/// its slot is released or reallocated:
///
/// ```compile_fail
/// use virtio_guest::{RxToken, VirtioNetDevice};
///
/// fn reuse_after_release(dev: &mut VirtioNetDevice, token: RxToken) {
///     let _ = dev.release_rx_token(token);
///     let _ = dev.release_rx_token(token);
/// }
/// ```
#[must_use = "release or repost RxToken to avoid leaking the 64 KiB DMA slot"]
#[derive(Debug, PartialEq, Eq)]
pub struct RxToken {
    slot: u16,
    generation: u64,
    dma_offset: usize,
    header: VirtioNetHdr,
    payload_len: usize,
}

impl RxToken {
    /// Returns the pool slot index currently checked out in [`SlotState::Allocated`].
    pub const fn slot(&self) -> u16 {
        self.slot
    }

    /// Returns the slot generation captured when this completion was popped.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the DMA arena offset of the 64 KiB token buffer (payload starts at
    /// `+VIRTIO_NET_HDR_LEN`).
    pub const fn dma_offset(&self) -> usize {
        self.dma_offset
    }

    /// Returns the validated 12-byte [`VirtioNetHdr`].
    pub const fn header(&self) -> VirtioNetHdr {
        self.header
    }

    /// Returns the validated L3 payload length in bytes (`0..=NET_MAX_PAYLOAD_LEN`).
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    #[cfg(test)]
    pub(crate) const fn clone_for_test(&self) -> Self {
        Self {
            slot: self.slot,
            generation: self.generation,
            dma_offset: self.dma_offset,
            header: self.header,
            payload_len: self.payload_len,
        }
    }
}

/// Metadata returned by [`VirtioNetDevice::poll_rx`] after copying the payload out and
/// returning the Rx slot to [`SlotState::Free`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxFrame {
    /// Validated 12-byte [`VirtioNetHdr`].
    pub header: VirtioNetHdr,
    /// Number of payload bytes copied into the caller's destination slice.
    pub payload_len: usize,
}

/// Metadata returned by [`VirtioNetDevice::submit_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxSubmission {
    /// Tx pool slot index now in flight.
    pub slot: u16,
    /// Split-ring descriptor index published on the Tx queue.
    pub desc_id: u16,
    /// Total descriptor byte length (`VIRTIO_NET_HDR_LEN + payload_len`).
    pub total_len: usize,
    /// `true` if `EVENT_IDX` requires ringing `HvCall::DmaNotify` for the Tx queue.
    pub should_notify: bool,
}

/// Guest-side `virtio-net` driver managing 64 KiB Rx and Tx token pools over two pinned
/// 256-slot [`SplitRing`]s with `EVENT_IDX` barriers.
///
/// Intentionally not `Clone` so two handles cannot alias the same rings or DMA token pools.
#[derive(Debug)]
pub struct VirtioNetDevice {
    negotiated_features: u64,
    rx_ring: SplitRing,
    tx_ring: SplitRing,
    rx_pool: NetTokenPool,
    tx_pool: NetTokenPool,
}

impl VirtioNetDevice {
    /// Initializes a `virtio-net` device using the canonical `[STATIC_DMA_ARENA]` regions
    /// (`VIRTIO_NET_RX_RING`, `VIRTIO_NET_TX_RING`, `VIRTIO_NET_RX_DATA`, `VIRTIO_NET_TX_DATA`).
    ///
    /// Strictly negotiates [`REQUIRED_NET_FEATURES`] (`VIRTIO_F_VERSION_1`,
    /// `VIRTIO_RING_F_EVENT_IDX`, and the four offload bits) with no fallback.
    pub fn init_default<D: UntypedSliceOps>(
        offered_features: u64,
        dma: &D,
    ) -> Result<Self, NetError> {
        Self::init(
            offered_features,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_RX_DATA,
            VIRTIO_NET_TX_DATA,
            dma,
        )
    }

    /// Initializes a `virtio-net` device over caller-supplied ring and data regions.
    ///
    /// Validates strict feature negotiation, non-overlap across all four regions, and
    /// that all four regions lie completely within `dma.len()`, then zeroes both 12 KiB
    /// ring metadata slots.
    pub fn init<D: UntypedSliceOps>(
        offered_features: u64,
        rx_ring_region: ArenaRegion,
        tx_ring_region: ArenaRegion,
        rx_data_region: ArenaRegion,
        tx_data_region: ArenaRegion,
        dma: &D,
    ) -> Result<Self, NetError> {
        let negotiated_features = negotiate_net_features(offered_features)?;

        let regions = [
            rx_ring_region,
            tx_ring_region,
            rx_data_region,
            tx_data_region,
        ];
        validate_region_bounds(rx_ring_region, QUEUE_META_SIZE, dma.len())?;
        validate_region_bounds(tx_ring_region, QUEUE_META_SIZE, dma.len())?;
        validate_region_bounds(rx_data_region, NET_TOKEN_BUF_SIZE, dma.len())?;
        validate_region_bounds(tx_data_region, NET_TOKEN_BUF_SIZE, dma.len())?;
        for i in 0..regions.len() {
            for j in (i + 1)..regions.len() {
                if regions_overlap(regions[i], regions[j]) {
                    return Err(NetError::InvalidDataRegion);
                }
            }
        }

        let rx_pool = NetTokenPool::from_region(rx_data_region)?;
        let tx_pool = NetTokenPool::from_region(tx_data_region)?;
        let rx_ring = SplitRing::init_from_region(rx_ring_region, dma)?;
        let tx_ring = SplitRing::init_from_region(tx_ring_region, dma)?;

        Ok(Self {
            negotiated_features,
            rx_ring,
            tx_ring,
            rx_pool,
            tx_pool,
        })
    }

    /// Resets both quiesced rings and their token pools after verifying DMA bounds.
    pub fn reset<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<(), NetError> {
        let rx_end = self
            .rx_ring
            .base_offset()
            .checked_add(QUEUE_META_SIZE)
            .ok_or(NetError::Frame(FrameError::OutOfBounds))?;
        let tx_end = self
            .tx_ring
            .base_offset()
            .checked_add(QUEUE_META_SIZE)
            .ok_or(NetError::Frame(FrameError::OutOfBounds))?;
        if rx_end > dma.len() || tx_end > dma.len() {
            return Err(NetError::Frame(FrameError::OutOfBounds));
        }

        self.rx_ring.reset(dma)?;
        self.tx_ring.reset(dma)?;
        self.rx_pool.reset();
        self.tx_pool.reset();
        Ok(())
    }

    /// Returns the strictly negotiated Virtio 1.2 feature bitset.
    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    /// Borrows the Rx [`SplitRing`].
    pub const fn rx_ring(&self) -> &SplitRing {
        &self.rx_ring
    }

    /// Borrows the Tx [`SplitRing`].
    pub const fn tx_ring(&self) -> &SplitRing {
        &self.tx_ring
    }

    /// Borrows the Rx [`NetTokenPool`].
    pub const fn rx_pool(&self) -> &NetTokenPool {
        &self.rx_pool
    }

    /// Borrows the Tx [`NetTokenPool`].
    pub const fn tx_pool(&self) -> &NetTokenPool {
        &self.tx_pool
    }

    /// Pre-posts all currently free 64 KiB Rx token buffers onto the Rx split ring and
    /// checks `EVENT_IDX` once for the batch.
    pub fn fill_rx<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<RxFillOutcome, NetError> {
        let mut posted = 0usize;
        while self.rx_pool.free_count() > 0 {
            let slot = self.rx_pool.alloc()?;
            match self.post_rx_slot_no_notify(dma, slot) {
                Ok(_desc_id) => posted += 1,
                Err(err) => {
                    let _ = self.rx_pool.release(slot);
                    return Err(err);
                }
            }
        }
        let should_notify = if posted > 0 {
            self.rx_ring.publish_avail_and_should_notify(dma)?
        } else {
            false
        };
        Ok(RxFillOutcome {
            posted,
            should_notify,
        })
    }

    /// Retries the `EVENT_IDX` notify check on the Rx ring after a prior DMA load error.
    pub fn flush_rx_notify<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<bool, NetError> {
        Ok(self.rx_ring.publish_avail_and_should_notify(dma)?)
    }

    /// Retries the `EVENT_IDX` notify check on the Tx ring after a prior DMA load error.
    pub fn flush_tx_notify<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<bool, NetError> {
        Ok(self.tx_ring.publish_avail_and_should_notify(dma)?)
    }

    /// Polls one completed Rx descriptor, validates `used.len >= VIRTIO_NET_HDR_LEN` and
    /// `<= NET_TOKEN_BUF_SIZE`, and decodes + validates its [`VirtioNetHdr`].
    ///
    /// On malformed `used.len` or invalid header, the descriptor and token slot are
    /// returned to the free pools immediately (zero leak) before returning `Err`.
    /// On `Ok(Some(token))`, the token slot stays in [`SlotState::Allocated`] until the
    /// caller invokes [`Self::release_rx_token`] or [`Self::repost_rx_token`].
    pub fn poll_rx_token<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
    ) -> Result<Option<RxToken>, NetError> {
        let Some(used) = self.rx_ring.pop_used(dma)? else {
            return Ok(None);
        };
        let slot = self.rx_pool.complete_desc(used.id)?;
        // Free the ring descriptor right away so it can never leak; the DMA slot stays
        // in SlotState::Allocated until the caller releases or re-posts RxToken.
        self.rx_ring.free_desc(used.id)?;

        let used_len = used.len as usize;
        if !(VIRTIO_NET_HDR_LEN..=NET_TOKEN_BUF_SIZE).contains(&used_len) {
            let _ = self.rx_pool.release(slot);
            return Err(NetError::InvalidUsedLength {
                observed: used.len,
                max: NET_TOKEN_BUF_SIZE,
            });
        }

        let dma_offset = match self.rx_pool.slot_offset(slot) {
            Ok(off) => off,
            Err(err) => {
                let _ = self.rx_pool.release(slot);
                return Err(err);
            }
        };

        let mut raw_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        if let Err(err) = dma.read_bytes(dma_offset, &mut raw_hdr) {
            let _ = self.rx_pool.release(slot);
            return Err(NetError::Frame(err));
        }

        let payload_len = used_len - VIRTIO_NET_HDR_LEN;
        let header = match VirtioNetHdr::decode_array(raw_hdr) {
            Ok(h) => h,
            Err(err) => {
                let _ = self.rx_pool.release(slot);
                return Err(err);
            }
        };
        if let Err(err) = header.validate_rx(payload_len) {
            let _ = self.rx_pool.release(slot);
            return Err(err);
        }

        let generation = match self.rx_pool.slot_generation(slot) {
            Some(gen) => gen,
            None => {
                let _ = self.rx_pool.release(slot);
                return Err(NetError::InvalidSlotIndex(slot));
            }
        };

        Ok(Some(RxToken {
            slot,
            generation,
            dma_offset,
            header,
            payload_len,
        }))
    }

    /// Reads bytes from the payload portion of a checked-out [`RxToken`] into `dst`.
    pub fn read_rx_payload<D: UntypedSliceOps>(
        &self,
        dma: &D,
        token: &RxToken,
        payload_off: usize,
        dst: &mut [u8],
    ) -> Result<(), NetError> {
        self.verify_rx_token(token)?;
        let end = payload_off
            .checked_add(dst.len())
            .ok_or(NetError::Frame(FrameError::OutOfBounds))?;
        if end > token.payload_len {
            return Err(NetError::Frame(FrameError::OutOfBounds));
        }
        let src_off = token
            .dma_offset
            .checked_add(VIRTIO_NET_HDR_LEN)
            .and_then(|base| base.checked_add(payload_off))
            .ok_or(NetError::Frame(FrameError::OutOfBounds))?;
        dma.read_bytes(src_off, dst)?;
        Ok(())
    }

    /// Consumes and releases a checked-out [`RxToken`] back to [`SlotState::Free`].
    pub fn release_rx_token(&mut self, token: RxToken) -> Result<(), NetError> {
        self.verify_rx_token(&token)?;
        self.rx_pool.release(token.slot)
    }

    /// Consumes and re-posts a checked-out [`RxToken`]'s 64 KiB buffer onto the Rx split
    /// ring and checks `EVENT_IDX` for whether the device must be notified.
    pub fn repost_rx_token<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        token: RxToken,
    ) -> Result<bool, NetError> {
        self.verify_rx_token(&token)?;
        let _desc_id = self.post_rx_slot_no_notify(dma, token.slot)?;
        Ok(self.rx_ring.publish_avail_and_should_notify(dma)?)
    }

    /// Polls one completed Rx frame, validates `used.len` and [`VirtioNetHdr`], copies
    /// its payload into `payload_dst`, and releases the Rx token slot back to `Free`.
    ///
    /// On any error (including `payload_dst.len() < payload_len`), both the ring
    /// descriptor and token slot are released so nothing leaks.
    pub fn poll_rx<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        payload_dst: &mut [u8],
    ) -> Result<Option<RxFrame>, NetError> {
        let Some(token) = self.poll_rx_token(dma)? else {
            return Ok(None);
        };
        let header = token.header();
        let payload_len = token.payload_len();
        if payload_dst.len() < payload_len {
            let _ = self.release_rx_token(token);
            return Err(NetError::FrameTooLarge {
                len: payload_len,
                max: payload_dst.len(),
            });
        }
        let read_res = self.read_rx_payload(dma, &token, 0, &mut payload_dst[..payload_len]);
        let release_res = self.release_rx_token(token);
        read_res?;
        release_res?;
        Ok(Some(RxFrame {
            header,
            payload_len,
        }))
    }

    fn verify_rx_token(&self, token: &RxToken) -> Result<(), NetError> {
        let state = self.rx_pool.slot_state(token.slot);
        match state {
            Some(SlotState::Allocated) => {}
            Some(SlotState::InFlight) => return Err(NetError::SlotInFlight(token.slot)),
            Some(actual) => {
                return Err(NetError::InvalidSlotState {
                    slot: token.slot,
                    expected: SlotState::Allocated,
                    actual,
                });
            }
            None => return Err(NetError::InvalidSlotIndex(token.slot)),
        }
        if self.rx_pool.slot_generation(token.slot) != Some(token.generation)
            || self.rx_pool.slot_offset(token.slot)? != token.dma_offset
        {
            return Err(NetError::StaleToken(token.slot));
        }
        Ok(())
    }

    /// Validates `header` + `payload` (`<= 64 KiB` total), copies them into a free Tx
    /// token buffer, publishes a single device-readable descriptor on the Tx split ring,
    /// and executes the `VG02` `EVENT_IDX` barrier + `used.avail_event` check.
    ///
    /// If `publish_avail_and_should_notify` fails after `push_avail` already committed
    /// `avail.idx`, the slot remains accurately marked [`SlotState::InFlight`]; retry
    /// the notify check with [`Self::flush_tx_notify`].
    pub fn submit_tx<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        header: &VirtioNetHdr,
        payload: &[u8],
    ) -> Result<TxSubmission, NetError> {
        header.validate_tx(payload.len())?;
        let total_len = VIRTIO_NET_HDR_LEN + payload.len();

        let slot = self.tx_pool.alloc()?;
        let slot_off = match self.tx_pool.slot_offset(slot) {
            Ok(off) => off,
            Err(err) => {
                let _ = self.tx_pool.release(slot);
                return Err(err);
            }
        };
        let desc_id = match self.tx_ring.alloc_desc() {
            Ok(id) => id,
            Err(err) => {
                let _ = self.tx_pool.release(slot);
                return Err(NetError::Virtio(err));
            }
        };

        let encoded = header.encode();
        let write_res = dma
            .write_bytes(slot_off, &encoded)
            .and_then(|()| dma.write_bytes(slot_off + VIRTIO_NET_HDR_LEN, payload));
        if let Err(err) = write_res {
            let _ = self.tx_ring.free_desc(desc_id);
            let _ = self.tx_pool.release(slot);
            return Err(NetError::Frame(err));
        }

        let desc = Desc {
            addr: slot_off as u64,
            len: total_len as u32,
            flags: 0,
            next: 0,
        };
        if let Err(err) = self.tx_ring.write_desc(dma, desc_id, desc) {
            let _ = self.tx_ring.free_desc(desc_id);
            let _ = self.tx_pool.release(slot);
            return Err(NetError::Virtio(err));
        }

        if let Err(err) = self.tx_ring.push_avail(dma, desc_id) {
            let _ = self.tx_ring.free_desc(desc_id);
            let _ = self.tx_pool.release(slot);
            return Err(NetError::Virtio(err));
        }

        // Record in-flight ownership immediately after push_avail commits avail.idx so a
        // subsequent avail_event load error never loses track of the live DMA slot.
        self.tx_pool.mark_in_flight(slot, desc_id)?;
        let should_notify = self.tx_ring.publish_avail_and_should_notify(dma)?;

        Ok(TxSubmission {
            slot,
            desc_id,
            total_len,
            should_notify,
        })
    }

    /// Reclaims one completed Tx descriptor and releases its 64 KiB token slot back to
    /// [`SlotState::Free`].
    pub fn reclaim_tx_one<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<Option<u16>, NetError> {
        let Some(used) = self.tx_ring.pop_used(dma)? else {
            return Ok(None);
        };
        let slot = self.tx_pool.complete_desc(used.id)?;
        self.tx_ring.free_desc(used.id)?;
        self.tx_pool.release(slot)?;
        Ok(Some(slot))
    }

    /// Drains all completed Tx descriptors and returns the number of reclaimed slots.
    pub fn reclaim_tx<D: UntypedSliceOps>(&mut self, dma: &D) -> Result<usize, NetError> {
        let mut reclaimed = 0usize;
        while self.reclaim_tx_one(dma)?.is_some() {
            reclaimed += 1;
        }
        Ok(reclaimed)
    }

    /// Arms `avail.used_event` on the Rx ring, issues a `SeqCst` barrier, and re-reads
    /// `used.idx` before calling `PollOrHalt` (design §7.1).
    pub fn recheck_rx_before_halt<D: UntypedSliceOps>(
        &self,
        dma: &D,
    ) -> Result<HaltCheck, NetError> {
        Ok(self.rx_ring.recheck_used_event_before_halt(dma)?)
    }

    /// Arms `avail.used_event` on the Tx ring, issues a `SeqCst` barrier, and re-reads
    /// `used.idx` before calling `PollOrHalt` (design §7.1).
    pub fn recheck_tx_before_halt<D: UntypedSliceOps>(
        &self,
        dma: &D,
    ) -> Result<HaltCheck, NetError> {
        Ok(self.tx_ring.recheck_used_event_before_halt(dma)?)
    }

    fn post_rx_slot_no_notify<D: UntypedSliceOps>(
        &mut self,
        dma: &D,
        slot: u16,
    ) -> Result<u16, NetError> {
        match self.rx_pool.slot_state(slot) {
            Some(SlotState::Allocated) => {}
            Some(SlotState::InFlight) => return Err(NetError::SlotInFlight(slot)),
            Some(actual) => {
                return Err(NetError::InvalidSlotState {
                    slot,
                    expected: SlotState::Allocated,
                    actual,
                });
            }
            None => return Err(NetError::InvalidSlotIndex(slot)),
        }
        let slot_off = self.rx_pool.slot_offset(slot)?;
        let desc_id = self.rx_ring.alloc_desc()?;
        let desc = Desc {
            addr: slot_off as u64,
            len: NET_TOKEN_BUF_SIZE as u32,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };
        if let Err(err) = self.rx_ring.write_desc(dma, desc_id, desc) {
            let _ = self.rx_ring.free_desc(desc_id);
            return Err(NetError::Virtio(err));
        }
        if let Err(err) = self.rx_ring.push_avail(dma, desc_id) {
            let _ = self.rx_ring.free_desc(desc_id);
            return Err(NetError::Virtio(err));
        }
        self.rx_pool.mark_in_flight(slot, desc_id)?;
        Ok(desc_id)
    }
}

const fn validate_region_bounds(
    region: ArenaRegion,
    min_len: usize,
    dma_len: usize,
) -> Result<(), NetError> {
    if region.len < min_len {
        return Err(NetError::InvalidDataRegion);
    }
    match region.offset.checked_add(region.len) {
        Some(end) if end <= dma_len => Ok(()),
        _ => Err(NetError::Frame(FrameError::OutOfBounds)),
    }
}

const fn regions_overlap(a: ArenaRegion, b: ArenaRegion) -> bool {
    a.offset < b.end() && b.offset < a.end()
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::cell::{Cell, RefCell};
    use std::error::Error;
    use std::string::ToString;
    use std::vec;
    use std::vec::Vec;

    use frame_mock::MockDmaRegion;
    use hv_abi::{
        VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_USED_AVAIL_EVENT_OFFSET,
        VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use super::*;
    use crate::split_ring::{RING_MASK, VRING_DESC_F_NEXT};

    fn device_push_used(dma: &MockDmaRegion, base: usize, idx: u16, id: u32, len: u32) {
        let slot = usize::from(idx & RING_MASK);
        let elem_off = base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
        dma.store_u32_release(elem_off, id).unwrap();
        dma.store_u32_release(elem_off + 4, len).unwrap();
        dma.fence_seq_cst();
        dma.store_u16_release(base + VRING_USED_IDX_OFFSET, idx.wrapping_add(1))
            .unwrap();
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum DmaOp {
        LoadU16Acquire(usize),
        StoreU16Release(usize, u16),
        FenceSeqCst,
    }

    struct SpyDma<F: Fn() = fn()> {
        inner: MockDmaRegion,
        ops: RefCell<Vec<DmaOp>>,
        on_fence: RefCell<Option<F>>,
        fail_load_at: Cell<Option<usize>>,
    }

    impl SpyDma<fn()> {
        fn new() -> Self {
            Self {
                inner: MockDmaRegion::default(),
                ops: RefCell::new(Vec::new()),
                on_fence: RefCell::new(None),
                fail_load_at: Cell::new(None),
            }
        }
    }

    impl<F: Fn()> SpyDma<F> {
        fn with_inner(inner: MockDmaRegion) -> Self {
            Self {
                inner,
                ops: RefCell::new(Vec::new()),
                on_fence: RefCell::new(None),
                fail_load_at: Cell::new(None),
            }
        }

        fn clear_ops(&self) {
            self.ops.borrow_mut().clear();
        }

        fn take_ops(&self) -> Vec<DmaOp> {
            core::mem::take(&mut *self.ops.borrow_mut())
        }

        fn set_on_fence(&self, hook: F) {
            *self.on_fence.borrow_mut() = Some(hook);
        }
    }

    impl<F: Fn()> UntypedSliceOps for SpyDma<F> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_bytes(off, dst)
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            self.ops.borrow_mut().push(DmaOp::LoadU16Acquire(off));
            if self.fail_load_at.get() == Some(off) {
                return Err(FrameError::OutOfBounds);
            }
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            self.ops.borrow_mut().push(DmaOp::StoreU16Release(off, val));
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.ops.borrow_mut().push(DmaOp::FenceSeqCst);
            self.inner.fence_seq_cst();
            if let Some(hook) = self.on_fence.borrow_mut().take() {
                hook();
            }
        }
    }

    fn small_regions(
        rx_slots: usize,
        tx_slots: usize,
    ) -> (ArenaRegion, ArenaRegion, ArenaRegion, ArenaRegion) {
        let rx_ring = VIRTIO_NET_RX_RING;
        let tx_ring = VIRTIO_NET_TX_RING;
        let rx_data = ArenaRegion::new(VIRTIO_NET_RX_DATA.offset, rx_slots * NET_TOKEN_BUF_SIZE);
        let tx_data = ArenaRegion::new(VIRTIO_NET_TX_DATA.offset, tx_slots * NET_TOKEN_BUF_SIZE);
        (rx_ring, tx_ring, rx_data, tx_data)
    }

    #[test]
    fn feature_negotiation_requires_all_four_offload_bits() {
        let dma = MockDmaRegion::default();
        let dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES | (1u64 << 20), &dma)
            .expect("all required bits plus extra should succeed");
        assert_eq!(dev.negotiated_features(), REQUIRED_NET_FEATURES);
        assert_eq!(dev.rx_pool().slot_count(), NET_RX_SLOTS);
        assert_eq!(dev.tx_pool().slot_count(), NET_TX_SLOTS);

        let required_bits = [
            VIRTIO_F_VERSION_1,
            VIRTIO_RING_F_EVENT_IDX,
            VIRTIO_NET_F_CSUM,
            VIRTIO_NET_F_GUEST_CSUM,
            VIRTIO_NET_F_HOST_TSO4,
            VIRTIO_NET_F_GUEST_TSO4,
        ];
        for bit in required_bits {
            let offered = REQUIRED_NET_FEATURES & !bit;
            let err = VirtioNetDevice::init_default(offered, &dma).unwrap_err();
            assert_eq!(
                err,
                NetError::Virtio(VirtioError::MissingFeatures {
                    required: REQUIRED_NET_FEATURES,
                    missing: bit,
                })
            );
        }

        // Overlapping regions must be rejected.
        let bad = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_RX_DATA,
            ArenaRegion::new(
                VIRTIO_NET_RX_DATA.offset + NET_TOKEN_BUF_SIZE,
                NET_TOKEN_BUF_SIZE,
            ),
            &dma,
        )
        .unwrap_err();
        assert_eq!(bad, NetError::InvalidDataRegion);
    }

    #[test]
    fn virtio_net_hdr_encode_decode_round_trip_and_validation() {
        let hdr = VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16);
        let raw = hdr.encode();
        assert_eq!(
            raw,
            [
                VIRTIO_NET_HDR_F_NEEDS_CSUM,
                VIRTIO_NET_HDR_GSO_TCPV4,
                40,
                0,
                0xB4,
                0x05,
                20,
                0,
                16,
                0,
                0,
                0,
            ]
        );
        let decoded = VirtioNetHdr::decode(&raw).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(decoded.validate_tx(1500), Ok(()));
        assert_eq!(decoded.validate_tx(NET_MAX_PAYLOAD_LEN), Ok(()));
        assert_eq!(decoded.validate_rx(1500), Ok(()));

        // encode_into / decode short buffer errors.
        let mut short = [0u8; VIRTIO_NET_HDR_LEN - 1];
        assert_eq!(
            hdr.encode_into(&mut short),
            Err(NetError::HeaderTooShort {
                observed: VIRTIO_NET_HDR_LEN - 1
            })
        );
        assert_eq!(
            VirtioNetHdr::decode(&short),
            Err(NetError::HeaderTooShort {
                observed: VIRTIO_NET_HDR_LEN - 1
            })
        );

        // Plain header accepts zero payload and rejects nonzero gso_size or stale csum offsets.
        let plain = VirtioNetHdr::plain();
        assert_eq!(plain.validate_tx(0), Ok(()));
        assert_eq!(plain.validate_rx(0), Ok(()));
        assert_eq!(
            VirtioNetHdr {
                gso_size: 1460,
                ..plain
            }
            .validate_tx(1500),
            Err(NetError::InvalidGsoSize {
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                gso_size: 1460,
            })
        );
        assert_eq!(
            VirtioNetHdr {
                csum_start: 20,
                ..plain
            }
            .validate_tx(100),
            Err(NetError::InvalidChecksumOffsets {
                csum_start: 20,
                csum_offset: 0,
                limit: 0,
            })
        );

        // Invalid flags (unknown, RSC_INFO, conflicting NEEDS_CSUM|DATA_VALID, DATA_VALID on Tx).
        for bad_flags in [
            VIRTIO_NET_HDR_F_RSC_INFO,
            0x08,
            0xFF,
            VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
        ] {
            let mut bytes = [0u8; VIRTIO_NET_HDR_LEN];
            bytes[0] = bad_flags;
            assert_eq!(
                VirtioNetHdr::decode(&bytes),
                Err(NetError::InvalidHeaderFlags(bad_flags))
            );
        }
        let data_valid_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            num_buffers: 1,
            ..plain
        };
        assert_eq!(data_valid_hdr.validate_rx(64), Ok(()));
        assert_eq!(
            data_valid_hdr.validate_tx(64),
            Err(NetError::InvalidHeaderFlags(VIRTIO_NET_HDR_F_DATA_VALID))
        );

        // Unsupported GSO types (UDP, TCPV6, UDP_L4, ECN, TCPV4|ECN, unknown).
        for bad_gso in [
            VIRTIO_NET_HDR_GSO_UDP,
            VIRTIO_NET_HDR_GSO_TCPV6,
            VIRTIO_NET_HDR_GSO_UDP_L4,
            VIRTIO_NET_HDR_GSO_ECN,
            VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
            0x42,
        ] {
            let mut bytes = [0u8; VIRTIO_NET_HDR_LEN];
            bytes[1] = bad_gso;
            assert_eq!(
                VirtioNetHdr::decode(&bytes),
                Err(NetError::UnsupportedGsoType(bad_gso))
            );
        }

        // Invalid GSO TCPv4 fields: missing NEEDS_CSUM on Tx, hdr_len < 40 or > payload, gso_size == 0.
        assert_eq!(
            VirtioNetHdr { flags: 0, ..hdr }.validate_tx(1500),
            Err(NetError::InvalidHeaderFlags(0))
        );
        // On Rx, GRO with DATA_VALID + GSO_TCPV4 is permitted.
        assert_eq!(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                num_buffers: 1,
                ..hdr
            }
            .validate_rx(1500),
            Ok(())
        );
        assert_eq!(
            VirtioNetHdr { hdr_len: 39, ..hdr }.validate_tx(1500),
            Err(NetError::InvalidHeaderLen {
                hdr_len: 39,
                payload_len: 1500,
            })
        );
        assert_eq!(
            VirtioNetHdr { hdr_len: 40, ..hdr }.validate_tx(39),
            Err(NetError::InvalidHeaderLen {
                hdr_len: 40,
                payload_len: 39,
            })
        );
        assert_eq!(
            VirtioNetHdr { gso_size: 0, ..hdr }.validate_tx(1500),
            Err(NetError::InvalidGsoSize {
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                gso_size: 0,
            })
        );

        // Checksum bounds and u16 overflow safety.
        assert_eq!(
            VirtioNetHdr {
                csum_start: 20,
                csum_offset: 19, // 20 + 19 + 2 = 41 > hdr_len (40)
                ..hdr
            }
            .validate_tx(1500),
            Err(NetError::InvalidChecksumOffsets {
                csum_start: 20,
                csum_offset: 19,
                limit: 40,
            })
        );
        assert_eq!(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: u16::MAX,
                csum_offset: u16::MAX,
                num_buffers: 0,
            }
            .validate_tx(100),
            Err(NetError::InvalidChecksumOffsets {
                csum_start: u16::MAX,
                csum_offset: u16::MAX,
                limit: 100,
            })
        );
        assert_eq!(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: 18,
                csum_offset: 0, // 18 + 0 + 2 = 20 == payload_len (valid)
                num_buffers: 0,
            }
            .validate_tx(20),
            Ok(())
        );
        assert_eq!(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: 19,
                csum_offset: 0, // 19 + 0 + 2 = 21 > payload_len (invalid)
                num_buffers: 0,
            }
            .validate_tx(20),
            Err(NetError::InvalidChecksumOffsets {
                csum_start: 19,
                csum_offset: 0,
                limit: 20,
            })
        );

        // num_buffers checks.
        assert_eq!(
            VirtioNetHdr {
                num_buffers: 1,
                ..plain
            }
            .validate_tx(64),
            Err(NetError::InvalidNumBuffers(1))
        );
        assert_eq!(
            VirtioNetHdr {
                num_buffers: 2,
                ..plain
            }
            .validate_rx(64),
            Err(NetError::InvalidNumBuffers(2))
        );

        // Payload larger than 64 KiB - 12 rejected.
        assert_eq!(
            plain.validate_tx(NET_MAX_PAYLOAD_LEN + 1),
            Err(NetError::FrameTooLarge {
                len: NET_TOKEN_BUF_SIZE + 1,
                max: NET_TOKEN_BUF_SIZE,
            })
        );
    }

    #[test]
    fn rx_prepost_superframe_receive_and_repost() {
        let dma = SpyDma::new();
        let mut dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &dma).unwrap();

        let fill = dev.fill_rx(&dma).unwrap();
        assert_eq!(fill.posted, NET_RX_SLOTS);
        assert!(fill.should_notify);
        assert_eq!(dev.rx_pool().free_count(), 0);
        assert_eq!(dev.rx_pool().in_flight_count(), NET_RX_SLOTS);
        assert_eq!(dev.rx_ring().read_avail_idx(&dma), Ok(NET_RX_SLOTS as u16));

        // Verify descriptor 0 points to slot 0 with 64 KiB writable buffer.
        let desc0_id = dev.rx_ring().read_avail_ring_entry(&dma, 0).unwrap();
        let desc0 = dev.rx_ring().read_desc(&dma, desc0_id).unwrap();
        assert_eq!(desc0.addr, VIRTIO_NET_RX_DATA.offset as u64);
        assert_eq!(desc0.len, NET_TOKEN_BUF_SIZE as u32);
        assert_eq!(desc0.flags, VRING_DESC_F_WRITE);
        assert_eq!(desc0.flags & VRING_DESC_F_NEXT, 0);

        // Empty poll returns None.
        assert_eq!(dev.poll_rx_token(&dma), Ok(None));

        // Device delivers a full 64 KiB GRO TCPv4 super-frame into slot 0.
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1460,
            csum_start: 20,
            csum_offset: 16,
            num_buffers: 1,
        };
        let mut payload = vec![0x5Au8; NET_MAX_PAYLOAD_LEN];
        payload[0] = 0x45;
        payload[NET_MAX_PAYLOAD_LEN - 1] = 0xEE;
        dma.write_bytes(desc0.addr as usize, &hdr.encode()).unwrap();
        dma.write_bytes(desc0.addr as usize + VIRTIO_NET_HDR_LEN, &payload)
            .unwrap();
        device_push_used(
            &dma.inner,
            VIRTIO_NET_RX_RING.offset,
            0,
            u32::from(desc0_id),
            NET_TOKEN_BUF_SIZE as u32,
        );

        let token = dev.poll_rx_token(&dma).unwrap().unwrap();
        let slot = token.slot();
        assert_eq!(token.header(), hdr);
        assert_eq!(token.payload_len(), NET_MAX_PAYLOAD_LEN);
        assert_eq!(token.generation(), 1);
        assert_eq!(dev.rx_pool().slot_state(slot), Some(SlotState::Allocated));
        assert_eq!(dev.rx_pool().free_count(), 0);
        assert_eq!(dev.rx_pool().in_flight_count(), NET_RX_SLOTS - 1);

        let mut received = vec![0u8; NET_MAX_PAYLOAD_LEN];
        dev.read_rx_payload(&dma, &token, 0, &mut received).unwrap();
        assert_eq!(received, payload);

        // Out-of-bounds read on token payload rejected.
        let mut tiny = [0u8; 4];
        assert_eq!(
            dev.read_rx_payload(&dma, &token, NET_MAX_PAYLOAD_LEN - 2, &mut tiny),
            Err(NetError::Frame(FrameError::OutOfBounds))
        );

        // Re-post consumes token, returns slot to InFlight, and fires notify check.
        assert!(dev.repost_rx_token(&dma, token).is_ok());
        assert_eq!(dev.rx_pool().slot_state(slot), Some(SlotState::InFlight));
        assert_eq!(dev.rx_pool().in_flight_count(), NET_RX_SLOTS);
        assert_eq!(
            dev.rx_ring().read_avail_idx(&dma),
            Ok((NET_RX_SLOTS + 1) as u16)
        );
    }

    #[test]
    fn rx_malformed_short_used_len_and_bad_hdr_do_not_leak_descriptors() {
        let dma = MockDmaRegion::default();
        let (rx_ring, tx_ring, rx_data, tx_data) = small_regions(2, 2);
        let mut dev = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            rx_ring,
            tx_ring,
            rx_data,
            tx_data,
            &dma,
        )
        .unwrap();

        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 2);
        let d0 = dev.rx_ring().read_avail_ring_entry(&dma, 0).unwrap();
        let d1 = dev.rx_ring().read_avail_ring_entry(&dma, 1).unwrap();

        // Device returns short used.len (11 < 12) on d0 and oversized used.len (> 64 KiB) on d1.
        device_push_used(&dma, rx_ring.offset, 0, u32::from(d0), 11);
        device_push_used(
            &dma,
            rx_ring.offset,
            1,
            u32::from(d1),
            (NET_TOKEN_BUF_SIZE + 1) as u32,
        );

        assert_eq!(
            dev.poll_rx_token(&dma),
            Err(NetError::InvalidUsedLength {
                observed: 11,
                max: NET_TOKEN_BUF_SIZE,
            })
        );
        assert_eq!(
            dev.poll_rx_token(&dma),
            Err(NetError::InvalidUsedLength {
                observed: (NET_TOKEN_BUF_SIZE + 1) as u32,
                max: NET_TOKEN_BUF_SIZE,
            })
        );

        // Both descriptors and both slots must be completely reclaimed (zero leak).
        assert_eq!(dev.rx_pool().free_count(), 2);
        assert_eq!(dev.rx_pool().in_flight_count(), 0);
        assert_eq!(dev.rx_ring().free_count(), QUEUE_SIZE);

        // Re-post both and verify invalid virtio_net_hdr also releases without leaking.
        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 2);
        let d2 = dev.rx_ring().read_avail_ring_entry(&dma, 2).unwrap();
        let desc2 = dev.rx_ring().read_desc(&dma, d2).unwrap();
        let mut bad_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        bad_hdr[1] = VIRTIO_NET_HDR_GSO_UDP;
        dma.write_bytes(desc2.addr as usize, &bad_hdr).unwrap();
        device_push_used(&dma, rx_ring.offset, 2, u32::from(d2), 64);

        let mut dst = [0u8; 64];
        assert_eq!(
            dev.poll_rx(&dma, &mut dst),
            Err(NetError::UnsupportedGsoType(VIRTIO_NET_HDR_GSO_UDP))
        );
        assert_eq!(dev.rx_pool().free_count(), 1);
        assert_eq!(dev.rx_pool().in_flight_count(), 1);
        assert_eq!(dev.rx_ring().free_count(), QUEUE_SIZE - 1);

        // Undersized caller dst buffer also releases without leaking or mutating dst.
        let d3 = dev.rx_ring().read_avail_ring_entry(&dma, 3).unwrap();
        let desc3 = dev.rx_ring().read_desc(&dma, d3).unwrap();
        dma.write_bytes(desc3.addr as usize, &VirtioNetHdr::plain().encode())
            .unwrap();
        device_push_used(&dma, rx_ring.offset, 3, u32::from(d3), 32);
        let mut too_small = [0xAAu8; 10];
        assert_eq!(
            dev.poll_rx(&dma, &mut too_small),
            Err(NetError::FrameTooLarge { len: 20, max: 10 })
        );
        assert_eq!(too_small, [0xAAu8; 10]);
        assert_eq!(dev.rx_pool().free_count(), 2);
        assert_eq!(dev.rx_ring().free_count(), QUEUE_SIZE);
    }

    #[test]
    fn tx_submit_event_idx_reclaim_oversized_and_inflight_protection() {
        let dma = SpyDma::new();
        let (rx_ring, tx_ring, rx_data, tx_data) = small_regions(2, 2);
        let mut dev = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            rx_ring,
            tx_ring,
            rx_data,
            tx_data,
            &dma,
        )
        .unwrap();

        // Oversized > 64 KiB Tx rejected before allocating any slot or descriptor.
        let oversized = vec![0x33u8; NET_MAX_PAYLOAD_LEN + 1];
        assert_eq!(
            dev.submit_tx(&dma, &VirtioNetHdr::plain(), &oversized),
            Err(NetError::FrameTooLarge {
                len: NET_TOKEN_BUF_SIZE + 1,
                max: NET_TOKEN_BUF_SIZE,
            })
        );
        assert_eq!(dev.tx_pool().free_count(), 2);
        assert_eq!(dev.tx_ring().free_count(), QUEUE_SIZE);

        // First Tx: full 64 KiB TCPv4 GSO super-frame with avail_event = 0 -> fires notify.
        let gso_hdr = VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16);
        let mut full_payload = vec![0x42u8; NET_MAX_PAYLOAD_LEN];
        full_payload[0] = 0x45;
        full_payload[NET_MAX_PAYLOAD_LEN - 1] = 0x7F;
        dma.clear_ops();
        let sub0 = dev.submit_tx(&dma, &gso_hdr, &full_payload).unwrap();
        assert_eq!(sub0.total_len, NET_TOKEN_BUF_SIZE);
        assert!(sub0.should_notify);
        assert_eq!(
            dev.tx_pool().slot_state(sub0.slot),
            Some(SlotState::InFlight)
        );
        assert_eq!(dev.tx_pool().free_count(), 1);

        // Verify SeqCst barrier sits strictly between avail.idx store and avail_event load.
        let ops = dma.take_ops();
        let store_idx_pos = ops
            .iter()
            .position(|op| matches!(op, DmaOp::StoreU16Release(off, 1) if *off == tx_ring.offset + VRING_AVAIL_IDX_OFFSET))
            .expect("must store avail.idx = 1");
        let fence_pos = ops
            .iter()
            .skip(store_idx_pos + 1)
            .position(|op| matches!(op, DmaOp::FenceSeqCst))
            .map(|p| p + store_idx_pos + 1)
            .expect("must fence SeqCst after avail.idx store");
        let load_event_pos = ops
            .iter()
            .skip(fence_pos + 1)
            .position(|op| matches!(op, DmaOp::LoadU16Acquire(off) if *off == tx_ring.offset + VRING_USED_AVAIL_EVENT_OFFSET))
            .map(|p| p + fence_pos + 1)
            .expect("must load avail_event after SeqCst fence");
        assert!(store_idx_pos < fence_pos && fence_pos < load_event_pos);

        // Verify written descriptor and DMA bytes (header + 65,524 B payload).
        let desc0 = dev.tx_ring().read_desc(&dma, sub0.desc_id).unwrap();
        assert_eq!(desc0.len, NET_TOKEN_BUF_SIZE as u32);
        assert_eq!(desc0.flags, 0);
        let mut raw_hdr = [0u8; VIRTIO_NET_HDR_LEN];
        dma.read_bytes(desc0.addr as usize, &mut raw_hdr).unwrap();
        assert_eq!(VirtioNetHdr::decode(&raw_hdr).unwrap(), gso_hdr);
        let mut read_back = vec![0u8; NET_MAX_PAYLOAD_LEN];
        dma.read_bytes(desc0.addr as usize + VIRTIO_NET_HDR_LEN, &mut read_back)
            .unwrap();
        assert_eq!(read_back, full_payload);

        // Second Tx: device is hot-polling (avail_event = 5) -> notification suppressed.
        dma.inner
            .store_u16_release(tx_ring.offset + VRING_USED_AVAIL_EVENT_OFFSET, 5)
            .unwrap();
        let sub1 = dev
            .submit_tx(&dma, &VirtioNetHdr::plain(), b"ping")
            .unwrap();
        assert_ne!(sub1.slot, sub0.slot);
        assert!(!sub1.should_notify);
        assert_eq!(dev.tx_pool().free_count(), 0);
        assert_eq!(dev.tx_pool().in_flight_count(), 2);

        // Attempting to submit while all slots are in flight fails without reusing slots.
        assert_eq!(
            dev.submit_tx(&dma, &VirtioNetHdr::plain(), b"blocked"),
            Err(NetError::NoFreeTokens)
        );
        assert_eq!(
            dev.tx_pool().slot_state(sub0.slot),
            Some(SlotState::InFlight)
        );
        assert_eq!(
            dev.tx_pool().slot_state(sub1.slot),
            Some(SlotState::InFlight)
        );

        // Direct pool release of an in-flight slot is rejected.
        let mut pool = NetTokenPool::new(tx_data, 2).unwrap();
        let s = pool.alloc().unwrap();
        pool.mark_in_flight(s, 0).unwrap();
        assert_eq!(pool.release(s), Err(NetError::SlotInFlight(s)));

        // Reclaim only sub0; sub1 remains in flight and protected.
        device_push_used(&dma.inner, tx_ring.offset, 0, u32::from(sub0.desc_id), 0);
        assert_eq!(dev.reclaim_tx(&dma), Ok(1));
        assert_eq!(dev.tx_pool().slot_state(sub0.slot), Some(SlotState::Free));
        assert_eq!(
            dev.tx_pool().slot_state(sub1.slot),
            Some(SlotState::InFlight)
        );
        assert_eq!(dev.tx_pool().free_count(), 1);
        assert_eq!(dev.tx_pool().in_flight_count(), 1);

        // Can immediately reuse sub0's slot now that pop_used completed it.
        // Also simulate a transient avail_event load error: slot must stay InFlight and
        // flush_tx_notify retries cleanly.
        dma.fail_load_at
            .set(Some(tx_ring.offset + VRING_USED_AVAIL_EVENT_OFFSET));
        let retry_err = dev
            .submit_tx(&dma, &VirtioNetHdr::plain(), b"after-reclaim")
            .unwrap_err();
        assert_eq!(
            retry_err,
            NetError::Virtio(VirtioError::Frame(FrameError::OutOfBounds))
        );
        dma.fail_load_at.set(None);
        assert_eq!(dev.tx_pool().free_count(), 0);
        assert_eq!(dev.tx_pool().in_flight_count(), 2);
        dma.inner
            .store_u16_release(tx_ring.offset + VRING_USED_AVAIL_EVENT_OFFSET, 2)
            .unwrap();
        assert_eq!(dev.flush_tx_notify(&dma), Ok(true));

        // Drain both remaining completions.
        device_push_used(&dma.inner, tx_ring.offset, 1, u32::from(sub1.desc_id), 0);
        let sub2_desc = dev.tx_ring().read_avail_ring_entry(&dma, 2).unwrap();
        device_push_used(&dma.inner, tx_ring.offset, 2, u32::from(sub2_desc), 0);
        assert_eq!(dev.reclaim_tx(&dma), Ok(2));
        assert_eq!(dev.tx_pool().free_count(), 2);
        assert_eq!(dev.tx_pool().in_flight_count(), 0);
        assert_eq!(dev.tx_ring().free_count(), QUEUE_SIZE);
    }

    #[test]
    fn recheck_rx_before_halt_detects_race_across_seq_cst_barrier() {
        let inner = MockDmaRegion::default();
        let device_view = inner.clone();
        let dma = SpyDma::with_inner(inner);
        let (rx_ring, tx_ring, rx_data, tx_data) = small_regions(2, 2);
        let mut dev = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            rx_ring,
            tx_ring,
            rx_data,
            tx_data,
            &dma,
        )
        .unwrap();
        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 2);
        let d0 = dev.rx_ring().read_avail_ring_entry(&dma, 0).unwrap();

        // Quiet ring -> SafeToHalt with exact write used_event -> SeqCst -> load used.idx order.
        dma.clear_ops();
        assert_eq!(dev.recheck_rx_before_halt(&dma), Ok(HaltCheck::SafeToHalt));
        assert_eq!(
            dma.take_ops(),
            [
                DmaOp::StoreU16Release(rx_ring.offset + VRING_AVAIL_USED_EVENT_OFFSET, 0),
                DmaOp::FenceSeqCst,
                DmaOp::LoadU16Acquire(rx_ring.offset + VRING_USED_IDX_OFFSET),
            ]
        );

        // Device delivers one Rx frame strictly inside the SeqCst barrier.
        dma.set_on_fence(move || {
            device_push_used(&device_view, rx_ring.offset, 0, u32::from(d0), 12);
        });
        assert_eq!(
            dev.recheck_rx_before_halt(&dma),
            Ok(HaltCheck::WorkPending {
                observed_used_idx: 1,
            })
        );

        // Draining the frame restores SafeToHalt.
        let mut dst = [0u8; 64];
        let frame = dev.poll_rx(&dma, &mut dst).unwrap().unwrap();
        assert_eq!(frame.payload_len, 0);
        assert_eq!(dev.recheck_rx_before_halt(&dma), Ok(HaltCheck::SafeToHalt));
        assert_eq!(dev.recheck_tx_before_halt(&dma), Ok(HaltCheck::SafeToHalt));
    }

    #[test]
    fn reset_and_error_display_coverage() {
        let dma = MockDmaRegion::default();
        let (rx_ring, tx_ring, rx_data, tx_data) = small_regions(2, 2);
        let mut dev = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            rx_ring,
            tx_ring,
            rx_data,
            tx_data,
            &dma,
        )
        .unwrap();
        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 2);
        let _ = dev
            .submit_tx(&dma, &VirtioNetHdr::plain(), b"hello")
            .unwrap();

        // Reset with short DMA must not disturb in-memory pool counts.
        let short = MockDmaRegion::new(64);
        assert_eq!(
            dev.reset(&short),
            Err(NetError::Frame(FrameError::OutOfBounds))
        );
        assert_eq!(dev.rx_pool().in_flight_count(), 2);
        assert_eq!(dev.tx_pool().in_flight_count(), 1);

        // Full reset restores both rings and pools.
        dev.reset(&dma).unwrap();
        assert_eq!(dev.rx_pool().free_count(), 2);
        assert_eq!(dev.tx_pool().free_count(), 2);
        assert_eq!(dev.rx_pool().in_flight_count(), 0);
        assert_eq!(dev.tx_pool().in_flight_count(), 0);
        assert_eq!(dev.rx_ring().avail_idx(), 0);
        assert_eq!(dev.tx_ring().avail_idx(), 0);

        let err = NetError::Frame(FrameError::OutOfBounds);
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
        assert!(NetError::Virtio(VirtioError::QueueFull).source().is_some());
        assert!(!NetError::NoFreeTokens.to_string().is_empty());
        assert!(NetError::NoFreeTokens.source().is_none());
    }

    #[test]
    fn rx_token_rejects_repost_or_release_when_not_allocated() {
        let dma = MockDmaRegion::default();
        let (rx_ring, tx_ring, rx_data, tx_data) = small_regions(2, 2);
        let mut dev = VirtioNetDevice::init(
            REQUIRED_NET_FEATURES,
            rx_ring,
            tx_ring,
            rx_data,
            tx_data,
            &dma,
        )
        .unwrap();

        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 2);
        let d0 = dev.rx_ring().read_avail_ring_entry(&dma, 0).unwrap();
        let desc0 = dev.rx_ring().read_desc(&dma, d0).unwrap();
        dma.write_bytes(desc0.addr as usize, &VirtioNetHdr::plain().encode())
            .unwrap();
        device_push_used(&dma, rx_ring.offset, 0, u32::from(d0), 12);

        let token = dev.poll_rx_token(&dma).unwrap().unwrap();
        let slot = token.slot();
        let gen1 = token.generation();
        let stale_free = token.clone_for_test();
        let stale_inflight = token.clone_for_test();
        let stale_release = token.clone_for_test();
        let stale_read = token.clone_for_test();
        let stale_reallocated = token.clone_for_test();
        let avail_before = dev.rx_ring().avail_idx();
        let free_desc_before = dev.rx_ring().free_count();

        // Release consumes token cleanly; stale copies fail against Free state without ring mutation.
        dev.release_rx_token(token).unwrap();
        assert_eq!(
            dev.repost_rx_token(&dma, stale_free),
            Err(NetError::InvalidSlotState {
                slot,
                expected: SlotState::Allocated,
                actual: SlotState::Free,
            })
        );
        assert_eq!(dev.rx_ring().avail_idx(), avail_before);
        assert_eq!(dev.rx_ring().free_count(), free_desc_before);
        assert_eq!(
            dev.release_rx_token(stale_release),
            Err(NetError::InvalidSlotState {
                slot,
                expected: SlotState::Allocated,
                actual: SlotState::Free,
            })
        );

        // Re-fill puts the slot back InFlight; stale tokens fail against InFlight state.
        assert_eq!(dev.fill_rx(&dma).unwrap().posted, 1);
        let avail_after_refill = dev.rx_ring().avail_idx();
        let free_desc_after_refill = dev.rx_ring().free_count();
        assert_eq!(
            dev.repost_rx_token(&dma, stale_inflight),
            Err(NetError::SlotInFlight(slot))
        );
        assert_eq!(dev.rx_ring().avail_idx(), avail_after_refill);
        assert_eq!(dev.rx_ring().free_count(), free_desc_after_refill);
        let mut buf = [0u8; 4];
        assert_eq!(
            dev.read_rx_payload(&dma, &stale_read, 0, &mut buf),
            Err(NetError::SlotInFlight(slot))
        );

        // Reallocating the same slot produces a strictly newer generation and rejects the stale token.
        let d_reused = dev.rx_ring().read_avail_ring_entry(&dma, 2).unwrap();
        let desc_reused = dev.rx_ring().read_desc(&dma, d_reused).unwrap();
        dma.write_bytes(desc_reused.addr as usize, &VirtioNetHdr::plain().encode())
            .unwrap();
        device_push_used(&dma, rx_ring.offset, 1, u32::from(d_reused), 12);
        let token2 = dev.poll_rx_token(&dma).unwrap().unwrap();
        assert_eq!(token2.slot(), slot);
        assert_eq!(token2.generation(), gen1 + 1);
        assert_eq!(
            dev.read_rx_payload(&dma, &stale_reallocated, 0, &mut buf),
            Err(NetError::StaleToken(slot))
        );
        assert_eq!(
            dev.release_rx_token(stale_reallocated),
            Err(NetError::StaleToken(slot))
        );
        // The live token still owns the slot and releases cleanly.
        dev.release_rx_token(token2).unwrap();
        assert_eq!(dev.rx_pool().slot_state(slot), Some(SlotState::Free));
        assert!(!NetError::StaleToken(slot).to_string().is_empty());

        // reset() bumps per-slot generations so tokens cannot match across resets.
        let gen_before_reset = dev.rx_pool().slot_generation(slot).unwrap();
        dev.reset(&dma).unwrap();
        assert_eq!(
            dev.rx_pool().slot_generation(slot),
            Some(gen_before_reset + 1)
        );
    }
}
