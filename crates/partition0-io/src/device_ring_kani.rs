//! Bounded Kani proof harnesses for [`DeviceSplitRing`], [`RawDesc`],
//! [`need_event`], and `virtio-blk` request/extent parsing (`IO40`, design §4.3).
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are
//! unaffected.

use core::cell::Cell;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    ArenaRegion, EV_ALL_VALID, STATIC_DMA_ARENA_SIZE, VRING_AVAIL_IDX_OFFSET,
    VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_BASE_ALIGN, VRING_DESC_OFFSET,
    VRING_DESC_SIZE, VRING_QUEUE_META_SIZE, VRING_QUEUE_SIZE, VRING_RING_MASK,
    VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
};

use super::{
    need_event, ranges_overlap, ChainError, DescBitmap, DescriptorChain, DeviceRingError,
    DeviceSplitRing, RawDesc, CHAIN_END, FULL_IDX_WRAP, VRING_DESC_F_ALLOWED,
    VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT,
};
use crate::blk_backend::{VirtioBlkReqHdr, VolumeExtent, VIRTIO_BLK_SECTORS_PER_BLOCK};

/// Fixed ring metadata offset used by post-init `pop_avail_into` /
/// `complete_used_deferred` harnesses (layout validation itself is verified by
/// [`proof_device_split_ring_new_layout_validation`]).
const TEST_RING_BASE: usize = 0;
const TEST_DATA_OFFSET: usize = VRING_QUEUE_META_SIZE;
const TEST_DATA_LEN: usize = 4096;
const TEST_ARENA_LEN: usize = TEST_DATA_OFFSET + TEST_DATA_LEN;

fn test_data_region() -> ArenaRegion {
    ArenaRegion {
        offset: TEST_DATA_OFFSET,
        len: TEST_DATA_LEN,
    }
}

/// Zero-`unsafe` `#![no_std]` arena model for Kani harnesses.
///
/// Tracks `used` writes and exposes completely symbolic guest-controlled
/// `avail.idx`, `avail.ring`, `avail.used_event`, and up to 3 descriptor table
/// slots (all other descriptor slots return an invalid zero-length descriptor
/// so CBMC unwind bounds stay small without constraining the 3 symbolic slots).
struct KaniArena {
    arena_len: usize,
    base: usize,
    avail_idx: u16,
    avail_head: u16,
    used_event: u16,
    desc0: [u8; VRING_DESC_SIZE],
    desc1: [u8; VRING_DESC_SIZE],
    desc2: [u8; VRING_DESC_SIZE],
    idx0: u16,
    idx1: u16,
    idx2: u16,
    last_used_slot: Cell<Option<usize>>,
    last_used_id: Cell<u32>,
    last_used_len: Cell<u32>,
    last_used_idx: Cell<u16>,
    fences: Cell<usize>,
}

impl KaniArena {
    fn new_single(avail_idx: u16, avail_head: u16, desc0: [u8; VRING_DESC_SIZE]) -> Self {
        Self {
            arena_len: TEST_ARENA_LEN,
            base: TEST_RING_BASE,
            avail_idx,
            avail_head,
            used_event: 0,
            desc0,
            desc1: [0; VRING_DESC_SIZE],
            desc2: [0; VRING_DESC_SIZE],
            idx0: avail_head,
            idx1: CHAIN_END,
            idx2: CHAIN_END,
            last_used_slot: Cell::new(None),
            last_used_id: Cell::new(0),
            last_used_len: Cell::new(0),
            last_used_idx: Cell::new(0),
            fences: Cell::new(0),
        }
    }

    fn new_three(
        avail_idx: u16,
        avail_head: u16,
        idx1: u16,
        idx2: u16,
        desc0: [u8; VRING_DESC_SIZE],
        desc1: [u8; VRING_DESC_SIZE],
        desc2: [u8; VRING_DESC_SIZE],
    ) -> Self {
        Self {
            arena_len: TEST_ARENA_LEN,
            base: TEST_RING_BASE,
            avail_idx,
            avail_head,
            used_event: 0,
            desc0,
            desc1,
            desc2,
            idx0: avail_head,
            idx1,
            idx2,
            last_used_slot: Cell::new(None),
            last_used_id: Cell::new(0),
            last_used_len: Cell::new(0),
            last_used_idx: Cell::new(0),
            fences: Cell::new(0),
        }
    }

    fn check_meta(&self, off: usize, len: usize) -> usize {
        let rel = off.checked_sub(self.base).expect("DMA underflow");
        let end = rel.checked_add(len).expect("DMA overflow");
        assert!(end <= VRING_QUEUE_META_SIZE, "DMA exceeded metadata slot");
        rel
    }
}

impl UntypedSliceOps for KaniArena {
    fn len(&self) -> usize {
        self.arena_len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        let rel = self.check_meta(off, dst.len());
        assert_eq!(dst.len(), VRING_DESC_SIZE, "expected 16-byte desc read");
        assert!(rel >= VRING_DESC_OFFSET);
        assert_eq!((rel - VRING_DESC_OFFSET) % VRING_DESC_SIZE, 0);
        let desc_idx = ((rel - VRING_DESC_OFFSET) / VRING_DESC_SIZE) as u16;
        assert!(usize::from(desc_idx) < VRING_QUEUE_SIZE);
        let src = if desc_idx == self.idx0 {
            &self.desc0
        } else if desc_idx == self.idx1 {
            &self.desc1
        } else if desc_idx == self.idx2 {
            &self.desc2
        } else {
            &[0u8; VRING_DESC_SIZE]
        };
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        let _ = self.check_meta(off, src.len());
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        let rel = self.check_meta(off, 2);
        assert_eq!(rel % 2, 0, "unaligned u16 DMA load");
        if rel == VRING_AVAIL_IDX_OFFSET {
            Ok(self.avail_idx)
        } else if rel == VRING_AVAIL_USED_EVENT_OFFSET {
            Ok(self.used_event)
        } else if rel >= VRING_AVAIL_RING_OFFSET
            && rel < VRING_AVAIL_RING_OFFSET + VRING_QUEUE_SIZE * 2
        {
            Ok(self.avail_head)
        } else {
            Ok(0)
        }
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        let rel = self.check_meta(off, 2);
        assert_eq!(rel % 2, 0, "unaligned u16 DMA store");
        if rel == VRING_USED_IDX_OFFSET {
            self.last_used_idx.set(val);
        }
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        let rel = self.check_meta(off, 4);
        assert_eq!(rel % 4, 0, "unaligned u32 DMA load");
        Ok(0)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        let rel = self.check_meta(off, 4);
        assert_eq!(rel % 4, 0, "unaligned u32 DMA store");
        assert!(rel >= VRING_USED_RING_OFFSET);
        assert!(rel < VRING_USED_RING_OFFSET + VRING_QUEUE_SIZE * VRING_USED_ELEM_SIZE);
        let slot = (rel - VRING_USED_RING_OFFSET) / VRING_USED_ELEM_SIZE;
        let elem_off = (rel - VRING_USED_RING_OFFSET) % VRING_USED_ELEM_SIZE;
        assert!(slot < VRING_QUEUE_SIZE);
        self.last_used_slot.set(Some(slot));
        if elem_off == 0 {
            self.last_used_id.set(val);
        } else {
            assert_eq!(elem_off, 4);
            self.last_used_len.set(val);
        }
        Ok(())
    }

    fn fence_seq_cst(&self) {
        self.fences.set(self.fences.get().wrapping_add(1));
    }
}

fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; VRING_DESC_SIZE] {
    let a = addr.to_le_bytes();
    let l = len.to_le_bytes();
    let f = flags.to_le_bytes();
    let n = next.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1], n[0],
        n[1],
    ]
}

fn fresh_ring() -> DeviceSplitRing {
    DeviceSplitRing {
        partition_id: 1,
        event_mask: 1,
        base_offset: TEST_RING_BASE,
        data_region: test_data_region(),
        last_avail_idx: 0,
        used_idx: 0,
        last_used_notified: 0,
        unchecked_used_publications: 0,
        num_in_flight: 0,
        chain_next: [CHAIN_END; VRING_QUEUE_SIZE],
        in_flight_desc: DescBitmap::new(),
        in_flight_head: DescBitmap::new(),
        dropped_chains: 0,
    }
}

/// Proves `need_event` wrap-around arithmetic is panic-free, matches the exact
/// Virtio 1.2 §2.7.10 modular half-open interval, and ring slot masking matches
/// modulo 256.
#[kani::proof]
fn proof_need_event_wrapping_arithmetic() {
    let new_idx: u16 = kani::any();
    let old_idx: u16 = kani::any();
    let event_idx: u16 = kani::any();

    let res = need_event(new_idx, old_idx, event_idx);
    // Exact equivalence: event_idx lies in modular interval [old_idx, new_idx).
    assert_eq!(
        res,
        event_idx.wrapping_sub(old_idx) < new_idx.wrapping_sub(old_idx)
    );

    if new_idx == old_idx {
        assert!(!res);
    }
    if new_idx == old_idx.wrapping_add(1) {
        assert_eq!(res, event_idx == old_idx);
    }

    let slot = usize::from(new_idx & VRING_RING_MASK);
    assert_eq!(slot, usize::from(new_idx) % VRING_QUEUE_SIZE);
    assert!(slot < VRING_QUEUE_SIZE);
}

/// Proves `ranges_overlap` is symmetric and exact for all non-empty half-open spans.
#[kani::proof]
fn proof_ranges_overlap_symmetry_and_exactness() {
    let a_start: usize = kani::any();
    let a_end: usize = kani::any();
    let b_start: usize = kani::any();
    let b_end: usize = kani::any();
    kani::assume(a_start < a_end && b_start < b_end);

    let ab = ranges_overlap(a_start, a_end, b_start, b_end);
    let ba = ranges_overlap(b_start, b_end, a_start, a_end);
    assert_eq!(ab, ba);

    let probe: usize = kani::any();
    let in_both = probe >= a_start && probe < a_end && probe >= b_start && probe < b_end;
    if in_both {
        assert!(ab);
    }
    if ab {
        let max_start = if a_start > b_start { a_start } else { b_start };
        let min_end = if a_end < b_end { a_end } else { b_end };
        assert!(max_start < min_end);
    }
}

/// Proves `RawDesc::decode` round-trips every 16-byte buffer and
/// `RawDesc::validate` is panic-free, overflow-free, and rejects every invalid
/// flag, zero length, overflowing span, OOB span, and out-of-range `next`.
#[kani::proof]
fn proof_raw_desc_decode_and_validate_safety() {
    let raw: [u8; VRING_DESC_SIZE] = kani::any();
    let idx: u16 = kani::any();
    let data_off: usize = kani::any();
    let data_len: usize = kani::any();
    let arena_len: usize = kani::any();

    let desc = RawDesc::decode(&raw);
    assert_eq!(encode_desc(desc.addr, desc.len, desc.flags, desc.next), raw);

    let region = ArenaRegion {
        offset: data_off,
        len: data_len,
    };
    match desc.validate(idx, region, arena_len) {
        Ok((validated, next)) => {
            assert_eq!(validated.flags & !VRING_DESC_F_ALLOWED, 0);
            assert_eq!(validated.flags & VRING_DESC_F_INDIRECT, 0);
            assert!(validated.len > 0);
            assert_eq!(validated.idx, idx);

            let data_end = data_off.checked_add(data_len).unwrap();
            let end_u64 = desc.addr.checked_add(u64::from(desc.len)).unwrap();
            let end = usize::try_from(end_u64).unwrap();
            assert_eq!(validated.offset, usize::try_from(desc.addr).unwrap());
            assert!(validated.offset >= data_off);
            assert!(end <= data_end);
            assert!(end <= arena_len);
            assert!(end <= STATIC_DMA_ARENA_SIZE);

            if (desc.flags & VRING_DESC_F_NEXT) != 0 {
                assert_eq!(next, Some(desc.next));
                assert!(usize::from(desc.next) < VRING_QUEUE_SIZE);
            } else {
                assert_eq!(next, None);
            }
        }
        Err(err) => match err {
            ChainError::IndirectUnsupported => assert_ne!(desc.flags & VRING_DESC_F_INDIRECT, 0),
            ChainError::InvalidFlags(f) => {
                assert_eq!(f, desc.flags);
                assert_ne!(f & !VRING_DESC_F_ALLOWED, 0);
                assert_eq!(f & VRING_DESC_F_INDIRECT, 0);
            }
            ChainError::ZeroLength => assert_eq!(desc.len, 0),
            ChainError::InvalidDescriptorIndex(n) => {
                assert_ne!(desc.flags & VRING_DESC_F_NEXT, 0);
                assert_eq!(n, desc.next);
                assert!(usize::from(n) >= VRING_QUEUE_SIZE);
            }
            ChainError::AddressOverflow | ChainError::OutOfBounds => {}
            ChainError::Cycle(_)
            | ChainError::ChainTooLong
            | ChainError::DescriptorAlreadyInFlight(_) => unreachable!(),
        },
    }
}

/// Proves `DeviceSplitRing::new` and `from_regions` reject invalid partition IDs,
/// event masks, unaligned/overflowing metadata slots, and empty/overlapping/OOB
/// data regions without panicking.
#[kani::proof]
fn proof_device_split_ring_new_layout_validation() {
    let partition_id: u16 = kani::any();
    let event_mask: u32 = kani::any();
    let base_offset: usize = kani::any();
    let data_off: usize = kani::any();
    let data_len: usize = kani::any();
    let ring_len: usize = kani::any();

    let data_region = ArenaRegion {
        offset: data_off,
        len: data_len,
    };
    if let Ok(ring) = DeviceSplitRing::new(partition_id, event_mask, base_offset, data_region) {
        assert_ne!(partition_id, 0);
        assert_ne!(event_mask, 0);
        assert_eq!(event_mask & !EV_ALL_VALID, 0);
        assert_eq!(base_offset % VRING_BASE_ALIGN, 0);
        let meta_end = base_offset.checked_add(VRING_QUEUE_META_SIZE).unwrap();
        assert!(meta_end <= STATIC_DMA_ARENA_SIZE);
        assert!(data_len > 0);
        let data_end = data_off.checked_add(data_len).unwrap();
        assert!(data_end <= STATIC_DMA_ARENA_SIZE);
        assert!(!ranges_overlap(base_offset, meta_end, data_off, data_end));
        assert_eq!(ring.num_in_flight(), 0);
        assert_eq!(ring.last_avail_idx(), 0);
        assert_eq!(ring.used_idx(), 0);
        assert_eq!(ring.dropped_chains(), 0);
    }

    let ring_region = ArenaRegion {
        offset: base_offset,
        len: ring_len,
    };
    if let Ok(ring) =
        DeviceSplitRing::from_regions(partition_id, event_mask, ring_region, data_region)
    {
        assert!(ring_len >= VRING_QUEUE_META_SIZE);
        let ring_end = base_offset.checked_add(ring_len).unwrap();
        assert!(ring_end <= STATIC_DMA_ARENA_SIZE);
        assert_eq!(ring.base_offset(), base_offset);
    }
}

/// Proves `DescBitmap` never panics on out-of-range indices and maintains exact
/// single-bit isolation for `insert` / `remove`.
#[kani::proof]
fn proof_desc_bitmap_operations() {
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    let mut bm = DescBitmap::new();

    if usize::from(a) >= VRING_QUEUE_SIZE {
        assert!(!bm.contains(a));
        return;
    }

    assert!(!bm.contains(a));
    bm.insert(a);
    assert!(bm.contains(a));
    if b != a {
        assert!(!bm.contains(b));
    }
    bm.remove(a);
    assert!(!bm.contains(a));
}

/// Proves `pop_avail_into` handles completely arbitrary wrapping `avail.idx`,
/// `last_avail_idx`, `head`, `num_in_flight`, and single-descriptor bytes
/// without panics, overflow, OOB DMA accesses, or invalid acceptance.
#[kani::proof]
#[kani::unwind(3)]
fn proof_pop_avail_hostile_indices_and_single_desc() {
    let last_avail: u16 = kani::any();
    let avail_idx: u16 = kani::any();
    let head: u16 = kani::any();
    let init_in_flight: u16 = kani::any();
    let raw_desc: [u8; VRING_DESC_SIZE] = kani::any();
    kani::assume(usize::from(init_in_flight) <= VRING_QUEUE_SIZE);

    let mut ring = fresh_ring();
    ring.last_avail_idx = last_avail;
    ring.num_in_flight = init_in_flight;
    let max_pending = VRING_QUEUE_SIZE - usize::from(init_in_flight);
    let arena = KaniArena::new_single(avail_idx, head, raw_desc);
    let mut chain = DescriptorChain::new();

    let pending = avail_idx.wrapping_sub(last_avail);
    let decoded = RawDesc::decode(&raw_desc);
    let res = ring.pop_avail_into(&arena, &mut chain);

    match res {
        Ok(false) => {
            assert_eq!(pending, 0);
            assert!(chain.is_empty());
            assert_eq!(ring.num_in_flight(), init_in_flight);
            assert_eq!(ring.last_avail_idx(), last_avail);
        }
        Ok(true) => {
            assert!(pending > 0 && usize::from(pending) <= max_pending);
            assert!(usize::from(head) < VRING_QUEUE_SIZE);
            assert_eq!(chain.head(), head);
            assert_eq!(chain.len(), 1);
            assert_eq!(ring.num_in_flight(), init_in_flight + 1);
            assert!(ring.is_head_in_flight(head));
            assert!(ring.is_desc_in_flight(head));
            assert_eq!(ring.last_avail_idx(), last_avail.wrapping_add(1));

            let d = chain.get(0).unwrap();
            assert_eq!(d.flags & !VRING_DESC_F_ALLOWED, 0);
            assert_eq!(d.flags & VRING_DESC_F_NEXT, 0);
            assert!(d.len > 0);
            assert!(d.offset >= TEST_DATA_OFFSET);
            let end = d.offset.checked_add(d.len as usize).unwrap();
            assert!(end <= TEST_DATA_OFFSET + TEST_DATA_LEN);
        }
        Err(DeviceRingError::InvalidAvailIndex {
            expected_max,
            observed,
        }) => {
            assert_eq!(observed, avail_idx);
            assert_eq!(expected_max, last_avail.wrapping_add(max_pending as u16));
            assert!(usize::from(pending) > max_pending);
            assert!(chain.is_empty());
            assert_eq!(ring.num_in_flight(), init_in_flight);
            assert_eq!(ring.last_avail_idx(), last_avail);
        }
        Err(DeviceRingError::MalformedChain {
            head: err_head,
            error,
        }) => {
            assert_eq!(err_head, head);
            assert!(pending > 0 && usize::from(pending) <= max_pending);
            assert!(chain.is_empty());
            assert_eq!(ring.num_in_flight(), init_in_flight);
            assert_eq!(ring.dropped_chains(), 1);
            assert_eq!(ring.last_avail_idx(), last_avail.wrapping_add(1));
            if usize::from(head) >= VRING_QUEUE_SIZE {
                assert_eq!(error, ChainError::InvalidDescriptorIndex(head));
            } else if (decoded.flags & VRING_DESC_F_NEXT) != 0 && decoded.next == head {
                // Could fail earlier due to flags/len/bounds, otherwise must be Cycle.
                let valid = decoded
                    .validate(head, test_data_region(), TEST_ARENA_LEN)
                    .is_ok();
                if valid {
                    assert_eq!(error, ChainError::Cycle(head));
                }
            }
        }
        Err(_) => unreachable!(),
    }
}

/// Proves `pop_avail_into` rejects cycles (self-loop, 2-cycle, 3-cycle) and
/// already-in-flight descriptor aliasing with zero partial state mutation, and
/// that completing a valid chain releases every descriptor cleanly.
#[kani::proof]
#[kani::unwind(5)]
fn proof_pop_avail_chain_cycle_and_alias_rejection() {
    let idx0: u16 = kani::any();
    let idx1: u16 = kani::any();
    let idx2: u16 = kani::any();
    kani::assume(usize::from(idx0) < VRING_QUEUE_SIZE);
    kani::assume(usize::from(idx1) < VRING_QUEUE_SIZE && idx1 != idx0);
    kani::assume(usize::from(idx2) < VRING_QUEUE_SIZE && idx2 != idx0 && idx2 != idx1);

    let len0: u32 = kani::any();
    let flags0: u16 = kani::any();
    let next0: u16 = kani::any();
    let flags1: u16 = kani::any();
    let next1: u16 = kani::any();
    let flags2: u16 = kani::any();
    let next2: u16 = kani::any();
    let busy_idx1: bool = kani::any();

    let d0 = encode_desc(TEST_DATA_OFFSET as u64, len0, flags0, next0);
    let d1 = encode_desc(TEST_DATA_OFFSET as u64 + 64, 64, flags1, next1);
    let d2 = encode_desc(TEST_DATA_OFFSET as u64 + 128, 64, flags2, next2);

    let mut ring = fresh_ring();
    if busy_idx1 {
        // Pre-mark idx1 as belonging to an existing in-flight single-desc chain.
        ring.in_flight_desc.insert(idx1);
        ring.in_flight_head.insert(idx1);
        ring.num_in_flight = 1;
    }
    let before_in_flight = ring.num_in_flight();

    let arena = KaniArena::new_three(1, idx0, idx1, idx2, d0, d1, d2);
    let mut chain = DescriptorChain::new();
    let res = ring.pop_avail_into(&arena, &mut chain);

    match res {
        Ok(true) => {
            assert!(chain.len() >= 1 && chain.len() <= 3);
            assert_eq!(chain.head(), idx0);
            assert_eq!(ring.num_in_flight(), before_in_flight + 1);
            assert!(ring.is_head_in_flight(idx0));
            let s = chain.as_slice();
            let accepted_len = s.len();
            let mut accepted_idxs = [0u16; 3];
            let mut i = 0;
            while i < accepted_len {
                let d_idx = s[i].idx;
                accepted_idxs[i] = d_idx;
                assert!(ring.is_desc_in_flight(d_idx));
                if busy_idx1 {
                    assert_ne!(d_idx, idx1);
                }
                i += 1;
            }
            // Completing the chain must release every newly committed descriptor.
            let new_idx = ring.complete_used_deferred(&arena, idx0, 12).unwrap();
            assert_eq!(new_idx, 1);
            assert_eq!(ring.num_in_flight(), before_in_flight);
            assert!(!ring.is_head_in_flight(idx0));
            let mut j = 0;
            while j < accepted_len {
                assert!(!ring.is_desc_in_flight(accepted_idxs[j]));
                j += 1;
            }
            if busy_idx1 {
                assert!(ring.is_head_in_flight(idx1));
                assert!(ring.is_desc_in_flight(idx1));
            }
        }
        Err(DeviceRingError::MalformedChain { head, error: _ }) => {
            assert_eq!(head, idx0);
            assert!(chain.is_empty());
            assert_eq!(ring.num_in_flight(), before_in_flight);
            assert_eq!(ring.dropped_chains(), 1);
            assert!(!ring.is_head_in_flight(idx0));
            assert!(!ring.is_desc_in_flight(idx0));
            assert_eq!(ring.is_desc_in_flight(idx1), busy_idx1);
            assert!(!ring.is_desc_in_flight(idx2));
        }
        Ok(false) | Err(_) => unreachable!(),
    }
}

/// Proves `complete_used_deferred` rejects non-in-flight / out-of-range heads,
/// wraps `used.idx`, saturates `unchecked_used_publications` at `65_536`, and
/// forces `should_notify_used` to `true` once saturated regardless of `used_event`.
#[kani::proof]
#[kani::unwind(3)]
fn proof_complete_used_wrap_and_saturation() {
    let head: u16 = kani::any();
    let bad_head: u16 = kani::any();
    let start_used_idx: u16 = kani::any();
    let start_unchecked: u32 = kani::any();
    let used_event: u16 = kani::any();
    let written_len: u32 = kani::any();
    kani::assume(usize::from(head) < VRING_QUEUE_SIZE);
    kani::assume(bad_head != head);

    let mut ring = fresh_ring();
    ring.used_idx = start_used_idx;
    ring.last_used_notified = start_used_idx;
    ring.unchecked_used_publications = start_unchecked;
    ring.in_flight_desc.insert(head);
    ring.in_flight_head.insert(head);
    ring.num_in_flight = 1;

    let mut arena = KaniArena::new_single(0, head, [0; VRING_DESC_SIZE]);
    arena.used_event = used_event;

    assert_eq!(
        ring.complete_used_deferred(&arena, bad_head, written_len),
        Err(DeviceRingError::NotInFlight(bad_head))
    );
    assert_eq!(ring.used_idx(), start_used_idx);
    assert_eq!(ring.num_in_flight(), 1);

    let new_idx = ring
        .complete_used_deferred(&arena, head, written_len)
        .unwrap();
    assert_eq!(new_idx, start_used_idx.wrapping_add(1));
    assert_eq!(ring.used_idx(), new_idx);
    assert_eq!(ring.num_in_flight(), 0);
    assert!(!ring.is_head_in_flight(head));
    assert!(!ring.is_desc_in_flight(head));
    assert_eq!(
        ring.unchecked_used_publications(),
        start_unchecked.saturating_add(1).min(FULL_IDX_WRAP)
    );
    assert_eq!(
        arena.last_used_slot.get(),
        Some(usize::from(start_used_idx & VRING_RING_MASK))
    );
    assert_eq!(arena.last_used_id.get(), u32::from(head));
    assert_eq!(arena.last_used_len.get(), written_len);
    assert_eq!(arena.last_used_idx.get(), new_idx);

    if ring.unchecked_used_publications() >= FULL_IDX_WRAP {
        assert!(ring
            .should_notify_used(&arena, start_used_idx, new_idx)
            .unwrap());
    }
}

/// Proves `VirtioBlkReqHdr::decode` round-trips all 16-byte inputs and
/// `VolumeExtent::{new, translate, overlaps}` never panics or overflows.
#[kani::proof]
fn proof_virtio_blk_hdr_and_volume_extent() {
    let raw: [u8; 16] = kani::any();
    let hdr = VirtioBlkReqHdr::decode(&raw);
    assert_eq!(hdr.encode(), raw);

    let dev_id: u16 = kani::any();
    let start: u64 = kani::any();
    let num: u64 = kani::any();
    let guest_sec: u64 = kani::any();
    let req_secs: u64 = kani::any();

    if let Ok(ext) = VolumeExtent::new(dev_id, start, num) {
        assert!(num > 0);
        assert_eq!(start % VIRTIO_BLK_SECTORS_PER_BLOCK, 0);
        assert_eq!(num % VIRTIO_BLK_SECTORS_PER_BLOCK, 0);
        assert!(start.checked_add(num).is_some());

        if let Ok(loc) = ext.translate(guest_sec, req_secs) {
            assert!(req_secs > 0);
            assert_eq!(loc.device_id, dev_id);
            let guest_end = guest_sec.checked_add(req_secs).unwrap();
            assert!(guest_end <= num);
            assert_eq!(loc.sector, start.checked_add(guest_sec).unwrap());
            assert!(loc.sector.checked_add(req_secs).is_some());
        }
    }
}
