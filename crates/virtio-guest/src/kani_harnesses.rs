//! Bounded Kani proof harnesses for [`SplitRing`] descriptor index safety and
//! double-free prevention (`VG40`, design §4.3).
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are
//! completely unaffected.

use core::cell::Cell;

use frame_api::{FrameError, UntypedSliceOps};

use super::{
    validate_base_offset, Desc, SplitRing, VirtioError, AVAIL_IDX_OFFSET, AVAIL_RING_OFFSET,
    AVAIL_USED_EVENT_OFFSET, CHAIN_END, DESC_SIZE, DESC_TABLE_OFFSET, DESC_TABLE_SIZE,
    QUEUE_BASE_ALIGN, QUEUE_META_SIZE, QUEUE_SIZE, RING_MASK, USED_AVAIL_EVENT_OFFSET,
    USED_ELEM_SIZE, USED_IDX_OFFSET, USED_RING_OFFSET, VRING_DESC_F_NEXT,
};

/// Constant initial free list (`0 -> 1 -> ... -> 255 -> CHAIN_END`) used by
/// harnesses whose focus is post-init safety so CBMC does not re-unwind the
/// 255-iteration init loop in every harness.
/// [`proof_new_initializes_valid_free_list`] verifies `SplitRing::new` matches it.
const INITIAL_FREE_LIST: [u16; QUEUE_SIZE] = {
    let mut list = [CHAIN_END; QUEUE_SIZE];
    let mut i = 0;
    while i + 1 < QUEUE_SIZE {
        list[i] = (i + 1) as u16;
        i += 1;
    }
    list
};

fn fresh_ring(base_offset: usize) -> SplitRing {
    SplitRing {
        base_offset,
        free_list: INITIAL_FREE_LIST,
        chain_next: [CHAIN_END; QUEUE_SIZE],
        in_use: [false; QUEUE_SIZE],
        in_flight: [false; QUEUE_SIZE],
        published: [false; QUEUE_SIZE],
        free_head: 0,
        free_count: QUEUE_SIZE,
        num_in_flight: 0,
        avail_idx: 0,
        last_avail_notified: 0,
        unchecked_avail_pushes: 0,
        last_used_idx: 0,
    }
}

/// Minimal `#![no_std]`, zero-`unsafe` DMA model for Kani harnesses.
///
/// Tracks `avail` writes and lets `used` fields (written by the untrusted device)
/// be completely symbolic so every harness proves safety against hostile device DMA.
/// Every access asserts strict intra-slot bounds and alignment.
struct KaniDma {
    base: usize,
    used_idx: u16,
    used_elem_id: u32,
    used_elem_len: u32,
    avail_event: u16,
    last_avail_slot: Cell<Option<usize>>,
    last_avail_head: Cell<u16>,
    avail_idx: Cell<u16>,
    used_event: Cell<u16>,
    last_desc_off: Cell<Option<usize>>,
}

impl KaniDma {
    fn new(base: usize, used_idx: u16, used_elem_id: u32, used_elem_len: u32) -> Self {
        Self {
            base,
            used_idx,
            used_elem_id,
            used_elem_len,
            avail_event: 0,
            last_avail_slot: Cell::new(None),
            last_avail_head: Cell::new(0),
            avail_idx: Cell::new(0),
            used_event: Cell::new(0),
            last_desc_off: Cell::new(None),
        }
    }

    fn check_range(&self, off: usize, len: usize) -> Result<usize, FrameError> {
        let rel = off.checked_sub(self.base).ok_or(FrameError::OutOfBounds)?;
        let end = rel.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        assert!(
            end <= QUEUE_META_SIZE,
            "DMA access exceeded queue metadata slot"
        );
        Ok(rel)
    }
}

impl UntypedSliceOps for KaniDma {
    fn len(&self) -> usize {
        self.base.saturating_add(QUEUE_META_SIZE)
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        let rel = self.check_range(off, dst.len())?;
        assert!(rel + dst.len() <= QUEUE_META_SIZE);
        for b in dst.iter_mut() {
            *b = 0;
        }
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        let rel = self.check_range(off, src.len())?;
        assert!(rel + src.len() <= QUEUE_META_SIZE);
        if src.len() == DESC_SIZE
            && rel >= DESC_TABLE_OFFSET
            && rel < DESC_TABLE_OFFSET + DESC_TABLE_SIZE
        {
            assert_eq!(rel % DESC_SIZE, 0);
            self.last_desc_off.set(Some(rel));
        }
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        let rel = self.check_range(off, 2)?;
        assert_eq!(rel % 2, 0, "unaligned u16 DMA load");
        if rel == USED_IDX_OFFSET {
            Ok(self.used_idx)
        } else if rel == USED_AVAIL_EVENT_OFFSET {
            Ok(self.avail_event)
        } else if rel == AVAIL_IDX_OFFSET {
            Ok(self.avail_idx.get())
        } else if rel >= AVAIL_RING_OFFSET && rel < AVAIL_RING_OFFSET + QUEUE_SIZE * 2 {
            Ok(self.last_avail_head.get())
        } else {
            Ok(0)
        }
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        let rel = self.check_range(off, 2)?;
        assert_eq!(rel % 2, 0, "unaligned u16 DMA store");
        if rel == AVAIL_IDX_OFFSET {
            self.avail_idx.set(val);
        } else if rel == AVAIL_USED_EVENT_OFFSET {
            self.used_event.set(val);
        } else if rel >= AVAIL_RING_OFFSET && rel < AVAIL_RING_OFFSET + QUEUE_SIZE * 2 {
            let slot = (rel - AVAIL_RING_OFFSET) / 2;
            assert!(slot < QUEUE_SIZE);
            self.last_avail_slot.set(Some(slot));
            self.last_avail_head.set(val);
        }
        Ok(())
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        let rel = self.check_range(off, 4)?;
        assert_eq!(rel % 4, 0, "unaligned u32 DMA load");
        if rel >= USED_RING_OFFSET && rel < USED_RING_OFFSET + QUEUE_SIZE * USED_ELEM_SIZE {
            let elem_rel = (rel - USED_RING_OFFSET) % USED_ELEM_SIZE;
            if elem_rel == 0 {
                Ok(self.used_elem_id)
            } else {
                Ok(self.used_elem_len)
            }
        } else {
            Ok(0)
        }
    }

    fn store_u32_release(&self, off: usize, _val: u32) -> Result<(), FrameError> {
        let rel = self.check_range(off, 4)?;
        assert_eq!(rel % 4, 0, "unaligned u32 DMA store");
        Ok(())
    }

    fn fence_seq_cst(&self) {}
}

/// Base case: `SplitRing::new` produces a valid, duplicate-free 256-node free list
/// and clean initial bitmaps/counters for every valid `base_offset`.
#[kani::proof]
fn proof_new_initializes_valid_free_list() {
    let base_offset: usize = kani::any();
    match SplitRing::new(base_offset) {
        Ok(ring) => {
            assert_eq!(base_offset % QUEUE_BASE_ALIGN, 0);
            assert!(base_offset.checked_add(QUEUE_META_SIZE).is_some());
            assert_eq!(ring.base_offset(), base_offset);
            assert_eq!(ring.free_head, 0);
            assert_eq!(ring.free_count, QUEUE_SIZE);
            assert_eq!(ring.num_in_flight, 0);

            // Spot-check every slot matches the exact acyclic chain 0 -> 1 -> ... -> 255 -> CHAIN_END.
            let probe: usize = kani::any();
            kani::assume(probe < QUEUE_SIZE);
            let expected_next = if probe + 1 < QUEUE_SIZE {
                (probe + 1) as u16
            } else {
                CHAIN_END
            };
            assert_eq!(ring.free_list[probe], expected_next);
            assert_eq!(ring.chain_next[probe], CHAIN_END);
            assert!(!ring.in_use[probe]);
            assert!(!ring.in_flight[probe]);
            assert!(!ring.published[probe]);
        }
        Err(VirtioError::InvalidQueueLayout) => {
            assert!(
                base_offset % QUEUE_BASE_ALIGN != 0
                    || base_offset.checked_add(QUEUE_META_SIZE).is_none()
            );
        }
        Err(_) => unreachable!("SplitRing::new must only fail with InvalidQueueLayout"),
    }
}

/// Descriptor index masking (`idx & 0xFF < 256`), `desc_offset`, and
/// `read_avail_ring_entry` safety across all `idx: u16` and `base_offset: usize`.
#[kani::proof]
#[kani::unwind(1)]
fn proof_ring_slot_mask_and_desc_offset_bounds() {
    let idx: u16 = kani::any();
    let base_offset: usize = kani::any();

    let slot = usize::from(idx & RING_MASK);
    assert!(slot < QUEUE_SIZE);
    assert_eq!(slot, usize::from(idx) % QUEUE_SIZE);

    if validate_base_offset(base_offset).is_ok() {
        let ring = fresh_ring(base_offset);
        let dma = KaniDma::new(base_offset, 0, 0, 0);

        let _ = ring.read_avail_ring_entry(&dma, idx).unwrap();

        match ring.desc_offset(idx) {
            Ok(off) => {
                assert!(usize::from(idx) < QUEUE_SIZE);
                assert!(off >= base_offset + DESC_TABLE_OFFSET);
                assert!(off + DESC_SIZE <= base_offset + DESC_TABLE_OFFSET + DESC_TABLE_SIZE);
                assert_eq!((off - base_offset) % DESC_SIZE, 0);
            }
            Err(VirtioError::InvalidDescriptorIndex(bad)) => {
                assert_eq!(bad, idx);
                assert!(usize::from(idx) >= QUEUE_SIZE);
            }
            Err(_) => unreachable!("desc_offset must only fail with InvalidDescriptorIndex"),
        }

        if usize::from(idx) >= QUEUE_SIZE {
            assert!(!ring.is_in_use(idx));
            assert!(!ring.is_in_flight(idx));
            assert!(!ring.is_published(idx));
        }
    } else {
        assert!(
            base_offset % QUEUE_BASE_ALIGN != 0
                || base_offset.checked_add(QUEUE_META_SIZE).is_none()
        );
    }
}

/// Inductive step for `free_desc(idx)` over an arbitrary symbolic `idx: u16` and
/// symbolic descriptor state: rejects out-of-range, already-free (double free), and
/// in-flight descriptors without modifying state; on valid free, prevents an
/// immediate second free and preserves conservation.
#[kani::proof]
#[kani::unwind(1)]
fn proof_free_desc_rejects_invalid_double_free_and_in_flight() {
    let idx: u16 = kani::any();
    let free_count_before: usize = kani::any();
    kani::assume(free_count_before <= QUEUE_SIZE);

    let free_head_before: u16 = kani::any();
    kani::assume(free_head_before == CHAIN_END || usize::from(free_head_before) < QUEUE_SIZE);

    let mut ring = fresh_ring(0);
    ring.free_count = free_count_before;
    ring.free_head = free_head_before;

    let sym_in_use: bool = kani::any();
    let sym_in_flight: bool = kani::any();
    // Invariant: in-flight descriptors are always allocated.
    kani::assume(!sym_in_flight || sym_in_use);

    if usize::from(idx) < QUEUE_SIZE {
        let i = idx as usize;
        ring.in_use[i] = sym_in_use;
        ring.in_flight[i] = sym_in_flight;
        if sym_in_use {
            // Invariant: at least one descriptor is allocated -> free_count < QUEUE_SIZE.
            kani::assume(free_count_before < QUEUE_SIZE);
        }
    }

    let res = ring.free_desc(idx);

    if usize::from(idx) >= QUEUE_SIZE {
        assert_eq!(res, Err(VirtioError::InvalidDescriptorIndex(idx)));
        assert_eq!(ring.free_count, free_count_before);
        assert_eq!(ring.free_head, free_head_before);
    } else if !sym_in_use {
        assert_eq!(res, Err(VirtioError::DoubleFree(idx)));
        assert_eq!(ring.free_count, free_count_before);
        assert_eq!(ring.free_head, free_head_before);
        assert!(!ring.in_use[idx as usize]);
    } else if sym_in_flight {
        assert_eq!(res, Err(VirtioError::DescriptorInFlight(idx)));
        assert_eq!(ring.free_count, free_count_before);
        assert_eq!(ring.free_head, free_head_before);
        assert!(ring.in_use[idx as usize]);
        assert!(ring.in_flight[idx as usize]);
    } else {
        assert_eq!(res, Ok(()));
        assert_eq!(ring.free_count, free_count_before + 1);
        assert_eq!(ring.free_head, idx);
        assert!(!ring.in_use[idx as usize]);
        assert_eq!(ring.free_list[idx as usize], free_head_before);
        assert_eq!(ring.chain_next[idx as usize], CHAIN_END);

        // Immediately freeing the same descriptor again must fail with DoubleFree.
        assert_eq!(ring.free_desc(idx), Err(VirtioError::DoubleFree(idx)));
        assert_eq!(ring.free_count, free_count_before + 1);
        assert_eq!(ring.free_head, idx);
    }
}

/// Inductive step for `alloc_desc()` over an arbitrary symbolic free-list head and
/// count: returns `QueueFull` iff exhausted; otherwise returns a valid index
/// `< QUEUE_SIZE`, marks it allocated (so it cannot be freed twice or re-allocated),
/// unlinks it from the free list, and preserves conservation.
#[kani::proof]
#[kani::unwind(1)]
fn proof_alloc_desc_inductive_safety() {
    let free_count_before: usize = kani::any();
    kani::assume(free_count_before <= QUEUE_SIZE);

    let free_head_before: u16 = kani::any();
    let next_free: u16 = kani::any();
    if free_count_before == 0 {
        kani::assume(free_head_before == CHAIN_END);
    } else {
        kani::assume(usize::from(free_head_before) < QUEUE_SIZE);
        // No self-loop at the free-list head.
        kani::assume(
            next_free == CHAIN_END
                || (usize::from(next_free) < QUEUE_SIZE && next_free != free_head_before),
        );
    }

    let mut ring = fresh_ring(0);
    ring.free_count = free_count_before;
    ring.free_head = free_head_before;
    if free_count_before > 0 {
        let i = free_head_before as usize;
        ring.free_list[i] = next_free;
        ring.in_use[i] = false;
        ring.in_flight[i] = false;
        ring.published[i] = false;
    }

    match ring.alloc_desc() {
        Ok(idx) => {
            assert!(free_count_before > 0);
            assert!(usize::from(idx) < QUEUE_SIZE);
            assert_eq!(idx, free_head_before);
            assert!(ring.in_use[idx as usize]);
            assert!(!ring.in_flight[idx as usize]);
            assert!(!ring.published[idx as usize]);
            assert_eq!(ring.free_list[idx as usize], CHAIN_END);
            assert_eq!(ring.chain_next[idx as usize], CHAIN_END);
            assert_eq!(ring.free_head, next_free);
            assert_eq!(ring.free_count, free_count_before - 1);
            // Newly allocated descriptor cannot be confused with the new head (no duplicate).
            assert_ne!(ring.free_head, idx);
        }
        Err(VirtioError::QueueFull) => {
            assert_eq!(free_count_before, 0);
            assert_eq!(ring.free_count, 0);
            assert_eq!(ring.free_head, CHAIN_END);
        }
        Err(_) => unreachable!("alloc_desc must only fail with QueueFull"),
    }
}

/// Multi-step symbolic sequence of 4 arbitrary `alloc_desc` / `free_desc(sym_idx)`
/// operations proving conservation (`free_count + allocated == QUEUE_SIZE`),
/// index bounds (`< 256`), clean rejection of invalid/duplicate frees, and zero
/// duplicate descriptor indices in the free-list prefix touched by the sequence.
#[kani::proof]
#[kani::unwind(5)]
fn proof_alloc_free_sequence_conservation_and_no_duplicates() {
    let mut ring = fresh_ring(0);
    let mut allocated = 0usize;

    for _ in 0..4 {
        let do_alloc: bool = kani::any();
        let old_free = ring.free_count;
        let old_head = ring.free_head;

        if do_alloc {
            let idx = ring.alloc_desc().unwrap();
            assert!(usize::from(idx) < QUEUE_SIZE);
            assert_eq!(idx, old_head);
            assert!(ring.in_use[idx as usize]);
            assert!(!ring.in_flight[idx as usize]);
            assert_eq!(ring.free_count, old_free - 1);
            allocated += 1;
        } else {
            let target: u16 = kani::any();
            let was_in_use = ring.is_in_use(target);

            match ring.free_desc(target) {
                Ok(()) => {
                    assert!(usize::from(target) < QUEUE_SIZE);
                    assert!(was_in_use);
                    assert!(!ring.in_use[target as usize]);
                    assert_eq!(ring.free_head, target);
                    assert_eq!(ring.free_count, old_free + 1);
                    allocated -= 1;
                }
                Err(VirtioError::InvalidDescriptorIndex(bad)) => {
                    assert_eq!(bad, target);
                    assert!(usize::from(target) >= QUEUE_SIZE);
                    assert_eq!(ring.free_count, old_free);
                    assert_eq!(ring.free_head, old_head);
                }
                Err(VirtioError::DoubleFree(dup)) => {
                    assert_eq!(dup, target);
                    assert!(usize::from(target) < QUEUE_SIZE);
                    assert!(!was_in_use);
                    assert_eq!(ring.free_count, old_free);
                    assert_eq!(ring.free_head, old_head);
                }
                Err(_) => unreachable!("unexpected error from free_desc"),
            }
        }

        assert_eq!(ring.free_count + allocated, QUEUE_SIZE);
    }

    // Draining up to 4 entries from the free list yields strictly distinct indices
    // `< QUEUE_SIZE`, none of which are marked `in_use`.
    let mut popped = [CHAIN_END; 4];
    for i in 0..4 {
        let idx = ring.alloc_desc().unwrap();
        assert!(usize::from(idx) < QUEUE_SIZE);
        popped[i] = idx;
        for j in 0..i {
            assert_ne!(popped[j], idx, "duplicate descriptor popped from free list");
        }
    }
}

/// Validates `write_desc` index safety, state checks, DMA slot bounds, and
/// private shadow `chain_next` sanitization for arbitrary symbolic `Desc` inputs.
#[kani::proof]
#[kani::unwind(1)]
fn proof_write_desc_index_and_state_validation() {
    let dma = KaniDma::new(0, 0, 0, 0);
    let mut ring = fresh_ring(0);

    let alloc_idx = ring.alloc_desc().unwrap();
    assert!(usize::from(alloc_idx) < QUEUE_SIZE);

    let mark_in_flight: bool = kani::any();
    if mark_in_flight {
        ring.in_flight[alloc_idx as usize] = true;
    }

    let idx: u16 = kani::any();
    let desc = Desc {
        addr: kani::any(),
        len: kani::any(),
        flags: kani::any(),
        next: kani::any(),
    };

    let res = ring.write_desc(&dma, idx, desc);

    if usize::from(idx) >= QUEUE_SIZE {
        assert_eq!(res, Err(VirtioError::InvalidDescriptorIndex(idx)));
    } else if !ring.in_use[idx as usize] {
        assert_eq!(res, Err(VirtioError::DescriptorNotInUse(idx)));
    } else if ring.in_flight[idx as usize] {
        assert_eq!(res, Err(VirtioError::DescriptorInFlight(idx)));
    } else if (desc.flags & VRING_DESC_F_NEXT) != 0 && usize::from(desc.next) >= QUEUE_SIZE {
        assert_eq!(res, Err(VirtioError::InvalidDescriptorIndex(desc.next)));
    } else {
        assert_eq!(res, Ok(()));
        let next_shadow = ring.chain_next[idx as usize];
        assert!(next_shadow == CHAIN_END || usize::from(next_shadow) < QUEUE_SIZE);
        if (desc.flags & VRING_DESC_F_NEXT) != 0 {
            assert_eq!(next_shadow, desc.next);
        } else {
            assert_eq!(next_shadow, CHAIN_END);
        }
        assert!(dma.last_desc_off.get().is_some());
    }
}

/// Validates `push_avail` and `pop_used` against arbitrary symbolic `avail_idx`,
/// hostile device `used.idx`, `used_elem.id`, and `used_elem.len`, proving modular
/// ring slot safety (`idx & 0xFF < 256`), rejection of invalid/unpublished/in-flight
/// descriptors, and no double free after completion.
#[kani::proof]
#[kani::unwind(2)]
fn proof_push_avail_and_pop_used_hostile_dma() {
    let start_avail: u16 = kani::any();
    let used_idx: u16 = kani::any();
    let raw_used_id: u32 = kani::any();
    let raw_used_len: u32 = kani::any();

    let dma = KaniDma::new(0, used_idx, raw_used_id, raw_used_len);
    let mut ring = fresh_ring(0);
    ring.avail_idx = start_avail;
    ring.last_used_idx = start_avail;

    let head = ring.alloc_desc().unwrap();
    assert_eq!(head, 0);

    // Valid push writes strictly into `avail.ring[start_avail & 0xFF]`.
    let new_idx = ring.push_avail(&dma, head).unwrap();
    assert_eq!(new_idx, start_avail.wrapping_add(1));
    let written_slot = dma.last_avail_slot.get().unwrap();
    assert!(written_slot < QUEUE_SIZE);
    assert_eq!(written_slot, usize::from(start_avail & RING_MASK));
    assert_eq!(dma.last_avail_head.get(), head);
    assert_eq!(ring.num_in_flight(), 1);
    assert!(ring.is_in_flight(head));
    assert!(ring.is_published(head));

    // In-flight descriptor cannot be freed or re-published.
    assert_eq!(
        ring.free_desc(head),
        Err(VirtioError::DescriptorInFlight(head))
    );
    assert_eq!(
        ring.push_avail(&dma, head),
        Err(VirtioError::DescriptorInFlight(head))
    );

    // `pop_used` against completely symbolic hostile device `used` ring.
    let pending = used_idx.wrapping_sub(start_avail);
    let pop_res = ring.pop_used(&dma);

    if pending == 0 {
        assert_eq!(pop_res, Ok(None));
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(head));
    } else if pending > 1 {
        assert_eq!(
            pop_res,
            Err(VirtioError::InvalidUsedIndex {
                expected_max: start_avail.wrapping_add(1),
                observed: used_idx,
            })
        );
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(head));
    } else if raw_used_id >= QUEUE_SIZE as u32 {
        assert_eq!(
            pop_res,
            Err(VirtioError::InvalidUsedDescriptorId(raw_used_id))
        );
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(head));
    } else if raw_used_id as u16 != head {
        assert_eq!(
            pop_res,
            Err(VirtioError::UnpublishedUsedDescriptor(raw_used_id as u16))
        );
        assert_eq!(ring.num_in_flight(), 1);
        assert!(ring.is_published(head));
    } else {
        let elem = pop_res.unwrap().unwrap();
        assert_eq!(elem.id, head);
        assert!(usize::from(elem.id) < QUEUE_SIZE);
        assert_eq!(elem.len, raw_used_len);
        assert_eq!(ring.num_in_flight(), 0);
        assert!(!ring.is_in_flight(head));
        assert!(!ring.is_published(head));
        assert_eq!(ring.last_used_idx(), start_avail.wrapping_add(1));

        // Freeing succeeds exactly once; second free is rejected as DoubleFree.
        assert_eq!(ring.free_desc(head), Ok(()));
        assert_eq!(ring.free_desc(head), Err(VirtioError::DoubleFree(head)));
        assert_eq!(ring.free_count(), QUEUE_SIZE);
    }
}

/// Validates `push_avail` rejects any out-of-range or unallocated head without
/// mutating ring state.
#[kani::proof]
#[kani::unwind(1)]
fn proof_push_avail_rejects_invalid_and_free_heads() {
    let dma = KaniDma::new(0, 0, 0, 0);
    let mut ring = fresh_ring(0);
    let probe: u16 = kani::any();

    if usize::from(probe) >= QUEUE_SIZE {
        assert_eq!(
            ring.push_avail(&dma, probe),
            Err(VirtioError::InvalidDescriptorIndex(probe))
        );
    } else {
        assert_eq!(
            ring.push_avail(&dma, probe),
            Err(VirtioError::DescriptorNotInUse(probe))
        );
    }
    assert_eq!(ring.num_in_flight(), 0);
    assert_eq!(ring.avail_idx(), 0);
    assert_eq!(ring.free_count(), QUEUE_SIZE);
}

/// Validates `alloc_chain` and `free_chain`: out-of-range lengths and heads are
/// rejected cleanly, allocated chain descriptors are distinct and `< QUEUE_SIZE`,
/// freeing releases every member once, and a second `free_chain` returns `DoubleFree`.
#[kani::proof]
#[kani::unwind(3)]
fn proof_alloc_chain_and_free_chain_safety() {
    let mut ring = fresh_ring(0);

    // Reject empty and oversized chain requests without changing free_count.
    let mut empty = [];
    assert_eq!(
        ring.alloc_chain(&mut empty),
        Err(VirtioError::InvalidChainLength(0))
    );
    let mut too_big = [0u16; QUEUE_SIZE + 1];
    assert_eq!(
        ring.alloc_chain(&mut too_big),
        Err(VirtioError::InvalidChainLength(QUEUE_SIZE + 1))
    );
    assert_eq!(ring.free_count(), QUEUE_SIZE);

    // Reject any out-of-range head in `free_chain` without panicking.
    let bad_head: u16 = kani::any();
    kani::assume(usize::from(bad_head) >= QUEUE_SIZE);
    assert_eq!(
        ring.free_chain(bad_head),
        Err(VirtioError::InvalidDescriptorIndex(bad_head))
    );
    assert_eq!(ring.free_count(), QUEUE_SIZE);

    // Symbolic valid chain length `1..=2`: distinct indices `< QUEUE_SIZE`, no double free.
    let len: usize = kani::any();
    kani::assume((1..=2).contains(&len));
    let mut buf = [0u16; 2];
    let head = ring.alloc_chain(&mut buf[..len]).unwrap();
    assert_eq!(head, buf[0]);
    assert_eq!(ring.free_count(), QUEUE_SIZE - len);

    for i in 0..len {
        assert!(usize::from(buf[i]) < QUEUE_SIZE);
        assert!(ring.is_in_use(buf[i]));
        for j in (i + 1)..len {
            assert_ne!(buf[i], buf[j]);
        }
    }

    assert_eq!(ring.free_chain(head), Ok(len));
    assert_eq!(ring.free_count(), QUEUE_SIZE);
    assert_eq!(ring.free_chain(head), Err(VirtioError::DoubleFree(head)));
    assert_eq!(ring.free_count(), QUEUE_SIZE);
}

/// Validates `free_chain` rejects shadow cycles, links to already-free slots,
/// and in-flight chains without mutating `free_count` or descriptor ownership.
#[kani::proof]
#[kani::unwind(4)]
fn proof_free_chain_rejects_cycle_and_in_flight() {
    let dma = KaniDma::new(0, 0, 0, 0);
    let mut ring = fresh_ring(0);

    let mut ids = [0u16; 2];
    let head = ring.alloc_chain(&mut ids).unwrap();
    let a = ids[0];
    let b = ids[1];

    // Shadow cycle `a -> b -> a`: rejected without mutating free_count or ownership.
    ring.write_desc(
        &dma,
        b,
        Desc {
            addr: 0,
            len: 8,
            flags: VRING_DESC_F_NEXT,
            next: a,
        },
    )
    .unwrap();
    assert_eq!(ring.free_chain(head), Err(VirtioError::DescriptorCycle(a)));
    assert_eq!(ring.free_count(), QUEUE_SIZE - 2);
    assert!(ring.is_in_use(a));
    assert!(ring.is_in_use(b));

    // Link into an already-free slot: rejected as DoubleFree without mutating state.
    let free_slot = 200u16;
    assert!(!ring.is_in_use(free_slot));
    ring.write_desc(
        &dma,
        b,
        Desc {
            addr: 0,
            len: 8,
            flags: VRING_DESC_F_NEXT,
            next: free_slot,
        },
    )
    .unwrap();
    assert_eq!(
        ring.free_chain(head),
        Err(VirtioError::DoubleFree(free_slot))
    );
    assert_eq!(ring.free_count(), QUEUE_SIZE - 2);
    assert!(ring.is_in_use(a));
    assert!(ring.is_in_use(b));

    // Valid terminator published in flight: both head and non-head rejected on free.
    ring.write_desc(
        &dma,
        b,
        Desc {
            addr: 0,
            len: 8,
            flags: 0,
            next: 0,
        },
    )
    .unwrap();
    ring.push_avail(&dma, head).unwrap();
    assert_eq!(
        ring.free_chain(head),
        Err(VirtioError::DescriptorInFlight(a))
    );
    assert_eq!(ring.free_desc(a), Err(VirtioError::DescriptorInFlight(a)));
    assert_eq!(ring.free_desc(b), Err(VirtioError::DescriptorInFlight(b)));
    assert_eq!(ring.free_count(), QUEUE_SIZE - 2);
}
