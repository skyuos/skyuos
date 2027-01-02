//! Host-side `std` mock implementation of [`frame_api::VerifiedFrame`].
//!
//! Enforces the real `ostd-hv` / `cvm-hv` invariants under `cargo test`:
//! - `MAX_USER_ASIDS = 63` (`1..=63`), `USER_VA_LIMIT`, and `[USER_AND_CACHE_UNTYPED]` disjointness
//! - Transactional 4-level page-table frame accounting against a configurable `pt_quota_frames`
//! - Exact `MMU_WORK_BUDGET = 64` work-unit caps for both `map_batch` and `unmap`
//! - Atomic, shareable `MockDmaRegion` backed by `Arc<Vec<AtomicU32>>` (zero `unsafe`)
//! - Immediate `UserExitReason::PendingEvent` return on unmasked pending events in `run_user`
//! - Single-source-of-truth `SnapCtrlRingHeader` handling for `ack_snapshot_commit`

use std::collections::BTreeMap;
use std::mem::offset_of;
use std::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use hv_abi::{
    decode_mmu_op_flags, snap_ctrl_g2p_slot_offset, BootInfo, HvStatus, MmuOp, MmuOpKind,
    MmuProgress, ProtFlags, SnapAck, SnapCtrlRingHeader, UserExitInfo, UserExitReason, UserRegs,
    BOOT_INFO_MAGIC, BOOT_INFO_VERSION, MAX_USER_ASIDS, MMU_WORK_BUDGET, PAGE_SIZE, SNAP_ACK_LEN,
    SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOTS, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT,
};

const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);
const G2P_TAIL_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

const PML4_SPAN: u64 = 1u64 << 39;
const PDPT_SPAN: u64 = 1u64 << 30;
const PD_SPAN: u64 = 1u64 << 21;

/// Default per-agent page-table frame quota matching design §7.3 (8 MiB / 4 KiB).
pub const DEFAULT_PT_QUOTA_FRAMES: u32 = 2048;

/// Default `[KERNEL_TYPED_MEM]` length (16 MiB, design §4.2).
pub const DEFAULT_KERNEL_TYPED_LEN: u64 = 16 * 1024 * 1024;

/// Default `[USER_AND_CACHE_UNTYPED]` backing RAM length (64 MiB).
pub const DEFAULT_USER_UNTYPED_LEN: u64 = 64 * 1024 * 1024;

/// Default wall-clock offset added to `monotonic_ns` (`~2023-11-14T22:13:20Z`).
pub const DEFAULT_WALL_OFFSET_NS: i64 = 1_700_000_000_000_000_000;

/// Pluggable user-execution callback invoked by [`MockUserSpace::run_user`] when no unmasked
/// pending event preempts entry.
pub type RunUserCallback = Box<dyn FnMut(u16, &mut UserRegs) -> UserExitInfo + Send>;

/// Configuration for constructing a [`MockFrame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockConfig {
    /// Static partition identifier placed in [`BootInfo::partition_id`].
    pub partition_id: u32,
    /// Size of `[KERNEL_TYPED_MEM]` in bytes (must be nonzero and 2 MiB-aligned).
    pub kernel_typed_len: u64,
    /// Size of `[USER_AND_CACHE_UNTYPED]` backing RAM in bytes (must be nonzero and page-aligned).
    pub user_untyped_len: u64,
    /// Maximum 4-level page-table frames allowed across all user ASIDs.
    pub pt_quota_frames: u32,
    /// Signed offset (ns) added to `monotonic_ns` to produce `wall_clock_ns`.
    pub wall_offset_ns: i64,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            partition_id: 1,
            kernel_typed_len: DEFAULT_KERNEL_TYPED_LEN,
            user_untyped_len: DEFAULT_USER_UNTYPED_LEN,
            pt_quota_frames: DEFAULT_PT_QUOTA_FRAMES,
            wall_offset_ns: DEFAULT_WALL_OFFSET_NS,
        }
    }
}

/// Shared event/mask page modeled across [`MockFrame`] and [`MockUserSpace`].
#[derive(Debug, Default)]
struct EventState {
    pending: AtomicU32,
    masked: AtomicBool,
}

impl EventState {
    fn inject(&self, mask: EventMask) {
        let bits = EventMask::from_bits_truncate(mask.bits()).bits();
        self.pending.fetch_or(bits, Ordering::Release);
    }

    fn take(&self) -> EventMask {
        let raw = self.pending.swap(0, Ordering::AcqRel);
        EventMask::from_bits_truncate(raw)
    }

    fn pending(&self) -> EventMask {
        let raw = self.pending.load(Ordering::Acquire);
        EventMask::from_bits_truncate(raw)
    }

    fn set_masked(&self, masked: bool) {
        self.masked.store(masked, Ordering::Release);
    }

    fn is_masked(&self) -> bool {
        self.masked.load(Ordering::Acquire)
    }
}

/// Thread-safe, zero-`unsafe`, shareable mock for `[STATIC_DMA_ARENA]`.
///
/// Backed by `Arc<Vec<AtomicU32>>` so cloning the handle lets loopback harnesses (e.g. `IT01`)
/// share one DMA arena concurrently between guest and Partition 0 threads.
/// Byte and `u16` writes use CAS loops on aligned `u32` words so concurrent updates to sibling
/// lanes never tear or drop writes.
#[derive(Clone, Debug)]
pub struct MockDmaRegion {
    words: Arc<Vec<AtomicU32>>,
    byte_len: usize,
}

impl Default for MockDmaRegion {
    fn default() -> Self {
        Self::new(STATIC_DMA_ARENA_SIZE)
    }
}

impl MockDmaRegion {
    /// Allocates a zero-initialized DMA region of `byte_len` bytes.
    pub fn new(byte_len: usize) -> Self {
        let word_count = byte_len.div_ceil(4);
        let mut backing = Vec::with_capacity(word_count);
        backing.resize_with(word_count, || AtomicU32::new(0));
        Self {
            words: Arc::new(backing),
            byte_len,
        }
    }

    /// Reads and consumes one [`SnapAck`] from `SNAP_CTRL_G2P_RING`, advancing `tail` with
    /// `Release` ordering if a record was available.
    ///
    /// Returns [`FrameError::InvalidState`] without advancing `tail` if the observed ring
    /// occupancy exceeds [`SNAP_CTRL_G2P_SLOTS`].
    pub fn pop_snap_ack(&self) -> Result<Option<SnapAck>, FrameError> {
        let head = self.load_u32_acquire(G2P_HEAD_OFF)?;
        let tail = self.load_u32_acquire(G2P_TAIL_OFF)?;
        let count = head.wrapping_sub(tail);
        if count == 0 {
            return Ok(None);
        }
        if count > SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(FrameError::InvalidState);
        }
        let slot_off = snap_ctrl_g2p_slot_offset(tail);
        let mut raw = [0u8; SNAP_ACK_LEN];
        self.read_bytes(slot_off, &mut raw)?;
        let ack = SnapAck::decode(&raw)?;
        self.store_u32_release(G2P_TAIL_OFF, tail.wrapping_add(1))?;
        Ok(Some(ack))
    }

    /// Drains up to the initial validated snapshot of queued [`SnapAck`] records from
    /// `SNAP_CTRL_G2P_RING`.
    ///
    /// Returns [`FrameError::InvalidState`] without advancing `tail` if the initial ring
    /// occupancy exceeds [`SNAP_CTRL_G2P_SLOTS`]. Bounding the loop to the initial count
    /// prevents a concurrent producer from extending the drain indefinitely.
    pub fn capture_snap_acks(&self) -> Result<Vec<SnapAck>, FrameError> {
        let head = self.load_u32_acquire(G2P_HEAD_OFF)?;
        let tail = self.load_u32_acquire(G2P_TAIL_OFF)?;
        let count = head.wrapping_sub(tail);
        if count > SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(FrameError::InvalidState);
        }
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            match self.pop_snap_ack()? {
                Some(ack) => out.push(ack),
                None => break,
            }
        }
        Ok(out)
    }

    fn check_range(&self, off: usize, len: usize) -> Result<usize, FrameError> {
        let end = off.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.byte_len {
            return Err(FrameError::OutOfBounds);
        }
        Ok(end)
    }
}

impl UntypedSliceOps for MockDmaRegion {
    fn len(&self) -> usize {
        self.byte_len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        let end = self.check_range(off, dst.len())?;
        let mut cur = off;
        let mut dst_pos = 0usize;
        while cur < end {
            let word_idx = cur / 4;
            let lane_start = cur % 4;
            let count = (4 - lane_start).min(end - cur);
            let bytes = self.words[word_idx].load(Ordering::Acquire).to_le_bytes();
            dst[dst_pos..dst_pos + count].copy_from_slice(&bytes[lane_start..lane_start + count]);
            cur += count;
            dst_pos += count;
        }
        Ok(())
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        let end = self.check_range(off, src.len())?;
        let mut cur = off;
        let mut src_pos = 0usize;
        while cur < end {
            let word_idx = cur / 4;
            let lane_start = cur % 4;
            let count = (4 - lane_start).min(end - cur);
            if count == 4 {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(&src[src_pos..src_pos + 4]);
                self.words[word_idx].store(u32::from_le_bytes(raw), Ordering::Release);
            } else {
                let chunk = &src[src_pos..src_pos + count];
                let slot = &self.words[word_idx];
                let mut prev = slot.load(Ordering::Relaxed);
                loop {
                    let mut bytes = prev.to_le_bytes();
                    bytes[lane_start..lane_start + count].copy_from_slice(chunk);
                    let next = u32::from_le_bytes(bytes);
                    match slot.compare_exchange_weak(
                        prev,
                        next,
                        Ordering::Release,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(observed) => prev = observed,
                    }
                }
            }
            cur += count;
            src_pos += count;
        }
        Ok(())
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_range(off, 2)?;
        let word = self.words[off / 4].load(Ordering::Acquire);
        let shift = (off % 4) * 8;
        Ok((word >> shift) as u16)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        if !off.is_multiple_of(2) {
            return Err(FrameError::Unaligned);
        }
        self.check_range(off, 2)?;
        let slot = &self.words[off / 4];
        let shift = (off % 4) * 8;
        let mask = 0xFFFFu32 << shift;
        let bits = u32::from(val) << shift;
        let mut prev = slot.load(Ordering::Relaxed);
        loop {
            let next = (prev & !mask) | bits;
            match slot.compare_exchange_weak(prev, next, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return Ok(()),
                Err(observed) => prev = observed,
            }
        }
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_range(off, 4)?;
        Ok(self.words[off / 4].load(Ordering::Acquire))
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        if !off.is_multiple_of(4) {
            return Err(FrameError::Unaligned);
        }
        self.check_range(off, 4)?;
        self.words[off / 4].store(val, Ordering::Release);
        Ok(())
    }

    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LeafEntry {
    gpa: u64,
    prot: ProtFlags,
}

type PtTable = BTreeMap<u16, LeafEntry>;
type PdTable = BTreeMap<u16, PtTable>;
type PdptTable = BTreeMap<u16, PdTable>;
type Pml4Table = BTreeMap<u16, PdptTable>;

fn split_va(vaddr: u64) -> (u16, u16, u16, u16) {
    (
        ((vaddr >> 39) & 0x1FF) as u16,
        ((vaddr >> 30) & 0x1FF) as u16,
        ((vaddr >> 21) & 0x1FF) as u16,
        ((vaddr >> 12) & 0x1FF) as u16,
    )
}

fn next_aligned_boundary(cur: u64, span: u64, end: u64) -> u64 {
    let base = cur & !(span - 1);
    base.saturating_add(span).min(end)
}

/// Host mock for user-mode address spaces (`asid = 1..=hv_abi::MAX_USER_ASIDS`).
pub struct MockUserSpace {
    untyped_base: u64,
    ram: Vec<u8>,
    asids: BTreeMap<u16, Pml4Table>,
    pt_frames_used: u32,
    pt_quota_frames: u32,
    events: Arc<EventState>,
    run_user_cb: Option<RunUserCallback>,
    xsave_slots: BTreeMap<u64, Vec<u8>>,
    /// What user code on other vCPUs stores just before the kernel stops it: ASID, address and
    /// bytes.
    pub stores_before_stop: Vec<(u16, u64, Vec<u8>)>,
}

/// Default AVX-sized XSAVE area used by [`MockUserSpace`] in-memory task slots (832 bytes).
pub const MOCK_XSAVE_SIZE: usize = 832;

fn make_clean_mock_xsave() -> Vec<u8> {
    let mut area = vec![0u8; MOCK_XSAVE_SIZE];
    // FCW = 0x037f (all x87 exceptions masked, double-extended precision).
    area[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
    // MXCSR = 0x1f80 (all SSE exceptions masked, round-to-nearest).
    area[0x18..0x1c].copy_from_slice(&0x1f80u32.to_le_bytes());
    // MXCSR_MASK = 0xffff.
    area[0x1c..0x20].copy_from_slice(&0xffffu32.to_le_bytes());
    // XSAVE header xstate_bv = X87 | SSE (0x3).
    area[512..520].copy_from_slice(&0x3u64.to_le_bytes());
    area
}

impl MockUserSpace {
    /// Creates a new [`MockUserSpace`] backed by `untyped_len` bytes of zeroed RAM.
    pub fn new(untyped_base: u64, untyped_len: usize, pt_quota_frames: u32) -> Self {
        Self::with_events(
            untyped_base,
            untyped_len,
            pt_quota_frames,
            Arc::new(EventState::default()),
        )
    }

    fn with_events(
        untyped_base: u64,
        untyped_len: usize,
        pt_quota_frames: u32,
        events: Arc<EventState>,
    ) -> Self {
        Self {
            untyped_base,
            ram: vec![0u8; untyped_len],
            asids: BTreeMap::new(),
            pt_frames_used: 0,
            pt_quota_frames,
            events,
            run_user_cb: None,
            xsave_slots: BTreeMap::new(),
            stores_before_stop: Vec::new(),
        }
    }

    /// Returns the number of 4-level page-table frames currently allocated across all ASIDs.
    pub fn pt_frames_used(&self) -> u32 {
        self.pt_frames_used
    }

    /// Returns the configured page-table frame quota.
    pub fn pt_quota_frames(&self) -> u32 {
        self.pt_quota_frames
    }

    /// Installs or clears the callback invoked by [`VmSpaceOps::run_user`] when no unmasked
    /// pending event preempts entry.
    pub fn set_run_user_callback(&mut self, cb: Option<RunUserCallback>) {
        self.run_user_cb = cb;
    }

    fn check_asid(asid: u16) -> Result<(), FrameError> {
        if asid == 0 || asid > MAX_USER_ASIDS {
            Err(FrameError::InvalidAsid)
        } else {
            Ok(())
        }
    }

    fn check_user_vaddr(vaddr: u64) -> Result<(), FrameError> {
        if !vaddr.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if vaddr >= USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        Ok(())
    }

    fn ram_offset(&self, gpa: u64, len: usize) -> Result<usize, FrameError> {
        let rel = gpa
            .checked_sub(self.untyped_base)
            .ok_or(FrameError::OutOfBounds)?;
        let start = usize::try_from(rel).map_err(|_| FrameError::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(FrameError::OutOfBounds)?;
        if end > self.ram.len() {
            return Err(FrameError::OutOfBounds);
        }
        Ok(start)
    }

    fn check_page_gpa(&self, gpa: u64) -> Result<usize, FrameError> {
        if !gpa.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        self.ram_offset(gpa, PAGE_SIZE as usize)
    }

    fn lookup_leaf(&self, asid: u16, vaddr: u64) -> Option<LeafEntry> {
        let (pml4_i, pdpt_i, pd_i, pt_i) = split_va(vaddr);
        self.asids
            .get(&asid)?
            .get(&pml4_i)?
            .get(&pdpt_i)?
            .get(&pd_i)?
            .get(&pt_i)
            .copied()
    }

    fn lookup_leaf_mut(&mut self, asid: u16, vaddr: u64) -> Option<&mut LeafEntry> {
        let (pml4_i, pdpt_i, pd_i, pt_i) = split_va(vaddr);
        self.asids
            .get_mut(&asid)?
            .get_mut(&pml4_i)?
            .get_mut(&pdpt_i)?
            .get_mut(&pd_i)?
            .get_mut(&pt_i)
    }

    fn map_one_4k(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<(), HvStatus> {
        let (pml4_i, pdpt_i, pd_i, pt_i) = split_va(vaddr);

        if let Some(leaf) = self.lookup_leaf_mut(asid, vaddr) {
            *leaf = LeafEntry { gpa, prot };
            return Ok(());
        }

        // Count intermediate table frames required before mutating anything so Enomem is clean.
        let mut needed = 0u32;
        match self.asids.get(&asid) {
            None => needed = 4,
            Some(pml4) => match pml4.get(&pml4_i) {
                None => needed = 3,
                Some(pdpt) => match pdpt.get(&pdpt_i) {
                    None => needed = 2,
                    Some(pd) => {
                        if !pd.contains_key(&pd_i) {
                            needed = 1;
                        }
                    }
                },
            },
        }

        let new_used = self
            .pt_frames_used
            .checked_add(needed)
            .ok_or(HvStatus::Enomem)?;
        if new_used > self.pt_quota_frames {
            return Err(HvStatus::Enomem);
        }

        let pml4 = self.asids.entry(asid).or_default();
        let pdpt = pml4.entry(pml4_i).or_default();
        let pd = pdpt.entry(pdpt_i).or_default();
        let pt = pd.entry(pd_i).or_default();
        pt.insert(pt_i, LeafEntry { gpa, prot });
        self.pt_frames_used = new_used;
        Ok(())
    }

    fn unmap_one_4k(&mut self, asid: u16, vaddr: u64) {
        let (pml4_i, pdpt_i, pd_i, pt_i) = split_va(vaddr);
        let mut freed = 0u32;

        let remove_pml4 = if let Some(pml4) = self.asids.get_mut(&asid) {
            let remove_pdpt = if let Some(pdpt) = pml4.get_mut(&pml4_i) {
                let remove_pd = if let Some(pd) = pdpt.get_mut(&pdpt_i) {
                    let remove_pt = if let Some(pt) = pd.get_mut(&pd_i) {
                        pt.remove(&pt_i);
                        pt.is_empty()
                    } else {
                        false
                    };
                    if remove_pt {
                        pd.remove(&pd_i);
                        freed += 1;
                    }
                    pd.is_empty()
                } else {
                    false
                };
                if remove_pd {
                    pdpt.remove(&pdpt_i);
                    freed += 1;
                }
                pdpt.is_empty()
            } else {
                false
            };
            if remove_pdpt {
                pml4.remove(&pml4_i);
                freed += 1;
            }
            pml4.is_empty()
        } else {
            false
        };

        if remove_pml4 {
            self.asids.remove(&asid);
            freed += 1;
        }
        debug_assert!(self.pt_frames_used >= freed);
        self.pt_frames_used -= freed;
    }

    fn resolve_user_range(
        &self,
        asid: u16,
        user_vaddr: u64,
        len: usize,
        require_write: bool,
    ) -> Result<(), FrameError> {
        let end = user_vaddr
            .checked_add(len as u64)
            .ok_or(FrameError::Fault)?;
        if end > USER_VA_LIMIT {
            return Err(FrameError::Fault);
        }
        if len == 0 {
            return Ok(());
        }
        let mut cur = user_vaddr;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let leaf = self.lookup_leaf(asid, page_va).ok_or(FrameError::Fault)?;
            if require_write && !leaf.prot.contains(ProtFlags::WRITE) {
                return Err(FrameError::Fault);
            }
            if !require_write && leaf.prot == ProtFlags::NONE {
                return Err(FrameError::Fault);
            }
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            self.ram_offset(leaf.gpa + page_off as u64, chunk)?;
            cur += chunk as u64;
        }
        Ok(())
    }
}

impl VmSpaceOps for MockUserSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        (self.untyped_base, self.ram.len() as u64)
    }

    fn map_untyped(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        Self::check_user_vaddr(vaddr)?;
        if prot == ProtFlags::NONE {
            return Err(FrameError::InvalidRange);
        }
        self.check_page_gpa(gpa)?;
        match self.map_one_4k(asid, vaddr, gpa, prot) {
            Ok(()) => Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }),
            Err(status) => Ok(MmuProgress {
                done: 0,
                status: status.as_u32(),
                resume_vaddr: 0,
            }),
        }
    }

    fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if ops.is_empty() {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            });
        }

        // Copy-before-validate into a fixed 64-entry staging array (design §3.2).
        let count = ops.len().min(MMU_WORK_BUDGET as usize);
        let mut staged = [MmuOp::unmap(0); MMU_WORK_BUDGET as usize];
        staged[..count].copy_from_slice(&ops[..count]);

        for (idx, op) in staged[..count].iter().enumerate() {
            if op.validate().is_err() {
                return Ok(MmuProgress {
                    done: idx as u32,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                });
            }
            let Ok((kind, prot)) = decode_mmu_op_flags(op.flags) else {
                return Ok(MmuProgress {
                    done: idx as u32,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                });
            };
            match kind {
                MmuOpKind::Map => {
                    if prot == ProtFlags::NONE || self.check_page_gpa(op.gpa).is_err() {
                        return Ok(MmuProgress {
                            done: idx as u32,
                            status: HvStatus::Einval.as_u32(),
                            resume_vaddr: 0,
                        });
                    }
                    if let Err(status) = self.map_one_4k(asid, op.vaddr, op.gpa, prot) {
                        return Ok(MmuProgress {
                            done: idx as u32,
                            status: status.as_u32(),
                            resume_vaddr: 0,
                        });
                    }
                }
                MmuOpKind::Unmap => {
                    self.unmap_one_4k(asid, op.vaddr);
                }
                MmuOpKind::Protect => {
                    if prot == ProtFlags::NONE || self.check_page_gpa(op.gpa).is_err() {
                        return Ok(MmuProgress {
                            done: idx as u32,
                            status: HvStatus::Einval.as_u32(),
                            resume_vaddr: 0,
                        });
                    }
                    match self.lookup_leaf_mut(asid, op.vaddr) {
                        Some(leaf) if leaf.gpa == op.gpa => leaf.prot = prot,
                        _ => {
                            return Ok(MmuProgress {
                                done: idx as u32,
                                status: HvStatus::Einval.as_u32(),
                                resume_vaddr: 0,
                            });
                        }
                    }
                }
            }
        }

        Ok(MmuProgress {
            done: count as u32,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: 0,
        })
    }

    fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        if !vaddr.is_multiple_of(PAGE_SIZE) || !len.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        let end = vaddr.checked_add(len).ok_or(FrameError::InvalidRange)?;
        if end > USER_VA_LIMIT {
            return Err(FrameError::InvalidRange);
        }
        if len == 0 {
            return Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: vaddr,
            });
        }

        let mut cur = vaddr;
        let mut budget = MMU_WORK_BUDGET;
        while cur < end && budget > 0 {
            let (pml4_i, pdpt_i, pd_i, _pt_i) = split_va(cur);
            let skip_to = match self.asids.get(&asid) {
                None => Some(end),
                Some(pml4) => match pml4.get(&pml4_i) {
                    None => Some(next_aligned_boundary(cur, PML4_SPAN, end)),
                    Some(pdpt) => match pdpt.get(&pdpt_i) {
                        None => Some(next_aligned_boundary(cur, PDPT_SPAN, end)),
                        Some(pd) => {
                            if !pd.contains_key(&pd_i) {
                                Some(next_aligned_boundary(cur, PD_SPAN, end))
                            } else {
                                None
                            }
                        }
                    },
                },
            };

            if let Some(next) = skip_to {
                cur = next;
                budget -= 1;
            } else {
                self.unmap_one_4k(asid, cur);
                cur += PAGE_SIZE;
                budget -= 1;
            }
        }

        Ok(MmuProgress {
            done: 0,
            status: HvStatus::Ok.as_u32(),
            resume_vaddr: cur,
        })
    }

    fn protect(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        Self::check_asid(asid)?;
        Self::check_user_vaddr(vaddr)?;
        if prot == ProtFlags::NONE {
            return Err(FrameError::InvalidRange);
        }
        self.check_page_gpa(gpa)?;
        match self.lookup_leaf_mut(asid, vaddr) {
            Some(leaf) if leaf.gpa == gpa => {
                leaf.prot = prot;
                Ok(MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            }
            _ => Err(FrameError::InvalidRange),
        }
    }

    fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        Self::check_asid(asid)?;
        // Unmasked pending events preempt user entry immediately without calling the callback.
        if !self.events.is_masked() && !self.events.pending().is_empty() {
            return Ok(UserExitInfo {
                reason: UserExitReason::PendingEvent as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            });
        }
        if let Some(cb) = self.run_user_cb.as_mut() {
            Ok(cb(asid, regs))
        } else {
            Ok(UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            })
        }
    }

    fn copy_from_user(&self, asid: u16, user_vaddr: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        Self::check_asid(asid)?;
        self.resolve_user_range(asid, user_vaddr, dst.len(), false)?;
        let mut cur = user_vaddr;
        let mut dst_pos = 0usize;
        let end = user_vaddr + dst.len() as u64;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let leaf = self.lookup_leaf(asid, page_va).ok_or(FrameError::Fault)?;
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            let ram_off = self.ram_offset(leaf.gpa + page_off as u64, chunk)?;
            dst[dst_pos..dst_pos + chunk].copy_from_slice(&self.ram[ram_off..ram_off + chunk]);
            cur += chunk as u64;
            dst_pos += chunk;
        }
        Ok(())
    }

    fn stop_user_code(&mut self, asid: u16) {
        let stores = core::mem::take(&mut self.stores_before_stop);
        for store in stores {
            let (of, va, bytes) = &store;
            if *of == asid {
                let _ = self.copy_to_user(asid, *va, bytes);
            } else {
                self.stores_before_stop.push(store);
            }
        }
    }

    fn copy_to_user(&mut self, asid: u16, user_vaddr: u64, src: &[u8]) -> Result<(), FrameError> {
        Self::check_asid(asid)?;
        self.resolve_user_range(asid, user_vaddr, src.len(), true)?;
        let mut cur = user_vaddr;
        let mut src_pos = 0usize;
        let end = user_vaddr + src.len() as u64;
        while cur < end {
            let page_va = cur & !(PAGE_SIZE - 1);
            let leaf = self.lookup_leaf(asid, page_va).ok_or(FrameError::Fault)?;
            let page_off = (cur - page_va) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((end - cur) as usize);
            let ram_off = self.ram_offset(leaf.gpa + page_off as u64, chunk)?;
            self.ram[ram_off..ram_off + chunk].copy_from_slice(&src[src_pos..src_pos + chunk]);
            cur += chunk as u64;
            src_pos += chunk;
        }
        Ok(())
    }

    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        let start = self.ram_offset(gpa, dst.len())?;
        dst.copy_from_slice(&self.ram[start..start + dst.len()]);
        Ok(())
    }

    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
        let start = self.ram_offset(gpa, src.len())?;
        self.ram[start..start + src.len()].copy_from_slice(src);
        Ok(())
    }

    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
        let start = self.check_page_gpa(gpa)?;
        self.ram[start..start + PAGE_SIZE as usize].fill(0);
        Ok(())
    }

    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
        let src = self.check_page_gpa(src_gpa)?;
        let dst = self.check_page_gpa(dst_gpa)?;
        if src == dst {
            return Ok(());
        }
        let len = PAGE_SIZE as usize;
        self.ram.copy_within(src..src + len, dst);
        Ok(())
    }

    fn reset_task_xsave(&mut self, ctx_id: u64) {
        if ctx_id == 0 {
            return;
        }
        self.xsave_slots.insert(ctx_id, make_clean_mock_xsave());
    }

    fn clone_task_xsave(&mut self, parent_ctx_id: u64, child_ctx_id: u64) {
        if child_ctx_id == 0 {
            return;
        }
        let cloned = self
            .xsave_slots
            .get(&parent_ctx_id)
            .cloned()
            .unwrap_or_else(make_clean_mock_xsave);
        self.xsave_slots.insert(child_ctx_id, cloned);
    }

    fn release_task_xsave(&mut self, ctx_id: u64) {
        if ctx_id != 0 {
            self.xsave_slots.remove(&ctx_id);
        }
    }

    fn read_task_xsave(&mut self, ctx_id: u64, dst: &mut [u8]) -> Result<usize, FrameError> {
        if ctx_id == 0 {
            return Err(FrameError::InvalidState);
        }
        let slot = self
            .xsave_slots
            .entry(ctx_id)
            .or_insert_with(make_clean_mock_xsave);
        if dst.len() < slot.len() {
            return Err(FrameError::OutOfBounds);
        }
        let len = slot.len();
        dst[..len].copy_from_slice(slot);
        Ok(len)
    }

    fn write_task_xsave(&mut self, ctx_id: u64, src: &[u8]) -> Result<(), FrameError> {
        if ctx_id == 0 {
            return Err(FrameError::InvalidState);
        }
        if src.len() < 576 || src.len() > 4096 {
            return Err(FrameError::InvalidRange);
        }
        // Mirror hypervisor XsaveArea::validate: reject compacted format (xcomp_bv != 0)
        // and nonzero reserved XSAVE header bytes (528..576).
        let xcomp_bv = u64::from_le_bytes(src[520..528].try_into().unwrap());
        if xcomp_bv != 0 || src[528..576].iter().any(|&b| b != 0) {
            return Err(FrameError::InvalidRange);
        }
        self.xsave_slots.insert(ctx_id, src.to_vec());
        Ok(())
    }
}

/// Host mock implementing [`VerifiedFrame`] for unit testing safe guest crates.
pub struct MockFrame {
    boot: BootInfo,
    vm: MockUserSpace,
    dma: MockDmaRegion,
    events: Arc<EventState>,
    monotonic_ns: u64,
    wall_offset_ns: i64,
    timer_deadline_ns: Option<u64>,
    dma_notifies: Vec<u32>,
    halt_count: usize,
    snap_ack_offsets: Vec<u32>,
}

impl Default for MockFrame {
    fn default() -> Self {
        Self::new(MockConfig::default())
    }
}

impl MockFrame {
    /// Creates a new [`MockFrame`] with a fresh 16 MiB [`MockDmaRegion`].
    pub fn new(cfg: MockConfig) -> Self {
        Self::with_shared_dma(cfg, MockDmaRegion::new(STATIC_DMA_ARENA_SIZE))
    }

    /// Creates a new [`MockFrame`] with default RAM sizes and a custom page-table frame quota.
    pub fn with_pt_quota(pt_quota_frames: u32) -> Self {
        Self::new(MockConfig {
            pt_quota_frames,
            ..MockConfig::default()
        })
    }

    /// Creates a new [`MockFrame`] backed by an existing shared [`MockDmaRegion`] handle.
    ///
    /// Panics if `cfg` produces an invalid [`BootInfo`] or if `dma.len() != STATIC_DMA_ARENA_SIZE`.
    pub fn with_shared_dma(cfg: MockConfig, dma: MockDmaRegion) -> Self {
        assert_eq!(
            dma.len(),
            STATIC_DMA_ARENA_SIZE,
            "MockDmaRegion must be STATIC_DMA_ARENA_SIZE (16 MiB)"
        );

        let dma_base = cfg.kernel_typed_len;
        let dma_len = STATIC_DMA_ARENA_SIZE as u64;
        let user_base = dma_base + dma_len;
        let user_len = cfg.user_untyped_len;

        let mut boot = BootInfo::zeroed();
        boot.magic = BOOT_INFO_MAGIC;
        boot.version = BOOT_INFO_VERSION;
        boot.partition_id = cfg.partition_id;
        boot.ram_len = user_base + user_len;
        boot.kernel_typed_base = 0;
        boot.kernel_typed_len = cfg.kernel_typed_len;
        boot.dma_arena_base = dma_base;
        boot.dma_arena_len = dma_len;
        boot.user_untyped_base = user_base;
        boot.user_untyped_len = user_len;
        boot.vcpu_shared_state_gpa = 0x1000;
        boot.ipv4_addr = [10, 0, 2, 2];
        boot.ipv4_prefix_len = 30;
        boot.ipv4_gateway = [10, 0, 2, 1];
        boot.ext_mtu = 1500;
        boot.ext_mss = 1460;
        boot.blk_capacity_sectors = 131_072;
        boot.hold_reserve_blocks = 1024;
        boot.tsc_mult = 1_000_000;
        boot.tsc_shift = 20;
        boot.tsc_khz = 3_000_000;
        assert_eq!(boot.validate(), Ok(()), "MockFrame BootInfo must validate");

        let events = Arc::new(EventState::default());
        let vm = MockUserSpace::with_events(
            user_base,
            usize::try_from(user_len).expect("user_untyped_len fits in usize"),
            cfg.pt_quota_frames,
            Arc::clone(&events),
        );

        Self {
            boot,
            vm,
            dma,
            events,
            monotonic_ns: 0,
            wall_offset_ns: cfg.wall_offset_ns,
            timer_deadline_ns: None,
            dma_notifies: Vec::new(),
            halt_count: 0,
            snap_ack_offsets: Vec::new(),
        }
    }

    /// Advances the mock monotonic clock by `delta_ns` and fires `EV_TIMER` if the armed
    /// timer deadline has been reached.
    pub fn advance_ns(&mut self, delta_ns: u64) {
        self.monotonic_ns = self.monotonic_ns.saturating_add(delta_ns);
        let _ = self.check_timer();
    }

    /// Checks whether the armed timer deadline has elapsed and, if so, disarms it and injects
    /// [`EventMask::TIMER`].
    pub fn check_timer(&mut self) -> bool {
        if let Some(deadline) = self.timer_deadline_ns {
            if self.monotonic_ns >= deadline {
                self.timer_deadline_ns = None;
                self.events.inject(EventMask::TIMER);
                return true;
            }
        }
        false
    }

    /// Returns the currently armed timer deadline in monotonic nanoseconds, if any.
    pub fn armed_timer_ns(&self) -> Option<u64> {
        self.timer_deadline_ns
    }

    /// Injects valid guest event bits into the mock `VcpuSharedState.pending_events`.
    pub fn inject_events(&self, mask: EventMask) {
        self.events.inject(mask);
    }

    /// Returns whether guest event delivery is currently masked (`evt_masked != 0`).
    pub fn events_masked(&self) -> bool {
        self.events.is_masked()
    }

    /// Returns the sequence of `dev_queue_mask` values passed to [`VerifiedFrame::dma_notify`].
    pub fn recorded_dma_notifies(&self) -> &[u32] {
        &self.dma_notifies
    }

    /// Clears the recorded [`VerifiedFrame::dma_notify`] history.
    pub fn clear_dma_notifies(&mut self) {
        self.dma_notifies.clear();
    }

    /// Returns how many times [`VerifiedFrame::halt_until_event`] has been invoked.
    pub fn halt_count(&self) -> usize {
        self.halt_count
    }

    /// Returns the DMA arena offsets passed to simulated `HvCall::SnapCommitAck` calls.
    pub fn recorded_snap_ack_offsets(&self) -> &[u32] {
        &self.snap_ack_offsets
    }

    /// Pops one encoded [`SnapAck`] from `SNAP_CTRL_G2P_RING`, advancing `tail`.
    pub fn pop_snap_ack(&self) -> Result<Option<SnapAck>, FrameError> {
        self.dma.pop_snap_ack()
    }

    /// Drains all encoded [`SnapAck`] records currently queued in `SNAP_CTRL_G2P_RING`.
    pub fn capture_snap_acks(&self) -> Result<Vec<SnapAck>, FrameError> {
        self.dma.capture_snap_acks()
    }
}

impl VerifiedFrame for MockFrame {
    type UserSpace = MockUserSpace;
    type DmaRegion = MockDmaRegion;

    fn boot_info(&self) -> &BootInfo {
        &self.boot
    }

    fn user_space(&self) -> &Self::UserSpace {
        &self.vm
    }

    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.vm
    }

    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma
    }

    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma
    }

    fn take_pending_events(&mut self) -> EventMask {
        self.events.take()
    }

    fn set_events_masked(&mut self, masked: bool) {
        self.events.set_masked(masked);
    }

    fn dma_notify(&mut self, dev_queue_mask: u32) {
        self.dma_notifies.push(dev_queue_mask);
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        self.timer_deadline_ns = Some(deadline_ns);
        let _ = self.check_timer();
    }

    fn monotonic_ns(&self) -> u64 {
        self.monotonic_ns
    }

    fn wall_clock_ns(&self) -> u64 {
        let sum = i128::from(self.monotonic_ns) + i128::from(self.wall_offset_ns);
        if sum < 0 {
            0
        } else if sum > i128::from(u64::MAX) {
            u64::MAX
        } else {
            sum as u64
        }
    }

    fn halt_until_event(&mut self) {
        self.halt_count += 1;
        if self.events.pending().is_empty() {
            if let Some(deadline) = self.timer_deadline_ns {
                if deadline > self.monotonic_ns {
                    self.monotonic_ns = deadline;
                }
                let _ = self.check_timer();
            }
        }
    }

    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
        let encoded = ack.encode()?;
        let tail = self.dma.load_u32_acquire(G2P_TAIL_OFF)?;
        let head = self.dma.load_u32_acquire(G2P_HEAD_OFF)?;
        if head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(FrameError::InvalidState);
        }
        let off = snap_ctrl_g2p_slot_offset(head);
        self.dma.write_bytes(off, &encoded)?;
        self.dma
            .store_u32_release(G2P_HEAD_OFF, head.wrapping_add(1))?;
        self.snap_ack_offsets.push(off as u32);
        Ok(())
    }
}
