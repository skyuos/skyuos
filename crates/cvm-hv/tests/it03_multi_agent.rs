//! Host-level `HV19` 64-agent §7.3 geometry & lifecycle isolation harness (`IT03-multi-agent`).
//!
//! **Honest scope:** This is a host-side in-process integration suite exercising real `cvm-hv`
//! library types (`StaticPartitionMap`, `AddressSpaceSet`, `mmu_map`, `PartitionLifecycleTable`,
//! `PartitionLifecycleExtHandler` / `dispatch_p0_call`, `CoreScheduler`, `ActiveUserTracker`,
//! `WorkerDoorbellTable`, and `SnapAckQueueTable`) over sparse/mocked hardware seams
//! (`PoolBackedPtMem`, `SparseSlotMem`, `MockP0Mem`, `MockCoreTlb`, `RecordingIpi`). No QEMU
//! VM or guest code executes here.
//!
//! **Explicitly open bare-metal follow-up work (owned by `IT06`/`IT09`, NOT closed here):**
//! 1. Wiring `P0Call::PartitionControl` (`0x0105`) in `crates/cvm-hv/src/bin/cvm-hv.rs`.
//! 2. Physical-HPA volatile-zeroing `PartitionSlotMemory` implementation.
//! 3. Synchronous remote-core `CoreTlbInvalidator` shootdown IPI implementation.
//! 4. Bare-metal QEMU stop-scrub-reload-start self-test with live agent output/exit checks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use cvm_hv::address_space::{AddressSpaceSet, P0ProtLayout};
use cvm_hv::context_switch::{
    scrub_slice_volatile, PartitionContext, SavedGprs, SegmentBases, XsaveArea, XsaveConfig,
};
use cvm_hv::dma_notify::{
    handle_dma_notify, ring_index_to_mask, DmaNotifyError, DoorbellIpiSender, WorkerDoorbellTable,
};
use cvm_hv::elf_loader::{encode_boot_info_page, INITIAL_CPL3_RFLAGS};
use cvm_hv::entry_area::{build_entry_area_pdpt, EntryAreaFrames, STACK_PAGES};
use cvm_hv::events_timer::{AtomicVcpuSharedState, SharedStateOps};
use cvm_hv::mmu_map::{mmu_map, InvpcidDescriptor, InvpcidKind, TlbInvalidator};
use cvm_hv::p0_gate::{
    dispatch_p0_call, ActiveUserTracker, EventIpiSender, NoP0Extension, P0GateError, P0MemIo,
    SnapAckQueueTable,
};
use cvm_hv::page_table::{
    encode_user_leaf_4k, FrameId, PageTableEntry, PageTableMemory, ENTRIES_PER_TABLE,
};
use cvm_hv::partition_lifecycle::{
    check_p0_caller, encode_load_spec_le, CoreTlbInvalidator, LifecycleError, LifecycleSlotState,
    NoBounceActivity, PartitionLifecycleExtHandler, PartitionLifecycleTable, PartitionSlotMemory,
    ScrubOutcome, ScrubPhase, SlotLoadLayout,
};
use cvm_hv::partition_map::{
    HpaRange, PartitionKind, PartitionMapError, StaticPartitionMap, AGENT_DMA_ARENA_SIZE,
    AGENT_FIXED_KERNEL_MEM, AGENT_PT_QUOTA_FRAMES, HV_CODE_DATA_SIZE, MAX_AGENTS,
    P0_DEFAULT_RAM_SIZE, P0_PT_QUOTA_FRAMES, SWIOTLB_DEFAULT_SIZE,
};
use cvm_hv::scheduler::{CoreScheduler, HOST_QUANTUM_NS};
use cvm_hv::syscall::HypercallRegs;
use hv_abi::{
    BootInfo, HvStatus, MmuProgress, P0Call, PartitionLoadSpec, PartitionOp, PartitionState,
    ProtFlags, BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, P0_EV_AGENT_DOORBELL,
    PAGE_SIZE, SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_SLOT_SIZE, STATIC_DMA_ARENA_SIZE,
};

const BASE_HPA: u64 = 0x0010_0000_0000; // 64 GiB, 2 MiB-aligned
const REF_TOTAL_RAM: u64 = 64 * 1024 * 1024 * 1024;
const REF_TOTAL_FRAMES: usize =
    (MAX_AGENTS * AGENT_PT_QUOTA_FRAMES as usize) + P0_PT_QUOTA_FRAMES as usize;
const AGENT_CORES_START: u16 = 2;
const AGENT_CORES_END: u16 = 15;
const AGENT_CORE_COUNT: usize = 14;
const MIB: u64 = 1024 * 1024;

// ELF64 constants (matching elf_loader.rs).
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PF_R: u32 = 4;
const PF_W: u32 = 2;
const PF_X: u32 = 1;

// Per-agent kernel layout inside the 16 MiB [KERNEL_TYPED_MEM] region.
const BOOT_INFO_GPA: u64 = 0x0030_0000;
const INITIAL_RSP: u64 = 0x0040_0000;
const VCPU_SHARED_GPA: u64 = 0x0050_0000;
const ELF_TEXT_VADDR_V1: u64 = 0x0010_0000;
const ELF_TEXT_VADDR_V2: u64 = 0x0012_0000;

// Partition 0 staging GPAs (strictly inside P0 RAM, above text_end).
const P0_SPEC_GPA: u64 = 0x0010_0000;
const P0_ELF_GPA: u64 = 0x0010_1000;
const P0_BOOT_INFO_GPA: u64 = 0x0011_0000;
const P0_TEST_MEM_LEN: usize = 2 * 1024 * 1024;

fn test_p0_prot() -> P0ProtLayout {
    P0ProtLayout {
        typed_len: LARGE_PAGE_SIZE,
        text_end: 0x1000,
        rodata_end: 0x10_0000,
    }
}

fn test_xsave_cfg() -> XsaveConfig {
    XsaveConfig::new(0x3, 4096, 0xFFFF, false).expect("valid xsave config")
}

/// Independent oracle matching §7.3 alternating assignment across 2 P0 workers.
const fn expected_worker_for_agent(pid: u16) -> u16 {
    (pid - 1) % 2
}

fn sample_entry_area_frames(base: u64) -> EntryAreaFrames {
    let mut next = base;
    let take_one = |cursor: &mut u64| {
        let f = *cursor;
        *cursor += PAGE_SIZE;
        f
    };
    let take_stack = |cursor: &mut u64| {
        let mut s = [0u64; STACK_PAGES];
        for slot in &mut s {
            *slot = take_one(cursor);
        }
        s
    };
    EntryAreaFrames {
        trampoline_hpa: take_one(&mut next),
        gdt_tss_hpa: take_one(&mut next),
        idt_hpa: take_one(&mut next),
        meta_hpa: take_one(&mut next),
        syscall_stack_hpas: take_stack(&mut next),
        ist_nmi_stack_hpas: take_stack(&mut next),
        ist_db_stack_hpas: take_stack(&mut next),
        ist_df_stack_hpas: take_stack(&mut next),
        ist_mc_stack_hpas: take_stack(&mut next),
        ist_vc_ve_stack_hpas: take_stack(&mut next),
    }
}

/// Sparse `PageTableMemory` backed by the exact §7.3 `PtFramePool` HPA range
/// (`133_120` 4 KiB frames = 520 MiB) plus a separate `hv_reserved` sub-pool
/// for the 16 per-core supervisor entry-area `PDPT` subtrees (48 frames).
struct PoolBackedPtMem {
    pool_range: HpaRange,
    hv_reserved_range: HpaRange,
    total_pool_frames: usize,
    next_pool_idx: usize,
    pool_free_list: Vec<FrameId>,
    next_ea_idx: usize,
    ea_frames: BTreeSet<FrameId>,
    alloc_from_hv_reserved: bool,
    frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
    live_counts: BTreeMap<FrameId, u16>,
    total_allocs: usize,
    total_frees: usize,
    seq: Option<Arc<AtomicU64>>,
    first_free_seq: Option<u64>,
}

impl PoolBackedPtMem {
    fn new(map: &StaticPartitionMap) -> Self {
        Self {
            pool_range: map.pt_pool.hpa,
            hv_reserved_range: map.hv_reserved,
            total_pool_frames: map.pt_pool.total_frames() as usize,
            next_pool_idx: 0,
            pool_free_list: Vec::new(),
            next_ea_idx: 0,
            ea_frames: BTreeSet::new(),
            alloc_from_hv_reserved: false,
            frames: BTreeMap::new(),
            live_counts: BTreeMap::new(),
            total_allocs: 0,
            total_frees: 0,
            seq: None,
            first_free_seq: None,
        }
    }

    fn build_core_entry_areas(&mut self, total_cores: u16) -> Vec<FrameId> {
        let mut eas = Vec::with_capacity(usize::from(total_cores));
        self.alloc_from_hv_reserved = true;
        let ea_data_base = self.hv_reserved_range.base + 0x0020_0000;
        for core in 0..u64::from(total_cores) {
            let frames = sample_entry_area_frames(ea_data_base + core * 0x0004_0000);
            let pdpt = build_entry_area_pdpt(self, &frames).expect("core entry area pdpt");
            eas.push(pdpt);
        }
        self.alloc_from_hv_reserved = false;
        assert_eq!(self.ea_frames.len(), usize::from(total_cores) * 3);
        assert_eq!(self.free_count(), self.total_pool_frames);
        eas
    }

    fn free_count(&self) -> usize {
        (self.total_pool_frames - self.next_pool_idx) + self.pool_free_list.len()
    }

    fn live_pool_frames(&self) -> usize {
        self.total_pool_frames - self.free_count()
    }

    fn assert_pool_conservation(&self) {
        assert_eq!(
            self.live_pool_frames() + self.free_count(),
            self.total_pool_frames,
            "pool conservation violated"
        );
        assert_eq!(
            self.frames.len(),
            self.live_pool_frames() + self.ea_frames.len(),
            "live frame map diverges from pool + entry-area counts"
        );
    }

    fn clear_seq(&mut self) {
        self.seq = None;
        self.first_free_seq = None;
    }

    fn attach_seq(&mut self, seq: Arc<AtomicU64>) {
        self.seq = Some(seq);
        self.first_free_seq = None;
    }
}

impl PageTableMemory for PoolBackedPtMem {
    fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
        let frame = if self.alloc_from_hv_reserved {
            let offset = (self.next_ea_idx as u64) * PAGE_SIZE;
            if offset + PAGE_SIZE > self.hv_reserved_range.len {
                return Err(HvStatus::Enomem);
            }
            let f = self.hv_reserved_range.base + offset;
            self.next_ea_idx += 1;
            self.ea_frames.insert(f);
            f
        } else {
            let f = if let Some(reused) = self.pool_free_list.pop() {
                reused
            } else if self.next_pool_idx < self.total_pool_frames {
                let offset = (self.next_pool_idx as u64) * PAGE_SIZE;
                self.next_pool_idx += 1;
                self.pool_range.base + offset
            } else {
                return Err(HvStatus::Enomem);
            };
            assert!(
                self.pool_range.contains_range(&HpaRange::new(f, PAGE_SIZE)),
                "allocated frame {f:#x} outside pt_pool"
            );
            self.total_allocs += 1;
            f
        };

        assert_eq!(frame & (PAGE_SIZE - 1), 0);
        let prev = self.frames.insert(frame, [0u64; ENTRIES_PER_TABLE]);
        assert!(prev.is_none(), "double-allocation of frame {frame:#x}");
        self.live_counts.insert(frame, 0);
        Ok(frame)
    }

    fn free_frame(&mut self, frame_hpa: FrameId) {
        assert!(
            self.frames.remove(&frame_hpa).is_some(),
            "double-free or unknown frame {frame_hpa:#x}"
        );
        self.live_counts.remove(&frame_hpa);
        if self.ea_frames.remove(&frame_hpa) {
            return;
        }
        assert!(
            self.pool_range
                .contains_range(&HpaRange::new(frame_hpa, PAGE_SIZE)),
            "freed foreign frame {frame_hpa:#x}"
        );
        if let Some(seq) = &self.seq {
            let s = seq.fetch_add(1, Ordering::SeqCst) + 1;
            if self.first_free_seq.is_none() {
                self.first_free_seq = Some(s);
            }
        }
        self.pool_free_list.push(frame_hpa);
        self.total_frees += 1;
    }

    fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
        self.frames.get(&table_hpa).map_or(0, |table| table[index])
    }

    fn write_entry(&mut self, table_hpa: FrameId, index: usize, value: u64) {
        if let Some(table) = self.frames.get_mut(&table_hpa) {
            table[index] = value;
        }
    }

    fn live_count(&self, table_hpa: FrameId) -> u16 {
        self.live_counts.get(&table_hpa).copied().unwrap_or(0)
    }

    fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
        self.live_counts.insert(table_hpa, count);
    }
}

type FullPageVec = Vec<(u64, Box<[u8; PAGE_SIZE as usize]>)>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentMemSnapshot {
    ram_pages: FullPageVec,
    dma_pages: FullPageVec,
    vcpu: [u8; 64],
}

/// Sparse page-granular backing for all 64 × 1006 MiB agent slices + 16 MiB DMA arenas
/// + `vcpu_state` slots.
///
/// Avoids allocating 64 GiB of host RAM while enforcing exact §7.3 slice lengths, bounds
/// checks, volatile zeroing, full-page snapshotting, and per-agent audit counters.
struct SparseSlotMem {
    ram_lens: BTreeMap<u16, u64>,
    ram_pages: BTreeMap<u16, BTreeMap<u64, Box<[u8; PAGE_SIZE as usize]>>>,
    dma_pages: BTreeMap<u16, BTreeMap<u64, Box<[u8; PAGE_SIZE as usize]>>>,
    vcpu: BTreeMap<u16, [u8; 64]>,
    zero_ram_calls: BTreeMap<u16, Vec<(u64, u64)>>,
    zero_dma_calls: BTreeMap<u16, usize>,
    scrub_vcpu_calls: BTreeMap<u16, usize>,
    fail_ram_zero: Option<u16>,
    fail_dma_zero: Option<u16>,
    fail_vcpu_scrub: Option<u16>,
}

impl SparseSlotMem {
    fn new(map: &StaticPartitionMap) -> Self {
        let mut ram_lens = BTreeMap::new();
        let mut ram_pages = BTreeMap::new();
        let mut dma_pages = BTreeMap::new();
        let mut vcpu = BTreeMap::new();
        let mut zero_ram_calls = BTreeMap::new();
        let mut zero_dma_calls = BTreeMap::new();
        let mut scrub_vcpu_calls = BTreeMap::new();

        for pid in 1..=(MAX_AGENTS as u16) {
            let slice = map.partition(pid).expect("agent slice exists");
            ram_lens.insert(pid, slice.hpa.len);
            ram_pages.insert(pid, BTreeMap::new());
            dma_pages.insert(pid, BTreeMap::new());
            vcpu.insert(pid, [0u8; 64]);
            zero_ram_calls.insert(pid, Vec::new());
            zero_dma_calls.insert(pid, 0);
            scrub_vcpu_calls.insert(pid, 0);
        }

        Self {
            ram_lens,
            ram_pages,
            dma_pages,
            vcpu,
            zero_ram_calls,
            zero_dma_calls,
            scrub_vcpu_calls,
            fail_ram_zero: None,
            fail_dma_zero: None,
            fail_vcpu_scrub: None,
        }
    }

    fn write_ram_page_pattern(&mut self, pid: u16, page_off: u64, seed: u8) {
        assert_eq!(page_off & (PAGE_SIZE - 1), 0);
        let len = self.ram_lens[&pid];
        assert!(page_off + PAGE_SIZE <= len);
        let page = self
            .ram_pages
            .get_mut(&pid)
            .unwrap()
            .entry(page_off)
            .or_insert_with(|| Box::new([0u8; PAGE_SIZE as usize]));
        for (i, b) in page.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(7));
        }
    }

    fn read_ram_page(&self, pid: u16, page_off: u64) -> [u8; PAGE_SIZE as usize] {
        self.ram_pages[&pid]
            .get(&page_off)
            .map_or([0u8; PAGE_SIZE as usize], |b| **b)
    }

    fn write_dma_page_pattern(&mut self, pid: u16, page_off: u64, seed: u8) {
        assert_eq!(page_off & (PAGE_SIZE - 1), 0);
        assert!(page_off + PAGE_SIZE <= AGENT_DMA_ARENA_SIZE);
        let page = self
            .dma_pages
            .get_mut(&pid)
            .unwrap()
            .entry(page_off)
            .or_insert_with(|| Box::new([0u8; PAGE_SIZE as usize]));
        for (i, b) in page.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(11));
        }
    }

    fn read_dma_page(&self, pid: u16, page_off: u64) -> [u8; PAGE_SIZE as usize] {
        self.dma_pages[&pid]
            .get(&page_off)
            .map_or([0u8; PAGE_SIZE as usize], |b| **b)
    }

    fn set_vcpu_marker(&mut self, pid: u16, seed: u8) {
        for (i, b) in self.vcpu.get_mut(&pid).unwrap().iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(13));
        }
    }

    fn vcpu_marker(&self, pid: u16) -> [u8; 64] {
        self.vcpu[&pid]
    }

    fn fill_agent_dirty_markers(&mut self, pid: u16, marker: u8) {
        let len = self.ram_lens[&pid];
        // Distinct per-byte patterns across kernel-typed, payload start, midpoint, tail, DMA, and vcpu_state.
        self.write_ram_page_pattern(pid, 0x0000_0000, marker);
        self.write_ram_page_pattern(
            pid,
            AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE,
            marker ^ 0x11,
        );
        self.write_ram_page_pattern(pid, (len / 2) & !(PAGE_SIZE - 1), marker ^ 0x22);
        self.write_ram_page_pattern(pid, len - PAGE_SIZE, marker ^ 0x33);
        self.write_dma_page_pattern(pid, 0, marker ^ 0xA5);
        self.write_dma_page_pattern(pid, AGENT_DMA_ARENA_SIZE - PAGE_SIZE, marker ^ 0x5A);
        self.set_vcpu_marker(pid, marker ^ 0x3C);
    }

    fn assert_agent_completely_zero(&self, pid: u16) {
        assert!(
            self.ram_pages[&pid]
                .values()
                .all(|p| p.iter().all(|&b| b == 0)),
            "agent {pid} has non-zero RAM residue"
        );
        assert!(
            self.dma_pages[&pid]
                .values()
                .all(|p| p.iter().all(|&b| b == 0)),
            "agent {pid} has non-zero DMA residue"
        );
        assert!(
            self.vcpu[&pid].iter().all(|&b| b == 0),
            "agent {pid} has non-zero vcpu_state residue"
        );
    }

    fn reset_audit(&mut self) {
        for calls in self.zero_ram_calls.values_mut() {
            calls.clear();
        }
        for c in self.zero_dma_calls.values_mut() {
            *c = 0;
        }
        for c in self.scrub_vcpu_calls.values_mut() {
            *c = 0;
        }
    }

    fn snapshot_agent(&self, pid: u16) -> AgentMemSnapshot {
        let ram_pages = self.ram_pages[&pid]
            .iter()
            .map(|(&off, p)| (off, p.clone()))
            .collect();
        let dma_pages = self.dma_pages[&pid]
            .iter()
            .map(|(&off, p)| (off, p.clone()))
            .collect();
        AgentMemSnapshot {
            ram_pages,
            dma_pages,
            vcpu: self.vcpu[&pid],
        }
    }
}

impl PartitionSlotMemory for SparseSlotMem {
    fn ram_len(&self, partition_id: u16) -> Result<u64, HvStatus> {
        self.ram_lens
            .get(&partition_id)
            .copied()
            .ok_or(HvStatus::Einval)
    }

    fn zero_ram_range(&mut self, partition_id: u16, offset: u64, len: u64) -> Result<(), HvStatus> {
        if self.fail_ram_zero == Some(partition_id) {
            return Err(HvStatus::Eio);
        }
        let total = *self.ram_lens.get(&partition_id).ok_or(HvStatus::Einval)?;
        let end = offset.checked_add(len).ok_or(HvStatus::Einval)?;
        if end > total {
            return Err(HvStatus::Einval);
        }
        self.zero_ram_calls
            .get_mut(&partition_id)
            .unwrap()
            .push((offset, len));

        let pages = self
            .ram_pages
            .get_mut(&partition_id)
            .ok_or(HvStatus::Einval)?;
        let keys: Vec<u64> = pages
            .keys()
            .copied()
            .filter(|&page_off| {
                let page_end = page_off + PAGE_SIZE;
                page_off < end && page_end > offset
            })
            .collect();
        for key in keys {
            let page = pages.get_mut(&key).unwrap();
            let start_in_page = offset.saturating_sub(key) as usize;
            let end_in_page = (end.min(key + PAGE_SIZE) - key) as usize;
            scrub_slice_volatile(&mut page[start_in_page..end_in_page]);
            if page.iter().all(|&b| b == 0) {
                pages.remove(&key);
            }
        }
        Ok(())
    }

    fn zero_dma_arena(&mut self, partition_id: u16) -> Result<(), HvStatus> {
        if self.fail_dma_zero == Some(partition_id) {
            return Err(HvStatus::Eio);
        }
        *self
            .zero_dma_calls
            .get_mut(&partition_id)
            .ok_or(HvStatus::Einval)? += 1;
        let pages = self
            .dma_pages
            .get_mut(&partition_id)
            .ok_or(HvStatus::Einval)?;
        for page in pages.values_mut() {
            scrub_slice_volatile(&mut page[..]);
        }
        pages.clear();
        Ok(())
    }

    fn scrub_vcpu_state(&mut self, partition_id: u16) -> Result<(), HvStatus> {
        if self.fail_vcpu_scrub == Some(partition_id) {
            return Err(HvStatus::Eio);
        }
        *self
            .scrub_vcpu_calls
            .get_mut(&partition_id)
            .ok_or(HvStatus::Einval)? += 1;
        let buf = self.vcpu.get_mut(&partition_id).ok_or(HvStatus::Einval)?;
        scrub_slice_volatile(buf);
        Ok(())
    }

    fn write_ram_bytes(
        &mut self,
        partition_id: u16,
        offset: u64,
        src: &[u8],
    ) -> Result<(), HvStatus> {
        let total = *self.ram_lens.get(&partition_id).ok_or(HvStatus::Einval)?;
        let src_len = u64::try_from(src.len()).map_err(|_| HvStatus::Einval)?;
        let end = offset.checked_add(src_len).ok_or(HvStatus::Einval)?;
        if end > total {
            return Err(HvStatus::Einval);
        }
        let pages = self
            .ram_pages
            .get_mut(&partition_id)
            .ok_or(HvStatus::Einval)?;
        let mut cursor = offset;
        let mut remaining = src;
        while !remaining.is_empty() {
            let page_off = cursor & !(PAGE_SIZE - 1);
            let in_page = (cursor - page_off) as usize;
            let take = remaining.len().min((PAGE_SIZE as usize) - in_page);
            let page = pages
                .entry(page_off)
                .or_insert_with(|| Box::new([0u8; PAGE_SIZE as usize]));
            page[in_page..in_page + take].copy_from_slice(&remaining[..take]);
            cursor += take as u64;
            remaining = &remaining[take..];
        }
        Ok(())
    }
}

struct MockP0Mem {
    data: Vec<u8>,
}

impl MockP0Mem {
    fn new(len: usize) -> Self {
        Self {
            data: vec![0u8; len],
        }
    }

    fn write_at(&mut self, gpa: u64, bytes: &[u8]) {
        let start = gpa as usize;
        self.data[start..start + bytes.len()].copy_from_slice(bytes);
    }
}

impl P0MemIo for MockP0Mem {
    fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
        let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
        let end = start.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
        let slice = self.data.get(start..end).ok_or(HvStatus::Efault)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
        let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
        let end = start.checked_add(src.len()).ok_or(HvStatus::Efault)?;
        let slice = self.data.get_mut(start..end).ok_or(HvStatus::Efault)?;
        slice.copy_from_slice(src);
        Ok(())
    }
}

#[derive(Default)]
struct MockCoreTlb {
    calls: Vec<(u16, u16)>,
    fail_on_core_pcid: Option<(u16, u16)>,
    seq: Option<Arc<AtomicU64>>,
    last_flush_seq: u64,
}

impl MockCoreTlb {
    fn clear(&mut self) {
        self.calls.clear();
        self.last_flush_seq = 0;
    }
}

impl CoreTlbInvalidator for MockCoreTlb {
    fn invpcid_single_context_on_core(
        &mut self,
        target_core_id: u16,
        pcid: u16,
    ) -> Result<(), HvStatus> {
        self.calls.push((target_core_id, pcid));
        if self.fail_on_core_pcid == Some((target_core_id, pcid)) {
            return Err(HvStatus::Eio);
        }
        if let Some(seq) = &self.seq {
            self.last_flush_seq = seq.fetch_add(1, Ordering::SeqCst) + 1;
        }
        Ok(())
    }
}

#[derive(Default)]
struct NoopLocalTlb {
    flushes: usize,
}

impl TlbInvalidator for NoopLocalTlb {
    fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
        self.flushes += 1;
    }
}

#[derive(Default)]
struct RecordingIpi {
    doorbells: Vec<u16>,
    events: Vec<u16>,
}

impl DoorbellIpiSender for RecordingIpi {
    fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
        self.doorbells.push(target_core_id);
        Ok(())
    }
}

impl EventIpiSender for RecordingIpi {
    fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
        self.events.push(target_core_id);
        Ok(())
    }
}

fn make_boot_info(map: &StaticPartitionMap, pid: u16) -> BootInfo {
    let slice = map.partition(pid).expect("agent slice");
    let user_base = slice.dma_offset + AGENT_DMA_ARENA_SIZE;
    let mut bi = BootInfo::zeroed();
    bi.magic = BOOT_INFO_MAGIC;
    bi.version = BOOT_INFO_VERSION;
    bi.partition_id = u32::from(pid);
    bi.ram_len = slice.hpa.len;
    bi.kernel_typed_base = 0;
    bi.kernel_typed_len = slice.kernel_typed_len;
    bi.dma_arena_base = slice.dma_offset;
    bi.dma_arena_len = STATIC_DMA_ARENA_SIZE as u64;
    bi.user_untyped_base = user_base;
    bi.user_untyped_len = slice.hpa.len - user_base;
    bi.vcpu_shared_state_gpa = VCPU_SHARED_GPA;
    bi.ipv4_addr = [10, 0, 2, 2];
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = [10, 0, 2, 1];
    bi.ext_mtu = 1500;
    bi.ext_mss = 1460;
    bi.tsc_mult = 1;
    bi.tsc_shift = 0;
    bi.tsc_khz = 1_000_000;
    bi
}

fn make_static_elf(text_vaddr: u64, text_fill: u8, data_fill: u8) -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());

    // PH0: R-X .text
    let ph0 = 64usize;
    img[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    img[ph0 + 8..ph0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    img[ph0 + 16..ph0 + 24].copy_from_slice(&text_vaddr.to_le_bytes());
    img[ph0 + 24..ph0 + 32].copy_from_slice(&text_vaddr.to_le_bytes());
    img[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    img[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    img[ph0 + 48..ph0 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

    // PH1: RW- .data/.bss
    let ph1 = 64 + 56;
    img[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph1 + 4..ph1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    img[ph1 + 8..ph1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
    img[ph1 + 16..ph1 + 24].copy_from_slice(&0x0020_0000u64.to_le_bytes());
    img[ph1 + 24..ph1 + 32].copy_from_slice(&0x0020_0000u64.to_le_bytes());
    img[ph1 + 32..ph1 + 40].copy_from_slice(&0x400u64.to_le_bytes());
    img[ph1 + 40..ph1 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    img[ph1 + 48..ph1 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

    img[0x1000..0x2000].fill(text_fill);
    img[0x2000..0x2400].fill(data_fill);
    img
}

fn stage_load_in_p0(map: &StaticPartitionMap, p0_mem: &mut MockP0Mem, pid: u16, elf: &[u8]) {
    let slice = map.partition(pid).expect("agent slice");
    let bi = make_boot_info(map, pid);
    let encoded_bi = encode_boot_info_page(&bi).expect("canonical BootInfo");
    p0_mem.write_at(P0_ELF_GPA, elf);
    p0_mem.write_at(P0_BOOT_INFO_GPA, &encoded_bi);
    let spec = PartitionLoadSpec {
        elf_gpa: P0_ELF_GPA,
        elf_len: elf.len() as u64,
        boot_info_gpa: P0_BOOT_INFO_GPA,
        ram_len: slice.hpa.len,
    };
    p0_mem.write_at(P0_SPEC_GPA, &encode_load_spec_le(&spec));
}

fn core_idx(core_id: u16) -> usize {
    assert!((AGENT_CORES_START..=AGENT_CORES_END).contains(&core_id));
    usize::from(core_id - AGENT_CORES_START)
}

fn agents_on_core(map: &StaticPartitionMap, core_id: u16) -> Vec<u16> {
    (1..=(MAX_AGENTS as u16))
        .filter(|&pid| map.partition(pid).unwrap().core_id == core_id)
        .collect()
}

/// Fills every GPR, segment base, and XSAVE payload byte (`512..4096`) with distinct
/// per-agent values while keeping the XSAVE header valid for `XsaveConfig`.
fn dirty_agent_context(ctx: &mut PartitionContext, xsave_cfg: &XsaveConfig, pid: u16, marker: u8) {
    let base = u64::from(pid);
    ctx.gprs = SavedGprs {
        rax: 0xAA01_0000_0000_0000 | base,
        rbx: 0xAA02_0000_0000_0000 | base,
        rcx: 0xAA03_0000_0000_0000 | base,
        rdx: 0xAA04_0000_0000_0000 | base,
        rsi: 0xAA05_0000_0000_0000 | base,
        rdi: 0xAA06_0000_0000_0000 | base,
        rbp: 0xAA07_0000_0000_0000 | base,
        r8: 0xAA08_0000_0000_0000 | base,
        r9: 0xAA09_0000_0000_0000 | base,
        r10: 0xAA0A_0000_0000_0000 | base,
        r11: 0xAA0B_0000_0000_0000 | base,
        r12: 0xAA0C_0000_0000_0000 | base,
        r13: 0xAA0D_0000_0000_0000 | base,
        r14: 0xAA0E_0000_0000_0000 | base,
        r15: 0xAA0F_0000_0000_0000 | base,
        rsp: INITIAL_RSP - base * 0x10,
        rip: 0x0010_0040 + base * 0x10,
        rflags: INITIAL_CPL3_RFLAGS,
    };
    ctx.segment_bases = SegmentBases {
        fs_base: 0x0000_7000_0000_0000 + base * 0x1000,
        gs_base: 0x0000_7100_0000_0000 + base * 0x1000,
        kernel_gs_base: 0x0000_7200_0000_0000 + base * 0x1000,
    };
    ctx.xsave = XsaveArea::new_init(xsave_cfg).expect("valid xsave init");
    // XSAVE header lives at [512..576]; dirty the extended payload [576..4096] so validate() stays green.
    for (i, b) in ctx.xsave.as_bytes_mut()[576..].iter_mut().enumerate() {
        *b = marker.wrapping_add((i as u8).wrapping_mul(3));
    }
}

fn translate_user_leaf(pt_mem: &PoolBackedPtMem, root_hpa: FrameId, vaddr: u64) -> Option<u64> {
    let i4 = ((vaddr >> 39) & 0x1FF) as usize;
    let i3 = ((vaddr >> 30) & 0x1FF) as usize;
    let i2 = ((vaddr >> 21) & 0x1FF) as usize;
    let i1 = ((vaddr >> 12) & 0x1FF) as usize;
    let pml4e = PageTableEntry(pt_mem.read_entry(root_hpa, i4));
    if !pml4e.is_present() {
        return None;
    }
    let pdpte = PageTableEntry(pt_mem.read_entry(pml4e.addr(), i3));
    if !pdpte.is_present() {
        return None;
    }
    let pde = PageTableEntry(pt_mem.read_entry(pdpte.addr(), i2));
    if !pde.is_present() {
        return None;
    }
    let pte = PageTableEntry(pt_mem.read_entry(pde.addr(), i1));
    pte.is_present().then_some(pte.bits())
}

type UserRootSnapshot = (u16, FrameId, Vec<(u64, u64)>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentSnapshot {
    pid: u16,
    kernel_root: FrameId,
    user_roots: Vec<UserRootSnapshot>,
    mem: AgentMemSnapshot,
    context: PartitionContext,
    pending_events: u32,
    doorbell_queues: u32,
    ack_pending: bool,
    run_quanta: u64,
    reload_count: u64,
}

/// Complete 64-agent §7.3 test rig matching production hypervisor components.
struct Cluster64 {
    map: StaticPartitionMap,
    core_eas: Vec<FrameId>,
    xsave_cfg: XsaveConfig,
    lifecycle: PartitionLifecycleTable,
    address_spaces: AddressSpaceSet,
    pt_mem: PoolBackedPtMem,
    tlb: MockCoreTlb,
    slot_mem: SparseSlotMem,
    p0_mem: MockP0Mem,
    shared_storage: Vec<AtomicVcpuSharedState>,
    contexts: Vec<PartitionContext>,
    schedulers: Vec<CoreScheduler>,
    expected_quanta: Vec<u64>,
    active_users: ActiveUserTracker,
    doorbells: WorkerDoorbellTable,
    ack_queues: SnapAckQueueTable,
    bounce: NoBounceActivity,
    ipi: RecordingIpi,
    elf_scratch: Vec<u8>,
}

impl Cluster64 {
    fn boot_all_64() -> Self {
        let map = StaticPartitionMap::reference_64_agent_layout(BASE_HPA);
        assert_eq!(map.validate(), Ok(()));

        let xsave_cfg = test_xsave_cfg();
        let mut pt_mem = PoolBackedPtMem::new(&map);
        let core_eas = pt_mem.build_core_entry_areas(map.total_cores);

        let mut address_spaces = AddressSpaceSet::new();
        address_spaces
            .init_partition0(
                &mut pt_mem,
                &map,
                &[core_eas[0], core_eas[1]],
                test_p0_prot(),
            )
            .expect("P0 address space init");

        let lifecycle = PartitionLifecycleTable::new();
        let slot_mem = SparseSlotMem::new(&map);
        let p0_mem = MockP0Mem::new(P0_TEST_MEM_LEN);
        let shared_storage: Vec<AtomicVcpuSharedState> = (0..=MAX_AGENTS)
            .map(|_| AtomicVcpuSharedState::new())
            .collect();
        let clean_ctx = PartitionContext::new_clean(&xsave_cfg).expect("clean ctx");
        let contexts = vec![clean_ctx; MAX_AGENTS + 1];
        let mut schedulers: Vec<CoreScheduler> = (AGENT_CORES_START..=AGENT_CORES_END)
            .map(CoreScheduler::new)
            .collect();
        for s in &mut schedulers {
            assert_eq!(s.start(0), None);
        }

        let mut cluster = Self {
            map,
            core_eas,
            xsave_cfg,
            lifecycle,
            address_spaces,
            pt_mem,
            tlb: MockCoreTlb::default(),
            slot_mem,
            p0_mem,
            shared_storage,
            contexts,
            schedulers,
            expected_quanta: vec![0u64; MAX_AGENTS + 1],
            active_users: ActiveUserTracker::new(),
            doorbells: WorkerDoorbellTable::new(),
            ack_queues: SnapAckQueueTable::new(),
            bounce: NoBounceActivity,
            ipi: RecordingIpi::default(),
            elf_scratch: vec![0u8; 64 * 1024],
        };

        for pid in 1..=(MAX_AGENTS as u16) {
            let slice = *cluster.map.partition(pid).unwrap();
            let layout = SlotLoadLayout {
                guest_boot_info_gpa: BOOT_INFO_GPA,
                initial_rsp: INITIAL_RSP,
                entry_area_pdpt_hpa: cluster.core_eas[usize::from(slice.core_id)],
            };
            cluster
                .lifecycle
                .configure_slot(&cluster.map, pid, layout, LifecycleSlotState::ReadyToLoad)
                .expect("configure slot");

            let elf = make_static_elf(ELF_TEXT_VADDR_V1, pid as u8, (pid as u8).wrapping_add(1));
            cluster.load_and_start_agent(pid, &elf);
        }

        assert_eq!(cluster.address_spaces.len(), 65);
        assert_eq!(
            cluster
                .address_spaces
                .verify_all_isolation(&cluster.pt_mem, &cluster.map),
            Ok(())
        );
        cluster.pt_mem.assert_pool_conservation();
        cluster
    }

    fn tick_core(&mut self, core_id: u16, now_ns: u64) -> Option<u16> {
        let cidx = core_idx(core_id);
        let out = self.schedulers[cidx].on_lapic_timer_tick(now_ns, false, None);
        if out.host_preempt {
            if let Some(prev) = out.prev_partition {
                self.expected_quanta[usize::from(prev)] += 1;
            }
        }
        out.next_partition
    }

    fn load_and_start_agent(&mut self, pid: u16, elf: &[u8]) {
        stage_load_in_p0(&self.map, &mut self.p0_mem, pid, elf);
        let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
        let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = self
            .shared_storage
            .iter()
            .enumerate()
            .map(|(i, s)| (i != 0).then_some(s))
            .collect();

        self.lifecycle
            .handle_load_elf(
                &self.map,
                test_p0_prot(),
                0,
                pid,
                P0_SPEC_GPA,
                &mut self.address_spaces,
                &mut self.pt_mem,
                &mut self.tlb,
                &mut self.slot_mem,
                &mut self.p0_mem,
                &mut self.contexts,
                &self.schedulers[cidx],
                &self.active_users,
                &self.bounce,
                &self.xsave_cfg,
                &mut self.elf_scratch,
            )
            .expect("load_elf");

        self.lifecycle
            .handle_start(
                &self.map,
                0,
                pid,
                &self.address_spaces,
                &shared_refs,
                &mut self.contexts,
                &mut self.schedulers[cidx],
                &self.active_users,
                &self.doorbells,
                &self.ack_queues,
                &self.xsave_cfg,
            )
            .expect("start");
        // Fresh start always installs a fresh scheduler slot with run_quanta == 0.
        self.expected_quanta[usize::from(pid)] = 0;
    }

    fn stop_agent(&mut self, pid: u16) -> Result<(), LifecycleError> {
        let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
        let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = self
            .shared_storage
            .iter()
            .enumerate()
            .map(|(i, s)| (i != 0).then_some(s))
            .collect();
        self.lifecycle.handle_stop(
            &self.map,
            0,
            0,
            pid,
            &shared_refs,
            &mut self.schedulers[cidx],
            &self.active_users,
            &self.doorbells,
            &self.ack_queues,
            &self.bounce,
            &mut self.ipi,
        )
    }

    fn scrub_agent(&mut self, pid: u16) -> Result<ScrubOutcome, LifecycleError> {
        let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
        let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = self
            .shared_storage
            .iter()
            .enumerate()
            .map(|(i, s)| (i != 0).then_some(s))
            .collect();
        self.lifecycle.handle_scrub(
            &self.map,
            0,
            pid,
            &mut self.address_spaces,
            &mut self.pt_mem,
            &mut self.tlb,
            &mut self.slot_mem,
            &shared_refs,
            &mut self.contexts,
            &mut self.schedulers[cidx],
            &self.active_users,
            &self.doorbells,
            &self.ack_queues,
            &self.bounce,
        )
    }

    fn resume_stopped_agent(&mut self, pid: u16) -> Result<(), LifecycleError> {
        let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
        let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = self
            .shared_storage
            .iter()
            .enumerate()
            .map(|(i, s)| (i != 0).then_some(s))
            .collect();
        self.lifecycle.handle_start(
            &self.map,
            0,
            pid,
            &self.address_spaces,
            &shared_refs,
            &mut self.contexts,
            &mut self.schedulers[cidx],
            &self.active_users,
            &self.doorbells,
            &self.ack_queues,
            &self.xsave_cfg,
        )
    }

    fn rotate_core_off(&mut self, core_id: u16, target_pid: u16, now_ns: &mut u64) {
        let cidx = core_idx(core_id);
        let mut spins = 0usize;
        while self.schedulers[cidx].current() == Some(target_pid) {
            *now_ns += HOST_QUANTUM_NS;
            assert!(self.tick_core(core_id, *now_ns).is_some());
            spins += 1;
            assert!(spins <= 8, "core {core_id} stuck on agent {target_pid}");
        }
    }

    fn dirty_all_64_agents(&mut self) {
        let mut local_tlb = NoopLocalTlb::default();
        let untyped_gpa = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
        let rw_bits = ProtFlags::READ.union(ProtFlags::WRITE).bits();
        let rx_bits = ProtFlags::READ.union(ProtFlags::EXEC).bits();
        let worker_shared_storage = [AtomicVcpuSharedState::new(), AtomicVcpuSharedState::new()];
        let worker_shared = [&worker_shared_storage[0], &worker_shared_storage[1]];

        for pid in 1..=(MAX_AGENTS as u16) {
            let marker = (pid as u8).wrapping_mul(3).wrapping_add(0x11);
            self.slot_mem.fill_agent_dirty_markers(pid, marker);

            for asid in 1..=2u16 {
                let va = 0x0000_2000_0000 + u64::from(asid) * 0x0020_0000;
                let prot = if asid == 1 { rx_bits } else { rw_bits };
                let gpa = untyped_gpa + u64::from(asid - 1) * PAGE_SIZE;
                let res = mmu_map(
                    &mut self.address_spaces,
                    &mut self.pt_mem,
                    &mut local_tlb,
                    pid,
                    asid,
                    va,
                    gpa,
                    prot,
                );
                assert_eq!(
                    res,
                    Ok(MmuProgress {
                        done: 1,
                        status: 0,
                        resume_vaddr: 0
                    })
                );
            }

            dirty_agent_context(
                &mut self.contexts[usize::from(pid)],
                &self.xsave_cfg,
                pid,
                marker,
            );
            self.shared_storage[usize::from(pid)]
                .swap_pending_events(1u32 << (pid % 4), Ordering::Release);
            let qmask = ring_index_to_mask(u32::from(pid % 4)).unwrap();
            handle_dma_notify(
                &self.map,
                &self.doorbells,
                &worker_shared,
                pid,
                qmask,
                &mut self.ipi,
            )
            .expect("doorbell notify");
            let worker = expected_worker_for_agent(pid);
            let slot_off = SNAP_CTRL_G2P_DATA.offset as u32;
            assert!(self
                .ack_queues
                .queue(worker)
                .unwrap()
                .record_slot(pid, slot_off)
                .unwrap());
        }
    }

    fn snapshot_all_except(&self, excluded_pid: u16) -> Vec<AgentSnapshot> {
        let mut snaps = Vec::with_capacity(MAX_AGENTS - 1);
        for pid in 1..=(MAX_AGENTS as u16) {
            if pid == excluded_pid {
                continue;
            }
            let sp = self.address_spaces.get(pid).expect("sibling AS live");
            let kernel_root = sp
                .agent_kernel_root()
                .expect("sibling kernel root")
                .root_hpa;
            let mut user_roots = Vec::new();
            for asid in 1..=2u16 {
                if let Some(root) = sp.user_root(asid) {
                    let va = 0x0000_2000_0000 + u64::from(asid) * 0x0020_0000;
                    let pte = translate_user_leaf(&self.pt_mem, root.root_hpa, va)
                        .expect("mapped leaf present");
                    user_roots.push((asid, root.root_hpa, vec![(va, pte)]));
                }
            }
            let w = expected_worker_for_agent(pid);
            let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
            snaps.push(AgentSnapshot {
                pid,
                kernel_root,
                user_roots,
                mem: self.slot_mem.snapshot_agent(pid),
                context: self.contexts[usize::from(pid)],
                pending_events: self.shared_storage[usize::from(pid)]
                    .load_pending_events(Ordering::Acquire),
                doorbell_queues: self.doorbells.slot(w).unwrap().pending_queues_for(pid),
                ack_pending: (self.ack_queues.queue(w).unwrap().pending_agents()
                    & (1u64 << (pid - 1)))
                    != 0,
                run_quanta: self.expected_quanta[usize::from(pid)],
                reload_count: self.lifecycle.slot(pid).unwrap().reload_count(),
            });
            assert_eq!(
                self.schedulers[cidx].slot(pid).unwrap().run_quanta,
                self.expected_quanta[usize::from(pid)]
            );
        }
        snaps
    }

    fn assert_snapshots_exact(&self, snaps: &[AgentSnapshot]) {
        for snap in snaps {
            let pid = snap.pid;
            assert_eq!(self.lifecycle.state(pid), Some(LifecycleSlotState::Running));
            assert_eq!(
                self.lifecycle.slot(pid).unwrap().reload_count(),
                snap.reload_count,
                "sibling {pid} reload_count changed"
            );

            let sp = self.address_spaces.get(pid).expect("sibling AS live");
            assert_eq!(
                sp.agent_kernel_root().expect("kernel root").root_hpa,
                snap.kernel_root,
                "sibling {pid} kernel root changed"
            );
            for (asid, root_hpa, leaves) in &snap.user_roots {
                assert_eq!(
                    sp.user_root(*asid).expect("user root").root_hpa,
                    *root_hpa,
                    "sibling {pid} ASID {asid} root changed"
                );
                for (va, expected_pte) in leaves {
                    assert_eq!(
                        translate_user_leaf(&self.pt_mem, *root_hpa, *va),
                        Some(*expected_pte),
                        "sibling {pid} ASID {asid} PTE at {va:#x} changed"
                    );
                }
            }

            assert_eq!(
                self.slot_mem.snapshot_agent(pid),
                snap.mem,
                "sibling {pid} RAM/DMA/vcpu_state corrupted"
            );
            assert_eq!(
                self.contexts[usize::from(pid)],
                snap.context,
                "sibling {pid} PartitionContext corrupted"
            );
            assert_eq!(
                self.shared_storage[usize::from(pid)].load_pending_events(Ordering::Acquire),
                snap.pending_events,
                "sibling {pid} pending_events changed"
            );
            let w = expected_worker_for_agent(pid);
            assert_eq!(
                self.doorbells.slot(w).unwrap().pending_queues_for(pid),
                snap.doorbell_queues,
                "sibling {pid} doorbell mask changed"
            );
            assert_eq!(
                (self.ack_queues.queue(w).unwrap().pending_agents() & (1u64 << (pid - 1))) != 0,
                snap.ack_pending,
                "sibling {pid} ack_queue pending bit changed"
            );
            let cidx = core_idx(self.map.partition(pid).unwrap().core_id);
            assert_eq!(
                self.schedulers[cidx].slot(pid).unwrap().run_quanta,
                self.expected_quanta[usize::from(pid)],
                "sibling {pid} run_quanta corrupted or lost"
            );
        }
    }

    fn teardown_all(&mut self) {
        let mut now_ns = 1_000_000_000u64;
        for pid in 1..=(MAX_AGENTS as u16) {
            let core_id = self.map.partition(pid).unwrap().core_id;
            let cidx = core_idx(core_id);
            self.active_users.exit_user_asid(core_id, pid);
            // Rotate to a sibling when one exists; for the sole remaining runnable
            // partition on a core (HV46 liveness limit), halt it before `handle_stop`.
            let mut spins = 0usize;
            while self.schedulers[cidx].current() == Some(pid) && spins < 8 {
                now_ns += HOST_QUANTUM_NS;
                assert!(self.tick_core(core_id, now_ns).is_some());
                spins += 1;
            }
            if self.schedulers[cidx].current() == Some(pid) {
                let next = self.schedulers[cidx]
                    .mark_halted(pid)
                    .expect("halt sole remaining partition during teardown");
                assert_eq!(
                    next, None,
                    "expected sole remaining partition on core {core_id}"
                );
            }
            if self.lifecycle.state(pid) == Some(LifecycleSlotState::Running) {
                self.stop_agent(pid).expect("stop during teardown");
            }
            if matches!(
                self.lifecycle.state(pid),
                Some(
                    LifecycleSlotState::Stopped
                        | LifecycleSlotState::Scrubbing
                        | LifecycleSlotState::Loaded
                )
            ) {
                let _ = self.scrub_agent(pid).expect("scrub during teardown");
            }
        }
        assert!(self.address_spaces.destroy_partition(0, &mut self.pt_mem));
        assert!(self.address_spaces.is_empty());
        assert_eq!(self.pt_mem.free_count(), REF_TOTAL_FRAMES);
        assert_eq!(self.pt_mem.live_pool_frames(), 0);
        self.pt_mem.assert_pool_conservation();
    }
}

#[test]
fn section_7_3_layout_memory_budget_and_pinning() {
    let map = StaticPartitionMap::reference_64_agent_layout(BASE_HPA);
    assert_eq!(map.validate(), Ok(()));

    // 2 dedicated P0 cores (0..=1), 14 shared agent cores (2..=15), 2 ms host quantum.
    assert_eq!(map.total_cores, 16);
    assert_eq!(map.p0_worker_count, 2);
    assert_eq!(map.worker_core(0), Some(0));
    assert_eq!(map.worker_core(1), Some(1));
    assert_eq!(map.worker_core(2), None);
    assert_eq!(HOST_QUANTUM_NS, 2_000_000);

    // Exact 592 MiB cvm-hv + L0_SWIOTLB budget.
    assert_eq!(map.hv_reserved.len, 8 * MIB);
    assert_eq!(HV_CODE_DATA_SIZE, 8 * MIB);
    assert_eq!(map.swiotlb.len, 64 * MIB);
    assert_eq!(SWIOTLB_DEFAULT_SIZE, 64 * MIB);
    assert_eq!(map.pt_pool.hpa.len, 520 * MIB);
    assert_eq!(map.pt_pool.total_frames(), 133_120);
    assert_eq!(map.pt_pool.total_frames() as usize, REF_TOTAL_FRAMES);
    assert_eq!(
        map.hv_reserved.len + map.swiotlb.len + map.pt_pool.hpa.len,
        592 * MIB
    );

    // Exact 512 MiB Partition 0 RAM.
    let p0 = map.p0_slice().expect("P0 slice");
    assert_eq!(p0.partition_id, 0);
    assert_eq!(p0.kind, PartitionKind::Partition0);
    assert_eq!(p0.hpa.len, 512 * MIB);
    assert_eq!(P0_DEFAULT_RAM_SIZE, 512 * MIB);
    assert_eq!(p0.pt_quota_frames, P0_PT_QUOTA_FRAMES);

    // 64 disjoint 2 MiB-aligned agent slices (32 MiB fixed + 974 MiB payload = 1006 MiB each).
    let mut all_ranges: Vec<HpaRange> = vec![map.hv_reserved, map.swiotlb, map.pt_pool.hpa, p0.hpa];
    let mut per_core_counts = [0usize; AGENT_CORE_COUNT];
    let mut per_worker_counts = [0usize; 2];
    let mut total_payload = 0u64;
    let mut total_fixed = 0u64;

    for pid in 1..=(MAX_AGENTS as u16) {
        let slice = map.partition(pid).expect("agent slice");
        assert_eq!(slice.partition_id, pid);
        assert_eq!(slice.kind, PartitionKind::Agent);
        assert!(slice.hpa.is_aligned_to(LARGE_PAGE_SIZE));
        assert_eq!(slice.kernel_typed_len, 16 * MIB);
        assert_eq!(slice.dma_offset, 16 * MIB);
        assert_eq!(AGENT_DMA_ARENA_SIZE, 16 * MIB);
        assert_eq!(slice.hpa.len, 1006 * MIB);
        assert_eq!(slice.pt_quota_frames, AGENT_PT_QUOTA_FRAMES);
        assert!((AGENT_CORES_START..=AGENT_CORES_END).contains(&slice.core_id));
        // Independent worker oracle catches alternating-vs-halves drift.
        assert_eq!(slice.p0_worker_id, expected_worker_for_agent(pid));
        per_core_counts[core_idx(slice.core_id)] += 1;
        per_worker_counts[usize::from(slice.p0_worker_id)] += 1;

        let fixed = slice.kernel_typed_len + AGENT_DMA_ARENA_SIZE;
        assert_eq!(fixed, 32 * MIB);
        total_fixed += fixed;
        total_payload += slice.hpa.len - fixed;
        all_ranges.push(slice.hpa);

        // Cross-check hv-abi BootInfo validity for every slot.
        let bi = make_boot_info(&map, pid);
        assert_eq!(bi.validate(), Ok(()));
    }

    assert_eq!(total_fixed, 2 * 1024 * MIB); // 2.0 GiB
    assert_eq!(total_payload, 64 * 974 * MIB); // ~60.875 GiB (~60.9 GiB)
    assert_eq!(per_worker_counts, [32, 32]);
    // 64 / 14 = 4 rem 8: 8 cores hold 5 agents, 6 cores hold 4 agents.
    assert_eq!(per_core_counts.iter().filter(|&&c| c == 5).count(), 8);
    assert_eq!(per_core_counts.iter().filter(|&&c| c == 4).count(), 6);
    assert_eq!(per_core_counts.iter().sum::<usize>(), 64);

    // Every pair among all 68 static HPA regions is disjoint, aligned, and within 64 GiB.
    for (i, a) in all_ranges.iter().enumerate() {
        assert!(a.is_aligned_to(LARGE_PAGE_SIZE));
        let end = a.end().expect("no overflow");
        assert!(end - BASE_HPA <= REF_TOTAL_RAM);
        for b in &all_ranges[i + 1..] {
            assert!(!a.overlaps(b), "overlap between {a:?} and {b:?}");
        }
    }
    let last_end = map.partition(64).unwrap().hpa.end().unwrap();
    assert_eq!(last_end - BASE_HPA, 65_488 * MIB); // 48 MiB spare in 64 GiB

    // Also confirm layout fits from HPA 0.
    let zero_based = StaticPartitionMap::reference_64_agent_layout(0);
    assert_eq!(zero_based.validate(), Ok(()));
    assert!(zero_based.partition(64).unwrap().hpa.end().unwrap() <= REF_TOTAL_RAM);

    // Negative validation checks.
    let mut bad_overlap = map.clone();
    bad_overlap.partitions[2].as_mut().unwrap().hpa.base =
        bad_overlap.partitions[1].unwrap().hpa.base;
    assert!(matches!(
        bad_overlap.validate(),
        Err(PartitionMapError::OverlappingRanges { .. })
    ));

    let mut bad_align = map.clone();
    bad_align.partitions[1].as_mut().unwrap().hpa.base += PAGE_SIZE;
    assert_eq!(
        bad_align.validate(),
        Err(PartitionMapError::InvalidPartitionHpa { partition_id: 1 })
    );

    let mut bad_core = map.clone();
    bad_core.partitions[1].as_mut().unwrap().core_id = 1;
    assert_eq!(
        bad_core.validate(),
        Err(PartitionMapError::AgentOnP0WorkerCore {
            partition_id: 1,
            core_id: 1
        })
    );

    let mut bad_pool = map.clone();
    bad_pool.pt_pool.hpa.len -= LARGE_PAGE_SIZE;
    assert!(matches!(
        bad_pool.validate(),
        Err(PartitionMapError::InsufficientPtPool { .. })
    ));

    let mut bad_quota = map.clone();
    bad_quota.partitions[64].as_mut().unwrap().pt_quota_frames = 0;
    assert_eq!(
        bad_quota.validate(),
        Err(PartitionMapError::ZeroPtQuota { partition_id: 64 })
    );
}

#[test]
fn worker_doorbell_and_snap_ack_routing_splits_64_agents_strictly_32_32() {
    let map = StaticPartitionMap::reference_64_agent_layout(BASE_HPA);
    assert_eq!(map.validate(), Ok(()));

    let doorbells = WorkerDoorbellTable::new();
    let ack_queues = SnapAckQueueTable::new();
    let worker_shared_storage = [AtomicVcpuSharedState::new(), AtomicVcpuSharedState::new()];
    let worker_shared = [&worker_shared_storage[0], &worker_shared_storage[1]];
    let mut ipi = RecordingIpi::default();

    let mut worker_counts = [0usize; 2];
    for pid in 1..=(MAX_AGENTS as u16) {
        let expected_worker = expected_worker_for_agent(pid);
        let expected_core = expected_worker; // worker 0 -> core 0, worker 1 -> core 1
        let other_worker = 1 - expected_worker;
        assert_eq!(map.worker_for_agent(pid), Some(expected_worker));
        assert_eq!(map.worker_core(expected_worker), Some(expected_core));
        worker_counts[usize::from(expected_worker)] += 1;

        let qmask = ring_index_to_mask(u32::from(pid % 4)).expect("valid queue mask");
        let prev_ipis = ipi.doorbells.len();
        let outcome = handle_dma_notify(&map, &doorbells, &worker_shared, pid, qmask, &mut ipi)
            .expect("dma notify");

        assert_eq!(outcome.worker_id, expected_worker);
        assert_eq!(outcome.target_core_id, expected_core);
        assert!(doorbells
            .slot(expected_worker)
            .unwrap()
            .has_agent_pending(pid));
        assert_eq!(
            doorbells
                .slot(expected_worker)
                .unwrap()
                .pending_queues_for(pid),
            qmask
        );
        assert!(!doorbells.slot(other_worker).unwrap().has_agent_pending(pid));
        assert_eq!(
            doorbells
                .slot(other_worker)
                .unwrap()
                .pending_queues_for(pid),
            0
        );
        assert_eq!(
            worker_shared[usize::from(expected_worker)].load_pending_events(Ordering::Acquire)
                & P0_EV_AGENT_DOORBELL,
            P0_EV_AGENT_DOORBELL
        );
        assert_eq!(ipi.doorbells[prev_ipis..], [expected_core]);

        // Also populate SnapAckQueue strictly on the assigned worker.
        let slot_off =
            (SNAP_CTRL_G2P_DATA.offset + usize::from(pid % 8) * SNAP_CTRL_G2P_SLOT_SIZE) as u32;
        assert_eq!(
            ack_queues
                .queue(expected_worker)
                .unwrap()
                .record_slot(pid, slot_off),
            Ok(true)
        );
    }
    assert_eq!(worker_counts, [32, 32]);

    // Clearing one agent affects ONLY that agent on its assigned worker.
    let target = 29u16;
    let target_worker = expected_worker_for_agent(target);
    let other_worker = 1 - target_worker;
    assert_ne!(doorbells.clear_agent_all(target), 0);
    assert_eq!(ack_queues.clear_agent_all(target), 1);

    assert!(!doorbells
        .slot(target_worker)
        .unwrap()
        .has_agent_pending(target));
    assert_eq!(
        doorbells
            .slot(target_worker)
            .unwrap()
            .pending_agents()
            .count_ones(),
        31
    );
    assert_eq!(
        doorbells
            .slot(other_worker)
            .unwrap()
            .pending_agents()
            .count_ones(),
        32
    );
    assert_eq!(ack_queues.queue(target_worker).unwrap().len(), 31);
    assert_eq!(ack_queues.queue(other_worker).unwrap().len(), 32);

    for pid in 1..=(MAX_AGENTS as u16) {
        if pid != target {
            let w = expected_worker_for_agent(pid);
            assert!(doorbells.slot(w).unwrap().has_agent_pending(pid));
        }
    }
}

#[test]
fn full_64_agent_bringup_and_pt_quota_isolation() {
    let mut c = Cluster64::boot_all_64();
    let mut local_tlb = NoopLocalTlb::default();

    // Exhaust agent 1's exact 2,048-frame PT quota on user ASID 1.
    let quota_victim = 1u16;
    let victim_limit = c
        .address_spaces
        .get(quota_victim)
        .unwrap()
        .quota()
        .limit_frames();
    assert_eq!(victim_limit, AGENT_PT_QUOTA_FRAMES as usize);

    let untyped_gpa = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
    let rw_prot = ProtFlags::READ.union(ProtFlags::WRITE);
    let rw_bits = rw_prot.bits();
    let mut mapped_count = 0u64;
    let mut hit_enomem = false;

    for i in 0..2100u64 {
        // One distinct 2 MiB PD slot per call forces a new 4 KiB PT leaf table each time.
        let vaddr = 0x0040_0000_0000u64 + i * LARGE_PAGE_SIZE;
        match mmu_map(
            &mut c.address_spaces,
            &mut c.pt_mem,
            &mut local_tlb,
            quota_victim,
            1,
            vaddr,
            untyped_gpa,
            rw_bits,
        ) {
            Ok(prog) => {
                assert_eq!(
                    prog,
                    MmuProgress {
                        done: 1,
                        status: 0,
                        resume_vaddr: 0
                    }
                );
                mapped_count += 1;
            }
            Err(HvStatus::Enomem) => {
                hit_enomem = true;
                break;
            }
            Err(other) => panic!("unexpected mmu_map error for victim: {other:?}"),
        }
    }

    assert!(hit_enomem, "agent 1 must hit ENOMEM at 2,048-frame quota");
    assert!(mapped_count > 2000);
    assert_eq!(
        c.address_spaces
            .get(quota_victim)
            .unwrap()
            .quota()
            .used_frames(),
        AGENT_PT_QUOTA_FRAMES as usize
    );

    // Repeating mmu_map while exhausted fails cleanly with zero frame leak.
    let free_before_retry = c.pt_mem.free_count();
    let retry_va = 0x0048_0000_0000u64;
    assert_eq!(
        mmu_map(
            &mut c.address_spaces,
            &mut c.pt_mem,
            &mut local_tlb,
            quota_victim,
            1,
            retry_va,
            untyped_gpa,
            rw_bits,
        ),
        Err(HvStatus::Enomem)
    );
    assert_eq!(c.pt_mem.free_count(), free_before_retry);

    // All 63 other agents still allocate and map user ASID pages with exact leaf PTEs.
    for pid in 2..=(MAX_AGENTS as u16) {
        let va = 0x0000_4000_0000u64;
        let res = mmu_map(
            &mut c.address_spaces,
            &mut c.pt_mem,
            &mut local_tlb,
            pid,
            1,
            va,
            untyped_gpa,
            rw_bits,
        );
        assert_eq!(
            res,
            Ok(MmuProgress {
                done: 1,
                status: 0,
                resume_vaddr: 0
            }),
            "sibling agent {pid} blocked by agent 1 quota"
        );
        let root_hpa = c
            .address_spaces
            .get(pid)
            .unwrap()
            .user_root(1)
            .unwrap()
            .root_hpa;
        let expected_hpa = c.map.gpa_to_hpa(pid, untyped_gpa).unwrap();
        let expected_pte = encode_user_leaf_4k(expected_hpa, rw_prot);
        assert_eq!(
            translate_user_leaf(&c.pt_mem, root_hpa, va),
            Some(expected_pte)
        );
    }

    assert_eq!(
        c.address_spaces.verify_all_isolation(&c.pt_mem, &c.map),
        Ok(())
    );
    c.pt_mem.assert_pool_conservation();
    c.teardown_all();
}

#[test]
fn single_agent_restart_isolates_all_63_siblings_on_5_and_4_agent_cores() {
    let mut c = Cluster64::boot_all_64();
    let mut local_tlb = NoopLocalTlb::default();
    let untyped_gpa = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
    let rw_bits = ProtFlags::READ.union(ProtFlags::WRITE).bits();

    c.dirty_all_64_agents();

    // Advance all 14 agent cores through 5 host quanta (10 ms) so every agent runs.
    let mut now_ns = 0u64;
    for _tick in 0..5 {
        now_ns += HOST_QUANTUM_NS;
        for core_id in AGENT_CORES_START..=AGENT_CORES_END {
            assert!(c.tick_core(core_id, now_ns).is_some());
        }
    }
    for pid in 1..=(MAX_AGENTS as u16) {
        let cidx = core_idx(c.map.partition(pid).unwrap().core_id);
        assert!(c.expected_quanta[usize::from(pid)] >= 1);
        assert_eq!(
            c.schedulers[cidx].slot(pid).unwrap().run_quanta,
            c.expected_quanta[usize::from(pid)]
        );
    }

    // Exercise full restart + complete 63-sibling verification for:
    //   1. `pid 29` (middle of 5-agent `core 2`), with a sibling actively holding a user ASID.
    //   2. A target on 4-agent `core 10`.
    //   3. `pid 64` (normal non-fault restart on `core 9`).
    let core2_agents = agents_on_core(&c.map, 2);
    assert_eq!(core2_agents.len(), 5);
    let core10_agents = agents_on_core(&c.map, 10);
    assert_eq!(core10_agents.len(), 4);
    let target_list = [core2_agents[2], core10_agents[1], 64u16];

    for &target in &target_list {
        let target_core = c.map.partition(target).unwrap().core_id;
        let core_agents = agents_on_core(&c.map, target_core);
        let c_idx = core_idx(target_core);

        // Give target an extra user ASID 3 so multi-ASID flush-before-free is exercised.
        let asid3_va = 0x0000_2060_0000u64;
        assert_eq!(
            mmu_map(
                &mut c.address_spaces,
                &mut c.pt_mem,
                &mut local_tlb,
                target,
                3,
                asid3_va,
                untyped_gpa + 2 * PAGE_SIZE,
                rw_bits,
            ),
            Ok(MmuProgress {
                done: 1,
                status: 0,
                resume_vaddr: 0
            })
        );

        let old_kernel_root = c
            .address_spaces
            .get(target)
            .unwrap()
            .agent_kernel_root()
            .unwrap()
            .root_hpa;
        let snaps = c.snapshot_all_except(target);
        let target_used_frames = c.address_spaces.get(target).unwrap().quota().used_frames();
        let pool_free_before = c.pt_mem.free_count();
        let target_worker = expected_worker_for_agent(target);
        let target_ev =
            c.shared_storage[usize::from(target)].load_pending_events(Ordering::Acquire);
        let target_db = c
            .doorbells
            .slot(target_worker)
            .unwrap()
            .pending_queues_for(target);
        assert_ne!(target_ev, 0);
        assert_ne!(target_db, 0);

        // 1. Stop rejects while target is executing user ASID on `target_core`.
        let saved_ev =
            c.shared_storage[usize::from(target)].swap_pending_events(0, Ordering::AcqRel);
        assert_eq!(
            c.active_users.try_enter_user_asid(
                target_core,
                target,
                &c.shared_storage[usize::from(target)]
            ),
            Ok(true)
        );
        assert!(matches!(
            c.stop_agent(target),
            Err(LifecycleError::PartitionActiveOnCore {
                partition_id,
                core_id,
            }) if partition_id == target && core_id == target_core
        ));
        assert_eq!(
            c.lifecycle.state(target),
            Some(LifecycleSlotState::Quiescing)
        );
        c.shared_storage[usize::from(target)].swap_pending_events(saved_ev, Ordering::Release);

        // Exit user ASID, rotate core off target, and stop cleanly.
        c.active_users.exit_user_asid(target_core, target);
        c.rotate_core_off(target_core, target, &mut now_ns);
        c.stop_agent(target).expect("stop target");
        assert_eq!(c.lifecycle.state(target), Some(LifecycleSlotState::Stopped));

        // Stop MUST preserve pending events, doorbell bits, and SnapAckQueue bits (for resume).
        assert_eq!(
            c.shared_storage[usize::from(target)].load_pending_events(Ordering::Acquire),
            target_ev,
            "Stop must not drain pending_events"
        );
        assert_eq!(
            c.doorbells
                .slot(target_worker)
                .unwrap()
                .pending_queues_for(target),
            target_db,
            "Stop must not drain doorbells"
        );
        assert_ne!(
            c.ack_queues.queue(target_worker).unwrap().pending_agents() & (1u64 << (target - 1)),
            0,
            "Stop must not drain SnapAckQueue"
        );

        // 2. Verify clean Stop -> Start resume preserves pending events/doorbells/ack bits.
        c.resume_stopped_agent(target)
            .expect("resume stopped target");
        assert_eq!(c.lifecycle.state(target), Some(LifecycleSlotState::Running));
        assert!(!c.active_users.is_halted(target, 0));
        assert_eq!(
            c.shared_storage[usize::from(target)].load_pending_events(Ordering::Acquire),
            target_ev
        );
        assert_eq!(
            c.doorbells
                .slot(target_worker)
                .unwrap()
                .pending_queues_for(target),
            target_db
        );

        // Stop again for full scrub -> reload -> start restart.
        c.rotate_core_off(target_core, target, &mut now_ns);
        c.stop_agent(target).expect("stop before scrub");

        // 3. Scrub MUST reject while target is still active in user ASID on `target_core`.
        let saved_ev2 =
            c.shared_storage[usize::from(target)].swap_pending_events(0, Ordering::AcqRel);
        assert_eq!(
            c.active_users.try_enter_user_asid(
                target_core,
                target,
                &c.shared_storage[usize::from(target)]
            ),
            Ok(true)
        );
        assert!(matches!(
            c.scrub_agent(target),
            Err(LifecycleError::PartitionActiveOnCore {
                partition_id,
                core_id,
            }) if partition_id == target && core_id == target_core
        ));
        assert_eq!(c.lifecycle.state(target), Some(LifecycleSlotState::Stopped));
        c.shared_storage[usize::from(target)].swap_pending_events(saved_ev2, Ordering::Release);
        c.active_users.exit_user_asid(target_core, target);

        // Put a sibling on the SAME core into an active user ASID during target's restart.
        let sibling_on_core = core_agents.iter().copied().find(|&p| p != target).unwrap();
        let sib_saved_ev =
            c.shared_storage[usize::from(sibling_on_core)].swap_pending_events(0, Ordering::AcqRel);
        assert_eq!(
            c.active_users.try_enter_user_asid(
                target_core,
                sibling_on_core,
                &c.shared_storage[usize::from(sibling_on_core)],
            ),
            Ok(true)
        );

        // Clear halted right before scrub to ensure `handle_scrub` itself calls `mark_halted`.
        c.active_users.clear_halted(target, 0);
        assert!(!c.active_users.is_halted(target, 0));

        // Attach sequence counter to verify synchronous TLB shootdown completes before free.
        c.slot_mem.reset_audit();
        c.tlb.clear();
        let seq = Arc::new(AtomicU64::new(0));
        c.tlb.seq = Some(Arc::clone(&seq));
        c.pt_mem.attach_seq(Arc::clone(&seq));

        let scrub_out = c.scrub_agent(target).expect("scrub target");
        assert_eq!(scrub_out.destroyed_user_asids, 3);
        assert!(scrub_out.destroyed_kernel_asid);
        assert_ne!(scrub_out.cleared_doorbells, 0);
        assert_eq!(scrub_out.cleared_snap_acks, 1);
        assert!(
            c.active_users.is_halted(target, 0),
            "handle_scrub must mark target halted"
        );
        // Same-core sibling stays active in its user ASID!
        assert_eq!(
            c.active_users.active_partition(target_core),
            sibling_on_core
        );

        // Shootdown hits ONLY `target_core` for PCIDs [1, 2, 3, 0] strictly before first free.
        assert_eq!(
            c.tlb.calls,
            vec![
                (target_core, 1),
                (target_core, 2),
                (target_core, 3),
                (target_core, 0)
            ]
        );
        let first_free = c.pt_mem.first_free_seq.expect("PT frames freed on scrub");
        assert!(c.tlb.last_flush_seq < first_free);
        c.pt_mem.clear_seq();
        c.tlb.seq = None;

        // Exact PT frame return and COMPLETE scrub zeroization (every GPR, seg base, all 4 KiB XSAVE).
        assert_eq!(c.pt_mem.free_count(), pool_free_before + target_used_frames);
        assert!(c.address_spaces.get(target).is_none());
        c.slot_mem.assert_agent_completely_zero(target);
        assert_eq!(
            c.slot_mem.zero_ram_calls[&target],
            vec![(0, c.map.partition(target).unwrap().hpa.len)]
        );
        assert_eq!(c.slot_mem.zero_dma_calls[&target], 1);
        assert_eq!(c.slot_mem.scrub_vcpu_calls[&target], 1);
        let tctx = &c.contexts[usize::from(target)];
        assert_eq!(tctx.gprs, SavedGprs::zeroed());
        assert_eq!(tctx.segment_bases, SegmentBases::zeroed());
        assert!(tctx.xsave.as_bytes().iter().all(|&b| b == 0));
        assert_eq!(
            c.shared_storage[usize::from(target)].load_pending_events(Ordering::Acquire),
            0
        );
        assert_eq!(
            c.doorbells
                .slot(target_worker)
                .unwrap()
                .pending_queues_for(target),
            0
        );
        assert_eq!(
            c.ack_queues.queue(target_worker).unwrap().pending_agents() & (1u64 << (target - 1)),
            0
        );

        // Zero scrub calls touched any of the 63 sibling agents.
        for pid in 1..=(MAX_AGENTS as u16) {
            if pid != target {
                assert!(c.slot_mem.zero_ram_calls[&pid].is_empty());
                assert_eq!(c.slot_mem.zero_dma_calls[&pid], 0);
                assert_eq!(c.slot_mem.scrub_vcpu_calls[&pid], 0);
            }
        }

        // Rotate all 14 agent cores during the restart window.
        assert!(c.schedulers[c_idx].slot(target).is_none());
        let mut seen_during_restart = BTreeSet::new();
        for _ in 0..(core_agents.len() - 1) {
            now_ns += HOST_QUANTUM_NS;
            for core_id in AGENT_CORES_START..=AGENT_CORES_END {
                let cur = c.tick_core(core_id, now_ns).expect("runnable agent");
                if core_id == target_core {
                    assert_ne!(cur, target);
                    seen_during_restart.insert(cur);
                }
            }
        }
        assert_eq!(seen_during_restart.len(), core_agents.len() - 1);

        // Release sibling's active user ASID and restore its saved event mask before comparing.
        assert_eq!(
            c.active_users.active_partition(target_core),
            sibling_on_core
        );
        c.active_users.exit_user_asid(target_core, sibling_on_core);
        c.shared_storage[usize::from(sibling_on_core)]
            .swap_pending_events(sib_saved_ev, Ordering::Release);

        // Reload target with a fresh distinct ELF64 (V2) and start it.
        let elf_v2 = make_static_elf(ELF_TEXT_VADDR_V2, 0xCC, 0xDD);
        c.load_and_start_agent(target, &elf_v2);
        assert_eq!(c.lifecycle.state(target), Some(LifecycleSlotState::Running));
        assert!(!c.active_users.is_halted(target, 0));
        assert_eq!(c.lifecycle.slot(target).unwrap().reload_count(), 2);
        assert!(!c.lifecycle.slot(target).unwrap().scrub_required());
        assert_eq!(
            c.lifecycle
                .slot(target)
                .unwrap()
                .loaded()
                .unwrap()
                .entry_point,
            ELF_TEXT_VADDR_V2
        );

        // Verify target's fresh post-restart context (exact V2 rip, rsp, CPL3 rflags, zero segs, clean XSAVE).
        let started_ctx = &c.contexts[usize::from(target)];
        assert_eq!(started_ctx.gprs.rip, ELF_TEXT_VADDR_V2);
        assert_eq!(started_ctx.gprs.rsp, INITIAL_RSP);
        assert_eq!(started_ctx.gprs.rflags, INITIAL_CPL3_RFLAGS);
        assert_eq!(started_ctx.segment_bases, SegmentBases::zeroed());
        assert_eq!(
            started_ctx.xsave,
            XsaveArea::new_init(&c.xsave_cfg).unwrap()
        );

        // Verify old user ASIDs 1..=3 are gone, fresh kernel root exists, and re-entry works.
        let new_sp = c.address_spaces.get(target).unwrap();
        assert!(new_sp.user_root(1).is_none());
        assert!(new_sp.user_root(2).is_none());
        assert!(new_sp.user_root(3).is_none());
        let new_kernel_root = new_sp.agent_kernel_root().unwrap().root_hpa;
        assert!(
            new_kernel_root == old_kernel_root || c.pt_mem.frames.contains_key(&new_kernel_root)
        );
        assert_eq!(
            c.active_users.try_enter_user_asid(
                target_core,
                target,
                &c.shared_storage[usize::from(target)]
            ),
            Ok(true)
        );
        c.active_users.exit_user_asid(target_core, target);

        // Fresh RAM has new .text at V2, zero old .text at V1, clean DMA/vcpu_state.
        assert!(c
            .slot_mem
            .read_ram_page(target, ELF_TEXT_VADDR_V2)
            .iter()
            .all(|&b| b == 0xCC));
        assert!(c
            .slot_mem
            .read_ram_page(target, ELF_TEXT_VADDR_V1)
            .iter()
            .all(|&b| b == 0));
        assert!(c.slot_mem.read_dma_page(target, 0).iter().all(|&b| b == 0));
        assert!(c.slot_mem.vcpu_marker(target).iter().all(|&b| b == 0));

        // Full quantum cycle on target's core includes target and all siblings.
        let mut seen_after_restart = BTreeSet::new();
        for _ in 0..core_agents.len() {
            now_ns += HOST_QUANTUM_NS;
            let cur = c.tick_core(target_core, now_ns).expect("runnable agent");
            seen_after_restart.insert(cur);
        }
        assert_eq!(seen_after_restart.len(), core_agents.len());
        assert!(seen_after_restart.contains(&target));

        // Exact snapshot verification for ALL 63 sibling agents (full context, full pages, exact run_quanta).
        c.assert_snapshots_exact(&snaps);

        // Re-dirty target before next iteration's sibling snapshot.
        let marker = (target as u8).wrapping_mul(5).wrapping_add(0x21);
        c.slot_mem.fill_agent_dirty_markers(target, marker);
        dirty_agent_context(
            &mut c.contexts[usize::from(target)],
            &c.xsave_cfg,
            target,
            marker,
        );
        c.shared_storage[usize::from(target)]
            .swap_pending_events(1u32 << (target % 4), Ordering::Release);
        let qmask = ring_index_to_mask(u32::from(target % 4)).unwrap();
        let worker_shared_storage = [AtomicVcpuSharedState::new(), AtomicVcpuSharedState::new()];
        let worker_shared = [&worker_shared_storage[0], &worker_shared_storage[1]];
        handle_dma_notify(
            &c.map,
            &c.doorbells,
            &worker_shared,
            target,
            qmask,
            &mut c.ipi,
        )
        .expect("re-notify");
        assert!(c
            .ack_queues
            .queue(target_worker)
            .unwrap()
            .record_slot(target, SNAP_CTRL_G2P_DATA.offset as u32)
            .unwrap());
        for asid in 1..=2u16 {
            let va = 0x0000_2000_0000 + u64::from(asid) * 0x0020_0000;
            assert_eq!(
                mmu_map(
                    &mut c.address_spaces,
                    &mut c.pt_mem,
                    &mut local_tlb,
                    target,
                    asid,
                    va,
                    untyped_gpa + u64::from(asid - 1) * PAGE_SIZE,
                    rw_bits,
                ),
                Ok(MmuProgress {
                    done: 1,
                    status: 0,
                    resume_vaddr: 0
                })
            );
        }
    }

    assert_eq!(
        c.address_spaces.verify_all_isolation(&c.pt_mem, &c.map),
        Ok(())
    );
    c.teardown_all();
}

#[test]
fn fault_injection_shootdown_and_zeroize_failures_stay_isolated_and_leak_free() {
    let mut c = Cluster64::boot_all_64();
    c.dirty_all_64_agents();

    let mut now_ns = 0u64;
    for _tick in 0..5 {
        now_ns += HOST_QUANTUM_NS;
        for core_id in AGENT_CORES_START..=AGENT_CORES_END {
            assert!(c.tick_core(core_id, now_ns).is_some());
        }
    }

    // 1. Shootdown failure on agent 29 (core 2): frames stay unfreed, ONLY slot 29 in Scrubbing,
    //    and all 63 siblings keep exact full state.
    let target_tlb = 29u16;
    assert_eq!(c.map.partition(target_tlb).unwrap().core_id, 2);
    let snaps_tlb = c.snapshot_all_except(target_tlb);
    let free_before_tlb_fail = c.pt_mem.free_count();

    c.rotate_core_off(2, target_tlb, &mut now_ns);
    c.stop_agent(target_tlb).expect("stop target");
    c.tlb.fail_on_core_pcid = Some((2, 2));
    assert!(matches!(
        c.scrub_agent(target_tlb),
        Err(LifecycleError::TlbShootdownFailed {
            partition_id: 29,
            core_id: 2,
            pcid: 2,
            status: HvStatus::Eio,
        })
    ));
    assert_eq!(
        c.lifecycle.state(target_tlb),
        Some(LifecycleSlotState::Scrubbing)
    );
    assert!(c.lifecycle.slot(target_tlb).unwrap().scrub_required());
    assert_eq!(c.pt_mem.free_count(), free_before_tlb_fail);
    assert!(c.address_spaces.get(target_tlb).is_some());

    // LoadElf and Start MUST refuse Scrubbing slot.
    let elf_v2 = make_static_elf(ELF_TEXT_VADDR_V2, 0x77, 0x88);
    stage_load_in_p0(&c.map, &mut c.p0_mem, target_tlb, &elf_v2);
    let c2_idx = core_idx(2);
    assert!(matches!(
        c.lifecycle.handle_load_elf(
            &c.map,
            test_p0_prot(),
            0,
            target_tlb,
            P0_SPEC_GPA,
            &mut c.address_spaces,
            &mut c.pt_mem,
            &mut c.tlb,
            &mut c.slot_mem,
            &mut c.p0_mem,
            &mut c.contexts,
            &c.schedulers[c2_idx],
            &c.active_users,
            &c.bounce,
            &c.xsave_cfg,
            &mut c.elf_scratch,
        ),
        Err(LifecycleError::SlotUnscrubbed {
            partition_id: 29,
            ..
        })
    ));
    let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = c
        .shared_storage
        .iter()
        .enumerate()
        .map(|(i, s)| (i != 0).then_some(s))
        .collect();
    assert!(matches!(
        c.lifecycle.handle_start(
            &c.map,
            0,
            target_tlb,
            &c.address_spaces,
            &shared_refs,
            &mut c.contexts,
            &mut c.schedulers[c2_idx],
            &c.active_users,
            &c.doorbells,
            &c.ack_queues,
            &c.xsave_cfg,
        ),
        Err(LifecycleError::SlotUnscrubbed {
            partition_id: 29,
            ..
        })
    ));
    c.assert_snapshots_exact(&snaps_tlb);

    // Clear shootdown fault and recover agent 29 cleanly.
    c.tlb.fail_on_core_pcid = None;
    let _ = c.scrub_agent(target_tlb).expect("retry scrub ok");
    c.load_and_start_agent(target_tlb, &elf_v2);
    assert_eq!(
        c.lifecycle.state(target_tlb),
        Some(LifecycleSlotState::Running)
    );
    c.assert_snapshots_exact(&snaps_tlb);

    // 2. Zeroize faults across RAM, DMA, and vcpu_state on 3 different agents/cores.
    let fault_cases = [
        (15u16, ScrubPhase::Ram),
        (30u16, ScrubPhase::DmaArena),
        (64u16, ScrubPhase::VcpuState),
    ];
    for (pid, expected_phase) in fault_cases {
        let core_id = c.map.partition(pid).unwrap().core_id;
        let snaps = c.snapshot_all_except(pid);
        c.rotate_core_off(core_id, pid, &mut now_ns);
        c.stop_agent(pid).expect("stop before zeroize fault");
        match expected_phase {
            ScrubPhase::Ram => c.slot_mem.fail_ram_zero = Some(pid),
            ScrubPhase::DmaArena => c.slot_mem.fail_dma_zero = Some(pid),
            ScrubPhase::VcpuState => c.slot_mem.fail_vcpu_scrub = Some(pid),
        }
        assert!(matches!(
            c.scrub_agent(pid),
            Err(LifecycleError::ScrubFailed { partition_id, phase })
                if partition_id == pid && phase == expected_phase
        ));
        assert_eq!(c.lifecycle.state(pid), Some(LifecycleSlotState::Scrubbing));
        assert!(c.lifecycle.slot(pid).unwrap().scrub_required());
        c.assert_snapshots_exact(&snaps);

        c.slot_mem.fail_ram_zero = None;
        c.slot_mem.fail_dma_zero = None;
        c.slot_mem.fail_vcpu_scrub = None;
        let _ = c.scrub_agent(pid).expect("recovery scrub");
        let fresh = make_static_elf(ELF_TEXT_VADDR_V2, 0x33, 0x44);
        c.load_and_start_agent(pid, &fresh);
        assert_eq!(c.lifecycle.state(pid), Some(LifecycleSlotState::Running));
        c.assert_snapshots_exact(&snaps);
    }

    // 3. Repeated restarts across ALL 14 agent cores (+ repeat on core 2): exact sibling
    //    isolation AND zero PT-frame leaks after every single restart!
    let mut restart_targets: Vec<u16> = (AGENT_CORES_START..=AGENT_CORES_END)
        .map(|core_id| agents_on_core(&c.map, core_id)[0])
        .collect();
    restart_targets.push(agents_on_core(&c.map, 2)[0]);

    for (round, pid) in restart_targets.into_iter().enumerate() {
        let core_id = c.map.partition(pid).unwrap().core_id;
        let snaps = c.snapshot_all_except(pid);
        let used = c.address_spaces.get(pid).unwrap().quota().used_frames();
        let free_before = c.pt_mem.free_count();
        c.rotate_core_off(core_id, pid, &mut now_ns);
        c.stop_agent(pid).expect("stop in loop");
        let _ = c.scrub_agent(pid).expect("scrub in loop");
        assert_eq!(c.pt_mem.free_count(), free_before + used);
        let elf = make_static_elf(
            if round % 2 == 0 {
                ELF_TEXT_VADDR_V1
            } else {
                ELF_TEXT_VADDR_V2
            },
            round as u8,
            0xEE,
        );
        c.load_and_start_agent(pid, &elf);
        let reloaded_used = c.address_spaces.get(pid).unwrap().quota().used_frames();
        assert_eq!(
            c.pt_mem.free_count(),
            free_before + used - reloaded_used,
            "PT frame leak after restart round {round} (agent {pid})"
        );
        c.assert_snapshots_exact(&snaps);
    }

    c.teardown_all();
}

#[test]
fn partition_control_wire_dispatch_and_direct_check_p0_caller_under_64_agents() {
    let mut c = Cluster64::boot_all_64();
    c.dirty_all_64_agents();

    let target = 43u16; // core 2
    let c2_idx = core_idx(2);
    let mut now_ns = 0u64;
    for _tick in 0..5 {
        now_ns += HOST_QUANTUM_NS;
        for core_id in AGENT_CORES_START..=AGENT_CORES_END {
            assert!(c.tick_core(core_id, now_ns).is_some());
        }
    }
    let snaps = c.snapshot_all_except(target);

    // Direct HV19 `check_p0_caller` and `handle_query_state` reject all 64 non-P0 callers
    // independently of `p0_gate::check_caller_permission`.
    assert_eq!(check_p0_caller(0), Ok(()));
    for caller in 1..=(MAX_AGENTS as u16) {
        assert_eq!(
            check_p0_caller(caller),
            Err(LifecycleError::NotPartition0 {
                caller_partition_id: caller
            })
        );
        assert_eq!(
            c.lifecycle.handle_query_state(&c.map, caller, target),
            Err(LifecycleError::NotPartition0 {
                caller_partition_id: caller
            })
        );
    }

    let make_regs = |op: PartitionOp, arg_gpa: u64| {
        let raw = P0Call::PartitionControl {
            target_partition: target,
            op,
            arg_gpa,
        }
        .to_raw_regs();
        HypercallRegs {
            rax: raw[0],
            rdi: raw[1],
            rsi: raw[2],
            rdx: raw[3],
            r10: raw[4],
            ..HypercallRegs::default()
        }
    };

    #[cfg(feature = "test-console")]
    struct NoConsole;
    #[cfg(feature = "test-console")]
    impl cvm_hv::p0_gate::ConsoleSink for NoConsole {
        fn write_console(&mut self, _agent_partition: u16, _bytes: &[u8]) -> Result<(), HvStatus> {
            Ok(())
        }
    }

    let elf_v2 = make_static_elf(ELF_TEXT_VADDR_V2, 0x99, 0x88);
    stage_load_in_p0(&c.map, &mut c.p0_mem, target, &elf_v2);
    c.rotate_core_off(2, target, &mut now_ns);

    let mut p0_mem_gate = MockP0Mem::new(P0_TEST_MEM_LEN);
    let mut ipi_gate = RecordingIpi::default();
    let shared_refs: Vec<Option<&AtomicVcpuSharedState>> = c
        .shared_storage
        .iter()
        .enumerate()
        .map(|(i, s)| (i != 0).then_some(s))
        .collect();
    let mut inner = NoP0Extension;
    let mut ext = PartitionLifecycleExtHandler {
        table: &mut c.lifecycle,
        map: &c.map,
        p0_prot: test_p0_prot(),
        caller_core_id: 0,
        address_spaces: &mut c.address_spaces,
        pt_mem: &mut c.pt_mem,
        tlb: &mut c.tlb,
        slot_mem: &mut c.slot_mem,
        p0_mem: &mut c.p0_mem,
        agent_shared: &shared_refs,
        contexts: &mut c.contexts,
        scheduler: &mut c.schedulers[c2_idx],
        active_users: &c.active_users,
        doorbells: &c.doorbells,
        ack_queues: &c.ack_queues,
        bounce_quiesce: &c.bounce,
        event_ipi: &mut c.ipi,
        xsave_config: &c.xsave_cfg,
        elf_scratch: &mut c.elf_scratch,
        inner: &mut inner,
    };
    #[cfg(feature = "test-console")]
    let mut console = NoConsole;

    // Helper calling dispatch_p0_call through the wire path.
    let q_regs = make_regs(PartitionOp::QueryState, 0);
    for caller in 1..=(MAX_AGENTS as u16) {
        let res = dispatch_p0_call(
            &c.map,
            caller,
            0,
            0,
            0x10_0000,
            &q_regs,
            &[] as &[&[&AtomicVcpuSharedState]],
            None,
            &c.active_users,
            &c.ack_queues,
            &mut p0_mem_gate,
            &mut ipi_gate,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console,
        );
        assert_eq!(res.rax, HvStatus::Eperm.as_u64());
    }

    // Full Stop -> Scrub -> LoadElf -> Start restart cycle through 0x0105 wire dispatch.
    let steps = [
        (PartitionOp::QueryState, 0, PartitionState::Running),
        (PartitionOp::Stop, 0, PartitionState::Stopped),
        (PartitionOp::Scrub, 0, PartitionState::Empty),
        (PartitionOp::LoadElf, P0_SPEC_GPA, PartitionState::Ready),
        (PartitionOp::Start, 0, PartitionState::Running),
    ];
    for (op, arg_gpa, expected_state) in steps {
        if op != PartitionOp::QueryState {
            let regs = make_regs(op, arg_gpa);
            let res = dispatch_p0_call(
                &c.map,
                0,
                0,
                0,
                0x10_0000,
                &regs,
                &[] as &[&[&AtomicVcpuSharedState]],
                None,
                &c.active_users,
                &c.ack_queues,
                &mut p0_mem_gate,
                &mut ipi_gate,
                &mut ext,
                #[cfg(feature = "test-console")]
                &mut console,
            );
            assert_eq!(res.rax, HvStatus::Ok.as_u64(), "wire op {op:?} failed");
        }
        let qres = dispatch_p0_call(
            &c.map,
            0,
            0,
            0,
            0x10_0000,
            &q_regs,
            &[] as &[&[&AtomicVcpuSharedState]],
            None,
            &c.active_users,
            &c.ack_queues,
            &mut p0_mem_gate,
            &mut ipi_gate,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console,
        );
        assert_eq!(qres.rax, HvStatus::Ok.as_u64());
        assert_eq!(qres.rdx, u64::from(expected_state.as_u32()));
    }
    c.expected_quanta[usize::from(target)] = 0;
    assert_eq!(c.contexts[usize::from(target)].gprs.rip, ELF_TEXT_VADDR_V2);
    assert_eq!(c.contexts[usize::from(target)].gprs.rsp, INITIAL_RSP);
    assert_eq!(
        c.contexts[usize::from(target)].gprs.rflags,
        INITIAL_CPL3_RFLAGS
    );
    c.assert_snapshots_exact(&snaps);

    c.teardown_all();
}
