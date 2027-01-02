//! Static partition HPA map, DMA sub-slices, core pinning, worker routing, and
//! page-table frame pool quotas.
//!
//! Implements `HV02-static-partition-map` (design §3.1, §3.3, §7.1, §7.3).
//!
//! This module is pure safe Rust (`#![no_std]`, zero heap allocation, zero `unsafe`).

use hv_abi::{LARGE_PAGE_SIZE, MAX_AGENT_VCPUS, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT};

/// Maximum number of concurrent agent partitions (`1..=MAX_AGENTS`).
pub const MAX_AGENTS: usize = 64;

/// Maximum number of Partition 0 worker cores (`2` in the §7.3 reference config).
pub const MAX_P0_WORKERS: usize = 8;

/// Maximum number of physical CPU cores (`16` in the §7.3 reference config).
pub const MAX_CORES: usize = 64;

/// Maximum number of total partition slots (`Partition 0` + `MAX_AGENTS` agents).
pub const MAX_PARTITIONS: usize = 1 + MAX_AGENTS;

/// Default per-agent page-table frame quota (`8 MiB / 4 KiB = 2048` frames).
pub const AGENT_PT_QUOTA_FRAMES: u32 = 2048;

/// Default Partition 0 page-table frame quota (`8 MiB / 4 KiB = 2048` frames).
pub const P0_PT_QUOTA_FRAMES: u32 = 2048;

/// Default `cvm-hv` code, data, per-core stacks, and supervisor entry area size (`8 MiB`).
pub const HV_CODE_DATA_SIZE: u64 = 8 * 1024 * 1024;

/// Default `L0_SWIOTLB` shared-RMP bounce arena size (`64 MiB`).
pub const SWIOTLB_DEFAULT_SIZE: u64 = 64 * 1024 * 1024;

/// Default Partition 0 RAM size (`512 MiB`).
pub const P0_DEFAULT_RAM_SIZE: u64 = 512 * 1024 * 1024;

/// Fixed `[KERNEL_TYPED_MEM]` length per agent partition (`16 MiB`).
pub const AGENT_FIXED_KERNEL_MEM: u64 = 16 * 1024 * 1024;

/// Fixed `[STATIC_DMA_ARENA]` length per agent partition (`16 MiB`).
pub const AGENT_DMA_ARENA_SIZE: u64 = STATIC_DMA_ARENA_SIZE as u64;

/// Exclusive architectural upper bound for x86-64 52-bit physical addresses (`2^52`).
pub const MAX_HPA_END: u64 = 1u64 << 52;

/// Total physical cores in the §7.3 reference layout.
const REF_TOTAL_CORES: u16 = 16;

/// Number of dedicated Partition 0 worker cores in the §7.3 reference layout.
const REF_P0_WORKER_COUNT: usize = 2;

/// Total outer CVM RAM in the §7.3 reference layout (`64 GiB`).
const REF_TOTAL_RAM: u64 = 64 * 1024 * 1024 * 1024;

/// Total page-table pool size in the §7.3 reference layout (`512 MiB + 8 MiB = 520 MiB`).
const REF_PT_POOL_SIZE: u64 = ((MAX_AGENTS as u64) * (AGENT_PT_QUOTA_FRAMES as u64)
    + (P0_PT_QUOTA_FRAMES as u64))
    * PAGE_SIZE;

/// Fixed non-agent HPA footprint in the §7.3 reference layout (`8 + 64 + 520 + 512 = 1104 MiB`).
const REF_FIXED_OVERHEAD: u64 =
    HV_CODE_DATA_SIZE + SWIOTLB_DEFAULT_SIZE + REF_PT_POOL_SIZE + P0_DEFAULT_RAM_SIZE;

/// Per-agent HPA slice size in the §7.3 reference layout, rounded down to 2 MiB (`1006 MiB`).
const REF_AGENT_SLICE_SIZE: u64 =
    ((REF_TOTAL_RAM - REF_FIXED_OVERHEAD) / (MAX_AGENTS as u64)) & !(LARGE_PAGE_SIZE - 1);

const _: () = {
    assert!(LARGE_PAGE_SIZE.is_power_of_two());
    assert!(PAGE_SIZE.is_power_of_two());
    assert!(AGENT_DMA_ARENA_SIZE.is_multiple_of(LARGE_PAGE_SIZE));
    assert!(AGENT_FIXED_KERNEL_MEM.is_multiple_of(LARGE_PAGE_SIZE));
    assert!(HV_CODE_DATA_SIZE.is_multiple_of(LARGE_PAGE_SIZE));
    assert!(SWIOTLB_DEFAULT_SIZE.is_multiple_of(LARGE_PAGE_SIZE));
    assert!(P0_DEFAULT_RAM_SIZE.is_multiple_of(LARGE_PAGE_SIZE));
    assert!(REF_PT_POOL_SIZE == 520 * 1024 * 1024);
    assert!(REF_AGENT_SLICE_SIZE == 1006 * 1024 * 1024);
    assert!(REF_FIXED_OVERHEAD + (MAX_AGENTS as u64) * REF_AGENT_SLICE_SIZE <= REF_TOTAL_RAM);
};

/// Half-open host physical address range `[base, base + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpaRange {
    /// Starting host physical address (inclusive).
    pub base: u64,
    /// Length in bytes.
    pub len: u64,
}

impl HpaRange {
    /// Constructs a new [`HpaRange`].
    #[must_use]
    pub const fn new(base: u64, len: u64) -> Self {
        Self { base, len }
    }

    /// Returns the exclusive end address `base + len`, or `None` on overflow.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.base.checked_add(self.len)
    }

    /// Returns `true` if `len == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if `align` is a nonzero power of two and both `base` and
    /// `len` are multiples of `align`.
    #[must_use]
    pub const fn is_aligned_to(&self, align: u64) -> bool {
        if align == 0 || !align.is_power_of_two() {
            return false;
        }
        let mask = align - 1;
        (self.base & mask) == 0 && (self.len & mask) == 0
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    ///
    /// Returns `false` if either range is empty or overflows `u64`. Callers
    /// validating untrusted layouts must check [`Self::end`] first.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let (Some(a_end), Some(b_end)) = (self.end(), other.end()) else {
            return false;
        };
        self.base < b_end && other.base < a_end
    }

    /// Returns `true` if `inner` lies completely within `self` without overflow.
    #[must_use]
    pub const fn contains_range(&self, inner: &Self) -> bool {
        let (Some(outer_end), Some(inner_end)) = (self.end(), inner.end()) else {
            return false;
        };
        inner.base >= self.base && inner_end <= outer_end
    }
}

/// Role of a static partition slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// Privileged `CPL3` I/O, crypto, and backup service partition (ID `0`).
    Partition0,
    /// Isolated agent microVM partition (ID `1..=MAX_AGENTS`).
    Agent,
}

/// Static memory, CPU-pinning, routing, and quota descriptor for one partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSlice {
    /// Static partition identifier (`0` = Partition 0, `1..=MAX_AGENTS` = agents).
    pub partition_id: u16,
    /// Partition role.
    pub kind: PartitionKind,
    /// Static 2 MiB-aligned host physical address slice owned by this partition.
    pub hpa: HpaRange,
    /// For agents: 2 MiB-aligned offset of `[STATIC_DMA_ARENA]` inside `hpa`
    /// (length [`AGENT_DMA_ARENA_SIZE`], disjoint from `[0, kernel_typed_len)`).
    /// Must be `0` for Partition 0.
    pub dma_offset: u64,
    /// For agents: length of `[KERNEL_TYPED_MEM]` starting at GPA `0`
    /// (2 MiB-aligned, typically [`AGENT_FIXED_KERNEL_MEM`]).
    /// Must be `0` for Partition 0.
    pub kernel_typed_len: u64,
    /// Pinned physical CPU core ID (single-threaded, `nosmt`). vCPU `n` of an agent runs on core
    /// `core_id + n`.
    pub core_id: u16,
    /// Number of vCPUs: `1..=MAX_AGENT_VCPUS` for an agent, and `1` for Partition 0.
    pub vcpu_count: u16,
    /// Static Partition 0 worker index (`0..p0_worker_count`).
    ///
    /// For agents, this selects the worker serving the agent (§7.1). For
    /// Partition 0, it identifies the primary worker and must satisfy
    /// `p0_worker_cores[p0_worker_id] == core_id`.
    pub p0_worker_id: u16,
    /// Maximum number of 4 KiB page-table frames this partition may allocate
    /// across all ASIDs.
    pub pt_quota_frames: u32,
}

/// Host physical address range backing `cvm-hv`'s page-table frame pool.
///
/// The pool is 4 KiB-framed and must also be 2 MiB-aligned as a static region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtFramePool {
    /// Backing host physical address range.
    pub hpa: HpaRange,
}

impl PtFramePool {
    /// Constructs a new [`PtFramePool`] over `hpa`.
    #[must_use]
    pub const fn new(hpa: HpaRange) -> Self {
        Self { hpa }
    }

    /// Returns the total number of 4 KiB frames in this pool.
    #[must_use]
    pub const fn total_frames(&self) -> u64 {
        self.hpa.len / PAGE_SIZE
    }
}

/// Validation failure returned by [`StaticPartitionMap::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionMapError {
    /// `hv_reserved` is empty, overflows `u64`, exceeds [`MAX_HPA_END`], or is
    /// not 2 MiB-aligned.
    InvalidHvReserved,
    /// `swiotlb` is empty, overflows `u64`, exceeds [`MAX_HPA_END`], or is not
    /// 2 MiB-aligned.
    InvalidSwiotlb,
    /// `pt_pool.hpa` is empty, overflows `u64`, exceeds [`MAX_HPA_END`], or is
    /// not 2 MiB-aligned.
    InvalidPtPool,
    /// `total_cores` is `0` or exceeds [`MAX_CORES`].
    InvalidTotalCores,
    /// `p0_worker_count` is `0` or exceeds [`MAX_P0_WORKERS`].
    InvalidP0WorkerCount,
    /// A Partition 0 worker entry names a core ID `>= total_cores`.
    InvalidP0WorkerCore { worker_id: u16, core_id: u16 },
    /// Two Partition 0 worker entries reference the same physical core.
    DuplicateP0WorkerCore { core_id: u16 },
    /// `partition_count` is `0` or exceeds [`MAX_PARTITIONS`].
    InvalidPartitionCount,
    /// A slot in `0..partition_count` is `None`, or a slot at or past
    /// `partition_count` is `Some`.
    InconsistentPartitionSlots { slot: usize },
    /// Slot `0` does not contain Partition 0 (`partition_id == 0`,
    /// [`PartitionKind::Partition0`]).
    MissingOrInvalidPartition0,
    /// An agent slot contains [`PartitionKind::Partition0`], or its
    /// `partition_id` is `0` or exceeds [`MAX_AGENTS`].
    InvalidAgentIdentity { slot: usize, partition_id: u16 },
    /// Partition IDs are duplicated or not strictly increasing across slots.
    InvalidPartitionOrder { slot: usize, partition_id: u16 },
    /// A partition's `hpa` range is empty, overflows `u64`, exceeds
    /// [`MAX_HPA_END`], or is not 2 MiB-aligned.
    InvalidPartitionHpa { partition_id: u16 },
    /// A partition's `hpa.len` exceeds [`USER_VA_LIMIT`].
    RamExceedsUserVaLimit { partition_id: u16 },
    /// Partition 0 has a nonzero `dma_offset` or `kernel_typed_len`.
    UnexpectedP0SubSlice,
    /// An agent's `kernel_typed_len` is `0` or not 2 MiB-aligned.
    InvalidKernelTypedLen { partition_id: u16 },
    /// An agent's `hpa.len` is smaller than
    /// `kernel_typed_len + AGENT_DMA_ARENA_SIZE + LARGE_PAGE_SIZE`.
    AgentSliceTooSmall { partition_id: u16 },
    /// An agent's `dma_offset` is not 2 MiB-aligned or its DMA arena extends
    /// outside `hpa`.
    InvalidDmaOffset { partition_id: u16 },
    /// An agent's DMA sub-slice overlaps its `[0, kernel_typed_len)` region.
    DmaOverlapsKernelTyped { partition_id: u16 },
    /// Partition 0 doesn't have one vCPU, or an agent doesn't have `1..=MAX_AGENT_VCPUS`.
    InvalidVcpuCount { partition_id: u16, vcpu_count: u16 },
    /// A partition's `core_id` is `>= total_cores` (or Partition 0 is not on a
    /// configured P0 worker core).
    InvalidCoreId { partition_id: u16, core_id: u16 },
    /// An agent is pinned to a physical core dedicated to Partition 0.
    AgentOnP0WorkerCore { partition_id: u16, core_id: u16 },
    /// Two agents would share a core, and one of them has several vCPUs.
    SharedVcpuCore { partition_id: u16, core_id: u16 },
    /// A partition's `p0_worker_id` is `>= p0_worker_count` (or, for Partition 0,
    /// does not map to `core_id`).
    InvalidP0WorkerId { partition_id: u16, worker_id: u16 },
    /// A partition specifies `pt_quota_frames == 0`.
    ZeroPtQuota { partition_id: u16 },
    /// The sum of all partition page-table quotas exceeds
    /// [`PtFramePool::total_frames`].
    InsufficientPtPool {
        required_frames: u64,
        available_frames: u64,
    },
    /// Two static HPA regions overlap, violating spatial disjointness (§3.3).
    OverlappingRanges { first: HpaRange, second: HpaRange },
}

/// Complete static physical memory, core-pinning, routing, and quota map
/// consumed by `cvm-hv` at boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticPartitionMap {
    /// Reserved `cvm-hv` code, data, per-core stacks, and entry area (2 MiB-aligned).
    pub hv_reserved: HpaRange,
    /// Shared-RMP `L0_SWIOTLB` bounce arena (2 MiB-aligned).
    pub swiotlb: HpaRange,
    /// Page-table frame pool (2 MiB-aligned range holding 4 KiB frames).
    pub pt_pool: PtFramePool,
    /// Physical core IDs dedicated to Partition 0 workers (`0..p0_worker_count`).
    pub p0_worker_cores: [u16; MAX_P0_WORKERS],
    /// Number of active entries in `p0_worker_cores`.
    pub p0_worker_count: usize,
    /// Total number of physical CPU cores (`1..=MAX_CORES`).
    pub total_cores: u16,
    /// Static partition table: slot `0` is Partition 0, slots `1..partition_count` are agents.
    pub partitions: [Option<PartitionSlice>; MAX_PARTITIONS],
    /// Number of active entries in `partitions`.
    pub partition_count: usize,
}

impl StaticPartitionMap {
    /// Constructs the §7.3 reference layout for 16 physical cores and 64 agents
    /// starting at `base_hpa` (fits within `64 GiB`).
    ///
    /// Layout from `base_hpa`:
    /// - `8 MiB` `hv_reserved`
    /// - `64 MiB` `L0_SWIOTLB`
    /// - `520 MiB` `pt_pool` (`64 * 2048` agent frames + `2048` P0 frames)
    /// - `512 MiB` Partition 0 RAM (workers pinned to cores `0` and `1`)
    /// - `64 * 1006 MiB` agent slices (cores `2..16` round-robin, workers `0..2` round-robin)
    ///
    /// Total span is `65,488 MiB`, leaving `48 MiB` spare inside `64 GiB`.
    /// Each agent gets `16 MiB` kernel typed memory, `16 MiB` DMA arena, and
    /// `974 MiB` user/cache untyped memory.
    ///
    /// # Panics
    ///
    /// Panics if adding the layout size to `base_hpa` overflows `u64`.
    #[must_use]
    pub const fn reference_64_agent_layout(base_hpa: u64) -> Self {
        let mut cursor = base_hpa;

        let hv_reserved = HpaRange::new(cursor, HV_CODE_DATA_SIZE);
        cursor = cursor
            .checked_add(HV_CODE_DATA_SIZE)
            .expect("hv_reserved overflows u64");

        let swiotlb = HpaRange::new(cursor, SWIOTLB_DEFAULT_SIZE);
        cursor = cursor
            .checked_add(SWIOTLB_DEFAULT_SIZE)
            .expect("swiotlb overflows u64");

        let pt_pool = PtFramePool::new(HpaRange::new(cursor, REF_PT_POOL_SIZE));
        cursor = cursor
            .checked_add(REF_PT_POOL_SIZE)
            .expect("pt_pool overflows u64");

        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        p0_worker_cores[1] = 1;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(cursor, P0_DEFAULT_RAM_SIZE),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: P0_PT_QUOTA_FRAMES,
        });
        cursor = cursor
            .checked_add(P0_DEFAULT_RAM_SIZE)
            .expect("Partition 0 slice overflows u64");

        let agent_cores = (REF_TOTAL_CORES as usize) - REF_P0_WORKER_COUNT;
        let mut i = 0;
        while i < MAX_AGENTS {
            let hpa = HpaRange::new(cursor, REF_AGENT_SLICE_SIZE);
            cursor = cursor
                .checked_add(REF_AGENT_SLICE_SIZE)
                .expect("agent slice overflows u64");

            partitions[1 + i] = Some(PartitionSlice {
                partition_id: (i + 1) as u16,
                kind: PartitionKind::Agent,
                hpa,
                dma_offset: AGENT_FIXED_KERNEL_MEM,
                kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
                core_id: (REF_P0_WORKER_COUNT + (i % agent_cores)) as u16,
                vcpu_count: 1,
                p0_worker_id: (i % REF_P0_WORKER_COUNT) as u16,
                pt_quota_frames: AGENT_PT_QUOTA_FRAMES,
            });
            i += 1;
        }

        Self {
            hv_reserved,
            swiotlb,
            pt_pool,
            p0_worker_cores,
            p0_worker_count: REF_P0_WORKER_COUNT,
            total_cores: REF_TOTAL_CORES,
            partitions,
            partition_count: MAX_PARTITIONS,
        }
    }

    /// Validates all spatial disjointness, alignment, sub-slice, core-pinning,
    /// worker-routing, and page-table quota invariants.
    pub fn validate(&self) -> Result<(), PartitionMapError> {
        if !is_valid_large_range(&self.hv_reserved) {
            return Err(PartitionMapError::InvalidHvReserved);
        }
        if !is_valid_large_range(&self.swiotlb) {
            return Err(PartitionMapError::InvalidSwiotlb);
        }
        if !is_valid_large_range(&self.pt_pool.hpa) {
            return Err(PartitionMapError::InvalidPtPool);
        }

        if self.total_cores == 0 || (self.total_cores as usize) > MAX_CORES {
            return Err(PartitionMapError::InvalidTotalCores);
        }
        if self.p0_worker_count == 0 || self.p0_worker_count > MAX_P0_WORKERS {
            return Err(PartitionMapError::InvalidP0WorkerCount);
        }

        for w in 0..self.p0_worker_count {
            let core_id = self.p0_worker_cores[w];
            if core_id >= self.total_cores {
                return Err(PartitionMapError::InvalidP0WorkerCore {
                    worker_id: w as u16,
                    core_id,
                });
            }
            if self.p0_worker_cores[..w].contains(&core_id) {
                return Err(PartitionMapError::DuplicateP0WorkerCore { core_id });
            }
        }

        if self.partition_count == 0 || self.partition_count > MAX_PARTITIONS {
            return Err(PartitionMapError::InvalidPartitionCount);
        }
        for (slot, entry) in self
            .partitions
            .iter()
            .enumerate()
            .skip(self.partition_count)
        {
            if entry.is_some() {
                return Err(PartitionMapError::InconsistentPartitionSlots { slot });
            }
        }

        let p0_cores = &self.p0_worker_cores[..self.p0_worker_count];
        let mut ranges = [HpaRange::new(0, 0); 3 + MAX_PARTITIONS];
        ranges[0] = self.hv_reserved;
        ranges[1] = self.swiotlb;
        ranges[2] = self.pt_pool.hpa;
        let mut range_count = 3usize;
        let mut total_quota_frames = 0u64;
        let mut prev_id = 0u16;

        for slot in 0..self.partition_count {
            let part = self.partitions[slot]
                .as_ref()
                .ok_or(PartitionMapError::InconsistentPartitionSlots { slot })?;

            if slot == 0 {
                if part.partition_id != 0 || part.kind != PartitionKind::Partition0 {
                    return Err(PartitionMapError::MissingOrInvalidPartition0);
                }
            } else {
                if part.kind != PartitionKind::Agent
                    || part.partition_id == 0
                    || (part.partition_id as usize) > MAX_AGENTS
                {
                    return Err(PartitionMapError::InvalidAgentIdentity {
                        slot,
                        partition_id: part.partition_id,
                    });
                }
                if part.partition_id <= prev_id {
                    return Err(PartitionMapError::InvalidPartitionOrder {
                        slot,
                        partition_id: part.partition_id,
                    });
                }
                prev_id = part.partition_id;
            }

            if !is_valid_large_range(&part.hpa) {
                return Err(PartitionMapError::InvalidPartitionHpa {
                    partition_id: part.partition_id,
                });
            }
            if part.hpa.len > USER_VA_LIMIT {
                return Err(PartitionMapError::RamExceedsUserVaLimit {
                    partition_id: part.partition_id,
                });
            }

            let max_vcpus = match part.kind {
                PartitionKind::Partition0 => 1,
                PartitionKind::Agent => MAX_AGENT_VCPUS as u16,
            };
            if part.vcpu_count == 0 || part.vcpu_count > max_vcpus {
                return Err(PartitionMapError::InvalidVcpuCount {
                    partition_id: part.partition_id,
                    vcpu_count: part.vcpu_count,
                });
            }
            if part.core_id >= self.total_cores || part.vcpu_count > self.total_cores - part.core_id
            {
                return Err(PartitionMapError::InvalidCoreId {
                    partition_id: part.partition_id,
                    core_id: part.core_id,
                });
            }

            match part.kind {
                PartitionKind::Partition0 => {
                    if part.dma_offset != 0 || part.kernel_typed_len != 0 {
                        return Err(PartitionMapError::UnexpectedP0SubSlice);
                    }
                    if !p0_cores.contains(&part.core_id) {
                        return Err(PartitionMapError::InvalidCoreId {
                            partition_id: part.partition_id,
                            core_id: part.core_id,
                        });
                    }
                    let worker_idx = usize::from(part.p0_worker_id);
                    if worker_idx >= self.p0_worker_count || p0_cores[worker_idx] != part.core_id {
                        return Err(PartitionMapError::InvalidP0WorkerId {
                            partition_id: part.partition_id,
                            worker_id: part.p0_worker_id,
                        });
                    }
                }
                PartitionKind::Agent => {
                    if part.kernel_typed_len == 0
                        || !part.kernel_typed_len.is_multiple_of(LARGE_PAGE_SIZE)
                    {
                        return Err(PartitionMapError::InvalidKernelTypedLen {
                            partition_id: part.partition_id,
                        });
                    }

                    let min_agent_len = part
                        .kernel_typed_len
                        .checked_add(AGENT_DMA_ARENA_SIZE)
                        .and_then(|v| v.checked_add(LARGE_PAGE_SIZE))
                        .ok_or(PartitionMapError::AgentSliceTooSmall {
                            partition_id: part.partition_id,
                        })?;
                    if part.hpa.len < min_agent_len {
                        return Err(PartitionMapError::AgentSliceTooSmall {
                            partition_id: part.partition_id,
                        });
                    }

                    let dma_rel = HpaRange::new(part.dma_offset, AGENT_DMA_ARENA_SIZE);
                    let partition_rel = HpaRange::new(0, part.hpa.len);
                    if !dma_rel.is_aligned_to(LARGE_PAGE_SIZE)
                        || !partition_rel.contains_range(&dma_rel)
                    {
                        return Err(PartitionMapError::InvalidDmaOffset {
                            partition_id: part.partition_id,
                        });
                    }

                    let kernel_rel = HpaRange::new(0, part.kernel_typed_len);
                    if dma_rel.overlaps(&kernel_rel) {
                        return Err(PartitionMapError::DmaOverlapsKernelTyped {
                            partition_id: part.partition_id,
                        });
                    }

                    let mut cores = part.core_id..part.core_id + part.vcpu_count;
                    if let Some(core_id) = cores.find(|core_id| p0_cores.contains(core_id)) {
                        return Err(PartitionMapError::AgentOnP0WorkerCore {
                            partition_id: part.partition_id,
                            core_id,
                        });
                    }
                    let others = self.partitions[1..slot].iter().flatten();
                    for other in others.filter(|other| part.vcpu_count.max(other.vcpu_count) > 1) {
                        let core_id = part.core_id.max(other.core_id);
                        if core_id < part.core_id + part.vcpu_count
                            && core_id < other.core_id + other.vcpu_count
                        {
                            return Err(PartitionMapError::SharedVcpuCore {
                                partition_id: part.partition_id,
                                core_id,
                            });
                        }
                    }
                    if (part.p0_worker_id as usize) >= self.p0_worker_count {
                        return Err(PartitionMapError::InvalidP0WorkerId {
                            partition_id: part.partition_id,
                            worker_id: part.p0_worker_id,
                        });
                    }
                }
            }

            if part.pt_quota_frames == 0 {
                return Err(PartitionMapError::ZeroPtQuota {
                    partition_id: part.partition_id,
                });
            }
            total_quota_frames = total_quota_frames
                .checked_add(u64::from(part.pt_quota_frames))
                .ok_or(PartitionMapError::InsufficientPtPool {
                    required_frames: u64::MAX,
                    available_frames: self.pt_pool.total_frames(),
                })?;

            ranges[range_count] = part.hpa;
            range_count += 1;
        }

        let available_frames = self.pt_pool.total_frames();
        if total_quota_frames > available_frames {
            return Err(PartitionMapError::InsufficientPtPool {
                required_frames: total_quota_frames,
                available_frames,
            });
        }

        for i in 0..range_count {
            for j in (i + 1)..range_count {
                if ranges[i].overlaps(&ranges[j]) {
                    return Err(PartitionMapError::OverlappingRanges {
                        first: ranges[i],
                        second: ranges[j],
                    });
                }
            }
        }

        Ok(())
    }

    /// Returns Partition 0's slice descriptor if present in slot `0`.
    #[must_use]
    pub fn p0_slice(&self) -> Option<&PartitionSlice> {
        let part = self.partitions[0].as_ref()?;
        (part.kind == PartitionKind::Partition0 && part.partition_id == 0).then_some(part)
    }

    /// Looks up a partition slice by `partition_id`.
    #[must_use]
    pub fn partition(&self, id: u16) -> Option<&PartitionSlice> {
        let limit = self.partition_count.min(MAX_PARTITIONS);
        self.partitions[..limit]
            .iter()
            .flatten()
            .find(|part| part.partition_id == id)
    }

    /// Returns the host physical address range of an agent's `[STATIC_DMA_ARENA]`.
    ///
    /// Returns `None` if `id` is not an agent partition or if the DMA sub-slice
    /// overflows or extends beyond the partition's HPA range.
    #[must_use]
    pub fn agent_dma_hpa(&self, id: u16) -> Option<HpaRange> {
        let part = self.partition(id)?;
        if part.kind != PartitionKind::Agent {
            return None;
        }
        let dma_end = part.dma_offset.checked_add(AGENT_DMA_ARENA_SIZE)?;
        if dma_end > part.hpa.len {
            return None;
        }
        let base = part.hpa.base.checked_add(part.dma_offset)?;
        let range = HpaRange::new(base, AGENT_DMA_ARENA_SIZE);
        range.end()?;
        Some(range)
    }

    /// Returns the static Partition 0 worker index assigned to serve agent `id`.
    #[must_use]
    pub fn worker_for_agent(&self, id: u16) -> Option<u16> {
        let part = self.partition(id)?;
        (part.kind == PartitionKind::Agent).then_some(part.p0_worker_id)
    }

    /// Returns the physical CPU core ID backing Partition 0 worker `worker_id`.
    #[must_use]
    pub fn worker_core(&self, worker_id: u16) -> Option<u16> {
        let idx = usize::from(worker_id);
        let limit = self.p0_worker_count.min(MAX_P0_WORKERS);
        self.p0_worker_cores[..limit].get(idx).copied()
    }

    /// Translates a guest physical address `gpa` within partition `id` to its
    /// host physical address, returning `None` if `id` is unknown or `gpa` is
    /// out of bounds.
    #[must_use]
    pub fn gpa_to_hpa(&self, id: u16, gpa: u64) -> Option<u64> {
        let part = self.partition(id)?;
        if gpa >= part.hpa.len {
            return None;
        }
        part.hpa.base.checked_add(gpa)
    }
}

const fn is_valid_large_range(range: &HpaRange) -> bool {
    if range.is_empty() || !range.is_aligned_to(LARGE_PAGE_SIZE) {
        return false;
    }
    match range.end() {
        Some(end) => end <= MAX_HPA_END,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use hv_abi::{BootInfo, BOOT_INFO_MAGIC, BOOT_INFO_VERSION};

    use super::*;

    const BASE_HPA: u64 = 0x0010_0000_0000; // 64 GiB (2 MiB-aligned)

    fn small_valid_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        p0_worker_cores[1] = 1;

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
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 512,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0A00_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 3,
            vcpu_count: 1,
            p0_worker_id: 1,
            pt_quota_frames: 512,
        });

        StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0020_0000, 8 * 1024 * 1024),
            swiotlb: HpaRange::new(0x00A0_0000, 64 * 1024 * 1024),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, 6 * 1024 * 1024)), // 1536 frames
            p0_worker_cores,
            p0_worker_count: 2,
            total_cores: 4,
            partitions,
            partition_count: 3,
        }
    }

    #[test]
    fn an_agent_can_have_a_core_for_each_of_its_vcpus() {
        let check = |partition: u16, core_id, vcpu_count| {
            let mut map = small_valid_map();
            map.total_cores = 8;
            map.partitions[2] = None;
            map.partition_count = 2;
            let part = map.partitions[usize::from(partition)].as_mut().unwrap();
            part.core_id = core_id;
            part.vcpu_count = vcpu_count;
            map.validate()
        };
        let wrong_count = |partition_id, vcpu_count| {
            Err(PartitionMapError::InvalidVcpuCount {
                partition_id,
                vcpu_count,
            })
        };
        let max = MAX_AGENT_VCPUS as u16;
        assert_eq!(check(1, 2, max), Ok(()));
        assert_eq!(check(1, 8 - max, max), Ok(()));
        assert_eq!(check(1, 2, 0), wrong_count(1, 0));
        assert_eq!(check(1, 2, max + 1), wrong_count(1, max + 1));
        assert_eq!(check(0, 0, 2), wrong_count(0, 2));
        assert_eq!(
            check(1, 9 - max, max),
            Err(PartitionMapError::InvalidCoreId {
                partition_id: 1,
                core_id: 9 - max,
            })
        );
        // Core 1 belongs to a worker of Partition 0.
        let shares_core = Err(PartitionMapError::AgentOnP0WorkerCore {
            partition_id: 1,
            core_id: 1,
        });
        assert_eq!(check(1, 1, 1), shares_core);
    }

    #[test]
    fn agents_with_several_vcpus_share_no_core() {
        // The first core and the number of vCPUs of both agents.
        let check = |cores: [(u16, u16); 2]| {
            let mut map = small_valid_map();
            map.total_cores = 8;
            for (part, cores) in map.partitions.iter_mut().flatten().skip(1).zip(cores) {
                (part.core_id, part.vcpu_count) = cores;
            }
            map.validate()
        };
        let shared = |core_id| {
            Err(PartitionMapError::SharedVcpuCore {
                partition_id: 2,
                core_id,
            })
        };
        assert_eq!(check([(2, 1), (2, 1)]), Ok(()));
        assert_eq!(check([(2, 2), (4, 4)]), Ok(()));
        assert_eq!(check([(6, 2), (2, 4)]), Ok(()));
        assert_eq!(check([(2, 2), (3, 1)]), shared(3));
        assert_eq!(check([(3, 1), (2, 2)]), shared(3));
        assert_eq!(check([(4, 2), (2, 4)]), shared(4));
    }

    #[test]
    fn hpa_range_helpers_handle_alignment_overlap_containment_and_overflow() {
        let r = HpaRange::new(LARGE_PAGE_SIZE, 2 * LARGE_PAGE_SIZE);
        assert_eq!(r.end(), Some(3 * LARGE_PAGE_SIZE));
        assert!(!r.is_empty());
        assert!(r.is_aligned_to(LARGE_PAGE_SIZE));
        assert!(r.is_aligned_to(PAGE_SIZE));
        assert!(!r.is_aligned_to(0));
        assert!(!r.is_aligned_to(3));

        // Adjacent ranges do not overlap.
        let adj = HpaRange::new(3 * LARGE_PAGE_SIZE, LARGE_PAGE_SIZE);
        assert!(!r.overlaps(&adj));
        assert!(!adj.overlaps(&r));

        // Overlapping ranges.
        let ov = HpaRange::new(2 * LARGE_PAGE_SIZE, LARGE_PAGE_SIZE);
        assert!(r.overlaps(&ov));
        assert!(r.contains_range(&ov));
        assert!(!ov.contains_range(&r));

        // Empty range never overlaps.
        let empty = HpaRange::new(2 * LARGE_PAGE_SIZE, 0);
        assert!(empty.is_empty());
        assert!(!r.overlaps(&empty));

        // Overflowing range fails end(), overlaps(), and contains_range().
        let overflow = HpaRange::new(u64::MAX - PAGE_SIZE + 1, 2 * PAGE_SIZE);
        assert_eq!(overflow.end(), None);
        assert!(!overflow.overlaps(&r));
        assert!(!overflow.contains_range(&empty));
    }

    #[test]
    fn reference_64_agent_layout_validates_and_matches_section_7_3() {
        let map = StaticPartitionMap::reference_64_agent_layout(BASE_HPA);
        assert_eq!(map.validate(), Ok(()));

        assert_eq!(map.total_cores, 16);
        assert_eq!(map.p0_worker_count, 2);
        assert_eq!(map.worker_core(0), Some(0));
        assert_eq!(map.worker_core(1), Some(1));
        assert_eq!(map.worker_core(2), None);
        assert_eq!(map.worker_core(MAX_P0_WORKERS as u16), None);
        assert_eq!(map.worker_core(u16::MAX), None);
        assert_eq!(map.partition_count, 65);

        assert_eq!(map.hv_reserved.len, 8 * 1024 * 1024);
        assert_eq!(map.swiotlb.len, 64 * 1024 * 1024);
        assert_eq!(map.pt_pool.hpa.len, 520 * 1024 * 1024);
        assert_eq!(map.pt_pool.total_frames(), 64 * 2048 + 2048);

        let p0 = map.p0_slice().expect("p0 slice present");
        assert_eq!(p0.partition_id, 0);
        assert_eq!(p0.kind, PartitionKind::Partition0);
        assert_eq!(p0.hpa.len, 512 * 1024 * 1024);
        assert_eq!(p0.core_id, 0);
        assert_eq!(p0.p0_worker_id, 0);
        assert_eq!(p0.pt_quota_frames, P0_PT_QUOTA_FRAMES);
        assert_eq!(map.agent_dma_hpa(0), None);
        assert_eq!(map.worker_for_agent(0), None);

        // Verify all 64 agents fit cleanly within 64 GiB and distribute across workers & cores.
        let last = map.partition(64).expect("agent 64 present");
        let total_span = last.hpa.end().expect("no overflow") - BASE_HPA;
        assert!(total_span <= REF_TOTAL_RAM);
        assert_eq!(total_span, 65_488 * 1024 * 1024);
        assert_eq!(map.partition(65), None);

        let mut worker_counts = [0usize; 2];
        let mut core_counts = [0usize; 16];
        for id in 1..=64u16 {
            let agent = map.partition(id).expect("agent present");
            assert_eq!(agent.kind, PartitionKind::Agent);
            assert_eq!(agent.hpa.len, 1006 * 1024 * 1024);
            assert_eq!(agent.kernel_typed_len, AGENT_FIXED_KERNEL_MEM);
            assert_eq!(agent.dma_offset, AGENT_FIXED_KERNEL_MEM);
            assert_eq!(agent.pt_quota_frames, AGENT_PT_QUOTA_FRAMES);
            assert!(
                (2..16).contains(&agent.core_id),
                "agent {id} pinned to non-agent core {}",
                agent.core_id
            );
            core_counts[usize::from(agent.core_id)] += 1;

            let worker = map.worker_for_agent(id).expect("worker assigned");
            worker_counts[usize::from(worker)] += 1;

            let dma = map.agent_dma_hpa(id).expect("agent dma hpa");
            assert_eq!(dma.base, agent.hpa.base + AGENT_FIXED_KERNEL_MEM);
            assert_eq!(dma.len, AGENT_DMA_ARENA_SIZE);
            assert!(agent.hpa.contains_range(&dma));

            // Bounds-checked GPA -> HPA translation.
            assert_eq!(map.gpa_to_hpa(id, 0), Some(agent.hpa.base));
            assert_eq!(
                map.gpa_to_hpa(id, agent.hpa.len - 1),
                Some(agent.hpa.base + agent.hpa.len - 1)
            );
            assert_eq!(map.gpa_to_hpa(id, agent.hpa.len), None);
            assert_eq!(map.gpa_to_hpa(id, u64::MAX), None);
        }

        assert_eq!(worker_counts, [32, 32]);
        assert_eq!(core_counts[0], 0);
        assert_eq!(core_counts[1], 0);
        for &count in &core_counts[2..16] {
            assert!((4..=5).contains(&count));
        }

        // Cross-check compatibility with hv_abi::BootInfo.
        let a1 = map.partition(1).expect("agent 1 present");
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = u32::from(a1.partition_id);
        bi.ram_len = a1.hpa.len;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = a1.kernel_typed_len;
        bi.dma_arena_base = a1.dma_offset;
        bi.dma_arena_len = AGENT_DMA_ARENA_SIZE;
        bi.user_untyped_base = a1.dma_offset + AGENT_DMA_ARENA_SIZE;
        bi.user_untyped_len = a1.hpa.len - bi.user_untyped_base;
        bi.vcpu_shared_state_gpa = 0x1000;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.tsc_mult = 1;
        bi.tsc_shift = 20;
        assert_eq!(bi.validate(), Ok(()));
    }

    #[test]
    fn small_map_baseline_validates() {
        let map = small_valid_map();
        assert_eq!(map.validate(), Ok(()));
        assert_eq!(map.gpa_to_hpa(0, 0x1000), Some(0x0500_1000));
        assert_eq!(map.gpa_to_hpa(0, 16 * 1024 * 1024), None);
        assert_eq!(map.gpa_to_hpa(99, 0), None);
        assert_eq!(
            map.agent_dma_hpa(1),
            Some(HpaRange::new(0x0700_0000, AGENT_DMA_ARENA_SIZE))
        );
        assert_eq!(map.agent_dma_hpa(99), None);
    }

    #[test]
    fn rejects_overlapping_partitions_and_system_regions() {
        let base = small_valid_map();

        // Two agents overlap.
        let mut m = base.clone();
        m.partitions[2].as_mut().unwrap().hpa.base = 0x0900_0000;
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));

        // Agent overlaps Partition 0.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa.base = 0x05E0_0000;
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));

        // Partition 0 overlaps hv_reserved.
        let mut m = base.clone();
        m.hv_reserved = HpaRange::new(0x0500_0000, 2 * 1024 * 1024);
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));

        // Agent overlaps swiotlb.
        let mut m = base.clone();
        m.swiotlb = HpaRange::new(0x0600_0000, 2 * 1024 * 1024);
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));

        // Partition 0 overlaps pt_pool.
        let mut m = base.clone();
        m.pt_pool = PtFramePool::new(HpaRange::new(0x0500_0000, 6 * 1024 * 1024));
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));

        // hv_reserved overlaps swiotlb.
        let mut m = base;
        m.swiotlb.base = 0x0080_0000;
        assert!(matches!(
            m.validate(),
            Err(PartitionMapError::OverlappingRanges { .. })
        ));
    }

    #[test]
    fn rejects_empty_overflowing_and_unaligned_ranges() {
        let base = small_valid_map();

        let mut m = base.clone();
        m.hv_reserved.base += PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidHvReserved));

        let mut m = base.clone();
        m.hv_reserved.len = 0;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidHvReserved));

        let mut m = base.clone();
        m.swiotlb.base += PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidSwiotlb));

        let mut m = base.clone();
        m.swiotlb = HpaRange::new(u64::MAX - LARGE_PAGE_SIZE + 1, 2 * LARGE_PAGE_SIZE);
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidSwiotlb));

        let mut m = base.clone();
        m.pt_pool.hpa.base += PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidPtPool));

        let mut m = base.clone();
        m.pt_pool.hpa.len += PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidPtPool));

        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa.base += PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionHpa { partition_id: 1 })
        );

        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa.len += PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionHpa { partition_id: 1 })
        );

        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().hpa.len = 0;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionHpa { partition_id: 0 })
        );

        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa =
            HpaRange::new(u64::MAX - 64 * 1024 * 1024 + 1, 64 * 1024 * 1024);
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionHpa { partition_id: 1 })
        );

        // Exactly at the 52-bit architectural ceiling is valid; exceeding it is rejected.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa =
            HpaRange::new(MAX_HPA_END - 64 * 1024 * 1024, 64 * 1024 * 1024);
        assert_eq!(m.validate(), Ok(()));

        let mut m = base.clone();
        m.hv_reserved = HpaRange::new(MAX_HPA_END, LARGE_PAGE_SIZE);
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidHvReserved));

        let mut m = base;
        m.partitions[1].as_mut().unwrap().hpa = HpaRange::new(MAX_HPA_END, 64 * 1024 * 1024);
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionHpa { partition_id: 1 })
        );
    }

    #[test]
    fn rejects_invalid_agent_sub_slices_and_user_va_limit() {
        let base = small_valid_map();

        // Unaligned dma_offset (+4 KiB).
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().dma_offset += PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidDmaOffset { partition_id: 1 })
        );

        // DMA sub-slice extending past hpa.len.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().dma_offset = 64 * 1024 * 1024 - LARGE_PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidDmaOffset { partition_id: 1 })
        );

        // DMA sub-slice overlapping kernel_typed_mem.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().dma_offset = AGENT_FIXED_KERNEL_MEM - LARGE_PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::DmaOverlapsKernelTyped { partition_id: 1 })
        );

        // Agent slice too small (leaves no room for user_untyped).
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().hpa.len = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::AgentSliceTooSmall { partition_id: 1 })
        );

        // Zero or unaligned kernel_typed_len.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().kernel_typed_len = 0;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidKernelTypedLen { partition_id: 1 })
        );
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().kernel_typed_len += PAGE_SIZE;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidKernelTypedLen { partition_id: 1 })
        );

        // Nonzero sub-slice fields on Partition 0.
        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().dma_offset = LARGE_PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::UnexpectedP0SubSlice));

        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().kernel_typed_len = LARGE_PAGE_SIZE;
        assert_eq!(m.validate(), Err(PartitionMapError::UnexpectedP0SubSlice));

        // ram_len > USER_VA_LIMIT.
        let mut m = base;
        m.partitions[1].as_mut().unwrap().hpa =
            HpaRange::new(0x0100_0000_0000, USER_VA_LIMIT + LARGE_PAGE_SIZE);
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::RamExceedsUserVaLimit { partition_id: 1 })
        );
    }

    #[test]
    fn rejects_invalid_cores_workers_and_routing() {
        let base = small_valid_map();

        let mut m = base.clone();
        m.total_cores = 0;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidTotalCores));

        let mut m = base.clone();
        m.total_cores = (MAX_CORES as u16) + 1;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidTotalCores));

        let mut m = base.clone();
        m.p0_worker_count = 0;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidP0WorkerCount));

        let mut m = base.clone();
        m.p0_worker_count = MAX_P0_WORKERS + 1;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidP0WorkerCount));

        // Duplicate P0 worker core.
        let mut m = base.clone();
        m.p0_worker_cores[1] = 0;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::DuplicateP0WorkerCore { core_id: 0 })
        );

        // P0 worker core >= total_cores.
        let mut m = base.clone();
        m.p0_worker_cores[1] = 4;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidP0WorkerCore {
                worker_id: 1,
                core_id: 4
            })
        );

        // Agent pinned to a dedicated P0 worker core.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().core_id = 1;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::AgentOnP0WorkerCore {
                partition_id: 1,
                core_id: 1
            })
        );

        // Agent core_id >= total_cores.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().core_id = 4;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidCoreId {
                partition_id: 1,
                core_id: 4
            })
        );

        // Agent p0_worker_id >= p0_worker_count.
        let mut m = base.clone();
        m.partitions[2].as_mut().unwrap().p0_worker_id = 2;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidP0WorkerId {
                partition_id: 2,
                worker_id: 2
            })
        );

        // Partition 0 on a non-worker core or with invalid worker index.
        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().core_id = 2;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidCoreId {
                partition_id: 0,
                core_id: 2
            })
        );

        let mut m = base;
        m.partitions[0].as_mut().unwrap().p0_worker_id = 2;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidP0WorkerId {
                partition_id: 0,
                worker_id: 2
            })
        );
    }

    #[test]
    fn non_zero_based_p0_worker_cores_use_worker_indices() {
        let mut base = small_valid_map();
        base.total_cores = 8;
        base.p0_worker_cores = [4, 5, 0, 0, 0, 0, 0, 0];
        base.p0_worker_count = 2;
        base.partitions[0].as_mut().unwrap().core_id = 4;
        base.partitions[0].as_mut().unwrap().p0_worker_id = 0;
        base.partitions[1].as_mut().unwrap().core_id = 0;
        base.partitions[1].as_mut().unwrap().p0_worker_id = 0;
        base.partitions[2].as_mut().unwrap().core_id = 2;
        base.partitions[2].as_mut().unwrap().p0_worker_id = 1;
        assert_eq!(base.validate(), Ok(()));
        assert_eq!(base.worker_core(0), Some(4));
        assert_eq!(base.worker_core(1), Some(5));

        // Passing core ID 4 instead of worker index 0 is rejected.
        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().p0_worker_id = 4;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidP0WorkerId {
                partition_id: 0,
                worker_id: 4
            })
        );

        // Passing worker index 1 when core_id maps to worker 0 (core 4) is rejected.
        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().p0_worker_id = 1;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidP0WorkerId {
                partition_id: 0,
                worker_id: 1
            })
        );

        // Agent pinned to P0's non-zero-based dedicated core 5 is rejected.
        let mut m = base;
        m.partitions[2].as_mut().unwrap().core_id = 5;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::AgentOnP0WorkerCore {
                partition_id: 2,
                core_id: 5
            })
        );
    }

    #[test]
    fn rejects_invalid_partition_slots_ids_and_pt_quotas() {
        let base = small_valid_map();

        let mut m = base.clone();
        m.partition_count = 0;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidPartitionCount));

        let mut m = base.clone();
        m.partition_count = MAX_PARTITIONS + 1;
        assert_eq!(m.validate(), Err(PartitionMapError::InvalidPartitionCount));

        // Missing Partition 0.
        let mut m = base.clone();
        m.partitions[0] = None;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InconsistentPartitionSlots { slot: 0 })
        );

        // Slot 0 holds an Agent instead of Partition 0.
        let mut m = base.clone();
        m.partitions[0].as_mut().unwrap().kind = PartitionKind::Agent;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::MissingOrInvalidPartition0)
        );

        // Trailing populated slot past partition_count.
        let mut m = base.clone();
        m.partition_count = 2;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InconsistentPartitionSlots { slot: 2 })
        );

        // Duplicate partition_id.
        let mut m = base.clone();
        m.partitions[2].as_mut().unwrap().partition_id = 1;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionOrder {
                slot: 2,
                partition_id: 1
            })
        );

        // Out-of-order partition_id.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().partition_id = 5;
        m.partitions[2].as_mut().unwrap().partition_id = 3;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidPartitionOrder {
                slot: 2,
                partition_id: 3
            })
        );

        // Partition ID > MAX_AGENTS or Partition0 kind in agent slot.
        let mut m = base.clone();
        m.partitions[2].as_mut().unwrap().partition_id = (MAX_AGENTS as u16) + 1;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidAgentIdentity {
                slot: 2,
                partition_id: (MAX_AGENTS as u16) + 1
            })
        );

        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().kind = PartitionKind::Partition0;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InvalidAgentIdentity {
                slot: 1,
                partition_id: 1
            })
        );

        // Zero pt_quota_frames.
        let mut m = base.clone();
        m.partitions[1].as_mut().unwrap().pt_quota_frames = 0;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::ZeroPtQuota { partition_id: 1 })
        );

        // Insufficient pt_pool for sum of quotas (pool holds 1536, sum becomes 1537).
        let mut m = base;
        m.partitions[2].as_mut().unwrap().pt_quota_frames = 513;
        assert_eq!(
            m.validate(),
            Err(PartitionMapError::InsufficientPtPool {
                required_frames: 1537,
                available_frames: 1536
            })
        );
    }
}
