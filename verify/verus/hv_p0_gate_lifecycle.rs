//! Verus ghost model and proofs for Partition 0 hypercall gate isolation and
//! static partition slot scrub/reload/restart lifecycle
//! (`HV46-proof-p0-gate-lifecycle`).
//!
//! # Mirrored Source Commit & Files
//!
//! - Mirrored commit SHA: `a415925` (`main`, right after `#123` `HV19`)
//! - `crates/cvm-hv/src/p0_gate.rs` (`HV17-p0-interface-events`)
//! - `crates/cvm-hv/src/partition_lifecycle.rs` (`HV19-partition-lifecycle`)
//! - `crates/cvm-hv/src/partition_map.rs` (`HV02-static-partition-map`)
//! - `crates/cvm-hv/src/context_switch.rs` (`HV10-context-switch`)
//! - `crates/cvm-hv/src/dma_notify.rs` (`HV16-dma-notify`)
//! - `crates/cvm-hv/src/lapic.rs` (`LAPIC_TIMER_VECTOR`, `SVR_SPURIOUS_VECTOR`)
//! - `crates/cvm-hv/src/elf_loader.rs` (`INITIAL_CPL3_RFLAGS`)
//! - `crates/cvm-hv/src/syscall.rs` (`RFLAGS_*`)
//! - `crates/hv-abi/src/hypercall.rs`, `p0.rs`, `arena.rs`, `shared.rs`
//! - `docs/skyuos-design.md` §3.2, §3.3, §8, §8.1
//!
//! Architectural and ABI constants below are checked against `crates/cvm-hv`
//! and `crates/hv-abi` by the AST constant drift check in `scripts/run-verus.sh`.
//!
//! # Explicit Scope Limits
//!
//! 1. **Model-level correspondence:** No automated proof-to-Rust refinement
//!    link exists; only the mirrored constants are checked automatically by
//!    `scripts/run-verus.sh`. Bare-metal wiring of `HV19` into
//!    `crates/cvm-hv/src/bin/cvm-hv.rs`, volatile-zeroing
//!    `PartitionSlotMemory` over static HPA slices, and synchronous remote-core
//!    `CoreTlbInvalidator` shootdown IPIs are deferred to `IT03`.
//! 2. **Abstract page tables and TLB:** Leaves are modeled as `LeafEntry`
//!    sets per `(partition_id, asid)` rather than raw 4-level radix entries
//!    (covered separately by `HV41` in `verify/verus/hv_pte_confinement.rs`).
//!    TLB entries are modeled as per-core sets of `(partition_id, pcid,
//!    pt_frame, hpa, size)` tags flushed by `invpcid_single_context_on_core`
//!    before frame reclamation. Hardware microarchitectural effects (speculation,
//!    cache/branch-predictor residue, cross-core IPI delivery latency) are out
//!    of scope.
//! 3. **Abstract `PartitionContext` and backing memory:** `SavedGprs`,
//!    `SegmentBases`, and `XsaveArea` model architectural fields and cleanliness
//!    predicates directly rather than byte-level `write_volatile` /
//!    `compiler_fence(Ordering::SeqCst)` instructions. Static RAM,
//!    `[STATIC_DMA_ARENA]`, and `vcpu_state` are modeled as cleanliness booleans
//!    plus dirty-epoch counters.
//! 4. **Abstract ELF / `BootInfo` / P0 buffer validation:** `LoadElf` abstracts
//!    copy-then-validate decoding of `PartitionLoadSpec`, ELF64 W^X segments,
//!    and canonical `BootInfo` bytes into boolean success flags matching the
//!    production error-check ordering (including `rollback_failed_load`).
//! 5. **Sequentialized interleaving:** Concurrent execution of sibling
//!    partitions on the same or another core is modeled as arbitrary
//!    interleaved `Step` transitions (`AgentRunUserStep`, `AgentRaiseDoorbell`,
//!    `AgentSnapCommitAck`, `AgentScheduleStep`, `AgentSetEventState`).
//!    Weak-memory `SeqCst` Dekker pairing (`try_enter_user_asid` /
//!    `InjectAgentEvent` / `PollOrHalt`) is abstracted to atomic state updates.
//! 6. **Local `reload_count` generation scope:** As noted in
//!    `crates/cvm-hv/src/partition_lifecycle.rs`, `reload_count` tracks
//!    per-slot incarnation generations locally and is not yet exposed on the
//!    wire ABI; stale `InjectAgentEvent` / `SnapCommitAck` correlation relies
//!    on `Scrub` and fresh `Start` clearing pending target state.
//!
//! All proofs discharge in Verus with zero `assume`, `admit`, `external_body`,
//! or `axiom`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Architectural and ABI constants (drift-checked by scripts/run-verus.sh)
// ---------------------------------------------------------------------------

/// Exclusive architectural upper bound for x86-64 52-bit physical addresses (`2^52`).
pub const MAX_HPA_END: u64 = 1u64 << 52;

/// 4 KiB base page size (`crates/hv-abi/src/hypercall.rs`).
pub const PAGE_SIZE: u64 = 4096;

/// 2 MiB large page size (`crates/hv-abi/src/hypercall.rs`).
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// Exclusive upper bound on guest-installable canonical user VAs (`2^47`).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Reserved ASID for the statically mapped guest kernel.
pub const KERNEL_ASID: u16 = 0;

/// Maximum number of concurrent user process ASIDs (`1..=MAX_USER_ASIDS`).
pub const MAX_USER_ASIDS: u16 = 63;

/// Maximum number of concurrent agent partitions (`crates/cvm-hv/src/partition_map.rs`).
pub const MAX_AGENTS: usize = 64;

/// Maximum number of Partition 0 worker cores (`crates/cvm-hv/src/partition_map.rs`).
pub const MAX_P0_WORKERS: usize = 8;

/// Maximum number of physical CPU cores (`crates/cvm-hv/src/partition_map.rs`).
pub const MAX_CORES: usize = 64;

/// Maximum number of total partition slots (`Partition 0` + `MAX_AGENTS`).
pub const MAX_PARTITIONS: usize = 1 + MAX_AGENTS;

/// Fixed `[KERNEL_TYPED_MEM]` length per agent partition (`16 MiB`).
pub const AGENT_FIXED_KERNEL_MEM: u64 = 16 * 1024 * 1024;

/// Fixed `[STATIC_DMA_ARENA]` size (`16 MiB`, `crates/hv-abi/src/arena.rs`).
pub const STATIC_DMA_ARENA_SIZE: usize = 16 * 1024 * 1024;

/// Static partition ID reserved for privileged Partition 0 (`partition_lifecycle.rs`).
pub const PARTITION_ZERO_ID: u16 = 0;

/// Base call number for the privileged Partition 0 interface (`crates/hv-abi/src/p0.rs`).
pub const P0_CALL_BASE: u64 = 0x0100;

/// Partition 0 event bits (`crates/hv-abi/src/p0.rs`).
pub const P0_EV_TIMER: u32 = 1 << 0;
pub const P0_EV_AGENT_DOORBELL: u32 = 1 << 1;
pub const P0_EV_BOUNCE_COMP: u32 = 1 << 2;
pub const P0_EV_SNAP_ACK: u32 = 1 << 3;
pub const P0_EV_ALL_VALID: u32 =
    P0_EV_TIMER | P0_EV_AGENT_DOORBELL | P0_EV_BOUNCE_COMP | P0_EV_SNAP_ACK;

/// Guest agent event bits (`crates/hv-abi/src/shared.rs`).
pub const EV_TIMER: u32 = 1 << 0;
pub const EV_VIRTIO_BLK: u32 = 1 << 1;
pub const EV_VIRTIO_NET: u32 = 1 << 2;
pub const EV_SNAP_DOORBELL: u32 = 1 << 3;
pub const EV_ALL_VALID: u32 = EV_TIMER | EV_VIRTIO_BLK | EV_VIRTIO_NET | EV_SNAP_DOORBELL;

/// `SNAP_CTRL_G2P_DATA` geometry (`crates/hv-abi/src/arena.rs`).
pub const SNAP_CTRL_G2P_DATA_OFFSET: usize = 0x0000_1000;
pub const SNAP_CTRL_G2P_DATA_LEN: usize = 0x0000_1000;
pub const SNAP_CTRL_G2P_SLOT_SIZE: usize = 128;
pub const SNAP_CTRL_G2P_SLOTS: usize = 32;

/// Interrupt vectors (`p0_gate.rs`, `dma_notify.rs`, `lapic.rs`).
pub const LAPIC_TIMER_VECTOR: u8 = 0x40;
pub const DOORBELL_IPI_VECTOR: u8 = 0x41;
pub const EVENT_INJECT_IPI_VECTOR: u8 = 0x42;
pub const SVR_SPURIOUS_VECTOR: u8 = 0xFF;

/// Trampoline layout offsets (`crates/cvm-hv/src/p0_gate.rs`).
pub const EVENT_IRQ_STUB_OFFSET: usize = 0x640;
pub const EVENT_IRQ_STUB_MAX_LEN: usize = 0x1C0;
pub const EVENT_IRQ_STUB_STRIDE: usize = 16;

/// `RFLAGS` constants (`crates/cvm-hv/src/syscall.rs`, `elf_loader.rs`).
pub const RFLAGS_ALWAYS_1: u64 = 1 << 1;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_IOPL_MASK: u64 = 0b11 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_AC: u64 = 1 << 18;
pub const RFLAGS_SYSRET_FORBIDDEN_MASK: u64 =
    RFLAGS_TF | RFLAGS_IOPL_MASK | RFLAGS_NT | RFLAGS_RF | RFLAGS_AC;
pub const INITIAL_CPL3_RFLAGS: u64 = RFLAGS_IF | RFLAGS_ALWAYS_1;

/// `XSAVE` constants (`crates/cvm-hv/src/context_switch.rs`).
pub const XSAVE_AREA_ALIGN: usize = 64;
pub const XSAVE_MIN_SIZE: usize = 576;
pub const XSAVE_MAX_AREA_SIZE: usize = 4096;
pub const DEFAULT_FCW: u16 = 0x037F;
pub const DEFAULT_MXCSR: u32 = 0x1F80;
pub const DEFAULT_MXCSR_MASK: u32 = 0x0000_FFFF;

pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
pub const XCR0_OPMASK: u64 = 1 << 5;
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
pub const XCR0_HI16_ZMM: u64 = 1 << 7;
pub const XCR0_AVX512_MASK: u64 = XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
pub const XCR0_SUPPORTED_MASK: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX | XCR0_AVX512_MASK;

// Mirrored `HvStatus` numeric discriminants (`crates/hv-abi/src/hypercall.rs`).
pub spec const HV_OK: u64 = 0;
pub spec const HV_EPERM: u64 = 1;
pub spec const HV_EIO: u64 = 5;
pub spec const HV_ENOMEM: u64 = 12;
pub spec const HV_EFAULT: u64 = 14;
pub spec const HV_EBUSY: u64 = 16;
pub spec const HV_EINVAL: u64 = 22;
pub spec const HV_ENOSYS: u64 = 38;

// Mirrored `P0CallNumber` discriminants (`crates/hv-abi/src/p0.rs`).
pub spec const P0_CALL_GET_ATTESTATION_REPORT: u64 = 0x0100;
pub spec const P0_CALL_INJECT_AGENT_EVENT: u64 = 0x0101;
pub spec const P0_CALL_BOUNCE_IO_SUBMIT: u64 = 0x0102;
pub spec const P0_CALL_BOUNCE_IO_POLL: u64 = 0x0103;
pub spec const P0_CALL_POLL_SNAP_COMMIT_ACKS: u64 = 0x0104;
pub spec const P0_CALL_PARTITION_CONTROL: u64 = 0x0105;
pub spec const P0_CALL_CONSOLE_WRITE: u64 = 0x0106;

// ---------------------------------------------------------------------------
// 2. HPA ranges, static partition map, and disjointness
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
pub struct HpaRange {
    pub base: u64,
    pub len: u64,
}

impl HpaRange {
    pub open spec fn end_int(self) -> int {
        (self.base as int) + (self.len as int)
    }

    pub open spec fn valid(self) -> bool {
        self.len > 0 && self.end_int() <= (MAX_HPA_END as int)
    }

    pub open spec fn aligned_to(self, align: u64) -> bool {
        align > 0 && (self.base as int) % (align as int) == 0 && (self.len as int) % (align as int) == 0
    }

    pub open spec fn overlaps(self, other: HpaRange) -> bool {
        (self.base as int) < other.end_int() && (other.base as int) < self.end_int()
    }

    pub open spec fn disjoint(self, other: HpaRange) -> bool {
        !self.overlaps(other)
    }

    pub open spec fn contains(self, other: HpaRange) -> bool {
        other.len > 0
            && (self.base as int) <= (other.base as int)
            && other.end_int() <= self.end_int()
    }
}

#[derive(PartialEq, Eq)]
pub enum PartitionKind {
    Partition0,
    Agent,
}

#[derive(PartialEq, Eq)]
pub struct PartitionSlice {
    pub partition_id: u16,
    pub kind: PartitionKind,
    pub hpa: HpaRange,
    pub dma_offset: u64,
    pub kernel_typed_len: u64,
    pub core_id: u16,
    pub p0_worker_id: u16,
}

impl PartitionSlice {
    pub open spec fn valid(self, total_cores: u16, p0_worker_count: u16) -> bool {
        self.hpa.valid()
            && self.hpa.aligned_to(LARGE_PAGE_SIZE)
            && self.core_id < total_cores
            && (total_cores as usize) <= MAX_CORES
            && self.p0_worker_id < p0_worker_count
            && (p0_worker_count as usize) <= MAX_P0_WORKERS
            && match self.kind {
                PartitionKind::Partition0 => self.partition_id == PARTITION_ZERO_ID,
                PartitionKind::Agent => {
                    self.partition_id > PARTITION_ZERO_ID
                        && (self.partition_id as usize) <= MAX_AGENTS
                        && self.kernel_typed_len > 0
                        && (self.kernel_typed_len as int) % (LARGE_PAGE_SIZE as int) == 0
                        && self.dma_offset == self.kernel_typed_len
                        && (self.dma_offset as int) + (STATIC_DMA_ARENA_SIZE as int) <= (self.hpa.len as int)
                }
            }
    }
}

pub struct StaticPartitionMap {
    pub hv_reserved: HpaRange,
    pub swiotlb: HpaRange,
    pub pt_pool: HpaRange,
    pub total_cores: u16,
    pub p0_worker_count: u16,
    pub partitions: Map<u16, PartitionSlice>,
}

impl StaticPartitionMap {
    pub open spec fn has_agent(self, pid: u16) -> bool {
        pid > PARTITION_ZERO_ID
            && (pid as usize) <= MAX_AGENTS
            && self.partitions.contains_key(pid)
            && self.partitions[pid].kind == PartitionKind::Agent
    }

    pub open spec fn has_p0(self) -> bool {
        self.partitions.contains_key(PARTITION_ZERO_ID)
            && self.partitions[PARTITION_ZERO_ID].kind == PartitionKind::Partition0
    }

    pub open spec fn agent_core(self, pid: u16) -> u16
        recommends self.has_agent(pid)
    {
        self.partitions[pid].core_id
    }

    pub open spec fn infra_valid(self) -> bool {
        self.hv_reserved.valid()
            && self.hv_reserved.aligned_to(LARGE_PAGE_SIZE)
            && self.swiotlb.valid()
            && self.swiotlb.aligned_to(LARGE_PAGE_SIZE)
            && self.pt_pool.valid()
            && self.pt_pool.aligned_to(PAGE_SIZE)
            && self.hv_reserved.disjoint(self.swiotlb)
            && self.hv_reserved.disjoint(self.pt_pool)
            && self.swiotlb.disjoint(self.pt_pool)
    }

    pub open spec fn valid(self) -> bool {
        self.infra_valid()
            && self.total_cores > 0
            && (self.total_cores as usize) <= MAX_CORES
            && self.p0_worker_count > 0
            && (self.p0_worker_count as usize) <= MAX_P0_WORKERS
            && self.has_p0()
            && (forall|pid: u16| self.partitions.contains_key(pid) ==> {
                let s = #[trigger] self.partitions[pid];
                s.partition_id == pid
                    && s.valid(self.total_cores, self.p0_worker_count)
                    && s.hpa.disjoint(self.hv_reserved)
                    && s.hpa.disjoint(self.swiotlb)
                    && s.hpa.disjoint(self.pt_pool)
            })
            && (forall|p1: u16, p2: u16|
                self.partitions.contains_key(p1)
                    && self.partitions.contains_key(p2)
                    && p1 != p2
                ==> (#[trigger] self.partitions[p1]).hpa.disjoint(
                    (#[trigger] self.partitions[p2]).hpa
                ))
    }
}

pub proof fn lemma_range_contains_disjoint(outer1: HpaRange, inner1: HpaRange, outer2: HpaRange)
    requires
        outer1.contains(inner1),
        outer1.disjoint(outer2),
    ensures
        inner1.disjoint(outer2),
{
}

pub proof fn lemma_range_contains_both_disjoint(
    outer1: HpaRange,
    inner1: HpaRange,
    outer2: HpaRange,
    inner2: HpaRange,
)
    requires
        outer1.contains(inner1),
        outer2.contains(inner2),
        outer1.disjoint(outer2),
    ensures
        inner1.disjoint(inner2),
{
}

// ---------------------------------------------------------------------------
// 3. Partition 0 caller gate & unified hypercall dispatch (HV17 / p0_gate.rs)
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
pub struct HypercallResult {
    pub status: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
}

impl HypercallResult {
    pub open spec fn err(status: u64) -> HypercallResult {
        HypercallResult { status, rdx: 0, rsi: 0, rdi: 0 }
    }
}

/// Mirrors `crates/cvm-hv/src/p0_gate.rs::check_caller_permission`.
pub open spec fn check_caller_permission(caller_partition_id: u16, call_nr: u64) -> bool {
    if call_nr >= P0_CALL_BASE {
        caller_partition_id == PARTITION_ZERO_ID
    } else if caller_partition_id == PARTITION_ZERO_ID {
        !(call_nr <= 4 || call_nr == 7)
    } else {
        true
    }
}

/// Mirrors `crates/cvm-hv/src/partition_lifecycle.rs::check_p0_caller`.
pub open spec fn check_p0_caller(caller_partition_id: u16) -> bool {
    caller_partition_id == PARTITION_ZERO_ID
}

/// Mirrors `crates/cvm-hv/src/p0_gate.rs::dispatch_p0_call` decoding gate
/// (including `test-console` feature gating of `0x0106`).
pub open spec fn is_known_p0_call(call_nr: u64, test_console_enabled: bool) -> bool {
    call_nr == P0_CALL_GET_ATTESTATION_REPORT
        || call_nr == P0_CALL_INJECT_AGENT_EVENT
        || call_nr == P0_CALL_BOUNCE_IO_SUBMIT
        || call_nr == P0_CALL_BOUNCE_IO_POLL
        || call_nr == P0_CALL_POLL_SNAP_COMMIT_ACKS
        || call_nr == P0_CALL_PARTITION_CONTROL
        || (test_console_enabled && call_nr == P0_CALL_CONSOLE_WRITE)
}

/// Mirrors `dispatch_unified_hypercall` caller-gate outcome on `HvState`.
/// Returns `(result, next_state)`.
/// Note: for permitted calls that execute stateful handlers, the model uses
/// the dedicated `Step` variants below; this function captures the strict
/// uniform gate check performed **before** any decoding or feature inspection.
pub open spec fn eval_unified_gate(
    s: HvState,
    caller_partition_id: u16,
    call_nr: u64,
    test_console_enabled: bool,
) -> (HypercallResult, HvState) {
    if !check_caller_permission(caller_partition_id, call_nr) {
        (HypercallResult::err(HV_EPERM), s)
    } else if call_nr >= P0_CALL_BASE {
        if !is_known_p0_call(call_nr, test_console_enabled) {
            (HypercallResult::err(HV_ENOSYS), s)
        } else {
            // Permitted Partition 0 call; modeled by dedicated Step transitions.
            (HypercallResult::err(HV_OK), s)
        }
    } else if call_nr > 7 {
        (HypercallResult::err(HV_ENOSYS), s)
    } else {
        (HypercallResult::err(HV_OK), s)
    }
}

// ---------------------------------------------------------------------------
// 4. Context, page-table leaves, TLB, and lifecycle state model
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
pub enum LifecycleSlotState {
    ReadyToLoad,
    Loaded,
    Running,
    Quiescing,
    Stopped,
    Scrubbing,
    Faulted,
}

#[derive(PartialEq, Eq)]
pub enum AbiPartitionState {
    Empty,
    Ready,
    Running,
    Stopped,
    Faulted,
}

impl LifecycleSlotState {
    pub open spec fn abi_state(self) -> AbiPartitionState {
        match self {
            LifecycleSlotState::ReadyToLoad | LifecycleSlotState::Scrubbing => AbiPartitionState::Empty,
            LifecycleSlotState::Loaded => AbiPartitionState::Ready,
            LifecycleSlotState::Running => AbiPartitionState::Running,
            LifecycleSlotState::Quiescing | LifecycleSlotState::Stopped => AbiPartitionState::Stopped,
            LifecycleSlotState::Faulted => AbiPartitionState::Faulted,
        }
    }
}

#[derive(PartialEq, Eq)]
pub enum ScrubPhase {
    VcpuState,
    Ram,
    DmaArena,
}

#[derive(PartialEq, Eq)]
pub struct SavedGprsModel {
    pub gprs_zero: bool,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

impl SavedGprsModel {
    pub open spec fn zeroed() -> SavedGprsModel {
        SavedGprsModel { gprs_zero: true, rip: 0, rsp: 0, rflags: 0 }
    }

    pub open spec fn user_entry(entry_point: u64, initial_rsp: u64) -> SavedGprsModel {
        SavedGprsModel {
            gprs_zero: true,
            rip: entry_point,
            rsp: initial_rsp,
            rflags: INITIAL_CPL3_RFLAGS,
        }
    }

    pub open spec fn is_scrubbed(self) -> bool {
        self.gprs_zero && self.rip == 0 && self.rsp == 0 && self.rflags == 0
    }

    pub open spec fn is_clean_user_entry(self, entry_point: u64, initial_rsp: u64) -> bool {
        self.gprs_zero
            && self.rip == entry_point
            && self.rsp == initial_rsp
            && self.rflags == INITIAL_CPL3_RFLAGS
            && self.rip < USER_VA_LIMIT
            && self.rsp < USER_VA_LIMIT
            && (self.rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
            && (self.rflags & RFLAGS_ALWAYS_1) != 0
    }
}

#[derive(PartialEq, Eq)]
pub struct SegmentBasesModel {
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
}

impl SegmentBasesModel {
    pub open spec fn zeroed() -> SegmentBasesModel {
        SegmentBasesModel { fs_base: 0, gs_base: 0, kernel_gs_base: 0 }
    }

    pub open spec fn is_zeroed(self) -> bool {
        self.fs_base == 0 && self.gs_base == 0 && self.kernel_gs_base == 0
    }

    pub open spec fn is_valid_user(self) -> bool {
        self.fs_base < USER_VA_LIMIT
            && self.gs_base < USER_VA_LIMIT
            && self.kernel_gs_base < USER_VA_LIMIT
    }
}

#[derive(PartialEq, Eq)]
pub struct XsaveModel {
    pub fcw: u16,
    pub mxcsr: u32,
    pub xstate_bv: u64,
    pub xcomp_bv: u64,
    pub header_reserved_zero: bool,
    pub legacy_zero: bool,
    pub ext_zero: bool,
}

impl XsaveModel {
    pub open spec fn zeroed() -> XsaveModel {
        XsaveModel {
            fcw: 0,
            mxcsr: 0,
            xstate_bv: 0,
            xcomp_bv: 0,
            header_reserved_zero: true,
            legacy_zero: true,
            ext_zero: true,
        }
    }

    pub open spec fn init_clean() -> XsaveModel {
        XsaveModel {
            fcw: DEFAULT_FCW,
            mxcsr: DEFAULT_MXCSR,
            xstate_bv: 0,
            xcomp_bv: 0,
            header_reserved_zero: true,
            legacy_zero: true,
            ext_zero: true,
        }
    }

    pub open spec fn is_scrubbed(self) -> bool {
        self.fcw == 0
            && self.mxcsr == 0
            && self.xstate_bv == 0
            && self.xcomp_bv == 0
            && self.header_reserved_zero
            && self.legacy_zero
            && self.ext_zero
    }

    pub open spec fn is_init_clean(self) -> bool {
        self.fcw == DEFAULT_FCW
            && self.mxcsr == DEFAULT_MXCSR
            && self.xstate_bv == 0
            && self.xcomp_bv == 0
            && self.header_reserved_zero
            && self.legacy_zero
            && self.ext_zero
    }

    pub open spec fn is_valid(self) -> bool {
        (self.xstate_bv & !XCR0_SUPPORTED_MASK) == 0
            && self.xcomp_bv == 0
            && self.header_reserved_zero
            && (self.mxcsr & !DEFAULT_MXCSR_MASK) == 0
    }
}

#[derive(PartialEq, Eq)]
pub struct PartitionContextModel {
    pub gprs: SavedGprsModel,
    pub seg: SegmentBasesModel,
    pub xsave: XsaveModel,
}

impl PartitionContextModel {
    pub open spec fn scrubbed() -> PartitionContextModel {
        PartitionContextModel {
            gprs: SavedGprsModel::zeroed(),
            seg: SegmentBasesModel::zeroed(),
            xsave: XsaveModel::zeroed(),
        }
    }

    pub open spec fn user_entry(entry_point: u64, initial_rsp: u64) -> PartitionContextModel {
        PartitionContextModel {
            gprs: SavedGprsModel::user_entry(entry_point, initial_rsp),
            seg: SegmentBasesModel::zeroed(),
            xsave: XsaveModel::init_clean(),
        }
    }

    pub open spec fn is_scrubbed(self) -> bool {
        self.gprs.is_scrubbed() && self.seg.is_zeroed() && self.xsave.is_scrubbed()
    }

    pub open spec fn is_clean_user_entry(self, entry_point: u64, initial_rsp: u64) -> bool {
        self.gprs.is_clean_user_entry(entry_point, initial_rsp)
            && self.seg.is_zeroed()
            && self.xsave.is_init_clean()
    }

    pub open spec fn is_valid_runtime(self) -> bool {
        self.seg.is_valid_user() && self.xsave.is_valid()
    }
}

#[derive(PartialEq, Eq)]
pub struct LeafEntry {
    pub vaddr: u64,
    pub hpa: HpaRange,
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
}

impl LeafEntry {
    pub open spec fn confined_to(self, slice_hpa: HpaRange) -> bool {
        slice_hpa.contains(self.hpa)
            && !(self.writable && self.executable)
            && (self.user ==> self.vaddr < USER_VA_LIMIT)
            && (self.hpa.len == PAGE_SIZE || self.hpa.len == LARGE_PAGE_SIZE)
            && self.hpa.aligned_to(self.hpa.len)
    }
}

pub struct AgentSpaceModel {
    pub has_kernel_root: bool,
    pub kernel_root_frame: u64,
    pub user_roots: Map<u16, u64>,
    pub leaves: Map<u16, Set<LeafEntry>>,
    pub entry_area_supervisor_only: bool,
}

impl AgentSpaceModel {
    pub open spec fn has_asid(self, asid: u16) -> bool {
        if asid == KERNEL_ASID {
            self.has_kernel_root
        } else {
            asid >= 1 && asid <= MAX_USER_ASIDS && self.user_roots.contains_key(asid)
        }
    }

    pub open spec fn root_frame(self, asid: u16) -> u64
        recommends self.has_asid(asid)
    {
        if asid == KERNEL_ASID {
            self.kernel_root_frame
        } else {
            self.user_roots[asid]
        }
    }

    pub open spec fn empty_kernel(root_frame: u64) -> AgentSpaceModel {
        AgentSpaceModel {
            has_kernel_root: true,
            kernel_root_frame: root_frame,
            user_roots: Map::empty(),
            leaves: Map::empty(),
            entry_area_supervisor_only: true,
        }
    }

    pub open spec fn wf(self, slice_hpa: HpaRange, pt_pool: HpaRange) -> bool {
        self.entry_area_supervisor_only
            && (self.has_kernel_root ==> {
                pt_pool.contains(HpaRange { base: self.kernel_root_frame, len: PAGE_SIZE })
                    && (self.kernel_root_frame as int) % (PAGE_SIZE as int) == 0
            })
            && (forall|asid: u16| self.user_roots.contains_key(asid) ==> {
                asid >= 1
                    && asid <= MAX_USER_ASIDS
                    && pt_pool.contains(HpaRange { base: #[trigger] self.user_roots[asid], len: PAGE_SIZE })
                    && (self.user_roots[asid] as int) % (PAGE_SIZE as int) == 0
                    && (self.has_kernel_root ==> self.user_roots[asid] != self.kernel_root_frame)
            })
            && (forall|asid: u16, leaf: LeafEntry|
                self.leaves.contains_key(asid)
                    && #[trigger] self.leaves[asid].contains(leaf)
                ==> self.has_asid(asid) && leaf.confined_to(slice_hpa))
            && (forall|a1: u16, a2: u16|
                self.user_roots.contains_key(a1)
                    && self.user_roots.contains_key(a2)
                    && a1 != a2
                ==> (#[trigger] self.user_roots[a1]) != (#[trigger] self.user_roots[a2]))
    }
}

#[derive(PartialEq, Eq)]
pub struct TlbTag {
    pub partition_id: u16,
    pub pcid: u16,
    pub pt_frame: u64,
    pub hpa: HpaRange,
}

#[derive(PartialEq, Eq)]
pub struct LoadedMeta {
    pub entry_point: u64,
    pub initial_rsp: u64,
}

impl LoadedMeta {
    pub open spec fn valid(self, slice: PartitionSlice) -> bool {
        self.entry_point < slice.kernel_typed_len
            && self.initial_rsp > 0
            && self.initial_rsp <= slice.kernel_typed_len
            && (self.initial_rsp as int) % 16 == 0
            && self.entry_point < USER_VA_LIMIT
            && self.initial_rsp < USER_VA_LIMIT
    }
}

#[derive(PartialEq, Eq)]
pub struct SlotEntry {
    pub state: LifecycleSlotState,
    pub scrub_required: bool,
    pub loaded: Option<LoadedMeta>,
    pub reload_count: nat,
    pub ctx: PartitionContextModel,
    pub ram_clean: bool,
    pub dma_clean: bool,
    pub vcpu_state_clean: bool,
    pub pending_events: u32,
    pub evt_masked: bool,
    pub poll_active: bool,
    pub guest_timer_deadline_ns: u64,
    pub halted_flag: bool,
    pub in_scheduler: bool,
    pub sched_halted: bool,
    pub bounce_in_flight: nat,
    pub bounce_quarantined: nat,
}

impl SlotEntry {
    pub open spec fn bounce_quiesced(self) -> bool {
        self.bounce_in_flight == 0 && self.bounce_quarantined == 0
    }

    pub open spec fn events_and_flags_clean(self) -> bool {
        self.pending_events == 0 && !self.poll_active
    }

    pub open spec fn backing_clean(self) -> bool {
        self.ram_clean && self.dma_clean && self.vcpu_state_clean
    }

    pub open spec fn clean_ready_to_load(self) -> bool {
        !self.scrub_required
            && self.loaded.is_none()
            && self.ctx.is_scrubbed()
            && self.backing_clean()
            && self.events_and_flags_clean()
            && !self.in_scheduler
    }
}

pub struct HvState {
    pub map: StaticPartitionMap,
    pub slots: Map<u16, SlotEntry>,
    pub spaces: Map<u16, AgentSpaceModel>,
    /// Doorbell bitmask indexed by `(worker_id, partition_id)`.
    pub doorbells: Map<(u16, u16), u32>,
    /// `SnapCommitAck` 32-bit pending slot bitmap indexed by `(worker_id, partition_id)`.
    pub snap_acks: Map<(u16, u16), u32>,
    /// `ActiveUserTracker::active_partition[core_id]` (`0` = idle/kernel ASID).
    pub active_user: Map<u16, u16>,
    /// `ActiveUserTracker::local_interrupt[core_id]`.
    pub local_interrupt: Set<u16>,
    /// `CoreScheduler::current()` per physical core.
    pub sched_current: Map<u16, Option<u16>>,
    /// Per-core cached TLB entries.
    pub tlb: Map<u16, Set<TlbTag>>,
    /// Active page-table frame ownership: `frame_hpa -> (partition_id, asid)`.
    pub pt_owner: Map<u64, (u16, u16)>,
}

impl HvState {
    pub open spec fn active_user_on(self, core_id: u16) -> u16 {
        if self.active_user.contains_key(core_id) {
            self.active_user[core_id]
        } else {
            0
        }
    }

    pub open spec fn sched_current_on(self, core_id: u16) -> Option<u16> {
        if self.sched_current.contains_key(core_id) {
            self.sched_current[core_id]
        } else {
            None
        }
    }

    /// Mirrors `crates/cvm-hv/src/partition_lifecycle.rs::is_partition_on_core`.
    pub open spec fn is_partition_on_core(self, core_id: u16, pid: u16) -> bool {
        self.active_user_on(core_id) == pid
            || self.sched_current_on(core_id) == Some(pid)
    }

    pub open spec fn tlb_on(self, core_id: u16) -> Set<TlbTag> {
        if self.tlb.contains_key(core_id) {
            self.tlb[core_id]
        } else {
            Set::empty()
        }
    }

    pub open spec fn doorbell_of(self, worker: u16, pid: u16) -> u32 {
        if self.doorbells.contains_key((worker, pid)) {
            self.doorbells[(worker, pid)]
        } else {
            0
        }
    }

    pub open spec fn snap_ack_of(self, worker: u16, pid: u16) -> u32 {
        if self.snap_acks.contains_key((worker, pid)) {
            self.snap_acks[(worker, pid)]
        } else {
            0
        }
    }

    pub open spec fn agent_doorbells_clear(self, pid: u16) -> bool {
        forall|w: u16| self.doorbell_of(w, pid) == 0
    }

    pub open spec fn agent_snap_acks_clear(self, pid: u16) -> bool {
        forall|w: u16| self.snap_ack_of(w, pid) == 0
    }

    pub open spec fn agent_tlb_clear(self, pid: u16) -> bool {
        forall|c: u16, tag: TlbTag|
            #[trigger] self.tlb_on(c).contains(tag) ==> tag.partition_id != pid
    }

    pub open spec fn wf_slots_match_map(self) -> bool {
        forall|pid: u16|
            #![trigger self.slots.contains_key(pid)]
            #![trigger self.map.has_agent(pid)]
            self.slots.contains_key(pid) <==> self.map.has_agent(pid)
    }

    pub open spec fn wf_spaces(self) -> bool {
        forall|pid: u16| #[trigger] self.spaces.contains_key(pid) ==> {
            self.map.has_agent(pid)
                && self.spaces[pid].wf(
                    self.map.partitions[pid].hpa,
                    self.map.pt_pool,
                )
        }
    }

    pub open spec fn wf_pt_owner(self) -> bool {
        (forall|frame: u64| self.pt_owner.contains_key(frame) ==> {
            let (pid, asid) = #[trigger] self.pt_owner[frame];
            self.spaces.contains_key(pid)
                && self.spaces[pid].has_asid(asid)
                && self.spaces[pid].root_frame(asid) == frame
        })
        && (forall|pid: u16, asid: u16|
            self.spaces.contains_key(pid)
                && #[trigger] self.spaces[pid].has_asid(asid)
            ==> {
                let frame = self.spaces[pid].root_frame(asid);
                self.pt_owner.contains_key(frame)
                    && self.pt_owner[frame] == (pid, asid)
            })
    }

    pub open spec fn wf_tlb(self) -> bool {
        forall|c: u16, tag: TlbTag|
            #[trigger] self.tlb_on(c).contains(tag) ==> {
                self.map.has_agent(tag.partition_id)
                    && c == self.map.agent_core(tag.partition_id)
                    && self.spaces.contains_key(tag.partition_id)
                    && self.spaces[tag.partition_id].has_asid(tag.pcid)
                    && self.spaces[tag.partition_id].root_frame(tag.pcid) == tag.pt_frame
                    && self.pt_owner.contains_key(tag.pt_frame)
                    && self.pt_owner[tag.pt_frame] == (tag.partition_id, tag.pcid)
                    && self.map.partitions[tag.partition_id].hpa.contains(tag.hpa)
            }
    }

    pub open spec fn wf_active_user(self) -> bool {
        forall|c: u16| self.active_user_on(c) != 0 ==> {
            let pid = self.active_user_on(c);
            self.map.has_agent(pid)
                && self.map.agent_core(pid) == c
                && self.spaces.contains_key(pid)
                && self.spaces[pid].has_kernel_root
                && (self.slots[pid].state == LifecycleSlotState::Running
                    || self.slots[pid].state == LifecycleSlotState::Quiescing
                    || self.slots[pid].state == LifecycleSlotState::Faulted)
        }
    }

    pub open spec fn wf_sched_current(self) -> bool {
        forall|c: u16| self.sched_current_on(c).is_some() ==> {
            let pid = self.sched_current_on(c).unwrap();
            self.map.has_agent(pid)
                && self.map.agent_core(pid) == c
                && self.slots[pid].in_scheduler
                && self.spaces.contains_key(pid)
                && self.spaces[pid].has_kernel_root
                && (self.slots[pid].state == LifecycleSlotState::Running
                    || self.slots[pid].state == LifecycleSlotState::Quiescing
                    || self.slots[pid].state == LifecycleSlotState::Faulted)
        }
    }

    pub open spec fn wf_slot_states(self) -> bool {
        forall|pid: u16| self.slots.contains_key(pid) ==> {
            let slot = #[trigger] self.slots[pid];
            let slice = self.map.partitions[pid];
            let core_id = slice.core_id;
            match slot.state {
                LifecycleSlotState::ReadyToLoad => {
                    (!slot.scrub_required ==> {
                        !slot.loaded.is_some()
                            && slot.ctx.is_scrubbed()
                            && slot.backing_clean()
                            && !slot.in_scheduler
                            && !self.spaces.contains_key(pid)
                            && self.agent_doorbells_clear(pid)
                            && self.agent_snap_acks_clear(pid)
                            && self.agent_tlb_clear(pid)
                    })
                    && !self.is_partition_on_core(core_id, pid)
                }
                LifecycleSlotState::Loaded => {
                    !slot.scrub_required
                        && slot.reload_count >= 1
                        && slot.loaded.is_some()
                        && slot.loaded.unwrap().valid(slice)
                        && slot.ctx.is_clean_user_entry(
                            slot.loaded.unwrap().entry_point,
                            slot.loaded.unwrap().initial_rsp,
                        )
                        && slot.vcpu_state_clean
                        && !slot.in_scheduler
                        && !self.is_partition_on_core(core_id, pid)
                        && self.spaces.contains_key(pid)
                        && self.spaces[pid].has_kernel_root
                        && self.spaces[pid].user_roots == Map::<u16, u64>::empty()
                }
                LifecycleSlotState::Running => {
                    !slot.scrub_required
                        && slot.in_scheduler
                        && self.spaces.contains_key(pid)
                        && self.spaces[pid].has_kernel_root
                        && slot.ctx.is_valid_runtime()
                }
                LifecycleSlotState::Quiescing => {
                    slot.halted_flag
                        && (!slot.scrub_required ==> slot.ctx.is_valid_runtime())
                }
                LifecycleSlotState::Stopped => {
                    !self.is_partition_on_core(core_id, pid)
                        && slot.bounce_quiesced()
                        && (slot.in_scheduler ==> slot.sched_halted)
                        && (!slot.scrub_required ==> slot.ctx.is_valid_runtime())
                }
                LifecycleSlotState::Scrubbing => {
                    slot.scrub_required
                        && slot.loaded.is_none()
                        && !slot.in_scheduler
                        && !self.is_partition_on_core(core_id, pid)
                }
                LifecycleSlotState::Faulted => {
                    slot.scrub_required
                        && slot.loaded.is_none()
                }
            }
        }
    }

    /// Master inductive invariant combining HPA disjointness, W^X leaf
    /// confinement, no stale TLB aliasing, context cleanliness, on-core
    /// consistency, and Partition 0 separation.
    pub open spec fn wf(self) -> bool {
        self.map.valid()
            && !self.slots.contains_key(PARTITION_ZERO_ID)
            && !self.spaces.contains_key(PARTITION_ZERO_ID)
            && self.wf_slots_match_map()
            && self.wf_spaces()
            && self.wf_pt_owner()
            && self.wf_tlb()
            && self.wf_active_user()
            && self.wf_sched_current()
            && self.wf_slot_states()
    }
}

// ---------------------------------------------------------------------------
// 5. State transformation helpers (clear target-only resources)
// ---------------------------------------------------------------------------

pub open spec fn clear_agent_doorbells(m: Map<(u16, u16), u32>, pid: u16) -> Map<(u16, u16), u32> {
    Map::new(
        m.dom().filter(|k: (u16, u16)| k.1 != pid),
        |k: (u16, u16)| m[k],
    )
}

pub open spec fn clear_agent_snap_acks(m: Map<(u16, u16), u32>, pid: u16) -> Map<(u16, u16), u32> {
    Map::new(
        m.dom().filter(|k: (u16, u16)| k.1 != pid),
        |k: (u16, u16)| m[k],
    )
}

pub open spec fn flush_partition_tlb_on_core(
    tlb: Map<u16, Set<TlbTag>>,
    core_id: u16,
    pid: u16,
) -> Map<u16, Set<TlbTag>> {
    let cur = if tlb.contains_key(core_id) { tlb[core_id] } else { Set::empty() };
    let flushed = cur.filter(|tag: TlbTag| tag.partition_id != pid);
    tlb.insert(core_id, flushed)
}

pub open spec fn free_partition_pt_frames(
    owners: Map<u64, (u16, u16)>,
    pid: u16,
) -> Map<u64, (u16, u16)> {
    Map::new(
        owners.dom().filter(|frame: u64| owners[frame].0 != pid),
        |frame: u64| owners[frame],
    )
}

/// Pure helper summarizing `destroy_partition_address_spaces` after shootdown
/// succeeds on all active PCIDs for `target` on `core_id`.
pub open spec fn destroy_space_after_shootdown(s: HvState, target: u16) -> HvState
    recommends s.map.has_agent(target)
{
    let core_id = s.map.agent_core(target);
    HvState {
        spaces: s.spaces.remove(target),
        tlb: flush_partition_tlb_on_core(s.tlb, core_id, target),
        pt_owner: free_partition_pt_frames(s.pt_owner, target),
        ..s
    }
}

/// Pure helper mirroring `PartitionLifecycleTable::rollback_failed_load`.
pub open spec fn rollback_failed_load(
    s: HvState,
    target: u16,
    tlb_ok: bool,
    scrub_ok: bool,
) -> HvState
    recommends s.slots.contains_key(target) && s.map.has_agent(target)
{
    let old_slot = s.slots[target];
    let after_as = if tlb_ok {
        destroy_space_after_shootdown(s, target)
    } else {
        s
    };
    let clean = tlb_ok && scrub_ok;
    let new_slot = SlotEntry {
        state: if clean { LifecycleSlotState::ReadyToLoad } else { LifecycleSlotState::Scrubbing },
        scrub_required: !clean,
        loaded: None,
        ctx: PartitionContextModel::scrubbed(),
        ram_clean: scrub_ok,
        dma_clean: scrub_ok,
        vcpu_state_clean: scrub_ok,
        pending_events: if clean { 0 } else { old_slot.pending_events },
        poll_active: if clean { false } else { old_slot.poll_active },
        ..old_slot
    };
    HvState {
        slots: after_as.slots.insert(target, new_slot),
        doorbells: if clean { clear_agent_doorbells(after_as.doorbells, target) } else { after_as.doorbells },
        snap_acks: if clean { clear_agent_snap_acks(after_as.snap_acks, target) } else { after_as.snap_acks },
        ..after_as
    }
}

// ---------------------------------------------------------------------------
// 6. Complete transition relation (`Step`)
// ---------------------------------------------------------------------------

pub enum Step {
    /// Gate check for any hypercall attempt (P0 or agent, including `0x0106`).
    HypercallGate {
        caller_id: u16,
        call_nr: u64,
        test_console_enabled: bool,
    },
    /// Partition 0 `InjectAgentEvent` (`0x0101`).
    InjectAgentEvent {
        caller_id: u16,
        caller_core: u16,
        target: u16,
        event_mask: u32,
    },
    /// Concurrent agent raising a doorbell (`DmaNotify`).
    AgentRaiseDoorbell {
        agent: u16,
        worker: u16,
        queue_mask: u32,
    },
    /// Concurrent agent submitting a `SnapCommitAck` slot bit.
    AgentSnapCommitAck {
        agent: u16,
        worker: u16,
        slot_idx: u8,
    },
    /// Concurrent agent updating its event mask/deadline.
    AgentSetEventConfig {
        agent: u16,
        evt_masked: bool,
        deadline_ns: u64,
    },
    /// Concurrent agent installing a verified W^X user leaf and touching TLB.
    AgentMapUserLeaf {
        agent: u16,
        asid: u16,
        pt_frame: u64,
        leaf: LeafEntry,
    },
    /// Concurrent agent entering its user ASID (no unmasked pending events).
    AgentEnterUserAsid {
        agent: u16,
    },
    /// Concurrent agent exiting its user ASID back to its kernel ASID.
    AgentExitUserAsid {
        agent: u16,
    },
    /// Scheduler switching `sched_current[core_id]` to a runnable agent or idle.
    ScheduleSwitch {
        core_id: u16,
        next_pid: Option<u16>,
    },
    /// Fatal guest fault forcing `Stop -> Scrub` before reload/restart.
    MarkFaulted {
        target: u16,
    },
    /// `P0Call::PartitionControl(Stop)`.
    Stop {
        caller_id: u16,
        caller_core: u16,
        target: u16,
    },
    /// `P0Call::PartitionControl(Scrub)`.
    Scrub {
        caller_id: u16,
        target: u16,
        shootdown_ok: bool,
        scrub_fail: Option<ScrubPhase>,
    },
    /// `P0Call::PartitionControl(LoadElf)`.
    LoadElf {
        caller_id: u16,
        target: u16,
        root_frame: u64,
        entry_point: u64,
        initial_rsp: u64,
        pre_checks_ok: bool,
        post_mutation_ok: bool,
        rollback_tlb_ok: bool,
        rollback_scrub_ok: bool,
    },
    /// `P0Call::PartitionControl(Start)`.
    Start {
        caller_id: u16,
        target: u16,
    },
}

pub open spec fn step_stop_status(s: HvState, caller_id: u16, target: u16) -> u64 {
    if !check_p0_caller(caller_id) {
        HV_EPERM
    } else if !s.map.has_agent(target) {
        HV_EINVAL
    } else {
        let slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        if !(slot.state == LifecycleSlotState::Running
            || slot.state == LifecycleSlotState::Faulted
            || slot.state == LifecycleSlotState::Quiescing
            || slot.state == LifecycleSlotState::Stopped)
        {
            match slot.state {
                LifecycleSlotState::Scrubbing => HV_EBUSY,
                _ => HV_EINVAL,
            }
        } else if s.is_partition_on_core(core_id, target) {
            HV_EBUSY
        } else if !slot.bounce_quiesced() {
            HV_EBUSY
        } else {
            HV_OK
        }
    }
}

pub open spec fn step_scrub_status(
    s: HvState,
    caller_id: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
) -> u64 {
    if !check_p0_caller(caller_id) {
        HV_EPERM
    } else if !s.map.has_agent(target) {
        HV_EINVAL
    } else {
        let slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        if !(slot.state == LifecycleSlotState::Stopped
            || slot.state == LifecycleSlotState::Scrubbing
            || slot.state == LifecycleSlotState::ReadyToLoad
            || slot.state == LifecycleSlotState::Loaded)
        {
            match slot.state {
                LifecycleSlotState::Running | LifecycleSlotState::Quiescing => HV_EBUSY,
                _ => HV_EINVAL,
            }
        } else if s.is_partition_on_core(core_id, target) || !slot.bounce_quiesced() {
            HV_EBUSY
        } else if !shootdown_ok {
            HV_EIO
        } else if scrub_fail.is_some() {
            HV_EIO
        } else {
            HV_OK
        }
    }
}

pub open spec fn step_load_elf_status(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
) -> u64 {
    if !check_p0_caller(caller_id) {
        HV_EPERM
    } else if !s.map.has_agent(target) {
        HV_EINVAL
    } else {
        let slot = s.slots[target];
        let slice = s.map.partitions[target];
        let meta = LoadedMeta { entry_point, initial_rsp };
        if slot.state == LifecycleSlotState::Scrubbing || slot.scrub_required {
            HV_EBUSY
        } else if slot.state != LifecycleSlotState::ReadyToLoad {
            match slot.state {
                LifecycleSlotState::Running | LifecycleSlotState::Quiescing => HV_EBUSY,
                _ => HV_EINVAL,
            }
        } else if s.is_partition_on_core(slice.core_id, target)
            || !slot.bounce_quiesced()
            || s.spaces.contains_key(target)
        {
            HV_EBUSY
        } else if !pre_checks_ok
            || !meta.valid(slice)
            || !s.map.pt_pool.contains(HpaRange { base: root_frame, len: PAGE_SIZE })
            || (root_frame as int) % (PAGE_SIZE as int) != 0
            || s.pt_owner.contains_key(root_frame)
        {
            HV_EINVAL
        } else if !post_mutation_ok {
            HV_EIO
        } else {
            HV_OK
        }
    }
}

pub open spec fn step_start_status(s: HvState, caller_id: u16, target: u16) -> u64 {
    if !check_p0_caller(caller_id) {
        HV_EPERM
    } else if !s.map.has_agent(target) {
        HV_EINVAL
    } else {
        let slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        if slot.state == LifecycleSlotState::Scrubbing || slot.scrub_required {
            HV_EBUSY
        } else if !(slot.state == LifecycleSlotState::Loaded
            || slot.state == LifecycleSlotState::Stopped)
        {
            match slot.state {
                LifecycleSlotState::Running | LifecycleSlotState::Quiescing => HV_EBUSY,
                _ => HV_EINVAL,
            }
        } else if s.is_partition_on_core(core_id, target) {
            HV_EBUSY
        } else if !s.spaces.contains_key(target) || !s.spaces[target].has_kernel_root {
            HV_EINVAL
        } else {
            HV_OK
        }
    }
}

pub open spec fn apply_step(s: HvState, st: Step) -> HvState {
    match st {
        Step::HypercallGate { caller_id, call_nr, test_console_enabled } => {
            eval_unified_gate(s, caller_id, call_nr, test_console_enabled).1
        }
        Step::InjectAgentEvent { caller_id, caller_core, target, event_mask } => {
            if !check_p0_caller(caller_id)
                || !s.map.has_agent(target)
                || (event_mask & !EV_ALL_VALID) != 0
            {
                s
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                let new_pending = slot.pending_events | event_mask;
                let in_user = event_mask != 0
                    && !slot.evt_masked
                    && s.active_user_on(core_id) == target;
                let woke_halted = event_mask != 0 && slot.halted_flag;
                let new_local_int = if (in_user || woke_halted) && core_id == caller_core {
                    s.local_interrupt.insert(core_id)
                } else {
                    s.local_interrupt
                };
                HvState {
                    slots: s.slots.insert(target, SlotEntry { pending_events: new_pending, ..slot }),
                    local_interrupt: new_local_int,
                    ..s
                }
            }
        }
        Step::AgentRaiseDoorbell { agent, worker, queue_mask } => {
            if !s.map.has_agent(agent) || worker >= s.map.p0_worker_count || queue_mask == 0 {
                s
            } else {
                let slot = s.slots[agent];
                if slot.state != LifecycleSlotState::Running {
                    s
                } else {
                    let prev = s.doorbell_of(worker, agent);
                    HvState {
                        doorbells: s.doorbells.insert((worker, agent), prev | queue_mask),
                        ..s
                    }
                }
            }
        }
        Step::AgentSnapCommitAck { agent, worker, slot_idx } => {
            if !s.map.has_agent(agent)
                || worker >= s.map.p0_worker_count
                || (slot_idx as usize) >= SNAP_CTRL_G2P_SLOTS
            {
                s
            } else {
                let slot = s.slots[agent];
                if slot.state != LifecycleSlotState::Running {
                    s
                } else {
                    let bit = 1u32 << (slot_idx as u32);
                    let prev = s.snap_ack_of(worker, agent);
                    HvState {
                        snap_acks: s.snap_acks.insert((worker, agent), prev | bit),
                        ..s
                    }
                }
            }
        }
        Step::AgentSetEventConfig { agent, evt_masked, deadline_ns } => {
            if !s.map.has_agent(agent) {
                s
            } else {
                let slot = s.slots[agent];
                if slot.state != LifecycleSlotState::Running {
                    s
                } else {
                    HvState {
                        slots: s.slots.insert(
                            agent,
                            SlotEntry {
                                evt_masked,
                                guest_timer_deadline_ns: deadline_ns,
                                ..slot
                            },
                        ),
                        ..s
                    }
                }
            }
        }
        Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf } => {
            if !s.map.has_agent(agent)
                || asid < 1
                || asid > MAX_USER_ASIDS
                || !s.spaces.contains_key(agent)
                || s.slots[agent].state != LifecycleSlotState::Running
            {
                s
            } else {
                let slice = s.map.partitions[agent];
                let sp = s.spaces[agent];
                let has_valid_frame = if sp.user_roots.contains_key(asid) {
                    sp.user_roots[asid] == pt_frame
                } else {
                    s.map.pt_pool.contains(HpaRange { base: pt_frame, len: PAGE_SIZE })
                        && (pt_frame as int) % (PAGE_SIZE as int) == 0
                        && !s.pt_owner.contains_key(pt_frame)
                };
                if !has_valid_frame || !leaf.confined_to(slice.hpa) || !leaf.user {
                    s
                } else {
                    let old_set = if sp.leaves.contains_key(asid) {
                        sp.leaves[asid]
                    } else {
                        Set::empty()
                    };
                    let new_sp = AgentSpaceModel {
                        user_roots: sp.user_roots.insert(asid, pt_frame),
                        leaves: sp.leaves.insert(asid, old_set.insert(leaf)),
                        ..sp
                    };
                    let tag = TlbTag {
                        partition_id: agent,
                        pcid: asid,
                        pt_frame,
                        hpa: leaf.hpa,
                    };
                    let core_id = slice.core_id;
                    HvState {
                        spaces: s.spaces.insert(agent, new_sp),
                        pt_owner: s.pt_owner.insert(pt_frame, (agent, asid)),
                        tlb: s.tlb.insert(core_id, s.tlb_on(core_id).insert(tag)),
                        ..s
                    }
                }
            }
        }
        Step::AgentEnterUserAsid { agent } => {
            if !s.map.has_agent(agent) {
                s
            } else {
                let slot = s.slots[agent];
                let core_id = s.map.agent_core(agent);
                if slot.state != LifecycleSlotState::Running
                    || !s.spaces.contains_key(agent)
                    || !s.spaces[agent].has_kernel_root
                    || s.active_user_on(core_id) != 0
                {
                    s
                } else if !slot.evt_masked && (slot.pending_events & EV_ALL_VALID) != 0 {
                    // Paired `try_enter_user_asid` aborts entry when unmasked event pending.
                    s
                } else {
                    HvState {
                        active_user: s.active_user.insert(core_id, agent),
                        slots: s.slots.insert(
                            agent,
                            SlotEntry {
                                ram_clean: false,
                                dma_clean: false,
                                vcpu_state_clean: false,
                                ..slot
                            },
                        ),
                        ..s
                    }
                }
            }
        }
        Step::AgentExitUserAsid { agent } => {
            if !s.map.has_agent(agent) {
                s
            } else {
                let core_id = s.map.agent_core(agent);
                if s.active_user_on(core_id) == agent {
                    HvState {
                        active_user: s.active_user.insert(core_id, 0),
                        ..s
                    }
                } else {
                    s
                }
            }
        }
        Step::ScheduleSwitch { core_id, next_pid } => {
            if core_id >= s.map.total_cores {
                s
            } else {
                match next_pid {
                    None => HvState {
                        sched_current: s.sched_current.insert(core_id, None),
                        ..s
                    },
                    Some(pid) => {
                        if s.map.has_agent(pid)
                            && s.map.agent_core(pid) == core_id
                            && s.slots[pid].state == LifecycleSlotState::Running
                            && s.slots[pid].in_scheduler
                            && s.spaces.contains_key(pid)
                            && s.spaces[pid].has_kernel_root
                        {
                            HvState {
                                sched_current: s.sched_current.insert(core_id, Some(pid)),
                                ..s
                            }
                        } else {
                            s
                        }
                    }
                }
            }
        }
        Step::MarkFaulted { target } => {
            if !s.map.has_agent(target) {
                s
            } else {
                let slot = s.slots[target];
                if slot.state == LifecycleSlotState::Running
                    || slot.state == LifecycleSlotState::Quiescing
                    || slot.state == LifecycleSlotState::Stopped
                {
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Faulted,
                                scrub_required: true,
                                loaded: None,
                                ..slot
                            },
                        ),
                        ..s
                    }
                } else {
                    s
                }
            }
        }
        Step::Stop { caller_id, caller_core, target } => {
            if !check_p0_caller(caller_id) || !s.map.has_agent(target) {
                s
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if !(slot.state == LifecycleSlotState::Running
                    || slot.state == LifecycleSlotState::Faulted
                    || slot.state == LifecycleSlotState::Quiescing
                    || slot.state == LifecycleSlotState::Stopped)
                {
                    s
                } else if s.is_partition_on_core(core_id, target) {
                    // Transition to Quiescing, mark halted, signal core, do NOT touch sched_current.
                    let new_local_int = if core_id == caller_core {
                        s.local_interrupt.insert(caller_core)
                    } else {
                        s.local_interrupt
                    };
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Quiescing,
                                halted_flag: true,
                                ..slot
                            },
                        ),
                        local_interrupt: new_local_int,
                        ..s
                    }
                } else if !slot.bounce_quiesced() {
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Quiescing,
                                halted_flag: true,
                                ..slot
                            },
                        ),
                        ..s
                    }
                } else {
                    // Mark halted preserving pending_events, doorbells, snap_acks, timer, evt_masked!
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Stopped,
                                halted_flag: true,
                                sched_halted: slot.in_scheduler,
                                ..slot
                            },
                        ),
                        ..s
                    }
                }
            }
        }
        Step::Scrub { caller_id, target, shootdown_ok, scrub_fail } => {
            if !check_p0_caller(caller_id) || !s.map.has_agent(target) {
                s
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if !(slot.state == LifecycleSlotState::Stopped
                    || slot.state == LifecycleSlotState::Scrubbing
                    || slot.state == LifecycleSlotState::ReadyToLoad
                    || slot.state == LifecycleSlotState::Loaded)
                {
                    s
                } else if s.is_partition_on_core(core_id, target) || !slot.bounce_quiesced() {
                    s
                } else {
                    // Step 1: Enter Scrubbing, unregister from scheduler, drain target-only state.
                    let s1 = HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Scrubbing,
                                scrub_required: true,
                                loaded: None,
                                halted_flag: true,
                                in_scheduler: false,
                                sched_halted: false,
                                pending_events: 0,
                                poll_active: false,
                                ..slot
                            },
                        ),
                        doorbells: clear_agent_doorbells(s.doorbells, target),
                        snap_acks: clear_agent_snap_acks(s.snap_acks, target),
                        ..s
                    };
                    // Step 2: Shootdown BEFORE freeing page-table frames.
                    if !shootdown_ok {
                        // Leave frames allocated and slot in Scrubbing!
                        s1
                    } else {
                        let s2 = destroy_space_after_shootdown(s1, target);
                        let scrubbed_ctx = PartitionContextModel::scrubbed();
                        // Step 3: Scrub backing memory.
                        if scrub_fail.is_some() {
                            HvState {
                                slots: s2.slots.insert(
                                    target,
                                    SlotEntry {
                                        ctx: scrubbed_ctx,
                                        ..s2.slots[target]
                                    },
                                ),
                                ..s2
                            }
                        } else {
                            HvState {
                                slots: s2.slots.insert(
                                    target,
                                    SlotEntry {
                                        state: LifecycleSlotState::ReadyToLoad,
                                        scrub_required: false,
                                        ctx: scrubbed_ctx,
                                        ram_clean: true,
                                        dma_clean: true,
                                        vcpu_state_clean: true,
                                        ..s2.slots[target]
                                    },
                                ),
                                ..s2
                            }
                        }
                    }
                }
            }
        }
        Step::LoadElf {
            caller_id,
            target,
            root_frame,
            entry_point,
            initial_rsp,
            pre_checks_ok,
            post_mutation_ok,
            rollback_tlb_ok,
            rollback_scrub_ok,
        } => {
            if !check_p0_caller(caller_id) || !s.map.has_agent(target) {
                s
            } else {
                let slot = s.slots[target];
                let slice = s.map.partitions[target];
                let meta = LoadedMeta { entry_point, initial_rsp };
                if slot.state != LifecycleSlotState::ReadyToLoad
                    || slot.scrub_required
                    || s.is_partition_on_core(slice.core_id, target)
                    || !slot.bounce_quiesced()
                    || s.spaces.contains_key(target)
                    || !pre_checks_ok
                    || !meta.valid(slice)
                    || !s.map.pt_pool.contains(HpaRange { base: root_frame, len: PAGE_SIZE })
                    || (root_frame as int) % (PAGE_SIZE as int) != 0
                    || s.pt_owner.contains_key(root_frame)
                {
                    s
                } else {
                    // Mutate: install fresh verified kernel root.
                    let after_init = HvState {
                        spaces: s.spaces.insert(target, AgentSpaceModel::empty_kernel(root_frame)),
                        pt_owner: s.pt_owner.insert(root_frame, (target, KERNEL_ASID)),
                        ..s
                    };
                    if !post_mutation_ok {
                        rollback_failed_load(after_init, target, rollback_tlb_ok, rollback_scrub_ok)
                    } else {
                        let new_ctx = PartitionContextModel::user_entry(entry_point, initial_rsp);
                        HvState {
                            slots: after_init.slots.insert(
                                target,
                                SlotEntry {
                                    state: LifecycleSlotState::Loaded,
                                    scrub_required: false,
                                    loaded: Some(meta),
                                    reload_count: slot.reload_count + 1,
                                    ctx: new_ctx,
                                    ram_clean: false,
                                    ..slot
                                },
                            ),
                            ..after_init
                        }
                    }
                }
            }
        }
        Step::Start { caller_id, target } => {
            if !check_p0_caller(caller_id) || !s.map.has_agent(target) {
                s
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if slot.scrub_required
                    || s.is_partition_on_core(core_id, target)
                    || !s.spaces.contains_key(target)
                    || !s.spaces[target].has_kernel_root
                {
                    s
                } else if slot.state == LifecycleSlotState::Loaded && slot.loaded.is_some() {
                    let meta = slot.loaded.unwrap();
                    let new_ctx = PartitionContextModel::user_entry(meta.entry_point, meta.initial_rsp);
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Running,
                                ctx: new_ctx,
                                pending_events: 0,
                                poll_active: false,
                                halted_flag: false,
                                in_scheduler: true,
                                sched_halted: false,
                                ..slot
                            },
                        ),
                        doorbells: clear_agent_doorbells(s.doorbells, target),
                        snap_acks: clear_agent_snap_acks(s.snap_acks, target),
                        ..s
                    }
                } else if slot.state == LifecycleSlotState::Stopped {
                    // Resume preserves pending_events, doorbells, snap_acks, timer, evt_masked!
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Running,
                                halted_flag: false,
                                in_scheduler: true,
                                sched_halted: false,
                                ..slot
                            },
                        ),
                        ..s
                    }
                } else {
                    s
                }
            }
        }
    }
}

pub open spec fn apply_trace(s: HvState, trace: Seq<Step>) -> HvState
    decreases trace.len()
{
    if trace.len() == 0 {
        s
    } else {
        apply_trace(apply_step(s, trace[0]), trace.subrange(1, trace.len() as int))
    }
}

// ---------------------------------------------------------------------------
// 7. Helper lemmas for state transformations
// ---------------------------------------------------------------------------

proof fn lemma_clear_doorbells_preserves_other(
    m: Map<(u16, u16), u32>,
    target: u16,
    worker: u16,
    other: u16,
)
    requires other != target,
    ensures ({
        let m2 = clear_agent_doorbells(m, target);
        (if m2.contains_key((worker, other)) { m2[(worker, other)] } else { 0u32 })
            == (if m.contains_key((worker, other)) { m[(worker, other)] } else { 0u32 })
    }),
{
}

proof fn lemma_clear_snap_acks_preserves_other(
    m: Map<(u16, u16), u32>,
    target: u16,
    worker: u16,
    other: u16,
)
    requires other != target,
    ensures ({
        let m2 = clear_agent_snap_acks(m, target);
        (if m2.contains_key((worker, other)) { m2[(worker, other)] } else { 0u32 })
            == (if m.contains_key((worker, other)) { m[(worker, other)] } else { 0u32 })
    }),
{
}

proof fn lemma_clear_doorbells_target_zero(m: Map<(u16, u16), u32>, target: u16, worker: u16)
    ensures ({
        let m2 = clear_agent_doorbells(m, target);
        (if m2.contains_key((worker, target)) { m2[(worker, target)] } else { 0u32 }) == 0u32
    }),
{
}

proof fn lemma_clear_snap_acks_target_zero(m: Map<(u16, u16), u32>, target: u16, worker: u16)
    ensures ({
        let m2 = clear_agent_snap_acks(m, target);
        (if m2.contains_key((worker, target)) { m2[(worker, target)] } else { 0u32 }) == 0u32
    }),
{
}

proof fn lemma_flush_tlb_clears_target_on_core(
    tlb: Map<u16, Set<TlbTag>>,
    core_id: u16,
    target: u16,
    tag: TlbTag,
)
    ensures ({
        let t2 = flush_partition_tlb_on_core(tlb, core_id, target);
        (if t2.contains_key(core_id) { t2[core_id] } else { Set::empty() }).contains(tag)
            ==> tag.partition_id != target
    }),
{
}

// ---------------------------------------------------------------------------
// 8. Core theorems: P0 gate isolation
// ---------------------------------------------------------------------------

/// Theorem 1: No agent partition (any `caller_id != 0`, any state, any
/// `call_nr >= P0_CALL_BASE`, either `test_console_enabled` mode) can reach
/// any Partition 0 hypercall — always rejected with `EPERM`, zero outputs,
/// and completely unchanged `HvState`.
pub proof fn theorem_p0_gate_isolation(
    s: HvState,
    caller_id: u16,
    call_nr: u64,
    test_console_enabled: bool,
)
    requires
        caller_id != PARTITION_ZERO_ID,
        call_nr >= P0_CALL_BASE,
    ensures ({
        let (res, s2) = eval_unified_gate(s, caller_id, call_nr, test_console_enabled);
        res == HypercallResult::err(HV_EPERM) && s2 == s
    }),
{
}

/// Theorem 1b: Agents cannot probe whether `test-console` (`0x0106`) is
/// enabled: the response and state are identical for both settings.
pub proof fn theorem_test_console_non_probeable(s: HvState, caller_id: u16)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        eval_unified_gate(s, caller_id, P0_CALL_CONSOLE_WRITE, false)
            == eval_unified_gate(s, caller_id, P0_CALL_CONSOLE_WRITE, true)
        && eval_unified_gate(s, caller_id, P0_CALL_CONSOLE_WRITE, false).0
            == HypercallResult::err(HV_EPERM),
{
}

/// Theorem 1c: Partition 0 cannot invoke agent-only hypercalls (`0..=4`, `7`).
pub proof fn theorem_p0_rejected_on_agent_only_calls(
    s: HvState,
    call_nr: u64,
    test_console_enabled: bool,
)
    requires call_nr <= 4 || call_nr == 7,
    ensures ({
        let (res, s2) = eval_unified_gate(s, PARTITION_ZERO_ID, call_nr, test_console_enabled);
        res == HypercallResult::err(HV_EPERM) && s2 == s
    }),
{
}

/// Theorem 1d: Every lifecycle `PartitionControl` operation rejects non-P0
/// callers directly with `EPERM` and leaves `HvState` untouched.
pub proof fn theorem_partition_control_rejects_agents(
    s: HvState,
    caller_id: u16,
    caller_core: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        step_stop_status(s, caller_id, target) == HV_EPERM
        && apply_step(s, Step::Stop { caller_id, caller_core, target }) == s
        && step_scrub_status(s, caller_id, target, shootdown_ok, scrub_fail) == HV_EPERM
        && apply_step(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail }) == s
        && step_load_elf_status(
            s, caller_id, target, root_frame, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok,
        ) == HV_EPERM
        && apply_step(s, Step::LoadElf {
            caller_id, target, root_frame, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == s
        && step_start_status(s, caller_id, target) == HV_EPERM
        && apply_step(s, Step::Start { caller_id, target }) == s,
{
}

/// Theorem 1e: `InjectAgentEvent` rejects any non-P0 caller with zero state change.
pub proof fn theorem_inject_agent_event_rejects_agents(
    s: HvState,
    caller_id: u16,
    caller_core: u16,
    target: u16,
    event_mask: u32,
)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        apply_step(s, Step::InjectAgentEvent { caller_id, caller_core, target, event_mask }) == s,
{
}

// ---------------------------------------------------------------------------
// 9. Inductive invariant preservation across all lifecycle & sibling steps
// ---------------------------------------------------------------------------

proof fn lemma_bit_consts()
    ensures
        MAX_HPA_END == 0x0010_0000_0000_0000u64,
        USER_VA_LIMIT == 0x0000_8000_0000_0000u64,
        (INITIAL_CPL3_RFLAGS & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0u64,
        (INITIAL_CPL3_RFLAGS & RFLAGS_ALWAYS_1) != 0u64,
        (DEFAULT_MXCSR & !DEFAULT_MXCSR_MASK) == 0u32,
        (0u64 & !XCR0_SUPPORTED_MASK) == 0u64,
{
    assert(MAX_HPA_END == 0x0010_0000_0000_0000u64) by (bit_vector);
    assert(USER_VA_LIMIT == 0x0000_8000_0000_0000u64) by (bit_vector);
    assert((INITIAL_CPL3_RFLAGS & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0u64) by (bit_vector);
    assert((INITIAL_CPL3_RFLAGS & RFLAGS_ALWAYS_1) != 0u64) by (bit_vector);
    assert((DEFAULT_MXCSR & !DEFAULT_MXCSR_MASK) == 0u32) by (bit_vector);
    assert((0u64 & !XCR0_SUPPORTED_MASK) == 0u64) by (bit_vector);
}

proof fn lemma_clear_doorbells_preserves_all_others(
    s: HvState,
    m2: Map<(u16, u16), u32>,
    target: u16,
    pid: u16,
)
    requires
        m2 == clear_agent_doorbells(s.doorbells, target),
        pid != target,
        s.agent_doorbells_clear(pid),
    ensures
        forall|w: u16| (if #[trigger] m2.contains_key((w, pid)) { m2[(w, pid)] } else { 0u32 }) == 0u32,
{
    assert forall|w: u16|
        (if #[trigger] m2.contains_key((w, pid)) { m2[(w, pid)] } else { 0u32 }) == 0u32
    by {
        lemma_clear_doorbells_preserves_other(s.doorbells, target, w, pid);
        assert(s.doorbell_of(w, pid) == 0u32);
    };
}

proof fn lemma_clear_snap_acks_preserves_all_others(
    s: HvState,
    m2: Map<(u16, u16), u32>,
    target: u16,
    pid: u16,
)
    requires
        m2 == clear_agent_snap_acks(s.snap_acks, target),
        pid != target,
        s.agent_snap_acks_clear(pid),
    ensures
        forall|w: u16| (if #[trigger] m2.contains_key((w, pid)) { m2[(w, pid)] } else { 0u32 }) == 0u32,
{
    assert forall|w: u16|
        (if #[trigger] m2.contains_key((w, pid)) { m2[(w, pid)] } else { 0u32 }) == 0u32
    by {
        lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, pid);
        assert(s.snap_ack_of(w, pid) == 0u32);
    };
}

proof fn lemma_free_pt_frames_spec(owners: Map<u64, (u16, u16)>, pid: u16)
    ensures ({
        let o2 = free_partition_pt_frames(owners, pid);
        (forall|frame: u64|
            #![trigger o2.contains_key(frame)]
            #![trigger owners.contains_key(frame)]
            o2.contains_key(frame) <==> (owners.contains_key(frame) && owners[frame].0 != pid))
            && (forall|frame: u64|
                #![trigger o2[frame]]
                #![trigger owners[frame]]
                o2.contains_key(frame) ==> o2[frame] == owners[frame])
    }),
{
    let o2 = free_partition_pt_frames(owners, pid);
    assert forall|frame: u64|
        #![trigger o2.contains_key(frame)]
        #![trigger owners.contains_key(frame)]
        o2.contains_key(frame) <==> (owners.contains_key(frame) && owners[frame].0 != pid)
    by {};
    assert forall|frame: u64|
        #![trigger o2[frame]]
        #![trigger owners[frame]]
        o2.contains_key(frame) implies o2[frame] == owners[frame]
    by {};
}

proof fn lemma_flush_tlb_spec(
    tlb: Map<u16, Set<TlbTag>>,
    core_id: u16,
    target: u16,
    c: u16,
    tag: TlbTag,
)
    ensures ({
        let t2 = flush_partition_tlb_on_core(tlb, core_id, target);
        let s1 = if tlb.contains_key(c) { tlb[c] } else { Set::empty() };
        let s2 = if t2.contains_key(c) { t2[c] } else { Set::empty() };
        s2.contains(tag) <==> (s1.contains(tag) && (c != core_id || tag.partition_id != target))
    }),
{
}

proof fn lemma_destroy_space_preserves_wf_core(s: HvState, target: u16)
    requires
        s.wf(),
        s.map.has_agent(target),
        !s.is_partition_on_core(s.map.agent_core(target), target),
    ensures ({
        let s2 = destroy_space_after_shootdown(s, target);
        s2.map == s.map
            && s2.slots == s.slots
            && !s2.spaces.contains_key(target)
            && s2.agent_tlb_clear(target)
            && (forall|pid: u16| s2.spaces.contains_key(pid) ==> {
                s2.map.has_agent(pid)
                    && (#[trigger] s2.spaces[pid]).wf(s2.map.partitions[pid].hpa, s2.map.pt_pool)
            })
            && (forall|frame: u64| s2.pt_owner.contains_key(frame) ==> {
                let (pid, asid) = #[trigger] s2.pt_owner[frame];
                s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_asid(asid)
                    && s2.spaces[pid].root_frame(asid) == frame
            })
            && (forall|pid: u16, asid: u16|
                s2.spaces.contains_key(pid)
                    && #[trigger] s2.spaces[pid].has_asid(asid)
                ==> {
                    let frame = s2.spaces[pid].root_frame(asid);
                    s2.pt_owner.contains_key(frame)
                        && s2.pt_owner[frame] == (pid, asid)
                })
            && (forall|c: u16, tag: TlbTag|
                #[trigger] s2.tlb_on(c).contains(tag) ==> {
                    s2.map.has_agent(tag.partition_id)
                        && c == s2.map.agent_core(tag.partition_id)
                        && s2.spaces.contains_key(tag.partition_id)
                        && s2.spaces[tag.partition_id].has_asid(tag.pcid)
                        && s2.spaces[tag.partition_id].root_frame(tag.pcid) == tag.pt_frame
                        && s2.pt_owner.contains_key(tag.pt_frame)
                        && s2.pt_owner[tag.pt_frame] == (tag.partition_id, tag.pcid)
                        && s2.map.partitions[tag.partition_id].hpa.contains(tag.hpa)
                })
            && (forall|c: u16| s2.active_user_on(c) != 0 ==> {
                let pid = s2.active_user_on(c);
                s2.map.has_agent(pid)
                    && s2.slots.contains_key(pid)
                    && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            })
            && (forall|c: u16| s2.sched_current_on(c).is_some() ==> {
                let pid = s2.sched_current_on(c).unwrap();
                s2.map.has_agent(pid)
                    && s2.slots.contains_key(pid)
                    && s2.map.agent_core(pid) == c
                    && s2.slots[pid].in_scheduler
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            })
    }),
{
    let s2 = destroy_space_after_shootdown(s, target);
    let target_core = s.map.agent_core(target);
    lemma_free_pt_frames_spec(s.pt_owner, target);
    assert(s2.map == s.map);
    assert(s2.slots == s.slots);
    assert(!s2.spaces.contains_key(target));
    assert forall|pid: u16| s2.spaces.contains_key(pid) implies {
        s2.map.has_agent(pid)
            && (#[trigger] s2.spaces[pid]).wf(s2.map.partitions[pid].hpa, s2.map.pt_pool)
    } by {
        assert(s.spaces.contains_key(pid));
        assert(s2.spaces[pid] == s.spaces[pid]);
    };
    assert forall|frame: u64| s2.pt_owner.contains_key(frame) implies {
        let (pid, asid) = #[trigger] s2.pt_owner[frame];
        s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_asid(asid)
            && s2.spaces[pid].root_frame(asid) == frame
    } by {
        assert(s.pt_owner.contains_key(frame));
        let (pid, asid) = s.pt_owner[frame];
        assert(pid != target);
        assert(s2.pt_owner[frame] == (pid, asid));
    };
    assert forall|pid: u16, asid: u16|
        s2.spaces.contains_key(pid) && #[trigger] s2.spaces[pid].has_asid(asid)
        implies {
            let frame = s2.spaces[pid].root_frame(asid);
            s2.pt_owner.contains_key(frame) && s2.pt_owner[frame] == (pid, asid)
        }
    by {
        assert(pid != target);
        assert(s.spaces.contains_key(pid));
        assert(s.spaces[pid].has_asid(asid));
        let frame = s.spaces[pid].root_frame(asid);
        assert(s.pt_owner.contains_key(frame));
        assert(s.pt_owner[frame] == (pid, asid));
    };
    assert forall|c: u16, tag: TlbTag|
        #[trigger] s2.tlb_on(c).contains(tag)
        implies tag.partition_id != target
    by {
        lemma_flush_tlb_spec(s.tlb, target_core, target, c, tag);
        assert(s.tlb_on(c).contains(tag));
        assert(c == s.map.agent_core(tag.partition_id));
    };
    assert(s2.agent_tlb_clear(target));
    assert forall|c: u16, tag: TlbTag|
        #[trigger] s2.tlb_on(c).contains(tag)
        implies {
            s2.map.has_agent(tag.partition_id)
                && c == s2.map.agent_core(tag.partition_id)
                && s2.spaces.contains_key(tag.partition_id)
                && s2.spaces[tag.partition_id].has_asid(tag.pcid)
                && s2.spaces[tag.partition_id].root_frame(tag.pcid) == tag.pt_frame
                && s2.pt_owner.contains_key(tag.pt_frame)
                && s2.pt_owner[tag.pt_frame] == (tag.partition_id, tag.pcid)
                && s2.map.partitions[tag.partition_id].hpa.contains(tag.hpa)
        }
    by {
        lemma_flush_tlb_spec(s.tlb, target_core, target, c, tag);
        assert(s.tlb_on(c).contains(tag));
        assert(tag.partition_id != target);
        assert(s.pt_owner.contains_key(tag.pt_frame));
        assert(s.pt_owner[tag.pt_frame].0 == tag.partition_id);
        assert(s2.pt_owner.contains_key(tag.pt_frame));
    };
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid)
            && s2.slots.contains_key(pid)
            && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.active_user_on(c) != 0);
        let pid = s.active_user_on(c);
        assert(s.map.has_agent(pid));
        assert(s.map.agent_core(pid) == c);
        assert(pid != target);
        assert(s.slots.contains_key(pid));
    };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.map.has_agent(pid)
            && s2.slots.contains_key(pid)
            && s2.map.agent_core(pid) == c
            && s2.slots[pid].in_scheduler
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.sched_current_on(c).is_some());
        let pid = s.sched_current_on(c).unwrap();
        assert(s.map.has_agent(pid));
        assert(s.map.agent_core(pid) == c);
        assert(pid != target);
        assert(s.slots.contains_key(pid));
    };
}

proof fn lemma_tlb_frame(s: HvState, s2: HvState)
    requires
        s.wf_tlb(),
        s2.map == s.map,
        s2.tlb == s.tlb,
        s2.spaces == s.spaces,
        s2.pt_owner == s.pt_owner,
    ensures s2.wf_tlb(),
{
    assert forall|c: u16, tag: TlbTag|
        #[trigger] s2.tlb_on(c).contains(tag)
        implies s.tlb_on(c).contains(tag)
    by {};
}

proof fn lemma_active_user_frame(s: HvState, s2: HvState, target: u16)
    requires
        s.wf_active_user(),
        s.wf_slots_match_map(),
        s2.map == s.map,
        s2.active_user == s.active_user,
        forall|c: u16| s.active_user_on(c) != 0 ==> s.active_user_on(c) != target,
        forall|pid: u16| pid != target && #[trigger] s.spaces.contains_key(pid)
            ==> s2.spaces.contains_key(pid) && s2.spaces[pid] == s.spaces[pid],
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid)
            ==> s2.slots.contains_key(pid) && s2.slots[pid] == s.slots[pid],
    ensures s2.wf_active_user(),
{
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid)
            && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.active_user_on(c) != 0);
        let pid = s.active_user_on(c);
        assert(pid != target);
        assert(s.map.has_agent(pid));
        assert(s.spaces.contains_key(pid));
        assert(s.slots.contains_key(pid));
    };
}

proof fn lemma_sched_current_frame(s: HvState, s2: HvState, target: u16)
    requires
        s.wf_sched_current(),
        s.wf_slots_match_map(),
        s2.map == s.map,
        s2.sched_current == s.sched_current,
        forall|c: u16| #![auto] s.sched_current_on(c).is_some() ==> s.sched_current_on(c).unwrap() != target,
        forall|pid: u16| pid != target && #[trigger] s.spaces.contains_key(pid)
            ==> s2.spaces.contains_key(pid) && s2.spaces[pid] == s.spaces[pid],
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid)
            ==> s2.slots.contains_key(pid) && s2.slots[pid] == s.slots[pid],
    ensures s2.wf_sched_current(),
{
    assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.map.has_agent(pid)
            && s2.map.agent_core(pid) == c
            && s2.slots[pid].in_scheduler
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.sched_current_on(c).is_some());
        let pid = s.sched_current_on(c).unwrap();
        assert(pid != target);
        assert(s.map.has_agent(pid));
        assert(s.spaces.contains_key(pid));
        assert(s.slots.contains_key(pid));
    };
}

proof fn lemma_wf_active_sched_eq(s: HvState, s2: HvState)
    requires
        s.wf_active_user(),
        s.wf_sched_current(),
        s2.map == s.map,
        s2.active_user == s.active_user,
        s2.sched_current == s.sched_current,
        s2.spaces == s.spaces,
        s2.slots == s.slots,
    ensures
        s2.wf_active_user(),
        s2.wf_sched_current(),
{
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid)
            && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.active_user_on(c) != 0);
    };
    assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.map.has_agent(pid)
            && s2.map.agent_core(pid) == c
            && s2.slots[pid].in_scheduler
            && s2.spaces.contains_key(pid)
            && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.sched_current_on(c).is_some());
    };
}

proof fn lemma_slot_state_for_other_preserved(s: HvState, s2: HvState, pid: u16)
    requires
        s.wf_slot_states(),
        s.slots.contains_key(pid),
        s2.slots.contains_key(pid),
        s2.map == s.map,
        s2.slots[pid] == s.slots[pid],
        s2.spaces.contains_key(pid) == s.spaces.contains_key(pid),
        s.spaces.contains_key(pid) ==> s2.spaces[pid] == s.spaces[pid],
        s2.active_user == s.active_user,
        s2.sched_current == s.sched_current,
        s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid),
        s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid),
        s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid),
    ensures ({
        let slot = s2.slots[pid];
        let slice = s2.map.partitions[pid];
        let core_id = slice.core_id;
        match slot.state {
            LifecycleSlotState::ReadyToLoad => {
                (!slot.scrub_required ==> {
                    !slot.loaded.is_some()
                        && slot.ctx.is_scrubbed()
                        && slot.backing_clean()
                        && !slot.in_scheduler
                        && !s2.spaces.contains_key(pid)
                        && s2.agent_doorbells_clear(pid)
                        && s2.agent_snap_acks_clear(pid)
                        && s2.agent_tlb_clear(pid)
                })
                && !s2.is_partition_on_core(core_id, pid)
            }
            LifecycleSlotState::Loaded => {
                !slot.scrub_required
                    && slot.reload_count >= 1
                    && slot.loaded.is_some()
                    && slot.loaded.unwrap().valid(slice)
                    && slot.ctx.is_clean_user_entry(
                        slot.loaded.unwrap().entry_point,
                        slot.loaded.unwrap().initial_rsp,
                    )
                    && slot.vcpu_state_clean
                    && !slot.in_scheduler
                    && !s2.is_partition_on_core(core_id, pid)
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
            }
            LifecycleSlotState::Running => {
                !slot.scrub_required
                    && slot.in_scheduler
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && slot.ctx.is_valid_runtime()
            }
            LifecycleSlotState::Quiescing => {
                slot.halted_flag
                    && (!slot.scrub_required ==> slot.ctx.is_valid_runtime())
            }
            LifecycleSlotState::Stopped => {
                !s2.is_partition_on_core(core_id, pid)
                    && slot.bounce_quiesced()
                    && (slot.in_scheduler ==> slot.sched_halted)
                    && (!slot.scrub_required ==> slot.ctx.is_valid_runtime())
            }
            LifecycleSlotState::Scrubbing => {
                slot.scrub_required
                    && slot.loaded.is_none()
                    && !slot.in_scheduler
                    && !s2.is_partition_on_core(core_id, pid)
            }
            LifecycleSlotState::Faulted => {
                slot.scrub_required
                    && slot.loaded.is_none()
            }
        }
    }),
{
    let _slot = s.slots[pid];
    assert(s2.is_partition_on_core(s2.map.partitions[pid].core_id, pid)
        == s.is_partition_on_core(s.map.partitions[pid].core_id, pid));
}

proof fn lemma_step_scrub_preserves_wf(
    s: HvState,
    caller_id: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
)
    requires s.wf(),
    ensures apply_step(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail }).wf(),
{
    let s2 = apply_step(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail });
    if check_p0_caller(caller_id) && s.map.has_agent(target) {
        let slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        if (slot.state == LifecycleSlotState::Stopped
            || slot.state == LifecycleSlotState::Scrubbing
            || slot.state == LifecycleSlotState::ReadyToLoad
            || slot.state == LifecycleSlotState::Loaded)
            && !s.is_partition_on_core(core_id, target)
            && slot.bounce_quiesced()
        {
            let s1 = HvState {
                slots: s.slots.insert(
                    target,
                    SlotEntry {
                        state: LifecycleSlotState::Scrubbing,
                        scrub_required: true,
                        loaded: None,
                        halted_flag: true,
                        in_scheduler: false,
                        sched_halted: false,
                        pending_events: 0,
                        poll_active: false,
                        ..slot
                    },
                ),
                doorbells: clear_agent_doorbells(s.doorbells, target),
                snap_acks: clear_agent_snap_acks(s.snap_acks, target),
                ..s
            };
            assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
                let pid = s.active_user_on(c);
                assert(s.map.agent_core(pid) == c);
            };
            assert forall|c: u16| #![auto] s.sched_current_on(c).is_some() implies s.sched_current_on(c).unwrap() != target by {
                let pid = s.sched_current_on(c).unwrap();
                assert(s.map.agent_core(pid) == c);
            };
            lemma_active_user_frame(s, s1, target);
            lemma_sched_current_frame(s, s1, target);
            lemma_tlb_frame(s, s1);
            assert(s1.slots.dom() =~= s.slots.dom());
            assert(s1.wf_slots_match_map());
            lemma_load_elf_slot_states_other(s, s1, target, true, false);
            assert(s1.wf());
            if shootdown_ok {
                lemma_destroy_space_preserves_wf_core(s1, target);
                let s_dest = destroy_space_after_shootdown(s1, target);
                assert(s2.spaces == s_dest.spaces);
                assert(s2.pt_owner == s_dest.pt_owner);
                assert(s2.tlb == s_dest.tlb);
                assert(s2.wf_spaces());
                assert(s2.wf_pt_owner());
                assert forall|c: u16, tag: TlbTag|
                    #[trigger] s2.tlb_on(c).contains(tag)
                    implies s_dest.tlb_on(c).contains(tag)
                by {};
                assert(s2.wf_tlb());
                assert(s2.agent_tlb_clear(target));
                assert forall|w: u16| s2.doorbell_of(w, target) == 0 by {
                    lemma_clear_doorbells_target_zero(s.doorbells, target, w);
                };
                assert forall|w: u16| s2.snap_ack_of(w, target) == 0 by {
                    lemma_clear_snap_acks_target_zero(s.snap_acks, target, w);
                };
                lemma_active_user_frame(s1, s2, target);
                lemma_sched_current_frame(s1, s2, target);
                assert(s2.wf_slots_match_map());
                lemma_load_elf_slot_states_other(s1, s2, target, false, true);
            }
        }
    }
}

proof fn lemma_load_elf_after_init(
    s: HvState,
    target: u16,
    root_frame: u64,
) -> (after_init: HvState)
    requires
        s.wf(),
        s.map.has_agent(target),
        !s.is_partition_on_core(s.map.agent_core(target), target),
        !s.spaces.contains_key(target),
        s.map.pt_pool.contains(HpaRange { base: root_frame, len: PAGE_SIZE }),
        (root_frame as int) % (PAGE_SIZE as int) == 0,
        !s.pt_owner.contains_key(root_frame),
    ensures
        after_init == (HvState {
            spaces: s.spaces.insert(target, AgentSpaceModel::empty_kernel(root_frame)),
            pt_owner: s.pt_owner.insert(root_frame, (target, KERNEL_ASID)),
            ..s
        }),
        after_init.wf_spaces(),
        after_init.wf_pt_owner(),
        after_init.wf_tlb(),
        forall|c: u16| s.active_user_on(c) != 0 ==> s.active_user_on(c) != target,
        forall|c: u16| #![auto] s.sched_current_on(c).is_some() ==> s.sched_current_on(c).unwrap() != target,
{
    let slice = s.map.partitions[target];
    let after_init = HvState {
        spaces: s.spaces.insert(target, AgentSpaceModel::empty_kernel(root_frame)),
        pt_owner: s.pt_owner.insert(root_frame, (target, KERNEL_ASID)),
        ..s
    };
    assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
        let pid = s.active_user_on(c);
        assert(s.map.agent_core(pid) == c);
    };
    assert forall|c: u16| #![auto] s.sched_current_on(c).is_some() implies s.sched_current_on(c).unwrap() != target by {
        let pid = s.sched_current_on(c).unwrap();
        assert(s.map.agent_core(pid) == c);
    };
    assert(after_init.spaces[target].wf(slice.hpa, s.map.pt_pool));
    assert(after_init.wf_spaces());
    assert forall|pid: u16, asid: u16|
        after_init.spaces.contains_key(pid) && #[trigger] after_init.spaces[pid].has_asid(asid)
        implies {
            let frame = after_init.spaces[pid].root_frame(asid);
            after_init.pt_owner.contains_key(frame) && after_init.pt_owner[frame] == (pid, asid)
        }
    by {
        if pid == target {
            assert(asid == KERNEL_ASID);
        }
    };
    assert(after_init.wf_pt_owner());
    assert forall|c: u16, tag: TlbTag|
        #[trigger] after_init.tlb_on(c).contains(tag)
        implies {
            after_init.map.has_agent(tag.partition_id)
                && c == after_init.map.agent_core(tag.partition_id)
                && after_init.spaces.contains_key(tag.partition_id)
                && after_init.spaces[tag.partition_id].has_asid(tag.pcid)
                && after_init.spaces[tag.partition_id].root_frame(tag.pcid) == tag.pt_frame
                && after_init.pt_owner.contains_key(tag.pt_frame)
                && after_init.pt_owner[tag.pt_frame] == (tag.partition_id, tag.pcid)
                && after_init.map.partitions[tag.partition_id].hpa.contains(tag.hpa)
        }
    by {
        assert(s.tlb_on(c).contains(tag));
        assert(tag.partition_id != target);
        assert(tag.pt_frame != root_frame);
    };
    after_init
}

proof fn lemma_load_elf_slot_states_other(
    s: HvState,
    s2: HvState,
    target: u16,
    clear_doorbells: bool,
    clear_tlb: bool,
)
    requires
        s.wf_slot_states(),
        s.slots.contains_key(target),
        s2.map == s.map,
        s2.slots.dom() =~= s.slots.dom(),
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid)
            ==> s2.slots[pid] == s.slots[pid],
        forall|pid: u16| pid != target && #[trigger] s.spaces.contains_key(pid)
            ==> s2.spaces.contains_key(pid) && s2.spaces[pid] == s.spaces[pid],
        forall|pid: u16| pid != target && !s.spaces.contains_key(pid)
            ==> !s2.spaces.contains_key(pid),
        s2.active_user == s.active_user,
        s2.sched_current == s.sched_current,
        clear_doorbells ==> (s2.doorbells == clear_agent_doorbells(s.doorbells, target)
            && s2.snap_acks == clear_agent_snap_acks(s.snap_acks, target)),
        !clear_doorbells ==> (s2.doorbells == s.doorbells && s2.snap_acks == s.snap_acks),
        clear_tlb ==> s2.tlb == flush_partition_tlb_on_core(s.tlb, s.map.agent_core(target), target),
        !clear_tlb ==> s2.tlb == s.tlb,
        ({
            let sl = s2.slots[target];
            let slc = s2.map.partitions[target];
            let cid = slc.core_id;
            match sl.state {
                LifecycleSlotState::ReadyToLoad => {
                    (!sl.scrub_required ==> {
                        !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                            && !sl.in_scheduler && !s2.spaces.contains_key(target)
                            && s2.agent_doorbells_clear(target) && s2.agent_snap_acks_clear(target) && s2.agent_tlb_clear(target)
                    }) && !s2.is_partition_on_core(cid, target)
                }
                LifecycleSlotState::Loaded => {
                    !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                        && sl.loaded.unwrap().valid(slc)
                        && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                        && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, target)
                        && s2.spaces.contains_key(target) && s2.spaces[target].has_kernel_root
                        && s2.spaces[target].user_roots == Map::<u16, u64>::empty()
                }
                LifecycleSlotState::Running => {
                    !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(target)
                        && s2.spaces[target].has_kernel_root && sl.ctx.is_valid_runtime()
                }
                LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
                LifecycleSlotState::Stopped => {
                    !s2.is_partition_on_core(cid, target) && sl.bounce_quiesced()
                        && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
                }
                LifecycleSlotState::Scrubbing => {
                    sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, target)
                }
                LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
            }
        }),
    ensures s2.wf_slot_states(),
{
    let target_core = s.map.agent_core(target);
    assert forall|pid: u16| s2.slots.contains_key(pid) implies {
        let sl = #[trigger] s2.slots[pid];
        let slc = s2.map.partitions[pid];
        let cid = slc.core_id;
        match sl.state {
            LifecycleSlotState::ReadyToLoad => {
                (!sl.scrub_required ==> {
                    !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                        && !sl.in_scheduler && !s2.spaces.contains_key(pid)
                        && s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                }) && !s2.is_partition_on_core(cid, pid)
            }
            LifecycleSlotState::Loaded => {
                !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                    && sl.loaded.unwrap().valid(slc)
                    && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                    && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
            }
            LifecycleSlotState::Running => {
                !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root && sl.ctx.is_valid_runtime()
            }
            LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
            LifecycleSlotState::Stopped => {
                !s2.is_partition_on_core(cid, pid) && sl.bounce_quiesced()
                    && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
            }
            LifecycleSlotState::Scrubbing => {
                sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
            }
            LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
        }
    } by {
        if pid != target {
            if s.agent_doorbells_clear(pid) {
                assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by {
                    if clear_doorbells {
                        lemma_clear_doorbells_preserves_other(s.doorbells, target, w, pid);
                    }
                    assert(s.doorbell_of(w, pid) == 0u32);
                };
            }
            if s.agent_snap_acks_clear(pid) {
                assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by {
                    if clear_doorbells {
                        lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, pid);
                    }
                    assert(s.snap_ack_of(w, pid) == 0u32);
                };
            }
            if s.agent_tlb_clear(pid) {
                assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by {
                    if clear_tlb {
                        lemma_flush_tlb_spec(s.tlb, target_core, target, c, tag);
                    }
                    assert(s.tlb_on(c).contains(tag));
                };
            }
            lemma_slot_state_for_other_preserved(s, s2, pid);
        }
    };
}

proof fn lemma_step_load_elf_preserves_wf(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires s.wf(),
    ensures
        apply_step(
            s,
            Step::LoadElf {
                caller_id, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
            },
        ).wf(),
{
    lemma_bit_consts();
    let st = Step::LoadElf {
        caller_id, target, root_frame, entry_point, initial_rsp,
        pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
    };
    let s2 = apply_step(s, st);
    if check_p0_caller(caller_id) && s.map.has_agent(target) {
        let slot = s.slots[target];
        let slice = s.map.partitions[target];
        let meta = LoadedMeta { entry_point, initial_rsp };
        if slot.state == LifecycleSlotState::ReadyToLoad
            && !slot.scrub_required
            && !s.is_partition_on_core(slice.core_id, target)
            && slot.bounce_quiesced()
            && !s.spaces.contains_key(target)
            && pre_checks_ok
            && meta.valid(slice)
            && s.map.pt_pool.contains(HpaRange { base: root_frame, len: PAGE_SIZE })
            && (root_frame as int) % (PAGE_SIZE as int) == 0
            && !s.pt_owner.contains_key(root_frame)
        {
            let after_init = lemma_load_elf_after_init(s, target, root_frame);
            if post_mutation_ok {
                let new_ctx = PartitionContextModel::user_entry(entry_point, initial_rsp);
                assert(new_ctx.is_clean_user_entry(entry_point, initial_rsp));
                assert(s2.spaces == after_init.spaces);
                assert(s2.pt_owner == after_init.pt_owner);
                lemma_tlb_frame(after_init, s2);
                lemma_active_user_frame(s, s2, target);
                lemma_sched_current_frame(s, s2, target);
                assert(s2.wf_slots_match_map());
                lemma_load_elf_slot_states_other(s, s2, target, false, false);
            } else if rollback_tlb_ok {
                lemma_free_pt_frames_spec(after_init.pt_owner, target);
                assert(after_init.spaces.remove(target) =~= s.spaces);
                assert(free_partition_pt_frames(after_init.pt_owner, target) =~= s.pt_owner) by {
                    assert forall|f: u64|
                        #![trigger free_partition_pt_frames(after_init.pt_owner, target).contains_key(f)]
                        #![trigger s.pt_owner.contains_key(f)]
                        free_partition_pt_frames(after_init.pt_owner, target).contains_key(f)
                        <==> s.pt_owner.contains_key(f)
                    by {
                        if s.pt_owner.contains_key(f) {
                            let (p, _a) = s.pt_owner[f];
                            assert(s.spaces.contains_key(p));
                            assert(p != target);
                        }
                    };
                };
                assert(s2.spaces == s.spaces);
                assert(s2.pt_owner == s.pt_owner);
                let target_core = slice.core_id;
                assert forall|c: u16, tag: TlbTag|
                    #[trigger] s2.tlb_on(c).contains(tag)
                    implies s.tlb_on(c).contains(tag) && tag.partition_id != target
                by {
                    lemma_flush_tlb_spec(s.tlb, target_core, target, c, tag);
                    assert(s.tlb_on(c).contains(tag));
                    assert(c == s.map.agent_core(tag.partition_id));
                };
                assert(s2.agent_tlb_clear(target));
                assert(s2.wf_tlb());
                assert(s2.wf_spaces());
                assert(s2.wf_pt_owner());
                lemma_active_user_frame(s, s2, target);
                lemma_sched_current_frame(s, s2, target);
                if rollback_scrub_ok {
                    assert forall|w: u16| s2.doorbell_of(w, target) == 0 by {
                        lemma_clear_doorbells_target_zero(after_init.doorbells, target, w);
                    };
                    assert forall|w: u16| s2.snap_ack_of(w, target) == 0 by {
                        lemma_clear_snap_acks_target_zero(after_init.snap_acks, target, w);
                    };
                }
                assert(s2.wf_slots_match_map());
                lemma_load_elf_slot_states_other(s, s2, target, rollback_scrub_ok, true);
            } else {
                assert(s2.spaces == after_init.spaces);
                assert(s2.pt_owner == after_init.pt_owner);
                lemma_tlb_frame(after_init, s2);
                lemma_active_user_frame(s, s2, target);
                lemma_sched_current_frame(s, s2, target);
                assert(s2.wf_slots_match_map());
                lemma_load_elf_slot_states_other(s, s2, target, false, false);
            }
        }
    }
}

proof fn lemma_step_map_leaf_preserves_wf(
    s: HvState,
    agent: u16,
    asid: u16,
    pt_frame: u64,
    leaf: LeafEntry,
)
    requires s.wf(),
    ensures apply_step(s, Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf }).wf(),
{
    let s2 = apply_step(s, Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf });
    if s.map.has_agent(agent)
        && asid >= 1
        && asid <= MAX_USER_ASIDS
        && s.spaces.contains_key(agent)
        && s.slots[agent].state == LifecycleSlotState::Running
    {
        let slice = s.map.partitions[agent];
        let sp = s.spaces[agent];
        assert(sp.wf(slice.hpa, s.map.pt_pool));
        let has_valid_frame = if sp.user_roots.contains_key(asid) {
            sp.user_roots[asid] == pt_frame
        } else {
            s.map.pt_pool.contains(HpaRange { base: pt_frame, len: PAGE_SIZE })
                && (pt_frame as int) % (PAGE_SIZE as int) == 0
                && !s.pt_owner.contains_key(pt_frame)
        };
        if has_valid_frame && leaf.confined_to(slice.hpa) && leaf.user {
            assert(s2.spaces[agent].wf(slice.hpa, s.map.pt_pool)) by {
                if !sp.user_roots.contains_key(asid) {
                    assert(!s.pt_owner.contains_key(pt_frame));
                    if sp.has_kernel_root {
                        assert(sp.has_asid(KERNEL_ASID));
                        assert(s.pt_owner.contains_key(sp.kernel_root_frame));
                        assert(pt_frame != sp.kernel_root_frame);
                    }
                    assert forall|a1: u16|
                        sp.user_roots.contains_key(a1)
                        implies (#[trigger] sp.user_roots[a1]) != pt_frame
                    by {
                        let _f = sp.user_roots[a1];
                        assert(a1 >= 1 && a1 <= MAX_USER_ASIDS);
                        assert(sp.has_asid(a1));
                        assert(s.pt_owner.contains_key(sp.user_roots[a1]));
                    };
                }
            };
            assert(s2.wf_spaces());
            assert forall|pid: u16, a: u16|
                s2.spaces.contains_key(pid) && #[trigger] s2.spaces[pid].has_asid(a)
                implies {
                    let frame = s2.spaces[pid].root_frame(a);
                    s2.pt_owner.contains_key(frame) && s2.pt_owner[frame] == (pid, a)
                }
            by {
                if pid == agent && a == asid {
                    assert(s2.spaces[pid].root_frame(a) == pt_frame);
                    assert(s2.pt_owner.contains_key(pt_frame));
                    assert(s2.pt_owner[pt_frame] == (agent, asid));
                } else {
                    assert(s.spaces.contains_key(pid));
                    assert(s.spaces[pid].has_asid(a));
                    let frame = s.spaces[pid].root_frame(a);
                    assert(s.pt_owner.contains_key(frame));
                    assert(s.pt_owner[frame] == (pid, a));
                    if sp.user_roots.contains_key(asid) {
                        assert(sp.has_asid(asid));
                        assert(sp.root_frame(asid) == pt_frame);
                        assert(s.pt_owner.contains_key(pt_frame));
                        assert(s.pt_owner[pt_frame] == (agent, asid));
                        assert(frame != pt_frame);
                    } else {
                        assert(!s.pt_owner.contains_key(pt_frame));
                        assert(frame != pt_frame);
                    }
                    assert(s2.pt_owner.contains_key(frame));
                    assert(s2.pt_owner[frame] == (pid, a));
                }
            };
            assert(s2.wf_pt_owner());
            let core_id = slice.core_id;
            let new_tag = TlbTag { partition_id: agent, pcid: asid, pt_frame, hpa: leaf.hpa };
            assert forall|c: u16, tag: TlbTag|
                #[trigger] s2.tlb_on(c).contains(tag)
                implies {
                    s2.map.has_agent(tag.partition_id)
                        && c == s2.map.agent_core(tag.partition_id)
                        && s2.spaces.contains_key(tag.partition_id)
                        && s2.spaces[tag.partition_id].has_asid(tag.pcid)
                        && s2.spaces[tag.partition_id].root_frame(tag.pcid) == tag.pt_frame
                        && s2.pt_owner.contains_key(tag.pt_frame)
                        && s2.pt_owner[tag.pt_frame] == (tag.partition_id, tag.pcid)
                        && s2.map.partitions[tag.partition_id].hpa.contains(tag.hpa)
                }
            by {
                if c == core_id && tag == new_tag {
                    assert(s2.spaces[agent].has_asid(asid));
                    assert(s2.spaces[agent].root_frame(asid) == pt_frame);
                    assert(s2.pt_owner[pt_frame] == (agent, asid));
                } else {
                    assert(s.tlb_on(c).contains(tag));
                    if sp.user_roots.contains_key(asid) {
                        assert(sp.has_asid(asid));
                        assert(sp.root_frame(asid) == pt_frame);
                        assert(s.pt_owner.contains_key(pt_frame));
                        assert(s.pt_owner[pt_frame] == (agent, asid));
                    } else {
                        assert(!s.pt_owner.contains_key(pt_frame));
                    }
                }
            };
            assert(s2.wf_tlb());
            assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                let pid = s2.active_user_on(c);
                s2.map.has_agent(pid)
                    && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by {
                assert(s.active_user_on(c) != 0);
            };
            assert(s2.wf_active_user());
            assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                let pid = s2.sched_current_on(c).unwrap();
                s2.map.has_agent(pid)
                    && s2.map.agent_core(pid) == c
                    && s2.slots[pid].in_scheduler
                    && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by {
                assert(s.sched_current_on(c).is_some());
            };
            assert(s2.wf_sched_current());
            assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                let sl = #[trigger] s2.slots[pid];
                let slc = s2.map.partitions[pid];
                let cid = slc.core_id;
                match sl.state {
                    LifecycleSlotState::ReadyToLoad => {
                        (!sl.scrub_required ==> {
                            !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                                && !sl.in_scheduler && !s2.spaces.contains_key(pid)
                                && s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                        }) && !s2.is_partition_on_core(cid, pid)
                    }
                    LifecycleSlotState::Loaded => {
                        !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                            && sl.loaded.unwrap().valid(slc)
                            && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                            && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                            && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
                    }
                    LifecycleSlotState::Running => {
                        !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(pid)
                            && s2.spaces[pid].has_kernel_root && sl.ctx.is_valid_runtime()
                    }
                    LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
                    LifecycleSlotState::Stopped => {
                        !s2.is_partition_on_core(cid, pid) && sl.bounce_quiesced()
                            && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
                    }
                    LifecycleSlotState::Scrubbing => {
                        sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                    }
                    LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
                }
            } by {
                if pid != agent {
                    assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                    assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                    assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by {
                        if c == core_id && tag == new_tag {
                            assert(tag.partition_id == agent);
                        } else {
                            assert(s.tlb_on(c).contains(tag));
                        }
                    };
                    lemma_slot_state_for_other_preserved(s, s2, pid);
                }
            };
            assert(s2.wf_slot_states());
        }
    }
}

proof fn lemma_step_no_space_change_slot_states(s: HvState, s2: HvState, target: u16)
    requires
        s.wf_slot_states(),
        s.slots.contains_key(target),
        s2.map == s.map,
        s2.slots.dom() =~= s.slots.dom(),
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid)
            ==> s2.slots[pid] == s.slots[pid],
        s2.spaces == s.spaces,
        s2.active_user == s.active_user,
        s2.sched_current == s.sched_current,
        s2.doorbells == s.doorbells,
        s2.snap_acks == s.snap_acks,
        s2.tlb == s.tlb,
        ({
            let sl = s2.slots[target];
            let slc = s2.map.partitions[target];
            let cid = slc.core_id;
            match sl.state {
                LifecycleSlotState::ReadyToLoad => {
                    (!sl.scrub_required ==> {
                        !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                            && !sl.in_scheduler && !s2.spaces.contains_key(target)
                            && s2.agent_doorbells_clear(target) && s2.agent_snap_acks_clear(target) && s2.agent_tlb_clear(target)
                    }) && !s2.is_partition_on_core(cid, target)
                }
                LifecycleSlotState::Loaded => {
                    !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                        && sl.loaded.unwrap().valid(slc)
                        && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                        && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, target)
                        && s2.spaces.contains_key(target) && s2.spaces[target].has_kernel_root
                        && s2.spaces[target].user_roots == Map::<u16, u64>::empty()
                }
                LifecycleSlotState::Running => {
                    !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(target)
                        && s2.spaces[target].has_kernel_root && sl.ctx.is_valid_runtime()
                }
                LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
                LifecycleSlotState::Stopped => {
                    !s2.is_partition_on_core(cid, target) && sl.bounce_quiesced()
                        && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
                }
                LifecycleSlotState::Scrubbing => {
                    sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, target)
                }
                LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
            }
        }),
    ensures s2.wf_slot_states(),
{
    assert forall|pid: u16| s2.slots.contains_key(pid) implies {
        let sl = #[trigger] s2.slots[pid];
        let slc = s2.map.partitions[pid];
        let cid = slc.core_id;
        match sl.state {
            LifecycleSlotState::ReadyToLoad => {
                (!sl.scrub_required ==> {
                    !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                        && !sl.in_scheduler && !s2.spaces.contains_key(pid)
                        && s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                }) && !s2.is_partition_on_core(cid, pid)
            }
            LifecycleSlotState::Loaded => {
                !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                    && sl.loaded.unwrap().valid(slc)
                    && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                    && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
            }
            LifecycleSlotState::Running => {
                !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_kernel_root && sl.ctx.is_valid_runtime()
            }
            LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
            LifecycleSlotState::Stopped => {
                !s2.is_partition_on_core(cid, pid) && sl.bounce_quiesced()
                    && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
            }
            LifecycleSlotState::Scrubbing => {
                sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
            }
            LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
        }
    } by {
        if pid != target {
            assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
            assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
            assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
            lemma_slot_state_for_other_preserved(s, s2, pid);
        }
    };
}

proof fn lemma_step_stop_preserves_wf(s: HvState, caller_id: u16, caller_core: u16, target: u16)
    requires s.wf(),
    ensures apply_step(s, Step::Stop { caller_id, caller_core, target }).wf(),
{
    let s2 = apply_step(s, Step::Stop { caller_id, caller_core, target });
    if check_p0_caller(caller_id) && s.map.has_agent(target) {
        let old_slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        lemma_tlb_frame(s, s2);
        assert(s2.wf_slots_match_map());
        assert(s2.wf_spaces());
        assert(s2.wf_pt_owner());
        assert forall|c: u16| s2.active_user_on(c) != 0 implies {
            let pid = s2.active_user_on(c);
            s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        } by {
            assert(s.active_user_on(c) != 0);
            let pid = s.active_user_on(c);
            if pid == target {
                assert(s.map.agent_core(target) == c);
                assert(s.is_partition_on_core(core_id, target));
                assert(s2.slots[target].state == LifecycleSlotState::Quiescing);
            }
        };
        assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
            let pid = s2.sched_current_on(c).unwrap();
            s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        } by {
            assert(s.sched_current_on(c).is_some());
            let pid = s.sched_current_on(c).unwrap();
            if pid == target {
                assert(s.map.agent_core(target) == c);
                assert(s.is_partition_on_core(core_id, target));
                assert(s2.slots[target].state == LifecycleSlotState::Quiescing);
            }
        };
        if old_slot.state == LifecycleSlotState::ReadyToLoad && !old_slot.scrub_required {
            assert(s2 == s);
        } else {
            lemma_step_no_space_change_slot_states(s, s2, target);
        }
    }
}

proof fn lemma_step_sched_ops_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::AgentEnterUserAsid { .. }
            | Step::AgentExitUserAsid { .. }
            | Step::ScheduleSwitch { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let s2 = apply_step(s, st);
    match st {
        Step::AgentEnterUserAsid { agent } => {
            if s.map.has_agent(agent) && s2 != s {
                lemma_tlb_frame(s, s2);
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by {
                    if c == s.map.agent_core(agent) {
                        assert(s.slots[agent].state == LifecycleSlotState::Running);
                    } else {
                        assert(s.active_user_on(c) != 0);
                    }
                };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.sched_current_on(c).is_some()); };
                assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                    let sl = #[trigger] s2.slots[pid];
                    let slc = s2.map.partitions[pid];
                    let cid = slc.core_id;
                    match sl.state {
                        LifecycleSlotState::ReadyToLoad => {
                            (!sl.scrub_required ==> {
                                !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                                    && !sl.in_scheduler && !s2.spaces.contains_key(pid)
                                    && s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                            }) && !s2.is_partition_on_core(cid, pid)
                        }
                        LifecycleSlotState::Loaded => {
                            !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                                && sl.loaded.unwrap().valid(slc)
                                && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                                && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                                && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
                        }
                        LifecycleSlotState::Running => {
                            !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(pid)
                                && s2.spaces[pid].has_kernel_root && sl.ctx.is_valid_runtime()
                        }
                        LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
                        LifecycleSlotState::Stopped => {
                            !s2.is_partition_on_core(cid, pid) && sl.bounce_quiesced()
                                && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
                        }
                        LifecycleSlotState::Scrubbing => {
                            sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                        }
                        LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
                    }
                } by {
                    if pid != agent {
                        assert(s2.is_partition_on_core(s2.map.partitions[pid].core_id, pid)
                            == s.is_partition_on_core(s.map.partitions[pid].core_id, pid));
                        assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                        assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                        assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
                    }
                };
            }
        }
        Step::AgentExitUserAsid { agent } => {
            if s.map.has_agent(agent) && s2 != s {
                lemma_tlb_frame(s, s2);
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.sched_current_on(c).is_some()); };
                assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                    let sl = #[trigger] s2.slots[pid];
                    sl.state == LifecycleSlotState::ReadyToLoad && !sl.scrub_required
                        ==> s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                } by {
                    if sl_is_clean_ready(s, pid) {
                        assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                        assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
                    }
                };
                assert(s2.wf_slot_states());
            }
        }
        Step::ScheduleSwitch { core_id, next_pid } => {
            if core_id < s.map.total_cores && s2 != s {
                lemma_tlb_frame(s, s2);
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by {
                    if c == core_id && next_pid.is_some() {
                        assert(s.slots[next_pid.unwrap()].state == LifecycleSlotState::Running);
                    } else {
                        assert(s.sched_current_on(c).is_some());
                    }
                };
                assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                    let sl = #[trigger] s2.slots[pid];
                    let slc = s2.map.partitions[pid];
                    let cid = slc.core_id;
                    match sl.state {
                        LifecycleSlotState::ReadyToLoad => {
                            (!sl.scrub_required ==> {
                                !sl.loaded.is_some() && sl.ctx.is_scrubbed() && sl.backing_clean()
                                    && !sl.in_scheduler && !s2.spaces.contains_key(pid)
                                    && s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                            }) && !s2.is_partition_on_core(cid, pid)
                        }
                        LifecycleSlotState::Loaded => {
                            !sl.scrub_required && sl.reload_count >= 1 && sl.loaded.is_some()
                                && sl.loaded.unwrap().valid(slc)
                                && sl.ctx.is_clean_user_entry(sl.loaded.unwrap().entry_point, sl.loaded.unwrap().initial_rsp)
                                && sl.vcpu_state_clean && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                                && s2.spaces[pid].user_roots == Map::<u16, u64>::empty()
                        }
                        LifecycleSlotState::Running => {
                            !sl.scrub_required && sl.in_scheduler && s2.spaces.contains_key(pid)
                                && s2.spaces[pid].has_kernel_root && sl.ctx.is_valid_runtime()
                        }
                        LifecycleSlotState::Quiescing => sl.halted_flag && (!sl.scrub_required ==> sl.ctx.is_valid_runtime()),
                        LifecycleSlotState::Stopped => {
                            !s2.is_partition_on_core(cid, pid) && sl.bounce_quiesced()
                                && (sl.in_scheduler ==> sl.sched_halted) && (!sl.scrub_required ==> sl.ctx.is_valid_runtime())
                        }
                        LifecycleSlotState::Scrubbing => {
                            sl.scrub_required && sl.loaded.is_none() && !sl.in_scheduler && !s2.is_partition_on_core(cid, pid)
                        }
                        LifecycleSlotState::Faulted => sl.scrub_required && sl.loaded.is_none(),
                    }
                } by {
                    assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                    assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                    assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
                };
            }
        }
        _ => {}
    }
}

proof fn lemma_step_simple_preserves_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::HypercallGate { .. }
            | Step::InjectAgentEvent { .. }
            | Step::AgentRaiseDoorbell { .. }
            | Step::AgentSnapCommitAck { .. }
            | Step::AgentSetEventConfig { .. }
            | Step::AgentEnterUserAsid { .. }
            | Step::AgentExitUserAsid { .. }
            | Step::ScheduleSwitch { .. }
            | Step::MarkFaulted { .. }
            | Step::Stop { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let s2 = apply_step(s, st);
    match st {
        Step::HypercallGate { .. } => {}
        Step::Stop { caller_id, caller_core, target } => {
            lemma_step_stop_preserves_wf(s, caller_id, caller_core, target);
        }
        Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. }
        | Step::ScheduleSwitch { .. } => {
            lemma_step_sched_ops_wf(s, st);
        }
        Step::InjectAgentEvent { target, .. } => {
            if s.map.has_agent(target) {
                lemma_tlb_frame(s, s2);
                assert(s2.wf_slots_match_map());
                assert(s2.wf_spaces());
                assert(s2.wf_pt_owner());
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.sched_current_on(c).is_some()); };
                let _sl = s.slots[target];
                assert(s2.slots[target].state == LifecycleSlotState::ReadyToLoad && !s2.slots[target].scrub_required
                    ==> s2.agent_doorbells_clear(target) && s2.agent_snap_acks_clear(target) && s2.agent_tlb_clear(target)) by {
                    if s.slots[target].state == LifecycleSlotState::ReadyToLoad && !s.slots[target].scrub_required {
                        assert forall|w: u16| s2.doorbell_of(w, target) == 0u32 by { assert(s.doorbell_of(w, target) == 0u32); };
                        assert forall|w: u16| s2.snap_ack_of(w, target) == 0u32 by { assert(s.snap_ack_of(w, target) == 0u32); };
                        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != target by { assert(s.tlb_on(c).contains(tag)); };
                    }
                };
                lemma_step_no_space_change_slot_states(s, s2, target);
            }
        }
        Step::AgentRaiseDoorbell { agent, .. } => {
            if s.map.has_agent(agent) && s2 != s {
                lemma_tlb_frame(s, s2);
                lemma_wf_active_sched_eq(s, s2);
                assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                    let sl = #[trigger] s2.slots[pid];
                    sl.state == LifecycleSlotState::ReadyToLoad && !sl.scrub_required
                        ==> s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                } by {
                    if sl_is_clean_ready(s, pid) {
                        assert(pid != agent);
                        assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                        assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
                    }
                };
                assert(s2.wf_slot_states());
            }
        }
        Step::AgentSnapCommitAck { agent, .. } => {
            if s.map.has_agent(agent) && s2 != s {
                lemma_tlb_frame(s, s2);
                lemma_wf_active_sched_eq(s, s2);
                assert forall|pid: u16| s2.slots.contains_key(pid) implies {
                    let sl = #[trigger] s2.slots[pid];
                    sl.state == LifecycleSlotState::ReadyToLoad && !sl.scrub_required
                        ==> s2.agent_doorbells_clear(pid) && s2.agent_snap_acks_clear(pid) && s2.agent_tlb_clear(pid)
                } by {
                    if sl_is_clean_ready(s, pid) {
                        assert(pid != agent);
                        assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                        assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.partition_id != pid by { assert(s.tlb_on(c).contains(tag)); };
                    }
                };
                assert(s2.wf_slot_states());
            }
        }
        Step::AgentSetEventConfig { agent, .. } => {
            if s.map.has_agent(agent) {
                lemma_tlb_frame(s, s2);
                assert(s2.wf_slots_match_map());
                assert(s2.wf_spaces());
                assert(s2.wf_pt_owner());
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.sched_current_on(c).is_some()); };
                lemma_step_no_space_change_slot_states(s, s2, agent);
            }
        }
        Step::MarkFaulted { target } => {
            if s.map.has_agent(target) {
                lemma_tlb_frame(s, s2);
                assert(s2.wf_slots_match_map());
                assert(s2.wf_spaces());
                assert(s2.wf_pt_owner());
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
                assert forall|c: u16| #![auto] s2.sched_current_on(c).is_some() implies {
                    let pid = s2.sched_current_on(c).unwrap();
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c && s2.slots[pid].in_scheduler
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.sched_current_on(c).is_some()); };
                lemma_step_no_space_change_slot_states(s, s2, target);
            }
        }
        _ => {}
    }
}

spec fn sl_is_clean_ready(s: HvState, pid: u16) -> bool {
    s.slots.contains_key(pid)
        && s.slots[pid].state == LifecycleSlotState::ReadyToLoad
        && !s.slots[pid].scrub_required
}

proof fn lemma_step_start_preserves_wf(s: HvState, caller_id: u16, target: u16)
    requires s.wf(),
    ensures apply_step(s, Step::Start { caller_id, target }).wf(),
{
    lemma_bit_consts();
    let s2 = apply_step(s, Step::Start { caller_id, target });
    if check_p0_caller(caller_id) && s.map.has_agent(target) {
        let slot = s.slots[target];
        if !slot.scrub_required
            && !s.is_partition_on_core(s.map.agent_core(target), target)
            && s.spaces.contains_key(target)
            && s.spaces[target].has_kernel_root
            && (slot.state == LifecycleSlotState::Loaded && slot.loaded.is_some()
                || slot.state == LifecycleSlotState::Stopped)
        {
            assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
                let pid = s.active_user_on(c);
                assert(s.map.agent_core(pid) == c);
            };
            assert forall|c: u16| #![auto] s.sched_current_on(c).is_some() implies s.sched_current_on(c).unwrap() != target by {
                let pid = s.sched_current_on(c).unwrap();
                assert(s.map.agent_core(pid) == c);
            };
            lemma_tlb_frame(s, s2);
            lemma_active_user_frame(s, s2, target);
            lemma_sched_current_frame(s, s2, target);
            assert(s2.wf_slots_match_map());
            assert(s2.wf_spaces());
            assert(s2.wf_pt_owner());
            lemma_load_elf_slot_states_other(
                s,
                s2,
                target,
                slot.state == LifecycleSlotState::Loaded,
                false,
            );
        }
    }
}

/// Theorem 2: `HvState::wf` is inductive across every transition `Step`.
pub proof fn theorem_step_preserves_wf(s: HvState, st: Step)
    requires s.wf(),
    ensures apply_step(s, st).wf(),
{
    match st {
        Step::HypercallGate { .. }
        | Step::InjectAgentEvent { .. }
        | Step::AgentRaiseDoorbell { .. }
        | Step::AgentSnapCommitAck { .. }
        | Step::AgentSetEventConfig { .. }
        | Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. }
        | Step::ScheduleSwitch { .. }
        | Step::MarkFaulted { .. }
        | Step::Stop { .. } => {
            lemma_step_simple_preserves_wf(s, st);
        }
        Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf } => {
            lemma_step_map_leaf_preserves_wf(s, agent, asid, pt_frame, leaf);
        }
        Step::Scrub { caller_id, target, shootdown_ok, scrub_fail } => {
            lemma_step_scrub_preserves_wf(s, caller_id, target, shootdown_ok, scrub_fail);
        }
        Step::LoadElf {
            caller_id, target, root_frame, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        } => {
            lemma_step_load_elf_preserves_wf(
                s, caller_id, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
            );
        }
        Step::Start { caller_id, target } => {
            lemma_step_start_preserves_wf(s, caller_id, target);
        }
    }
}

/// Theorem 2b: Multi-step trace preservation of `HvState::wf`.
pub proof fn theorem_trace_preserves_wf(s: HvState, trace: Seq<Step>)
    requires s.wf(),
    ensures apply_trace(s, trace).wf(),
    decreases trace.len(),
{
    if trace.len() > 0 {
        theorem_step_preserves_wf(s, trace[0]);
        theorem_trace_preserves_wf(apply_step(s, trace[0]), trace.subrange(1, trace.len() as int));
    }
}

/// Theorem 3: `reload_count` is monotonically non-decreasing across every step,
/// and increases strictly (by 1) only on a successful `LoadElf` for that slot.
pub proof fn theorem_step_reload_count_monotone(s: HvState, st: Step, pid: u16)
    requires s.wf(), s.slots.contains_key(pid),
    ensures ({
        let s2 = apply_step(s, st);
        s2.slots.contains_key(pid)
            && s2.slots[pid].reload_count >= s.slots[pid].reload_count
            && (s2.slots[pid].reload_count > s.slots[pid].reload_count ==> match st {
                Step::LoadElf { target, post_mutation_ok, .. } =>
                    target == pid && post_mutation_ok && s2.slots[pid].reload_count == s.slots[pid].reload_count + 1,
                _ => false,
            })
    }),
{
    match st {
        Step::HypercallGate { .. }
        | Step::InjectAgentEvent { .. }
        | Step::AgentRaiseDoorbell { .. }
        | Step::AgentSnapCommitAck { .. }
        | Step::AgentSetEventConfig { .. }
        | Step::AgentMapUserLeaf { .. }
        | Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. }
        | Step::ScheduleSwitch { .. }
        | Step::MarkFaulted { .. }
        | Step::Stop { .. }
        | Step::Scrub { .. }
        | Step::LoadElf { .. }
        | Step::Start { .. } => {}
    }
}

/// Theorem 4: Sibling non-interference for every `PartitionControl` lifecycle
/// operation (`Stop`, `Scrub`, `LoadElf`, `Start`) targeting `target`: every
/// sibling partition `p != target` keeps identical lifecycle state, context,
/// memory cleanliness, address space, leaves, TLB entries, pending events,
/// doorbells, `SnapCommitAck` bits, timer deadline, and scheduler state.
pub proof fn theorem_lifecycle_sibling_non_interference(
    s: HvState,
    st: Step,
    target: u16,
    sibling: u16,
)
    requires
        s.wf(),
        s.slots.contains_key(sibling),
        sibling != target,
        match st {
            Step::Stop { target: t, .. }
            | Step::Scrub { target: t, .. }
            | Step::LoadElf { target: t, .. }
            | Step::Start { target: t, .. } => t == target,
            _ => false,
        },
    ensures ({
        let s2 = apply_step(s, st);
        s2.slots[sibling] == s.slots[sibling]
            && s2.spaces.contains_key(sibling) == s.spaces.contains_key(sibling)
            && (s.spaces.contains_key(sibling) ==> s2.spaces[sibling] == s.spaces[sibling])
            && (forall|w: u16| s2.doorbell_of(w, sibling) == s.doorbell_of(w, sibling))
            && (forall|w: u16| s2.snap_ack_of(w, sibling) == s.snap_ack_of(w, sibling))
            && (forall|c: u16, tag: TlbTag| tag.partition_id == sibling
                ==> #[trigger] s2.tlb_on(c).contains(tag) == s.tlb_on(c).contains(tag))
            && s2.active_user == s.active_user
            && s2.sched_current == s.sched_current
    }),
{
    let s2 = apply_step(s, st);
    assert forall|w: u16| s2.doorbell_of(w, sibling) == s.doorbell_of(w, sibling) by {
        lemma_clear_doorbells_preserves_other(s.doorbells, target, w, sibling);
    };
    assert forall|w: u16| s2.snap_ack_of(w, sibling) == s.snap_ack_of(w, sibling) by {
        lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, sibling);
    };
    assert forall|c: u16, tag: TlbTag|
        tag.partition_id == sibling
        implies #[trigger] s2.tlb_on(c).contains(tag) == s.tlb_on(c).contains(tag)
    by {};
}

/// Theorem 5: `HV19` kernel-ASID on-core guard — even when `active_user[core] == 0`
/// (target is running in its **kernel ASID** as `sched_current == Some(target)`),
/// `Stop` returns `EBUSY` (entering `Quiescing` without modifying `sched_current`),
/// `Scrub` rejects (`EBUSY` for `Running`/`Quiescing`, `EINVAL` for `Faulted`)
/// without modifying state, and `LoadElf`/`Start` return `EBUSY` without
/// modifying state.
pub proof fn theorem_kernel_asid_on_core_blocks_lifecycle(
    s: HvState,
    caller_core: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires
        s.wf(),
        s.map.has_agent(target),
        s.active_user_on(s.map.agent_core(target)) == 0,
        s.sched_current_on(s.map.agent_core(target)) == Some(target),
    ensures ({
        let core_id = s.map.agent_core(target);
        let after_stop = apply_step(s, Step::Stop { caller_id: PARTITION_ZERO_ID, caller_core, target });
        let st = s.slots[target].state;
        s.is_partition_on_core(core_id, target)
            && step_stop_status(s, PARTITION_ZERO_ID, target) == HV_EBUSY
            && after_stop.sched_current_on(core_id) == Some(target)
            && (st == LifecycleSlotState::Running
                ==> after_stop.slots[target].state == LifecycleSlotState::Quiescing
                    && after_stop.slots[target].halted_flag)
            && step_scrub_status(s, PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail)
                == (if st == LifecycleSlotState::Faulted { HV_EINVAL } else { HV_EBUSY })
            && apply_step(s, Step::Scrub {
                caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
            }) == s
            && step_load_elf_status(
                s, PARTITION_ZERO_ID, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok,
            ) == HV_EBUSY
            && apply_step(s, Step::LoadElf {
                caller_id: PARTITION_ZERO_ID, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
            }) == s
            && step_start_status(s, PARTITION_ZERO_ID, target) == HV_EBUSY
            && apply_step(s, Step::Start { caller_id: PARTITION_ZERO_ID, target }) == s
    }),
{
    let core_id = s.map.agent_core(target);
    let st = s.slots[target].state;
    assert(st == LifecycleSlotState::Running
        || st == LifecycleSlotState::Quiescing
        || st == LifecycleSlotState::Faulted);
    assert(s.is_partition_on_core(core_id, target));
}

/// Theorem 6: `Stop -> Start` resume preserves all pending events, doorbells,
/// `SnapCommitAck` bits, `evt_masked`, and `guest_timer_deadline_ns`.
pub proof fn theorem_stop_resume_preserves_wakeups(
    s: HvState,
    caller_core: u16,
    target: u16,
)
    requires
        s.wf(),
        s.map.has_agent(target),
        s.slots[target].state == LifecycleSlotState::Running,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
    ensures ({
        let stopped = apply_step(s, Step::Stop { caller_id: PARTITION_ZERO_ID, caller_core, target });
        let resumed = apply_step(stopped, Step::Start { caller_id: PARTITION_ZERO_ID, target });
        stopped.slots[target].state == LifecycleSlotState::Stopped
            && resumed.slots[target].state == LifecycleSlotState::Running
            && resumed.slots[target].pending_events == s.slots[target].pending_events
            && resumed.slots[target].evt_masked == s.slots[target].evt_masked
            && resumed.slots[target].guest_timer_deadline_ns == s.slots[target].guest_timer_deadline_ns
            && (forall|w: u16| resumed.doorbell_of(w, target) == s.doorbell_of(w, target))
            && (forall|w: u16| resumed.snap_ack_of(w, target) == s.snap_ack_of(w, target))
    }),
{
}

/// Theorem 7: A failed `Scrub` (TLB shootdown failure or backing-memory zeroize
/// failure) leaves the slot in `Scrubbing` with `scrub_required = true`,
/// keeping page-table frames allocated on shootdown failure and refusing both
/// `LoadElf` and `Start`.
pub proof fn theorem_failed_scrub_stays_scrubbing(
    s: HvState,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires
        s.wf(),
        s.map.has_agent(target),
        s.slots[target].state == LifecycleSlotState::Stopped
            || s.slots[target].state == LifecycleSlotState::Scrubbing,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
        !shootdown_ok || scrub_fail.is_some(),
    ensures ({
        let s2 = apply_step(s, Step::Scrub {
            caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
        });
        s2.slots[target].state == LifecycleSlotState::Scrubbing
            && s2.slots[target].scrub_required
            && (!shootdown_ok ==> s2.spaces == s.spaces && s2.pt_owner == s.pt_owner)
            && step_load_elf_status(
                s2, PARTITION_ZERO_ID, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok,
            ) == HV_EBUSY
            && apply_step(s2, Step::LoadElf {
                caller_id: PARTITION_ZERO_ID, target, root_frame, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
            }) == s2
            && step_start_status(s2, PARTITION_ZERO_ID, target) == HV_EBUSY
            && apply_step(s2, Step::Start { caller_id: PARTITION_ZERO_ID, target }) == s2
    }),
{
}

/// Theorem 8: A clean `Scrub` shoots down all TLB entries for `target` before
/// freeing PT frames, zeroes `PartitionContext` (GPRs, segment bases, `XSAVE`),
/// clears target backing memory flags, clears pending events/doorbells/ack bits,
/// and transitions to `ReadyToLoad` with `scrub_required = false`.
pub proof fn theorem_clean_scrub_guarantees_clean_slot(s: HvState, target: u16)
    requires
        s.wf(),
        s.map.has_agent(target),
        s.slots[target].state == LifecycleSlotState::Stopped
            || s.slots[target].state == LifecycleSlotState::Scrubbing
            || s.slots[target].state == LifecycleSlotState::ReadyToLoad
            || s.slots[target].state == LifecycleSlotState::Loaded,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
    ensures ({
        let s2 = apply_step(s, Step::Scrub {
            caller_id: PARTITION_ZERO_ID, target, shootdown_ok: true, scrub_fail: None,
        });
        s2.slots[target].state == LifecycleSlotState::ReadyToLoad
            && s2.slots[target].clean_ready_to_load()
            && !s2.spaces.contains_key(target)
            && s2.agent_tlb_clear(target)
            && s2.agent_doorbells_clear(target)
            && s2.agent_snap_acks_clear(target)
    }),
{
    let s2 = apply_step(s, Step::Scrub {
        caller_id: PARTITION_ZERO_ID, target, shootdown_ok: true, scrub_fail: None,
    });
    assert forall|w: u16| s2.doorbell_of(w, target) == 0 by {
        lemma_clear_doorbells_target_zero(s.doorbells, target, w);
    };
    assert forall|w: u16| s2.snap_ack_of(w, target) == 0 by {
        lemma_clear_snap_acks_target_zero(s.snap_acks, target, w);
    };
    let target_core = s.map.agent_core(target);
    assert forall|c: u16, tag: TlbTag|
        #[trigger] s2.tlb_on(c).contains(tag)
        implies tag.partition_id != target
    by {
        if c == target_core {
            lemma_flush_tlb_clears_target_on_core(s.tlb, target_core, target, tag);
        } else {
            assert(s.tlb_on(c).contains(tag));
        }
    };
}

// ---------------------------------------------------------------------------
// 10. Concrete non-vacuity witnesses (positive & negative)
// ---------------------------------------------------------------------------

spec fn sample_map() -> StaticPartitionMap {
    let hv_reserved = HpaRange { base: 0x0100_0000, len: LARGE_PAGE_SIZE };
    let swiotlb     = HpaRange { base: 0x0120_0000, len: LARGE_PAGE_SIZE };
    let pt_pool     = HpaRange { base: 0x0140_0000, len: (16 * LARGE_PAGE_SIZE) as u64 };
    let p0 = PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange { base: 0x0340_0000, len: (4 * LARGE_PAGE_SIZE) as u64 },
        dma_offset: 0,
        kernel_typed_len: 0,
        core_id: 0,
        p0_worker_id: 0,
    };
    let a1 = PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x03C0_0000, len: (17 * LARGE_PAGE_SIZE) as u64 },
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 1,
        p0_worker_id: 0,
    };
    let a2 = PartitionSlice {
        partition_id: 2,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x05E0_0000, len: (17 * LARGE_PAGE_SIZE) as u64 },
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 1,
        p0_worker_id: 0,
    };
    StaticPartitionMap {
        hv_reserved,
        swiotlb,
        pt_pool,
        total_cores: 2,
        p0_worker_count: 1,
        partitions: Map::empty().insert(0u16, p0).insert(1u16, a1).insert(2u16, a2),
    }
}

spec fn sample_running_slot(reload_count: nat, pending: u32, deadline: u64) -> SlotEntry {
    SlotEntry {
        state: LifecycleSlotState::Running,
        scrub_required: false,
        loaded: Some(LoadedMeta { entry_point: 0x0010_0000, initial_rsp: 0x0040_4000 }),
        reload_count,
        ctx: PartitionContextModel::user_entry(0x0010_0000, 0x0040_4000),
        ram_clean: false,
        dma_clean: false,
        vcpu_state_clean: false,
        pending_events: pending,
        evt_masked: false,
        poll_active: false,
        guest_timer_deadline_ns: deadline,
        halted_flag: false,
        in_scheduler: true,
        sched_halted: false,
        bounce_in_flight: 0,
        bounce_quarantined: 0,
    }
}

spec fn sample_state() -> HvState {
    let map = sample_map();
    let root1: u64 = 0x0140_0000;
    let uroot1: u64 = 0x0140_1000;
    let root2: u64 = 0x0140_2000;
    let leaf1 = LeafEntry {
        vaddr: 0x0020_0000,
        hpa: HpaRange { base: 0x03C0_0000, len: PAGE_SIZE },
        writable: true,
        executable: false,
        user: true,
    };
    let leaf2 = LeafEntry {
        vaddr: 0x0020_0000,
        hpa: HpaRange { base: 0x05E0_0000, len: PAGE_SIZE },
        writable: true,
        executable: false,
        user: true,
    };
    let sp1 = AgentSpaceModel {
        has_kernel_root: true,
        kernel_root_frame: root1,
        user_roots: Map::empty().insert(1u16, uroot1),
        leaves: Map::empty().insert(1u16, Set::empty().insert(leaf1)),
        entry_area_supervisor_only: true,
    };
    let sp2 = AgentSpaceModel {
        has_kernel_root: true,
        kernel_root_frame: root2,
        user_roots: Map::empty(),
        leaves: Map::empty().insert(0u16, Set::empty().insert(leaf2)),
        entry_area_supervisor_only: true,
    };
    let tag1 = TlbTag {
        partition_id: 1,
        pcid: 1,
        pt_frame: uroot1,
        hpa: leaf1.hpa,
    };
    let tag2 = TlbTag {
        partition_id: 2,
        pcid: 0,
        pt_frame: root2,
        hpa: leaf2.hpa,
    };
    HvState {
        map,
        slots: Map::empty()
            .insert(1u16, sample_running_slot(1, EV_VIRTIO_BLK | EV_TIMER, 50_000_000))
            .insert(2u16, sample_running_slot(1, EV_VIRTIO_NET, 90_000_000)),
        spaces: Map::empty().insert(1u16, sp1).insert(2u16, sp2),
        doorbells: Map::empty().insert((0u16, 1u16), 0x3u32).insert((0u16, 2u16), 0xCu32),
        snap_acks: Map::empty().insert((0u16, 1u16), 0x1u32).insert((0u16, 2u16), 0x2u32),
        active_user: Map::empty().insert(1u16, 2u16),
        local_interrupt: Set::empty(),
        sched_current: Map::empty().insert(1u16, Some(2u16)),
        tlb: Map::empty().insert(1u16, Set::empty().insert(tag1).insert(tag2)),
        pt_owner: Map::empty()
            .insert(root1, (1u16, KERNEL_ASID))
            .insert(uroot1, (1u16, 1u16))
            .insert(root2, (2u16, KERNEL_ASID)),
    }
}

proof fn lemma_sample_state_wf()
    ensures sample_state().wf(),
{
    lemma_bit_consts();
    let s = sample_state();
    assert(s.map.infra_valid());
    assert(s.map.has_p0());
    assert forall|pid: u16| s.map.partitions.contains_key(pid) implies {
        let sl = #[trigger] s.map.partitions[pid];
        sl.partition_id == pid
            && sl.valid(s.map.total_cores, s.map.p0_worker_count)
            && sl.hpa.disjoint(s.map.hv_reserved)
            && sl.hpa.disjoint(s.map.swiotlb)
            && sl.hpa.disjoint(s.map.pt_pool)
    } by {
        assert(pid == 0u16 || pid == 1u16 || pid == 2u16);
    };
    assert forall|p1: u16, p2: u16|
        s.map.partitions.contains_key(p1)
            && s.map.partitions.contains_key(p2)
            && p1 != p2
        implies (#[trigger] s.map.partitions[p1]).hpa.disjoint(
            (#[trigger] s.map.partitions[p2]).hpa
        )
    by {
        assert(p1 == 0u16 || p1 == 1u16 || p1 == 2u16);
        assert(p2 == 0u16 || p2 == 1u16 || p2 == 2u16);
    };
    assert(s.map.valid());
    let leaf1 = LeafEntry {
        vaddr: 0x0020_0000,
        hpa: HpaRange { base: 0x03C0_0000, len: PAGE_SIZE },
        writable: true,
        executable: false,
        user: true,
    };
    let leaf2 = LeafEntry {
        vaddr: 0x0020_0000,
        hpa: HpaRange { base: 0x05E0_0000, len: PAGE_SIZE },
        writable: true,
        executable: false,
        user: true,
    };
    assert(s.spaces[1u16].wf(s.map.partitions[1u16].hpa, s.map.pt_pool)) by {
        assert forall|asid: u16, leaf: LeafEntry|
            s.spaces[1u16].leaves.contains_key(asid)
                && #[trigger] s.spaces[1u16].leaves[asid].contains(leaf)
            implies s.spaces[1u16].has_asid(asid) && leaf.confined_to(s.map.partitions[1u16].hpa)
        by {
            assert(asid == 1u16);
            assert(leaf == leaf1);
        };
    };
    assert(s.spaces[2u16].wf(s.map.partitions[2u16].hpa, s.map.pt_pool)) by {
        assert forall|asid: u16, leaf: LeafEntry|
            s.spaces[2u16].leaves.contains_key(asid)
                && #[trigger] s.spaces[2u16].leaves[asid].contains(leaf)
            implies s.spaces[2u16].has_asid(asid) && leaf.confined_to(s.map.partitions[2u16].hpa)
        by {
            assert(asid == 0u16);
            assert(leaf == leaf2);
        };
    };
    assert((DEFAULT_MXCSR & !DEFAULT_MXCSR_MASK) == 0u32) by (bit_vector);
    assert(s.slots[1u16].ctx.is_valid_runtime());
    assert(s.slots[2u16].ctx.is_valid_runtime());
}

/// Witness 1: Agent 1 rejected uniformly on all P0 calls `0x0100..=0x0106`.
pub proof fn lemma_witness_agent_rejected_p0_gate()
{
    lemma_sample_state_wf();
    let s = sample_state();
    theorem_p0_gate_isolation(s, 1, P0_CALL_GET_ATTESTATION_REPORT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_INJECT_AGENT_EVENT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_BOUNCE_IO_SUBMIT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_BOUNCE_IO_POLL, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_POLL_SNAP_COMMIT_ACKS, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_PARTITION_CONTROL, false);
    theorem_test_console_non_probeable(s, 1);
    theorem_p0_rejected_on_agent_only_calls(s, 0, true);
    theorem_p0_rejected_on_agent_only_calls(s, 4, false);
    theorem_p0_rejected_on_agent_only_calls(s, 7, true);
}

/// Witness 2: Agent 1 executing in kernel ASID (`active_user == 0`,
/// `sched_current == Some(1)`) rejects `Stop` (moving to `Quiescing` without
/// touching `sched_current`), `Scrub`, `LoadElf`, and `Start`.
pub proof fn lemma_witness_stop_scrub_rejected_kernel_asid()
{
    lemma_sample_state_wf();
    let base = sample_state();
    let s = HvState {
        active_user: Map::empty().insert(1u16, 0u16),
        sched_current: Map::empty().insert(1u16, Some(1u16)),
        ..base
    };
    assert(s.wf());
    theorem_kernel_asid_on_core_blocks_lifecycle(
        s, 0, 1, true, None, 0x0140_3000, 0x0010_0000, 0x0040_4000, true, true, true, true,
    );
}

spec fn witness_s1() -> HvState {
    apply_step(sample_state(), Step::Stop { caller_id: 0, caller_core: 0, target: 1 })
}

spec fn witness_s2() -> HvState {
    apply_step(witness_s1(), Step::Scrub { caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: None })
}

proof fn lemma_witness_s1_facts()
    ensures
        witness_s1().wf(),
        witness_s1().slots[1u16].state == LifecycleSlotState::Stopped,
        witness_s1().slots[1u16].reload_count == 1,
        witness_s1().slots[1u16].bounce_quiesced(),
        !witness_s1().is_partition_on_core(witness_s1().map.agent_core(1u16), 1u16),
        witness_s1().slots[2u16] == sample_state().slots[2u16],
        witness_s1().active_user_on(1u16) == 2u16,
        witness_s1().sched_current_on(1u16) == Some(2u16),
        witness_s1().doorbell_of(0u16, 2u16) == 0xCu32,
        witness_s1().snap_ack_of(0u16, 2u16) == 0x2u32,
{
    lemma_bit_consts();
    lemma_sample_state_wf();
    let s0 = sample_state();
    let st_stop = Step::Stop { caller_id: 0, caller_core: 0, target: 1 };
    lemma_step_stop_preserves_wf(s0, 0, 0, 1);
    theorem_lifecycle_sibling_non_interference(s0, st_stop, 1, 2);
}

proof fn lemma_witness_s2_facts()
    ensures
        witness_s2().wf(),
        witness_s2().slots[1u16].state == LifecycleSlotState::ReadyToLoad,
        !witness_s2().slots[1u16].scrub_required,
        witness_s2().slots[1u16].reload_count == 1,
        witness_s2().slots[1u16].ctx.is_scrubbed(),
        witness_s2().slots[1u16].bounce_quiesced(),
        !witness_s2().spaces.contains_key(1u16),
        !witness_s2().pt_owner.contains_key(0x0140_4000u64),
        !witness_s2().pt_owner.contains_key(0x0140_6000u64),
        witness_s2().agent_tlb_clear(1u16),
        witness_s2().slots[2u16] == sample_state().slots[2u16],
        witness_s2().active_user_on(1u16) == 2u16,
        witness_s2().sched_current_on(1u16) == Some(2u16),
        witness_s2().doorbell_of(0u16, 2u16) == 0xCu32,
        witness_s2().snap_ack_of(0u16, 2u16) == 0x2u32,
{
    lemma_witness_s1_facts();
    let s1 = witness_s1();
    let st_scrub = Step::Scrub { caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: None };
    lemma_step_scrub_preserves_wf(s1, 0, 1, true, None);
    theorem_lifecycle_sibling_non_interference(s1, st_scrub, 1, 2);
    theorem_clean_scrub_guarantees_clean_slot(s1, 1);
}

/// Witness 3: Full `Running -> Stopped -> Scrubbing/ReadyToLoad -> Loaded -> Running`
/// lifecycle on Agent 1 while sibling Agent 2 runs in user ASID on the SAME core!
/// Verifies HPA disjointness, clean context scrubbing, TLB shootdown,
/// `reload_count` 1 -> 2, and complete sibling non-interference.
pub proof fn lemma_witness_full_lifecycle_with_sibling_running()
{
    lemma_bit_consts();
    lemma_witness_s2_facts();
    let s2 = witness_s2();
    let st_load = Step::LoadElf {
        caller_id: 0,
        target: 1,
        root_frame: 0x0140_4000,
        entry_point: 0x0012_0000,
        initial_rsp: 0x0040_8000,
        pre_checks_ok: true,
        post_mutation_ok: true,
        rollback_tlb_ok: true,
        rollback_scrub_ok: true,
    };
    let st_start = Step::Start { caller_id: 0, target: 1 };

    let s3 = apply_step(s2, st_load);
    lemma_step_load_elf_preserves_wf(s2, 0, 1, 0x0140_4000, 0x0012_0000, 0x0040_8000, true, true, true, true);
    theorem_lifecycle_sibling_non_interference(s2, st_load, 1, 2);
    assert(s3.slots[1u16].state == LifecycleSlotState::Loaded);
    assert(s3.slots[1u16].reload_count == 2);
    assert(s3.slots[1u16].ctx.is_clean_user_entry(0x0012_0000, 0x0040_8000));

    let s4 = apply_step(s3, st_start);
    lemma_step_start_preserves_wf(s3, 0, 1);
    theorem_lifecycle_sibling_non_interference(s3, st_start, 1, 2);
    assert(s4.slots[1u16].state == LifecycleSlotState::Running);
    assert(s4.slots[1u16].reload_count == 2);
    assert(s4.slots[1u16].pending_events == 0);
    // Sibling Agent 2 kept running with all its state intact!
    assert(s4.active_user_on(1u16) == 2u16);
    assert(s4.sched_current_on(1u16) == Some(2u16));
    assert(s4.slots[2u16] == sample_state().slots[2u16]);
    assert(s4.doorbell_of(0u16, 2u16) == 0xCu32);
    assert(s4.snap_ack_of(0u16, 2u16) == 0x2u32);
}

/// Witness 4: Failed scrub (shootdown failure keeps PT frames allocated; RAM zero
/// failure stays `Scrubbing`) blocks `LoadElf` and `Start` until a clean scrub succeeds.
pub proof fn lemma_witness_failed_scrub_blocks_until_retry()
{
    lemma_bit_consts();
    lemma_witness_s1_facts();
    let s1 = witness_s1();

    theorem_failed_scrub_stays_scrubbing(
        s1, 1, false, None, 0x0140_5000, 0x0010_0000, 0x0040_4000, true, true, true, true,
    );
    let s2 = apply_step(s1, Step::Scrub {
        caller_id: 0, target: 1, shootdown_ok: false, scrub_fail: None,
    });
    lemma_step_scrub_preserves_wf(s1, 0, 1, false, None);
    assert(s2.spaces == s1.spaces);
    assert(s2.pt_owner == s1.pt_owner);

    theorem_failed_scrub_stays_scrubbing(
        s2, 1, true, Some(ScrubPhase::Ram), 0x0140_5000, 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
    let s3 = apply_step(s2, Step::Scrub {
        caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: Some(ScrubPhase::Ram),
    });
    lemma_step_scrub_preserves_wf(s2, 0, 1, true, Some(ScrubPhase::Ram));
    assert(s3.slots[1u16].state == LifecycleSlotState::Scrubbing);
    assert(s3.slots[1u16].scrub_required);

    theorem_clean_scrub_guarantees_clean_slot(s3, 1);
    let s4 = apply_step(s3, Step::Scrub {
        caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: None,
    });
    assert(s4.slots[1u16].state == LifecycleSlotState::ReadyToLoad);
    assert(!s4.slots[1u16].scrub_required);
}

/// Witness 5: `Stop -> Start` resume preserves wakeups, doorbells,
/// `SnapCommitAck` bits, and guest timer deadline.
pub proof fn lemma_witness_stop_start_preserves_wakeups()
{
    lemma_sample_state_wf();
    let s0 = sample_state();
    theorem_stop_resume_preserves_wakeups(s0, 0, 1);
}

/// Witness 6: Post-mutation `LoadElf` failure rolls back cleanly to
/// `ReadyToLoad` (when rollback TLB + scrub succeed) or fails closed to
/// `Scrubbing` (when rollback fails), preserving `wf` and `reload_count`.
pub proof fn lemma_witness_load_elf_rollback()
{
    lemma_bit_consts();
    lemma_witness_s2_facts();
    let s2 = witness_s2();

    let st_fail_clean = Step::LoadElf {
        caller_id: 0, target: 1,
        root_frame: 0x0140_6000,
        entry_point: 0x0010_0000,
        initial_rsp: 0x0040_4000,
        pre_checks_ok: true,
        post_mutation_ok: false,
        rollback_tlb_ok: true,
        rollback_scrub_ok: true,
    };
    let s3 = apply_step(s2, st_fail_clean);
    lemma_step_load_elf_preserves_wf(s2, 0, 1, 0x0140_6000, 0x0010_0000, 0x0040_4000, true, false, true, true);
    theorem_step_reload_count_monotone(s2, st_fail_clean, 1);
    assert(s3.slots[1u16].state == LifecycleSlotState::ReadyToLoad);
    assert(!s3.slots[1u16].scrub_required);
    assert(s3.slots[1u16].ctx.is_scrubbed());
    assert(!s3.spaces.contains_key(1u16));
    assert(s3.slots[1u16].reload_count == 1);

    let st_fail_dirty = Step::LoadElf {
        caller_id: 0, target: 1,
        root_frame: 0x0140_6000,
        entry_point: 0x0010_0000,
        initial_rsp: 0x0040_4000,
        pre_checks_ok: true,
        post_mutation_ok: false,
        rollback_tlb_ok: false,
        rollback_scrub_ok: true,
    };
    let s4 = apply_step(s2, st_fail_dirty);
    lemma_step_load_elf_preserves_wf(s2, 0, 1, 0x0140_6000, 0x0010_0000, 0x0040_4000, true, false, false, true);
    assert(s4.slots[1u16].state == LifecycleSlotState::Scrubbing);
    assert(s4.slots[1u16].scrub_required);
    assert(s4.slots[1u16].reload_count == 1);
}

pub fn main() {}

} // verus!
