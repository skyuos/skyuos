//! HV46: Standalone Verus model-level proof of Partition 0 hypercall gate
//! isolation and static partition slot scrub/reload/restart lifecycle.
//!
//! Mirrored production commit: `a415925` (`HV19` + `HV18` + `HV17` + `HV15` +
//! `HV11` + `HV09` + `HV04` + `HV02`), rebased cleanly onto `8ff109e`.
//!
//! ## Modelled production files & functions
//! - `crates/hv-abi/src/hypercall.rs`: `HvStatus` discriminants, `MAX_HPA_END`,
//!   `PAGE_SIZE`, `LARGE_PAGE_SIZE`, `USER_VA_LIMIT`
//! - `crates/hv-abi/src/p0.rs`: `P0_CALL_BASE`, `P0CallNumber` discriminants,
//!   `EV_ALL_VALID`, `SNAP_CTRL_G2P_SLOTS`
//! - `crates/cvm-hv/src/p0_gate.rs`:
//!   - `check_caller_permission` / `check_p0_caller`
//!   - `dispatch_p0_call` / `dispatch_unified_hypercall`
//!   - `ActiveUserTracker::{try_enter_user_asid, exit_user_asid, mark_halted, clear_halted}`
//!   - `HaltedTrackingCpu::sti_hlt_cli` (`ClearHaltedGuard` clears `halted_flag`)
//!   - `WorkerDoorbellTable` / `SnapAckQueueTable`
//! - `crates/cvm-hv/src/partition_map.rs`: `StaticPartitionMap`, `PartitionSlice`,
//!   `AGENT_FIXED_KERNEL_MEM`, `STATIC_DMA_ARENA_SIZE`
//! - `crates/cvm-hv/src/context_switch.rs`: `PartitionContext`, `XsaveConfig`,
//!   `RFLAGS_ALWAYS_1`, `RFLAGS_SYSRET_FORBIDDEN_MASK`, `INITIAL_CPL3_RFLAGS`,
//!   `DEFAULT_FCW`, `DEFAULT_MXCSR`, `DEFAULT_MXCSR_MASK`, `XCR0_SUPPORTED_MASK`
//! - `crates/cvm-hv/src/elf_loader.rs`: `prot_for_kernel_page` (`R--`/`R-X`/`RW-` W^X)
//! - `crates/cvm-hv/src/scheduler.rs`: `CoreScheduler::{register, unregister,
//!   mark_runnable, mark_halted, on_lapic_timer_tick}`
//! - `crates/cvm-hv/src/partition_lifecycle.rs`:
//!   - `PartitionLifecycleTable::{handle_stop, handle_scrub, handle_load_elf,
//!     handle_start, handle_query_state, handle_partition_control,
//!     rollback_failed_load}`
//!   - `destroy_partition_address_spaces` (`invpcid_single_context_on_core` per active PCID)
//!
//! ## Scope limits & unmodelled production details
//! - **Caller identity input:** `caller_id` is a free `Step` parameter; binding
//!   `caller_id` to the hardware-executing partition on `caller_core` is enforced
//!   by `cvm-hv` entry/return (`HV43`).
//! - **Sole-runnable-partition Stop liveness:** Because `CoreScheduler` has no
//!   lifecycle awareness and `on_lapic_timer_tick` skips self-switching when the
//!   ready FIFO is empty (`scheduler.rs:791-801`), a **sole runnable partition**
//!   cannot be rotated off-core by `ScheduleRotate` alone. `Stop` moves it to
//!   `Quiescing` and returns `HV_EBUSY` until either another runnable sibling is
//!   scheduled or an out-of-band halt occurs (noted for `HV19`/`IT03`).
//! - **PCID-tagged hardware TLB:** Production PCIDs are partition-local
//!   (`pcid = asid`) and shootdown executes `invpcid_single_context_on_core(core, asid)`.
//!   A flush of `pcid` on `core` therefore flushes a **safe superset** including
//!   same-core siblings that share that PCID (causing at most a harmless TLB miss
//!   for the sibling, never leaving stale entries for the destroyed partition or
//!   touching any sibling's architectural memory, space, context, or wakeup state).
//! - **Unmodelled runtime checks / wiring:**
//!   - `validate_scheduler_core`, `ctx.validate`, and `scheduler.register` error
//!     paths in `Start`, plus forwarding the invalidator's exact status code on
//!     TLB shootdown failure (modelled uniformly as `HV_EIO`).
//!   - `reload_count` is `nat` in this model and `saturating_add(1)` on `u64` in
//!     production (`partition_lifecycle.rs`).
//!   - `bin/cvm-hv.rs` bare-metal wiring, volatile zeroing over HPA slices,
//!     ELF byte decoding (`pre_checks_ok` / `post_mutation_ok`), and remote-core
//!     shootdown IPIs are deferred to `IT03`.
//!   - Page-table radix walks and empty-table reclamation are covered separately
//!     by `HV41`/`HV42` (`hv_pte_confinement.rs`, `hv_mmu_bounds.rs`).
//! - **Zero trust escapes:** All proofs verify under default Verus rlimit with
//!   zero `assume`, `admit`, `external_body`, `axiom`, or `#[verifier::rlimit]`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Constants (drift-checked by scripts/run-verus.sh against hv-abi / cvm-hv)
// ---------------------------------------------------------------------------

pub const MAX_HPA_END: u64 = 1u64 << 52;
pub const PAGE_SIZE: u64 = 4096;
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

pub const KERNEL_ASID: u16 = 0;
pub const MAX_USER_ASIDS: u16 = 63;

pub const MAX_AGENTS: usize = 64;
pub const MAX_P0_WORKERS: usize = 8;
pub const MAX_CORES: usize = 64;
pub const AGENT_FIXED_KERNEL_MEM: u64 = 16 * 1024 * 1024;
pub const STATIC_DMA_ARENA_SIZE: u64 = 16 * 1024 * 1024;

pub const PARTITION_ZERO_ID: u16 = 0;
pub const P0_CALL_BASE: u64 = 0x0100;

pub const EV_ALL_VALID: u32 = 0x1F;
pub const SNAP_CTRL_G2P_SLOTS: usize = 32;

pub const RFLAGS_ALWAYS_1: u64 = 1u64 << 1;
pub const RFLAGS_SYSRET_FORBIDDEN_MASK: u64 = 0x5_7100;
pub const INITIAL_CPL3_RFLAGS: u64 = 0x0202;

pub const DEFAULT_FCW: u16 = 0x037F;
pub const DEFAULT_MXCSR: u32 = 0x1F80;
pub const DEFAULT_MXCSR_MASK: u32 = 0xFFFF;
pub const XCR0_SUPPORTED_MASK: u64 = 0xE7;

// HvStatus discriminants (drift-checked against crates/hv-abi/src/hypercall.rs).
pub spec const HV_OK: u64 = 0;
pub spec const HV_EPERM: u64 = 1;
pub spec const HV_EIO: u64 = 5;
pub spec const HV_ENOMEM: u64 = 12;
pub spec const HV_EFAULT: u64 = 14;
pub spec const HV_EBUSY: u64 = 16;
pub spec const HV_EINVAL: u64 = 22;
pub spec const HV_ENOSYS: u64 = 38;

// P0CallNumber discriminants (drift-checked against crates/hv-abi/src/p0.rs).
pub spec const P0_CALL_GET_ATTESTATION_REPORT: u64 = 0x0100;
pub spec const P0_CALL_INJECT_AGENT_EVENT: u64 = 0x0101;
pub spec const P0_CALL_BOUNCE_IO_SUBMIT: u64 = 0x0102;
pub spec const P0_CALL_BOUNCE_IO_POLL: u64 = 0x0103;
pub spec const P0_CALL_POLL_SNAP_COMMIT_ACKS: u64 = 0x0104;
pub spec const P0_CALL_PARTITION_CONTROL: u64 = 0x0105;
pub spec const P0_CALL_CONSOLE_WRITE: u64 = 0x0106;

// ---------------------------------------------------------------------------
// 2. HPA ranges, static partition map, and W^X leaf / kernel-prot model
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
        self.len > 0
            && self.end_int() <= (MAX_HPA_END as int)
            && (self.base as int) % (PAGE_SIZE as int) == 0
            && (self.len as int) % (PAGE_SIZE as int) == 0
    }

    pub open spec fn disjoint(self, other: HpaRange) -> bool {
        self.end_int() <= (other.base as int) || other.end_int() <= (self.base as int)
    }

    pub open spec fn contains(self, inner: HpaRange) -> bool {
        (self.base as int) <= (inner.base as int)
            && inner.end_int() <= self.end_int()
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
            && (self.hpa.base as int) % (LARGE_PAGE_SIZE as int) == 0
            && (self.core_id as int) < (total_cores as int)
            && match self.kind {
                PartitionKind::Partition0 => self.partition_id == PARTITION_ZERO_ID,
                PartitionKind::Agent => {
                    self.partition_id > PARTITION_ZERO_ID
                        && (self.partition_id as usize) <= MAX_AGENTS
                        && (self.p0_worker_id as int) < (p0_worker_count as int)
                        && self.dma_offset == AGENT_FIXED_KERNEL_MEM
                        && self.kernel_typed_len == AGENT_FIXED_KERNEL_MEM
                        && (self.hpa.len as int)
                            >= (AGENT_FIXED_KERNEL_MEM as int) + (PAGE_SIZE as int)
                }
            }
    }
}

pub struct StaticPartitionMap {
    pub total_cores: u16,
    pub p0_worker_count: u16,
    pub hv_reserved: HpaRange,
    pub swiotlb: HpaRange,
    pub pt_pool: HpaRange,
    pub partitions: Map<u16, PartitionSlice>,
}

impl StaticPartitionMap {
    pub open spec fn infra_valid(self) -> bool {
        self.total_cores >= 1
            && (self.total_cores as usize) <= MAX_CORES
            && self.p0_worker_count >= 1
            && (self.p0_worker_count as usize) <= MAX_P0_WORKERS
            && self.hv_reserved.valid()
            && self.swiotlb.valid()
            && self.pt_pool.valid()
            && self.hv_reserved.disjoint(self.swiotlb)
            && self.hv_reserved.disjoint(self.pt_pool)
            && self.swiotlb.disjoint(self.pt_pool)
    }

    pub open spec fn has_p0(self) -> bool {
        self.partitions.contains_key(PARTITION_ZERO_ID)
            && self.partitions[PARTITION_ZERO_ID].kind == PartitionKind::Partition0
    }

    pub open spec fn has_agent(self, pid: u16) -> bool {
        pid > PARTITION_ZERO_ID
            && (pid as usize) <= MAX_AGENTS
            && self.partitions.contains_key(pid)
            && self.partitions[pid].kind == PartitionKind::Agent
    }

    pub open spec fn agent_core(self, pid: u16) -> u16
        recommends self.has_agent(pid),
    {
        self.partitions[pid].core_id
    }

    pub open spec fn valid(self) -> bool {
        self.infra_valid()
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

/// Model of `elf_loader::prot_for_kernel_page` W^X permission classes.
#[derive(PartialEq, Eq)]
pub enum KernelProt {
    ReadOnly,  // R-- (BootInfo / RODATA)
    ReadExec,  // R-X (code)
    ReadWrite, // RW- (data / stack / VcpuSharedState / DMA)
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
    pub open spec fn wx_valid(self) -> bool {
        !(self.writable && self.executable)
    }

    pub open spec fn confined_to(self, slice_hpa: HpaRange) -> bool {
        self.hpa.valid()
            && slice_hpa.contains(self.hpa)
            && self.wx_valid()
    }

    pub open spec fn is_kernel_leaf_for(self, slice_hpa: HpaRange, prot: KernelProt) -> bool {
        !self.user
            && self.confined_to(slice_hpa)
            && (self.vaddr as int) % (PAGE_SIZE as int) == 0
            && match prot {
                KernelProt::ReadOnly => !self.writable && !self.executable,
                KernelProt::ReadExec => !self.writable && self.executable,
                KernelProt::ReadWrite => self.writable && !self.executable,
            }
    }
    pub open spec fn covers_va(self, va: u64) -> bool {
        (self.vaddr as int) <= (va as int)
            && (va as int) < (self.vaddr as int) + (self.hpa.len as int)
    }
}

pub open spec fn kernel_leaves_valid(
    leaves: Set<LeafEntry>,
    slice_hpa: HpaRange,
    entry_point: u64,
) -> bool {
    (forall|l: LeafEntry| #[trigger] leaves.contains(l) ==> {
        exists|prot: KernelProt| l.is_kernel_leaf_for(slice_hpa, prot)
    })
    && (exists|l: LeafEntry|
        #[trigger] leaves.contains(l)
            && l.is_kernel_leaf_for(slice_hpa, KernelProt::ReadExec)
            && l.covers_va(entry_point))
}

pub open spec fn make_kernel_leaf(vaddr: u64, hpa: HpaRange, prot: KernelProt) -> LeafEntry {
    LeafEntry {
        vaddr,
        hpa,
        writable: prot == KernelProt::ReadWrite,
        executable: prot == KernelProt::ReadExec,
        user: false,
    }
}

// ---------------------------------------------------------------------------
// 3. PartitionContext, CoreScheduler, LifecycleSlotState, AddressSpace, TLB
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
pub struct XsaveModel {
    pub xstate_bv: u64,
    pub fcw: u16,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
    pub payload_zero: bool,
}

impl XsaveModel {
    pub open spec fn init_reset() -> XsaveModel {
        XsaveModel {
            xstate_bv: 0,
            fcw: DEFAULT_FCW,
            mxcsr: DEFAULT_MXCSR,
            mxcsr_mask: DEFAULT_MXCSR_MASK,
            payload_zero: true,
        }
    }

    pub open spec fn is_init_reset(self) -> bool {
        self.xstate_bv == 0
            && self.fcw == DEFAULT_FCW
            && self.mxcsr == DEFAULT_MXCSR
            && self.mxcsr_mask == DEFAULT_MXCSR_MASK
            && self.payload_zero
    }

    pub open spec fn is_valid(self) -> bool {
        (self.xstate_bv & !XCR0_SUPPORTED_MASK) == 0
            && (self.mxcsr & !self.mxcsr_mask) == 0
    }
}

#[derive(PartialEq, Eq)]
pub struct PartitionContextModel {
    pub gprs_zero: bool,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
    pub xsave: XsaveModel,
}

impl PartitionContextModel {
    pub open spec fn scrubbed() -> PartitionContextModel {
        PartitionContextModel {
            gprs_zero: true,
            rip: 0,
            rsp: 0,
            rflags: 0,
            fs_base: 0,
            gs_base: 0,
            kernel_gs_base: 0,
            xsave: XsaveModel::init_reset(),
        }
    }

    pub open spec fn user_entry(entry_point: u64, initial_rsp: u64) -> PartitionContextModel {
        PartitionContextModel {
            gprs_zero: true,
            rip: entry_point,
            rsp: initial_rsp,
            rflags: INITIAL_CPL3_RFLAGS,
            fs_base: 0,
            gs_base: 0,
            kernel_gs_base: 0,
            xsave: XsaveModel::init_reset(),
        }
    }

    pub open spec fn is_scrubbed(self) -> bool {
        self.gprs_zero
            && self.rip == 0
            && self.rsp == 0
            && self.rflags == 0
            && self.fs_base == 0
            && self.gs_base == 0
            && self.kernel_gs_base == 0
            && self.xsave.is_init_reset()
    }

    pub open spec fn is_clean_user_entry(self, entry_point: u64, initial_rsp: u64) -> bool {
        self.gprs_zero
            && self.rip == entry_point
            && self.rsp == initial_rsp
            && self.rflags == INITIAL_CPL3_RFLAGS
            && self.fs_base == 0
            && self.gs_base == 0
            && self.kernel_gs_base == 0
            && self.xsave.is_init_reset()
    }

    pub open spec fn is_valid_runtime(self) -> bool {
        (self.rip as int) < (USER_VA_LIMIT as int)
            && (self.rsp as int) < (USER_VA_LIMIT as int)
            && (self.rflags & RFLAGS_SYSRET_FORBIDDEN_MASK) == 0
            && (self.rflags & RFLAGS_ALWAYS_1) != 0
            && (self.fs_base as int) < (USER_VA_LIMIT as int)
            && (self.gs_base as int) < (USER_VA_LIMIT as int)
            && (self.kernel_gs_base as int) < (USER_VA_LIMIT as int)
            && self.xsave.is_valid()
    }
}

#[derive(PartialEq, Eq)]
pub enum SchedRunState {
    Runnable,
    Halted,
}

/// Model of `crates/cvm-hv/src/scheduler.rs::CoreScheduler` (lifecycle-unaware!).
pub struct CoreScheduler {
    pub current: Option<u16>,
    pub ready: Seq<u16>,
    pub registered: Map<u16, SchedRunState>,
}

pub open spec fn seq_remove_pid(s: Seq<u16>, pid: u16) -> Seq<u16> {
    s.filter(|x: u16| x != pid)
}

impl CoreScheduler {
    pub open spec fn empty() -> CoreScheduler {
        CoreScheduler {
            current: None,
            ready: Seq::empty(),
            registered: Map::empty(),
        }
    }

    pub open spec fn wf(self) -> bool {
        (match self.current {
            Some(pid) =>
                self.registered.contains_key(pid)
                    && self.registered[pid] == SchedRunState::Runnable
                    && !self.ready.contains(pid),
            None => self.ready.len() == 0,
        })
        && (forall|i: int| 0 <= i < self.ready.len() ==> {
            let pid = #[trigger] self.ready[i];
            self.registered.contains_key(pid)
                && self.registered[pid] == SchedRunState::Runnable
        })
        && self.ready.no_duplicates()
    }

    pub open spec fn is_registered(self, pid: u16) -> bool {
        self.registered.contains_key(pid)
    }

    pub open spec fn is_halted(self, pid: u16) -> bool {
        self.registered.contains_key(pid)
            && self.registered[pid] == SchedRunState::Halted
    }

    /// Mirrors `register_with_state(pid, Runnable)` (`scheduler.rs:541-566`).
    pub open spec fn register(self, pid: u16) -> CoreScheduler {
        if self.registered.contains_key(pid) {
            self
        } else if self.current.is_none() {
            CoreScheduler {
                current: Some(pid),
                ready: self.ready,
                registered: self.registered.insert(pid, SchedRunState::Runnable),
            }
        } else {
            CoreScheduler {
                current: self.current,
                ready: self.ready.push(pid),
                registered: self.registered.insert(pid, SchedRunState::Runnable),
            }
        }
    }

    /// Mirrors `unregister(pid)` (`scheduler.rs:572-585`).
    pub open spec fn unregister(self, pid: u16) -> CoreScheduler {
        if !self.registered.contains_key(pid) {
            self
        } else if self.current == Some(pid) {
            let next_current = if self.ready.len() > 0 { Some(self.ready[0]) } else { None };
            let next_ready = if self.ready.len() > 0 {
                self.ready.subrange(1, self.ready.len() as int)
            } else {
                Seq::empty()
            };
            CoreScheduler {
                current: next_current,
                ready: next_ready,
                registered: self.registered.remove(pid),
            }
        } else {
            CoreScheduler {
                current: self.current,
                ready: seq_remove_pid(self.ready, pid),
                registered: self.registered.remove(pid),
            }
        }
    }

    /// Mirrors `mark_runnable(pid)` (`scheduler.rs:591-606`).
    pub open spec fn mark_runnable(self, pid: u16) -> CoreScheduler {
        if !self.registered.contains_key(pid) || self.registered[pid] == SchedRunState::Runnable {
            self
        } else if self.current.is_none() {
            CoreScheduler {
                current: Some(pid),
                ready: self.ready,
                registered: self.registered.insert(pid, SchedRunState::Runnable),
            }
        } else {
            CoreScheduler {
                current: self.current,
                ready: self.ready.push(pid),
                registered: self.registered.insert(pid, SchedRunState::Runnable),
            }
        }
    }

    /// Mirrors `mark_halted(pid)` (`scheduler.rs:613-628`).
    pub open spec fn mark_halted(self, pid: u16) -> CoreScheduler {
        if !self.registered.contains_key(pid) || self.registered[pid] == SchedRunState::Halted {
            self
        } else if self.current == Some(pid) {
            let next_current = if self.ready.len() > 0 { Some(self.ready[0]) } else { None };
            let next_ready = if self.ready.len() > 0 {
                self.ready.subrange(1, self.ready.len() as int)
            } else {
                Seq::empty()
            };
            CoreScheduler {
                current: next_current,
                ready: next_ready,
                registered: self.registered.insert(pid, SchedRunState::Halted),
            }
        } else {
            CoreScheduler {
                current: self.current,
                ready: seq_remove_pid(self.ready, pid),
                registered: self.registered.insert(pid, SchedRunState::Halted),
            }
        }
    }

    /// Mirrors `on_lapic_timer_tick` host-preempt FIFO rotation (`scheduler.rs:788-804`).
    pub open spec fn rotate(self) -> CoreScheduler {
        match self.current {
            Some(prev) => {
                if self.ready.len() > 0 {
                    let next = self.ready[0];
                    let rest = self.ready.subrange(1, self.ready.len() as int);
                    CoreScheduler {
                        current: Some(next),
                        ready: rest.push(prev),
                        registered: self.registered,
                    }
                } else {
                    self
                }
            }
            None => self,
        }
    }
}

proof fn lemma_seq_filter_subset(s: Seq<u16>, pid: u16, x: u16)
    requires seq_remove_pid(s, pid).contains(x),
    ensures s.contains(x) && x != pid,
    decreases s.len(),
{
    let f = |y: u16| y != pid;
    reveal(Seq::filter);
    if s.len() > 0 {
        let pref = s.drop_last();
        let last = s.last();
        assert(s.filter(f) =~= if f(last) { pref.filter(f).push(last) } else { pref.filter(f) });
        if f(last) && x == last {
            assert(s[s.len() - 1] == x);
        } else {
            assert(seq_remove_pid(pref, pid).contains(x));
            lemma_seq_filter_subset(pref, pid, x);
            let i = choose|i: int| 0 <= i < pref.len() && pref[i] == x;
            assert(s[i] == x);
        }
    }
}

proof fn lemma_seq_filter_no_dup(s: Seq<u16>, pid: u16)
    requires s.no_duplicates(),
    ensures seq_remove_pid(s, pid).no_duplicates(),
    decreases s.len(),
{
    let f = |x: u16| x != pid;
    reveal(Seq::filter);
    if s.len() == 0 {
        assert(seq_remove_pid(s, pid) =~= Seq::empty());
    } else {
        let pref = s.drop_last();
        let last = s.last();
        assert(s =~= pref.push(last));
        assert(pref.no_duplicates());
        lemma_seq_filter_no_dup(pref, pid);
        let fp = seq_remove_pid(pref, pid);
        assert(seq_remove_pid(s, pid) =~= if f(last) { fp.push(last) } else { fp });
        if f(last) {
            assert(!fp.contains(last)) by {
                if fp.contains(last) {
                    lemma_seq_filter_subset(pref, pid, last);
                    let i = choose|i: int| 0 <= i < pref.len() && pref[i] == last;
                    assert(s[i] == s[s.len() - 1]);
                }
            };
        }
    }
}

proof fn lemma_seq_remove_pid_props(s: Seq<u16>, pid: u16)
    requires s.no_duplicates(),
    ensures
        !seq_remove_pid(s, pid).contains(pid),
        seq_remove_pid(s, pid).no_duplicates(),
        forall|x: u16| #[trigger] seq_remove_pid(s, pid).contains(x) ==> s.contains(x) && x != pid,
        forall|x: u16| #[trigger] s.contains(x) && x != pid ==> seq_remove_pid(s, pid).contains(x),
{
    let r = seq_remove_pid(s, pid);
    lemma_seq_filter_no_dup(s, pid);
    assert forall|x: u16| r.contains(x) implies s.contains(x) && x != pid by {
        lemma_seq_filter_subset(s, pid, x);
    };
    assert(!r.contains(pid)) by {
        if r.contains(pid) {
            lemma_seq_filter_subset(s, pid, pid);
        }
    };
    assert forall|x: u16| s.contains(x) && x != pid implies r.contains(x) by {
        reveal(Seq::filter);
        let i = choose|i: int| 0 <= i < s.len() && s[i] == x;
        lemma_seq_filter_contains(s, pid, i);
    };
}

proof fn lemma_seq_filter_contains(s: Seq<u16>, pid: u16, idx: int)
    requires 0 <= idx < s.len(), s[idx] != pid,
    ensures seq_remove_pid(s, pid).contains(s[idx]),
    decreases s.len(),
{
    let f = |y: u16| y != pid;
    reveal(Seq::filter);
    let pref = s.drop_last();
    let last = s.last();
    assert(s.filter(f) =~= if f(last) { pref.filter(f).push(last) } else { pref.filter(f) });
    if idx == s.len() - 1 {
        assert(seq_remove_pid(s, pid)[seq_remove_pid(s, pid).len() - 1] == s[idx]);
    } else {
        assert(pref[idx] == s[idx]);
        lemma_seq_filter_contains(pref, pid, idx);
        let x = s[idx];
        assert(pref.filter(f).contains(x));
        let j = choose|j: int| 0 <= j < pref.filter(f).len() && pref.filter(f)[j] == x;
        assert(s.filter(f)[j] == x);
    }
}

proof fn lemma_sched_ops_preserve_wf(sc: CoreScheduler, pid: u16)
    requires sc.wf(),
    ensures
        sc.register(pid).wf(),
        sc.unregister(pid).wf(),
        sc.mark_runnable(pid).wf(),
        sc.mark_halted(pid).wf(),
        sc.rotate().wf(),
{
    // register
    if !sc.registered.contains_key(pid) {
        if sc.current.is_some() {
            assert(!sc.ready.contains(pid));
            assert(sc.ready.push(pid).no_duplicates());
        }
    }
    // unregister
    if sc.registered.contains_key(pid) {
        if sc.current == Some(pid) {
            if sc.ready.len() > 0 {
                let next = sc.ready[0];
                let rest = sc.ready.subrange(1, sc.ready.len() as int);
                assert(!rest.contains(next));
                assert(rest.no_duplicates());
                assert forall|i: int| 0 <= i < rest.len() implies {
                    let p = #[trigger] rest[i];
                    sc.registered.remove(pid).contains_key(p)
                        && sc.registered.remove(pid)[p] == SchedRunState::Runnable
                } by {
                    assert(rest[i] == sc.ready[i + 1]);
                    assert(sc.ready[i + 1] != pid);
                };
            }
        } else {
            lemma_seq_remove_pid_props(sc.ready, pid);
            assert forall|i: int| 0 <= i < seq_remove_pid(sc.ready, pid).len() implies {
                let p = #[trigger] seq_remove_pid(sc.ready, pid)[i];
                sc.registered.remove(pid).contains_key(p)
                    && sc.registered.remove(pid)[p] == SchedRunState::Runnable
            } by {
                let p = seq_remove_pid(sc.ready, pid)[i];
                assert(seq_remove_pid(sc.ready, pid).contains(p));
                assert(sc.ready.contains(p) && p != pid);
                let j = choose|j: int| 0 <= j < sc.ready.len() && sc.ready[j] == p;
                assert(sc.ready[j] == p);
            };
        }
    }
    // mark_runnable
    if sc.registered.contains_key(pid) && sc.registered[pid] != SchedRunState::Runnable {
        if sc.current.is_some() {
            assert(!sc.ready.contains(pid));
            assert(sc.ready.push(pid).no_duplicates());
        }
    }
    // mark_halted
    if sc.registered.contains_key(pid) && sc.registered[pid] != SchedRunState::Halted {
        if sc.current == Some(pid) {
            if sc.ready.len() > 0 {
                let next = sc.ready[0];
                let rest = sc.ready.subrange(1, sc.ready.len() as int);
                assert(!rest.contains(next));
                assert(rest.no_duplicates());
                assert forall|i: int| 0 <= i < rest.len() implies {
                    let p = #[trigger] rest[i];
                    sc.registered.insert(pid, SchedRunState::Halted).contains_key(p)
                        && sc.registered.insert(pid, SchedRunState::Halted)[p] == SchedRunState::Runnable
                } by {
                    assert(rest[i] == sc.ready[i + 1]);
                    assert(sc.ready[i + 1] != pid);
                };
            }
        } else {
            lemma_seq_remove_pid_props(sc.ready, pid);
            assert forall|i: int| 0 <= i < seq_remove_pid(sc.ready, pid).len() implies {
                let p = #[trigger] seq_remove_pid(sc.ready, pid)[i];
                sc.registered.insert(pid, SchedRunState::Halted).contains_key(p)
                    && sc.registered.insert(pid, SchedRunState::Halted)[p] == SchedRunState::Runnable
            } by {
                let p = seq_remove_pid(sc.ready, pid)[i];
                assert(seq_remove_pid(sc.ready, pid).contains(p));
                assert(sc.ready.contains(p) && p != pid);
                let j = choose|j: int| 0 <= j < sc.ready.len() && sc.ready[j] == p;
                assert(sc.ready[j] == p);
            };
        }
    }
    // rotate
    match sc.current {
        Some(prev) => {
            if sc.ready.len() > 0 {
                let next = sc.ready[0];
                let rest = sc.ready.subrange(1, sc.ready.len() as int);
                assert(!rest.contains(next));
                assert(!rest.contains(prev));
                assert(prev != next);
                assert(!rest.push(prev).contains(next));
                assert(rest.push(prev).no_duplicates());
            }
        }
        None => {}
    }
}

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
pub enum ScrubPhase {
    Ram,
    Dma,
    VcpuState,
}

#[derive(PartialEq, Eq)]
pub struct LoadedMeta {
    pub entry_point: u64,
    pub initial_rsp: u64,
}

impl LoadedMeta {
    pub open spec fn valid(self, slice: PartitionSlice) -> bool {
        (self.entry_point as int) < (USER_VA_LIMIT as int)
            && (self.initial_rsp as int) < (USER_VA_LIMIT as int)
            && (self.initial_rsp as int) <= (slice.kernel_typed_len as int)
    }
}

pub struct AgentSpaceModel {
    pub has_kernel_root: bool,
    pub kernel_root_frame: u64,
    pub user_roots: Map<u16, u64>,
    pub leaves: Map<u16, Set<LeafEntry>>,
}

impl AgentSpaceModel {
    pub open spec fn with_kernel_leaves(root_frame: u64, kernel_leaves: Set<LeafEntry>) -> AgentSpaceModel {
        AgentSpaceModel {
            has_kernel_root: true,
            kernel_root_frame: root_frame,
            user_roots: Map::empty(),
            leaves: Map::empty().insert(KERNEL_ASID, kernel_leaves),
        }
    }

    pub open spec fn has_asid(self, asid: u16) -> bool {
        if asid == KERNEL_ASID {
            self.has_kernel_root
        } else {
            asid >= 1 && asid <= MAX_USER_ASIDS && self.user_roots.contains_key(asid)
        }
    }

    pub open spec fn root_frame(self, asid: u16) -> u64 {
        if asid == KERNEL_ASID {
            self.kernel_root_frame
        } else {
            self.user_roots[asid]
        }
    }

    pub open spec fn wf(self, slice_hpa: HpaRange, pt_pool: HpaRange) -> bool {
        (self.has_kernel_root ==> {
            (self.kernel_root_frame as int) % (PAGE_SIZE as int) == 0
                && pt_pool.contains(HpaRange { base: self.kernel_root_frame, len: PAGE_SIZE })
        })
        && (forall|asid: u16| self.user_roots.contains_key(asid) ==> {
            asid >= 1
                && asid <= MAX_USER_ASIDS
                && (self.user_roots[asid] as int) % (PAGE_SIZE as int) == 0
                && pt_pool.contains(HpaRange { base: #[trigger] self.user_roots[asid], len: PAGE_SIZE })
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
        && (forall|asid: u16|
            self.has_kernel_root && self.user_roots.contains_key(asid)
            ==> (#[trigger] self.user_roots[asid]) != self.kernel_root_frame)
    }
}

/// Hardware-faithful PCID-tagged TLB entry (partition-local `pcid = asid`).
/// Tracks `owner_pid` as ghost provenance so soundness proves no stale entry
/// for a destroyed partition survives on `core`.
#[derive(PartialEq, Eq)]
pub struct TlbTag {
    pub pcid: u16,
    pub pt_frame: u64,
    pub owner_pid: u16,
    pub hpa: HpaRange,
}

pub struct SlotEntry {
    pub state: LifecycleSlotState,
    pub scrub_required: bool,
    pub reload_count: nat,
    pub loaded: Option<LoadedMeta>,
    pub ctx: PartitionContextModel,
    pub vcpu_state_clean: bool,
    pub ram_clean: bool,
    pub dma_clean: bool,
    pub halted_flag: bool,
    pub pending_events: u32,
    pub poll_active: bool,
    pub evt_masked: bool,
    pub guest_timer_deadline_ns: u64,
    pub bounce_in_flight: bool,
    pub bounce_quarantined: bool,
}

impl SlotEntry {
    pub open spec fn initial_clean() -> SlotEntry {
        SlotEntry {
            state: LifecycleSlotState::ReadyToLoad,
            scrub_required: false,
            reload_count: 0,
            loaded: None,
            ctx: PartitionContextModel::scrubbed(),
            vcpu_state_clean: true,
            ram_clean: true,
            dma_clean: true,
            halted_flag: true,
            pending_events: 0,
            poll_active: false,
            evt_masked: false,
            guest_timer_deadline_ns: 0,
            bounce_in_flight: false,
            bounce_quarantined: false,
        }
    }

    pub open spec fn bounce_quiesced(self) -> bool {
        !self.bounce_in_flight && !self.bounce_quarantined
    }

    pub open spec fn backing_clean(self) -> bool {
        self.vcpu_state_clean && self.ram_clean && self.dma_clean
    }
}

// ---------------------------------------------------------------------------
// 4. Master hypervisor state & factored invariants
// ---------------------------------------------------------------------------

pub struct HvState {
    pub map: StaticPartitionMap,
    pub slots: Map<u16, SlotEntry>,
    pub spaces: Map<u16, AgentSpaceModel>,
    pub pt_owner: Map<u64, (u16, u16)>,
    pub tlb: Map<u16, Set<TlbTag>>,
    pub schedulers: Map<u16, CoreScheduler>,
    pub active_user: Map<u16, u16>,
    pub local_interrupt: Map<u16, bool>,
    pub event_ipi_sent: Map<u16, nat>,
    pub doorbells: Map<(u16, u16), u32>,
    pub snap_acks: Map<(u16, u16), u32>,
}

impl HvState {
    pub open spec fn sched_on(self, core_id: u16) -> CoreScheduler {
        if self.schedulers.contains_key(core_id) {
            self.schedulers[core_id]
        } else {
            CoreScheduler::empty()
        }
    }

    pub open spec fn active_user_on(self, core_id: u16) -> u16 {
        if self.active_user.contains_key(core_id) { self.active_user[core_id] } else { 0 }
    }

    pub open spec fn sched_current_on(self, core_id: u16) -> Option<u16> {
        self.sched_on(core_id).current
    }

    pub open spec fn tlb_on(self, core_id: u16) -> Set<TlbTag> {
        if self.tlb.contains_key(core_id) { self.tlb[core_id] } else { Set::empty() }
    }

    pub open spec fn doorbell_of(self, worker: u16, agent: u16) -> u32 {
        if self.doorbells.contains_key((worker, agent)) {
            self.doorbells[(worker, agent)]
        } else {
            0
        }
    }

    pub open spec fn snap_ack_of(self, worker: u16, agent: u16) -> u32 {
        if self.snap_acks.contains_key((worker, agent)) {
            self.snap_acks[(worker, agent)]
        } else {
            0
        }
    }

    pub open spec fn is_partition_on_core(self, core_id: u16, pid: u16) -> bool {
        self.active_user_on(core_id) == pid
            || self.sched_current_on(core_id) == Some(pid)
    }

    pub open spec fn agent_doorbells_clear(self, pid: u16) -> bool {
        forall|w: u16| self.doorbell_of(w, pid) == 0
    }

    pub open spec fn agent_snap_acks_clear(self, pid: u16) -> bool {
        forall|w: u16| self.snap_ack_of(w, pid) == 0
    }

    pub open spec fn agent_tlb_clear(self, pid: u16) -> bool {
        forall|c: u16, tag: TlbTag|
            #[trigger] self.tlb_on(c).contains(tag) ==> tag.owner_pid != pid
    }

    /// Single reusable slot-state invariant predicate (used across `wf` and all proofs).
    pub open spec fn slot_state_ok(self, pid: u16) -> bool {
        let slot = self.slots[pid];
        let slice = self.map.partitions[pid];
        let core_id = slice.core_id;
        let sc = self.sched_on(core_id);
        match slot.state {
            LifecycleSlotState::ReadyToLoad => {
                !slot.scrub_required
                    && slot.loaded.is_none()
                    && slot.ctx.is_scrubbed()
                    && slot.backing_clean()
                    && !sc.is_registered(pid)
                    && !self.is_partition_on_core(core_id, pid)
                    && !self.spaces.contains_key(pid)
                    && self.agent_doorbells_clear(pid)
                    && self.agent_snap_acks_clear(pid)
                    && self.agent_tlb_clear(pid)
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
                    && !sc.is_registered(pid)
                    && !self.is_partition_on_core(core_id, pid)
                    && self.spaces.contains_key(pid)
                    && self.spaces[pid].has_kernel_root
                    && self.spaces[pid].user_roots == Map::<u16, u64>::empty()
            }
            LifecycleSlotState::Running => {
                !slot.scrub_required
                    && sc.is_registered(pid)
                    && self.spaces.contains_key(pid)
                    && self.spaces[pid].has_kernel_root
                    && slot.ctx.is_valid_runtime()
            }
            // Note: `halted_flag` is intentionally NOT required in `Quiescing`
            // because production `HaltedTrackingCpu`'s `ClearHaltedGuard`
            // (`p0_gate.rs:1387-1395`) clears `halted_flag` on exit from `PollOrHalt`.
            LifecycleSlotState::Quiescing => {
                !slot.scrub_required ==> slot.ctx.is_valid_runtime()
            }
            LifecycleSlotState::Stopped => {
                !self.is_partition_on_core(core_id, pid)
                    && slot.bounce_quiesced()
                    && (sc.is_registered(pid) ==> sc.is_halted(pid))
                    && (!slot.scrub_required ==> slot.ctx.is_valid_runtime())
            }
            LifecycleSlotState::Scrubbing => {
                slot.scrub_required
                    && slot.loaded.is_none()
                    && !sc.is_registered(pid)
                    && !self.is_partition_on_core(core_id, pid)
            }
            LifecycleSlotState::Faulted => {
                slot.scrub_required
                    && slot.loaded.is_none()
            }
        }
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
                && self.spaces[pid].wf(self.map.partitions[pid].hpa, self.map.pt_pool)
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
                self.map.has_agent(tag.owner_pid)
                    && c == self.map.agent_core(tag.owner_pid)
                    && self.spaces.contains_key(tag.owner_pid)
                    && self.spaces[tag.owner_pid].has_asid(tag.pcid)
                    && self.spaces[tag.owner_pid].root_frame(tag.pcid) == tag.pt_frame
                    && self.pt_owner.contains_key(tag.pt_frame)
                    && self.pt_owner[tag.pt_frame] == (tag.owner_pid, tag.pcid)
                    && self.map.partitions[tag.owner_pid].hpa.contains(tag.hpa)
            }
    }

    pub open spec fn wf_schedulers(self) -> bool {
        (forall|c: u16| #[trigger] self.sched_on(c).wf())
        && (forall|c: u16, pid: u16|
            #[trigger] self.sched_on(c).registered.contains_key(pid) ==> {
                self.map.has_agent(pid)
                    && self.map.agent_core(pid) == c
                    && self.spaces.contains_key(pid)
                    && self.spaces[pid].has_kernel_root
                    && (self.slots[pid].state == LifecycleSlotState::Running
                        || self.slots[pid].state == LifecycleSlotState::Quiescing
                        || self.slots[pid].state == LifecycleSlotState::Stopped
                        || self.slots[pid].state == LifecycleSlotState::Faulted)
            })
        && (forall|c: u16| self.sched_current_on(c).is_some() ==> {
            let pid = self.sched_current_on(c).unwrap();
            self.slots[pid].state == LifecycleSlotState::Running
                || self.slots[pid].state == LifecycleSlotState::Quiescing
                || self.slots[pid].state == LifecycleSlotState::Faulted
        })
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

    pub open spec fn wf_slot_states(self) -> bool {
        forall|pid: u16| #[trigger] self.slots.contains_key(pid) ==> self.slot_state_ok(pid)
    }

    pub open spec fn wf(self) -> bool {
        self.map.valid()
            && !self.slots.contains_key(PARTITION_ZERO_ID)
            && !self.spaces.contains_key(PARTITION_ZERO_ID)
            && self.wf_slots_match_map()
            && self.wf_spaces()
            && self.wf_pt_owner()
            && self.wf_tlb()
            && self.wf_schedulers()
            && self.wf_active_user()
            && self.wf_slot_states()
    }
}

/// Boot / initial state for any valid `StaticPartitionMap`.
pub open spec fn init_state(map: StaticPartitionMap) -> HvState {
    HvState {
        map,
        slots: Map::new(
            map.partitions.dom().filter(|pid: u16| map.has_agent(pid)),
            |_pid: u16| SlotEntry::initial_clean(),
        ),
        spaces: Map::empty(),
        pt_owner: Map::empty(),
        tlb: Map::empty(),
        schedulers: Map::empty(),
        active_user: Map::empty(),
        local_interrupt: Map::empty(),
        event_ipi_sent: Map::empty(),
        doorbells: Map::empty(),
        snap_acks: Map::empty(),
    }
}

// ---------------------------------------------------------------------------
// 5. Partition 0 hypercall gate helpers
// ---------------------------------------------------------------------------

pub open spec fn check_p0_caller(caller_id: u16) -> bool {
    caller_id == PARTITION_ZERO_ID
}

pub open spec fn is_known_agent_call(call_nr: u64) -> bool {
    call_nr <= 4 || (call_nr >= 7 && call_nr <= 9)
}

pub open spec fn is_known_p0_call(call_nr: u64, test_console_enabled: bool) -> bool {
    (call_nr >= P0_CALL_GET_ATTESTATION_REPORT && call_nr <= P0_CALL_PARTITION_CONTROL)
        || (test_console_enabled && call_nr == P0_CALL_CONSOLE_WRITE)
}

pub open spec fn check_caller_permission(
    caller_id: u16,
    call_nr: u64,
    test_console_enabled: bool,
) -> u64 {
    if call_nr >= P0_CALL_BASE {
        if !check_p0_caller(caller_id) {
            HV_EPERM
        } else if !is_known_p0_call(call_nr, test_console_enabled) {
            HV_ENOSYS
        } else {
            HV_OK
        }
    } else if is_known_agent_call(call_nr) {
        if check_p0_caller(caller_id) { HV_EPERM } else { HV_OK }
    } else {
        HV_ENOSYS
    }
}

// ---------------------------------------------------------------------------
// 6. State update helpers (shared by step_exec)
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

/// Hardware-faithful PCID shootdown: `invpcid_single_context_on_core(core, asid)`
/// flushes every TLB entry on `core_id` whose `pcid` is active in `target`'s
/// address space (a safe superset over same-core siblings sharing that PCID).
pub open spec fn flush_partition_pcids_on_core(
    tlb: Map<u16, Set<TlbTag>>,
    core_id: u16,
    sp: AgentSpaceModel,
) -> Map<u16, Set<TlbTag>> {
    let cur = if tlb.contains_key(core_id) { tlb[core_id] } else { Set::empty() };
    let flushed = cur.filter(|tag: TlbTag| !sp.has_asid(tag.pcid));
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

pub open spec fn destroy_space_after_shootdown(s: HvState, target: u16) -> HvState {
    if !s.spaces.contains_key(target) {
        s
    } else {
        let core_id = s.map.agent_core(target);
        let sp = s.spaces[target];
        HvState {
            tlb: flush_partition_pcids_on_core(s.tlb, core_id, sp),
            spaces: s.spaces.remove(target),
            pt_owner: free_partition_pt_frames(s.pt_owner, target),
            ..s
        }
    }
}

pub open spec fn rollback_failed_load(
    s: HvState,
    target: u16,
    tlb_ok: bool,
    scrub_ok: bool,
) -> HvState {
    let slot = s.slots[target];
    let after_destroy = if tlb_ok { destroy_space_after_shootdown(s, target) } else { s };
    let clean = tlb_ok && scrub_ok;
    // Matches `partition_lifecycle.rs:1537-1570`: clean rollback restores
    // `ReadyToLoad` with scrubbed context and clean backing memory, and does
    // NOT clear `pending_events`, `doorbells`, or `snap_acks`.
    HvState {
        slots: after_destroy.slots.insert(
            target,
            SlotEntry {
                state: if clean { LifecycleSlotState::ReadyToLoad } else { LifecycleSlotState::Scrubbing },
                scrub_required: !clean,
                loaded: None,
                ctx: PartitionContextModel::scrubbed(),
                vcpu_state_clean: scrub_ok,
                ram_clean: scrub_ok,
                dma_clean: scrub_ok,
                ..slot
            },
        ),
        ..after_destroy
    }
}

// ---------------------------------------------------------------------------
// 7. Single-source-of-truth transition relation `step_exec -> (status, state)`
// ---------------------------------------------------------------------------

pub enum Step {
    HypercallGate {
        caller_id: u16,
        call_nr: u64,
        test_console_enabled: bool,
    },
    InjectAgentEvent {
        caller_id: u16,
        target: u16,
        event_mask: u32,
    },
    PollSnapCommitAcks {
        caller_id: u16,
        worker: u16,
        agent: u16,
    },
    ConsumeDoorbell {
        caller_id: u16,
        worker: u16,
        agent: u16,
    },
    AgentRaiseDoorbell {
        agent: u16,
        worker: u16,
        queue_mask: u32,
    },
    AgentSnapCommitAck {
        agent: u16,
        worker: u16,
        slot_idx: u16,
    },
    AgentSetEventConfig {
        agent: u16,
        evt_masked: bool,
        deadline_ns: u64,
    },
    AgentPollOrHalt {
        agent: u16,
        enter_halt: bool,
    },
    AgentMapUserLeaf {
        agent: u16,
        asid: u16,
        pt_frame: u64,
        leaf: LeafEntry,
    },
    AgentEnterUserAsid {
        agent: u16,
    },
    AgentExitUserAsid {
        agent: u16,
    },
    ScheduleRotate {
        core_id: u16,
    },
    BounceStart {
        agent: u16,
    },
    BounceComplete {
        agent: u16,
    },
    BounceQuarantine {
        agent: u16,
    },
    MarkFaulted {
        target: u16,
    },
    Stop {
        caller_id: u16,
        caller_core: u16,
        target: u16,
    },
    Scrub {
        caller_id: u16,
        target: u16,
        shootdown_ok: bool,
        scrub_fail: Option<ScrubPhase>,
    },
    LoadElf {
        caller_id: u16,
        target: u16,
        root_frame: u64,
        kernel_leaves: Set<LeafEntry>,
        entry_point: u64,
        initial_rsp: u64,
        pre_checks_ok: bool,
        post_mutation_ok: bool,
        rollback_tlb_ok: bool,
        rollback_scrub_ok: bool,
    },
    Start {
        caller_id: u16,
        target: u16,
    },
    QueryState {
        caller_id: u16,
        target: u16,
    },
}

pub open spec fn step_exec(s: HvState, st: Step) -> (u64, HvState) {
    match st {
        Step::HypercallGate { caller_id, call_nr, test_console_enabled } => {
            (check_caller_permission(caller_id, call_nr, test_console_enabled), s)
        }
        Step::InjectAgentEvent { caller_id, target, event_mask } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) || (event_mask & !EV_ALL_VALID) != 0 {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                (
                    HV_OK,
                    HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry { pending_events: slot.pending_events | event_mask, ..slot },
                        ),
                        ..s
                    },
                )
            }
        }
        Step::PollSnapCommitAcks { caller_id, worker, agent } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(agent) || (worker as int) >= (s.map.p0_worker_count as int) {
                (HV_EINVAL, s)
            } else {
                (HV_OK, HvState { snap_acks: s.snap_acks.insert((worker, agent), 0), ..s })
            }
        }
        Step::ConsumeDoorbell { caller_id, worker, agent } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(agent) || (worker as int) >= (s.map.p0_worker_count as int) {
                (HV_EINVAL, s)
            } else {
                (HV_OK, HvState { doorbells: s.doorbells.insert((worker, agent), 0), ..s })
            }
        }
        Step::AgentRaiseDoorbell { agent, worker, queue_mask } => {
            if !s.map.has_agent(agent) || (worker as int) >= (s.map.p0_worker_count as int) || queue_mask == 0 {
                (HV_EINVAL, s)
            } else if s.slots[agent].state != LifecycleSlotState::Running {
                (HV_EBUSY, s)
            } else {
                let cur = s.doorbell_of(worker, agent);
                (HV_OK, HvState { doorbells: s.doorbells.insert((worker, agent), cur | queue_mask), ..s })
            }
        }
        Step::AgentSnapCommitAck { agent, worker, slot_idx } => {
            if !s.map.has_agent(agent)
                || (worker as int) >= (s.map.p0_worker_count as int)
                || (slot_idx as usize) >= SNAP_CTRL_G2P_SLOTS
            {
                (HV_EINVAL, s)
            } else if s.slots[agent].state != LifecycleSlotState::Running {
                (HV_EBUSY, s)
            } else {
                let cur = s.snap_ack_of(worker, agent);
                (HV_OK, HvState { snap_acks: s.snap_acks.insert((worker, agent), cur | (1u32 << slot_idx)), ..s })
            }
        }
        Step::AgentSetEventConfig { agent, evt_masked, deadline_ns } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                (
                    HV_OK,
                    HvState {
                        slots: s.slots.insert(
                            agent,
                            SlotEntry { evt_masked, guest_timer_deadline_ns: deadline_ns, ..slot },
                        ),
                        ..s
                    },
                )
            }
        }
        // Mirrors `HaltedTrackingCpu::sti_hlt_cli` (`p0_gate.rs:1381-1408`):
        // `ClearHaltedGuard` clears `halted_flag` on return even in `Quiescing`.
        Step::AgentPollOrHalt { agent, enter_halt } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                (
                    HV_OK,
                    HvState {
                        slots: s.slots.insert(
                            agent,
                            SlotEntry {
                                halted_flag: enter_halt,
                                poll_active: enter_halt,
                                ..slot
                            },
                        ),
                        ..s
                    },
                )
            }
        }
        Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf } => {
            if !s.map.has_agent(agent)
                || asid < 1
                || asid > MAX_USER_ASIDS
                || !s.spaces.contains_key(agent)
            {
                (HV_EINVAL, s)
            } else if s.slots[agent].state != LifecycleSlotState::Running {
                (HV_EBUSY, s)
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
                    (HV_EFAULT, s)
                } else {
                    let prev_leaves = if sp.leaves.contains_key(asid) { sp.leaves[asid] } else { Set::empty() };
                    let new_sp = AgentSpaceModel {
                        has_kernel_root: sp.has_kernel_root,
                        kernel_root_frame: sp.kernel_root_frame,
                        user_roots: sp.user_roots.insert(asid, pt_frame),
                        leaves: sp.leaves.insert(asid, prev_leaves.insert(leaf)),
                    };
                    let core_id = slice.core_id;
                    let tag = TlbTag { pcid: asid, pt_frame, owner_pid: agent, hpa: leaf.hpa };
                    (
                        HV_OK,
                        HvState {
                            spaces: s.spaces.insert(agent, new_sp),
                            pt_owner: s.pt_owner.insert(pt_frame, (agent, asid)),
                            tlb: s.tlb.insert(core_id, s.tlb_on(core_id).insert(tag)),
                            ..s
                        },
                    )
                }
            }
        }
        // Matches `ActiveUserTracker::try_enter_user_asid` (`p0_gate.rs:379-401`):
        // NO lifecycle state check; clears `local_interrupt` and publishes `active_user`.
        Step::AgentEnterUserAsid { agent } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                let core_id = s.map.agent_core(agent);
                if !s.spaces.contains_key(agent)
                    || !s.spaces[agent].has_kernel_root
                    || !(slot.state == LifecycleSlotState::Running
                        || slot.state == LifecycleSlotState::Quiescing
                        || slot.state == LifecycleSlotState::Faulted)
                {
                    (HV_EBUSY, s)
                } else if slot.pending_events != 0 && !slot.evt_masked {
                    (HV_OK, HvState { local_interrupt: s.local_interrupt.insert(core_id, false), ..s })
                } else {
                    (
                        HV_OK,
                        HvState {
                            active_user: s.active_user.insert(core_id, agent),
                            local_interrupt: s.local_interrupt.insert(core_id, false),
                            ..s
                        },
                    )
                }
            }
        }
        Step::AgentExitUserAsid { agent } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let core_id = s.map.agent_core(agent);
                if s.active_user_on(core_id) == agent {
                    (HV_OK, HvState { active_user: s.active_user.insert(core_id, 0), ..s })
                } else {
                    (HV_OK, s)
                }
            }
        }
        // Lifecycle-unaware FIFO round-robin rotation (`scheduler.rs:788-804`).
        Step::ScheduleRotate { core_id } => {
            if core_id >= s.map.total_cores {
                (HV_EINVAL, s)
            } else {
                let sc = s.sched_on(core_id);
                (HV_OK, HvState { schedulers: s.schedulers.insert(core_id, sc.rotate()), ..s })
            }
        }
        Step::BounceStart { agent } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                if slot.state != LifecycleSlotState::Running || slot.bounce_quarantined {
                    (HV_EBUSY, s)
                } else {
                    (
                        HV_OK,
                        HvState {
                            slots: s.slots.insert(agent, SlotEntry { bounce_in_flight: true, ..slot }),
                            ..s
                        },
                    )
                }
            }
        }
        Step::BounceComplete { agent } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                (
                    HV_OK,
                    HvState {
                        slots: s.slots.insert(
                            agent,
                            SlotEntry { bounce_in_flight: false, bounce_quarantined: false, ..slot },
                        ),
                        ..s
                    },
                )
            }
        }
        Step::BounceQuarantine { agent } => {
            if !s.map.has_agent(agent) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[agent];
                if !slot.bounce_in_flight {
                    (HV_EINVAL, s)
                } else {
                    (
                        HV_OK,
                        HvState {
                            slots: s.slots.insert(
                                agent,
                                SlotEntry { bounce_in_flight: false, bounce_quarantined: true, ..slot },
                            ),
                            ..s
                        },
                    )
                }
            }
        }
        Step::MarkFaulted { target } => {
            if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                // Does not touch the scheduler (matching production!).
                (
                    HV_OK,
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
                    },
                )
            }
        }
        Step::Stop { caller_id, caller_core, target } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if !(slot.state == LifecycleSlotState::Running
                    || slot.state == LifecycleSlotState::Faulted
                    || slot.state == LifecycleSlotState::Quiescing
                    || slot.state == LifecycleSlotState::Stopped)
                {
                    (HV_EINVAL, s)
                } else if s.is_partition_on_core(core_id, target) {
                    let prev_ipi = if s.event_ipi_sent.contains_key(core_id) {
                        s.event_ipi_sent[core_id]
                    } else {
                        0
                    };
                    (
                        HV_EBUSY,
                        HvState {
                            slots: s.slots.insert(
                                target,
                                SlotEntry { state: LifecycleSlotState::Quiescing, halted_flag: true, ..slot },
                            ),
                            local_interrupt: if core_id == caller_core {
                                s.local_interrupt.insert(caller_core, true)
                            } else {
                                s.local_interrupt
                            },
                            event_ipi_sent: if core_id != caller_core {
                                s.event_ipi_sent.insert(core_id, prev_ipi + 1)
                            } else {
                                s.event_ipi_sent
                            },
                            ..s
                        },
                    )
                } else if !slot.bounce_quiesced() {
                    (
                        HV_EBUSY,
                        HvState {
                            slots: s.slots.insert(
                                target,
                                SlotEntry { state: LifecycleSlotState::Quiescing, halted_flag: true, ..slot },
                            ),
                            ..s
                        },
                    )
                } else {
                    let sc = s.sched_on(core_id);
                    (
                        HV_OK,
                        HvState {
                            slots: s.slots.insert(
                                target,
                                SlotEntry { state: LifecycleSlotState::Stopped, halted_flag: true, ..slot },
                            ),
                            schedulers: s.schedulers.insert(core_id, sc.mark_halted(target)),
                            ..s
                        },
                    )
                }
            }
        }
        Step::Scrub { caller_id, target, shootdown_ok, scrub_fail } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if !(slot.state == LifecycleSlotState::Stopped
                    || slot.state == LifecycleSlotState::Scrubbing
                    || slot.state == LifecycleSlotState::ReadyToLoad
                    || slot.state == LifecycleSlotState::Loaded)
                {
                    (HV_EINVAL, s)
                } else if s.is_partition_on_core(core_id, target) || !slot.bounce_quiesced() {
                    (HV_EBUSY, s)
                } else {
                    let sc = s.sched_on(core_id);
                    let s1 = HvState {
                        slots: s.slots.insert(
                            target,
                            SlotEntry {
                                state: LifecycleSlotState::Scrubbing,
                                scrub_required: true,
                                loaded: None,
                                halted_flag: true,
                                pending_events: 0,
                                poll_active: false,
                                ..slot
                            },
                        ),
                        schedulers: s.schedulers.insert(core_id, sc.unregister(target)),
                        doorbells: clear_agent_doorbells(s.doorbells, target),
                        snap_acks: clear_agent_snap_acks(s.snap_acks, target),
                        ..s
                    };
                    if !shootdown_ok {
                        (HV_EIO, s1)
                    } else {
                        let s2 = destroy_space_after_shootdown(s1, target);
                        let slot2 = s2.slots[target];
                        match scrub_fail {
                            Some(ScrubPhase::Ram) => (
                                HV_EIO,
                                HvState {
                                    slots: s2.slots.insert(
                                        target,
                                        SlotEntry { ram_clean: false, ..slot2 },
                                    ),
                                    ..s2
                                },
                            ),
                            Some(ScrubPhase::Dma) => (
                                HV_EIO,
                                HvState {
                                    slots: s2.slots.insert(
                                        target,
                                        SlotEntry { dma_clean: false, ..slot2 },
                                    ),
                                    ..s2
                                },
                            ),
                            Some(ScrubPhase::VcpuState) => (
                                HV_EIO,
                                HvState {
                                    slots: s2.slots.insert(
                                        target,
                                        SlotEntry {
                                            vcpu_state_clean: false,
                                            ram_clean: true,
                                            dma_clean: true,
                                            ..slot2
                                        },
                                    ),
                                    ..s2
                                },
                            ),
                            None => (
                                HV_OK,
                                HvState {
                                    slots: s2.slots.insert(
                                        target,
                                        SlotEntry {
                                            state: LifecycleSlotState::ReadyToLoad,
                                            scrub_required: false,
                                            loaded: None,
                                            ctx: PartitionContextModel::scrubbed(),
                                            vcpu_state_clean: true,
                                            ram_clean: true,
                                            dma_clean: true,
                                            halted_flag: true,
                                            pending_events: 0,
                                            poll_active: false,
                                            ..slot2
                                        },
                                    ),
                                    ..s2
                                },
                            ),
                        }
                    }
                }
            }
        }
        Step::LoadElf {
            caller_id,
            target,
            root_frame,
            kernel_leaves,
            entry_point,
            initial_rsp,
            pre_checks_ok,
            post_mutation_ok,
            rollback_tlb_ok,
            rollback_scrub_ok,
        } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                let slice = s.map.partitions[target];
                let meta = LoadedMeta { entry_point, initial_rsp };
                if s.is_partition_on_core(slice.core_id, target)
                    || slot.scrub_required
                    || !slot.bounce_quiesced()
                    || s.spaces.contains_key(target)
                {
                    (HV_EBUSY, s)
                } else if slot.state != LifecycleSlotState::ReadyToLoad {
                    (HV_EINVAL, s)
                } else if !pre_checks_ok
                    || !meta.valid(slice)
                    || !kernel_leaves_valid(kernel_leaves, slice.hpa, entry_point)
                {
                    (HV_EINVAL, s)
                } else if !s.map.pt_pool.contains(HpaRange { base: root_frame, len: PAGE_SIZE })
                    || (root_frame as int) % (PAGE_SIZE as int) != 0
                    || s.pt_owner.contains_key(root_frame)
                {
                    (HV_ENOMEM, s)
                } else {
                    let after_init = HvState {
                        spaces: s.spaces.insert(
                            target,
                            AgentSpaceModel::with_kernel_leaves(root_frame, kernel_leaves),
                        ),
                        pt_owner: s.pt_owner.insert(root_frame, (target, KERNEL_ASID)),
                        ..s
                    };
                    if post_mutation_ok {
                        (
                            HV_OK,
                            HvState {
                                slots: after_init.slots.insert(
                                    target,
                                    SlotEntry {
                                        state: LifecycleSlotState::Loaded,
                                        scrub_required: false,
                                        reload_count: slot.reload_count + 1,
                                        loaded: Some(meta),
                                        ctx: PartitionContextModel::user_entry(entry_point, initial_rsp),
                                        vcpu_state_clean: true,
                                        ..slot
                                    },
                                ),
                                ..after_init
                            },
                        )
                    } else {
                        (HV_EIO, rollback_failed_load(after_init, target, rollback_tlb_ok, rollback_scrub_ok))
                    }
                }
            }
        }
        Step::Start { caller_id, target } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                let slot = s.slots[target];
                let core_id = s.map.agent_core(target);
                if slot.scrub_required || s.is_partition_on_core(core_id, target) {
                    (HV_EBUSY, s)
                } else if !s.spaces.contains_key(target) || !s.spaces[target].has_kernel_root {
                    (HV_EINVAL, s)
                } else {
                    let sc = s.sched_on(core_id);
                    match slot.state {
                        LifecycleSlotState::Loaded => match slot.loaded {
                            Some(meta) => {
                                let sc2 = sc.unregister(target).register(target);
                                (
                                    HV_OK,
                                    HvState {
                                        slots: s.slots.insert(
                                            target,
                                            SlotEntry {
                                                state: LifecycleSlotState::Running,
                                                ctx: PartitionContextModel::user_entry(
                                                    meta.entry_point,
                                                    meta.initial_rsp,
                                                ),
                                                halted_flag: false,
                                                pending_events: 0,
                                                poll_active: false,
                                                ..slot
                                            },
                                        ),
                                        schedulers: s.schedulers.insert(core_id, sc2),
                                        doorbells: clear_agent_doorbells(s.doorbells, target),
                                        snap_acks: clear_agent_snap_acks(s.snap_acks, target),
                                        ..s
                                    },
                                )
                            }
                            None => (HV_EINVAL, s),
                        },
                        LifecycleSlotState::Stopped => {
                            let sc2 = if sc.is_registered(target) {
                                sc.mark_runnable(target)
                            } else {
                                sc.register(target)
                            };
                            (
                                HV_OK,
                                HvState {
                                    slots: s.slots.insert(
                                        target,
                                        SlotEntry {
                                            state: LifecycleSlotState::Running,
                                            halted_flag: false,
                                            ..slot
                                        },
                                    ),
                                    schedulers: s.schedulers.insert(core_id, sc2),
                                    ..s
                                },
                            )
                        }
                        _ => (HV_EINVAL, s),
                    }
                }
            }
        }
        Step::QueryState { caller_id, target } => {
            if !check_p0_caller(caller_id) {
                (HV_EPERM, s)
            } else if !s.map.has_agent(target) {
                (HV_EINVAL, s)
            } else {
                (HV_OK, s)
            }
        }
    }
}

pub open spec fn step_status(s: HvState, st: Step) -> u64 {
    step_exec(s, st).0
}

pub open spec fn apply_step(s: HvState, st: Step) -> HvState {
    step_exec(s, st).1
}

pub open spec fn apply_trace(s: HvState, trace: Seq<Step>) -> HvState
    decreases trace.len(),
{
    if trace.len() == 0 {
        s
    } else {
        apply_trace(apply_step(s, trace[0]), trace.subrange(1, trace.len() as int))
    }
}

// ---------------------------------------------------------------------------
// 8. Core utility & frame lemmas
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
{}

proof fn lemma_clear_doorbells_target_zero(
    m: Map<(u16, u16), u32>,
    target: u16,
    worker: u16,
)
    ensures ({
        let m2 = clear_agent_doorbells(m, target);
        (if m2.contains_key((worker, target)) { m2[(worker, target)] } else { 0u32 }) == 0u32
    }),
{}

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
{}

proof fn lemma_clear_snap_acks_target_zero(
    m: Map<(u16, u16), u32>,
    target: u16,
    worker: u16,
)
    ensures ({
        let m2 = clear_agent_snap_acks(m, target);
        (if m2.contains_key((worker, target)) { m2[(worker, target)] } else { 0u32 }) == 0u32
    }),
{}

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
{}

proof fn lemma_flush_pcids_spec(
    tlb: Map<u16, Set<TlbTag>>,
    core_id: u16,
    sp: AgentSpaceModel,
    c: u16,
    tag: TlbTag,
)
    ensures ({
        let t2 = flush_partition_pcids_on_core(tlb, core_id, sp);
        let s1 = if tlb.contains_key(c) { tlb[c] } else { Set::empty() };
        let s2 = if t2.contains_key(c) { t2[c] } else { Set::empty() };
        s2.contains(tag) <==> (s1.contains(tag) && (c != core_id || !sp.has_asid(tag.pcid)))
    }),
{}

/// Proof that every valid `StaticPartitionMap` produces a well-formed boot state.
pub proof fn lemma_init_state_wf(map: StaticPartitionMap)
    requires map.valid(),
    ensures init_state(map).wf(),
{
    lemma_bit_consts();
    let s = init_state(map);
    assert(s.wf_slots_match_map()) by {
        assert forall|pid: u16|
            #![trigger s.slots.contains_key(pid)]
            #![trigger s.map.has_agent(pid)]
            s.slots.contains_key(pid) <==> s.map.has_agent(pid)
        by {};
    };
    assert(s.wf_spaces());
    assert(s.wf_pt_owner());
    assert(s.wf_tlb());
    assert(s.wf_schedulers());
    assert(s.wf_active_user());
    assert forall|pid: u16| #[trigger] s.slots.contains_key(pid) implies s.slot_state_ok(pid) by {
        assert(s.slots[pid].ctx.is_scrubbed());
        assert(s.agent_doorbells_clear(pid));
        assert(s.agent_snap_acks_clear(pid));
        assert(s.agent_tlb_clear(pid));
    };
}

// ---------------------------------------------------------------------------
// 9. Gate isolation, status soundness, and two-state safety theorems
// ---------------------------------------------------------------------------

/// Theorem 1a: Non-P0 callers (`caller_id != 0`) are rejected with `HV_EPERM`
/// on every call `>= 0x0100`, with unchanged state, regardless of `test-console`.
pub proof fn theorem_p0_gate_isolation(
    s: HvState,
    caller_id: u16,
    call_nr: u64,
    test_console_enabled: bool,
)
    requires caller_id != PARTITION_ZERO_ID, call_nr >= P0_CALL_BASE,
    ensures
        step_status(s, Step::HypercallGate { caller_id, call_nr, test_console_enabled }) == HV_EPERM,
        apply_step(s, Step::HypercallGate { caller_id, call_nr, test_console_enabled }) == s,
{}

/// Theorem 1b: `0x0106` (`test-console`) is non-probeable by agents.
pub proof fn theorem_test_console_non_probeable(s: HvState, caller_id: u16)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        step_exec(s, Step::HypercallGate { caller_id, call_nr: P0_CALL_CONSOLE_WRITE, test_console_enabled: true })
            == step_exec(s, Step::HypercallGate { caller_id, call_nr: P0_CALL_CONSOLE_WRITE, test_console_enabled: false }),
        step_status(s, Step::HypercallGate { caller_id, call_nr: P0_CALL_CONSOLE_WRITE, test_console_enabled: true }) == HV_EPERM,
{}

/// Theorem 1c: Partition 0 gets `HV_ENOSYS` for `0x0106` when `test-console` is disabled.
pub proof fn theorem_p0_test_console_disabled_enosys(s: HvState)
    ensures
        step_status(s, Step::HypercallGate {
            caller_id: PARTITION_ZERO_ID,
            call_nr: P0_CALL_CONSOLE_WRITE,
            test_console_enabled: false,
        }) == HV_ENOSYS,
        step_status(s, Step::HypercallGate {
            caller_id: PARTITION_ZERO_ID,
            call_nr: P0_CALL_CONSOLE_WRITE,
            test_console_enabled: true,
        }) == HV_OK,
{}

/// Theorem 1d: Partition 0 gets `HV_ENOSYS` on any unknown call `>= 0x0107`.
pub proof fn theorem_p0_unknown_call_enosys(
    s: HvState,
    call_nr: u64,
    test_console_enabled: bool,
)
    requires call_nr > P0_CALL_CONSOLE_WRITE,
    ensures
        step_status(s, Step::HypercallGate {
            caller_id: PARTITION_ZERO_ID,
            call_nr,
            test_console_enabled,
        }) == HV_ENOSYS,
{}

/// Theorem 1e: Partition 0 is rejected with `HV_EPERM` on agent-only calls `0..=4, 7..=9`.
pub proof fn theorem_p0_rejected_on_agent_only_calls(
    s: HvState,
    call_nr: u64,
    test_console_enabled: bool,
)
    requires is_known_agent_call(call_nr),
    ensures
        step_status(s, Step::HypercallGate {
            caller_id: PARTITION_ZERO_ID,
            call_nr,
            test_console_enabled,
        }) == HV_EPERM,
{}

proof fn lemma_p0_non_lifecycle_reject_agents(
    s: HvState,
    caller_id: u16,
    worker: u16,
    target: u16,
    event_mask: u32,
)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        step_exec(s, Step::InjectAgentEvent { caller_id, target, event_mask }) == (HV_EPERM, s),
        step_exec(s, Step::PollSnapCommitAcks { caller_id, worker, agent: target }) == (HV_EPERM, s),
        step_exec(s, Step::ConsumeDoorbell { caller_id, worker, agent: target }) == (HV_EPERM, s),
        step_exec(s, Step::QueryState { caller_id, target }) == (HV_EPERM, s),
{}

proof fn lemma_p0_lifecycle_reject_agents(
    s: HvState,
    caller_id: u16,
    caller_core: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        step_exec(s, Step::Stop { caller_id, caller_core, target }) == (HV_EPERM, s),
        step_exec(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail }) == (HV_EPERM, s),
        step_exec(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == (HV_EPERM, s),
        step_exec(s, Step::Start { caller_id, target }) == (HV_EPERM, s),
{}

/// Theorem 1f: Non-P0 callers cannot invoke `InjectAgentEvent`, `PollSnapCommitAcks`,
/// `ConsumeDoorbell`, `Stop`, `Scrub`, `LoadElf`, `Start`, or `QueryState`.
pub proof fn theorem_p0_handlers_reject_agents(
    s: HvState,
    caller_id: u16,
    caller_core: u16,
    worker: u16,
    target: u16,
    event_mask: u32,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires caller_id != PARTITION_ZERO_ID,
    ensures
        step_exec(s, Step::InjectAgentEvent { caller_id, target, event_mask }) == (HV_EPERM, s),
        step_exec(s, Step::PollSnapCommitAcks { caller_id, worker, agent: target }) == (HV_EPERM, s),
        step_exec(s, Step::ConsumeDoorbell { caller_id, worker, agent: target }) == (HV_EPERM, s),
        step_exec(s, Step::Stop { caller_id, caller_core, target }) == (HV_EPERM, s),
        step_exec(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail }) == (HV_EPERM, s),
        step_exec(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == (HV_EPERM, s),
        step_exec(s, Step::Start { caller_id, target }) == (HV_EPERM, s),
        step_exec(s, Step::QueryState { caller_id, target }) == (HV_EPERM, s),
{
    lemma_p0_non_lifecycle_reject_agents(s, caller_id, worker, target, event_mask);
    lemma_p0_lifecycle_reject_agents(
        s, caller_id, caller_core, target, shootdown_ok, scrub_fail,
        root_frame, kernel_leaves, entry_point, initial_rsp,
        pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
    );
}

/// Theorem 2: Status/state coupling — non-`OK` statuses leave state unchanged
/// except for `Stop` (transitions to `Quiescing` on-core or bounce-busy),
/// `Scrub` (enters `Scrubbing` fail-closed on I/O failure), and post-mutation
/// `LoadElf` failure (runs `rollback_failed_load`).
pub proof fn theorem_status_soundness(s: HvState, st: Step)
    ensures
        step_status(s, st) != HV_OK ==> match st {
            Step::Stop { caller_id, target, .. } =>
                step_status(s, st) == HV_EPERM || step_status(s, st) == HV_EINVAL
                || (step_status(s, st) == HV_EBUSY
                    && check_p0_caller(caller_id)
                    && s.map.has_agent(target)
                    && apply_step(s, st).slots[target].state == LifecycleSlotState::Quiescing),
            Step::Scrub { caller_id, target, .. } =>
                apply_step(s, st) == s
                || (step_status(s, st) == HV_EIO
                    && check_p0_caller(caller_id)
                    && s.map.has_agent(target)
                    && apply_step(s, st).slots[target].state == LifecycleSlotState::Scrubbing
                    && apply_step(s, st).slots[target].scrub_required),
            Step::LoadElf { caller_id, target, .. } =>
                apply_step(s, st) == s
                || (step_status(s, st) == HV_EIO
                    && check_p0_caller(caller_id)
                    && s.map.has_agent(target)
                    && (apply_step(s, st).slots[target].state == LifecycleSlotState::ReadyToLoad
                        || apply_step(s, st).slots[target].state == LifecycleSlotState::Scrubbing)),
            _ => apply_step(s, st) == s,
        },
{}

/// Theorem 2b: Bounce-busy `Stop` always returns `HV_EBUSY` (never `HV_OK`) and
/// transitions the slot to `Quiescing` (killing mutant L21).
pub proof fn theorem_stop_bounce_busy_returns_ebusy(
    s: HvState,
    caller_core: u16,
    target: u16,
)
    requires
        s.wf(),
        s.map.has_agent(target),
        !s.is_partition_on_core(s.map.agent_core(target), target),
        !s.slots[target].bounce_quiesced(),
        s.slots[target].state == LifecycleSlotState::Running
            || s.slots[target].state == LifecycleSlotState::Faulted
            || s.slots[target].state == LifecycleSlotState::Quiescing
            || s.slots[target].state == LifecycleSlotState::Stopped,
    ensures ({
        let (st, s2) = step_exec(s, Step::Stop { caller_id: PARTITION_ZERO_ID, caller_core, target });
        st == HV_EBUSY && s2.slots[target].state == LifecycleSlotState::Quiescing
    }),
{}

/// Theorem 3: `LoadElf` kernel mappings are strictly supervisor-only, confined
/// to `slice.hpa`, and satisfy W^X (`!(writable && executable)`).
pub proof fn theorem_load_elf_kernel_leaves_confined_and_wx(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires
        step_status(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == HV_OK,
    ensures ({
        let s2 = apply_step(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        });
        let slice = s.map.partitions[target];
        s2.spaces.contains_key(target)
            && s2.spaces[target].leaves.contains_key(KERNEL_ASID)
            && s2.spaces[target].leaves[KERNEL_ASID] == kernel_leaves
            && (forall|l: LeafEntry| #[trigger] s2.spaces[target].leaves[KERNEL_ASID].contains(l) ==> {
                !l.user && l.confined_to(slice.hpa) && l.wx_valid()
            })
            && (exists|l: LeafEntry|
                #[trigger] s2.spaces[target].leaves[KERNEL_ASID].contains(l)
                    && !l.user
                    && !l.writable
                    && l.executable
                    && l.covers_va(entry_point))
    }),
{
    let slice = s.map.partitions[target];
    assert forall|l: LeafEntry|
        #[trigger] kernel_leaves.contains(l)
        implies !l.user && l.confined_to(slice.hpa) && l.wx_valid()
    by {
        let prot = choose|p: KernelProt| l.is_kernel_leaf_for(slice.hpa, p);
        assert(l.is_kernel_leaf_for(slice.hpa, prot));
    };
    let s2 = apply_step(s, Step::LoadElf {
        caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
        pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
    });
    let entry_leaf = choose|l: LeafEntry|
        #[trigger] kernel_leaves.contains(l)
            && l.is_kernel_leaf_for(slice.hpa, KernelProt::ReadExec)
            && l.covers_va(entry_point);
    assert(s2.spaces[target].leaves[KERNEL_ASID].contains(entry_leaf));
}

/// Theorem 3b: `LoadElf` rejects an empty kernel leaf set OR any leaf set
/// lacking an executable supervisor-only W^X leaf covering `entry_point`.
pub proof fn theorem_load_elf_rejects_empty_or_non_exec_entry(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires
        s.wf(),
        check_p0_caller(caller_id),
        s.map.has_agent(target),
        s.slots[target].state == LifecycleSlotState::ReadyToLoad,
        !s.slots[target].scrub_required,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
        !s.spaces.contains_key(target),
        kernel_leaves == Set::<LeafEntry>::empty()
            || !exists|l: LeafEntry|
                #[trigger] kernel_leaves.contains(l)
                    && l.is_kernel_leaf_for(s.map.partitions[target].hpa, KernelProt::ReadExec)
                    && l.covers_va(entry_point),
    ensures
        step_status(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == HV_EINVAL,
        apply_step(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == s,
{}

/// Theorem 4 (two-state scrub-before-reuse): A successful `LoadElf` implies the
/// pre-state slot was `ReadyToLoad`, `!scrub_required`, off-core, bounce-quiesced,
/// scrubbed context, clean backing memory, no address space, and no TLB entries.
pub proof fn theorem_load_elf_requires_clean_prestate(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
    entry_point: u64,
    initial_rsp: u64,
    pre_checks_ok: bool,
    post_mutation_ok: bool,
    rollback_tlb_ok: bool,
    rollback_scrub_ok: bool,
)
    requires
        s.wf(),
        step_status(s, Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        }) == HV_OK,
    ensures ({
        let slot = s.slots[target];
        let core_id = s.map.agent_core(target);
        slot.state == LifecycleSlotState::ReadyToLoad
            && !slot.scrub_required
            && !s.is_partition_on_core(core_id, target)
            && slot.bounce_quiesced()
            && slot.ctx.is_scrubbed()
            && slot.backing_clean()
            && !s.spaces.contains_key(target)
            && s.agent_doorbells_clear(target)
            && s.agent_snap_acks_clear(target)
            && s.agent_tlb_clear(target)
    }),
{}

proof fn lemma_running_origin_lifecycle(s: HvState, st: Step, pid: u16)
    requires
        s.wf(),
        s.slots.contains_key(pid),
        s.slots[pid].state != LifecycleSlotState::Running,
        apply_step(s, st).slots[pid].state == LifecycleSlotState::Running,
        match st {
            Step::Stop { .. } | Step::Scrub { .. } | Step::LoadElf { .. }
            | Step::Start { .. } | Step::MarkFaulted { .. } => true,
            _ => false,
        },
    ensures
        match st {
            Step::Start { caller_id, target } =>
                caller_id == PARTITION_ZERO_ID
                    && target == pid
                    && !s.slots[pid].scrub_required
                    && (s.slots[pid].state == LifecycleSlotState::Loaded
                        || s.slots[pid].state == LifecycleSlotState::Stopped),
            _ => false,
        },
{}

proof fn lemma_running_origin_other(s: HvState, st: Step, pid: u16)
    requires
        s.wf(),
        s.slots.contains_key(pid),
        s.slots[pid].state != LifecycleSlotState::Running,
        match st {
            Step::Stop { .. } | Step::Scrub { .. } | Step::LoadElf { .. }
            | Step::Start { .. } | Step::MarkFaulted { .. } => false,
            _ => true,
        },
    ensures
        apply_step(s, st).slots[pid].state == s.slots[pid].state,
{
    match st {
        Step::HypercallGate { .. }
        | Step::QueryState { .. }
        | Step::PollSnapCommitAcks { .. }
        | Step::ConsumeDoorbell { .. }
        | Step::AgentRaiseDoorbell { .. }
        | Step::AgentSnapCommitAck { .. }
        | Step::AgentMapUserLeaf { .. }
        | Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. }
        | Step::ScheduleRotate { .. } => {}
        Step::InjectAgentEvent { .. }
        | Step::AgentSetEventConfig { .. }
        | Step::AgentPollOrHalt { .. }
        | Step::BounceStart { .. }
        | Step::BounceComplete { .. }
        | Step::BounceQuarantine { .. } => {}
        _ => {}
    }
}

/// Theorem 5 (two-state state-machine order): A slot can transition into
/// `Running` only via `Start` from `Loaded` or clean (`!scrub_required`) `Stopped`.
/// `Faulted` can never become `Running` without first passing through `Scrub`.
pub proof fn theorem_running_origin(s: HvState, st: Step, pid: u16)
    requires
        s.wf(),
        s.slots.contains_key(pid),
        s.slots[pid].state != LifecycleSlotState::Running,
        apply_step(s, st).slots[pid].state == LifecycleSlotState::Running,
    ensures
        match st {
            Step::Start { caller_id, target } =>
                caller_id == PARTITION_ZERO_ID
                    && target == pid
                    && !s.slots[pid].scrub_required
                    && (s.slots[pid].state == LifecycleSlotState::Loaded
                        || s.slots[pid].state == LifecycleSlotState::Stopped),
            _ => false,
        },
{
    match st {
        Step::Stop { .. } | Step::Scrub { .. } | Step::LoadElf { .. }
        | Step::Start { .. } | Step::MarkFaulted { .. } => {
            lemma_running_origin_lifecycle(s, st, pid);
        }
        _ => {
            lemma_running_origin_other(s, st, pid);
        }
    }
}

/// Theorem 5b: `Faulted` blocks `LoadElf`, `Start`, and `Scrub` directly (must `Stop` first).
pub proof fn theorem_faulted_blocks_direct_reuse(
    s: HvState,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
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
        s.slots[target].state == LifecycleSlotState::Faulted,
    ensures
        step_status(s, Step::LoadElf {
            caller_id: PARTITION_ZERO_ID, target, root_frame, kernel_leaves,
            entry_point, initial_rsp, pre_checks_ok, post_mutation_ok,
            rollback_tlb_ok, rollback_scrub_ok,
        }) == HV_EBUSY,
        step_status(s, Step::Start { caller_id: PARTITION_ZERO_ID, target }) == HV_EBUSY,
        step_status(s, Step::Scrub {
            caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
        }) == HV_EINVAL,
{}

// ---------------------------------------------------------------------------
// 10. Inductive preservation of `HvState::wf` (fast factored proofs)
// ---------------------------------------------------------------------------

proof fn lemma_destroy_space_preserves_wf_core(s: HvState, target: u16)
    requires
        s.wf(),
        s.map.has_agent(target),
        !s.is_partition_on_core(s.map.agent_core(target), target),
    ensures ({
        let s2 = destroy_space_after_shootdown(s, target);
        s2.map == s.map
            && s2.slots == s.slots
            && s2.schedulers == s.schedulers
            && s2.active_user == s.active_user
            && !s2.spaces.contains_key(target)
            && s2.agent_tlb_clear(target)
            && s2.wf_spaces()
            && s2.wf_pt_owner()
            && s2.wf_tlb()
            && (forall|pid: u16| pid != target && #[trigger] s.spaces.contains_key(pid)
                ==> s2.spaces.contains_key(pid) && s2.spaces[pid] == s.spaces[pid])
            && (forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag)
                ==> s.tlb_on(c).contains(tag))
    }),
{
    let s2 = destroy_space_after_shootdown(s, target);
    if s.spaces.contains_key(target) {
        let target_core = s.map.agent_core(target);
        let sp = s.spaces[target];
        lemma_free_pt_frames_spec(s.pt_owner, target);
        assert forall|c: u16, tag: TlbTag|
            #[trigger] s2.tlb_on(c).contains(tag)
            implies tag.owner_pid != target && s.tlb_on(c).contains(tag)
        by {
            lemma_flush_pcids_spec(s.tlb, target_core, sp, c, tag);
            assert(s.tlb_on(c).contains(tag));
            if tag.owner_pid == target {
                assert(c == target_core);
                assert(sp.has_asid(tag.pcid));
            }
        };
        assert(s2.agent_tlb_clear(target));
        assert(s2.wf_spaces());
        assert(s2.wf_pt_owner()) by {
            assert forall|frame: u64| s2.pt_owner.contains_key(frame) implies {
                let (pid, asid) = #[trigger] s2.pt_owner[frame];
                s2.spaces.contains_key(pid)
                    && s2.spaces[pid].has_asid(asid)
                    && s2.spaces[pid].root_frame(asid) == frame
            } by {
                assert(s.pt_owner.contains_key(frame));
                assert(s.pt_owner[frame].0 != target);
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
                let frame = s.spaces[pid].root_frame(asid);
                assert(s.pt_owner.contains_key(frame));
                assert(s.pt_owner[frame] == (pid, asid));
            };
        };
        assert(s2.wf_tlb()) by {
            assert forall|c: u16, tag: TlbTag|
                #[trigger] s2.tlb_on(c).contains(tag)
                implies {
                    s2.map.has_agent(tag.owner_pid)
                        && c == s2.map.agent_core(tag.owner_pid)
                        && s2.spaces.contains_key(tag.owner_pid)
                        && s2.spaces[tag.owner_pid].has_asid(tag.pcid)
                        && s2.spaces[tag.owner_pid].root_frame(tag.pcid) == tag.pt_frame
                        && s2.pt_owner.contains_key(tag.pt_frame)
                        && s2.pt_owner[tag.pt_frame] == (tag.owner_pid, tag.pcid)
                        && s2.map.partitions[tag.owner_pid].hpa.contains(tag.hpa)
                }
            by {
                assert(s.tlb_on(c).contains(tag));
                assert(tag.owner_pid != target);
                assert(s.pt_owner.contains_key(tag.pt_frame));
                assert(s.pt_owner[tag.pt_frame].0 == tag.owner_pid);
            };
        };
    } else {
        assert forall|c: u16, tag: TlbTag|
            #[trigger] s2.tlb_on(c).contains(tag)
            implies tag.owner_pid != target
        by {
            assert(s.spaces.contains_key(tag.owner_pid));
        };
    }
}

proof fn lemma_wf_slot_states_via_frame(
    s: HvState,
    s2: HvState,
    target: u16,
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
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) ==> {
            s2.sched_on(s2.map.agent_core(pid)).is_registered(pid)
                == s.sched_on(s.map.agent_core(pid)).is_registered(pid)
            && s2.sched_on(s2.map.agent_core(pid)).is_halted(pid)
                == s.sched_on(s.map.agent_core(pid)).is_halted(pid)
            && s2.is_partition_on_core(s2.map.agent_core(pid), pid)
                == s.is_partition_on_core(s.map.agent_core(pid), pid)
        },
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) ==> {
            (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
                && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
                && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
        },
        s2.slot_state_ok(target),
    ensures s2.wf_slot_states(),
{
    assert forall|pid: u16| #[trigger] s2.slots.contains_key(pid) implies s2.slot_state_ok(pid) by {
        if pid != target {
            assert(s.slots.contains_key(pid));
            assert(s.slot_state_ok(pid));
        }
    };
}

proof fn lemma_step_tlb_subset_frame(s: HvState, s2: HvState)
    requires
        s.wf_tlb(),
        s2.map == s.map,
        s2.tlb == s.tlb,
        s2.spaces == s.spaces,
        s2.pt_owner == s.pt_owner,
    ensures s2.wf_tlb(),
{
    assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies s.tlb_on(c).contains(tag) by {};
}

proof fn lemma_schedulers_frame_unchanged(s: HvState, s2: HvState, target: u16)
    requires
        s.wf_schedulers(),
        s.wf_slots_match_map(),
        s2.map == s.map,
        s2.schedulers == s.schedulers,
        forall|c: u16| #[trigger] s.sched_on(c).registered.contains_key(target) ==> false,
        forall|pid: u16| pid != target && #[trigger] s.spaces.contains_key(pid)
            ==> s2.spaces.contains_key(pid) && s2.spaces[pid] == s.spaces[pid],
        forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid)
            ==> s2.slots.contains_key(pid) && s2.slots[pid] == s.slots[pid],
    ensures s2.wf_schedulers(),
{
    assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
    assert forall|c: u16, pid: u16|
        #[trigger] s2.sched_on(c).registered.contains_key(pid)
        implies {
            s2.map.has_agent(pid)
                && s2.map.agent_core(pid) == c
                && s2.spaces.contains_key(pid)
                && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Stopped
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        }
    by {
        assert(s.sched_on(c).registered.contains_key(pid));
        assert(pid != target);
        assert(s.map.has_agent(pid));
        assert(s.slots.contains_key(pid));
    };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.slots[pid].state == LifecycleSlotState::Running
            || s2.slots[pid].state == LifecycleSlotState::Quiescing
            || s2.slots[pid].state == LifecycleSlotState::Faulted
    } by {
        assert(s.sched_on(c).wf());
        assert(s.sched_current_on(c).is_some());
        let pid = s.sched_current_on(c).unwrap();
        assert(s.sched_on(c).registered.contains_key(pid));
        assert(pid != target);
    };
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
        assert(s.slots.contains_key(pid));
    };
}

proof fn lemma_wf_doorbell_tlb_eq(s: HvState, s2: HvState, target: u16)
    requires
        s2.doorbells == s.doorbells,
        s2.snap_acks == s.snap_acks,
        s2.tlb == s.tlb,
    ensures
        forall|pid: u16| pid != target ==> {
            (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
                && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
                && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
        },
{
    assert forall|pid: u16| pid != target implies {
        (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
            && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
            && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
    } by {
        if s.agent_doorbells_clear(pid) {
            assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
        }
        if s.agent_snap_acks_clear(pid) {
            assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
        }
        if s.agent_tlb_clear(pid) {
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                assert(s.tlb_on(c).contains(tag));
            };
        }
    };
}

proof fn lemma_step_scrub_wf(
    s: HvState,
    caller_id: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
)
    requires s.wf(),
    ensures apply_step(s, Step::Scrub { caller_id, target, shootdown_ok, scrub_fail }).wf(),
{
    let st = Step::Scrub { caller_id, target, shootdown_ok, scrub_fail };
    let (status, s2) = step_exec(s, st);
    if status == HV_EPERM || status == HV_EINVAL || status == HV_EBUSY {
        assert(s2 == s);
        return;
    }
    let slot = s.slots[target];
    let core_id = s.map.agent_core(target);
    let sc = s.sched_on(core_id);
    lemma_sched_ops_preserve_wf(sc, target);
    assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
        assert(s.map.agent_core(s.active_user_on(c)) == c);
    };
    let s1 = HvState {
        slots: s.slots.insert(
            target,
            SlotEntry {
                state: LifecycleSlotState::Scrubbing,
                scrub_required: true,
                loaded: None,
                halted_flag: true,
                pending_events: 0,
                poll_active: false,
                ..slot
            },
        ),
        schedulers: s.schedulers.insert(core_id, sc.unregister(target)),
        doorbells: clear_agent_doorbells(s.doorbells, target),
        snap_acks: clear_agent_snap_acks(s.snap_acks, target),
        ..s
    };
    assert(s1.slots.dom() =~= s.slots.dom());
    assert(s1.wf_slots_match_map());
    assert(s1.wf_spaces());
    assert(s1.wf_pt_owner());
    lemma_step_tlb_subset_frame(s, s1);
    lemma_active_user_frame(s, s1, target);
    assert forall|c: u16| #[trigger] s1.sched_on(c).wf() by {
        if c == core_id { assert(sc.unregister(target).wf()); } else { assert(s.sched_on(c).wf()); }
    };
    assert forall|c: u16, pid: u16| #[trigger] s1.sched_on(c).registered.contains_key(pid) implies {
        s1.map.has_agent(pid) && s1.map.agent_core(pid) == c
            && s1.spaces.contains_key(pid) && s1.spaces[pid].has_kernel_root
            && (s1.slots[pid].state == LifecycleSlotState::Running
                || s1.slots[pid].state == LifecycleSlotState::Quiescing
                || s1.slots[pid].state == LifecycleSlotState::Stopped
                || s1.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        if c == core_id {
            assert(pid != target);
            assert(sc.registered.contains_key(pid));
        } else {
            assert(s.sched_on(c).registered.contains_key(pid));
            if pid == target { assert(s.map.agent_core(target) == c); }
        }
    };
    assert forall|c: u16| s1.sched_current_on(c).is_some() implies {
        let pid = s1.sched_current_on(c).unwrap();
        s1.slots[pid].state == LifecycleSlotState::Running
            || s1.slots[pid].state == LifecycleSlotState::Quiescing
            || s1.slots[pid].state == LifecycleSlotState::Faulted
    } by {
        if c == core_id {
            assert(sc.current != Some(target));
            let pid = s1.sched_current_on(core_id).unwrap();
            assert(sc.current == Some(pid));
            assert(s.sched_current_on(core_id).is_some());
        } else {
            assert(s.sched_current_on(c).is_some());
            assert(s.sched_current_on(c).unwrap() != target);
        }
    };
    assert(s1.wf_schedulers());
    assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
        (s.agent_doorbells_clear(pid) ==> s1.agent_doorbells_clear(pid))
            && (s.agent_snap_acks_clear(pid) ==> s1.agent_snap_acks_clear(pid))
            && (s.agent_tlb_clear(pid) ==> s1.agent_tlb_clear(pid))
    } by {
        if s.agent_doorbells_clear(pid) {
            assert forall|w: u16| s1.doorbell_of(w, pid) == 0u32 by {
                lemma_clear_doorbells_preserves_other(s.doorbells, target, w, pid);
                assert(s.doorbell_of(w, pid) == 0u32);
            };
        }
        if s.agent_snap_acks_clear(pid) {
            assert forall|w: u16| s1.snap_ack_of(w, pid) == 0u32 by {
                lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, pid);
                assert(s.snap_ack_of(w, pid) == 0u32);
            };
        }
        if s.agent_tlb_clear(pid) {
            assert forall|c: u16, tag: TlbTag| #[trigger] s1.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                assert(s.tlb_on(c).contains(tag));
            };
        }
    };
    assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
        s1.sched_on(s1.map.agent_core(pid)).is_registered(pid)
            == s.sched_on(s.map.agent_core(pid)).is_registered(pid)
        && s1.sched_on(s1.map.agent_core(pid)).is_halted(pid)
            == s.sched_on(s.map.agent_core(pid)).is_halted(pid)
        && s1.is_partition_on_core(s1.map.agent_core(pid), pid)
            == s.is_partition_on_core(s.map.agent_core(pid), pid)
    } by {
        if s.map.agent_core(pid) == core_id {
            assert(s1.sched_current_on(core_id) == s.sched_current_on(core_id));
        }
    };
    assert(!s1.sched_on(core_id).is_registered(target));
    assert(!s1.is_partition_on_core(core_id, target));
    assert(s1.slot_state_ok(target));
    lemma_wf_slot_states_via_frame(s, s1, target);
    assert(s1.wf());

    if !shootdown_ok {
        assert(s2 == s1);
        return;
    }

    lemma_destroy_space_preserves_wf_core(s1, target);
    let s_dest = destroy_space_after_shootdown(s1, target);
    assert(s2.spaces == s_dest.spaces);
    assert(s2.pt_owner == s_dest.pt_owner);
    assert(s2.tlb == s_dest.tlb);
    assert(s2.schedulers == s1.schedulers);
    assert(s2.active_user == s1.active_user);
    assert(s2.slots.dom() =~= s1.slots.dom());
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies s_dest.tlb_on(c).contains(tag) by {};
    assert(s2.wf_tlb());
    assert(s2.agent_tlb_clear(target));
    assert forall|w: u16| s2.doorbell_of(w, target) == 0u32 by {
        lemma_clear_doorbells_target_zero(s.doorbells, target, w);
    };
    assert forall|w: u16| s2.snap_ack_of(w, target) == 0u32 by {
        lemma_clear_snap_acks_target_zero(s.snap_acks, target, w);
    };
    assert(s2.agent_doorbells_clear(target));
    assert(s2.agent_snap_acks_clear(target));
    assert(!s2.spaces.contains_key(target));
    assert(!s2.sched_on(core_id).is_registered(target));
    assert(!s2.is_partition_on_core(core_id, target));
    lemma_schedulers_frame_unchanged(s1, s2, target);
    lemma_active_user_frame(s1, s2, target);
    assert forall|pid: u16| pid != target && #[trigger] s1.slots.contains_key(pid) implies {
        (s1.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
            && (s1.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
            && (s1.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
    } by {
        if s1.agent_doorbells_clear(pid) {
            assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s1.doorbell_of(w, pid) == 0u32); };
        }
        if s1.agent_snap_acks_clear(pid) {
            assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s1.snap_ack_of(w, pid) == 0u32); };
        }
        if s1.agent_tlb_clear(pid) {
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                assert(s_dest.tlb_on(c).contains(tag));
                assert(s1.tlb_on(c).contains(tag));
            };
        }
    };
    assert forall|pid: u16| pid != target && #[trigger] s1.slots.contains_key(pid) implies {
        s2.sched_on(s2.map.agent_core(pid)).is_registered(pid)
            == s1.sched_on(s1.map.agent_core(pid)).is_registered(pid)
        && s2.sched_on(s2.map.agent_core(pid)).is_halted(pid)
            == s1.sched_on(s1.map.agent_core(pid)).is_halted(pid)
        && s2.is_partition_on_core(s2.map.agent_core(pid), pid)
            == s1.is_partition_on_core(s1.map.agent_core(pid), pid)
    } by {};
    assert(s2.slot_state_ok(target));
    lemma_wf_slot_states_via_frame(s1, s2, target);
}

proof fn lemma_step_load_elf_wf(
    s: HvState,
    caller_id: u16,
    target: u16,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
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
                caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
                pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
            },
        ).wf(),
{
    lemma_bit_consts();
    let st = Step::LoadElf {
        caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
        pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
    };
    let (status, s2) = step_exec(s, st);
    if status != HV_OK && status != HV_EIO {
        assert(s2 == s);
        return;
    }
    let slot = s.slots[target];
    let slice = s.map.partitions[target];
    let core_id = slice.core_id;
    let after_init = HvState {
        spaces: s.spaces.insert(target, AgentSpaceModel::with_kernel_leaves(root_frame, kernel_leaves)),
        pt_owner: s.pt_owner.insert(root_frame, (target, KERNEL_ASID)),
        ..s
    };
    assert(after_init.spaces[target].wf(slice.hpa, s.map.pt_pool)) by {
        assert forall|asid: u16, l: LeafEntry|
            after_init.spaces[target].leaves.contains_key(asid)
                && #[trigger] after_init.spaces[target].leaves[asid].contains(l)
            implies after_init.spaces[target].has_asid(asid) && l.confined_to(slice.hpa)
        by {
            assert(asid == KERNEL_ASID);
            let prot = choose|p: KernelProt| l.is_kernel_leaf_for(slice.hpa, p);
            assert(l.is_kernel_leaf_for(slice.hpa, prot));
        };
    };
    assert(after_init.wf_spaces());
    assert(after_init.wf_pt_owner()) by {
        assert forall|pid: u16, asid: u16|
            after_init.spaces.contains_key(pid) && #[trigger] after_init.spaces[pid].has_asid(asid)
            implies {
                let f = after_init.spaces[pid].root_frame(asid);
                after_init.pt_owner.contains_key(f) && after_init.pt_owner[f] == (pid, asid)
            }
        by {
            if pid == target { assert(asid == KERNEL_ASID); }
        };
    };
    assert(after_init.wf_tlb()) by {
        assert forall|c: u16, tag: TlbTag| #[trigger] after_init.tlb_on(c).contains(tag) implies {
            after_init.map.has_agent(tag.owner_pid)
                && c == after_init.map.agent_core(tag.owner_pid)
                && after_init.spaces.contains_key(tag.owner_pid)
                && after_init.spaces[tag.owner_pid].has_asid(tag.pcid)
                && after_init.spaces[tag.owner_pid].root_frame(tag.pcid) == tag.pt_frame
                && after_init.pt_owner.contains_key(tag.pt_frame)
                && after_init.pt_owner[tag.pt_frame] == (tag.owner_pid, tag.pcid)
                && after_init.map.partitions[tag.owner_pid].hpa.contains(tag.hpa)
        } by {
            assert(s.tlb_on(c).contains(tag));
            assert(tag.owner_pid != target);
            assert(tag.pt_frame != root_frame);
        };
    };
    assert(!s.sched_on(core_id).registered.contains_key(target));
    assert forall|c: u16| #[trigger] s.sched_on(c).registered.contains_key(target) implies false by {
        assert(s.map.agent_core(target) == c);
    };
    assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
        assert(s.map.agent_core(s.active_user_on(c)) == c);
    };

    if post_mutation_ok {
        assert(s2.spaces == after_init.spaces);
        assert(s2.pt_owner == after_init.pt_owner);
        lemma_step_tlb_subset_frame(after_init, s2);
        lemma_schedulers_frame_unchanged(s, s2, target);
        lemma_active_user_frame(s, s2, target);
        lemma_wf_doorbell_tlb_eq(s, s2, target);
        assert(s2.wf_slots_match_map());
        assert(s2.slot_state_ok(target));
        lemma_wf_slot_states_via_frame(s, s2, target);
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
                    assert(s.spaces.contains_key(s.pt_owner[f].0));
                }
            };
        };
        assert(s2.spaces == s.spaces);
        assert(s2.pt_owner == s.pt_owner);
        let sp = AgentSpaceModel::with_kernel_leaves(root_frame, kernel_leaves);
        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies s.tlb_on(c).contains(tag) && tag.owner_pid != target by {
            lemma_flush_pcids_spec(s.tlb, core_id, sp, c, tag);
            assert(s.tlb_on(c).contains(tag));
            assert(s.spaces.contains_key(tag.owner_pid));
        };
        assert(s2.agent_tlb_clear(target));
        assert(s2.wf_tlb());
        assert(s2.wf_spaces());
        assert(s2.wf_pt_owner());
        lemma_schedulers_frame_unchanged(s, s2, target);
        lemma_active_user_frame(s, s2, target);
        assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
            (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
                && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
                && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
        } by {
            if s.agent_doorbells_clear(pid) {
                assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
            }
            if s.agent_snap_acks_clear(pid) {
                assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
            }
            if s.agent_tlb_clear(pid) {
                assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                    assert(s.tlb_on(c).contains(tag));
                };
            }
        };
        assert(s2.wf_slots_match_map());
        if rollback_scrub_ok {
            assert forall|w: u16| s2.doorbell_of(w, target) == 0u32 by { assert(s.doorbell_of(w, target) == 0u32); };
            assert forall|w: u16| s2.snap_ack_of(w, target) == 0u32 by { assert(s.snap_ack_of(w, target) == 0u32); };
        }
        assert(s2.slot_state_ok(target));
        lemma_wf_slot_states_via_frame(s, s2, target);
    } else {
        assert(s2.spaces == after_init.spaces);
        assert(s2.pt_owner == after_init.pt_owner);
        lemma_step_tlb_subset_frame(after_init, s2);
        lemma_schedulers_frame_unchanged(s, s2, target);
        lemma_active_user_frame(s, s2, target);
        lemma_wf_doorbell_tlb_eq(s, s2, target);
        assert(s2.wf_slots_match_map());
        assert(s2.slot_state_ok(target));
        lemma_wf_slot_states_via_frame(s, s2, target);
    }
}

proof fn lemma_step_start_wf(s: HvState, caller_id: u16, target: u16)
    requires s.wf(),
    ensures apply_step(s, Step::Start { caller_id, target }).wf(),
{
    lemma_bit_consts();
    let (status, s2) = step_exec(s, Step::Start { caller_id, target });
    if status != HV_OK {
        assert(s2 == s);
        return;
    }
    let slot = s.slots[target];
    let core_id = s.map.agent_core(target);
    let sc = s.sched_on(core_id);
    lemma_sched_ops_preserve_wf(sc, target);
    let sc2 = if slot.state == LifecycleSlotState::Loaded {
        lemma_sched_ops_preserve_wf(sc.unregister(target), target);
        sc.unregister(target).register(target)
    } else if sc.is_registered(target) {
        sc.mark_runnable(target)
    } else {
        sc.register(target)
    };
    assert(sc2.wf());
    assert(sc2.is_registered(target));
    assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
        assert(s.map.agent_core(s.active_user_on(c)) == c);
    };
    lemma_step_tlb_subset_frame(s, s2);
    lemma_active_user_frame(s, s2, target);
    assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by {
        if c == core_id { assert(sc2.wf()); } else { assert(s.sched_on(c).wf()); }
    };
    assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Stopped
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        if c == core_id {
            if pid != target { assert(sc.registered.contains_key(pid)); }
        } else {
            assert(s.sched_on(c).registered.contains_key(pid));
            if pid == target { assert(s.map.agent_core(target) == c); }
        }
    };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.slots[pid].state == LifecycleSlotState::Running
            || s2.slots[pid].state == LifecycleSlotState::Quiescing
            || s2.slots[pid].state == LifecycleSlotState::Faulted
    } by {
        if c == core_id {
            let pid = s2.sched_current_on(core_id).unwrap();
            assert(s2.sched_on(core_id).registered.contains_key(pid));
            assert(s2.slots.contains_key(pid));
            if pid != target {
                assert(sc2.current == Some(pid));
                assert(sc.current == Some(pid));
                assert(s.sched_current_on(core_id).is_some());
            }
        } else {
            assert(s.sched_current_on(c).is_some());
            assert(s.sched_current_on(c).unwrap() != target);
        }
    };
    assert(s2.wf_schedulers());
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
        (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
            && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
            && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
    } by {
        if s.agent_doorbells_clear(pid) {
            assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by {
                if slot.state == LifecycleSlotState::Loaded {
                    lemma_clear_doorbells_preserves_other(s.doorbells, target, w, pid);
                }
                assert(s.doorbell_of(w, pid) == 0u32);
            };
        }
        if s.agent_snap_acks_clear(pid) {
            assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by {
                if slot.state == LifecycleSlotState::Loaded {
                    lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, pid);
                }
                assert(s.snap_ack_of(w, pid) == 0u32);
            };
        }
        if s.agent_tlb_clear(pid) {
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                assert(s.tlb_on(c).contains(tag));
            };
        }
    };
    assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
        s2.sched_on(s2.map.agent_core(pid)).is_registered(pid)
            == s.sched_on(s.map.agent_core(pid)).is_registered(pid)
        && s2.sched_on(s2.map.agent_core(pid)).is_halted(pid)
            == s.sched_on(s.map.agent_core(pid)).is_halted(pid)
        && s2.is_partition_on_core(s2.map.agent_core(pid), pid)
            == s.is_partition_on_core(s.map.agent_core(pid), pid)
    } by {
        if s.map.agent_core(pid) == core_id {
            assert(s.slots[target].state != LifecycleSlotState::Running);
            if sc.current.is_some() {
                assert(sc2.current == sc.current);
            } else {
                assert(sc2.current == Some(target));
            }
        }
    };
    assert(s2.slot_state_ok(target));
    lemma_wf_slot_states_via_frame(s, s2, target);
}

proof fn lemma_step_stop_wf(s: HvState, caller_id: u16, caller_core: u16, target: u16)
    requires s.wf(),
    ensures apply_step(s, Step::Stop { caller_id, caller_core, target }).wf(),
{
    let (status, s2) = step_exec(s, Step::Stop { caller_id, caller_core, target });
    if status == HV_EPERM || status == HV_EINVAL {
        assert(s2 == s);
        return;
    }
    let core_id = s.map.agent_core(target);
    let sc = s.sched_on(core_id);
    lemma_step_tlb_subset_frame(s, s2);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    lemma_wf_doorbell_tlb_eq(s, s2, target);

    if status == HV_EBUSY {
        assert(s2.slots[target].state == LifecycleSlotState::Quiescing);
        assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
        assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
            s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Stopped
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        } by {
            assert(s.sched_on(c).registered.contains_key(pid));
        };
        assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
            let pid = s2.sched_current_on(c).unwrap();
            s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted
        } by {
            assert(s.sched_on(c).wf());
            assert(s.sched_current_on(c).is_some());
            let pid = s.sched_current_on(c).unwrap();
            assert(s.sched_on(c).registered.contains_key(pid));
            assert(s.slots.contains_key(pid));
        };
        assert(s2.wf_schedulers());
        assert forall|c: u16| s2.active_user_on(c) != 0 implies {
            let pid = s2.active_user_on(c);
            s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        } by {
            assert(s.active_user_on(c) != 0);
        };
        assert(s2.slot_state_ok(target));
        lemma_wf_slot_states_via_frame(s, s2, target);
    } else {
        lemma_sched_ops_preserve_wf(sc, target);
        assert forall|c: u16| s.active_user_on(c) != 0 implies s.active_user_on(c) != target by {
            assert(s.map.agent_core(s.active_user_on(c)) == c);
        };
        lemma_active_user_frame(s, s2, target);
        assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by {
            if c == core_id { assert(sc.mark_halted(target).wf()); } else { assert(s.sched_on(c).wf()); }
        };
        assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
            s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                && (s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Stopped
                    || s2.slots[pid].state == LifecycleSlotState::Faulted)
        } by {
            if c == core_id {
                assert(sc.registered.contains_key(pid));
            } else {
                assert(s.sched_on(c).registered.contains_key(pid));
                if pid == target { assert(s.map.agent_core(target) == c); }
            }
        };
        assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
            let pid = s2.sched_current_on(c).unwrap();
            s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted
        } by {
            assert(s.sched_on(c).wf());
            if c == core_id {
                let pid = s2.sched_current_on(core_id).unwrap();
                assert(sc.registered.contains_key(pid));
                assert(pid != target);
                assert(s.sched_current_on(core_id) == Some(pid));
            } else {
                assert(s.sched_current_on(c).is_some());
                let pid = s.sched_current_on(c).unwrap();
                assert(s.sched_on(c).registered.contains_key(pid));
                if pid == target { assert(s.map.agent_core(target) == c); }
                assert(pid != target);
            }
        };
        assert(s2.wf_schedulers());
        assert forall|pid: u16| pid != target && #[trigger] s.slots.contains_key(pid) implies {
            s2.sched_on(s2.map.agent_core(pid)).is_registered(pid)
                == s.sched_on(s.map.agent_core(pid)).is_registered(pid)
            && s2.sched_on(s2.map.agent_core(pid)).is_halted(pid)
                == s.sched_on(s.map.agent_core(pid)).is_halted(pid)
            && s2.is_partition_on_core(s2.map.agent_core(pid), pid)
                == s.is_partition_on_core(s.map.agent_core(pid), pid)
        } by {
            if s.map.agent_core(pid) == core_id {
                assert(sc.current != Some(target));
                assert(s2.sched_current_on(core_id) == sc.current);
            }
        };
        assert(s2.slot_state_ok(target));
        lemma_wf_slot_states_via_frame(s, s2, target);
    }
}

proof fn lemma_step_map_leaf_wf(
    s: HvState,
    agent: u16,
    asid: u16,
    pt_frame: u64,
    leaf: LeafEntry,
)
    requires s.wf(),
    ensures apply_step(s, Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf }).wf(),
{
    let (status, s2) = step_exec(s, Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf });
    if status != HV_OK {
        assert(s2 == s);
        return;
    }
    let slice = s.map.partitions[agent];
    let sp = s.spaces[agent];
    assert(sp.wf(slice.hpa, s.map.pt_pool));
    assert(s2.spaces[agent].wf(slice.hpa, s.map.pt_pool)) by {
        if !sp.user_roots.contains_key(asid) {
            if sp.has_kernel_root {
                assert(sp.has_asid(KERNEL_ASID));
                assert(s.pt_owner.contains_key(sp.kernel_root_frame));
                assert(pt_frame != sp.kernel_root_frame);
            }
            assert forall|a1: u16| sp.user_roots.contains_key(a1) implies (#[trigger] sp.user_roots[a1]) != pt_frame by {
                let _f = sp.user_roots[a1];
                assert(sp.has_asid(a1));
                assert(s.pt_owner.contains_key(sp.user_roots[a1]));
            };
        }
    };
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner()) by {
        assert forall|pid: u16, a: u16|
            s2.spaces.contains_key(pid) && #[trigger] s2.spaces[pid].has_asid(a)
            implies {
                let frame = s2.spaces[pid].root_frame(a);
                s2.pt_owner.contains_key(frame) && s2.pt_owner[frame] == (pid, a)
            }
        by {
            if pid == agent && a == asid {
                assert(s2.pt_owner.contains_key(pt_frame));
            } else {
                assert(s.spaces.contains_key(pid));
                assert(s.spaces[pid].has_asid(a));
                let frame = s.spaces[pid].root_frame(a);
                assert(s.pt_owner.contains_key(frame));
                if sp.user_roots.contains_key(asid) {
                    assert(sp.has_asid(asid));
                    assert(sp.root_frame(asid) == pt_frame);
                    assert(s.pt_owner.contains_key(pt_frame));
                    assert(s.pt_owner[pt_frame] == (agent, asid));
                }
                assert(frame != pt_frame);
            }
        };
    };
    let core_id = slice.core_id;
    let new_tag = TlbTag { pcid: asid, pt_frame, owner_pid: agent, hpa: leaf.hpa };
    assert(s2.wf_tlb()) by {
        assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies {
            s2.map.has_agent(tag.owner_pid)
                && c == s2.map.agent_core(tag.owner_pid)
                && s2.spaces.contains_key(tag.owner_pid)
                && s2.spaces[tag.owner_pid].has_asid(tag.pcid)
                && s2.spaces[tag.owner_pid].root_frame(tag.pcid) == tag.pt_frame
                && s2.pt_owner.contains_key(tag.pt_frame)
                && s2.pt_owner[tag.pt_frame] == (tag.owner_pid, tag.pcid)
                && s2.map.partitions[tag.owner_pid].hpa.contains(tag.hpa)
        } by {
            if !(c == core_id && tag == new_tag) {
                assert(s.tlb_on(c).contains(tag));
                if sp.user_roots.contains_key(asid) {
                    assert(sp.has_asid(asid));
                    assert(sp.root_frame(asid) == pt_frame);
                    assert(s.pt_owner.contains_key(pt_frame));
                }
            }
        };
    };
    assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
    assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Stopped
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.sched_on(c).registered.contains_key(pid));
    };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.slots[pid].state == LifecycleSlotState::Running
            || s2.slots[pid].state == LifecycleSlotState::Quiescing
            || s2.slots[pid].state == LifecycleSlotState::Faulted
    } by {
        assert(s.sched_on(c).wf());
        assert(s.sched_current_on(c).is_some());
        let pid = s.sched_current_on(c).unwrap();
        assert(s.sched_on(c).registered.contains_key(pid));
        assert(s.slots.contains_key(pid));
    };
    assert(s2.wf_schedulers());
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by {
        assert(s.active_user_on(c) != 0);
    };
    assert(s2.wf_active_user());
    assert forall|pid: u16| pid != agent && #[trigger] s.slots.contains_key(pid) implies {
        (s.agent_doorbells_clear(pid) ==> s2.agent_doorbells_clear(pid))
            && (s.agent_snap_acks_clear(pid) ==> s2.agent_snap_acks_clear(pid))
            && (s.agent_tlb_clear(pid) ==> s2.agent_tlb_clear(pid))
    } by {
        if s.agent_doorbells_clear(pid) {
            assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
        }
        if s.agent_snap_acks_clear(pid) {
            assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
        }
        if s.agent_tlb_clear(pid) {
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by {
                if !(c == core_id && tag == new_tag) {
                    assert(s.tlb_on(c).contains(tag));
                }
            };
        }
    };
    assert(s2.slot_state_ok(agent));
    lemma_wf_slot_states_via_frame(s, s2, agent);
}

proof fn lemma_step_sched_misc_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::ScheduleRotate { .. }
            | Step::AgentEnterUserAsid { .. }
            | Step::AgentExitUserAsid { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let (status, s2) = step_exec(s, st);
    if status != HV_OK {
        assert(s2 == s);
        return;
    }
    lemma_step_tlb_subset_frame(s, s2);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    match st {
        Step::ScheduleRotate { core_id } => {
            let sc = s.sched_on(core_id);
            lemma_sched_ops_preserve_wf(sc, 0);
            assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by {
                if c == core_id { assert(sc.rotate().wf()); } else { assert(s.sched_on(c).wf()); }
            };
            assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
                s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Stopped
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by { assert(s.sched_on(c).registered.contains_key(pid)); };
            assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
                let pid = s2.sched_current_on(c).unwrap();
                s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted
            } by {
                assert(s.sched_on(c).wf());
                if c == core_id && sc.ready.len() > 0 && sc.current.is_some() {
                    let pid = sc.ready[0];
                    assert(sc.registered.contains_key(pid));
                    assert(sc.registered[pid] == SchedRunState::Runnable);
                    assert(s.slots.contains_key(pid));
                    assert(s.slot_state_ok(pid));
                    assert(s.slots[pid].state != LifecycleSlotState::Stopped);
                } else {
                    assert(s.sched_current_on(c).is_some());
                }
            };
            assert(s2.wf_schedulers());
            assert(s2.wf_active_user()) by {
                assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                    let pid = s2.active_user_on(c);
                    s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                        && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                        && (s2.slots[pid].state == LifecycleSlotState::Running
                            || s2.slots[pid].state == LifecycleSlotState::Quiescing
                            || s2.slots[pid].state == LifecycleSlotState::Faulted)
                } by { assert(s.active_user_on(c) != 0); };
            };
            assert forall|pid: u16| #[trigger] s2.slots.contains_key(pid) implies s2.slot_state_ok(pid) by {
                assert(s.slot_state_ok(pid));
                assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by { assert(s.tlb_on(c).contains(tag)); };
                if s.slots[pid].state == LifecycleSlotState::ReadyToLoad {
                    assert(!sc.is_registered(pid));
                }
            };
        }
        Step::AgentEnterUserAsid { agent } => {
            assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
            assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
                s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Stopped
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by { assert(s.sched_on(c).registered.contains_key(pid)); };
            assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
                let pid = s2.sched_current_on(c).unwrap();
                s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted
            } by { assert(s.sched_on(c).wf()); assert(s.sched_current_on(c).is_some()); };
            assert(s2.wf_schedulers());
            assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                let pid = s2.active_user_on(c);
                s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by {
                if c != s.map.agent_core(agent) || s2.active_user_on(c) != agent {
                    assert(s.active_user_on(c) != 0);
                }
            };
            assert forall|pid: u16| #[trigger] s2.slots.contains_key(pid) implies s2.slot_state_ok(pid) by {
                assert(s.slot_state_ok(pid));
                assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by { assert(s.tlb_on(c).contains(tag)); };
            };
        }
        Step::AgentExitUserAsid { .. } => {
            assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
            assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
                s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Stopped
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by { assert(s.sched_on(c).registered.contains_key(pid)); };
            assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
                let pid = s2.sched_current_on(c).unwrap();
                s2.slots[pid].state == LifecycleSlotState::Running
                    || s2.slots[pid].state == LifecycleSlotState::Quiescing
                    || s2.slots[pid].state == LifecycleSlotState::Faulted
            } by { assert(s.sched_on(c).wf()); assert(s.sched_current_on(c).is_some()); };
            assert(s2.wf_schedulers());
            assert forall|c: u16| s2.active_user_on(c) != 0 implies {
                let pid = s2.active_user_on(c);
                s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
                    && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
                    && (s2.slots[pid].state == LifecycleSlotState::Running
                        || s2.slots[pid].state == LifecycleSlotState::Quiescing
                        || s2.slots[pid].state == LifecycleSlotState::Faulted)
            } by { assert(s.active_user_on(c) != 0); };
            assert forall|pid: u16| #[trigger] s2.slots.contains_key(pid) implies s2.slot_state_ok(pid) by {
                assert(s.slot_state_ok(pid));
                assert forall|w: u16| s.agent_doorbells_clear(pid) implies s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
                assert forall|w: u16| s.agent_snap_acks_clear(pid) implies s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
                assert forall|c: u16, tag: TlbTag| s.agent_tlb_clear(pid) && #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by { assert(s.tlb_on(c).contains(tag)); };
            };
        }
        _ => {}
    }
}

proof fn lemma_wf_sched_and_active_unchanged(s: HvState, s2: HvState)
    requires
        s.wf(),
        s2.map == s.map,
        s2.schedulers == s.schedulers,
        s2.active_user == s.active_user,
        s2.spaces == s.spaces,
        s2.slots.dom() =~= s.slots.dom(),
        forall|pid: u16| #[trigger] s.slots.contains_key(pid)
            ==> s2.slots[pid].state == s.slots[pid].state,
    ensures
        s2.wf_schedulers(),
        s2.wf_active_user(),
{
    assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
    assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Stopped
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by { assert(s.sched_on(c).registered.contains_key(pid)); };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.slots[pid].state == LifecycleSlotState::Running
            || s2.slots[pid].state == LifecycleSlotState::Quiescing
            || s2.slots[pid].state == LifecycleSlotState::Faulted
    } by { assert(s.sched_on(c).wf()); assert(s.sched_current_on(c).is_some()); };
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by { assert(s.active_user_on(c) != 0); };
}

proof fn lemma_step_doorbell_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::PollSnapCommitAcks { .. }
            | Step::ConsumeDoorbell { .. }
            | Step::AgentRaiseDoorbell { .. }
            | Step::AgentSnapCommitAck { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let (status, s2) = step_exec(s, st);
    if status != HV_OK { assert(s2 == s); return; }
    lemma_step_tlb_subset_frame(s, s2);
    lemma_wf_sched_and_active_unchanged(s, s2);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert forall|pid: u16| #[trigger] s2.slots.contains_key(pid) implies s2.slot_state_ok(pid) by {
        assert(s.slot_state_ok(pid));
        if s.slots[pid].state == LifecycleSlotState::ReadyToLoad {
            assert forall|w: u16| s2.doorbell_of(w, pid) == 0u32 by { assert(s.doorbell_of(w, pid) == 0u32); };
            assert forall|w: u16| s2.snap_ack_of(w, pid) == 0u32 by { assert(s.snap_ack_of(w, pid) == 0u32); };
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != pid by { assert(s.tlb_on(c).contains(tag)); };
        }
    };
}

proof fn lemma_step_event_fault_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::InjectAgentEvent { .. } | Step::MarkFaulted { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let (status, s2) = step_exec(s, st);
    if status != HV_OK { assert(s2 == s); return; }
    let target = match st {
        Step::InjectAgentEvent { target, .. } => target,
        Step::MarkFaulted { target } => target,
        _ => 0,
    };
    lemma_step_tlb_subset_frame(s, s2);
    lemma_wf_doorbell_tlb_eq(s, s2, target);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert forall|c: u16| #[trigger] s2.sched_on(c).wf() by { assert(s.sched_on(c).wf()); };
    assert forall|c: u16, pid: u16| #[trigger] s2.sched_on(c).registered.contains_key(pid) implies {
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Stopped
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by { assert(s.sched_on(c).registered.contains_key(pid)); };
    assert forall|c: u16| s2.sched_current_on(c).is_some() implies {
        let pid = s2.sched_current_on(c).unwrap();
        s2.slots[pid].state == LifecycleSlotState::Running
            || s2.slots[pid].state == LifecycleSlotState::Quiescing
            || s2.slots[pid].state == LifecycleSlotState::Faulted
    } by { assert(s.sched_on(c).wf()); assert(s.sched_current_on(c).is_some()); };
    assert(s2.wf_schedulers());
    assert forall|c: u16| s2.active_user_on(c) != 0 implies {
        let pid = s2.active_user_on(c);
        s2.map.has_agent(pid) && s2.map.agent_core(pid) == c
            && s2.spaces.contains_key(pid) && s2.spaces[pid].has_kernel_root
            && (s2.slots[pid].state == LifecycleSlotState::Running
                || s2.slots[pid].state == LifecycleSlotState::Quiescing
                || s2.slots[pid].state == LifecycleSlotState::Faulted)
    } by { assert(s.active_user_on(c) != 0); };
    assert(s2.slot_state_ok(target)) by {
        assert(s.slot_state_ok(target));
        if s.slots[target].state == LifecycleSlotState::ReadyToLoad {
            assert forall|w: u16| s2.doorbell_of(w, target) == 0u32 by { assert(s.doorbell_of(w, target) == 0u32); };
            assert forall|w: u16| s2.snap_ack_of(w, target) == 0u32 by { assert(s.snap_ack_of(w, target) == 0u32); };
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != target by { assert(s.tlb_on(c).contains(tag)); };
        }
    };
    lemma_wf_slot_states_via_frame(s, s2, target);
}

proof fn lemma_step_cfg_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::AgentSetEventConfig { .. }
            | Step::AgentPollOrHalt { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let (status, s2) = step_exec(s, st);
    if status != HV_OK { assert(s2 == s); return; }
    let agent = match st {
        Step::AgentSetEventConfig { agent, .. }
        | Step::AgentPollOrHalt { agent, .. } => agent,
        _ => 0,
    };
    lemma_step_tlb_subset_frame(s, s2);
    lemma_wf_doorbell_tlb_eq(s, s2, agent);
    lemma_wf_sched_and_active_unchanged(s, s2);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert(s2.slot_state_ok(agent)) by {
        assert(s.slot_state_ok(agent));
        if s.slots[agent].state == LifecycleSlotState::ReadyToLoad {
            assert forall|w: u16| s2.doorbell_of(w, agent) == 0u32 by { assert(s.doorbell_of(w, agent) == 0u32); };
            assert forall|w: u16| s2.snap_ack_of(w, agent) == 0u32 by { assert(s.snap_ack_of(w, agent) == 0u32); };
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != agent by { assert(s.tlb_on(c).contains(tag)); };
        }
    };
    lemma_wf_slot_states_via_frame(s, s2, agent);
}

proof fn lemma_step_bounce_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::BounceStart { .. }
            | Step::BounceComplete { .. }
            | Step::BounceQuarantine { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    let (status, s2) = step_exec(s, st);
    if status != HV_OK { assert(s2 == s); return; }
    let agent = match st {
        Step::BounceStart { agent }
        | Step::BounceComplete { agent }
        | Step::BounceQuarantine { agent } => agent,
        _ => 0,
    };
    lemma_step_tlb_subset_frame(s, s2);
    lemma_wf_doorbell_tlb_eq(s, s2, agent);
    lemma_wf_sched_and_active_unchanged(s, s2);
    assert(s2.wf_slots_match_map());
    assert(s2.wf_spaces());
    assert(s2.wf_pt_owner());
    assert(s2.slot_state_ok(agent)) by {
        assert(s.slot_state_ok(agent));
        if s.slots[agent].state == LifecycleSlotState::ReadyToLoad {
            assert forall|w: u16| s2.doorbell_of(w, agent) == 0u32 by { assert(s.doorbell_of(w, agent) == 0u32); };
            assert forall|w: u16| s2.snap_ack_of(w, agent) == 0u32 by { assert(s.snap_ack_of(w, agent) == 0u32); };
            assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies tag.owner_pid != agent by { assert(s.tlb_on(c).contains(tag)); };
        }
    };
    lemma_wf_slot_states_via_frame(s, s2, agent);
}

proof fn lemma_step_bounce_cfg_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::AgentSetEventConfig { .. }
            | Step::AgentPollOrHalt { .. }
            | Step::BounceStart { .. }
            | Step::BounceComplete { .. }
            | Step::BounceQuarantine { .. } => true,
            _ => false,
        },
    ensures apply_step(s, st).wf(),
{
    match st {
        Step::AgentSetEventConfig { .. }
        | Step::AgentPollOrHalt { .. } => lemma_step_cfg_wf(s, st),
        _ => lemma_step_bounce_wf(s, st),
    }
}

proof fn lemma_step_misc_wf(s: HvState, st: Step)
    requires
        s.wf(),
        match st {
            Step::Stop { .. } | Step::Scrub { .. } | Step::LoadElf { .. }
            | Step::Start { .. } | Step::AgentMapUserLeaf { .. } => false,
            _ => true,
        },
    ensures apply_step(s, st).wf(),
{
    match st {
        Step::HypercallGate { .. } | Step::QueryState { .. } => {}
        Step::ScheduleRotate { .. }
        | Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. } => {
            lemma_step_sched_misc_wf(s, st);
        }
        Step::PollSnapCommitAcks { .. }
        | Step::ConsumeDoorbell { .. }
        | Step::AgentRaiseDoorbell { .. }
        | Step::AgentSnapCommitAck { .. } => {
            lemma_step_doorbell_wf(s, st);
        }
        Step::InjectAgentEvent { .. } | Step::MarkFaulted { .. } => {
            lemma_step_event_fault_wf(s, st);
        }
        Step::AgentSetEventConfig { .. }
        | Step::AgentPollOrHalt { .. }
        | Step::BounceStart { .. }
        | Step::BounceComplete { .. }
        | Step::BounceQuarantine { .. } => {
            lemma_step_bounce_cfg_wf(s, st);
        }
        _ => {}
    }
}

/// Master inductive preservation theorem over every transition `Step`.
pub proof fn theorem_step_preserves_wf(s: HvState, st: Step)
    requires s.wf(),
    ensures apply_step(s, st).wf(),
{
    match st {
        Step::Stop { caller_id, caller_core, target } =>
            lemma_step_stop_wf(s, caller_id, caller_core, target),
        Step::Scrub { caller_id, target, shootdown_ok, scrub_fail } =>
            lemma_step_scrub_wf(s, caller_id, target, shootdown_ok, scrub_fail),
        Step::LoadElf {
            caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        } => lemma_step_load_elf_wf(
            s, caller_id, target, root_frame, kernel_leaves, entry_point, initial_rsp,
            pre_checks_ok, post_mutation_ok, rollback_tlb_ok, rollback_scrub_ok,
        ),
        Step::Start { caller_id, target } =>
            lemma_step_start_wf(s, caller_id, target),
        Step::AgentMapUserLeaf { agent, asid, pt_frame, leaf } =>
            lemma_step_map_leaf_wf(s, agent, asid, pt_frame, leaf),
        _ => lemma_step_misc_wf(s, st),
    }
}

/// Trace-level inductive preservation of `HvState::wf`.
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

proof fn lemma_reload_count_monotone_lifecycle(s: HvState, st: Step, pid: u16)
    requires
        s.wf(),
        s.slots.contains_key(pid),
        match st {
            Step::LoadElf { .. } | Step::Scrub { .. } | Step::Stop { .. }
            | Step::Start { .. } | Step::MarkFaulted { .. } => true,
            _ => false,
        },
    ensures ({
        let s2 = apply_step(s, st);
        s2.slots.contains_key(pid)
            && s2.slots[pid].reload_count >= s.slots[pid].reload_count
            && (s2.slots[pid].reload_count > s.slots[pid].reload_count ==> match st {
                Step::LoadElf { target, post_mutation_ok, .. } =>
                    target == pid && post_mutation_ok
                        && s2.slots[pid].reload_count == s.slots[pid].reload_count + 1,
                _ => false,
            })
    }),
{}

proof fn lemma_reload_count_monotone_other(s: HvState, st: Step, pid: u16)
    requires
        s.wf(),
        s.slots.contains_key(pid),
        match st {
            Step::LoadElf { .. } | Step::Scrub { .. } | Step::Stop { .. }
            | Step::Start { .. } | Step::MarkFaulted { .. } => false,
            _ => true,
        },
    ensures ({
        let s2 = apply_step(s, st);
        s2.slots.contains_key(pid)
            && s2.slots[pid].reload_count == s.slots[pid].reload_count
    }),
{
    match st {
        Step::HypercallGate { .. }
        | Step::QueryState { .. }
        | Step::PollSnapCommitAcks { .. }
        | Step::ConsumeDoorbell { .. }
        | Step::AgentRaiseDoorbell { .. }
        | Step::AgentSnapCommitAck { .. }
        | Step::AgentMapUserLeaf { .. }
        | Step::AgentEnterUserAsid { .. }
        | Step::AgentExitUserAsid { .. }
        | Step::ScheduleRotate { .. } => {}
        Step::InjectAgentEvent { .. }
        | Step::AgentSetEventConfig { .. }
        | Step::AgentPollOrHalt { .. }
        | Step::BounceStart { .. }
        | Step::BounceComplete { .. }
        | Step::BounceQuarantine { .. } => {}
        _ => {}
    }
}

/// Monotonicity of `reload_count` across every step.
pub proof fn theorem_step_reload_count_monotone(s: HvState, st: Step, pid: u16)
    requires s.wf(), s.slots.contains_key(pid),
    ensures ({
        let s2 = apply_step(s, st);
        s2.slots.contains_key(pid)
            && s2.slots[pid].reload_count >= s.slots[pid].reload_count
            && (s2.slots[pid].reload_count > s.slots[pid].reload_count ==> match st {
                Step::LoadElf { target, post_mutation_ok, .. } =>
                    target == pid && post_mutation_ok
                        && s2.slots[pid].reload_count == s.slots[pid].reload_count + 1,
                _ => false,
            })
    }),
{
    match st {
        Step::LoadElf { .. } | Step::Scrub { .. } | Step::Stop { .. }
        | Step::Start { .. } | Step::MarkFaulted { .. } => {
            lemma_reload_count_monotone_lifecycle(s, st, pid);
        }
        _ => {
            lemma_reload_count_monotone_other(s, st, pid);
        }
    }
}

/// Sibling architectural non-interference across `Stop`, `Scrub`, `LoadElf`, and `Start`.
///
/// Note on `sched_current` and hardware TLB:
/// - If `target`'s core was **busy** (a sibling was `current`), `sched_current`
///   is preserved; if `target`'s core was **idle** (`current == None`), `Start`
///   immediately selects `target` (matching `scheduler.rs:559-560, 600-601`).
/// - Hardware `invpcid_single_context_on_core(core, asid)` flushes by `(core, pcid)`,
///   so on the same core, a sibling's TLB entries matching a flushed PCID may be
///   safely dropped (subset of `s.tlb_on(c)` — never creating stale/aliased entries),
///   while all other-core TLB entries and non-flushed PCIDs remain identical.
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
        let t_core = s.map.agent_core(target);
        s2.slots[sibling] == s.slots[sibling]
            && s2.spaces.contains_key(sibling) == s.spaces.contains_key(sibling)
            && (s.spaces.contains_key(sibling) ==> s2.spaces[sibling] == s.spaces[sibling])
            && (forall|w: u16| s2.doorbell_of(w, sibling) == s.doorbell_of(w, sibling))
            && (forall|w: u16| s2.snap_ack_of(w, sibling) == s.snap_ack_of(w, sibling))
            && s2.active_user == s.active_user
            && (forall|c: u16| s.sched_current_on(c).is_some()
                && s.sched_current_on(c) != Some(target)
                ==> s2.sched_current_on(c) == s.sched_current_on(c))
            && (forall|c: u16, tag: TlbTag|
                #[trigger] s2.tlb_on(c).contains(tag) ==> s.tlb_on(c).contains(tag))
            && (forall|c: u16, tag: TlbTag| c != t_core ==>
                #[trigger] s2.tlb_on(c).contains(tag) == s.tlb_on(c).contains(tag))
    }),
{
    let s2 = apply_step(s, st);
    assert forall|w: u16| s2.doorbell_of(w, sibling) == s.doorbell_of(w, sibling) by {
        lemma_clear_doorbells_preserves_other(s.doorbells, target, w, sibling);
    };
    assert forall|w: u16| s2.snap_ack_of(w, sibling) == s.snap_ack_of(w, sibling) by {
        lemma_clear_snap_acks_preserves_other(s.snap_acks, target, w, sibling);
    };
    assert forall|c: u16, tag: TlbTag| #[trigger] s2.tlb_on(c).contains(tag) implies s.tlb_on(c).contains(tag) by {
        match st {
            Step::Scrub { .. } | Step::LoadElf { .. } => {
                if s.spaces.contains_key(target) {
                    lemma_flush_pcids_spec(s.tlb, s.map.agent_core(target), s.spaces[target], c, tag);
                }
            }
            _ => {}
        }
    };
    assert forall|c: u16, tag: TlbTag| c != s.map.agent_core(target) implies
        #[trigger] s2.tlb_on(c).contains(tag) == s.tlb_on(c).contains(tag)
    by {};
}

/// `HV19` kernel-ASID on-core guard: even when `active_user == 0` (`sched_current == Some(target)`),
/// `Stop` returns `HV_EBUSY` (entering `Quiescing` without mutating `sched_current`),
/// `Scrub` rejects (`HV_EBUSY` or `HV_EINVAL` for `Faulted`), and `LoadElf`/`Start`
/// return `HV_EBUSY` leaving state unchanged.
pub proof fn theorem_kernel_asid_on_core_blocks_lifecycle(
    s: HvState,
    caller_core: u16,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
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
        let (stop_st, after_stop) = step_exec(s, Step::Stop { caller_id: PARTITION_ZERO_ID, caller_core, target });
        s.is_partition_on_core(core_id, target)
            && stop_st == HV_EBUSY
            && after_stop.sched_current_on(core_id) == Some(target)
            && after_stop.slots[target].state == LifecycleSlotState::Quiescing
            && step_status(s, Step::Scrub {
                caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
            }) == HV_EINVAL
            && apply_step(s, Step::Scrub {
                caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
            }) == s
            && step_status(s, Step::LoadElf {
                caller_id: PARTITION_ZERO_ID, target, root_frame, kernel_leaves,
                entry_point, initial_rsp, pre_checks_ok, post_mutation_ok,
                rollback_tlb_ok, rollback_scrub_ok,
            }) == HV_EBUSY
            && step_status(s, Step::Start { caller_id: PARTITION_ZERO_ID, target }) == HV_EBUSY
    }),
{
    let core_id = s.map.agent_core(target);
    let sl_st = s.slots[target].state;
    assert(sl_st == LifecycleSlotState::Running
        || sl_st == LifecycleSlotState::Quiescing
        || sl_st == LifecycleSlotState::Faulted);
    assert(s.is_partition_on_core(core_id, target));
}

/// Clean `Stop -> Start` resume preserves `pending_events`, `evt_masked`,
/// `guest_timer_deadline_ns`, doorbells, and `SnapCommitAck` bits.
pub proof fn theorem_stop_resume_preserves_wakeups(
    s: HvState,
    caller_core: u16,
    target: u16,
)
    requires
        s.wf(),
        s.map.has_agent(target),
        s.slots[target].state == LifecycleSlotState::Running,
        !s.slots[target].scrub_required,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
    ensures ({
        let (st1, s1) = step_exec(s, Step::Stop { caller_id: PARTITION_ZERO_ID, caller_core, target });
        let (st2, s2) = step_exec(s1, Step::Start { caller_id: PARTITION_ZERO_ID, target });
        st1 == HV_OK && st2 == HV_OK
            && s2.slots[target].state == LifecycleSlotState::Running
            && s2.slots[target].pending_events == s.slots[target].pending_events
            && s2.slots[target].evt_masked == s.slots[target].evt_masked
            && s2.slots[target].guest_timer_deadline_ns == s.slots[target].guest_timer_deadline_ns
            && (forall|w: u16| s2.doorbell_of(w, target) == s.doorbell_of(w, target))
            && (forall|w: u16| s2.snap_ack_of(w, target) == s.snap_ack_of(w, target))
    }),
{}

/// Failed scrub fails closed to `Scrubbing` with `scrub_required == true`,
/// blocking both `LoadElf` and `Start`.
pub proof fn theorem_failed_scrub_stays_scrubbing(
    s: HvState,
    target: u16,
    shootdown_ok: bool,
    scrub_fail: Option<ScrubPhase>,
    root_frame: u64,
    kernel_leaves: Set<LeafEntry>,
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
            || s.slots[target].state == LifecycleSlotState::Scrubbing
            || s.slots[target].state == LifecycleSlotState::ReadyToLoad
            || s.slots[target].state == LifecycleSlotState::Loaded,
        !s.is_partition_on_core(s.map.agent_core(target), target),
        s.slots[target].bounce_quiesced(),
        !shootdown_ok || scrub_fail.is_some(),
    ensures ({
        let (st, s2) = step_exec(s, Step::Scrub {
            caller_id: PARTITION_ZERO_ID, target, shootdown_ok, scrub_fail,
        });
        st == HV_EIO
            && s2.slots[target].state == LifecycleSlotState::Scrubbing
            && s2.slots[target].scrub_required
            && step_status(s2, Step::LoadElf {
                caller_id: PARTITION_ZERO_ID, target, root_frame, kernel_leaves,
                entry_point, initial_rsp, pre_checks_ok, post_mutation_ok,
                rollback_tlb_ok, rollback_scrub_ok,
            }) == HV_EBUSY
            && step_status(s2, Step::Start { caller_id: PARTITION_ZERO_ID, target }) == HV_EBUSY
    }),
{}

/// Clean scrub completes TLB shootdown before freeing frames, scrubs context
/// and backing memory, unregisters from scheduler, and drains target wakeups.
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
        let (st, s2) = step_exec(s, Step::Scrub {
            caller_id: PARTITION_ZERO_ID, target, shootdown_ok: true, scrub_fail: None,
        });
        st == HV_OK
            && s2.slots[target].state == LifecycleSlotState::ReadyToLoad
            && !s2.slots[target].scrub_required
            && s2.slots[target].ctx.is_scrubbed()
            && s2.slots[target].backing_clean()
            && s2.slots[target].pending_events == 0
            && !s2.sched_on(s2.map.agent_core(target)).is_registered(target)
            && !s2.spaces.contains_key(target)
            && s2.agent_doorbells_clear(target)
            && s2.agent_snap_acks_clear(target)
            && s2.agent_tlb_clear(target)
    }),
{
    let st = Step::Scrub { caller_id: PARTITION_ZERO_ID, target, shootdown_ok: true, scrub_fail: None };
    lemma_step_scrub_wf(s, PARTITION_ZERO_ID, target, true, None);
    let s2 = apply_step(s, st);
    assert(s2.slot_state_ok(target));
}

// ---------------------------------------------------------------------------
// 11. Concrete witnesses (boot init -> trace -> all lifecycle & gate paths)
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
        total_cores: 2,
        p0_worker_count: 1,
        hv_reserved,
        swiotlb,
        pt_pool,
        partitions: Map::empty().insert(0u16, p0).insert(1u16, a1).insert(2u16, a2),
    }
}

/// Non-empty W^X kernel leaf set for Agent 1 (`R-X` code + `R--` BootInfo + `RW-` data).
spec fn agent1_kernel_leaves() -> Set<LeafEntry> {
    let rx = make_kernel_leaf(
        0x0010_0000,
        HpaRange { base: 0x03C0_1000, len: PAGE_SIZE },
        KernelProt::ReadExec,
    );
    let ro = make_kernel_leaf(
        0x0010_2000,
        HpaRange { base: 0x03C0_2000, len: PAGE_SIZE },
        KernelProt::ReadOnly,
    );
    let rw = make_kernel_leaf(
        0x0010_3000,
        HpaRange { base: 0x03C0_3000, len: PAGE_SIZE },
        KernelProt::ReadWrite,
    );
    Set::empty().insert(rx).insert(ro).insert(rw)
}

/// Non-empty W^X kernel leaf set for Agent 2 (`R-X` code).
spec fn agent2_kernel_leaves() -> Set<LeafEntry> {
    let rx = make_kernel_leaf(
        0x0010_0000,
        HpaRange { base: 0x05E0_1000, len: PAGE_SIZE },
        KernelProt::ReadExec,
    );
    Set::empty().insert(rx)
}

proof fn lemma_sample_map_valid()
    ensures sample_map().valid(),
{
    lemma_bit_consts();
    assert(LARGE_PAGE_SIZE == 0x0020_0000u64) by (bit_vector);
    assert(0x0340_0000u64 % 0x0020_0000u64 == 0u64) by (bit_vector);
    assert(0x03C0_0000u64 % 0x0020_0000u64 == 0u64) by (bit_vector);
    assert(0x05E0_0000u64 % 0x0020_0000u64 == 0u64) by (bit_vector);
    let m = sample_map();
    assert(m.infra_valid());
    assert(m.has_p0());
    assert(m.partitions[0u16].hpa.valid());
    assert(m.partitions[1u16].hpa.valid());
    assert(m.partitions[2u16].hpa.valid());
    assert(m.partitions[0u16].valid(m.total_cores, m.p0_worker_count));
    assert(m.partitions[1u16].valid(m.total_cores, m.p0_worker_count));
    assert(m.partitions[2u16].valid(m.total_cores, m.p0_worker_count));
    assert forall|pid: u16| m.partitions.contains_key(pid) implies {
        let sl = #[trigger] m.partitions[pid];
        sl.partition_id == pid
            && sl.valid(m.total_cores, m.p0_worker_count)
            && sl.hpa.disjoint(m.hv_reserved)
            && sl.hpa.disjoint(m.swiotlb)
            && sl.hpa.disjoint(m.pt_pool)
    } by {
        assert(pid == 0u16 || pid == 1u16 || pid == 2u16);
    };
    assert forall|p1: u16, p2: u16|
        m.partitions.contains_key(p1) && m.partitions.contains_key(p2) && p1 != p2
        implies (#[trigger] m.partitions[p1]).hpa.disjoint((#[trigger] m.partitions[p2]).hpa)
    by {
        assert(p1 == 0u16 || p1 == 1u16 || p1 == 2u16);
        assert(p2 == 0u16 || p2 == 1u16 || p2 == 2u16);
    };
}

proof fn lemma_kernel_leaves_valid_witness()
    ensures
        kernel_leaves_valid(agent1_kernel_leaves(), sample_map().partitions[1u16].hpa, 0x0010_0000),
        kernel_leaves_valid(agent2_kernel_leaves(), sample_map().partitions[2u16].hpa, 0x0010_0000),
        agent1_kernel_leaves().contains(make_kernel_leaf(
            0x0010_0000, HpaRange { base: 0x03C0_1000, len: PAGE_SIZE }, KernelProt::ReadExec,
        )),
{
    lemma_bit_consts();
    let h1 = sample_map().partitions[1u16].hpa;
    let h2 = sample_map().partitions[2u16].hpa;
    let rx1 = make_kernel_leaf(0x0010_0000, HpaRange { base: 0x03C0_1000, len: PAGE_SIZE }, KernelProt::ReadExec);
    let ro1 = make_kernel_leaf(0x0010_2000, HpaRange { base: 0x03C0_2000, len: PAGE_SIZE }, KernelProt::ReadOnly);
    let rw1 = make_kernel_leaf(0x0010_3000, HpaRange { base: 0x03C0_3000, len: PAGE_SIZE }, KernelProt::ReadWrite);
    assert(rx1.is_kernel_leaf_for(h1, KernelProt::ReadExec));
    assert(rx1.covers_va(0x0010_0000));
    assert(agent1_kernel_leaves().contains(rx1));
    assert(ro1.is_kernel_leaf_for(h1, KernelProt::ReadOnly));
    assert(rw1.is_kernel_leaf_for(h1, KernelProt::ReadWrite));
    let rx2 = make_kernel_leaf(0x0010_0000, HpaRange { base: 0x05E0_1000, len: PAGE_SIZE }, KernelProt::ReadExec);
    assert(rx2.is_kernel_leaf_for(h2, KernelProt::ReadExec));
    assert(rx2.covers_va(0x0010_0000));
    assert(agent2_kernel_leaves().contains(rx2));
}

/// Witness 1: Gate isolation, `test-console` non-probeability & `ENOSYS`,
/// unknown-call `ENOSYS`, and P0 rejection on agent-only calls.
pub proof fn witness_gate_isolation_and_enosys()
{
    lemma_sample_map_valid();
    let s = init_state(sample_map());
    lemma_init_state_wf(sample_map());
    theorem_p0_gate_isolation(s, 1, P0_CALL_GET_ATTESTATION_REPORT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_INJECT_AGENT_EVENT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_BOUNCE_IO_SUBMIT, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_BOUNCE_IO_POLL, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_POLL_SNAP_COMMIT_ACKS, false);
    theorem_p0_gate_isolation(s, 1, P0_CALL_PARTITION_CONTROL, false);
    theorem_test_console_non_probeable(s, 1);
    theorem_p0_test_console_disabled_enosys(s);
    theorem_p0_unknown_call_enosys(s, 0x0107, true);
    theorem_p0_rejected_on_agent_only_calls(s, 0, true);
    theorem_p0_rejected_on_agent_only_calls(s, 4, false);
    theorem_p0_rejected_on_agent_only_calls(s, 7, true);
}

/// Witness 1b: `LoadElf` rejects an empty kernel leaf set and a leaf set with
/// only a read-only mapping covering `entry_point`.
pub proof fn witness_load_elf_rejects_empty_and_ro_entry()
{
    lemma_sample_map_valid();
    let s = init_state(sample_map());
    lemma_init_state_wf(sample_map());
    theorem_load_elf_rejects_empty_or_non_exec_entry(
        s, 0, 1, 0x0140_0000, Set::empty(), 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
    let ro_only = Set::empty().insert(make_kernel_leaf(
        0x0010_0000, HpaRange { base: 0x03C0_1000, len: PAGE_SIZE }, KernelProt::ReadOnly,
    ));
    theorem_load_elf_rejects_empty_or_non_exec_entry(
        s, 0, 1, 0x0140_0000, ro_only, 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
}

spec fn boot_agent1_loaded() -> HvState {
    apply_step(
        init_state(sample_map()),
        Step::LoadElf {
            caller_id: 0,
            target: 1,
            root_frame: 0x0140_0000,
            kernel_leaves: agent1_kernel_leaves(),
            entry_point: 0x0010_0000,
            initial_rsp: 0x0040_4000,
            pre_checks_ok: true,
            post_mutation_ok: true,
            rollback_tlb_ok: true,
            rollback_scrub_ok: true,
        },
    )
}

spec fn boot_agent1_running_on_idle() -> HvState {
    apply_step(boot_agent1_loaded(), Step::Start { caller_id: 0, target: 1 })
}

proof fn lemma_boot_agent1_loaded_wf()
    ensures
        boot_agent1_loaded().wf(),
        boot_agent1_loaded().slots[1u16].state == LifecycleSlotState::Loaded,
        boot_agent1_loaded().slots[1u16].reload_count == 1,
        boot_agent1_loaded().spaces[1u16].leaves[KERNEL_ASID] == agent1_kernel_leaves(),
        boot_agent1_loaded().sched_current_on(1u16).is_none(),
{
    lemma_bit_consts();
    lemma_sample_map_valid();
    lemma_kernel_leaves_valid_witness();
    let s0 = init_state(sample_map());
    lemma_init_state_wf(sample_map());
    let st_load = Step::LoadElf {
        caller_id: 0, target: 1, root_frame: 0x0140_0000,
        kernel_leaves: agent1_kernel_leaves(),
        entry_point: 0x0010_0000, initial_rsp: 0x0040_4000,
        pre_checks_ok: true, post_mutation_ok: true,
        rollback_tlb_ok: true, rollback_scrub_ok: true,
    };
    assert(s0.slots[1u16].state == LifecycleSlotState::ReadyToLoad);
    assert(step_status(s0, st_load) == HV_OK);
    lemma_step_load_elf_wf(
        s0, 0, 1, 0x0140_0000, agent1_kernel_leaves(), 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
    theorem_load_elf_kernel_leaves_confined_and_wx(
        s0, 0, 1, 0x0140_0000, agent1_kernel_leaves(), 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
}

/// Witness 2 (Astra's explicit request): Start on an **idle** core immediately
/// selects Agent 1 as `sched_current`!
pub proof fn witness_start_on_idle_becomes_current()
{
    lemma_boot_agent1_loaded_wf();
    let s1 = boot_agent1_loaded();
    let (st, s2) = step_exec(s1, Step::Start { caller_id: 0, target: 1 });
    lemma_step_start_wf(s1, 0, 1);
    assert(st == HV_OK);
    assert(s1.sched_current_on(1u16).is_none());
    assert(s2.sched_current_on(1u16) == Some(1u16));
    assert(s2.slots[1u16].state == LifecycleSlotState::Running);
    let trace = seq![
        Step::LoadElf {
            caller_id: 0, target: 1, root_frame: 0x0140_0000,
            kernel_leaves: agent1_kernel_leaves(),
            entry_point: 0x0010_0000, initial_rsp: 0x0040_4000,
            pre_checks_ok: true, post_mutation_ok: true,
            rollback_tlb_ok: true, rollback_scrub_ok: true,
        },
        Step::Start { caller_id: 0, target: 1 },
    ];
    lemma_init_state_wf(sample_map());
    theorem_trace_preserves_wf(init_state(sample_map()), trace);
}

/// Compact concrete two-agent state constructed directly (zero nested `step_exec`
/// unfolding) for fast, readable witness proofs.
spec fn two_agents_state() -> HvState {
    let m = sample_map();
    let s1 = SlotEntry {
        state: LifecycleSlotState::Running,
        scrub_required: false,
        reload_count: 1,
        loaded: Some(LoadedMeta { entry_point: 0x0010_0000, initial_rsp: 0x0040_4000 }),
        ctx: PartitionContextModel::user_entry(0x0010_0000, 0x0040_4000),
        vcpu_state_clean: true,
        ram_clean: true,
        dma_clean: true,
        halted_flag: false,
        pending_events: 0,
        poll_active: false,
        evt_masked: false,
        guest_timer_deadline_ns: 0,
        bounce_in_flight: false,
        bounce_quarantined: false,
    };
    let s2 = SlotEntry { ..s1 };
    let sp1 = AgentSpaceModel::with_kernel_leaves(0x0140_0000, agent1_kernel_leaves());
    let sp2 = AgentSpaceModel::with_kernel_leaves(0x0140_1000, agent2_kernel_leaves());
    let sc1 = CoreScheduler {
        current: Some(1u16),
        ready: seq![2u16],
        registered: Map::empty()
            .insert(1u16, SchedRunState::Runnable)
            .insert(2u16, SchedRunState::Runnable),
    };
    HvState {
        map: m,
        slots: Map::empty().insert(1u16, s1).insert(2u16, s2),
        spaces: Map::empty().insert(1u16, sp1).insert(2u16, sp2),
        pt_owner: Map::empty()
            .insert(0x0140_0000u64, (1u16, KERNEL_ASID))
            .insert(0x0140_1000u64, (2u16, KERNEL_ASID)),
        tlb: Map::empty(),
        schedulers: Map::empty().insert(1u16, sc1),
        active_user: Map::empty(),
        local_interrupt: Map::empty(),
        event_ipi_sent: Map::empty(),
        doorbells: Map::empty(),
        snap_acks: Map::empty(),
    }
}

proof fn lemma_two_agents_state_wf()
    ensures
        two_agents_state().wf(),
        two_agents_state().map == sample_map(),
        two_agents_state().slots[1u16].state == LifecycleSlotState::Running,
        two_agents_state().slots[2u16].state == LifecycleSlotState::Running,
        two_agents_state().slots[1u16].reload_count == 1,
        two_agents_state().slots[1u16].bounce_quiesced(),
        !two_agents_state().slots[1u16].scrub_required,
        two_agents_state().spaces.contains_key(1u16),
        two_agents_state().active_user_on(1u16) == 0,
        two_agents_state().sched_current_on(1u16) == Some(1u16),
        two_agents_state().sched_on(1u16).ready == seq![2u16],
        !two_agents_state().pt_owner.contains_key(0x0140_4000u64),
        !two_agents_state().pt_owner.contains_key(0x0140_5000u64),
        !two_agents_state().pt_owner.contains_key(0x0140_6000u64),
{
    lemma_bit_consts();
    lemma_sample_map_valid();
    lemma_kernel_leaves_valid_witness();
    let s = two_agents_state();
    assert(s.wf_slots_match_map()) by {
        assert forall|pid: u16|
            #![trigger s.slots.contains_key(pid)]
            #![trigger s.map.has_agent(pid)]
            s.slots.contains_key(pid) <==> s.map.has_agent(pid)
        by {};
    };
    assert(s.spaces[1u16].wf(s.map.partitions[1u16].hpa, s.map.pt_pool)) by {
        assert forall|asid: u16, l: LeafEntry|
            s.spaces[1u16].leaves.contains_key(asid)
                && #[trigger] s.spaces[1u16].leaves[asid].contains(l)
            implies s.spaces[1u16].has_asid(asid) && l.confined_to(s.map.partitions[1u16].hpa)
        by {
            assert(asid == KERNEL_ASID);
            let prot = choose|p: KernelProt| l.is_kernel_leaf_for(s.map.partitions[1u16].hpa, p);
            assert(l.is_kernel_leaf_for(s.map.partitions[1u16].hpa, prot));
        };
    };
    assert(s.spaces[2u16].wf(s.map.partitions[2u16].hpa, s.map.pt_pool)) by {
        assert forall|asid: u16, l: LeafEntry|
            s.spaces[2u16].leaves.contains_key(asid)
                && #[trigger] s.spaces[2u16].leaves[asid].contains(l)
            implies s.spaces[2u16].has_asid(asid) && l.confined_to(s.map.partitions[2u16].hpa)
        by {
            assert(asid == KERNEL_ASID);
            let prot = choose|p: KernelProt| l.is_kernel_leaf_for(s.map.partitions[2u16].hpa, p);
            assert(l.is_kernel_leaf_for(s.map.partitions[2u16].hpa, prot));
        };
    };
    assert(s.wf_spaces());
    assert(s.wf_pt_owner()) by {
        assert forall|pid: u16, asid: u16|
            s.spaces.contains_key(pid) && #[trigger] s.spaces[pid].has_asid(asid)
            implies {
                let f = s.spaces[pid].root_frame(asid);
                s.pt_owner.contains_key(f) && s.pt_owner[f] == (pid, asid)
            }
        by {
            assert(pid == 1u16 || pid == 2u16);
            assert(asid == KERNEL_ASID);
        };
    };
    assert(s.wf_tlb());
    assert(s.sched_on(1u16).wf()) by {
        assert(s.sched_on(1u16).ready.no_duplicates());
    };
    assert forall|c: u16| #[trigger] s.sched_on(c).wf() by {
        if c == 1u16 { assert(s.sched_on(1u16).wf()); }
    };
    assert(s.wf_schedulers());
    assert(s.wf_active_user());
    assert(s.slot_state_ok(1u16));
    assert(s.slot_state_ok(2u16));
    assert(s.wf_slot_states());
}

proof fn lemma_witness3_quiesce_rotate_stop_scrub() -> (s4: HvState)
    ensures
        s4.wf(),
        s4.map == sample_map(),
        s4.slots[1u16].state == LifecycleSlotState::ReadyToLoad,
        s4.slots[1u16].reload_count == 1,
        !s4.slots[1u16].scrub_required,
        s4.slots[1u16].bounce_quiesced(),
        s4.slots[2u16].state == LifecycleSlotState::Running,
        s4.sched_current_on(1u16) == Some(2u16),
        !s4.spaces.contains_key(1u16),
        !s4.pt_owner.contains_key(0x0140_4000u64),
        s4.agent_tlb_clear(1u16),
{
    lemma_two_agents_state_wf();
    lemma_kernel_leaves_valid_witness();
    let s0 = two_agents_state();
    theorem_kernel_asid_on_core_blocks_lifecycle(
        s0, 0, 1, true, None, 0x0140_4000, agent1_kernel_leaves(),
        0x0010_0000, 0x0040_4000, true, true, true, true,
    );
    let (st_q, s1) = step_exec(s0, Step::Stop { caller_id: 0, caller_core: 0, target: 1 });
    lemma_step_stop_wf(s0, 0, 0, 1);
    assert(st_q == HV_EBUSY && s1.slots[1u16].state == LifecycleSlotState::Quiescing);

    let (st_r, s2) = step_exec(s1, Step::ScheduleRotate { core_id: 1 });
    lemma_step_sched_misc_wf(s1, Step::ScheduleRotate { core_id: 1 });
    assert(st_r == HV_OK && s2.sched_current_on(1u16) == Some(2u16));

    let (st_stop, s3) = step_exec(s2, Step::Stop { caller_id: 0, caller_core: 0, target: 1 });
    lemma_step_stop_wf(s2, 0, 0, 1);
    assert(st_stop == HV_OK && s3.slots[1u16].state == LifecycleSlotState::Stopped);

    theorem_clean_scrub_guarantees_clean_slot(s3, 1);
    lemma_step_scrub_wf(s3, 0, 1, true, None);
    apply_step(s3, Step::Scrub { caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: None })
}

/// Witness 3: On-core `Stop` -> `HV_EBUSY` (`Quiescing`) -> `ScheduleRotate`
/// (sibling Agent 2 becomes `current`) -> off-core `Stop` `HV_OK` (`Stopped`)
/// -> `Scrub` `HV_OK` (`ReadyToLoad`) -> `LoadElf` with **non-empty executable
/// kernel mapping (`R-X` + `R--` + `RW-`)** -> `Start` (`Running`, `reload_count == 2`)
/// while sibling Agent 2 stays `current` with all architectural state intact!
pub proof fn witness_on_core_stop_rotate_scrub_reload_exec_kernel()
{
    lemma_bit_consts();
    lemma_kernel_leaves_valid_witness();
    let s4 = lemma_witness3_quiesce_rotate_stop_scrub();

    let rx = make_kernel_leaf(0x0010_0000, HpaRange { base: 0x03C0_1000, len: PAGE_SIZE }, KernelProt::ReadExec);
    let st_load = Step::LoadElf {
        caller_id: 0, target: 1, root_frame: 0x0140_4000,
        kernel_leaves: agent1_kernel_leaves(),
        entry_point: 0x0010_0000, initial_rsp: 0x0040_4000,
        pre_checks_ok: true, post_mutation_ok: true,
        rollback_tlb_ok: true, rollback_scrub_ok: true,
    };
    let (st_l, s5) = step_exec(s4, st_load);
    assert(st_l == HV_OK);
    lemma_step_load_elf_wf(
        s4, 0, 1, 0x0140_4000, agent1_kernel_leaves(), 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
    theorem_load_elf_kernel_leaves_confined_and_wx(
        s4, 0, 1, 0x0140_4000, agent1_kernel_leaves(), 0x0010_0000, 0x0040_4000,
        true, true, true, true,
    );
    assert(st_l == HV_OK);
    assert(s5.spaces[1u16].leaves[KERNEL_ASID].contains(rx));
    assert(rx.executable && !rx.writable && !rx.user);
    assert(s5.slots[1u16].reload_count == 2);

    let (st_s, s6) = step_exec(s5, Step::Start { caller_id: 0, target: 1 });
    lemma_step_start_wf(s5, 0, 1);
    theorem_lifecycle_sibling_non_interference(s5, Step::Start { caller_id: 0, target: 1 }, 1, 2);
    assert(st_s == HV_OK);
    assert(s6.slots[1u16].state == LifecycleSlotState::Running);
    assert(s6.slots[1u16].reload_count == 2);
    assert(s6.sched_current_on(1u16) == Some(2u16));
    assert(s6.slots[2u16].state == LifecycleSlotState::Running);
}

/// Witness 4: `MarkFaulted` -> blocks direct `Start`/`LoadElf`/`Scrub` ->
/// `Stop` -> `Scrub` -> `ReadyToLoad`.
pub proof fn witness_faulted_stop_scrub()
{
    lemma_two_agents_state_wf();
    let s0 = two_agents_state();
    let s1 = apply_step(s0, Step::ScheduleRotate { core_id: 1 });
    lemma_step_sched_misc_wf(s0, Step::ScheduleRotate { core_id: 1 });
    let s2 = apply_step(s1, Step::MarkFaulted { target: 1 });
    lemma_step_event_fault_wf(s1, Step::MarkFaulted { target: 1 });
    theorem_faulted_blocks_direct_reuse(
        s2, 1, true, None, 0x0140_5000, agent1_kernel_leaves(),
        0x0010_0000, 0x0040_4000, true, true, true, true,
    );
    let (st_stop, s3) = step_exec(s2, Step::Stop { caller_id: 0, caller_core: 0, target: 1 });
    lemma_step_stop_wf(s2, 0, 0, 1);
    assert(st_stop == HV_OK);
    assert(s3.slots[1u16].state == LifecycleSlotState::Stopped);
    theorem_clean_scrub_guarantees_clean_slot(s3, 1);
}

/// Witness 5: Bounce-busy `Stop` returns `HV_EBUSY` (`Quiescing`), then
/// `BounceComplete` drains it so retry `Stop` succeeds with `HV_OK` (`Stopped`).
pub proof fn witness_bounce_busy_stop_then_drain()
{
    lemma_two_agents_state_wf();
    let s0 = two_agents_state();
    let s1 = apply_step(s0, Step::BounceStart { agent: 1 });
    lemma_step_bounce_cfg_wf(s0, Step::BounceStart { agent: 1 });
    let s2 = apply_step(s1, Step::ScheduleRotate { core_id: 1 });
    lemma_step_sched_misc_wf(s1, Step::ScheduleRotate { core_id: 1 });
    theorem_stop_bounce_busy_returns_ebusy(s2, 0, 1);
    let s3 = apply_step(s2, Step::Stop { caller_id: 0, caller_core: 0, target: 1 });
    lemma_step_stop_wf(s2, 0, 0, 1);
    let s4 = apply_step(s3, Step::BounceComplete { agent: 1 });
    lemma_step_bounce_cfg_wf(s3, Step::BounceComplete { agent: 1 });
    let (st_ok, s5) = step_exec(s4, Step::Stop { caller_id: 0, caller_core: 0, target: 1 });
    assert(st_ok == HV_OK);
    assert(s5.slots[1u16].state == LifecycleSlotState::Stopped);
}

/// Witness 6a: `InjectAgentEvent` on `Loaded` -> `Scrub` directly from `Loaded`
/// -> clean and fail-closed `LoadElf` rollback.
pub proof fn witness_loaded_scrub_inject_and_rollback()
{
    lemma_boot_agent1_loaded_wf();
    lemma_kernel_leaves_valid_witness();
    let s_loaded = boot_agent1_loaded();
    assert((1u32 & !EV_ALL_VALID) == 0u32) by (bit_vector);
    assert((0u32 | 1u32) == 1u32) by (bit_vector);
    let (st_inj, s_inj) = step_exec(s_loaded, Step::InjectAgentEvent { caller_id: 0, target: 1, event_mask: 1 });
    lemma_step_event_fault_wf(s_loaded, Step::InjectAgentEvent { caller_id: 0, target: 1, event_mask: 1 });
    assert(st_inj == HV_OK);
    assert(s_inj.slots[1u16].pending_events == 1);

    theorem_clean_scrub_guarantees_clean_slot(s_inj, 1);
    let s_clean = apply_step(s_inj, Step::Scrub { caller_id: 0, target: 1, shootdown_ok: true, scrub_fail: None });
    lemma_step_scrub_wf(s_inj, 0, 1, true, None);
    assert(s_clean.slots[1u16].state == LifecycleSlotState::ReadyToLoad);
    assert(s_clean.slots[1u16].pending_events == 0);

    let (st_rc, s_rc) = step_exec(s_clean, Step::LoadElf {
        caller_id: 0, target: 1, root_frame: 0x0140_5000,
        kernel_leaves: agent1_kernel_leaves(),
        entry_point: 0x0010_0000, initial_rsp: 0x0040_4000,
        pre_checks_ok: true, post_mutation_ok: false,
        rollback_tlb_ok: true, rollback_scrub_ok: true,
    });
    assert(st_rc == HV_EIO);
    assert(s_rc.slots[1u16].state == LifecycleSlotState::ReadyToLoad);
    assert(!s_rc.slots[1u16].scrub_required);

    let (st_rd, s_rd) = step_exec(s_clean, Step::LoadElf {
        caller_id: 0, target: 1, root_frame: 0x0140_5000,
        kernel_leaves: agent1_kernel_leaves(),
        entry_point: 0x0010_0000, initial_rsp: 0x0040_4000,
        pre_checks_ok: true, post_mutation_ok: false,
        rollback_tlb_ok: false, rollback_scrub_ok: true,
    });
    assert(st_rd == HV_EIO);
    assert(s_rd.slots[1u16].state == LifecycleSlotState::Scrubbing);
    assert(s_rd.slots[1u16].scrub_required);
}

/// Witness 6b: `AgentMapUserLeaf` on Running agent and `Stop -> Start` wakeup preservation.
pub proof fn witness_map_user_leaf_and_stop_resume_wakeups()
{
    lemma_two_agents_state_wf();
    let s_run = two_agents_state();
    let uleaf = LeafEntry {
        vaddr: 0x0020_0000,
        hpa: HpaRange { base: 0x03C0_4000, len: PAGE_SIZE },
        writable: true,
        executable: false,
        user: true,
    };
    assert(uleaf.confined_to(s_run.map.partitions[1u16].hpa));
    let (st_m, s_m) = step_exec(s_run, Step::AgentMapUserLeaf {
        agent: 1, asid: 1, pt_frame: 0x0140_6000, leaf: uleaf,
    });
    lemma_step_map_leaf_wf(s_run, 1, 1, 0x0140_6000, uleaf);
    assert(st_m == HV_OK);
    assert(s_m.spaces[1u16].leaves[1u16].contains(uleaf));

    let s_rot = apply_step(s_run, Step::ScheduleRotate { core_id: 1 });
    lemma_step_sched_misc_wf(s_run, Step::ScheduleRotate { core_id: 1 });
    assert((3u32 & !EV_ALL_VALID) == 0u32) by (bit_vector);
    let s_w = apply_step(s_rot, Step::InjectAgentEvent { caller_id: 0, target: 1, event_mask: 3 });
    lemma_step_event_fault_wf(s_rot, Step::InjectAgentEvent { caller_id: 0, target: 1, event_mask: 3 });
    theorem_stop_resume_preserves_wakeups(s_w, 0, 1);
}

pub fn main() {}

} // verus!
