//! `RunUserAsid` hypercall handler with copy-then-validate register staging,
//! safe-entry checks, pre-entry event preemption, `HV07` exception routing,
//! `HV10` stack scrubbing, and copy-on-success write-back
//! (`HV14-run-user-asid`, design §3.2 & §3.3).
//!
//! This module is pure, `#![no_std]`, zero-heap, and forbids `unsafe` code.
//! Hardware transitions (`CR3` switching, `IRETQ`/`SYSRETQ` entry, `RDMSR`/`WRMSR`,
//! `XSAVE`/`XRSTOR`, and guest-memory copying) sit behind the host-testable
//! [`UserRunBackend`] trait seam.

#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use hv_abi::{HvStatus, UserExitInfo, UserExitReason, UserRegs, KERNEL_ASID, MAX_USER_ASIDS};

use crate::address_space::{AddressSpaceSet, AsidRoot};
use crate::context_switch::{
    is_canonical_user_va, scrub_entry_and_ist_stacks, CoreEntryStacks, SavedGprs, SegmentBases,
    XsaveArea, XsaveConfig,
};
use crate::exceptions::{
    route_exception, route_exception_with_origin, ExceptionAction, ExceptionFrame, ExceptionOrigin,
    ExceptionVector,
};
use crate::partition_map::{PartitionKind, StaticPartitionMap};
use crate::syscall::HypercallResult;

/// Exact byte size of [`hv_abi::UserRegs`] (160 bytes).
pub const USER_REGS_SIZE: usize = size_of::<UserRegs>();

/// Required alignment of [`hv_abi::UserRegs`] in `[KERNEL_TYPED_MEM]` (8 bytes).
pub const USER_REGS_ALIGN: usize = align_of::<UserRegs>();

const _: () = {
    assert!(USER_REGS_SIZE == 160);
    assert!(USER_REGS_ALIGN == 8);
};

/// Decodes a 160-byte little-endian snapshot into [`hv_abi::UserRegs`].
///
/// Field layout matches `hv_abi::UserRegs` (`rax..=r15`, `rip`, `rflags`,
/// `fs_base`, `gs_base`) with zero `unsafe` or unaligned pointer casts.
#[must_use]
pub fn decode_user_regs_le(buf: &[u8; USER_REGS_SIZE]) -> UserRegs {
    let field = |idx: usize| -> u64 {
        let off = idx * 8;
        u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ])
    };
    UserRegs {
        rax: field(0),
        rbx: field(1),
        rcx: field(2),
        rdx: field(3),
        rsi: field(4),
        rdi: field(5),
        rbp: field(6),
        rsp: field(7),
        r8: field(8),
        r9: field(9),
        r10: field(10),
        r11: field(11),
        r12: field(12),
        r13: field(13),
        r14: field(14),
        r15: field(15),
        rip: field(16),
        rflags: field(17),
        fs_base: field(18),
        gs_base: field(19),
    }
}

/// Encodes [`hv_abi::UserRegs`] into a 160-byte little-endian buffer suitable for
/// writing back to `[KERNEL_TYPED_MEM]` on `Ok(UserExitInfo)`.
#[must_use]
pub fn encode_user_regs_le(regs: &UserRegs) -> [u8; USER_REGS_SIZE] {
    let mut buf = [0u8; USER_REGS_SIZE];
    let fields = [
        regs.rax,
        regs.rbx,
        regs.rcx,
        regs.rdx,
        regs.rsi,
        regs.rdi,
        regs.rbp,
        regs.rsp,
        regs.r8,
        regs.r9,
        regs.r10,
        regs.r11,
        regs.r12,
        regs.r13,
        regs.r14,
        regs.r15,
        regs.rip,
        regs.rflags,
        regs.fs_base,
        regs.gs_base,
    ];
    for (idx, val) in fields.into_iter().enumerate() {
        let off = idx * 8;
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }
    buf
}

/// Validates that `[regs_gpa, regs_gpa + USER_REGS_SIZE)` is non-null,
/// 8-byte aligned, non-overflowing, and strictly confined to the calling agent's
/// `[KERNEL_TYPED_MEM]` range (`[0, kernel_typed_len)`).
///
/// Misalignment returns [`HvStatus::Einval`]; null, overflow, or out-of-range
/// GPAs return [`HvStatus::Efault`].
pub const fn validate_regs_gpa(regs_gpa: u64, kernel_typed_len: u64) -> Result<(), HvStatus> {
    if (regs_gpa & (USER_REGS_ALIGN as u64 - 1)) != 0 {
        return Err(HvStatus::Einval);
    }
    if regs_gpa == 0 {
        return Err(HvStatus::Efault);
    }
    let Some(end) = regs_gpa.checked_add(USER_REGS_SIZE as u64) else {
        return Err(HvStatus::Efault);
    };
    if end > kernel_typed_len {
        return Err(HvStatus::Efault);
    }
    Ok(())
}

/// Validates a privately copied [`hv_abi::UserRegs`] frame before entering user
/// mode (design §3.3 "Safe return"):
/// - Checks `HV06`'s [`crate::syscall::validate_iretq_frame`] (`CS = 0x23`,
///   `SS = 0x1B`, canonical `RIP < USER_VA_LIMIT`, `IF = 1`, `IOPL = 0`, `NT = 0`).
/// - Checks `HV06`'s [`crate::syscall::validate_sysret_frame`] (additionally
///   forbidding `TF`, `RF`, and `AC` per §3.3).
/// - Requires `RSP` to be canonical and strictly below [`hv_abi::USER_VA_LIMIT`].
/// - Requires `fs_base` and `gs_base` to be canonical and strictly below
///   [`hv_abi::USER_VA_LIMIT`] (via [`SegmentBases::validate_user`]).
///
/// Returns [`HvStatus::Einval`] on any violation without entering user mode or
/// panicking.
pub const fn validate_user_regs_frame(regs: &UserRegs) -> Result<(), HvStatus> {
    let gprs = SavedGprs::from_user_regs(regs);
    if let Err(err) = gprs.validate_iretq_return() {
        return Err(err);
    }
    if let Err(err) = gprs.validate_sysret_return() {
        return Err(err);
    }
    if !is_canonical_user_va(gprs.rsp) {
        return Err(HvStatus::Einval);
    }
    let segments = SegmentBases::from_user_regs(regs);
    if segments.validate_user().is_err() {
        return Err(HvStatus::Einval);
    }
    Ok(())
}

/// Returns `true` when guest events are unmasked (`evt_masked == 0`) and at
/// least one bit in `pending_events` is set (§3.2 / §4.2).
#[must_use]
pub const fn has_unmasked_pending_event(pending_events: u32, evt_masked: u32) -> bool {
    evt_masked == 0 && pending_events != 0
}

/// Outcome returned by [`UserRunBackend::enter_user_asid`] when user execution
/// exits back to `cvm-hv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserExitTrap {
    /// User mode executed `SYSCALL`; `gprs.rcx` holds next `RIP`, `gprs.r11`
    /// holds `RFLAGS`, and all other GPRs are preserved as saved on entry.
    Syscall {
        gprs: SavedGprs,
        segments: SegmentBases,
        xsave: XsaveArea,
    },
    /// User mode raised `#PF` (vector 14) with `CR2` and hardware error code.
    PageFault {
        gprs: SavedGprs,
        segments: SegmentBases,
        xsave: XsaveArea,
        cr2: u64,
        error_code: u64,
    },
    /// User mode raised an architectural exception captured in an `HV07`
    /// [`ExceptionFrame`], routed strictly through [`route_exception`].
    Exception {
        gprs: SavedGprs,
        segments: SegmentBases,
        xsave: XsaveArea,
        frame: ExceptionFrame,
    },
    /// An unmasked guest event preempted execution inside the user ASID.
    PendingEvent {
        gprs: SavedGprs,
        segments: SegmentBases,
        xsave: XsaveArea,
    },
}

/// Host-testable execution seam for `RunUserAsid` transitions between the
/// agent's kernel ASID (`asid = 0`) and an active user ASID (`1..=MAX_USER_ASIDS`).
pub trait UserRunBackend {
    /// Copies exactly [`USER_REGS_SIZE`] raw bytes from validated `regs_gpa`
    /// inside the calling agent's `[KERNEL_TYPED_MEM]` into `out`.
    fn read_user_regs(&self, regs_gpa: u64, out: &mut [u8; USER_REGS_SIZE])
        -> Result<(), HvStatus>;

    /// Writes exactly [`USER_REGS_SIZE`] raw bytes from `data` back to
    /// validated `regs_gpa`. Invoked **only** when [`run_user_asid`] returns
    /// `Ok(UserExitInfo)`.
    fn write_user_regs(
        &mut self,
        regs_gpa: u64,
        data: &[u8; USER_REGS_SIZE],
    ) -> Result<(), HvStatus>;

    /// Reads `(pending_events, evt_masked)` from the calling agent's
    /// `VcpuSharedState`.
    fn read_event_state(&self) -> (u32, u32);

    /// Returns the currently loaded `CR3` value.
    fn active_cr3(&self) -> u64;

    /// Switches hardware `CR3` to `root.cr3_value()`.
    fn switch_cr3(&mut self, root: AsidRoot);

    /// Returns mutable slices for the physical core's entry and IST stacks so
    /// [`scrub_entry_and_ist_stacks`] clears them on transitions.
    fn entry_stacks_mut(&mut self) -> CoreEntryStacks<'_>;

    /// Loads `(gprs, segments, xsave)`, enters CPL3 on the active user `CR3`,
    /// and returns the resulting [`UserExitTrap`].
    ///
    /// [`run_user_asid`] calls this strictly after validating the privately
    /// copied [`UserRegs`], confirming no unmasked event is pending, validating
    /// `xsave`, scrubbing entry/IST stacks, and switching `CR3` to `user_root`.
    fn enter_user_asid(
        &mut self,
        gprs: &SavedGprs,
        segments: &SegmentBases,
        xsave: &XsaveArea,
    ) -> UserExitTrap;
}

/// Converts a [`run_user_asid`] result into the §3.2 `SYSCALL` output registers.
///
/// On `Ok(info)`, packs `[error_code, fault_addr, reason | (vector << 32)]` into
/// `[rdi, rsi, rdx]`. On any `Err(status)`, zeroes `rdx = rsi = rdi = 0`.
#[must_use]
pub const fn run_user_result_to_hypercall(res: Result<UserExitInfo, HvStatus>) -> HypercallResult {
    match res {
        Ok(info) => {
            let [rdi, rsi, rdx] = info.encode_regs();
            HypercallResult::with_outputs(HvStatus::Ok, rdx, rsi, rdi)
        }
        Err(status) => HypercallResult::status(status),
    }
}

/// Executes `HvCall::RunUserAsid` for `caller_partition_id` (design §3.2 & §3.3).
///
/// Enforces:
/// 1. Partition 0 (`caller_partition_id == 0` or [`PartitionKind::Partition0`])
///    is rejected with [`HvStatus::Eperm`].
/// 2. Uninitialized `caller_partition_id`, `asid == 0`, `asid > MAX_USER_ASIDS`,
///    or an uncreated user ASID is rejected with [`HvStatus::Einval`].
/// 3. `regs_gpa` must be non-null, 8-byte aligned (`Einval`), non-overflowing,
///    and confined to `[0, kernel_typed_len)` (`Efault`).
/// 4. **Copy-then-validate:** [`UserRegs`] (160 B) is copied once from
///    `regs_gpa` into a private stack buffer before decoding and validating via
///    `HV06` (`validate_iretq_frame` + `validate_sysret_frame`), canonical user
///    `RSP`, and `HV10` (`SegmentBases::validate_user`). Invalid frames return
///    [`HvStatus::Einval`] without entering user mode or modifying `regs_gpa`.
/// 5. **Pre-entry pending event check:** if `evt_masked == 0 && pending_events != 0`,
///    returns `Ok(UserExitInfo { reason: PendingEvent, .. })` immediately
///    without entering the user ASID or clearing `pending_events`.
/// 6. Scrubs entry/IST stacks via [`scrub_entry_and_ist_stacks`], switches `CR3`
///    from kernel `asid = 0` to `user_root`, enters user mode, **always**
///    restores kernel `asid = 0` and scrubs entry/IST stacks on return.
/// 7. Routes `#PF` and general exceptions through `HV07` (`route_exception` /
///    `route_exception_with_origin`), failing closed with [`HvStatus::Efault`]
///    and no write-back for `#DF`, `#MC`, `#NMI`, reserved vectors, or any
///    supervisor-origin fault.
/// 8. Writes back updated [`UserRegs`] to `regs_gpa` (and updates `user_xsave`)
///    **only** on `Ok(UserExitInfo)`.
#[allow(clippy::too_many_arguments)]
pub fn run_user_asid<B: UserRunBackend>(
    space_set: &AddressSpaceSet,
    map: &StaticPartitionMap,
    backend: &mut B,
    caller_partition_id: u16,
    asid: u16,
    regs_gpa: u64,
    user_xsave: &mut XsaveArea,
    xsave_config: &XsaveConfig,
) -> Result<UserExitInfo, HvStatus> {
    if caller_partition_id == 0 {
        return Err(HvStatus::Eperm);
    }

    let space = space_set.get(caller_partition_id).ok_or(HvStatus::Einval)?;
    if space.kind() != PartitionKind::Agent {
        return Err(HvStatus::Eperm);
    }

    let slice = map
        .partition(caller_partition_id)
        .filter(|p| p.kind == PartitionKind::Agent)
        .ok_or(HvStatus::Einval)?;

    if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        return Err(HvStatus::Einval);
    }

    let kernel_root = space.agent_kernel_root().ok_or(HvStatus::Einval)?;
    let user_root = space.user_root(asid).ok_or(HvStatus::Einval)?;

    validate_regs_gpa(regs_gpa, slice.kernel_typed_len)?;

    // Copy once into a private hypervisor stack slot before validating.
    let mut raw_buf = [0u8; USER_REGS_SIZE];
    backend.read_user_regs(regs_gpa, &mut raw_buf)?;
    let copied_regs = decode_user_regs_le(&raw_buf);

    // Validate the copied snapshot strictly via HV06 + HV10 before checking
    // events or touching CR3.
    validate_user_regs_frame(&copied_regs)?;

    // Pre-entry unmasked event check (§3.2 / §4.2): return immediately without
    // entering the user ASID and without clearing `pending_events`.
    let (pending_events, evt_masked) = backend.read_event_state();
    if has_unmasked_pending_event(pending_events, evt_masked) {
        let info = UserExitInfo {
            reason: UserExitReason::PendingEvent as u32,
            vector: 0,
            fault_addr: 0,
            error_code: 0,
        };
        backend.write_user_regs(regs_gpa, &raw_buf)?;
        return Ok(info);
    }

    // Validate XSAVE state before entering user mode.
    user_xsave.validate(xsave_config).map_err(HvStatus::from)?;

    let entry_gprs = SavedGprs::from_user_regs(&copied_regs);
    let entry_segments = SegmentBases::from_user_regs(&copied_regs);

    // Transition from kernel ASID (0) to user ASID (asid).
    {
        let mut stacks = backend.entry_stacks_mut();
        scrub_entry_and_ist_stacks(&mut stacks);
    }
    backend.switch_cr3(user_root);

    let trap = backend.enter_user_asid(&entry_gprs, &entry_segments, user_xsave);

    // Always restore kernel ASID (0) and scrub entry/IST stacks on return.
    backend.switch_cr3(kernel_root);
    {
        let mut stacks = backend.entry_stacks_mut();
        scrub_entry_and_ist_stacks(&mut stacks);
    }

    // Classify exit trap and route faults strictly through HV07.
    let (exit_info, exit_gprs, exit_segments, exit_xsave) = match trap {
        UserExitTrap::Syscall {
            gprs,
            segments,
            xsave,
        } => (
            UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            },
            gprs,
            segments,
            xsave,
        ),
        UserExitTrap::PageFault {
            gprs,
            segments,
            xsave,
            cr2,
            error_code,
        } => match route_exception_with_origin(
            ExceptionVector::PageFault,
            error_code,
            cr2,
            ExceptionOrigin::User,
        ) {
            ExceptionAction::DeliverToPartition {
                vector,
                error_code,
                fault_addr,
            } => (
                UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    vector: vector as u32,
                    fault_addr,
                    error_code,
                },
                gprs,
                segments,
                xsave,
            ),
            _ => return Err(HvStatus::Efault),
        },
        UserExitTrap::Exception {
            gprs,
            segments,
            xsave,
            frame,
        } => match route_exception(&frame) {
            ExceptionAction::DeliverToPartition {
                vector: ExceptionVector::PageFault,
                error_code,
                fault_addr,
            } => (
                UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    vector: ExceptionVector::PageFault as u32,
                    fault_addr,
                    error_code,
                },
                gprs,
                segments,
                xsave,
            ),
            ExceptionAction::DeliverToPartition {
                vector,
                error_code,
                fault_addr: _,
            } => (
                UserExitInfo {
                    reason: UserExitReason::Exception as u32,
                    vector: vector as u32,
                    fault_addr: 0,
                    error_code,
                },
                gprs,
                segments,
                xsave,
            ),
            ExceptionAction::FatalHvPanic { .. }
            | ExceptionAction::Halt
            | ExceptionAction::AdvanceRip { .. } => return Err(HvStatus::Efault),
        },
        UserExitTrap::PendingEvent {
            gprs,
            segments,
            xsave,
        } => (
            UserExitInfo {
                reason: UserExitReason::PendingEvent as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            },
            gprs,
            segments,
            xsave,
        ),
    };

    // Copy-on-success: write back updated UserRegs (and XSAVE) only after the
    // exit has been validated as deliverable.
    let exit_regs = exit_gprs.to_user_regs(exit_segments.fs_base, exit_segments.gs_base);
    let out_bytes = encode_user_regs_le(&exit_regs);
    backend.write_user_regs(regs_gpa, &out_bytes)?;
    *user_xsave = exit_xsave;
    Ok(exit_info)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::Cell;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use hv_abi::{EV_TIMER, EV_VIRTIO_NET, PAGE_SIZE, USER_VA_LIMIT};

    use crate::address_space::{split_code_data_prot, P0ProtLayout};
    use crate::entry_area::{
        build_entry_area_pdpt, EntryAreaFrames, HV_CODE64_SELECTOR, USER_CODE64_SELECTOR,
        USER_DATA_SELECTOR,
    };
    use crate::page_table::{FrameId, PageTableMemory, ENTRIES_PER_TABLE};
    use crate::partition_map::{
        HpaRange, PartitionSlice, PtFramePool, AGENT_DMA_ARENA_SIZE, AGENT_FIXED_KERNEL_MEM,
        MAX_PARTITIONS,
    };
    use crate::syscall::{
        RFLAGS_AC, RFLAGS_ALWAYS_1, RFLAGS_IF, RFLAGS_IOPL_MASK, RFLAGS_NT, RFLAGS_RF, RFLAGS_TF,
    };

    use super::*;

    const BASE_HPA: u64 = 0x1000_0000;
    const HV_RESERVED_SIZE: u64 = 8 * 1024 * 1024;
    const SWIOTLB_SIZE: u64 = 8 * 1024 * 1024;
    const PT_POOL_SIZE: u64 = 16 * 1024 * 1024;
    const P0_RAM_SIZE: u64 = 16 * 1024 * 1024;
    const AGENT_RAM_SIZE: u64 = 48 * 1024 * 1024;
    const AGENT_KERNEL_TYPED: u64 = AGENT_FIXED_KERNEL_MEM;
    const AGENT_DMA_OFFSET: u64 = AGENT_KERNEL_TYPED;
    const TEST_QUOTA: usize = 64;
    const TEST_REGS_GPA: u64 = 0x0010_0000;
    const VALID_USER_RIP: u64 = 0x0000_0000_0040_1000;
    const VALID_USER_RSP: u64 = 0x0000_0000_7FFF_F000;
    const VALID_USER_RFLAGS: u64 = RFLAGS_IF | RFLAGS_ALWAYS_1;
    const STACK_LEN: usize = 64;

    struct TestPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live_counts: BTreeMap<FrameId, u16>,
        next_hpa: FrameId,
    }

    impl TestPtMem {
        fn new(base_hpa: FrameId) -> Self {
            Self {
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                next_hpa: base_hpa,
            }
        }
    }

    impl PageTableMemory for TestPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let hpa = self.next_hpa;
            self.next_hpa += PAGE_SIZE;
            self.frames.insert(hpa, [0u64; ENTRIES_PER_TABLE]);
            self.live_counts.insert(hpa, 0);
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            assert!(self.frames.remove(&frame_hpa).is_some(), "double free");
            self.live_counts.remove(&frame_hpa);
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.frames[&table_hpa][index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.frames.get_mut(&table_hpa).unwrap()[index] = entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live_counts[&table_hpa]
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            *self.live_counts.get_mut(&table_hpa).unwrap() = count;
        }
    }

    fn make_entry_area_pdpt(mem: &mut TestPtMem, seed: u64) -> FrameId {
        let mut cursor = 0x0040_0000 + seed * 0x0010_0000;
        let mut next = || {
            let f = cursor;
            cursor += PAGE_SIZE;
            f
        };
        let frames = EntryAreaFrames {
            trampoline_hpa: next(),
            gdt_tss_hpa: next(),
            idt_hpa: next(),
            meta_hpa: next(),
            syscall_stack_hpas: [next(), next(), next(), next()],
            ist_nmi_stack_hpas: [next(), next(), next(), next()],
            ist_db_stack_hpas: [next(), next(), next(), next()],
            ist_df_stack_hpas: [next(), next(), next(), next()],
            ist_mc_stack_hpas: [next(), next(), next(), next()],
            ist_vc_ve_stack_hpas: [next(), next(), next(), next()],
        };
        build_entry_area_pdpt(mem, &frames).expect("build entry area pdpt")
    }

    fn make_test_map() -> StaticPartitionMap {
        let hv_reserved = HpaRange::new(BASE_HPA, HV_RESERVED_SIZE);
        let swiotlb = HpaRange::new(hv_reserved.end().unwrap(), SWIOTLB_SIZE);
        let pt_pool = PtFramePool::new(HpaRange::new(swiotlb.end().unwrap(), PT_POOL_SIZE));
        let p0_base = pt_pool.hpa.end().unwrap();
        let a1_base = p0_base + P0_RAM_SIZE;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(p0_base, P0_RAM_SIZE),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            p0_worker_id: 0,
            pt_quota_frames: TEST_QUOTA as u32,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(a1_base, AGENT_RAM_SIZE),
            dma_offset: AGENT_DMA_OFFSET,
            kernel_typed_len: AGENT_KERNEL_TYPED,
            core_id: 1,
            p0_worker_id: 0,
            pt_quota_frames: TEST_QUOTA as u32,
        });

        let mut p0_worker_cores = [0u16; 8];
        p0_worker_cores[0] = 0;

        let map = StaticPartitionMap {
            hv_reserved,
            swiotlb,
            pt_pool,
            total_cores: 4,
            p0_worker_count: 1,
            p0_worker_cores,
            partition_count: 2,
            partitions,
        };
        map.validate().expect("test map must be valid");
        map
    }

    fn setup_env() -> (
        StaticPartitionMap,
        TestPtMem,
        AddressSpaceSet,
        AsidRoot,
        AsidRoot,
    ) {
        let map = make_test_map();
        let mut mem = TestPtMem::new(map.pt_pool.hpa.base);
        let p0_pdpt = make_entry_area_pdpt(&mut mem, 0);
        let a1_pdpt = make_entry_area_pdpt(&mut mem, 1);

        let mut set = AddressSpaceSet::new();
        set.init_partition0(&mut mem, &map, &[p0_pdpt], P0ProtLayout::data_only())
            .expect("init p0");
        let agent = set
            .init_agent(&mut mem, &map, 1, a1_pdpt, |gpa| {
                split_code_data_prot(gpa, 4 * 1024 * 1024)
            })
            .expect("init agent 1");
        let kernel_root = agent.agent_kernel_root().expect("kernel root");
        let user_root = agent.create_user_asid(&mut mem, 1).expect("create asid 1");

        (map, mem, set, kernel_root, user_root)
    }

    fn valid_user_regs() -> UserRegs {
        UserRegs {
            rax: 0x1111,
            rbx: 0x2222,
            rcx: 0x3333,
            rdx: 0x4444,
            rsi: 0x5555,
            rdi: 0x6666,
            rbp: 0x7777,
            rsp: VALID_USER_RSP,
            r8: 0x8888,
            r9: 0x9999,
            r10: 0xAAAA,
            r11: 0xBBBB,
            r12: 0xCCCC,
            r13: 0xDDDD,
            r14: 0xEEEE,
            r15: 0xFFFF,
            rip: VALID_USER_RIP,
            rflags: VALID_USER_RFLAGS,
            fs_base: 0x0000_0000_0080_0000,
            gs_base: 0x0000_0000_0081_0000,
        }
    }

    struct MockBackend {
        guest_regs: [u8; USER_REGS_SIZE],
        expected_gpa: u64,
        pending_events: u32,
        evt_masked: u32,
        active_cr3: u64,
        cr3_log: Vec<u64>,
        entered: bool,
        entered_with: Option<(SavedGprs, SegmentBases)>,
        entered_stacks_were_zero: bool,
        read_count: Cell<usize>,
        write_count: usize,
        mutate_after_read: Option<[u8; USER_REGS_SIZE]>,
        fail_write: Option<HvStatus>,
        next_trap: Option<UserExitTrap>,
        entry_stack: [u8; STACK_LEN],
        ist_nmi: [u8; STACK_LEN],
        ist_db: [u8; STACK_LEN],
        ist_df: [u8; STACK_LEN],
        ist_mc: [u8; STACK_LEN],
        ist_vc_ve: [u8; STACK_LEN],
    }

    impl MockBackend {
        fn new(regs: &UserRegs, kernel_cr3: u64, trap: Option<UserExitTrap>) -> Self {
            Self {
                guest_regs: encode_user_regs_le(regs),
                expected_gpa: TEST_REGS_GPA,
                pending_events: 0,
                evt_masked: 0,
                active_cr3: kernel_cr3,
                cr3_log: Vec::new(),
                entered: false,
                entered_with: None,
                entered_stacks_were_zero: false,
                read_count: Cell::new(0),
                write_count: 0,
                mutate_after_read: None,
                fail_write: None,
                next_trap: trap,
                entry_stack: [0xA1; STACK_LEN],
                ist_nmi: [0xA2; STACK_LEN],
                ist_db: [0xA3; STACK_LEN],
                ist_df: [0xA4; STACK_LEN],
                ist_mc: [0xA5; STACK_LEN],
                ist_vc_ve: [0xA6; STACK_LEN],
            }
        }

        fn all_stacks_zero(&self) -> bool {
            self.entry_stack.iter().all(|&b| b == 0)
                && self.ist_nmi.iter().all(|&b| b == 0)
                && self.ist_db.iter().all(|&b| b == 0)
                && self.ist_df.iter().all(|&b| b == 0)
                && self.ist_mc.iter().all(|&b| b == 0)
                && self.ist_vc_ve.iter().all(|&b| b == 0)
        }

        fn dirty_stacks(&mut self, byte: u8) {
            self.entry_stack.fill(byte);
            self.ist_nmi.fill(byte);
            self.ist_db.fill(byte);
            self.ist_df.fill(byte);
            self.ist_mc.fill(byte);
            self.ist_vc_ve.fill(byte);
        }
    }

    impl UserRunBackend for MockBackend {
        fn read_user_regs(
            &self,
            regs_gpa: u64,
            out: &mut [u8; USER_REGS_SIZE],
        ) -> Result<(), HvStatus> {
            assert_eq!(regs_gpa, self.expected_gpa);
            self.read_count.set(self.read_count.get() + 1);
            *out = self.guest_regs;
            Ok(())
        }

        fn write_user_regs(
            &mut self,
            regs_gpa: u64,
            data: &[u8; USER_REGS_SIZE],
        ) -> Result<(), HvStatus> {
            assert_eq!(regs_gpa, self.expected_gpa);
            self.write_count += 1;
            if let Some(err) = self.fail_write {
                return Err(err);
            }
            self.guest_regs = *data;
            Ok(())
        }

        fn read_event_state(&self) -> (u32, u32) {
            (self.pending_events, self.evt_masked)
        }

        fn active_cr3(&self) -> u64 {
            self.active_cr3
        }

        fn switch_cr3(&mut self, root: AsidRoot) {
            self.active_cr3 = root.cr3_value();
            self.cr3_log.push(self.active_cr3);
        }

        fn entry_stacks_mut(&mut self) -> CoreEntryStacks<'_> {
            CoreEntryStacks {
                entry_stack: &mut self.entry_stack,
                ist_nmi: &mut self.ist_nmi,
                ist_db: &mut self.ist_db,
                ist_df: &mut self.ist_df,
                ist_mc: &mut self.ist_mc,
                ist_vc_ve: Some(&mut self.ist_vc_ve),
            }
        }

        fn enter_user_asid(
            &mut self,
            gprs: &SavedGprs,
            segments: &SegmentBases,
            _xsave: &XsaveArea,
        ) -> UserExitTrap {
            self.entered = true;
            self.entered_with = Some((*gprs, *segments));
            self.entered_stacks_were_zero = self.all_stacks_zero();
            if let Some(mutated) = self.mutate_after_read.take() {
                self.guest_regs = mutated;
            }
            // Simulate user/trap residue left on entry/IST stacks before exit.
            self.dirty_stacks(0xEE);
            self.next_trap.take().expect("expected mock trap")
        }
    }

    #[test]
    fn user_regs_le_codec_round_trips() {
        let regs = valid_user_regs();
        let encoded = encode_user_regs_le(&regs);
        assert_eq!(decode_user_regs_le(&encoded), regs);
    }

    #[test]
    fn rejects_partition0_bad_asid_uncreated_asid_and_bad_regs_gpa() {
        let (map, mut mem, mut set, kernel_root, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, kernel_root.cr3_value(), None);
        let orig_bytes = backend.guest_regs;

        // Partition 0 rejected with Eperm.
        assert_eq!(
            run_user_asid(
                &set,
                &map,
                &mut backend,
                0,
                1,
                TEST_REGS_GPA,
                &mut xsave,
                &cfg
            ),
            Err(HvStatus::Eperm)
        );
        // Uninitialized partition rejected with Einval.
        assert_eq!(
            run_user_asid(
                &set,
                &map,
                &mut backend,
                2,
                1,
                TEST_REGS_GPA,
                &mut xsave,
                &cfg
            ),
            Err(HvStatus::Einval)
        );
        // Kernel ASID (0) and > MAX_USER_ASIDS rejected with Einval.
        for bad_asid in [0u16, MAX_USER_ASIDS + 1, u16::MAX] {
            assert_eq!(
                run_user_asid(
                    &set,
                    &map,
                    &mut backend,
                    1,
                    bad_asid,
                    TEST_REGS_GPA,
                    &mut xsave,
                    &cfg
                ),
                Err(HvStatus::Einval)
            );
        }
        // Uncreated valid ASID rejected with Einval.
        assert_eq!(
            run_user_asid(
                &set,
                &map,
                &mut backend,
                1,
                7,
                TEST_REGS_GPA,
                &mut xsave,
                &cfg
            ),
            Err(HvStatus::Einval)
        );

        // Misaligned regs_gpa -> Einval.
        for misaligned in [TEST_REGS_GPA + 1, TEST_REGS_GPA + 4, TEST_REGS_GPA + 7] {
            assert_eq!(
                run_user_asid(&set, &map, &mut backend, 1, 1, misaligned, &mut xsave, &cfg),
                Err(HvStatus::Einval)
            );
        }
        // Null, overflowing, or OOB (past [KERNEL_TYPED_MEM]) regs_gpa -> Efault.
        for bad_gpa in [
            0u64,
            AGENT_KERNEL_TYPED - (USER_REGS_SIZE as u64) + 8,
            AGENT_KERNEL_TYPED,
            AGENT_DMA_OFFSET,
            AGENT_DMA_OFFSET + AGENT_DMA_ARENA_SIZE,
            u64::MAX - 7,
        ] {
            assert_eq!(
                run_user_asid(&set, &map, &mut backend, 1, 1, bad_gpa, &mut xsave, &cfg),
                Err(HvStatus::Efault)
            );
        }

        assert!(!backend.entered);
        assert_eq!(backend.write_count, 0);
        assert_eq!(backend.guest_regs, orig_bytes);
        assert_eq!(backend.active_cr3(), kernel_root.cr3_value());
        assert!(backend.cr3_log.is_empty());

        set.destroy_all(&mut mem);
    }

    #[test]
    fn rejects_invalid_user_regs_without_entering_or_modifying_buffer() {
        let (map, mut mem, mut set, kernel_root, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();

        type RegMutator = (&'static str, fn(&mut UserRegs));
        let bad_cases: [RegMutator; 11] = [
            ("non-canonical rip", |r| r.rip = 0x0000_8000_0000_0000),
            ("kernel rip", |r| r.rip = 0xFFFF_FFFF_C000_0000),
            ("rip at USER_VA_LIMIT", |r| r.rip = USER_VA_LIMIT),
            ("non-canonical rsp", |r| r.rsp = 0x0001_0000_0000_0000),
            ("kernel rsp", |r| r.rsp = 0xFFFF_8000_0000_1000),
            ("IF=0", |r| r.rflags &= !RFLAGS_IF),
            ("IOPL!=0", |r| r.rflags |= RFLAGS_IOPL_MASK),
            ("NT=1", |r| r.rflags |= RFLAGS_NT),
            ("TF/RF/AC set", |r| {
                r.rflags |= RFLAGS_TF | RFLAGS_RF | RFLAGS_AC
            }),
            ("kernel fs_base", |r| r.fs_base = 0xFFFF_8000_0000_0000),
            ("non-canonical gs_base", |r| {
                r.gs_base = 0x0000_8000_0000_0000
            }),
        ];

        for (label, mutate) in bad_cases {
            let mut regs = valid_user_regs();
            mutate(&mut regs);
            let mut backend = MockBackend::new(&regs, kernel_root.cr3_value(), None);
            // Even when an unmasked event is pending, invalid frames must fail with Einval.
            backend.pending_events = EV_TIMER;
            let orig_bytes = backend.guest_regs;

            let res = run_user_asid(
                &set,
                &map,
                &mut backend,
                1,
                1,
                TEST_REGS_GPA,
                &mut xsave,
                &cfg,
            );
            assert_eq!(res, Err(HvStatus::Einval), "case {label}");
            assert!(!backend.entered, "must not enter user for {label}");
            assert_eq!(backend.write_count, 0, "must not write back for {label}");
            assert_eq!(backend.guest_regs, orig_bytes, "buffer touched for {label}");
            assert_eq!(backend.active_cr3(), kernel_root.cr3_value());
            assert!(backend.cr3_log.is_empty());
        }

        set.destroy_all(&mut mem);
    }

    #[test]
    fn pending_unmasked_event_returns_immediately_without_entering_user() {
        let (map, mut mem, mut set, kernel_root, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, kernel_root.cr3_value(), None);
        backend.pending_events = EV_TIMER | EV_VIRTIO_NET;
        backend.evt_masked = 0;

        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("immediate PendingEvent");

        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::PendingEvent as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            }
        );
        assert!(!backend.entered);
        assert!(backend.cr3_log.is_empty());
        assert_eq!(backend.active_cr3(), kernel_root.cr3_value());
        // Pending bits stay set until the guest drains them.
        assert_eq!(backend.pending_events, EV_TIMER | EV_VIRTIO_NET);
        assert_eq!(backend.write_count, 1);
        assert_eq!(decode_user_regs_le(&backend.guest_regs), regs);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn masked_pending_event_does_not_preempt_entry() {
        let (map, mut mem, mut set, kernel_root, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let trap = UserExitTrap::Syscall {
            gprs: SavedGprs::from_user_regs(&regs),
            segments: SegmentBases::from_user_regs(&regs),
            xsave,
        };
        let mut backend = MockBackend::new(&regs, kernel_root.cr3_value(), Some(trap));
        backend.pending_events = EV_TIMER;
        backend.evt_masked = 1;

        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("enters when evt_masked != 0");
        assert_eq!(info.exit_reason(), Ok(UserExitReason::Syscall));
        assert!(backend.entered);
        assert_eq!(
            backend.cr3_log,
            std::vec![user_root.cr3_value(), kernel_root.cr3_value()]
        );

        set.destroy_all(&mut mem);
    }

    #[test]
    fn syscall_exit_preserves_gprs_rcx_r11_restores_kernel_and_scrubs_stacks() {
        let (map, mut mem, mut set, kernel_root, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();

        let mut exit_gprs = SavedGprs::from_user_regs(&entry_regs);
        exit_gprs.rax = 1; // SYS_write
        exit_gprs.rcx = 0x0000_0000_0040_1002; // next RIP saved by SYSCALL
        exit_gprs.r11 = VALID_USER_RFLAGS | 0x01; // RFLAGS saved by SYSCALL (with CF)
        exit_gprs.r12 = 0xDEAD_BEEF_CAFE_BABE;
        let exit_segments = SegmentBases {
            fs_base: 0x0000_0000_0090_0000,
            gs_base: 0x0000_0000_0091_0000,
            kernel_gs_base: 0,
        };
        let mut exit_xsave = XsaveArea::new_init(&cfg).unwrap();
        exit_xsave.set_mxcsr(0x1F81);

        let trap = UserExitTrap::Syscall {
            gprs: exit_gprs,
            segments: exit_segments,
            xsave: exit_xsave,
        };
        let mut backend = MockBackend::new(&entry_regs, kernel_root.cr3_value(), Some(trap));

        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("syscall exit");

        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            }
        );
        assert!(backend.entered);
        assert!(backend.entered_stacks_were_zero);
        assert!(backend.all_stacks_zero());
        assert_eq!(
            backend.cr3_log,
            std::vec![user_root.cr3_value(), kernel_root.cr3_value()]
        );
        assert_eq!(backend.active_cr3(), kernel_root.cr3_value());
        assert_eq!(xsave.mxcsr(), 0x1F81);

        let out = decode_user_regs_le(&backend.guest_regs);
        assert_eq!(out.rax, 1);
        assert_eq!(out.rcx, 0x0000_0000_0040_1002);
        assert_eq!(out.r11, VALID_USER_RFLAGS | 0x01);
        assert_eq!(out.r12, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(out.fs_base, exit_segments.fs_base);
        assert_eq!(out.gs_base, exit_segments.gs_base);

        let hc = run_user_result_to_hypercall(Ok(info));
        assert_eq!(hc.rax, HvStatus::Ok.as_u64());
        assert_eq!(hc.rdx, UserExitReason::Syscall as u64);
        assert_eq!(hc.rsi, 0);
        assert_eq!(hc.rdi, 0);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn page_fault_exit_captures_cr2_and_error_code() {
        let (map, mut mem, mut set, kernel_root, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();
        let fault_va = 0x0000_0000_0060_0040;
        let err_code = 0b111u64; // P=1, W=1, U=1

        let trap = UserExitTrap::PageFault {
            gprs: SavedGprs::from_user_regs(&entry_regs),
            segments: SegmentBases::from_user_regs(&entry_regs),
            xsave,
            cr2: fault_va,
            error_code: err_code,
        };
        let mut backend = MockBackend::new(&entry_regs, kernel_root.cr3_value(), Some(trap));

        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("page fault exit");

        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::PageFault as u32,
                vector: ExceptionVector::PageFault as u32,
                fault_addr: fault_va,
                error_code: err_code,
            }
        );
        assert!(backend.all_stacks_zero());
        assert_eq!(
            backend.cr3_log,
            std::vec![user_root.cr3_value(), kernel_root.cr3_value()]
        );

        let hc = run_user_result_to_hypercall(Ok(info));
        assert_eq!(hc.rax, HvStatus::Ok.as_u64());
        assert_eq!(hc.rdx, (1u64) | (14u64 << 32));
        assert_eq!(hc.rsi, fault_va);
        assert_eq!(hc.rdi, err_code);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn exception_exit_routes_user_faults_and_blocks_supervisor_or_fatal_faults() {
        let (map, mut mem, mut set, kernel_root, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();

        // User-origin #GP (vector 13) -> delivered as UserExitReason::Exception.
        let gp_frame = ExceptionFrame {
            vector: ExceptionVector::GeneralProtection as u64,
            error_code: 0x20,
            rip: VALID_USER_RIP,
            cs: USER_CODE64_SELECTOR as u64,
            rflags: VALID_USER_RFLAGS,
            rsp: VALID_USER_RSP,
            ss: USER_DATA_SELECTOR as u64,
            cr2: 0x1234, // ignored for non-#PF
            saved_cr3: user_root.cr3_value(),
            from_user: 1,
        };
        let mut backend = MockBackend::new(
            &entry_regs,
            kernel_root.cr3_value(),
            Some(UserExitTrap::Exception {
                gprs: SavedGprs::from_user_regs(&entry_regs),
                segments: SegmentBases::from_user_regs(&entry_regs),
                xsave,
                frame: gp_frame,
            }),
        );
        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("deliverable #GP");
        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::Exception as u32,
                vector: 13,
                fault_addr: 0,
                error_code: 0x20,
            }
        );

        // User-origin #PF (vector 14) via ExceptionFrame promotes to PageFault.
        let pf_frame = ExceptionFrame {
            vector: ExceptionVector::PageFault as u64,
            error_code: 0x4,
            cr2: 0x0050_0000,
            ..gp_frame
        };
        let mut backend = MockBackend::new(
            &entry_regs,
            kernel_root.cr3_value(),
            Some(UserExitTrap::Exception {
                gprs: SavedGprs::from_user_regs(&entry_regs),
                segments: SegmentBases::from_user_regs(&entry_regs),
                xsave,
                frame: pf_frame,
            }),
        );
        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("deliverable #PF");
        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::PageFault as u32,
                vector: 14,
                fault_addr: 0x0050_0000,
                error_code: 0x4,
            }
        );

        // Supervisor-origin #GP, #DF, #MC, #NMI, and cs/from_user mismatch must
        // NEVER leak to the guest: fail closed with Efault, restore kernel CR3,
        // scrub stacks, and leave caller buffer untouched.
        let forbidden_frames = [
            ExceptionFrame {
                cs: HV_CODE64_SELECTOR as u64,
                from_user: 0,
                ..gp_frame
            },
            ExceptionFrame {
                cs: USER_CODE64_SELECTOR as u64,
                from_user: 0,
                ..gp_frame
            },
            ExceptionFrame {
                vector: ExceptionVector::DoubleFault as u64,
                ..gp_frame
            },
            ExceptionFrame {
                vector: ExceptionVector::MachineCheck as u64,
                ..gp_frame
            },
            ExceptionFrame {
                vector: ExceptionVector::NonMaskableInterrupt as u64,
                ..gp_frame
            },
        ];

        for frame in forbidden_frames {
            let mut backend = MockBackend::new(
                &entry_regs,
                kernel_root.cr3_value(),
                Some(UserExitTrap::Exception {
                    gprs: SavedGprs::from_user_regs(&entry_regs),
                    segments: SegmentBases::from_user_regs(&entry_regs),
                    xsave: XsaveArea::new_init(&cfg).unwrap(),
                    frame,
                }),
            );
            let orig_bytes = backend.guest_regs;
            let res = run_user_asid(
                &set,
                &map,
                &mut backend,
                1,
                1,
                TEST_REGS_GPA,
                &mut xsave,
                &cfg,
            );
            assert_eq!(res, Err(HvStatus::Efault));
            assert_eq!(backend.write_count, 0);
            assert_eq!(backend.guest_regs, orig_bytes);
            assert_eq!(backend.active_cr3(), kernel_root.cr3_value());
            assert!(backend.all_stacks_zero());
        }

        // Error result zeroes RDX/RSI/RDI in hypercall encoding.
        let hc_err = run_user_result_to_hypercall(Err(HvStatus::Efault));
        assert_eq!(hc_err.rax, HvStatus::Efault.as_u64());
        assert_eq!(hc_err.rdx, 0);
        assert_eq!(hc_err.rsi, 0);
        assert_eq!(hc_err.rdi, 0);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn post_entry_pending_event_restores_kernel_and_preserves_state() {
        let (map, mut mem, mut set, kernel_root, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();
        let mut saved = SavedGprs::from_user_regs(&entry_regs);
        saved.rip = VALID_USER_RIP + 0x42;

        let mut backend = MockBackend::new(
            &entry_regs,
            kernel_root.cr3_value(),
            Some(UserExitTrap::PendingEvent {
                gprs: saved,
                segments: SegmentBases::from_user_regs(&entry_regs),
                xsave,
            }),
        );
        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("preempted by PendingEvent");

        assert_eq!(info.exit_reason(), Ok(UserExitReason::PendingEvent));
        assert_eq!(
            backend.cr3_log,
            std::vec![user_root.cr3_value(), kernel_root.cr3_value()]
        );
        assert!(backend.all_stacks_zero());
        assert_eq!(
            decode_user_regs_le(&backend.guest_regs).rip,
            VALID_USER_RIP + 0x42
        );

        set.destroy_all(&mut mem);
    }

    #[test]
    fn copy_then_validate_uses_private_snapshot_and_leaves_buffer_untouched_on_write_error() {
        let (map, mut mem, mut set, kernel_root, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();
        let mut poisoned_regs = entry_regs;
        poisoned_regs.rip = 0xFFFF_FFFF_FFFF_0000;

        let trap = UserExitTrap::Syscall {
            gprs: SavedGprs::from_user_regs(&entry_regs),
            segments: SegmentBases::from_user_regs(&entry_regs),
            xsave,
        };
        let mut backend = MockBackend::new(&entry_regs, kernel_root.cr3_value(), Some(trap));
        backend.mutate_after_read = Some(encode_user_regs_le(&poisoned_regs));

        let info = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut xsave,
            &cfg,
        )
        .expect("snapshot stays isolated from post-read mutation");
        assert_eq!(info.exit_reason(), Ok(UserExitReason::Syscall));
        assert_eq!(backend.read_count.get(), 1);
        // The backend entered CPL3 strictly with the copied validated RIP.
        assert_eq!(backend.entered_with.unwrap().0.rip, VALID_USER_RIP);

        // Write-back error returns Err and leaves xsave unmodified.
        let mut dirty_xsave = XsaveArea::new_init(&cfg).unwrap();
        dirty_xsave.set_mxcsr(0x1F82);
        let mut orig_xsave = XsaveArea::new_init(&cfg).unwrap();
        let mut backend = MockBackend::new(
            &entry_regs,
            kernel_root.cr3_value(),
            Some(UserExitTrap::Syscall {
                gprs: SavedGprs::from_user_regs(&entry_regs),
                segments: SegmentBases::from_user_regs(&entry_regs),
                xsave: dirty_xsave,
            }),
        );
        backend.fail_write = Some(HvStatus::Efault);
        let orig_bytes = backend.guest_regs;
        let res = run_user_asid(
            &set,
            &map,
            &mut backend,
            1,
            1,
            TEST_REGS_GPA,
            &mut orig_xsave,
            &cfg,
        );
        assert_eq!(res, Err(HvStatus::Efault));
        assert_eq!(backend.guest_regs, orig_bytes);
        assert_eq!(orig_xsave.mxcsr(), 0x1F80);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn invalid_xsave_area_rejected_before_entering_user_asid() {
        let (map, mut mem, mut set, kernel_root, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut bad_xsave = XsaveArea::new_init(&cfg).unwrap();
        bad_xsave.set_xcomp_bv(1); // non-zero xcomp_bv rejected by HV10
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, kernel_root.cr3_value(), None);
        let orig_bytes = backend.guest_regs;

        assert_eq!(
            run_user_asid(
                &set,
                &map,
                &mut backend,
                1,
                1,
                TEST_REGS_GPA,
                &mut bad_xsave,
                &cfg
            ),
            Err(HvStatus::Einval)
        );
        assert!(!backend.entered);
        assert_eq!(backend.write_count, 0);
        assert_eq!(backend.guest_regs, orig_bytes);
        assert!(backend.cr3_log.is_empty());

        set.destroy_all(&mut mem);
    }
}
