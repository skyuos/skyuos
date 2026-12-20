//! `RunUserAsid` hypercall handler with copy-then-validate register staging,
//! safe-entry checks, pre-entry event preemption, `HV07` exception routing,
//! `HV10` stack scrubbing, and copy-on-success write-back
//! (`HV14-run-user-asid`, design §3.2 & §3.3).
//!
//! Host-testable dispatch logic is `#![no_std]`, zero-heap, and safe Rust.
//! On bare metal (`x86_64-unknown-none`), `cvm-hv`'s `.text` and `.bss` are
//! mapped **only** in `hv_cr3[c]`, never in a user-ASID root or guest kernel
//! root. Therefore [`UserRunBackend::enter_user_asid`] is a **single**
//! trampoline-backed transition living in `ENTRY_AREA_TRAMPOLINE_VA` that:
//! 1. switches `CR3` from `hv_cr3[c]` to `user_root`,
//! 2. restores user GPRs and enters CPL3 via `IRETQ`,
//! 3. catches `SYSCALL` (`HV06`) or exceptions/faults (`HV07`), which
//!    unconditionally restore `hv_cr3[c]` before entering Rust, and
//! 4. returns to [`run_user_asid`] strictly after `hv_cr3[c]` is active again.
//!
//! Restoration of the partition's `kernel_root` (`asid = 0`) happens in the
//! `SYSCALL`-return trampoline when returning to the partition kernel.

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

/// Byte offset inside the 4 KiB `ENTRY_AREA_TRAMPOLINE_VA` page where `HV14`'s
/// `CR3`-switching CPL3 entry trampoline is installed.
///
/// Sits strictly between `HV06`'s `SYSCALL` trampoline (`[0x0000..0x0500)`) and
/// `HV07`'s exception/IST stubs (`[0x0800..0x1000)`).
pub const RUN_USER_STUB_OFFSET: usize = 0x500;

/// Maximum byte size reserved for `HV14`'s entry-area trampoline
/// (`[0x500..0x800)`).
pub const RUN_USER_STUB_MAX_LEN: usize = 0x300;

/// Virtual address of `HV14`'s CPL3 entry trampoline inside `ENTRY_AREA_VA`.
pub const RUN_USER_STUB_VA: u64 =
    crate::entry_area::ENTRY_AREA_TRAMPOLINE_VA + (RUN_USER_STUB_OFFSET as u64);

const _: () = {
    assert!(USER_REGS_SIZE == 160);
    assert!(USER_REGS_ALIGN == 8);
    assert!(
        RUN_USER_STUB_OFFSET + RUN_USER_STUB_MAX_LEN <= crate::exceptions::EXCEPTION_STUB_OFFSET
    );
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

/// Outcome returned by [`UserRunBackend::enter_user_asid`] after the
/// entry-area trampoline has restored `hv_cr3[c]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserExitTrap {
    /// User mode executed `SYSCALL`; `gprs.rcx` holds next `RIP`, `gprs.r11`
    /// holds `RFLAGS`, and all other GPRs are preserved.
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

/// Host-testable execution seam for `RunUserAsid`.
///
/// Ordinary Rust executes exclusively on `hv_cr3[c]`, so there are no separate
/// `switch_cr3(user_root)` / `switch_cr3(kernel_root)` methods on this trait:
/// [`Self::enter_user_asid`] performs the `hv_cr3[c] -> user_root -> CPL3 ->
/// trap -> hv_cr3[c]` round-trip atomically through `ENTRY_AREA_TRAMPOLINE_VA`.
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

    /// Returns the currently loaded `CR3` value (must be `hv_cr3[c]` before and
    /// after [`Self::enter_user_asid`]).
    fn active_cr3(&self) -> u64;

    /// Returns mutable slices for the physical core's entry and IST stacks so
    /// [`scrub_entry_and_ist_stacks`] clears them on transitions.
    fn entry_stacks_mut(&mut self) -> CoreEntryStacks<'_>;

    /// Atomically transitions from `hv_cr3[c]` into `user_root` CPL3 via the
    /// `ENTRY_AREA_TRAMPOLINE_VA` trampoline, handles the exit trap (`SYSCALL`,
    /// `#PF`, exception, or pending event) through `HV06`/`HV07`, and returns
    /// **only after `hv_cr3[c]` is active again**.
    ///
    /// [`run_user_asid`] calls this strictly after validating the privately
    /// copied [`UserRegs`], confirming no unmasked event is pending, validating
    /// `xsave`, and scrubbing entry/IST stacks.
    fn enter_user_asid(
        &mut self,
        user_root: AsidRoot,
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
/// 6. Scrubs entry/IST stacks via [`scrub_entry_and_ist_stacks`] before and
///    after calling the single trampoline-backed
///    [`UserRunBackend::enter_user_asid`] transition (which switches `CR3` to
///    `user_root` inside `ENTRY_AREA_TRAMPOLINE_VA` and restores `hv_cr3[c]`
///    before returning to Rust). The `SYSCALL`-return trampoline restores the
///    partition's `kernel_root` (`asid = 0`) on final return to the guest kernel.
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

    let _kernel_root = space.agent_kernel_root().ok_or(HvStatus::Einval)?;
    let user_root = space.user_root(asid).ok_or(HvStatus::Einval)?;

    validate_regs_gpa(regs_gpa, slice.kernel_typed_len)?;

    // Copy once into a private hypervisor stack slot before validating.
    let mut raw_buf = [0u8; USER_REGS_SIZE];
    backend.read_user_regs(regs_gpa, &mut raw_buf)?;
    let copied_regs = decode_user_regs_le(&raw_buf);

    // Validate the copied snapshot strictly via HV06 + HV10 before checking
    // events or entering user mode.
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

    // Scrub entry/IST stacks on hv_cr3[c] before entering the trampoline.
    {
        let mut stacks = backend.entry_stacks_mut();
        scrub_entry_and_ist_stacks(&mut stacks);
    }

    // Single atomic trampoline-backed transition:
    // hv_cr3[c] -> user_root CPL3 -> trap (HV06/HV07) -> hv_cr3[c].
    let trap = backend.enter_user_asid(user_root, &entry_gprs, &entry_segments, user_xsave);

    // Always scrub entry/IST stacks after hv_cr3[c] is active again.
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

/// Bare-metal `ENTRY_AREA_TRAMPOLINE_VA` CPL3 user-ASID entry/exit bridge.
///
/// Installed into `[ENTRY_AREA_TRAMPOLINE_VA + RUN_USER_STUB_OFFSET ..]` after
/// `HV06`'s `SYSCALL` trampoline and `HV07`'s exception/IST stubs. Executes the
/// `CR3` switch to `user_root` and `IRETQ` into CPL3 strictly from the
/// supervisor-only `R-X` entry-area page, and relies on `HV06`/`HV07` to switch
/// `CR3` back to `hv_cr3[c]` before invoking the capture hooks that return to
/// the caller inside `cvm-hv`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use core::arch::global_asm;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    use hv_abi::{HvStatus, UserExitReason};

    use super::{UserExitTrap, RUN_USER_STUB_MAX_LEN, RUN_USER_STUB_OFFSET, RUN_USER_STUB_VA};
    use crate::address_space::AsidRoot;
    use crate::context_switch::{
        SavedGprs, SegmentBases, XsaveArea, GPR_OFF_R10, GPR_OFF_R11, GPR_OFF_R12, GPR_OFF_R13,
        GPR_OFF_R14, GPR_OFF_R15, GPR_OFF_R8, GPR_OFF_R9, GPR_OFF_RAX, GPR_OFF_RBP, GPR_OFF_RBX,
        GPR_OFF_RCX, GPR_OFF_RDI, GPR_OFF_RDX, GPR_OFF_RFLAGS, GPR_OFF_RIP, GPR_OFF_RSI,
        GPR_OFF_RSP,
    };
    use crate::entry_area::{
        ENTRY_AREA_META_VA, HV_DATA_SELECTOR, SYSCALL_STACK_TOP_VA, USER_CODE64_SELECTOR,
        USER_DATA_SELECTOR,
    };
    use crate::exceptions::{
        clear_exception_hook, register_exception_hook, route_exception, ExceptionAction,
        ExceptionFrame, ExceptionVector, CR3_ADDR_MASK,
    };
    use crate::gdt_idt::read_cr3;
    use crate::page_table::is_valid_phys_4k;
    use crate::syscall::{
        clear_hypercall_handler, register_hypercall_handler, HypercallRegs, HypercallResult,
        META_OFF_HV_STACK_TOP, RFLAGS_ALWAYS_1,
    };

    const CR4_PCIDE: u64 = 1 << 17;
    const USER_TRAP_STACK_SIZE: usize = 16 * 1024;

    #[repr(C, align(16))]
    struct TrapStack([u8; USER_TRAP_STACK_SIZE]);

    struct StaticTrapStack(UnsafeCell<TrapStack>);

    // Safety: used exclusively on the active core while a trampoline round-trip is in flight.
    unsafe impl Sync for StaticTrapStack {}

    static USER_TRAP_STACK: StaticTrapStack =
        StaticTrapStack(UnsafeCell::new(TrapStack([0u8; USER_TRAP_STACK_SIZE])));

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RunUserResumeCtx {
        saved_hv_rsp: u64,
        saved_hv_stack_top: u64,
        hv_cr3: u64,
        trap_kind: u32,
        _pad: u32,
        entry_gprs: SavedGprs,
        exit_gprs: SavedGprs,
        exit_segments: SegmentBases,
        exit_frame: ExceptionFrame,
    }

    impl RunUserResumeCtx {
        const fn zeroed() -> Self {
            Self {
                saved_hv_rsp: 0,
                saved_hv_stack_top: 0,
                hv_cr3: 0,
                trap_kind: 0,
                _pad: 0,
                entry_gprs: SavedGprs::zeroed(),
                exit_gprs: SavedGprs::zeroed(),
                exit_segments: SegmentBases::zeroed(),
                exit_frame: ExceptionFrame {
                    vector: 0,
                    error_code: 0,
                    rip: 0,
                    cs: 0,
                    rflags: 0,
                    rsp: 0,
                    ss: 0,
                    cr2: 0,
                    saved_cr3: 0,
                    from_user: 0,
                },
            }
        }
    }

    struct StaticResumeCtx(UnsafeCell<RunUserResumeCtx>);

    // Safety: guarded by RUN_USER_ACTIVE; only accessed on core 0 with interrupts masked in CPL0.
    unsafe impl Sync for StaticResumeCtx {}

    static RUN_USER_ACTIVE: AtomicBool = AtomicBool::new(false);
    static RUN_USER_CTX: StaticResumeCtx =
        StaticResumeCtx(UnsafeCell::new(RunUserResumeCtx::zeroed()));

    // Position-independent CPL3 user-ASID entry stub copied into
    // ENTRY_AREA_TRAMPOLINE_VA + RUN_USER_STUB_OFFSET.
    //
    // Signature:
    //   extern "C" fn(ctx: *mut RunUserResumeCtx, user_cr3: u64, entry_gprs: *const SavedGprs) -> u64
    //
    // Invariants:
    // - Called strictly on hv_cr3[c] with a private hypervisor stack.
    // - Saves callee-saved registers and caller RSP in ctx.saved_hv_rsp.
    // - Stages the 5-qword CPL3 IRETQ frame + 2 scratch qwords on
    //   SYSCALL_STACK_TOP_VA (mapped across both hv_cr3[c] and user_root).
    // - Loads all 15 non-RSP GPRs, switches CR3 to user_cr3 strictly inside
    //   ENTRY_AREA_TRAMPOLINE_VA, scrubs the 2 scratch qwords immediately, and
    //   executes IRETQ into CPL3.
    global_asm!(
        r#"
        .section .text.run_user_trampoline, "ax", @progbits
        .p2align 4
        .global cvm_hv_run_user_stub_start
        cvm_hv_run_user_stub_start:
            push rbp
            push rbx
            push r12
            push r13
            push r14
            push r15

            // Record the hypervisor resume RSP (ctx is in rdi).
            mov qword ptr [rdi + 0], rsp

            // Load CPL3 data selector into DS/ES before populating user GPRs.
            mov ax, {user_ss}
            mov ds, ax
            mov es, ax

            // Stage IRETQ frame + [guest_r10, user_cr3] on SYSCALL_STACK_TOP_VA.
            mov r10, {syscall_stack_top}
            mov qword ptr [r10 - 8],  {user_ss}
            mov rax, qword ptr [rdx + {gpr_rsp}]
            mov qword ptr [r10 - 16], rax
            mov rax, qword ptr [rdx + {gpr_rflags}]
            or  rax, {rflags_always_1}
            mov qword ptr [r10 - 24], rax
            mov qword ptr [r10 - 32], {user_cs}
            mov rax, qword ptr [rdx + {gpr_rip}]
            mov qword ptr [r10 - 40], rax
            mov rax, qword ptr [rdx + {gpr_r10}]
            mov qword ptr [r10 - 48], rax
            mov qword ptr [r10 - 56], rsi

            // Restore the remaining 14 GPRs while hv_cr3[c] is still active.
            mov rax, qword ptr [rdx + {gpr_rax}]
            mov rbx, qword ptr [rdx + {gpr_rbx}]
            mov rcx, qword ptr [rdx + {gpr_rcx}]
            mov rsi, qword ptr [rdx + {gpr_rsi}]
            mov rdi, qword ptr [rdx + {gpr_rdi}]
            mov rbp, qword ptr [rdx + {gpr_rbp}]
            mov r8,  qword ptr [rdx + {gpr_r8}]
            mov r9,  qword ptr [rdx + {gpr_r9}]
            mov r11, qword ptr [rdx + {gpr_r11}]
            mov r12, qword ptr [rdx + {gpr_r12}]
            mov r13, qword ptr [rdx + {gpr_r13}]
            mov r14, qword ptr [rdx + {gpr_r14}]
            mov r15, qword ptr [rdx + {gpr_r15}]
            mov rdx, qword ptr [rdx + {gpr_rdx}]

            // Switch RSP to the staged IRETQ frame, switch CR3 to user_root,
            // restore guest R10, scrub both scratch slots, and enter CPL3.
            lea rsp, [r10 - 40]
            mov r10, qword ptr [rsp - 16]
            mov cr3, r10
            mov r10, qword ptr [rsp - 8]
            mov qword ptr [rsp - 16], 0
            mov qword ptr [rsp - 8],  0
            iretq
        .global cvm_hv_run_user_stub_end
        cvm_hv_run_user_stub_end:

        .section .text.run_user_return, "ax", @progbits
        .p2align 4
        .global cvm_hv_run_user_return
        cvm_hv_run_user_return:
            // Invoked strictly after HV06/HV07 has restored hv_cr3[c].
            // rdi = saved_hv_rsp from RunUserResumeCtx.
            mov ax, {hv_ds}
            mov ds, ax
            mov es, ax
            mov rsp, rdi
            pop r15
            pop r14
            pop r13
            pop r12
            pop rbx
            pop rbp
            xor eax, eax
            ret
        "#,
        syscall_stack_top = const SYSCALL_STACK_TOP_VA as i32,
        user_ss = const USER_DATA_SELECTOR,
        user_cs = const USER_CODE64_SELECTOR,
        hv_ds = const HV_DATA_SELECTOR,
        rflags_always_1 = const RFLAGS_ALWAYS_1,
        gpr_rax = const GPR_OFF_RAX,
        gpr_rbx = const GPR_OFF_RBX,
        gpr_rcx = const GPR_OFF_RCX,
        gpr_rdx = const GPR_OFF_RDX,
        gpr_rsi = const GPR_OFF_RSI,
        gpr_rdi = const GPR_OFF_RDI,
        gpr_rbp = const GPR_OFF_RBP,
        gpr_r8 = const GPR_OFF_R8,
        gpr_r9 = const GPR_OFF_R9,
        gpr_r10 = const GPR_OFF_R10,
        gpr_r11 = const GPR_OFF_R11,
        gpr_r12 = const GPR_OFF_R12,
        gpr_r13 = const GPR_OFF_R13,
        gpr_r14 = const GPR_OFF_R14,
        gpr_r15 = const GPR_OFF_R15,
        gpr_rsp = const GPR_OFF_RSP,
        gpr_rip = const GPR_OFF_RIP,
        gpr_rflags = const GPR_OFF_RFLAGS,
    );

    extern "C" {
        static cvm_hv_run_user_stub_start: u8;
        static cvm_hv_run_user_stub_end: u8;
        fn cvm_hv_run_user_return(saved_hv_rsp: u64) -> !;
    }

    type RunUserStubFn = unsafe extern "C" fn(*mut RunUserResumeCtx, u64, *const SavedGprs) -> u64;

    /// Returns the raw assembled `HV14` CPL3 entry trampoline machine code.
    #[must_use]
    pub fn run_user_trampoline_bytes() -> &'static [u8] {
        let start = core::ptr::addr_of!(cvm_hv_run_user_stub_start) as usize;
        let end = core::ptr::addr_of!(cvm_hv_run_user_stub_end) as usize;
        let len = end.checked_sub(start).expect("run_user stub end < start");
        // Safety: symbols bracket immutable `.text.run_user_trampoline` bytes.
        unsafe { core::slice::from_raw_parts(start as *const u8, len) }
    }

    /// Copies the `HV14` CPL3 entry trampoline into
    /// `trampoline_direct_va + RUN_USER_STUB_OFFSET`.
    ///
    /// Call strictly **after** `HV06`'s [`crate::syscall::install_trampoline`]
    /// (which fills the page with `0xCC`) and `HV07`'s
    /// [`crate::exceptions::install_exception_stubs`].
    ///
    /// # Safety
    ///
    /// `trampoline_direct_va` must point to the exclusively owned, writable,
    /// 4 KiB-aligned backing frame mapped at `ENTRY_AREA_TRAMPOLINE_VA` (`R-X`).
    pub unsafe fn install_run_user_trampoline(trampoline_direct_va: u64) -> Result<(), HvStatus> {
        if trampoline_direct_va == 0 || !is_valid_phys_4k(trampoline_direct_va) {
            return Err(HvStatus::Einval);
        }
        let code = run_user_trampoline_bytes();
        if code.is_empty() || code.len() > RUN_USER_STUB_MAX_LEN {
            return Err(HvStatus::Einval);
        }
        let dst = (trampoline_direct_va as *mut u8).add(RUN_USER_STUB_OFFSET);
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
        Ok(())
    }

    #[inline]
    unsafe fn read_cr4() -> u64 {
        let cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4
    }

    #[inline]
    unsafe fn write_meta_hv_stack_top(top: u64) {
        let ptr = (ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64) as *mut u64;
        core::ptr::write_volatile(ptr, top);
    }

    #[inline]
    unsafe fn read_meta_hv_stack_top() -> u64 {
        let ptr = (ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64) as *const u64;
        core::ptr::read_volatile(ptr)
    }

    fn run_user_syscall_hook(regs: &HypercallRegs) -> HypercallResult {
        if !RUN_USER_ACTIVE.swap(false, Ordering::AcqRel) {
            return HypercallResult::status(HvStatus::Enosys);
        }
        // Safety: RUN_USER_ACTIVE was just transitioned true -> false on the
        // active core with hv_cr3[c] restored by HV06.
        unsafe {
            let ctx = &mut *RUN_USER_CTX.0.get();
            let guest_rsp_ptr = (regs as *const HypercallRegs as *const u8)
                .add(size_of::<HypercallRegs>() + 8) as *const u64;
            let guest_rsp = core::ptr::read_unaligned(guest_rsp_ptr);
            let mut gprs = ctx.entry_gprs;
            gprs.rax = regs.rax;
            gprs.rdi = regs.rdi;
            gprs.rsi = regs.rsi;
            gprs.rdx = regs.rdx;
            gprs.r10 = regs.r10;
            gprs.r8 = regs.r8;
            gprs.r9 = regs.r9;
            gprs.rcx = regs.rcx;
            gprs.r11 = regs.r11;
            gprs.rsp = guest_rsp;
            ctx.trap_kind = UserExitReason::Syscall as u32;
            ctx.exit_gprs = gprs;
            write_meta_hv_stack_top(ctx.saved_hv_stack_top);
            let resume_rsp = ctx.saved_hv_rsp;
            cvm_hv_run_user_return(resume_rsp);
        }
    }

    fn run_user_exception_hook(frame: &ExceptionFrame) -> Option<ExceptionAction> {
        if !RUN_USER_ACTIVE.load(Ordering::Acquire) {
            return None;
        }
        // Never intercept fatal aborts (#DF, #MC), #NMI, reserved vectors, or
        // supervisor-origin faults; let HV07 handle them via FatalHvPanic.
        let ExceptionAction::DeliverToPartition { vector, .. } = route_exception(frame) else {
            return None;
        };
        if !RUN_USER_ACTIVE.swap(false, Ordering::AcqRel) {
            return None;
        }
        // Safety: RUN_USER_ACTIVE was just transitioned true -> false on the
        // active core with hv_cr3[c] restored by HV07.
        unsafe {
            let ctx = &mut *RUN_USER_CTX.0.get();
            let mut gprs = ctx.entry_gprs;
            gprs.rip = frame.rip;
            gprs.rsp = frame.rsp;
            gprs.rflags = frame.rflags;
            ctx.trap_kind = if vector == ExceptionVector::PageFault {
                UserExitReason::PageFault as u32
            } else {
                UserExitReason::Exception as u32
            };
            ctx.exit_gprs = gprs;
            ctx.exit_frame = *frame;
            write_meta_hv_stack_top(ctx.saved_hv_stack_top);
            let resume_rsp = ctx.saved_hv_rsp;
            cvm_hv_run_user_return(resume_rsp);
        }
    }

    /// Executes one full bare-metal `hv_cr3[c] -> user_root CPL3 -> trap ->
    /// hv_cr3[c]` round-trip through [`RUN_USER_STUB_VA`].
    ///
    /// # Safety
    ///
    /// - Caller must run at CPL0 on `hv_cr3[c]` with `HV04`'s GDT/IDT/TSS,
    ///   `HV06`'s `SYSCALL` trampoline & MSRs, `HV07`'s exception stubs, and
    ///   `HV14`'s stub installed at `RUN_USER_STUB_VA`.
    /// - `user_root` must link core `c`'s supervisor-only `ENTRY_AREA_VA` at
    ///   `PML4[511]` and map valid CPL3 code/stack pages for `gprs`.
    /// - Interrupts must be masked and no concurrent caller may invoke this
    ///   function on the same core.
    pub unsafe fn execute_user_asid_via_trampoline(
        user_root: AsidRoot,
        gprs: &SavedGprs,
        segments: &SegmentBases,
        xsave: &XsaveArea,
    ) -> UserExitTrap {
        let hv_cr3 = read_cr3();
        let target_cr3 = if (read_cr4() & CR4_PCIDE) != 0 {
            user_root.cr3_value()
        } else {
            user_root.root_hpa & CR3_ADDR_MASK
        };

        let saved_hv_stack_top = read_meta_hv_stack_top();
        let trap_stack_top =
            ((USER_TRAP_STACK.0.get() as u64) + (USER_TRAP_STACK_SIZE as u64)) & !0xFu64;

        let ctx_ptr = RUN_USER_CTX.0.get();
        (*ctx_ptr) = RunUserResumeCtx::zeroed();
        (*ctx_ptr).saved_hv_stack_top = saved_hv_stack_top;
        (*ctx_ptr).hv_cr3 = hv_cr3;
        (*ctx_ptr).entry_gprs = *gprs;
        (*ctx_ptr).exit_segments = *segments;

        write_meta_hv_stack_top(trap_stack_top);
        register_hypercall_handler(run_user_syscall_hook);
        register_exception_hook(run_user_exception_hook);
        RUN_USER_ACTIVE.store(true, Ordering::Release);

        let stub: RunUserStubFn = core::mem::transmute(RUN_USER_STUB_VA as usize);
        let _ = stub(ctx_ptr, target_cr3, gprs as *const SavedGprs);

        // Upon return, HV06/HV07 + cvm_hv_run_user_return have restored hv_cr3[c].
        RUN_USER_ACTIVE.store(false, Ordering::Release);
        clear_exception_hook();
        clear_hypercall_handler();
        write_meta_hv_stack_top(saved_hv_stack_top);
        assert_eq!(read_cr3(), hv_cr3, "hv_cr3[c] must be active on return");

        let ctx = *ctx_ptr;
        match UserExitReason::try_from(ctx.trap_kind) {
            Ok(UserExitReason::Syscall) => UserExitTrap::Syscall {
                gprs: ctx.exit_gprs,
                segments: ctx.exit_segments,
                xsave: *xsave,
            },
            Ok(UserExitReason::PageFault) => UserExitTrap::PageFault {
                gprs: ctx.exit_gprs,
                segments: ctx.exit_segments,
                xsave: *xsave,
                cr2: ctx.exit_frame.cr2,
                error_code: ctx.exit_frame.error_code,
            },
            _ => UserExitTrap::Exception {
                gprs: ctx.exit_gprs,
                segments: ctx.exit_segments,
                xsave: *xsave,
                frame: ctx.exit_frame,
            },
        }
    }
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
    const TEST_HV_CR3: u64 = 0x0020_0000;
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

    fn setup_env() -> (StaticPartitionMap, TestPtMem, AddressSpaceSet, AsidRoot) {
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
        let user_root = agent.create_user_asid(&mut mem, 1).expect("create asid 1");

        (map, mem, set, user_root)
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
        hv_cr3: u64,
        active_cr3: u64,
        entered_user_roots: Vec<u64>,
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
        fn new(regs: &UserRegs, trap: Option<UserExitTrap>) -> Self {
            Self {
                guest_regs: encode_user_regs_le(regs),
                expected_gpa: TEST_REGS_GPA,
                pending_events: 0,
                evt_masked: 0,
                hv_cr3: TEST_HV_CR3,
                active_cr3: TEST_HV_CR3,
                entered_user_roots: Vec::new(),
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
            user_root: AsidRoot,
            gprs: &SavedGprs,
            segments: &SegmentBases,
            _xsave: &XsaveArea,
        ) -> UserExitTrap {
            // Ordinary Rust always enters the trampoline while hv_cr3[c] is active.
            assert_eq!(self.active_cr3, self.hv_cr3);
            self.entered = true;
            self.entered_user_roots.push(user_root.cr3_value());
            self.entered_with = Some((*gprs, *segments));
            self.entered_stacks_were_zero = self.all_stacks_zero();
            if let Some(mutated) = self.mutate_after_read.take() {
                self.guest_regs = mutated;
            }
            // Simulate user/trap residue left on entry/IST stacks before exit.
            self.dirty_stacks(0xEE);
            // Trampoline returns strictly after hv_cr3[c] is active again.
            self.active_cr3 = self.hv_cr3;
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
        let (map, mut mem, mut set, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, None);
        let orig_bytes = backend.guest_regs;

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
        for misaligned in [TEST_REGS_GPA + 1, TEST_REGS_GPA + 4, TEST_REGS_GPA + 7] {
            assert_eq!(
                run_user_asid(&set, &map, &mut backend, 1, 1, misaligned, &mut xsave, &cfg),
                Err(HvStatus::Einval)
            );
        }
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
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);
        assert!(backend.entered_user_roots.is_empty());

        set.destroy_all(&mut mem);
    }

    #[test]
    fn rejects_invalid_user_regs_without_entering_or_modifying_buffer() {
        let (map, mut mem, mut set, _user_root) = setup_env();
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
            let mut backend = MockBackend::new(&regs, None);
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
            assert_eq!(backend.active_cr3(), TEST_HV_CR3);
            assert!(backend.entered_user_roots.is_empty());
        }

        set.destroy_all(&mut mem);
    }

    #[test]
    fn pending_unmasked_event_returns_immediately_without_entering_user() {
        let (map, mut mem, mut set, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, None);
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
        assert!(backend.entered_user_roots.is_empty());
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);
        assert_eq!(backend.pending_events, EV_TIMER | EV_VIRTIO_NET);
        assert_eq!(backend.write_count, 1);
        assert_eq!(decode_user_regs_le(&backend.guest_regs), regs);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn masked_pending_event_does_not_preempt_entry() {
        let (map, mut mem, mut set, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let regs = valid_user_regs();
        let trap = UserExitTrap::Syscall {
            gprs: SavedGprs::from_user_regs(&regs),
            segments: SegmentBases::from_user_regs(&regs),
            xsave,
        };
        let mut backend = MockBackend::new(&regs, Some(trap));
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
        assert_eq!(backend.entered_user_roots, std::vec![user_root.cr3_value()]);
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn syscall_exit_preserves_gprs_rcx_r11_restores_hv_cr3_and_scrubs_stacks() {
        let (map, mut mem, mut set, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();

        let mut exit_gprs = SavedGprs::from_user_regs(&entry_regs);
        exit_gprs.rax = 1;
        exit_gprs.rcx = 0x0000_0000_0040_1002;
        exit_gprs.r11 = VALID_USER_RFLAGS | 0x01;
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
        let mut backend = MockBackend::new(&entry_regs, Some(trap));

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
        assert_eq!(backend.entered_user_roots, std::vec![user_root.cr3_value()]);
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);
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
        let (map, mut mem, mut set, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();
        let fault_va = 0x0000_0000_0060_0040;
        let err_code = 0b111u64;

        let trap = UserExitTrap::PageFault {
            gprs: SavedGprs::from_user_regs(&entry_regs),
            segments: SegmentBases::from_user_regs(&entry_regs),
            xsave,
            cr2: fault_va,
            error_code: err_code,
        };
        let mut backend = MockBackend::new(&entry_regs, Some(trap));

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
        assert_eq!(backend.entered_user_roots, std::vec![user_root.cr3_value()]);
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);

        let hc = run_user_result_to_hypercall(Ok(info));
        assert_eq!(hc.rax, HvStatus::Ok.as_u64());
        assert_eq!(hc.rdx, (1u64) | (14u64 << 32));
        assert_eq!(hc.rsi, fault_va);
        assert_eq!(hc.rdi, err_code);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn exception_exit_routes_user_faults_and_blocks_supervisor_or_fatal_faults() {
        let (map, mut mem, mut set, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();

        let gp_frame = ExceptionFrame {
            vector: ExceptionVector::GeneralProtection as u64,
            error_code: 0x20,
            rip: VALID_USER_RIP,
            cs: USER_CODE64_SELECTOR as u64,
            rflags: VALID_USER_RFLAGS,
            rsp: VALID_USER_RSP,
            ss: USER_DATA_SELECTOR as u64,
            cr2: 0x1234,
            saved_cr3: user_root.cr3_value(),
            from_user: 1,
        };
        let mut backend = MockBackend::new(
            &entry_regs,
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

        let pf_frame = ExceptionFrame {
            vector: ExceptionVector::PageFault as u64,
            error_code: 0x4,
            cr2: 0x0050_0000,
            ..gp_frame
        };
        let mut backend = MockBackend::new(
            &entry_regs,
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
            assert_eq!(backend.active_cr3(), TEST_HV_CR3);
            assert!(backend.all_stacks_zero());
        }

        let hc_err = run_user_result_to_hypercall(Err(HvStatus::Efault));
        assert_eq!(hc_err.rax, HvStatus::Efault.as_u64());
        assert_eq!(hc_err.rdx, 0);
        assert_eq!(hc_err.rsi, 0);
        assert_eq!(hc_err.rdi, 0);

        set.destroy_all(&mut mem);
    }

    #[test]
    fn post_entry_pending_event_restores_hv_cr3_and_preserves_state() {
        let (map, mut mem, mut set, user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut xsave = XsaveArea::new_init(&cfg).unwrap();
        let entry_regs = valid_user_regs();
        let mut saved = SavedGprs::from_user_regs(&entry_regs);
        saved.rip = VALID_USER_RIP + 0x42;

        let mut backend = MockBackend::new(
            &entry_regs,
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
        assert_eq!(backend.entered_user_roots, std::vec![user_root.cr3_value()]);
        assert_eq!(backend.active_cr3(), TEST_HV_CR3);
        assert!(backend.all_stacks_zero());
        assert_eq!(
            decode_user_regs_le(&backend.guest_regs).rip,
            VALID_USER_RIP + 0x42
        );

        set.destroy_all(&mut mem);
    }

    #[test]
    fn copy_then_validate_uses_private_snapshot_and_leaves_buffer_untouched_on_write_error() {
        let (map, mut mem, mut set, _user_root) = setup_env();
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
        let mut backend = MockBackend::new(&entry_regs, Some(trap));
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
        assert_eq!(backend.entered_with.unwrap().0.rip, VALID_USER_RIP);

        let mut dirty_xsave = XsaveArea::new_init(&cfg).unwrap();
        dirty_xsave.set_mxcsr(0x1F82);
        let mut orig_xsave = XsaveArea::new_init(&cfg).unwrap();
        let mut backend = MockBackend::new(
            &entry_regs,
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
        let (map, mut mem, mut set, _user_root) = setup_env();
        let cfg = XsaveConfig::sse_default();
        let mut bad_xsave = XsaveArea::new_init(&cfg).unwrap();
        bad_xsave.set_xcomp_bv(1);
        let regs = valid_user_regs();
        let mut backend = MockBackend::new(&regs, None);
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
        assert!(backend.entered_user_roots.is_empty());

        set.destroy_all(&mut mem);
    }
}
