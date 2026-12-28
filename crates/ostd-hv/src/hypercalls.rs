//! Typed wrappers and `SYSCALL` transport for the 8 agent hypercalls (`WS04`, design §3.2).
//!
//! # Calling Convention
//!
//! - Inputs: `RAX = nr` (`0..=7`), `RDI = arg0`, `RSI = arg1`, `RDX = arg2`, `R10 = arg3`.
//! - Outputs: `RAX = HvStatus`, `RDX`, `RSI`, `RDI`.
//! - Clobbers: `RCX`, `R11` (hardware), `RAX`, `RDI`, `RSI`, `RDX`, `R8`, `R9`, `R10`.
//! - Preserved: `RBX`, `RBP`, `R12..R15`, `RSP`.
//!
//! For [`hv_run_user_asid`], `RAX == HvStatus::Ok` **must** be verified before decoding
//! [`UserExitInfo`] from `[RDI, RSI, RDX]`, because `UserExitReason::Syscall == 0`.

use hv_abi::{HvCall, HvStatus, MmuProgress, ProtFlags, UserExitInfo};

use core::sync::atomic::{AtomicU64, Ordering};

/// Encodes `(ctx_id & 0x7FFF_FFFF_FFFF_FFFF) | (reset_flag << 63)` forwarded in `R10` on the
/// next `HvCall::RunUserAsid` invocation.
static NEXT_RUN_USER_CTX: AtomicU64 = AtomicU64::new(0);
/// Encodes a dead `ctx_id` to reclaim (`0` = none) forwarded in `R8` on the next
/// `HvCall::RunUserAsid` invocation.
static NEXT_RUN_USER_FREE: AtomicU64 = AtomicU64::new(0);
/// Encodes a parent `ctx_id` whose XSAVE image should be cloned into the entering child (`0` = none),
/// forwarded in `R9` on the next `HvCall::RunUserAsid` invocation.
static NEXT_RUN_USER_CLONE: AtomicU64 = AtomicU64::new(0);

/// Configures the per-task XSAVE context tag (`r10`), optional reclaimed context ID (`r8`),
/// and optional parent context ID to clone (`r9`) for the next `HvCall::RunUserAsid` hypercall.
pub fn set_next_run_user_ctx(ctx_tag: u64, free_ctx_id: u64) {
    set_next_run_user_ctx_with_clone(ctx_tag, free_ctx_id, 0);
}

/// Same as [`set_next_run_user_ctx`] with an explicit `clone_from_ctx_id` passed in `R9`.
pub fn set_next_run_user_ctx_with_clone(ctx_tag: u64, free_ctx_id: u64, clone_from_ctx_id: u64) {
    NEXT_RUN_USER_CTX.store(ctx_tag, Ordering::Release);
    NEXT_RUN_USER_FREE.store(free_ctx_id, Ordering::Release);
    NEXT_RUN_USER_CLONE.store(clone_from_ctx_id, Ordering::Release);
}

/// Invokes a raw hypercall via x86-64 `SYSCALL`.
///
/// Takes input registers `[rax, rdi, rsi, rdx, r10]` and returns `cvm-hv`'s actual
/// output registers `[rax, rdx, rsi, rdi]` without locally filtering `RAX`. The
/// 8 typed wrappers (`hv_mmu_map`..`hv_snap_commit_ack`) emit only `HvCallNumber`
/// (`0..=7`) via [`HvCall::to_raw_regs`]; leaving `raw_hypercall` unguarded lets
/// conformance suites such as `HV30` verify that `cvm-hv` itself rejects unknown
/// numbers and Partition 0 calls (`0x0100..=0x0106`) from agent partitions.
///
/// Callers must check `out[0]` (`RAX == HvStatus::Ok as u64`) before interpreting
/// `out[1..=3]` as [`UserExitInfo`] on `RunUserAsid`, since `UserExitReason::Syscall == 0`.
///
/// # Safety
///
/// `regs` must represent a hypercall invocation whose GPA and DMA arena arguments
/// do not violate Rust aliasing or memory safety invariants (for example,
/// `RunUserAsid`'s `regs_gpa` must point to a valid, aligned, exclusively owned
/// 160-byte [`hv_abi::UserRegs`] frame that `cvm-hv` may update in place).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(never)]
pub unsafe fn raw_hypercall(regs: [u64; 5]) -> [u64; 4] {
    let mut rax = regs[0];
    let mut rdi = regs[1];
    let mut rsi = regs[2];
    let mut rdx = regs[3];
    let (r10, r8, r9) = if rax == hv_abi::HvCallNumber::RunUserAsid.as_u64() && regs[4] == 0 {
        (
            NEXT_RUN_USER_CTX.swap(0, Ordering::AcqRel),
            NEXT_RUN_USER_FREE.swap(0, Ordering::AcqRel),
            NEXT_RUN_USER_CLONE.swap(0, Ordering::AcqRel),
        )
    } else {
        (regs[4], 0, 0)
    };

    // SAFETY: Caller guarantees the ABI and memory-safety preconditions above.
    // All hardware-clobbered (`rcx`, `r11`) and caller-saved (`r8`, `r9`, `r10`)
    // registers are declared as clobbers; `preserves_flags` is omitted because
    // condition codes are not guaranteed preserved across the hypercall boundary.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") rax,
            inout("rdi") rdi,
            inout("rsi") rsi,
            inout("rdx") rdx,
            inlateout("r10") r10 => _,
            inlateout("r8") r8 => _,
            inlateout("r9") r9 => _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }

    [rax, rdx, rsi, rdi]
}

/// Host stub for [`raw_hypercall`].
///
/// Returns `[HvStatus::Enosys, 0, 0, 0]` so host builds, `clippy`, and unit tests
/// run without executing `SYSCALL`.
///
/// # Safety
///
/// Same contract as the bare-metal `x86_64-unknown-none` implementation.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub unsafe fn raw_hypercall(_regs: [u64; 5]) -> [u64; 4] {
    [HvStatus::Enosys.as_u64(), 0, 0, 0]
}

/// Synchronously reads or writes a task's `XSAVE_SYNC_BYTES`-byte XSAVE slot via
/// `HvCallNumber::RunUserAsid` with `asid == KERNEL_ASID (0)` and `RunUserXsaveSyncOp` flags.
///
/// # Safety
///
/// `buf_gpa` must be a 64-byte-aligned guest physical address inside `[KERNEL_TYPED_MEM]`
/// pointing to an exclusively owned buffer of at least `hv_abi::XSAVE_SYNC_BYTES` bytes.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(never)]
pub unsafe fn hv_sync_task_xsave(op: hv_abi::RunUserXsaveSyncOp, buf_gpa: u64) -> HvStatus {
    let mut rax = hv_abi::HvCallNumber::RunUserAsid.as_u64();
    let rdi = hv_abi::KERNEL_ASID as u64;
    let rsi = buf_gpa;
    let rdx = 0u64;
    let r10 = op.encode_r10();
    let r8 = 0u64;
    let r9 = 0u64;

    // SAFETY: Caller guarantees `buf_gpa` alignment, ownership, and length.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") rax,
            inlateout("rdi") rdi => _,
            inlateout("rsi") rsi => _,
            inlateout("rdx") rdx => _,
            inlateout("r10") r10 => _,
            inlateout("r8") r8 => _,
            inlateout("r9") r9 => _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }

    HvStatus::try_from(rax as u32).unwrap_or(HvStatus::Einval)
}

/// Host stub for [`hv_sync_task_xsave`].
///
/// # Safety
///
/// Same contract as the bare-metal `x86_64-unknown-none` implementation.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub unsafe fn hv_sync_task_xsave(_op: hv_abi::RunUserXsaveSyncOp, _buf_gpa: u64) -> HvStatus {
    HvStatus::Enosys
}

fn call_mmu_with(
    call: HvCall,
    transport: impl FnOnce([u64; 5]) -> [u64; 4],
) -> Result<MmuProgress, HvStatus> {
    let out = transport(call.to_raw_regs());
    // out = [rax, rdx, rsi, rdi] -> MmuProgress::decode_regs expects [rax, rdx, rsi].
    MmuProgress::decode_regs([out[0], out[1], out[2]])
}

fn call_run_user_asid_with(
    asid: u16,
    regs_gpa: u64,
    transport: impl FnOnce([u64; 5]) -> [u64; 4],
) -> Result<UserExitInfo, HvStatus> {
    let call = HvCall::RunUserAsid { asid, regs_gpa };
    let out = transport(call.to_raw_regs());
    // WS04 §3.2: MUST check RAX == HvStatus::Ok before decoding UserExitInfo
    // because UserExitReason::Syscall == 0.
    let status = HvStatus::try_from(out[0]).map_err(|_| HvStatus::Einval)?;
    if status != HvStatus::Ok {
        return Err(status);
    }
    // out = [rax, rdx, rsi, rdi] -> UserExitInfo::decode_regs expects [rdi, rsi, rdx].
    UserExitInfo::decode_regs([out[3], out[2], out[1]])
}

fn call_status_with(
    call: HvCall,
    transport: impl FnOnce([u64; 5]) -> [u64; 4],
) -> Result<(), HvStatus> {
    let out = transport(call.to_raw_regs());
    let status = HvStatus::try_from(out[0]).map_err(|_| HvStatus::Einval)?;
    if status == HvStatus::Ok {
        Ok(())
    } else {
        Err(status)
    }
}

/// Calls `HvCall::MmuMap` (`RAX = 0`) to install or update a single 4 KiB user leaf PTE.
///
/// Arguments are forwarded verbatim to `cvm-hv` so the hypervisor performs semantic checks
/// (such as rejecting `asid = 0` or out-of-range GPAs).
///
/// # Safety
///
/// Callers must ensure `asid` is a valid user ASID (`1..=hv_abi::MAX_USER_ASIDS`), `vaddr`
/// is 4 KiB-aligned and below [`hv_abi::USER_VA_LIMIT`], `gpa` lies inside the partition's
/// `[USER_AND_CACHE_UNTYPED]` segment, and installing the mapping does not violate guest
/// memory-safety or `OstdUserSpace` invariants. Safe code must go through
/// [`frame_api::VmSpaceOps::map_untyped`].
pub unsafe fn hv_mmu_map(
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot: ProtFlags,
) -> Result<MmuProgress, HvStatus> {
    call_mmu_with(
        HvCall::MmuMap {
            asid,
            vaddr,
            gpa,
            prot,
        },
        // SAFETY: Caller upholds the `hv_mmu_map` safety contract; `cvm-hv`
        // validates and modifies only user-mode ASID tables.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::MmuUnmap` (`RAX = 1`) to unmap `[vaddr, vaddr + len)` in user `asid`.
///
/// Spends at most [`hv_abi::MMU_WORK_BUDGET`] work units per invocation; callers resume
/// from `progress.resume_vaddr`.
///
/// # Safety
///
/// Callers must ensure `asid` is a valid user ASID (`1..=hv_abi::MAX_USER_ASIDS`) and that
/// unmapping `[vaddr, vaddr + len)` does not invalidate memory assumed live by safe guest
/// code. Safe code must go through [`frame_api::VmSpaceOps::unmap`].
pub unsafe fn hv_mmu_unmap(asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, HvStatus> {
    call_mmu_with(
        HvCall::MmuUnmap { asid, vaddr, len },
        // SAFETY: Caller upholds the `hv_mmu_unmap` safety contract; `cvm-hv`
        // validates and modifies only user-mode ASID tables.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::MmuBatch` (`RAX = 2`) to apply up to [`hv_abi::MMU_WORK_BUDGET`] staged
/// [`hv_abi::MmuOp`] entries from `[STATIC_DMA_ARENA]` offset `batch_dma_off`.
///
/// # Safety
///
/// Callers must ensure `asid` is a valid user ASID (`1..=hv_abi::MAX_USER_ASIDS`),
/// `count <= hv_abi::MMU_WORK_BUDGET`, `batch_dma_off` points to `count` initialized,
/// validated [`hv_abi::MmuOp`] entries inside `[STATIC_DMA_ARENA]` (`MMU_BATCH_STAGING`),
/// and applying the batch does not violate guest memory-safety invariants. Safe code must
/// go through [`frame_api::VmSpaceOps::map_batch`] or [`frame_api::VmSpaceOps::protect`].
pub unsafe fn hv_mmu_batch(
    asid: u16,
    batch_dma_off: u32,
    count: u16,
) -> Result<MmuProgress, HvStatus> {
    call_mmu_with(
        HvCall::MmuBatch {
            asid,
            batch_dma_off,
            count,
        },
        // SAFETY: Caller upholds the `hv_mmu_batch` safety contract; `cvm-hv` copies
        // and validates ops from `[STATIC_DMA_ARENA]` before modifying user-mode ASID tables.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::RunUserAsid` (`RAX = 3`) to resume user `asid` from the register frame at
/// `regs_gpa`.
///
/// Checks `RAX == HvStatus::Ok` before decoding [`UserExitInfo`] from `[RDI, RSI, RDX]`.
///
/// # Safety
///
/// `regs_gpa` must point to a valid, properly aligned, exclusively owned 160-byte
/// [`hv_abi::UserRegs`] frame in guest RAM that `cvm-hv` may read and update in place
/// when returning `HvStatus::Ok`.
pub unsafe fn hv_run_user_asid(asid: u16, regs_gpa: u64) -> Result<UserExitInfo, HvStatus> {
    call_run_user_asid_with(
        asid,
        regs_gpa,
        // SAFETY: Caller guarantees `regs_gpa` meets the `UserRegs` frame contract.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::DmaNotify` (`RAX = 4`) to ring the coalesced Partition 0 doorbell.
pub fn hv_dma_notify(dev_queue_mask: u32) -> Result<(), HvStatus> {
    call_status_with(
        HvCall::DmaNotify { dev_queue_mask },
        // SAFETY: `DmaNotify` takes only a scalar bitmask and does not access guest memory.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::SetTimer` (`RAX = 5`) to arm this partition's monotonic guest timer.
pub fn hv_set_timer(deadline_ns: u64) -> Result<(), HvStatus> {
    call_status_with(
        HvCall::SetTimer { deadline_ns },
        // SAFETY: `SetTimer` takes only a scalar deadline and does not access guest memory.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::PollOrHalt` (`RAX = 6`) to yield until a pending event or timer fires.
pub fn hv_poll_or_halt() -> Result<(), HvStatus> {
    call_status_with(
        HvCall::PollOrHalt,
        // SAFETY: `PollOrHalt` takes no pointers or memory operands.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

/// Calls `HvCall::SnapCommitAck` (`RAX = 7`) to notify Partition 0 of a durable `SnapAck`
/// stored at `[STATIC_DMA_ARENA]` offset `ack_dma_off`.
pub fn hv_snap_commit_ack(ack_dma_off: u32) -> Result<(), HvStatus> {
    call_status_with(
        HvCall::SnapCommitAck { ack_dma_off },
        // SAFETY: `SnapCommitAck` passes an arena offset that `cvm-hv`/Partition 0 bounds-checks.
        |regs| unsafe { raw_hypercall(regs) },
    )
}

#[cfg(test)]
mod tests {
    use hv_abi::{HvCallNumber, UserExitReason, PAGE_SIZE};

    use super::*;

    #[test]
    fn host_raw_hypercall_returns_enosys_for_valid_and_invalid_numbers() {
        for nr in 0u64..=7 {
            let out = unsafe { raw_hypercall([nr, 0, 0, 0, 0]) };
            assert_eq!(out, [HvStatus::Enosys.as_u64(), 0, 0, 0]);
        }
        for bad in [8u64, 0x0100, 0x0106, u64::MAX] {
            let out = unsafe { raw_hypercall([bad, 1, 2, 3, 4]) };
            assert_eq!(out, [HvStatus::Enosys.as_u64(), 0, 0, 0]);
        }
    }

    #[test]
    fn typed_calls_emit_only_agent_call_numbers() {
        let all = [
            HvCall::MmuMap {
                asid: 1,
                vaddr: 0x1000,
                gpa: 0x2000,
                prot: ProtFlags::READ,
            },
            HvCall::MmuUnmap {
                asid: 1,
                vaddr: 0x1000,
                len: PAGE_SIZE,
            },
            HvCall::MmuBatch {
                asid: 1,
                batch_dma_off: 0,
                count: 1,
            },
            HvCall::RunUserAsid {
                asid: 1,
                regs_gpa: 0x2000,
            },
            HvCall::DmaNotify { dev_queue_mask: 1 },
            HvCall::SetTimer { deadline_ns: 42 },
            HvCall::PollOrHalt,
            HvCall::SnapCommitAck {
                ack_dma_off: 0x2000,
            },
        ];
        for (idx, call) in all.iter().enumerate() {
            let raw = call.to_raw_regs();
            assert_eq!(raw[0], idx as u64);
            assert!(HvCallNumber::try_from(raw[0]).is_ok());
        }
    }

    #[test]
    fn mmu_wrappers_encode_regs_and_decode_progress() {
        // MmuMap
        let expected_map = HvCall::MmuMap {
            asid: 3,
            vaddr: 0x40_0000,
            gpa: 0x0200_0000,
            prot: ProtFlags::READ.union(ProtFlags::EXEC),
        };
        let mut seen = [0u64; 5];
        let prog = call_mmu_with(expected_map, |regs| {
            seen = regs;
            [HvStatus::Ok.as_u64(), 1, 0, 0]
        })
        .unwrap();
        assert_eq!(seen, expected_map.to_raw_regs());
        assert_eq!(HvCall::from_raw_regs(seen), Ok(expected_map));
        assert_eq!(
            prog,
            MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            }
        );

        // MmuUnmap with partial progress
        let expected_unmap = HvCall::MmuUnmap {
            asid: 5,
            vaddr: 0x1000_0000,
            len: 128 * PAGE_SIZE,
        };
        let prog = call_mmu_with(expected_unmap, |regs| {
            seen = regs;
            [HvStatus::Ok.as_u64(), 0, 0x1004_0000, 0]
        })
        .unwrap();
        assert_eq!(seen, expected_unmap.to_raw_regs());
        assert_eq!(HvCall::from_raw_regs(seen), Ok(expected_unmap));
        assert_eq!(
            prog,
            MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0x1004_0000,
            }
        );

        // MmuBatch with partial ENOMEM progress
        let expected_batch = HvCall::MmuBatch {
            asid: 7,
            batch_dma_off: 0x0,
            count: 64,
        };
        let prog = call_mmu_with(expected_batch, |regs| {
            seen = regs;
            [HvStatus::Enomem.as_u64(), 17, 0, 0]
        })
        .unwrap();
        assert_eq!(seen, expected_batch.to_raw_regs());
        assert_eq!(HvCall::from_raw_regs(seen), Ok(expected_batch));
        assert_eq!(
            prog,
            MmuProgress {
                done: 17,
                status: HvStatus::Enomem.as_u32(),
                resume_vaddr: 0,
            }
        );

        // Nonzero upper 32 bits in rax/rdx and unknown status codes are rejected.
        assert_eq!(
            call_mmu_with(expected_map, |_| [
                HvStatus::Ok.as_u64() | (1 << 32),
                1,
                0,
                0
            ]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            call_mmu_with(expected_map, |_| [
                HvStatus::Ok.as_u64(),
                1 | (1 << 32),
                0,
                0
            ]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            call_mmu_with(expected_map, |_| [999, 0, 0, 0]),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn run_user_asid_encodes_regs_and_checks_status_before_decoding() {
        let mut seen = [0u64; 5];
        let expected = HvCall::RunUserAsid {
            asid: 9,
            regs_gpa: 0x0010_2000,
        };

        // Syscall exit (reason = 0)
        let info = call_run_user_asid_with(9, 0x0010_2000, |regs| {
            seen = regs;
            [HvStatus::Ok.as_u64(), UserExitReason::Syscall as u64, 0, 0]
        })
        .unwrap();
        assert_eq!(seen, expected.to_raw_regs());
        assert_eq!(HvCall::from_raw_regs(seen), Ok(expected));
        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            }
        );

        // PageFault exit with vector, fault_addr (rsi), and error_code (rdi)
        let packed_pf = (UserExitReason::PageFault as u64) | (14u64 << 32);
        let info = call_run_user_asid_with(9, 0x0010_2000, |_| {
            [HvStatus::Ok.as_u64(), packed_pf, 0xDEAD_BEEF_0000, 0x06]
        })
        .unwrap();
        assert_eq!(
            info,
            UserExitInfo {
                reason: UserExitReason::PageFault as u32,
                vector: 14,
                fault_addr: 0xDEAD_BEEF_0000,
                error_code: 0x06,
            }
        );

        // Error return MUST ignore rdx/rsi/rdi even if rdx would decode as Syscall (0)
        // or as an invalid exit reason.
        assert_eq!(
            call_run_user_asid_with(9, 0x0010_2000, |_| [
                HvStatus::Einval.as_u64(),
                0,
                0x1111,
                0x2222
            ]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            call_run_user_asid_with(9, 0x0010_2000, |_| [
                HvStatus::Efault.as_u64(),
                0xFFFF,
                0xAAAA,
                0xBBBB
            ]),
            Err(HvStatus::Efault)
        );
        assert_eq!(
            call_run_user_asid_with(9, 0x0010_2000, |_| [
                HvStatus::Ok.as_u64() | (1 << 32),
                0,
                0,
                0
            ]),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn status_only_wrappers_encode_all_remaining_calls() {
        let cases = [
            HvCall::DmaNotify {
                dev_queue_mask: 0x0000_0007,
            },
            HvCall::SetTimer {
                deadline_ns: 123_456_789_000,
            },
            HvCall::PollOrHalt,
            HvCall::SnapCommitAck {
                ack_dma_off: 0x2080,
            },
        ];

        for call in cases {
            let mut seen = [0u64; 5];
            let res = call_status_with(call, |regs| {
                seen = regs;
                [HvStatus::Ok.as_u64(), 0, 0, 0]
            });
            assert_eq!(res, Ok(()));
            assert_eq!(seen, call.to_raw_regs());
            assert_eq!(HvCall::from_raw_regs(seen), Ok(call));

            assert_eq!(
                call_status_with(call, |_| [HvStatus::Eperm.as_u64(), 0, 0, 0]),
                Err(HvStatus::Eperm)
            );
            assert_eq!(
                call_status_with(call, |_| [777, 0, 0, 0]),
                Err(HvStatus::Einval)
            );
        }
    }

    #[test]
    fn public_wrappers_delegate_to_host_stub() {
        assert_eq!(
            unsafe { hv_mmu_map(1, 0x1000, 0x0200_0000, ProtFlags::READ) },
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Enosys.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(
            unsafe { hv_mmu_unmap(1, 0x1000, PAGE_SIZE) },
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Enosys.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(
            unsafe { hv_mmu_batch(1, 0, 1) },
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Enosys.as_u32(),
                resume_vaddr: 0,
            })
        );
        assert_eq!(
            unsafe { hv_run_user_asid(1, 0x2000) },
            Err(HvStatus::Enosys)
        );
        assert_eq!(hv_dma_notify(1), Err(HvStatus::Enosys));
        assert_eq!(hv_set_timer(42), Err(HvStatus::Enosys));
        assert_eq!(hv_poll_or_halt(), Err(HvStatus::Enosys));
        assert_eq!(hv_snap_commit_ack(0x2000), Err(HvStatus::Enosys));
    }
}
