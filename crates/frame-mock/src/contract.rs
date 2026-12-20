//! Generic `#![no_std]`, zero-heap contract suite over [`frame_api::VerifiedFrame`].
//!
//! Both the host mock ([`crate::MockFrame`], when built with `std`) and the bare-metal
//! `ostd-hv` frame (`HV30`, built with `default-features = false`) run [`run_all`] to verify
//! identical hypercall, MMU, DMA, event, clock, and snapshot-control semantics.

use core::fmt;
use core::mem::offset_of;

use frame_api::{FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, HvStatus, MmuOp, MmuProgress, ProtFlags, SnapAck,
    SnapCtrlRingHeader, UserRegs, LARGE_PAGE_SIZE, MAX_USER_ASIDS, MMU_WORK_BUDGET, PAGE_SIZE,
    SNAP_ACK_LEN, SNAP_BLKPTR_LEN, SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOTS,
    SNAP_LINEAGE_ID_LEN, USER_VA_LIMIT,
};

const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);
const G2P_TAIL_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

/// Default base virtual address for single-page and contiguous MMU contract checks.
pub const DEFAULT_CONTRACT_VA_BASE: u64 = 0x4000_0000;

/// Default 2 MiB-aligned base virtual address for sparse page-table quota exhaustion checks.
pub const DEFAULT_QUOTA_TEST_BASE_VA: u64 = 0x0000_0080_0000_0000;

/// Default per-agent page-table frame quota from design §7.3 (8 MiB / 4 KiB).
pub const DEFAULT_EXPECTED_PT_QUOTA_FRAMES: u32 = 2048;

/// Number of contiguous pages mapped and torn down during the partial-`unmap` check.
const PARTIAL_UNMAP_PAGES: usize = 100;

/// Number of operations staged during the over-budget `map_batch` check (`> MMU_WORK_BUDGET`).
const OVER_BUDGET_BATCH_LEN: usize = 80;

/// Configuration parameters for [`run_all`] and individual contract checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractConfig {
    /// Target user ASID (`1..=hv_abi::MAX_USER_ASIDS`).
    pub asid: u16,
    /// 4 KiB-aligned base virtual address for contiguous MMU/copy checks.
    pub vaddr_base: u64,
    /// 2 MiB-aligned base virtual address for sparse page-table quota checks.
    pub quota_test_base_va: u64,
    /// Upper bound on page-table frames expected before `Enomem` triggers.
    pub expected_pt_quota_frames: u32,
}

impl Default for ContractConfig {
    fn default() -> Self {
        Self {
            asid: 1,
            vaddr_base: DEFAULT_CONTRACT_VA_BASE,
            quota_test_base_va: DEFAULT_QUOTA_TEST_BASE_VA,
            expected_pt_quota_frames: DEFAULT_EXPECTED_PT_QUOTA_FRAMES,
        }
    }
}

/// Descriptive failure returned by [`run_all`] when a [`VerifiedFrame`] violates its contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractFailure {
    /// Caller supplied an invalid [`ContractConfig`] or insufficient untyped RAM.
    InvalidConfig {
        /// Short description of the violated precondition.
        reason: &'static str,
        /// Offending numeric value.
        value: u64,
    },
    /// An operation returned an unexpected [`FrameError`] instead of succeeding.
    UnexpectedErr {
        /// Contract check identifier.
        check: &'static str,
        /// Error returned by the frame.
        err: FrameError,
    },
    /// An operation succeeded when rejection was required.
    UnexpectedOk {
        /// Contract check identifier.
        check: &'static str,
        /// Description of the expected rejection.
        expected: &'static str,
    },
    /// An operation returned a different [`FrameError`] than required.
    ExpectedErr {
        /// Contract check identifier.
        check: &'static str,
        /// Description of the expected error.
        expected: &'static str,
        /// Actual error returned by the frame.
        actual: FrameError,
    },
    /// An [`MmuProgress`] record reported an unexpected terminal [`HvStatus`] code.
    StatusMismatch {
        /// Contract check identifier.
        check: &'static str,
        /// Expected status code.
        expected: HvStatus,
        /// Actual raw status code from [`MmuProgress::status`].
        actual: u32,
    },
    /// An [`MmuProgress`] field did not match its expected exact value.
    ProgressMismatch {
        /// Contract check identifier.
        check: &'static str,
        /// Field name (`done` or `resume_vaddr`).
        field: &'static str,
        /// Expected value.
        expected: u64,
        /// Actual value.
        actual: u64,
    },
    /// An [`MmuProgress`] field fell outside its required range.
    ProgressOutOfRange {
        /// Contract check identifier.
        check: &'static str,
        /// Field name (`done` or `resume_vaddr`).
        field: &'static str,
        /// Inclusive lower bound.
        min: u64,
        /// Inclusive upper bound.
        max: u64,
        /// Actual value.
        actual: u64,
    },
    /// Byte read back from memory or DMA did not match the written payload.
    DataMismatch {
        /// Contract check identifier.
        check: &'static str,
        /// Byte offset within the compared buffer.
        offset: usize,
        /// Expected byte value.
        expected: u8,
        /// Actual byte value.
        actual: u8,
    },
    /// A scalar value (e.g., atomic load, ring cursor, or register field) mismatched.
    ValueMismatch {
        /// Contract check identifier.
        check: &'static str,
        /// Expected value.
        expected: u64,
        /// Actual value.
        actual: u64,
    },
    /// Sparse page mapping never hit [`HvStatus::Enomem`] within `expected_pt_quota_frames`.
    QuotaNotExhausted {
        /// Number of sparse pages mapped before aborting the loop.
        mapped_pages: u32,
        /// Configured quota ceiling.
        expected_pt_quota_frames: u32,
    },
    /// A second consecutive `take_pending_events` call returned nonzero bits.
    EventsNotCleared {
        /// Mask returned by the first call.
        first: u32,
        /// Nonzero mask returned by the second call.
        second: u32,
    },
    /// `monotonic_ns` decreased between two consecutive observations.
    ClockRegressed {
        /// Earlier timestamp.
        first: u64,
        /// Later smaller timestamp.
        second: u64,
    },
    /// `ack_snapshot_commit` did not produce the expected ring state or record contents.
    SnapAckMismatch {
        /// Specific mismatch description.
        reason: &'static str,
    },
}

impl fmt::Display for ContractFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidConfig { reason, value } => {
                write!(f, "invalid contract config: {reason} (got {value:#x})")
            }
            Self::UnexpectedErr { check, err } => {
                write!(f, "check '{check}' failed unexpectedly: {err}")
            }
            Self::UnexpectedOk { check, expected } => {
                write!(
                    f,
                    "check '{check}' unexpectedly succeeded (expected {expected})"
                )
            }
            Self::ExpectedErr {
                check,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' returned wrong error: expected {expected}, got {actual}"
                )
            }
            Self::StatusMismatch {
                check,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' status mismatch: expected {:?} ({}), got {actual}",
                    expected,
                    expected.as_u32()
                )
            }
            Self::ProgressMismatch {
                check,
                field,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' progress.{field} mismatch: expected {expected:#x}, got {actual:#x}"
                )
            }
            Self::ProgressOutOfRange {
                check,
                field,
                min,
                max,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' progress.{field} out of range: expected [{min:#x}, {max:#x}], got {actual:#x}"
                )
            }
            Self::DataMismatch {
                check,
                offset,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' data mismatch at offset {offset}: expected {expected:#04x}, got {actual:#04x}"
                )
            }
            Self::ValueMismatch {
                check,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "check '{check}' value mismatch: expected {expected:#x}, got {actual:#x}"
                )
            }
            Self::QuotaNotExhausted {
                mapped_pages,
                expected_pt_quota_frames,
            } => {
                write!(
                    f,
                    "page-table quota not exhausted after mapping {mapped_pages} sparse pages (expected < {expected_pt_quota_frames} frames)"
                )
            }
            Self::EventsNotCleared { first, second } => {
                write!(
                    f,
                    "take_pending_events did not clear pending bits: first={first:#x}, second={second:#x}"
                )
            }
            Self::ClockRegressed { first, second } => {
                write!(f, "monotonic_ns regressed: first={first}, second={second}")
            }
            Self::SnapAckMismatch { reason } => {
                write!(f, "ack_snapshot_commit mismatch: {reason}")
            }
        }
    }
}

impl core::error::Error for ContractFailure {}

/// Executes all nine contract checks against `frame` using `cfg`.
pub fn run_all<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    validate_config(frame, cfg)?;
    check_asid_zero_rejected(frame, cfg)?;
    check_bounds_alignment_and_none_rejected(frame, cfg)?;
    check_untyped_accessors(frame)?;
    check_map_copy_protect_unmap(frame, cfg)?;
    check_map_batch(frame, cfg)?;
    check_partial_unmap(frame, cfg)?;
    check_pt_quota_exhaustion_and_reclaim(frame, cfg)?;
    check_dma_region(frame)?;
    check_events_clock_and_snap_ack(frame)?;
    Ok(())
}

fn validate_config<F: VerifiedFrame>(
    frame: &F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    if cfg.asid == 0 || cfg.asid > MAX_USER_ASIDS {
        return Err(ContractFailure::InvalidConfig {
            reason: "asid must be in 1..=MAX_USER_ASIDS",
            value: u64::from(cfg.asid),
        });
    }
    if !cfg.vaddr_base.is_multiple_of(PAGE_SIZE) {
        return Err(ContractFailure::InvalidConfig {
            reason: "vaddr_base must be 4 KiB-aligned",
            value: cfg.vaddr_base,
        });
    }
    let contig_span = (PARTIAL_UNMAP_PAGES as u64 + 16) * PAGE_SIZE;
    let contig_end =
        cfg.vaddr_base
            .checked_add(contig_span)
            .ok_or(ContractFailure::InvalidConfig {
                reason: "vaddr_base + contiguous span overflows",
                value: cfg.vaddr_base,
            })?;
    if contig_end > USER_VA_LIMIT {
        return Err(ContractFailure::InvalidConfig {
            reason: "vaddr_base contiguous span exceeds USER_VA_LIMIT",
            value: contig_end,
        });
    }
    if !cfg.quota_test_base_va.is_multiple_of(LARGE_PAGE_SIZE)
        || cfg.quota_test_base_va >= USER_VA_LIMIT
    {
        return Err(ContractFailure::InvalidConfig {
            reason: "quota_test_base_va must be 2 MiB-aligned and below USER_VA_LIMIT",
            value: cfg.quota_test_base_va,
        });
    }
    if cfg.expected_pt_quota_frames == 0 {
        return Err(ContractFailure::InvalidConfig {
            reason: "expected_pt_quota_frames must be nonzero",
            value: 0,
        });
    }
    let quota_span = u64::from(cfg.expected_pt_quota_frames)
        .checked_mul(LARGE_PAGE_SIZE)
        .ok_or(ContractFailure::InvalidConfig {
            reason: "expected_pt_quota_frames * LARGE_PAGE_SIZE overflows",
            value: u64::from(cfg.expected_pt_quota_frames),
        })?;
    let quota_end =
        cfg.quota_test_base_va
            .checked_add(quota_span)
            .ok_or(ContractFailure::InvalidConfig {
                reason: "quota_test_base_va + quota span overflows",
                value: cfg.quota_test_base_va,
            })?;
    if quota_end > USER_VA_LIMIT {
        return Err(ContractFailure::InvalidConfig {
            reason: "quota test span exceeds USER_VA_LIMIT",
            value: quota_end,
        });
    }
    if cfg.vaddr_base < quota_end && cfg.quota_test_base_va < contig_end {
        return Err(ContractFailure::InvalidConfig {
            reason: "vaddr_base range overlaps quota_test_base_va range",
            value: cfg.quota_test_base_va,
        });
    }

    let (ram_base, ram_len) = frame.user_space().untyped_ram_range();
    if !ram_base.is_multiple_of(PAGE_SIZE) || !ram_len.is_multiple_of(PAGE_SIZE) {
        return Err(ContractFailure::InvalidConfig {
            reason: "untyped_ram_range must be 4 KiB-aligned",
            value: ram_base,
        });
    }
    if ram_base.checked_add(ram_len).is_none() {
        return Err(ContractFailure::InvalidConfig {
            reason: "untyped_ram_range overflows u64",
            value: ram_base,
        });
    }
    if ram_len < 2 * PAGE_SIZE {
        return Err(ContractFailure::InvalidConfig {
            reason: "untyped_ram_range must contain at least 2 pages",
            value: ram_len,
        });
    }
    Ok(())
}

/// Check 1: verifies that `asid = 0` (the immutable kernel ASID) is rejected across all user MMU,
/// execution, and copy operations, leaving `UserRegs` unchanged on error.
pub fn check_asid_zero_rejected<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, _) = vm.untyped_ram_range();
    let va = cfg.vaddr_base;

    expect_invalid_asid(
        "map_untyped(asid=0)",
        vm.map_untyped(0, va, ram_base, ProtFlags::READ),
    )?;
    let ops = [MmuOp::map(va, ram_base, ProtFlags::READ)];
    expect_invalid_asid("map_batch(asid=0)", vm.map_batch(0, &ops))?;
    expect_invalid_asid("unmap(asid=0)", vm.unmap(0, va, PAGE_SIZE))?;
    expect_invalid_asid(
        "protect(asid=0)",
        vm.protect(0, va, ram_base, ProtFlags::READ),
    )?;

    let mut regs = UserRegs {
        rax: 0x1122_3344_5566_7788,
        rip: va,
        rsp: va + PAGE_SIZE,
        ..UserRegs::default()
    };
    let saved = regs;
    expect_invalid_asid("run_user(asid=0)", vm.run_user(0, &mut regs))?;
    if regs != saved {
        return Err(ContractFailure::ValueMismatch {
            check: "run_user(asid=0) leaves regs unchanged",
            expected: saved.rax,
            actual: regs.rax,
        });
    }

    let mut rbuf = [0u8; 8];
    expect_invalid_asid(
        "copy_from_user(asid=0)",
        vm.copy_from_user(0, va, &mut rbuf),
    )?;
    expect_invalid_asid("copy_to_user(asid=0)", vm.copy_to_user(0, va, &rbuf))?;
    Ok(())
}

/// Check 2: verifies rejection of out-of-range `vaddr`, unaligned `vaddr`/`gpa`, GPAs outside
/// `untyped_ram_range()`, and `ProtFlags::NONE`.
pub fn check_bounds_alignment_and_none_rejected<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, ram_len) = vm.untyped_ram_range();
    let ram_end = ram_base + ram_len;
    let asid = cfg.asid;
    let va = cfg.vaddr_base;

    expect_mmu_rejected(
        "map_untyped(vaddr == USER_VA_LIMIT)",
        vm.map_untyped(asid, USER_VA_LIMIT, ram_base, ProtFlags::READ),
    )?;
    expect_mmu_rejected(
        "map_untyped(vaddr > USER_VA_LIMIT)",
        vm.map_untyped(asid, USER_VA_LIMIT + PAGE_SIZE, ram_base, ProtFlags::READ),
    )?;
    expect_mmu_rejected(
        "map_untyped(unaligned vaddr)",
        vm.map_untyped(asid, va + 8, ram_base, ProtFlags::READ),
    )?;
    expect_mmu_rejected(
        "map_untyped(unaligned gpa)",
        vm.map_untyped(asid, va, ram_base + 8, ProtFlags::READ),
    )?;
    if ram_base > 0 {
        expect_mmu_rejected(
            "map_untyped(gpa == 0 outside untyped ram)",
            vm.map_untyped(asid, va, 0, ProtFlags::READ),
        )?;
    }
    expect_mmu_rejected(
        "map_untyped(gpa == ram_end)",
        vm.map_untyped(asid, va, ram_end, ProtFlags::READ),
    )?;
    expect_mmu_rejected(
        "map_untyped(ProtFlags::NONE)",
        vm.map_untyped(asid, va, ram_base, ProtFlags::NONE),
    )?;
    expect_mmu_rejected(
        "map_batch(MmuOp::Map ProtFlags::NONE)",
        vm.map_batch(asid, &[MmuOp::map(va, ram_base, ProtFlags::NONE)]),
    )?;
    expect_mmu_rejected(
        "protect(ProtFlags::NONE)",
        vm.protect(asid, va, ram_base, ProtFlags::NONE),
    )?;
    Ok(())
}

/// Check 3: verifies `zero_untyped_page`, `write_untyped`, `read_untyped`, `copy_untyped_page`
/// (including self-copy no-op), and alignment/bounds rejection.
pub fn check_untyped_accessors<F: VerifiedFrame>(frame: &mut F) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, ram_len) = vm.untyped_ram_range();
    let ram_end = ram_base + ram_len;
    let gpa0 = ram_base;
    let gpa1 = ram_base + PAGE_SIZE;

    vm.zero_untyped_page(gpa0)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "zero_untyped_page(gpa0)",
            err,
        })?;
    vm.zero_untyped_page(gpa1)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "zero_untyped_page(gpa1)",
            err,
        })?;

    let mut chunk = [0u8; 256];
    let mut off = 0u64;
    while off < PAGE_SIZE {
        vm.read_untyped(gpa0 + off, &mut chunk)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "read_untyped(after zero)",
                err,
            })?;
        for (i, &b) in chunk.iter().enumerate() {
            if b != 0 {
                return Err(ContractFailure::DataMismatch {
                    check: "zero_untyped_page fills zeros",
                    offset: off as usize + i,
                    expected: 0,
                    actual: b,
                });
            }
        }
        off += chunk.len() as u64;
    }

    let pattern = make_nonuniform_pattern::<128>(0x3D);
    vm.write_untyped(gpa0 + 37, &pattern)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "write_untyped(nonuniform)",
            err,
        })?;
    let mut readback = [0u8; 128];
    vm.read_untyped(gpa0 + 37, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "read_untyped(nonuniform)",
            err,
        })?;
    compare_bytes("write_untyped/read_untyped round-trip", &pattern, &readback)?;

    // Copy page and verify exact match + surrounding zero preservation.
    vm.copy_untyped_page(gpa0, gpa1)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_untyped_page(gpa0 -> gpa1)",
            err,
        })?;
    readback.fill(0);
    vm.read_untyped(gpa1 + 37, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "read_untyped(gpa1 after copy)",
            err,
        })?;
    compare_bytes("copy_untyped_page payload", &pattern, &readback)?;

    // Self-copy must succeed as a no-op.
    vm.copy_untyped_page(gpa0, gpa0)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_untyped_page(self)",
            err,
        })?;
    readback.fill(0);
    vm.read_untyped(gpa0 + 37, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "read_untyped(gpa0 after self-copy)",
            err,
        })?;
    compare_bytes(
        "copy_untyped_page self-copy preserves data",
        &pattern,
        &readback,
    )?;

    // Rejection checks.
    expect_err_eq(
        "zero_untyped_page(unaligned)",
        FrameError::Unaligned,
        vm.zero_untyped_page(gpa0 + 1),
    )?;
    expect_err_eq(
        "zero_untyped_page(ram_end)",
        FrameError::OutOfBounds,
        vm.zero_untyped_page(ram_end),
    )?;
    if ram_base > 0 {
        expect_err_eq(
            "zero_untyped_page(gpa == 0)",
            FrameError::OutOfBounds,
            vm.zero_untyped_page(0),
        )?;
        let mut guard = [0xEEu8; 4];
        expect_err_eq(
            "read_untyped(below ram_base)",
            FrameError::OutOfBounds,
            vm.read_untyped(ram_base - 1, &mut guard),
        )?;
        compare_bytes("read_untyped oob leaves dst intact", &[0xEEu8; 4], &guard)?;
    }
    expect_err_eq(
        "copy_untyped_page(unaligned src)",
        FrameError::Unaligned,
        vm.copy_untyped_page(gpa0 + 8, gpa1),
    )?;
    expect_err_eq(
        "copy_untyped_page(unaligned dst)",
        FrameError::Unaligned,
        vm.copy_untyped_page(gpa0, gpa1 + 8),
    )?;
    expect_err_eq(
        "copy_untyped_page(oob src)",
        FrameError::OutOfBounds,
        vm.copy_untyped_page(ram_end, gpa0),
    )?;
    expect_err_eq(
        "copy_untyped_page(oob dst)",
        FrameError::OutOfBounds,
        vm.copy_untyped_page(gpa0, ram_end),
    )?;
    let mut guard = [0xCCu8; 4];
    expect_err_eq(
        "read_untyped(past ram_end)",
        FrameError::OutOfBounds,
        vm.read_untyped(ram_end - 2, &mut guard),
    )?;
    compare_bytes(
        "read_untyped tail oob leaves dst intact",
        &[0xCCu8; 4],
        &guard,
    )?;
    expect_err_eq(
        "write_untyped(past ram_end)",
        FrameError::OutOfBounds,
        vm.write_untyped(ram_end - 2, &[1, 2, 3, 4]),
    )?;
    expect_err_eq(
        "read_untyped(u64::MAX)",
        FrameError::OutOfBounds,
        vm.read_untyped(u64::MAX, &mut guard),
    )?;
    expect_err_eq(
        "write_untyped(u64::MAX)",
        FrameError::OutOfBounds,
        vm.write_untyped(u64::MAX, &[1, 2, 3, 4]),
    )?;

    vm.zero_untyped_page(gpa0)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "zero_untyped_page(cleanup gpa0)",
            err,
        })?;
    vm.zero_untyped_page(gpa1)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "zero_untyped_page(cleanup gpa1)",
            err,
        })?;
    Ok(())
}

/// Check 4: verifies `map_untyped` -> `copy_to_user`/`copy_from_user` -> `protect` -> `unmap`
/// lifecycle including read-only write faults, invalid `protect`, and post-unmap faults.
pub fn check_map_copy_protect_unmap<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, _) = vm.untyped_ram_range();
    let gpa0 = ram_base;
    let gpa1 = ram_base + PAGE_SIZE;
    let asid = cfg.asid;
    let va = cfg.vaddr_base;

    let p = vm
        .map_untyped(asid, va, gpa0, ProtFlags::READ.union(ProtFlags::WRITE))
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "map_untyped(RW)",
            err,
        })?;
    expect_progress_ok("map_untyped(RW)", p, 1, 0)?;

    let payload = make_nonuniform_pattern::<64>(0x71);
    vm.copy_to_user(asid, va + 17, &payload)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_to_user(RW)",
            err,
        })?;

    let mut readback = [0u8; 64];
    vm.copy_from_user(asid, va + 17, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_from_user(RW)",
            err,
        })?;
    compare_bytes("copy_to_user/copy_from_user(RW)", &payload, &readback)?;

    let pp = vm.protect(asid, va, gpa0, ProtFlags::READ).map_err(|err| {
        ContractFailure::UnexpectedErr {
            check: "protect(RO)",
            err,
        }
    })?;
    expect_progress_ok("protect(RO)", pp, 1, 0)?;

    readback.fill(0);
    vm.copy_from_user(asid, va + 17, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_from_user(RO)",
            err,
        })?;
    compare_bytes("copy_from_user(RO)", &payload, &readback)?;

    expect_err_eq(
        "copy_to_user(RO)",
        FrameError::Fault,
        vm.copy_to_user(asid, va + 17, &[0xFF; 8]),
    )?;

    // Unmapped VA and mismatched GPA must be rejected.
    expect_mmu_rejected(
        "protect(unmapped va)",
        vm.protect(asid, va + PAGE_SIZE, gpa1, ProtFlags::READ),
    )?;
    expect_mmu_rejected(
        "protect(mismatched gpa)",
        vm.protect(asid, va, gpa1, ProtFlags::READ),
    )?;

    let up = vm
        .unmap(asid, va, PAGE_SIZE)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "unmap(single page)",
            err,
        })?;
    expect_progress_ok("unmap(single page)", up, 0, va + PAGE_SIZE)?;

    expect_err_eq(
        "copy_from_user(after unmap)",
        FrameError::Fault,
        vm.copy_from_user(asid, va + 17, &mut readback),
    )?;
    Ok(())
}

/// Check 5: verifies bounded `map_batch` (64-op staging, empty batch, mid-batch invalid-op stop,
/// and `> 64`-op resume).
pub fn check_map_batch<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, ram_len) = vm.untyped_ram_range();
    let ram_end = ram_base + ram_len;
    let gpa0 = ram_base;
    let asid = cfg.asid;
    let va = cfg.vaddr_base;

    let sig = make_nonuniform_pattern::<32>(0xA3);
    vm.write_untyped(gpa0, &sig)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "write_untyped(batch signature)",
            err,
        })?;

    // Empty batch is a clean no-op.
    let ep = vm
        .map_batch(asid, &[])
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "map_batch(empty)",
            err,
        })?;
    expect_progress_ok("map_batch(empty)", ep, 0, 0)?;

    // Mid-batch invalid vaddr stops at k = 3, leaving [0, 3) mapped and [4, 6) untouched.
    let ops_bad_va = [
        MmuOp::map(va, gpa0, ProtFlags::READ),
        MmuOp::map(va + PAGE_SIZE, gpa0, ProtFlags::READ),
        MmuOp::map(va + 2 * PAGE_SIZE, gpa0, ProtFlags::READ),
        MmuOp::map(USER_VA_LIMIT, gpa0, ProtFlags::READ),
        MmuOp::map(va + 4 * PAGE_SIZE, gpa0, ProtFlags::READ),
        MmuOp::map(va + 5 * PAGE_SIZE, gpa0, ProtFlags::READ),
    ];
    let bp = vm
        .map_batch(asid, &ops_bad_va)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "map_batch(mid-batch invalid vaddr)",
            err,
        })?;
    expect_progress_status(
        "map_batch(mid-batch invalid vaddr)",
        bp,
        3,
        HvStatus::Einval,
        0,
    )?;
    let mut rbuf = [0u8; 32];
    for idx in 0..3u64 {
        vm.copy_from_user(asid, va + idx * PAGE_SIZE, &mut rbuf)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "copy_from_user(batch prefix mapped)",
                err,
            })?;
        compare_bytes("batch prefix signature", &sig, &rbuf)?;
    }
    for idx in 4..6u64 {
        expect_err_eq(
            "copy_from_user(batch suffix untouched)",
            FrameError::Fault,
            vm.copy_from_user(asid, va + idx * PAGE_SIZE, &mut rbuf),
        )?;
    }
    unmap_all(vm, asid, va, 6 * PAGE_SIZE, "cleanup bad-va batch")?;

    // Mid-batch out-of-range GPA stops at k = 2.
    let ops_bad_gpa = [
        MmuOp::map(va, gpa0, ProtFlags::READ),
        MmuOp::map(va + PAGE_SIZE, gpa0, ProtFlags::READ),
        MmuOp::map(va + 2 * PAGE_SIZE, ram_end, ProtFlags::READ),
        MmuOp::map(va + 3 * PAGE_SIZE, gpa0, ProtFlags::READ),
    ];
    let bp = vm
        .map_batch(asid, &ops_bad_gpa)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "map_batch(mid-batch invalid gpa)",
            err,
        })?;
    expect_progress_status(
        "map_batch(mid-batch invalid gpa)",
        bp,
        2,
        HvStatus::Einval,
        0,
    )?;
    for idx in 0..2u64 {
        vm.copy_from_user(asid, va + idx * PAGE_SIZE, &mut rbuf)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "copy_from_user(bad-gpa prefix)",
                err,
            })?;
        compare_bytes("bad-gpa batch prefix signature", &sig, &rbuf)?;
    }
    expect_err_eq(
        "copy_from_user(bad-gpa suffix untouched)",
        FrameError::Fault,
        vm.copy_from_user(asid, va + 3 * PAGE_SIZE, &mut rbuf),
    )?;
    unmap_all(vm, asid, va, 4 * PAGE_SIZE, "cleanup bad-gpa batch")?;

    // Over-budget batch (> 64 ops) caps cleanly at <= MMU_WORK_BUDGET and resumes to completion.
    let mut ops80 = [MmuOp::unmap(0); OVER_BUDGET_BATCH_LEN];
    for (i, slot) in ops80.iter_mut().enumerate() {
        *slot = MmuOp::map(va + (i as u64) * PAGE_SIZE, gpa0, ProtFlags::READ);
    }
    let mut offset = 0usize;
    let mut calls = 0usize;
    while offset < OVER_BUDGET_BATCH_LEN {
        calls += 1;
        if calls > OVER_BUDGET_BATCH_LEN {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "map_batch(>64 resume loop)",
                field: "done",
                min: 1,
                max: u64::from(MMU_WORK_BUDGET),
                actual: 0,
            });
        }
        let p =
            vm.map_batch(asid, &ops80[offset..])
                .map_err(|err| ContractFailure::UnexpectedErr {
                    check: "map_batch(>64 ops)",
                    err,
                })?;
        expect_status("map_batch(>64 ops)", p, HvStatus::Ok)?;
        if p.resume_vaddr != 0 {
            return Err(ContractFailure::ProgressMismatch {
                check: "map_batch(>64 ops)",
                field: "resume_vaddr",
                expected: 0,
                actual: p.resume_vaddr,
            });
        }
        let max_done = u64::from(MMU_WORK_BUDGET).min((OVER_BUDGET_BATCH_LEN - offset) as u64);
        if p.done == 0 || u64::from(p.done) > max_done {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "map_batch(>64 ops)",
                field: "done",
                min: 1,
                max: max_done,
                actual: u64::from(p.done),
            });
        }
        offset += p.done as usize;
    }

    for idx in [0u64, 63, 64, (OVER_BUDGET_BATCH_LEN - 1) as u64] {
        vm.copy_from_user(asid, va + idx * PAGE_SIZE, &mut rbuf)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "copy_from_user(>64 batch)",
                err,
            })?;
        compare_bytes(">64 batch signature", &sig, &rbuf)?;
    }

    unmap_all(
        vm,
        asid,
        va,
        (OVER_BUDGET_BATCH_LEN as u64) * PAGE_SIZE,
        "cleanup >64 batch",
    )?;
    Ok(())
}

/// Check 6: verifies partial `unmap` progress over 100 contiguous pages (`> MMU_WORK_BUDGET`).
pub fn check_partial_unmap<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, _) = vm.untyped_ram_range();
    let asid = cfg.asid;
    let va = cfg.vaddr_base;
    let total_len = (PARTIAL_UNMAP_PAGES as u64) * PAGE_SIZE;
    let end = va + total_len;

    let mut ops = [MmuOp::unmap(0); PARTIAL_UNMAP_PAGES];
    for (i, slot) in ops.iter_mut().enumerate() {
        *slot = MmuOp::map(va + (i as u64) * PAGE_SIZE, ram_base, ProtFlags::READ);
    }
    let mut offset = 0usize;
    while offset < PARTIAL_UNMAP_PAGES {
        let p =
            vm.map_batch(asid, &ops[offset..])
                .map_err(|err| ContractFailure::UnexpectedErr {
                    check: "map_batch(100 pages for partial unmap)",
                    err,
                })?;
        expect_status("map_batch(100 pages for partial unmap)", p, HvStatus::Ok)?;
        if p.done == 0 || (p.done as usize) > (PARTIAL_UNMAP_PAGES - offset) {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "map_batch(100 pages for partial unmap)",
                field: "done",
                min: 1,
                max: (PARTIAL_UNMAP_PAGES - offset) as u64,
                actual: u64::from(p.done),
            });
        }
        offset += p.done as usize;
    }

    let max_step = u64::from(MMU_WORK_BUDGET) * PAGE_SIZE;
    let mut rbuf = [0u8; 8];

    let first = vm
        .unmap(asid, va, total_len)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "unmap(100 pages initial)",
            err,
        })?;
    expect_status("unmap(100 pages initial)", first, HvStatus::Ok)?;
    if first.done != 0 {
        return Err(ContractFailure::ProgressMismatch {
            check: "unmap(100 pages initial)",
            field: "done",
            expected: 0,
            actual: u64::from(first.done),
        });
    }
    if first.resume_vaddr <= va || first.resume_vaddr >= end {
        return Err(ContractFailure::ProgressOutOfRange {
            check: "unmap(100 pages initial)",
            field: "resume_vaddr",
            min: va + PAGE_SIZE,
            max: end - PAGE_SIZE,
            actual: first.resume_vaddr,
        });
    }
    if !first.resume_vaddr.is_multiple_of(PAGE_SIZE) {
        return Err(ContractFailure::ValueMismatch {
            check: "unmap(100 pages initial) resume_vaddr page-aligned",
            expected: 0,
            actual: first.resume_vaddr % PAGE_SIZE,
        });
    }
    let first_delta = first.resume_vaddr - va;
    if first_delta == 0 || first_delta > max_step {
        return Err(ContractFailure::ProgressOutOfRange {
            check: "unmap(100 pages initial) budget delta",
            field: "resume_vaddr",
            min: va + PAGE_SIZE,
            max: (va + max_step).min(end - PAGE_SIZE),
            actual: first.resume_vaddr,
        });
    }
    expect_err_eq(
        "copy_from_user(before initial partial unmap cursor)",
        FrameError::Fault,
        vm.copy_from_user(asid, first.resume_vaddr - PAGE_SIZE, &mut rbuf),
    )?;
    vm.copy_from_user(asid, first.resume_vaddr, &mut rbuf)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "copy_from_user(at initial partial unmap cursor)",
            err,
        })?;

    let mut cur = first.resume_vaddr;
    let mut steps = 1usize;
    while cur < end {
        steps += 1;
        if steps > PARTIAL_UNMAP_PAGES {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "unmap(100 pages resume)",
                field: "resume_vaddr",
                min: cur + PAGE_SIZE,
                max: end,
                actual: cur,
            });
        }
        let p = vm
            .unmap(asid, cur, end - cur)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "unmap(100 pages resume)",
                err,
            })?;
        expect_status("unmap(100 pages resume)", p, HvStatus::Ok)?;
        if p.done != 0 {
            return Err(ContractFailure::ProgressMismatch {
                check: "unmap(100 pages resume)",
                field: "done",
                expected: 0,
                actual: u64::from(p.done),
            });
        }
        if p.resume_vaddr <= cur || p.resume_vaddr > end {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "unmap(100 pages resume)",
                field: "resume_vaddr",
                min: cur + PAGE_SIZE,
                max: end,
                actual: p.resume_vaddr,
            });
        }
        if !p.resume_vaddr.is_multiple_of(PAGE_SIZE) {
            return Err(ContractFailure::ValueMismatch {
                check: "unmap(100 pages resume) resume_vaddr page-aligned",
                expected: 0,
                actual: p.resume_vaddr % PAGE_SIZE,
            });
        }
        let delta = p.resume_vaddr - cur;
        if delta == 0 || delta > max_step {
            return Err(ContractFailure::ProgressOutOfRange {
                check: "unmap(100 pages resume) budget delta",
                field: "resume_vaddr",
                min: cur + PAGE_SIZE,
                max: (cur + max_step).min(end),
                actual: p.resume_vaddr,
            });
        }
        expect_err_eq(
            "copy_from_user(before partial unmap resume cursor)",
            FrameError::Fault,
            vm.copy_from_user(asid, p.resume_vaddr - PAGE_SIZE, &mut rbuf),
        )?;
        if p.resume_vaddr < end {
            vm.copy_from_user(asid, p.resume_vaddr, &mut rbuf)
                .map_err(|err| ContractFailure::UnexpectedErr {
                    check: "copy_from_user(at partial unmap resume cursor)",
                    err,
                })?;
        }
        cur = p.resume_vaddr;
    }

    expect_err_eq(
        "copy_from_user(first page after partial unmap)",
        FrameError::Fault,
        vm.copy_from_user(asid, va, &mut rbuf),
    )?;
    expect_err_eq(
        "copy_from_user(last page after partial unmap)",
        FrameError::Fault,
        vm.copy_from_user(asid, end - PAGE_SIZE, &mut rbuf),
    )?;
    Ok(())
}

/// Check 7: verifies page-table quota exhaustion (`HvStatus::Enomem` before `expected_pt_quota_frames`)
/// and table reclamation on `unmap`.
pub fn check_pt_quota_exhaustion_and_reclaim<F: VerifiedFrame>(
    frame: &mut F,
    cfg: ContractConfig,
) -> Result<(), ContractFailure> {
    let vm = frame.user_space_mut();
    let (ram_base, _) = vm.untyped_ram_range();
    let asid = cfg.asid;
    let base = cfg.quota_test_base_va;

    let mut mapped_pages = 0u32;
    let mut exhausted = false;
    for i in 0..cfg.expected_pt_quota_frames {
        let va = base + u64::from(i) * LARGE_PAGE_SIZE;
        let p = vm
            .map_untyped(asid, va, ram_base, ProtFlags::READ)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "map_untyped(sparse quota test)",
                err,
            })?;
        match p.status_code() {
            Ok(HvStatus::Ok) => {
                if p.done != 1 || p.resume_vaddr != 0 {
                    return Err(ContractFailure::ProgressMismatch {
                        check: "map_untyped(sparse quota test)",
                        field: if p.done != 1 { "done" } else { "resume_vaddr" },
                        expected: if p.done != 1 { 1 } else { 0 },
                        actual: if p.done != 1 {
                            u64::from(p.done)
                        } else {
                            p.resume_vaddr
                        },
                    });
                }
                mapped_pages += 1;
            }
            Ok(HvStatus::Enomem) => {
                if p.done != 0 {
                    return Err(ContractFailure::ProgressMismatch {
                        check: "map_untyped(quota Enomem)",
                        field: "done",
                        expected: 0,
                        actual: u64::from(p.done),
                    });
                }
                exhausted = true;
                break;
            }
            _ => {
                return Err(ContractFailure::StatusMismatch {
                    check: "map_untyped(sparse quota test)",
                    expected: HvStatus::Enomem,
                    actual: p.status,
                });
            }
        }
    }

    if !exhausted {
        return Err(ContractFailure::QuotaNotExhausted {
            mapped_pages,
            expected_pt_quota_frames: cfg.expected_pt_quota_frames,
        });
    }

    // Confirm the failing VA remained unmapped.
    let fail_va = base + u64::from(mapped_pages) * LARGE_PAGE_SIZE;
    let mut rbuf = [0u8; 4];
    expect_err_eq(
        "copy_from_user(quota-rejected page)",
        FrameError::Fault,
        vm.copy_from_user(asid, fail_va, &mut rbuf),
    )?;

    // Unmap every mapped sparse page so intermediate PT frames are reclaimed.
    for i in 0..mapped_pages {
        let va = base + u64::from(i) * LARGE_PAGE_SIZE;
        let p = vm
            .unmap(asid, va, PAGE_SIZE)
            .map_err(|err| ContractFailure::UnexpectedErr {
                check: "unmap(sparse quota reclaim)",
                err,
            })?;
        expect_progress_ok("unmap(sparse quota reclaim)", p, 0, va + PAGE_SIZE)?;
    }

    // Re-mapping a sparse page after reclamation must succeed.
    let rp = vm
        .map_untyped(asid, base, ram_base, ProtFlags::READ)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "map_untyped(after quota reclaim)",
            err,
        })?;
    expect_progress_ok("map_untyped(after quota reclaim)", rp, 1, 0)?;

    let cp = vm
        .unmap(asid, base, PAGE_SIZE)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "unmap(cleanup after quota reclaim)",
            err,
        })?;
    expect_progress_ok(
        "unmap(cleanup after quota reclaim)",
        cp,
        0,
        base + PAGE_SIZE,
    )?;
    Ok(())
}

/// Check 8: verifies `DmaRegion` in-bounds byte read/write, aligned atomic `u16`/`u32` acquire/release,
/// `fence_seq_cst`, out-of-bounds rejection, and unaligned rejection.
pub fn check_dma_region<F: VerifiedFrame>(frame: &mut F) -> Result<(), ContractFailure> {
    let dma = frame.dma_region();
    let len = dma.len();
    if dma.is_empty() || len < SNAP_CTRL_G2P_DATA.end() {
        return Err(ContractFailure::InvalidConfig {
            reason: "dma_region smaller than SNAP_CTRL_G2P_DATA.end()",
            value: len as u64,
        });
    }

    let pattern = make_nonuniform_pattern::<16>(0x55);
    dma.write_bytes(3, &pattern)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.write_bytes",
            err,
        })?;
    let mut readback = [0u8; 16];
    dma.read_bytes(3, &mut readback)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.read_bytes",
            err,
        })?;
    compare_bytes("dma byte read/write", &pattern, &readback)?;

    dma.store_u16_release(24, 0xBEEF)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.store_u16_release",
            err,
        })?;
    let v16 = dma
        .load_u16_acquire(24)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.load_u16_acquire",
            err,
        })?;
    if v16 != 0xBEEF {
        return Err(ContractFailure::ValueMismatch {
            check: "dma u16 acquire/release",
            expected: 0xBEEF,
            actual: u64::from(v16),
        });
    }

    dma.store_u32_release(28, 0xCAFE_BABE)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.store_u32_release",
            err,
        })?;
    let v32 = dma
        .load_u32_acquire(28)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "dma.load_u32_acquire",
            err,
        })?;
    if v32 != 0xCAFE_BABE {
        return Err(ContractFailure::ValueMismatch {
            check: "dma u32 acquire/release",
            expected: 0xCAFE_BABE,
            actual: u64::from(v32),
        });
    }

    dma.fence_seq_cst();

    // Out-of-bounds checks.
    let mut guard = [0xDDu8; 2];
    expect_err_eq(
        "dma.read_bytes(len)",
        FrameError::OutOfBounds,
        dma.read_bytes(len, &mut guard[..1]),
    )?;
    expect_err_eq(
        "dma.read_bytes(len - 1, 2)",
        FrameError::OutOfBounds,
        dma.read_bytes(len - 1, &mut guard),
    )?;
    compare_bytes("dma.read_bytes oob leaves dst intact", &[0xDDu8; 2], &guard)?;
    expect_err_eq(
        "dma.read_bytes(usize::MAX)",
        FrameError::OutOfBounds,
        dma.read_bytes(usize::MAX, &mut guard[..1]),
    )?;
    expect_err_eq(
        "dma.write_bytes(len)",
        FrameError::OutOfBounds,
        dma.write_bytes(len, &[0xAA]),
    )?;
    expect_err_eq(
        "dma.write_bytes(len - 1, 2)",
        FrameError::OutOfBounds,
        dma.write_bytes(len - 1, &[0xAA, 0xBB]),
    )?;
    expect_err_eq(
        "dma.write_bytes(usize::MAX)",
        FrameError::OutOfBounds,
        dma.write_bytes(usize::MAX, &[0xAA]),
    )?;
    expect_err_eq(
        "dma.load_u16_acquire(len)",
        FrameError::OutOfBounds,
        dma.load_u16_acquire(len),
    )?;
    expect_err_eq(
        "dma.store_u16_release(len)",
        FrameError::OutOfBounds,
        dma.store_u16_release(len, 1),
    )?;
    expect_err_eq(
        "dma.load_u32_acquire(len)",
        FrameError::OutOfBounds,
        dma.load_u32_acquire(len),
    )?;
    expect_err_eq(
        "dma.store_u32_release(len)",
        FrameError::OutOfBounds,
        dma.store_u32_release(len, 1),
    )?;

    // Alignment checks.
    expect_err_eq(
        "dma.load_u16_acquire(unaligned)",
        FrameError::Unaligned,
        dma.load_u16_acquire(1),
    )?;
    expect_err_eq(
        "dma.store_u16_release(unaligned)",
        FrameError::Unaligned,
        dma.store_u16_release(1, 1),
    )?;
    expect_err_eq(
        "dma.load_u32_acquire(unaligned)",
        FrameError::Unaligned,
        dma.load_u32_acquire(2),
    )?;
    expect_err_eq(
        "dma.store_u32_release(unaligned)",
        FrameError::Unaligned,
        dma.store_u32_release(2, 1),
    )?;
    Ok(())
}

/// Check 9: verifies `take_pending_events` clearing, non-decreasing `monotonic_ns`, and
/// `ack_snapshot_commit` encoding + `SnapCtrlRingHeader.head` publication inside `dma_region()`.
pub fn check_events_clock_and_snap_ack<F: VerifiedFrame>(
    frame: &mut F,
) -> Result<(), ContractFailure> {
    let first_ev = frame.take_pending_events();
    let second_ev = frame.take_pending_events();
    if !second_ev.is_empty() {
        return Err(ContractFailure::EventsNotCleared {
            first: first_ev.bits(),
            second: second_ev.bits(),
        });
    }

    let t0 = frame.monotonic_ns();
    let t1 = frame.monotonic_ns();
    if t1 < t0 {
        return Err(ContractFailure::ClockRegressed {
            first: t0,
            second: t1,
        });
    }

    let head_before = frame
        .dma_region()
        .load_u32_acquire(G2P_HEAD_OFF)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "load G2P head before ack",
            err,
        })?;
    let tail_before = frame
        .dma_region()
        .load_u32_acquire(G2P_TAIL_OFF)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "load G2P tail before ack",
            err,
        })?;
    if head_before.wrapping_sub(tail_before) >= SNAP_CTRL_G2P_SLOTS as u32 {
        return Err(ContractFailure::SnapAckMismatch {
            reason: "SNAP_CTRL_G2P_RING is full before contract check",
        });
    }

    let lineage = make_nonuniform_pattern::<SNAP_LINEAGE_ID_LEN>(0x21);
    let root = make_nonuniform_pattern::<SNAP_BLKPTR_LEN>(0x9B);
    let ack = SnapAck::committed(lineage, 0x0102_0304_0506_0708, 0x1122_3344_5566_7788, root);

    frame
        .ack_snapshot_commit(&ack)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "ack_snapshot_commit",
            err,
        })?;

    let head_after = frame
        .dma_region()
        .load_u32_acquire(G2P_HEAD_OFF)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "load G2P head after ack",
            err,
        })?;
    let expected_head = head_before.wrapping_add(1);
    if head_after != expected_head {
        return Err(ContractFailure::ValueMismatch {
            check: "SNAP_CTRL_G2P_RING head advanced",
            expected: u64::from(expected_head),
            actual: u64::from(head_after),
        });
    }

    let slot_off = snap_ctrl_g2p_slot_offset(head_before);
    let mut raw = [0u8; SNAP_ACK_LEN];
    frame
        .dma_region()
        .read_bytes(slot_off, &mut raw)
        .map_err(|err| ContractFailure::UnexpectedErr {
            check: "read G2P SnapAck slot",
            err,
        })?;
    let decoded = SnapAck::decode(&raw).map_err(|_| ContractFailure::SnapAckMismatch {
        reason: "encoded slot failed SnapAck::decode",
    })?;
    if decoded != ack {
        return Err(ContractFailure::SnapAckMismatch {
            reason: "decoded SnapAck does not equal submitted ack",
        });
    }
    Ok(())
}

fn unmap_all<V: VmSpaceOps>(
    vm: &mut V,
    asid: u16,
    vaddr: u64,
    len: u64,
    check: &'static str,
) -> Result<(), ContractFailure> {
    let end = vaddr + len;
    let mut cur = vaddr;
    let max_steps = (len / PAGE_SIZE) as usize + 1;
    let mut steps = 0usize;
    while cur < end {
        steps += 1;
        if steps > max_steps {
            return Err(ContractFailure::ProgressOutOfRange {
                check,
                field: "resume_vaddr",
                min: cur + PAGE_SIZE,
                max: end,
                actual: cur,
            });
        }
        let p = vm
            .unmap(asid, cur, end - cur)
            .map_err(|err| ContractFailure::UnexpectedErr { check, err })?;
        expect_status(check, p, HvStatus::Ok)?;
        if p.resume_vaddr <= cur || p.resume_vaddr > end {
            return Err(ContractFailure::ProgressOutOfRange {
                check,
                field: "resume_vaddr",
                min: cur + PAGE_SIZE,
                max: end,
                actual: p.resume_vaddr,
            });
        }
        cur = p.resume_vaddr;
    }
    Ok(())
}

fn expect_invalid_asid<T>(
    check: &'static str,
    res: Result<T, FrameError>,
) -> Result<(), ContractFailure> {
    expect_err_eq(check, FrameError::InvalidAsid, res)
}

fn expect_err_eq<T>(
    check: &'static str,
    expected: FrameError,
    res: Result<T, FrameError>,
) -> Result<(), ContractFailure> {
    match res {
        Ok(_) => Err(ContractFailure::UnexpectedOk {
            check,
            expected: error_name(expected),
        }),
        Err(actual) if actual == expected => Ok(()),
        Err(actual) => Err(ContractFailure::ExpectedErr {
            check,
            expected: error_name(expected),
            actual,
        }),
    }
}

fn expect_mmu_rejected(
    check: &'static str,
    res: Result<MmuProgress, FrameError>,
) -> Result<(), ContractFailure> {
    match res {
        Err(FrameError::InvalidRange | FrameError::OutOfBounds | FrameError::Unaligned) => Ok(()),
        Err(actual) => Err(ContractFailure::ExpectedErr {
            check,
            expected: "InvalidRange | OutOfBounds | Unaligned | Einval",
            actual,
        }),
        Ok(p) => expect_progress_status(check, p, 0, HvStatus::Einval, 0),
    }
}

fn expect_progress_ok(
    check: &'static str,
    p: MmuProgress,
    expected_done: u32,
    expected_resume: u64,
) -> Result<(), ContractFailure> {
    expect_progress_status(check, p, expected_done, HvStatus::Ok, expected_resume)
}

fn expect_progress_status(
    check: &'static str,
    p: MmuProgress,
    expected_done: u32,
    expected_status: HvStatus,
    expected_resume: u64,
) -> Result<(), ContractFailure> {
    expect_status(check, p, expected_status)?;
    if p.done != expected_done {
        return Err(ContractFailure::ProgressMismatch {
            check,
            field: "done",
            expected: u64::from(expected_done),
            actual: u64::from(p.done),
        });
    }
    if p.resume_vaddr != expected_resume {
        return Err(ContractFailure::ProgressMismatch {
            check,
            field: "resume_vaddr",
            expected: expected_resume,
            actual: p.resume_vaddr,
        });
    }
    Ok(())
}

fn expect_status(
    check: &'static str,
    p: MmuProgress,
    expected: HvStatus,
) -> Result<(), ContractFailure> {
    if p.status != expected.as_u32() {
        return Err(ContractFailure::StatusMismatch {
            check,
            expected,
            actual: p.status,
        });
    }
    Ok(())
}

fn compare_bytes(
    check: &'static str,
    expected: &[u8],
    actual: &[u8],
) -> Result<(), ContractFailure> {
    for (offset, (&e, &a)) in expected.iter().zip(actual.iter()).enumerate() {
        if e != a {
            return Err(ContractFailure::DataMismatch {
                check,
                offset,
                expected: e,
                actual: a,
            });
        }
    }
    Ok(())
}

fn make_nonuniform_pattern<const N: usize>(seed: u8) -> [u8; N] {
    let mut buf = [0u8; N];
    let mut i = 0usize;
    while i < N {
        let x = i as u8;
        buf[i] = x.wrapping_mul(53).wrapping_add(seed) ^ x.rotate_left(3);
        i += 1;
    }
    buf
}

const fn error_name(err: FrameError) -> &'static str {
    match err {
        FrameError::Hypercall(_) => "Hypercall",
        FrameError::OutOfBounds => "OutOfBounds",
        FrameError::Unaligned => "Unaligned",
        FrameError::InvalidAsid => "InvalidAsid",
        FrameError::InvalidRange => "InvalidRange",
        FrameError::Fault => "Fault",
        FrameError::NoMemory => "NoMemory",
        FrameError::InvalidState => "InvalidState",
        FrameError::InvalidRecord => "InvalidRecord",
    }
}
