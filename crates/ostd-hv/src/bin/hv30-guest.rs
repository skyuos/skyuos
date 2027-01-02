//! Bare-metal static `ET_EXEC` ELF64 conformance test guest for `HV30`.
//!
//! Runs the `#![no_std]` zero-heap `FR02` contract suite (`frame_mock::contract`)
//! over `ostd-hv`'s [`OstdFrame`] inside an isolated `CPL3` agent partition under
//! `cvm-hv`, then explicitly exercises every remaining agent hypercall (`0..=9`),
//! their error paths (including `RunUserAsid` `SYSCALL`/`#PF` user exits,
//! `DmaNotify`, `SetTimer`, `PollOrHalt`, `SnapCommitAck` bad-offset/tag/
//! reserved-byte rejections, and the two calls for other vCPUs), unknown call
//! numbers, and uniform `Eperm` rejection of Partition 0 hypercalls
//! (`0x0100..=0x0106`).
//!
//! Reports diagnostic output and exit status through `CONSOLE_RING` in
//! `[STATIC_DMA_ARENA]` (`exit_status = 0` on pass, nonzero on fail), then
//! signals completion via `hv_poll_or_halt`.

#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]
#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_main)]

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use core::fmt::{self, Write};
    use core::mem::offset_of;
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use frame_api::{EventMask, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
    use frame_mock::contract::{self, ContractConfig};
    use hv_abi::arena::{
        ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    };
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, BootInfo, HvCallNumber, HvStatus, MmuOp, MmuOpKind, ProtFlags,
        SnapAck, UserExitReason, UserRegs, MAX_USER_ASIDS, MMU_BATCH_STAGING, MMU_WORK_BUDGET,
        PAGE_SIZE, SNAP_ACK_LEN, SNAP_CTRL_G2P_DATA, SNAP_CTRL_G2P_SLOTS, SNAP_RELEASE_TAG,
        USER_VA_LIMIT,
    };
    use ostd_hv::{
        boot_with_entry, hv_dma_notify, hv_mmu_batch, hv_mmu_map, hv_mmu_unmap, hv_poll_or_halt,
        hv_run_user_asid, hv_set_timer, hv_snap_commit_ack, raw_hypercall, OstdFrame,
    };

    // Track linker script as a build input so edits trigger a rebuild and relink.
    const _: &str = include_str!("../../agent-kernel.ld");

    /// Page-table frame quota configured by `cvm-hv` for the `HV30` agent partition.
    const HV30_PT_QUOTA_FRAMES: u32 = 64;

    /// User virtual addresses for the live `RunUserAsid` CPL3 conformance probe.
    const USER_CODE_VA: u64 = 0x0040_0000;
    const USER_PF_VA: u64 = 0x0040_0100;
    const USER_STACK_VA: u64 = 0x0040_1000;
    const USER_STACK_RSP: u64 = USER_STACK_VA + 0xF00;
    const USER_FAULT_TARGET_VA: u64 = 0x0050_0040;
    const USER_SYSCALL_MAGIC: u64 = 0x55;
    const USER_RFLAGS_INIT: u64 = (1 << 9) | (1 << 1); // IF | ALWAYS_1

    /// Distinct `SnapAck` values delivered to test Partition 0 after `contract::run_all`.
    const HV30_SNAP_TXG: u64 = 0x0000_0000_0000_0042;
    const HV30_SNAP_HOLD_ID: u64 = 0x0000_0000_0000_0007;
    const HV30_SNAP_LINEAGE: [u8; 16] = [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E,
        0x3F,
    ];
    const HV30_SNAP_ROOT: [u8; 64] = [0xC3; 64];

    /// Recorded `[STATIC_DMA_ARENA]` base address for diagnostics and exit signaling.
    static DMA_BASE: AtomicUsize = AtomicUsize::new(0);

    const CONSOLE_HEAD_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);
    const CONSOLE_TAIL_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);
    const CONSOLE_EXIT_VALID_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);
    const CONSOLE_EXIT_STATUS_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

    struct StackBuf<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> StackBuf<N> {
        const fn new() -> Self {
            Self {
                buf: [0; N],
                len: 0,
            }
        }

        fn as_bytes(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }

    impl<const N: usize> Write for StackBuf<N> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let bytes = s.as_bytes();
            let avail = N.saturating_sub(self.len);
            let n = bytes.len().min(avail);
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            Ok(())
        }
    }

    fn write_diag(msg: &[u8], exit_code: Option<u32>) {
        let base = DMA_BASE.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: `DMA_BASE` is initialized once from validated `BootInfo::dma_arena_base`
        // spanning `STATIC_DMA_ARENA_SIZE`; all offsets stay strictly inside `CONSOLE_RING`.
        unsafe {
            let head_ptr = (base + CONSOLE_HEAD_OFF) as *mut u32;
            let tail_ptr = (base + CONSOLE_TAIL_OFF) as *mut u32;
            let mut head = AtomicU32::from_ptr(head_ptr).load(Ordering::Acquire);
            let tail = AtomicU32::from_ptr(tail_ptr).load(Ordering::Acquire);
            let used = head.wrapping_sub(tail) as usize;
            let avail = CONSOLE_RING_DATA_LEN.saturating_sub(used);
            let to_write = msg.len().min(avail);
            for (i, &b) in msg[..to_write].iter().enumerate() {
                let slot = ((head as usize) + i) & (CONSOLE_RING_DATA_LEN - 1);
                core::ptr::write_volatile((base + CONSOLE_RING_DATA.offset + slot) as *mut u8, b);
            }
            head = head.wrapping_add(to_write as u32);
            AtomicU32::from_ptr(head_ptr).store(head, Ordering::Release);

            if let Some(code) = exit_code {
                let valid_ptr = (base + CONSOLE_EXIT_VALID_OFF) as *mut u32;
                let status_ptr = (base + CONSOLE_EXIT_STATUS_OFF) as *mut u32;
                if AtomicU32::from_ptr(valid_ptr).load(Ordering::Acquire) == 0 {
                    AtomicU32::from_ptr(status_ptr).store(code, Ordering::Release);
                    AtomicU32::from_ptr(valid_ptr).store(1, Ordering::Release);
                }
            }
        }
    }

    fn finish(code: u32, msg: &[u8]) -> ! {
        write_diag(msg, Some(code));
        loop {
            let _ = hv_poll_or_halt();
            core::hint::spin_loop();
        }
    }

    fn fail_msg(code: u32, label: &str) -> ! {
        let mut out = StackBuf::<256>::new();
        let _ = writeln!(out, "hv30-guest: FAIL({code}): {label}");
        finish(code, out.as_bytes())
    }

    fn fail_status(code: u32, label: &str, expected: HvStatus, actual: [u64; 4]) -> ! {
        let mut out = StackBuf::<256>::new();
        let _ = writeln!(
            out,
            "hv30-guest: FAIL({code}): {label} expected={expected:?}({}) got=[{:#x},{:#x},{:#x},{:#x}]",
            expected.as_u32(),
            actual[0],
            actual[1],
            actual[2],
            actual[3]
        );
        finish(code, out.as_bytes())
    }

    fn assert_raw_err(code: u32, label: &str, regs: [u64; 5], expected: HvStatus) {
        // SAFETY: Test hypercall probes pass invalid/non-mutating args or Eperm-rejected calls.
        let out = unsafe { raw_hypercall(regs) };
        if out != [expected.as_u64(), 0, 0, 0] {
            fail_status(code, label, expected, out);
        }
    }

    fn stage_raw_mmu_op(frame: &OstdFrame, vaddr: u64, gpa: u64, flags: u32, pad: u32) {
        let off = MMU_BATCH_STAGING.offset;
        let dma = frame.dma_region();
        let words = [
            vaddr as u32,
            (vaddr >> 32) as u32,
            gpa as u32,
            (gpa >> 32) as u32,
            flags,
            pad,
        ];
        for (i, w) in words.iter().enumerate() {
            if dma.store_u32_release(off + i * 4, *w).is_err() {
                fail_msg(30, "stage_raw_mmu_op store failed");
            }
        }
        dma.fence_seq_cst();
    }

    fn check_mmu_error_paths(frame: &mut OstdFrame) {
        let (ram_base, ram_len) = frame.user_space().untyped_ram_range();
        let ram_end = ram_base + ram_len;
        let va = 0x4000_0000u64;

        // 1. MmuMap (0) error paths.
        assert_raw_err(
            10,
            "MmuMap asid=0",
            [HvCallNumber::MmuMap as u64, 0, va, ram_base, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            11,
            "MmuMap asid>MAX",
            [
                HvCallNumber::MmuMap as u64,
                u64::from(MAX_USER_ASIDS) + 1,
                va,
                ram_base,
                1,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            12,
            "MmuMap vaddr==USER_VA_LIMIT",
            [HvCallNumber::MmuMap as u64, 1, USER_VA_LIMIT, ram_base, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            13,
            "MmuMap invalid prot bit",
            [HvCallNumber::MmuMap as u64, 1, va, ram_base, 0x8],
            HvStatus::Einval,
        );
        assert_raw_err(
            14,
            "MmuMap ProtFlags::NONE",
            [HvCallNumber::MmuMap as u64, 1, va, ram_base, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            15,
            "MmuMap gpa==ram_end",
            [HvCallNumber::MmuMap as u64, 1, va, ram_end, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            16,
            "MmuMap unaligned vaddr",
            [HvCallNumber::MmuMap as u64, 1, va + 8, ram_base, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            17,
            "MmuMap unaligned gpa",
            [HvCallNumber::MmuMap as u64, 1, va, ram_base + 8, 1],
            HvStatus::Einval,
        );
        // Additional hostile GPA, W+X, and width-truncation probes (P2-1).
        let dma_base = frame.boot_info().dma_arena_base;
        assert_raw_err(
            101,
            "MmuMap gpa=0 (kernel-typed)",
            [HvCallNumber::MmuMap as u64, 1, va, 0, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            102,
            "MmuMap gpa=dma_arena_base",
            [HvCallNumber::MmuMap as u64, 1, va, dma_base, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            103,
            "MmuMap gpa=ram_base-PAGE_SIZE",
            [HvCallNumber::MmuMap as u64, 1, va, ram_base - PAGE_SIZE, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            104,
            "MmuMap gpa=u64::MAX aligned",
            [HvCallNumber::MmuMap as u64, 1, va, !0xFFFu64, 1],
            HvStatus::Einval,
        );
        assert_raw_err(
            105,
            "MmuMap W+X (WRITE|EXEC)",
            [
                HvCallNumber::MmuMap as u64,
                1,
                va,
                ram_base,
                u64::from(ProtFlags::WRITE.union(ProtFlags::EXEC).bits()),
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            106,
            "MmuMap R+W+X",
            [
                HvCallNumber::MmuMap as u64,
                1,
                va,
                ram_base,
                u64::from(
                    ProtFlags::READ
                        .union(ProtFlags::WRITE)
                        .union(ProtFlags::EXEC)
                        .bits(),
                ),
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            107,
            "MmuMap asid width truncation (0x1_0001)",
            [HvCallNumber::MmuMap as u64, 0x1_0001, va, ram_base, 1],
            HvStatus::Einval,
        );
        // Valid direct typed wrapper round-trip + cleanup.
        // SAFETY: `asid=1`, aligned user VA below USER_VA_LIMIT, `ram_base` in untyped RAM.
        let p = match unsafe { hv_mmu_map(1, va, ram_base, ProtFlags::READ) } {
            Ok(p) => p,
            Err(_) => fail_msg(18, "hv_mmu_map valid failed"),
        };
        if p.status != HvStatus::Ok.as_u32() || p.done != 1 || p.resume_vaddr != 0 {
            fail_msg(19, "hv_mmu_map valid bad progress");
        }
        // SAFETY: unmapping the single page we just mapped.
        let up = match unsafe { hv_mmu_unmap(1, va, PAGE_SIZE) } {
            Ok(p) => p,
            Err(_) => fail_msg(20, "hv_mmu_unmap cleanup failed"),
        };
        if up.status != HvStatus::Ok.as_u32() || up.done != 0 || up.resume_vaddr != va + PAGE_SIZE {
            fail_msg(21, "hv_mmu_unmap cleanup bad progress");
        }

        // 2. MmuUnmap (1) error paths.
        assert_raw_err(
            22,
            "MmuUnmap asid=0",
            [HvCallNumber::MmuUnmap as u64, 0, va, PAGE_SIZE, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            23,
            "MmuUnmap unaligned len",
            [HvCallNumber::MmuUnmap as u64, 1, va, PAGE_SIZE + 8, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            24,
            "MmuUnmap overflow",
            [
                HvCallNumber::MmuUnmap as u64,
                1,
                USER_VA_LIMIT,
                PAGE_SIZE,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            108,
            "MmuUnmap straddling USER_VA_LIMIT",
            [
                HvCallNumber::MmuUnmap as u64,
                1,
                USER_VA_LIMIT - PAGE_SIZE,
                2 * PAGE_SIZE,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            109,
            "MmuUnmap len wrapping u64",
            [
                HvCallNumber::MmuUnmap as u64,
                1,
                va,
                0xFFFF_FFFF_FFFF_F000,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            25,
            "MmuUnmap nonzero r10",
            [HvCallNumber::MmuUnmap as u64, 1, va, PAGE_SIZE, 1],
            HvStatus::Einval,
        );

        // 3. MmuBatch (2) error paths (including invalid op kind, nonzero pad, bad Protect).
        let staging_off = MMU_BATCH_STAGING.offset as u64;
        assert_raw_err(
            31,
            "MmuBatch count>64",
            [
                HvCallNumber::MmuBatch as u64,
                1,
                staging_off,
                u64::from(MMU_WORK_BUDGET) + 1,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            110,
            "MmuBatch count width truncation (0x1_0001)",
            [HvCallNumber::MmuBatch as u64, 1, staging_off, 0x1_0001, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            111,
            "MmuBatch offset width truncation",
            [
                HvCallNumber::MmuBatch as u64,
                1,
                (1u64 << 32) | staging_off,
                1,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            32,
            "MmuBatch unaligned offset",
            [HvCallNumber::MmuBatch as u64, 1, staging_off + 4, 1, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            33,
            "MmuBatch offset OOB",
            [
                HvCallNumber::MmuBatch as u64,
                1,
                (MMU_BATCH_STAGING.end()) as u64,
                1,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            34,
            "MmuBatch asid=0",
            [HvCallNumber::MmuBatch as u64, 0, staging_off, 1, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            35,
            "MmuBatch nonzero r10",
            [HvCallNumber::MmuBatch as u64, 1, staging_off, 1, 1],
            HvStatus::Einval,
        );

        // Invalid MmuOp kind (0) and nonzero pad.
        stage_raw_mmu_op(frame, va, ram_base, 1, 0);
        // SAFETY: staging holds one MmuOp record inside MMU_BATCH_STAGING.
        let bp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 1) } {
            Ok(p) => p,
            Err(_) => fail_msg(36, "hv_mmu_batch bad kind transport err"),
        };
        if bp.status != HvStatus::Einval.as_u32() || bp.done != 0 {
            fail_msg(37, "hv_mmu_batch bad kind not Einval/0");
        }

        let map_flags = ((MmuOpKind::Map as u32) << hv_abi::MMU_OP_KIND_SHIFT) | 1;
        stage_raw_mmu_op(frame, va, ram_base, map_flags, 1);
        // SAFETY: staging holds one MmuOp record inside MMU_BATCH_STAGING.
        let bp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 1) } {
            Ok(p) => p,
            Err(_) => fail_msg(38, "hv_mmu_batch nonzero pad transport err"),
        };
        if bp.status != HvStatus::Einval.as_u32() || bp.done != 0 {
            fail_msg(39, "hv_mmu_batch nonzero pad not Einval/0");
        }

        // Invalid Protect (ProtFlags::NONE) through raw MmuBatch.
        let prot_none_flags = (MmuOpKind::Protect as u32) << hv_abi::MMU_OP_KIND_SHIFT;
        stage_raw_mmu_op(frame, va, ram_base, prot_none_flags, 0);
        // SAFETY: staging holds one MmuOp record inside MMU_BATCH_STAGING.
        let bp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 1) } {
            Ok(p) => p,
            Err(_) => fail_msg(40, "hv_mmu_batch protect none transport err"),
        };
        if bp.status != HvStatus::Einval.as_u32() || bp.done != 0 {
            fail_msg(41, "hv_mmu_batch protect none not Einval/0");
        }

        // W+X rejection for both MmuBatch Map and Protect.
        let wx_bits = ProtFlags::WRITE.union(ProtFlags::EXEC).bits();
        let map_wx_flags = ((MmuOpKind::Map as u32) << hv_abi::MMU_OP_KIND_SHIFT) | wx_bits;
        stage_raw_mmu_op(frame, va, ram_base, map_wx_flags, 0);
        // SAFETY: staging holds one MmuOp record inside MMU_BATCH_STAGING.
        let bp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 1) } {
            Ok(p) => p,
            Err(_) => fail_msg(112, "hv_mmu_batch map W+X transport err"),
        };
        if bp.status != HvStatus::Einval.as_u32() || bp.done != 0 {
            fail_msg(113, "hv_mmu_batch map W+X not Einval/0");
        }

        let prot_wx_flags = ((MmuOpKind::Protect as u32) << hv_abi::MMU_OP_KIND_SHIFT) | wx_bits;
        stage_raw_mmu_op(frame, va, ram_base, prot_wx_flags, 0);
        // SAFETY: staging holds one MmuOp record inside MMU_BATCH_STAGING.
        let bp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 1) } {
            Ok(p) => p,
            Err(_) => fail_msg(114, "hv_mmu_batch protect W+X transport err"),
        };
        if bp.status != HvStatus::Einval.as_u32() || bp.done != 0 {
            fail_msg(115, "hv_mmu_batch protect W+X not Einval/0");
        }

        // Direct max-size raw MmuBatch (count == 64) success + cleanup.
        for idx in 0..MMU_WORK_BUDGET as usize {
            let op = MmuOp::map(va + (idx as u64) * PAGE_SIZE, ram_base, ProtFlags::READ);
            let off = MMU_BATCH_STAGING.offset + idx * 24;
            let dma = frame.dma_region();
            let words = [
                op.vaddr as u32,
                (op.vaddr >> 32) as u32,
                op.gpa as u32,
                (op.gpa >> 32) as u32,
                op.flags,
                op.pad,
            ];
            for (wi, w) in words.iter().enumerate() {
                if dma.store_u32_release(off + wi * 4, *w).is_err() {
                    fail_msg(116, "stage count=64 batch store failed");
                }
            }
        }
        frame.dma_region().fence_seq_cst();
        // SAFETY: staging holds 64 valid MmuOp entries inside MMU_BATCH_STAGING.
        let full_bp = match unsafe {
            hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, MMU_WORK_BUDGET as u16)
        } {
            Ok(p) => p,
            Err(_) => fail_msg(117, "hv_mmu_batch count=64 transport err"),
        };
        if full_bp.status != HvStatus::Ok.as_u32()
            || full_bp.done != MMU_WORK_BUDGET
            || full_bp.resume_vaddr != 0
        {
            fail_msg(118, "hv_mmu_batch count=64 expected Ok/64/0");
        }
        let full_span = u64::from(MMU_WORK_BUDGET) * PAGE_SIZE;
        // SAFETY: unmapping the 64 pages committed by the raw batch above.
        let full_clean = match unsafe { hv_mmu_unmap(1, va, full_span) } {
            Ok(p) => p,
            Err(_) => fail_msg(119, "hv_mmu_unmap count=64 cleanup err"),
        };
        if full_clean.status != HvStatus::Ok.as_u32() || full_clean.resume_vaddr != va + full_span {
            fail_msg(120, "hv_mmu_unmap count=64 cleanup bad progress");
        }

        // Direct mid-batch partial progress test bypassing OstdUserSpace local filtering:
        // ops 0 and 1 valid, op 2 invalid (USER_VA_LIMIT), op 3 valid -> cvm-hv must commit
        // [0, 2) and stop with done=2, status=Einval, leaving op 3 untouched.
        let batch_ops = [
            MmuOp::map(va, ram_base, ProtFlags::READ),
            MmuOp::map(va + PAGE_SIZE, ram_base, ProtFlags::READ),
            MmuOp::map(USER_VA_LIMIT, ram_base, ProtFlags::READ),
            MmuOp::map(va + 3 * PAGE_SIZE, ram_base, ProtFlags::READ),
        ];
        for (idx, op) in batch_ops.iter().enumerate() {
            let off = MMU_BATCH_STAGING.offset + idx * 24;
            let dma = frame.dma_region();
            let words = [
                op.vaddr as u32,
                (op.vaddr >> 32) as u32,
                op.gpa as u32,
                (op.gpa >> 32) as u32,
                op.flags,
                op.pad,
            ];
            for (wi, w) in words.iter().enumerate() {
                if dma.store_u32_release(off + wi * 4, *w).is_err() {
                    fail_msg(42, "stage partial batch store failed");
                }
            }
        }
        frame.dma_region().fence_seq_cst();
        // SAFETY: staging holds 4 MmuOp entries inside MMU_BATCH_STAGING.
        let pbp = match unsafe { hv_mmu_batch(1, MMU_BATCH_STAGING.offset as u32, 4) } {
            Ok(p) => p,
            Err(_) => fail_msg(43, "hv_mmu_batch partial progress transport err"),
        };
        if pbp.status != HvStatus::Einval.as_u32() || pbp.done != 2 || pbp.resume_vaddr != 0 {
            fail_msg(44, "hv_mmu_batch partial progress expected done=2 Einval");
        }
        // SAFETY: unmapping the 2 pages committed by the partial batch.
        let clean = match unsafe { hv_mmu_unmap(1, va, 2 * PAGE_SIZE) } {
            Ok(p) => p,
            Err(_) => fail_msg(45, "hv_mmu_unmap partial batch cleanup err"),
        };
        if clean.status != HvStatus::Ok.as_u32() || clean.resume_vaddr != va + 2 * PAGE_SIZE {
            fail_msg(46, "hv_mmu_unmap partial batch cleanup bad progress");
        }
    }

    fn check_run_user_asid(frame: &mut OstdFrame) {
        const USER_WRITE_VA: u64 = 0x0040_0200;
        const USER_DATA_VA: u64 = 0x0040_2000;

        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let code_gpa = ram_base;
        let stack_gpa = ram_base + PAGE_SIZE;
        let data_gpa = ram_base + 2 * PAGE_SIZE;

        // Tiny CPL3 snippets:
        //   +0x000: mov eax, 0x55; syscall; int3
        //   +0x100: mov eax, USER_FAULT_TARGET_VA; mov rax, [rax]
        //   +0x200: mov eax, USER_DATA_VA; mov dword [rax], 0x1234_5678; int3
        let syscall_code: [u8; 8] = [
            0xB8, 0x55, 0x00, 0x00, 0x00, // mov eax, 0x55
            0x0F, 0x05, // syscall
            0xCC, // int3
        ];
        let pf_addr = (USER_FAULT_TARGET_VA as u32).to_le_bytes();
        let pf_code: [u8; 8] = [
            0xB8, pf_addr[0], pf_addr[1], pf_addr[2], pf_addr[3], // mov eax, target
            0x48, 0x8B, 0x00, // mov rax, [rax]
        ];
        let data_addr = (USER_DATA_VA as u32).to_le_bytes();
        let write_code: [u8; 12] = [
            0xB8,
            data_addr[0],
            data_addr[1],
            data_addr[2],
            data_addr[3], // mov eax, USER_DATA_VA
            0xC7,
            0x00,
            0x78,
            0x56,
            0x34,
            0x12, // mov dword [rax], 0x1234_5678
            0xCC, // int3
        ];

        let vm = frame.user_space_mut();
        if vm.zero_untyped_page(code_gpa).is_err()
            || vm.zero_untyped_page(stack_gpa).is_err()
            || vm.zero_untyped_page(data_gpa).is_err()
        {
            fail_msg(50, "zero user pages failed");
        }
        if vm.write_untyped(code_gpa, &syscall_code).is_err()
            || vm.write_untyped(code_gpa + 0x100, &pf_code).is_err()
            || vm.write_untyped(code_gpa + 0x200, &write_code).is_err()
        {
            fail_msg(51, "write user code failed");
        }

        let p_code = vm.map_untyped(
            1,
            USER_CODE_VA,
            code_gpa,
            ProtFlags::READ.union(ProtFlags::EXEC),
        );
        if !matches!(p_code, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.done == 1) {
            fail_msg(52, "map user code page failed");
        }
        let p_stack = vm.map_untyped(
            1,
            USER_STACK_VA,
            stack_gpa,
            ProtFlags::READ.union(ProtFlags::WRITE),
        );
        if !matches!(p_stack, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.done == 1) {
            fail_msg(53, "map user stack page failed");
        }
        let p_data = vm.map_untyped(
            1,
            USER_DATA_VA,
            data_gpa,
            ProtFlags::READ.union(ProtFlags::WRITE),
        );
        if !matches!(p_data, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.done == 1) {
            fail_msg(121, "map user data page failed");
        }

        // 1. Live CPL3 SYSCALL exit.
        let mut regs = UserRegs {
            rip: USER_CODE_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            rbx: 0x1234_5678,
            ..UserRegs::default()
        };
        let exit = match vm.run_user(1, &mut regs) {
            Ok(info) => info,
            Err(_) => fail_msg(54, "run_user syscall failed"),
        };
        if exit.exit_reason() != Ok(UserExitReason::Syscall)
            || regs.rax != USER_SYSCALL_MAGIC
            || regs.rbx != 0x1234_5678
            || regs.rip != USER_CODE_VA + 7
        {
            fail_msg(55, "run_user syscall unexpected exit/regs");
        }

        // 2. Live CPL3 #PF exit on unmapped target.
        let mut pf_regs = UserRegs {
            rip: USER_PF_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            ..UserRegs::default()
        };
        let pf_exit = match vm.run_user(1, &mut pf_regs) {
            Ok(info) => info,
            Err(_) => fail_msg(56, "run_user #PF failed"),
        };
        if pf_exit.exit_reason() != Ok(UserExitReason::PageFault)
            || pf_exit.vector != 14
            || pf_exit.fault_addr != USER_FAULT_TARGET_VA
        {
            fail_msg(57, "run_user #PF unexpected exit metadata");
        }

        // 3. P2-2: Observe real HV page-table permissions in CPL3:
        //    (a) Protect USER_DATA_VA to READ-only, write from CPL3 -> #PF (P=1, W=1).
        let prot_ro = vm.protect(1, USER_DATA_VA, data_gpa, ProtFlags::READ);
        if !matches!(prot_ro, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.done == 1) {
            fail_msg(122, "protect USER_DATA_VA RO failed");
        }
        let mut ro_regs = UserRegs {
            rip: USER_WRITE_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            ..UserRegs::default()
        };
        let ro_exit = match vm.run_user(1, &mut ro_regs) {
            Ok(info) => info,
            Err(_) => fail_msg(123, "run_user RO write failed"),
        };
        if ro_exit.exit_reason() != Ok(UserExitReason::PageFault)
            || ro_exit.vector != 14
            || ro_exit.fault_addr != USER_DATA_VA
            || (ro_exit.error_code & 0x3) != 0x3
        {
            fail_msg(124, "run_user RO write expected P=1 W=1 #PF");
        }

        //    (b) Unmap USER_DATA_VA, write from CPL3 -> #PF (P=0).
        let unmap_data = vm.unmap(1, USER_DATA_VA, PAGE_SIZE);
        if !matches!(unmap_data, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.resume_vaddr == USER_DATA_VA + PAGE_SIZE)
        {
            fail_msg(125, "unmap USER_DATA_VA failed");
        }
        let mut np_regs = UserRegs {
            rip: USER_WRITE_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            ..UserRegs::default()
        };
        let np_exit = match vm.run_user(1, &mut np_regs) {
            Ok(info) => info,
            Err(_) => fail_msg(126, "run_user unmapped write failed"),
        };
        if np_exit.exit_reason() != Ok(UserExitReason::PageFault)
            || np_exit.vector != 14
            || np_exit.fault_addr != USER_DATA_VA
            || (np_exit.error_code & 0x1) != 0
        {
            fail_msg(127, "run_user unmapped write expected P=0 #PF");
        }

        // 4. P2-3: Real PendingEvent preemption (past SetTimer -> EV_TIMER latched ->
        //    run_user returns PendingEvent without entering CPL3 and leaves regs untouched).
        if hv_set_timer(1) != Ok(()) {
            fail_msg(128, "hv_set_timer(1) for PendingEvent probe failed");
        }
        let mut pending_regs = UserRegs {
            rax: 0xCAFE_BABE_1234_5678,
            rbx: 0xDEAD_BEEF_0000_0001,
            rip: USER_CODE_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            ..UserRegs::default()
        };
        let saved_pending_regs = pending_regs;
        let pending_exit = match frame.user_space_mut().run_user(1, &mut pending_regs) {
            Ok(info) => info,
            Err(_) => fail_msg(129, "run_user PendingEvent probe failed"),
        };
        if pending_exit.exit_reason() != Ok(UserExitReason::PendingEvent)
            || pending_regs != saved_pending_regs
        {
            fail_msg(130, "run_user PendingEvent unexpected exit or mutated regs");
        }
        let ev = frame.take_pending_events();
        if !ev.contains(EventMask::TIMER) {
            fail_msg(131, "EV_TIMER missing after PendingEvent probe");
        }

        // 5. Error paths via raw_hypercall and typed wrapper.
        let valid_frame = UserRegs {
            rip: USER_CODE_VA,
            rsp: USER_STACK_RSP,
            rflags: USER_RFLAGS_INIT,
            ..UserRegs::default()
        };
        let regs_gpa = core::ptr::addr_of!(valid_frame) as u64;
        // SAFETY: asid=0 is rejected before touching regs_gpa.
        if unsafe { hv_run_user_asid(0, regs_gpa) } != Err(HvStatus::Einval) {
            fail_msg(58, "hv_run_user_asid(asid=0) not Einval");
        }
        assert_raw_err(
            59,
            "RunUserAsid asid>MAX",
            [
                HvCallNumber::RunUserAsid as u64,
                u64::from(MAX_USER_ASIDS) + 1,
                regs_gpa,
                0,
                0,
            ],
            HvStatus::Einval,
        );
        assert_raw_err(
            60,
            "RunUserAsid unaligned regs_gpa",
            [HvCallNumber::RunUserAsid as u64, 1, regs_gpa | 1, 0, 0],
            HvStatus::Einval,
        );
        let kernel_len = frame.boot_info().kernel_typed_len;
        assert_raw_err(
            61,
            "RunUserAsid regs_gpa past kernel_typed_len",
            [HvCallNumber::RunUserAsid as u64, 1, kernel_len, 0, 0],
            HvStatus::Efault,
        );
        assert_raw_err(
            132,
            "RunUserAsid regs_gpa straddling kernel_typed_len",
            [HvCallNumber::RunUserAsid as u64, 1, kernel_len - 80, 0, 0],
            HvStatus::Efault,
        );
        assert_raw_err(
            133,
            "RunUserAsid regs_gpa == 0",
            [HvCallNumber::RunUserAsid as u64, 1, 0, 0, 0],
            HvStatus::Efault,
        );
        assert_raw_err(
            134,
            "RunUserAsid regs_gpa overflow (u64::MAX aligned)",
            [HvCallNumber::RunUserAsid as u64, 1, !0xFu64, 0, 0],
            HvStatus::Efault,
        );
        assert_raw_err(
            62,
            "RunUserAsid nonzero rdx",
            [HvCallNumber::RunUserAsid as u64, 1, regs_gpa, 1, 0],
            HvStatus::Einval,
        );

        // Clean up mapped user code/stack pages.
        let unmap = frame.user_space_mut().unmap(1, USER_CODE_VA, 2 * PAGE_SIZE);
        if !matches!(unmap, Ok(p) if p.status == HvStatus::Ok.as_u32() && p.resume_vaddr == USER_CODE_VA + 2 * PAGE_SIZE)
        {
            fail_msg(63, "unmap user code/stack failed");
        }
    }

    fn check_dma_timer_poll_and_snap_ack(frame: &mut OstdFrame) {
        // DmaNotify (4): valid mask + invalid zero/out-of-range/upper-bits/unused-arg rejections.
        if hv_dma_notify(1 << 0) != Ok(()) {
            fail_msg(70, "hv_dma_notify(1) failed");
        }
        if hv_dma_notify(0) != Err(HvStatus::Einval) {
            fail_msg(71, "hv_dma_notify(0) not Einval");
        }
        if hv_dma_notify(1 << 5) != Err(HvStatus::Einval) {
            fail_msg(135, "hv_dma_notify(1<<5) not Einval");
        }
        if hv_dma_notify(1 << 31) != Err(HvStatus::Einval) {
            fail_msg(72, "hv_dma_notify(1<<31) not Einval");
        }
        assert_raw_err(
            73,
            "DmaNotify upper bits set",
            [HvCallNumber::DmaNotify as u64, (1u64 << 32) | 1, 0, 0, 0],
            HvStatus::Einval,
        );
        assert_raw_err(
            74,
            "DmaNotify nonzero rsi",
            [HvCallNumber::DmaNotify as u64, 1, 1, 0, 0],
            HvStatus::Einval,
        );

        // SetTimer (5): far-future arm, past nonzero immediate EV_TIMER, invalid unused arg.
        let now = frame.monotonic_ns();
        if hv_set_timer(now.saturating_add(50_000_000)) != Ok(()) {
            fail_msg(75, "hv_set_timer far future failed");
        }
        if hv_set_timer(1) != Ok(()) {
            fail_msg(76, "hv_set_timer immediate past failed");
        }
        assert_raw_err(
            77,
            "SetTimer nonzero rsi",
            [HvCallNumber::SetTimer as u64, 100, 1, 0, 0],
            HvStatus::Einval,
        );

        // PollOrHalt (6): returns immediately with EV_TIMER latched, rejects nonzero rdi.
        if hv_poll_or_halt() != Ok(()) {
            fail_msg(78, "hv_poll_or_halt failed");
        }
        let events = frame.take_pending_events();
        if !events.contains(EventMask::TIMER) {
            fail_msg(79, "EV_TIMER missing after past SetTimer + PollOrHalt");
        }
        assert_raw_err(
            80,
            "PollOrHalt nonzero rdi",
            [HvCallNumber::PollOrHalt as u64, 1, 0, 0, 0],
            HvStatus::Einval,
        );

        // SnapCommitAck (7): send second valid SnapAck for test Partition 0 verification.
        let ack = SnapAck::committed(
            HV30_SNAP_LINEAGE,
            HV30_SNAP_TXG,
            HV30_SNAP_HOLD_ID,
            HV30_SNAP_ROOT,
        );
        if frame.ack_snapshot_commit(&ack).is_err() {
            fail_msg(81, "ack_snapshot_commit valid failed");
        }

        // Error paths: unaligned, out-of-bounds, past-end, bad tag, nonzero reserved, nonzero rsi.
        let data_off = SNAP_CTRL_G2P_DATA.offset as u32;
        if hv_snap_commit_ack(data_off + 64) != Err(HvStatus::Einval) {
            fail_msg(82, "SnapCommitAck unaligned not Einval");
        }
        if hv_snap_commit_ack(0) != Err(HvStatus::Einval) {
            fail_msg(83, "SnapCommitAck off=0 not Einval");
        }
        if hv_snap_commit_ack(SNAP_CTRL_G2P_DATA.end() as u32) != Err(HvStatus::Einval) {
            fail_msg(84, "SnapCommitAck past-end not Einval");
        }
        // Write bad tag into unused slot 31 (head is at 2, tail at 0).
        let bad_tag_off = snap_ctrl_g2p_slot_offset((SNAP_CTRL_G2P_SLOTS - 1) as u32);
        let mut bad_tag_rec = match ack.encode() {
            Ok(b) => b,
            Err(_) => fail_msg(85, "encode valid ack failed"),
        };
        bad_tag_rec[0] = SNAP_RELEASE_TAG;
        if frame
            .dma_region()
            .write_bytes(bad_tag_off, &bad_tag_rec)
            .is_err()
        {
            fail_msg(86, "write bad-tag slot failed");
        }
        frame.dma_region().fence_seq_cst();
        if hv_snap_commit_ack(bad_tag_off as u32) != Err(HvStatus::Einval) {
            fail_msg(87, "SnapCommitAck bad tag not Einval");
        }
        // Write nonzero reserved byte into unused slot 30.
        let bad_rsv_off = snap_ctrl_g2p_slot_offset((SNAP_CTRL_G2P_SLOTS - 2) as u32);
        let mut bad_rsv_rec = match ack.encode() {
            Ok(b) => b,
            Err(_) => fail_msg(88, "encode valid ack failed"),
        };
        bad_rsv_rec[SNAP_ACK_LEN - 1] = 0xFF;
        if frame
            .dma_region()
            .write_bytes(bad_rsv_off, &bad_rsv_rec)
            .is_err()
        {
            fail_msg(89, "write bad-rsv slot failed");
        }
        frame.dma_region().fence_seq_cst();
        if hv_snap_commit_ack(bad_rsv_off as u32) != Err(HvStatus::Einval) {
            fail_msg(90, "SnapCommitAck nonzero reserved not Einval");
        }
        assert_raw_err(
            91,
            "SnapCommitAck nonzero rsi",
            [
                HvCallNumber::SnapCommitAck as u64,
                u64::from(data_off),
                1,
                0,
                0,
            ],
            HvStatus::Einval,
        );
    }

    /// The calls for other vCPUs, in a partition that has only one.
    fn check_vcpu_calls(frame: &mut OstdFrame) {
        let start = HvCallNumber::StartVcpu as u64;
        assert_raw_err(140, "StartVcpu", [start, 1, 0, 0, 0], HvStatus::Enosys);
        let interrupt = HvCallNumber::InterruptVcpu as u64;
        for regs in [[1, 0, 0, 0], [1 << 16, 0, 0, 0], [0, 1, 0, 0]] {
            let [vcpu, rsi, rdx, r10] = regs;
            let regs = [interrupt, vcpu, rsi, rdx, r10];
            assert_raw_err(141, "invalid InterruptVcpu", regs, HvStatus::Einval);
        }
        assert_raw_err(142, "InterruptVcpu", [interrupt, 0, 0, 0, 0], HvStatus::Ok);
        if hv_poll_or_halt() != Ok(()) || !frame.take_pending_events().contains(EventMask::VCPU) {
            fail_msg(143, "EV_VCPU missing after InterruptVcpu");
        }
    }

    fn check_unknown_and_p0_rejected() {
        // Unknown agent hypercall numbers must return Enosys.
        for bad_nr in [10u64, 0x00FF] {
            assert_raw_err(
                95,
                "unknown agent hypercall",
                [bad_nr, 0, 0, 0, 0],
                HvStatus::Enosys,
            );
        }

        // Every Partition 0 call (0x0100..=0x0106) and beyond must return Eperm uniformly
        // regardless of arguments (prevents probing test-console).
        for p0_nr in 0x0100u64..=0x0107u64 {
            assert_raw_err(
                96,
                "P0 call rejected (nonzero args)",
                [p0_nr, 0xDEAD, 0xBEEF, 0x1234, 0x5678],
                HvStatus::Eperm,
            );
            assert_raw_err(
                97,
                "P0 call rejected (zero args)",
                [p0_nr, 0, 0, 0, 0],
                HvStatus::Eperm,
            );
        }
    }

    /// Bare-metal guest entry point invoked by `cvm-hv` (`HV09`).
    #[link_section = ".text.entry"]
    #[no_mangle]
    pub extern "C" fn _start(boot_info_ptr: *const BootInfo) -> ! {
        // SAFETY: `cvm-hv` enters `_start` with `boot_info_ptr` pointing to the
        // validated read-only identity-mapped `BootInfo` page and static segments
        // identity-mapped in `ASID 0`.
        unsafe { boot_with_entry(boot_info_ptr, hv30_main) }
    }

    fn hv30_main(mut frame: OstdFrame) -> ! {
        let dma_base = frame.boot_info().dma_arena_base as usize;
        DMA_BASE.store(dma_base, Ordering::Release);

        // 1. Run full FR02 contract suite in CPL3 over OstdFrame.
        let cfg = ContractConfig {
            expected_pt_quota_frames: HV30_PT_QUOTA_FRAMES,
            ..ContractConfig::default()
        };
        if let Err(err) = contract::run_all(&mut frame, cfg) {
            let mut out = StackBuf::<256>::new();
            let _ = writeln!(out, "hv30-guest: FAIL(1): FR02 contract: {err}");
            finish(1, out.as_bytes());
        }

        // 2. Explicitly exercise all 10 hypercalls, error paths, unknown calls, and P0 Eperm.
        check_mmu_error_paths(&mut frame);
        check_run_user_asid(&mut frame);
        check_dma_timer_poll_and_snap_ack(&mut frame);
        check_vcpu_calls(&mut frame);
        check_unknown_and_p0_rejected();

        finish(0, b"hv30-guest: all checks ok\n")
    }

    #[panic_handler]
    fn panic(info: &PanicInfo<'_>) -> ! {
        let mut out = StackBuf::<256>::new();
        let _ = writeln!(out, "hv30-guest: PANIC: {info}");
        finish(0xFF, out.as_bytes())
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn main() {}
