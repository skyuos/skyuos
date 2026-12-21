//! Bounded Kani proof harnesses for `ostd-hv` (`FR40-ostd-hv-proofs`, design §4.3).
//!
//! Covers:
//! - Static three-way GPA/VA split disjointness (`TypedMem`, `DmaArena`, `UserSpace`,
//!   and `VcpuSharedState`) and mutual exclusivity of membership checks.
//! - Overflow-free range helpers and `dma_off_to_gpa` arena confinement.
//! - Real `OstdUserSpace::from_raw_parts` and `OstdDmaRegion::from_raw_parts` bounds.
//! - Real `validate_mmu_op`, `map_batch_with`, `map_untyped_with`, `protect_with`,
//!   and `unmap_with` confinement (discharging the validator premise assumed by
//!   Verus `verify/verus/ostd_hv_frame.rs`), exact committed-prefix `ops[..done]`
//!   shadow updates, and `unmap_with` shadow removal + copy fault.
//! - `MmuBatch` staging array bounds (`count <= 64 == MMU_WORK_BUDGET`), including
//!   the real `staging_cap = 64` path on 65 valid ops, and resume monotonicity /
//!   alignment validation for `map_batch_all_with` and `unmap_all_with`.
//! - Overflow-free `check_user_range`, `untyped_offset`, permission-aware
//!   `validate_user_copy_range` (symbolic `entry_gpa`, `entry_asid`, `query_asid`,
//!   unmapped page), and real `copy_from_user` / `copy_to_user` bounds, unmapped
//!   page fault, ASID mismatch, and `read_untyped` round-trip verification.
//! - Bounds, alignment, and overflow checks on `OstdDmaRegion`.
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are unaffected.
//! Under `#[cfg(kani)]`, `SHADOW_MAP_STORAGE_CAP` (crate-private) is `4`; the public
//! re-exported `USER_SHADOW_MAP_CAPACITY` remains `256`, and `MMU_BATCH_STAGING_CAPACITY`
//! remains `64` everywhere.

use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::sync::atomic::AtomicU8;

use frame_api::{FrameError, UntypedSliceOps, VmSpaceOps};
use hv_abi::{
    decode_mmu_op_flags, HvStatus, MmuOp, MmuOpKind, MmuProgress, ProtFlags, VcpuSharedState,
    LARGE_PAGE_SIZE, MAX_USER_ASIDS, MMU_BATCH_STAGING, MMU_BATCH_STAGING_CAPACITY,
    MMU_WORK_BUDGET, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT,
};

use crate::dma::OstdDmaRegion;
use crate::events_time::VcpuStateView;
use crate::layout::{checked_segment_end, range_within, ranges_overlap, GpaSplit};

use super::{OstdUserSpace, ShadowEntry, MMU_OP_SIZE};

const KANI_KERNEL_BASE: u64 = 0x0000_0000;
const KANI_KERNEL_LEN: u64 = 16 * 1024 * 1024;
const KANI_DMA_BASE: u64 = KANI_KERNEL_BASE + KANI_KERNEL_LEN;
const KANI_DMA_LEN: u64 = STATIC_DMA_ARENA_SIZE as u64;
const KANI_UNTYPED_GPA: u64 = KANI_DMA_BASE + KANI_DMA_LEN;
const KANI_UNTYPED_PAGES: usize = 2;
const KANI_UNTYPED_LEN: usize = KANI_UNTYPED_PAGES * PAGE_SIZE as usize;

#[repr(C, align(4096))]
struct KaniPageBuf<const N: usize>([u8; N]);

impl<const N: usize> KaniPageBuf<N> {
    const fn zeroed() -> Self {
        Self([0u8; N])
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
}

#[repr(C, align(4096))]
struct KaniStagingBuf<const WORDS: usize>([u32; WORDS]);

impl<const WORDS: usize> KaniStagingBuf<WORDS> {
    const fn zeroed() -> Self {
        Self([0u32; WORDS])
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast::<u8>()
    }
}

#[repr(C, align(64))]
struct KaniVcpuState(UnsafeCell<VcpuSharedState>);

impl KaniVcpuState {
    const fn new() -> Self {
        Self(UnsafeCell::new(VcpuSharedState::new()))
    }

    fn view(&self) -> VcpuStateView<'_> {
        // SAFETY: `self.0` is a live, 64-byte-aligned `VcpuSharedState` valid for `'_`.
        unsafe { VcpuStateView::from_ptr(self.0.get()) }.expect("aligned VcpuSharedState")
    }
}

fn with_kani_userspace<R>(
    f: impl FnOnce(&mut OstdUserSpace<'_>, &mut KaniStagingBuf<{ MMU_BATCH_STAGING.len / 4 }>) -> R,
) -> R {
    let mut untyped = KaniPageBuf::<KANI_UNTYPED_LEN>::zeroed();
    let mut staging = KaniStagingBuf::<{ MMU_BATCH_STAGING.len / 4 }>::zeroed();
    let vcpu = KaniVcpuState::new();
    // SAFETY: `untyped` and `staging` are distinct, live, page-aligned buffers valid
    // for the closure lifetime; `vcpu` is a live 64-byte-aligned `VcpuSharedState`.
    let mut us = unsafe {
        OstdUserSpace::from_raw_parts(
            KANI_UNTYPED_GPA,
            untyped.as_mut_ptr(),
            KANI_UNTYPED_LEN,
            staging.as_mut_ptr(),
            MMU_BATCH_STAGING.offset as u32,
            MMU_BATCH_STAGING_CAPACITY,
            vcpu.view(),
        )
    }
    .expect("valid Kani OstdUserSpace");
    f(&mut us, &mut staging)
}

fn with_small_staging_userspace<R>(f: impl FnOnce(&mut OstdUserSpace<'_>) -> R) -> R {
    with_small_staging_userspace_ptr(|us, _staging_ptr| f(us))
}

fn with_small_staging_userspace_ptr<R>(
    f: impl FnOnce(&mut OstdUserSpace<'_>, *const u32) -> R,
) -> R {
    let mut untyped = KaniPageBuf::<KANI_UNTYPED_LEN>::zeroed();
    // 2 * 24 bytes = 48 bytes = 12 u32 words.
    let mut staging = KaniStagingBuf::<12>::zeroed();
    let staging_mut = staging.as_mut_ptr();
    let staging_const = staging_mut.cast_const().cast::<u32>();
    let vcpu = KaniVcpuState::new();
    // SAFETY: `untyped` and `staging` are distinct, live, aligned buffers valid
    // for the closure lifetime; `vcpu` is a live 64-byte-aligned `VcpuSharedState`.
    let mut us = unsafe {
        OstdUserSpace::from_raw_parts(
            KANI_UNTYPED_GPA,
            untyped.as_mut_ptr(),
            KANI_UNTYPED_LEN,
            staging_mut,
            MMU_BATCH_STAGING.offset as u32,
            2,
            vcpu.view(),
        )
    }
    .expect("valid Kani small-staging OstdUserSpace");
    f(&mut us, staging_const)
}

/// Decodes a staged `MmuOp` at slot `idx < 2` directly from raw `u32` words
/// without creating an aliasing Rust reference over the staging buffer.
unsafe fn decode_staged_op(staging_ptr: *const u32, idx: usize) -> MmuOp {
    assert!(idx < 2);
    let base = idx * (MMU_OP_SIZE / 4);
    // SAFETY: Caller guarantees `staging_ptr` points to a live 12-word buffer
    // written by `stage_ops` before invoking the hypercall closure.
    let (w0, w1, w2, w3, w4, w5) = unsafe {
        (
            staging_ptr.add(base).read().to_le(),
            staging_ptr.add(base + 1).read().to_le(),
            staging_ptr.add(base + 2).read().to_le(),
            staging_ptr.add(base + 3).read().to_le(),
            staging_ptr.add(base + 4).read().to_le(),
            staging_ptr.add(base + 5).read().to_le(),
        )
    };
    MmuOp {
        vaddr: u64::from(w0) | (u64::from(w1) << 32),
        gpa: u64::from(w2) | (u64::from(w3) << 32),
        flags: w4,
        pad: w5,
    }
}

fn assert_page_in_kani_untyped(gpa: u64) {
    assert_eq!(gpa % PAGE_SIZE, 0);
    assert!(gpa >= KANI_UNTYPED_GPA);
    let end = gpa.checked_add(PAGE_SIZE).unwrap();
    assert!(end <= KANI_UNTYPED_GPA + KANI_UNTYPED_LEN as u64);
    assert!(!ranges_overlap(
        gpa,
        end,
        KANI_KERNEL_BASE,
        KANI_KERNEL_BASE + KANI_KERNEL_LEN
    ));
    assert!(!ranges_overlap(
        gpa,
        end,
        KANI_DMA_BASE,
        KANI_DMA_BASE + KANI_DMA_LEN
    ));
}

/// Verifies `GpaSplit::from_validated_segments` enforces pairwise disjointness
/// of `TypedMem`, `DmaArena`, `UserSpace` (in both GPA and identity VA),
/// `VcpuSharedState` separation, alignment, overflow safety, and mutual
/// exclusivity of `gpa_in_*` membership queries.
#[kani::proof]
#[kani::unwind(1)]
fn proof_gpa_split_from_validated_segments_disjoint_and_aligned() {
    let ram_len: u64 = kani::any();
    let k_base: u64 = kani::any();
    let k_len: u64 = kani::any();
    let d_base: u64 = kani::any();
    let d_len: u64 = kani::any();
    let u_base: u64 = kani::any();
    let u_len: u64 = kani::any();
    let s_base: u64 = kani::any();

    if let Ok(split) = GpaSplit::from_validated_segments(
        ram_len,
        (k_base, k_len),
        (d_base, d_len),
        (u_base, u_len),
        s_base,
    ) {
        let (k_base, k_len) = split.kernel_typed();
        let (d_base, d_len) = split.dma_arena();
        let (u_base, u_len) = split.user_untyped();
        let s_base = split.vcpu_shared_state_gpa();
        let s_size = size_of::<VcpuSharedState>() as u64;
        let s_align = align_of::<VcpuSharedState>() as u64;
        let ram_len = split.ram_len();

        assert!(ram_len > 0 && ram_len % PAGE_SIZE == 0 && ram_len <= USER_VA_LIMIT);

        let k_end = k_base.checked_add(k_len).unwrap();
        let d_end = d_base.checked_add(d_len).unwrap();
        let u_end = u_base.checked_add(u_len).unwrap();
        let s_end = s_base.checked_add(s_size).unwrap();

        assert!(k_len > 0 && k_base % PAGE_SIZE == 0 && k_len % PAGE_SIZE == 0 && k_end <= ram_len);
        assert!(d_len == STATIC_DMA_ARENA_SIZE as u64 && d_base % LARGE_PAGE_SIZE == 0);
        assert!(d_end <= ram_len);
        assert!(u_len > 0 && u_base % PAGE_SIZE == 0 && u_len % PAGE_SIZE == 0 && u_end <= ram_len);
        assert!(s_base % s_align == 0 && s_end <= ram_len);

        // Pairwise disjointness (also holds for identity-mapped VA == GPA <= USER_VA_LIMIT).
        assert!(!ranges_overlap(k_base, k_end, d_base, d_end));
        assert!(!ranges_overlap(k_base, k_end, u_base, u_end));
        assert!(!ranges_overlap(d_base, d_end, u_base, u_end));
        assert!(!ranges_overlap(s_base, s_end, d_base, d_end));
        assert!(!ranges_overlap(s_base, s_end, u_base, u_end));

        // Mutual exclusivity of membership queries for any non-empty range.
        let q_gpa: u64 = kani::any();
        let q_len: u64 = kani::any();
        kani::assume(q_len > 0);
        let in_k = split.gpa_in_kernel_typed(q_gpa, q_len);
        let in_d = split.gpa_in_dma_arena(q_gpa, q_len);
        let in_u = split.gpa_in_user_untyped(q_gpa, q_len);
        assert!(!(in_k && in_d));
        assert!(!(in_k && in_u));
        assert!(!(in_d && in_u));
    }
}

/// Verifies `ranges_overlap`, `range_within`, `checked_segment_end`, and
/// `GpaSplit::dma_off_to_gpa` for overflow safety, symmetry, and strict bounds.
#[kani::proof]
#[kani::unwind(1)]
fn proof_range_helpers_and_dma_off_to_gpa_overflow_safe() {
    let a_start: u64 = kani::any();
    let a_end: u64 = kani::any();
    let b_start: u64 = kani::any();
    let b_end: u64 = kani::any();
    assert_eq!(
        ranges_overlap(a_start, a_end, b_start, b_end),
        ranges_overlap(b_start, b_end, a_start, a_end)
    );

    let seg_base: u64 = kani::any();
    let seg_len: u64 = kani::any();
    let ram_len: u64 = kani::any();
    if let Ok(end) = checked_segment_end((seg_base, seg_len), ram_len) {
        assert!(seg_len > 0);
        assert_eq!(seg_base % PAGE_SIZE, 0);
        assert_eq!(seg_len % PAGE_SIZE, 0);
        assert_eq!(seg_base.checked_add(seg_len), Some(end));
        assert!(end <= ram_len);
    }

    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    if range_within((seg_base, seg_len), addr, len) {
        let range_end = seg_base.checked_add(seg_len).unwrap();
        let end = addr.checked_add(len).unwrap();
        assert!(addr >= seg_base && end <= range_end);
    }

    let split = GpaSplit::from_validated_segments(
        KANI_KERNEL_LEN + KANI_DMA_LEN + 64 * 1024 * 1024,
        (KANI_KERNEL_BASE, KANI_KERNEL_LEN),
        (KANI_DMA_BASE, KANI_DMA_LEN),
        (KANI_UNTYPED_GPA, 64 * 1024 * 1024),
        0x1000,
    )
    .unwrap();
    let off: usize = kani::any();
    let dlen: usize = kani::any();
    match split.dma_off_to_gpa(off, dlen) {
        Some(gpa) => {
            let rel_end = (off as u64).checked_add(dlen as u64).unwrap();
            assert!(rel_end <= split.dma_arena().1);
            assert_eq!(gpa, split.dma_arena().0 + off as u64);
            assert!(split.gpa_in_dma_arena(gpa, dlen as u64));
            if dlen > 0 {
                assert!(!split.gpa_in_kernel_typed(gpa, dlen as u64));
                assert!(!split.gpa_in_user_untyped(gpa, dlen as u64));
            }
        }
        None => {
            let exceeds = match (off as u64).checked_add(dlen as u64) {
                Some(end) => end > split.dma_arena().1,
                None => true,
            };
            assert!(exceeds);
        }
    }
}

/// Verifies `OstdUserSpace::from_raw_parts` (`staging_cap`, `staging_dma_off`,
/// `untyped_len`, non-overlap) and `OstdDmaRegion::from_raw_parts` length checks.
#[kani::proof]
#[kani::unwind(1)]
fn proof_userspace_and_dma_from_raw_parts_bounds() {
    let mut untyped = KaniPageBuf::<KANI_UNTYPED_LEN>::zeroed();
    // Exact fit for cap 64: 64 * 24 = 1536 bytes = 384 u32 words.
    let mut staging = KaniStagingBuf::<384>::zeroed();
    let vcpu = KaniVcpuState::new();

    let staging_cap: usize = kani::any();
    let staging_dma_off: u32 = kani::any();
    let untyped_len: usize = kani::any();
    let untyped_gpa: u64 = kani::any();

    // SAFETY: We never dereference the constructed handles in this metadata harness.
    let res = unsafe {
        OstdUserSpace::from_raw_parts(
            untyped_gpa,
            untyped.as_mut_ptr(),
            untyped_len,
            staging.as_mut_ptr(),
            staging_dma_off,
            staging_cap,
            vcpu.view(),
        )
    };
    if let Ok(us) = res {
        assert!((1..=MMU_BATCH_STAGING_CAPACITY).contains(&staging_cap));
        assert_eq!(us.staging_capacity(), staging_cap);
        assert_eq!(us.staging_dma_off(), staging_dma_off);
        assert_eq!((staging_dma_off as usize) % align_of::<MmuOp>(), 0);
        let bytes = staging_cap.checked_mul(MMU_OP_SIZE).unwrap();
        assert!(MMU_BATCH_STAGING.contains_range(staging_dma_off as usize, bytes));
        assert!(untyped_len > 0);
        assert_eq!(untyped_len % PAGE_SIZE as usize, 0);
        assert_eq!(untyped_gpa % PAGE_SIZE, 0);
        assert!(untyped_gpa.checked_add(untyped_len as u64).is_some());
    } else {
        let u_va = untyped.as_mut_ptr() as usize;
        let s_va = staging.as_mut_ptr() as usize;
        let u_va_end = u_va.checked_add(untyped_len);
        let staging_bytes = staging_cap.checked_mul(MMU_OP_SIZE);
        let s_va_end = staging_bytes.and_then(|b| s_va.checked_add(b));
        let overlap = match (u_va_end, s_va_end) {
            (Some(ue), Some(se)) => u_va < se && s_va < ue,
            _ => false,
        };
        let invalid = staging_cap == 0
            || staging_cap > MMU_BATCH_STAGING_CAPACITY
            || (staging_dma_off as usize) % align_of::<MmuOp>() != 0
            || staging_bytes
                .is_none_or(|b| !MMU_BATCH_STAGING.contains_range(staging_dma_off as usize, b))
            || untyped_len == 0
            || untyped_len % PAGE_SIZE as usize != 0
            || untyped_len > isize::MAX as usize
            || untyped_gpa % PAGE_SIZE != 0
            || untyped_gpa.checked_add(untyped_len as u64).is_none()
            || u_va_end.is_none()
            || s_va_end.is_none()
            || overlap;
        assert!(invalid);
    }

    let dma_len: usize = kani::any();
    // SAFETY: We never dereference the constructed handle in this metadata harness.
    let dma_res = unsafe { OstdDmaRegion::from_raw_parts(staging.as_mut_ptr(), dma_len) };
    match dma_res {
        Ok(dma) => {
            assert_eq!(dma.len(), dma_len);
            assert!(dma_len <= STATIC_DMA_ARENA_SIZE);
            assert!(dma_len <= isize::MAX as usize);
        }
        Err(FrameError::InvalidRange) => {
            assert!(
                dma_len > STATIC_DMA_ARENA_SIZE
                    || dma_len > isize::MAX as usize
                    || (staging.as_mut_ptr() as usize)
                        .checked_add(dma_len)
                        .is_none()
            );
        }
        Err(_) => {
            unreachable!("unexpected error from aligned non-null OstdDmaRegion::from_raw_parts")
        }
    }
}

/// Discharges the Verus `valid_for_split` premise on the real `validate_mmu_op`
/// and `map_batch_with` code: arbitrary symbolic `MmuOp`s only reach the
/// hypercall when page-aligned, `< USER_VA_LIMIT`, and confined to
/// `[untyped_base, +len)`; every staged op decoded from the staging buffer
/// matches `ops[i]`; after returning symbolic `done` and `status`, the shadow
/// map holds strictly the committed prefix `ops[..done]`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_validate_mmu_op_and_batch_confinement() {
    with_small_staging_userspace_ptr(|us, staging_ptr| {
        let sym_op = MmuOp {
            vaddr: kani::any(),
            gpa: kani::any(),
            flags: kani::any(),
            pad: kani::any(),
        };
        if us.validate_mmu_op(&sym_op) {
            assert_eq!(sym_op.pad, 0);
            let (kind, prot) = decode_mmu_op_flags(sym_op.flags).unwrap();
            assert_eq!(sym_op.vaddr % PAGE_SIZE, 0);
            assert!(sym_op.vaddr < USER_VA_LIMIT);
            match kind {
                MmuOpKind::Unmap => {
                    assert_eq!(sym_op.gpa, 0);
                    assert_eq!(prot, ProtFlags::NONE);
                }
                MmuOpKind::Map | MmuOpKind::Protect => {
                    assert_ne!(prot, ProtFlags::NONE);
                    assert_page_in_kani_untyped(sym_op.gpa);
                }
            }
        }

        // Feed a symbolic 2-op batch (symbolic kind `Map`/`Protect`/`Unmap` and
        // symbolic return status `Ok`/`Enomem`) through `map_batch_with`, decode
        // the staged bytes inside the closure, and verify committed-prefix shadow state.
        let va0 = 0x40_0000u64;
        let va1 = 0x41_0000u64;
        let gpa0: u64 = kani::any();
        let gpa1: u64 = kani::any();
        let kind0: u8 = kani::any();
        let kind1: u8 = kani::any();
        kani::assume(kind0 <= 2);
        kani::assume(kind1 <= 2);
        let op0 = match kind0 {
            0 => MmuOp::map(va0, gpa0, ProtFlags::READ),
            1 => MmuOp::protect(va0, gpa0, ProtFlags::READ),
            _ => MmuOp::unmap(va0),
        };
        let op1 = match kind1 {
            0 => MmuOp::map(va1, gpa1, ProtFlags::READ.union(ProtFlags::WRITE)),
            1 => MmuOp::protect(va1, gpa1, ProtFlags::READ.union(ProtFlags::WRITE)),
            _ => MmuOp::unmap(va1),
        };
        let ops = [op0, op1];
        let done: u32 = kani::any();
        kani::assume(done <= 2);
        let status_ok: bool = kani::any();
        let status = if status_ok {
            HvStatus::Ok
        } else {
            HvStatus::Enomem
        };

        let mut called_cnt = 0u16;
        let res = us.map_batch_with(1, &ops, |a, off, cnt| {
            assert_eq!(a, 1);
            assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
            assert!((1..=2).contains(&cnt));
            for i in 0..cnt as usize {
                // SAFETY: `stage_ops` populated slots `0..cnt` before this closure.
                let staged = unsafe { decode_staged_op(staging_ptr, i) };
                assert_eq!(staged, ops[i]);
                let (skind, sprot) = decode_mmu_op_flags(staged.flags).unwrap();
                match skind {
                    MmuOpKind::Unmap => {
                        assert_eq!(staged.gpa, 0);
                        assert_eq!(sprot, ProtFlags::NONE);
                    }
                    MmuOpKind::Map | MmuOpKind::Protect => {
                        assert_ne!(sprot, ProtFlags::NONE);
                        assert_page_in_kani_untyped(staged.gpa);
                    }
                }
            }
            called_cnt = cnt;
            let applied = done.min(u32::from(cnt));
            Ok(MmuProgress {
                done: applied,
                status: status.as_u32(),
                resume_vaddr: 0,
            })
        });

        let prog = res.unwrap();
        let committed = prog.done as usize;
        assert!(committed <= called_cnt as usize);
        let expected_shadow = |op: MmuOp| {
            if kind0 == 2 && op.vaddr == va0 || kind1 == 2 && op.vaddr == va1 {
                None
            } else if op.vaddr == va0 {
                Some((gpa0, ProtFlags::READ))
            } else {
                Some((gpa1, ProtFlags::READ.union(ProtFlags::WRITE)))
            }
        };
        if committed == 0 {
            assert!(us.shadow.lookup(1, va0).is_none());
            assert!(us.shadow.lookup(1, va1).is_none());
        } else if committed == 1 {
            assert_eq!(us.shadow.lookup(1, va0), expected_shadow(op0));
            assert!(us.shadow.lookup(1, va1).is_none());
            if kind0 != 2 {
                assert_page_in_kani_untyped(gpa0);
            }
        } else {
            assert_eq!(us.shadow.lookup(1, va0), expected_shadow(op0));
            assert_eq!(us.shadow.lookup(1, va1), expected_shadow(op1));
            if kind0 != 2 {
                assert_page_in_kani_untyped(gpa0);
            }
            if kind1 != 2 {
                assert_page_in_kani_untyped(gpa1);
            }
        }
    });
}

/// Discharges confinement, staged-byte integrity, and committed-prefix shadow
/// semantics on real `map_untyped_with` and `protect_with` for symbolic `asid`,
/// `vaddr`, `gpa`, `prot`, and `done`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_map_untyped_and_protect_confinement() {
    let asid: u16 = kani::any();
    let vaddr: u64 = kani::any();
    let gpa: u64 = kani::any();
    let prot_bits: u32 = kani::any();
    kani::assume(prot_bits <= 7);
    let prot = ProtFlags::from_bits(prot_bits).unwrap();
    let done: u32 = kani::any();
    kani::assume(done <= 2);

    with_small_staging_userspace(|us| {
        let mut called = false;
        let res = us.map_untyped_with(asid, vaddr, gpa, prot, |a, va, g, p| {
            called = true;
            assert!((1..=MAX_USER_ASIDS).contains(&a));
            assert_eq!(va % PAGE_SIZE, 0);
            assert!(va < USER_VA_LIMIT);
            assert_ne!(p, ProtFlags::NONE);
            assert_page_in_kani_untyped(g);
            Ok(MmuProgress {
                done,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        });
        if called {
            if done > 1 {
                assert_eq!(res, Err(FrameError::InvalidState));
                assert!(us.shadow.lookup(asid, vaddr).is_none());
            } else {
                assert_eq!(res.unwrap().done, done);
                if done == 1 {
                    assert_eq!(us.shadow.lookup(asid, vaddr), Some((gpa, prot)));
                } else {
                    assert!(us.shadow.lookup(asid, vaddr).is_none());
                }
            }
        } else {
            assert!(res.is_err());
        }
    });

    with_small_staging_userspace_ptr(|us, staging_ptr| {
        let mut called = false;
        let res = us.protect_with(asid, vaddr, gpa, prot, |a, off, cnt| {
            called = true;
            assert!((1..=MAX_USER_ASIDS).contains(&a));
            assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
            assert_eq!(cnt, 1);
            // SAFETY: `stage_ops` populated slot 0 before this closure.
            let staged = unsafe { decode_staged_op(staging_ptr, 0) };
            assert_eq!(staged, MmuOp::protect(vaddr, gpa, prot));
            assert_eq!(vaddr % PAGE_SIZE, 0);
            assert!(vaddr < USER_VA_LIMIT);
            assert_ne!(prot, ProtFlags::NONE);
            assert_page_in_kani_untyped(staged.gpa);
            Ok(MmuProgress {
                done,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        });
        if called {
            if done > 1 {
                assert_eq!(res, Err(FrameError::InvalidState));
                assert!(us.shadow.lookup(asid, vaddr).is_none());
            } else {
                assert_eq!(res.unwrap().done, done);
                if done == 1 {
                    assert_eq!(us.shadow.lookup(asid, vaddr), Some((gpa, prot)));
                } else {
                    assert!(us.shadow.lookup(asid, vaddr).is_none());
                }
            }
        } else {
            assert!(res.is_err());
        }
    });
}

/// Verifies `unmap_with` removes the committed range from `ShadowMap`, leaves
/// uncommitted pages mapped, causes `copy_from_user` / `copy_to_user` to fault
/// on unmapped pages, and rejects invalid/unaligned `Ok` `resume_vaddr`
/// without mutating the shadow map.
#[kani::proof]
#[kani::unwind(5)]
fn proof_unmap_with_removes_shadow_and_faults_copy() {
    with_small_staging_userspace(|us| {
        let va0 = 0x60_0000u64;
        let va1 = va0 + PAGE_SIZE;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        us.shadow.entries[0] = ShadowEntry {
            vaddr: va0,
            gpa: KANI_UNTYPED_GPA,
            prot: rw,
            asid: 1,
        };
        us.shadow.entries[1] = ShadowEntry {
            vaddr: va1,
            gpa: KANI_UNTYPED_GPA + PAGE_SIZE,
            prot: rw,
            asid: 1,
        };
        us.shadow.len = 2;

        // Invalid unaligned Ok resume_vaddr must fail without mutating shadow.
        assert_eq!(
            us.unmap_with(1, va0, 2 * PAGE_SIZE, |_, cur, _| Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: cur + 8,
            })),
            Err(FrameError::InvalidState)
        );
        assert_eq!(us.shadow.lookup(1, va0), Some((KANI_UNTYPED_GPA, rw)));
        assert_eq!(
            us.shadow.lookup(1, va1),
            Some((KANI_UNTYPED_GPA + PAGE_SIZE, rw))
        );

        // Partial valid unmap of `[va0, va1)` removes only `va0` and faults copies there.
        let p = us
            .unmap_with(1, va0, 2 * PAGE_SIZE, |_, cur, _| {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur + PAGE_SIZE,
                })
            })
            .unwrap();
        assert_eq!(p.resume_vaddr, va1);
        assert!(us.shadow.lookup(1, va0).is_none());
        assert_eq!(
            us.shadow.lookup(1, va1),
            Some((KANI_UNTYPED_GPA + PAGE_SIZE, rw))
        );
        let mut byte = [0u8; 1];
        assert_eq!(us.copy_from_user(1, va0, &mut byte), Err(FrameError::Fault));
        assert_eq!(us.copy_to_user(1, va0, &[0x42]), Err(FrameError::Fault));

        // Full unmap of `va1` removes it and causes copies there to fault too.
        let _ = us
            .unmap_with(1, va1, PAGE_SIZE, |_, cur, len| {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur + len,
                })
            })
            .unwrap();
        assert!(us.shadow.lookup(1, va1).is_none());
        assert_eq!(us.copy_from_user(1, va1, &mut byte), Err(FrameError::Fault));
        assert_eq!(us.copy_to_user(1, va1, &[0x42]), Err(FrameError::Fault));
    });
}

/// Verifies `check_asid`, `MMU_BATCH_STAGING` capacity (`<= 64`), `stage_ops`
/// rejection of 65 ops, and invalid-leading-op rejection without hypercall.
#[kani::proof]
#[kani::unwind(2)]
fn proof_mmu_batch_caps_65_ops_at_64() {
    let asid: u16 = kani::any();
    match OstdUserSpace::check_asid(asid) {
        Ok(()) => assert!((1..=MAX_USER_ASIDS).contains(&asid)),
        Err(FrameError::InvalidAsid) => assert!(asid == 0 || asid > MAX_USER_ASIDS),
        Err(_) => unreachable!("check_asid must only fail with InvalidAsid"),
    }

    assert_eq!(MMU_BATCH_STAGING_CAPACITY, MMU_WORK_BUDGET as usize);
    assert_eq!(MMU_BATCH_STAGING_CAPACITY, 64);
    assert!(MMU_BATCH_STAGING_CAPACITY * size_of::<MmuOp>() <= MMU_BATCH_STAGING.len);

    with_kani_userspace(|us, _staging| {
        let valid_op = MmuOp::unmap(0x40_0000);
        let ops_65 = [valid_op; 65];
        assert_eq!(us.stage_ops(&ops_65), Err(FrameError::InvalidRange));
        assert_eq!(us.staging_capacity(), 64);

        let mut ops_bad = [valid_op; 65];
        ops_bad[0] = MmuOp::map(0x40_0000, KANI_UNTYPED_GPA, ProtFlags::NONE);
        let res = us.map_batch_with(1, &ops_bad, |_a, _off, _cnt| {
            unreachable!("invalid leading op must not invoke hypercall");
        });
        assert_eq!(
            res,
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Einval.as_u32(),
                resume_vaddr: 0,
            })
        );
    });
}

/// Real capacity-64 harness: feeds 65 valid ops into a `staging_cap = 64`
/// `OstdUserSpace::map_batch_with` and asserts `cnt == 64`.
#[kani::proof]
#[kani::unwind(66)]
fn proof_mmu_batch_real_cap_64_on_65_ops() {
    let mut untyped = KaniPageBuf::<KANI_UNTYPED_LEN>::zeroed();
    // Exact fit: 64 * 24 = 1536 bytes = 384 u32 words (<= MMU_BATCH_STAGING.len).
    let mut staging = KaniStagingBuf::<384>::zeroed();
    let vcpu = KaniVcpuState::new();
    // SAFETY: `untyped` and `staging` are distinct, live, aligned buffers valid
    // for this harness; `vcpu` is a live 64-byte-aligned `VcpuSharedState`.
    let mut us = unsafe {
        OstdUserSpace::from_raw_parts(
            KANI_UNTYPED_GPA,
            untyped.as_mut_ptr(),
            KANI_UNTYPED_LEN,
            staging.as_mut_ptr(),
            MMU_BATCH_STAGING.offset as u32,
            MMU_BATCH_STAGING_CAPACITY,
            vcpu.view(),
        )
    }
    .expect("valid cap-64 Kani OstdUserSpace");

    let ops_65 = [MmuOp::unmap(0x40_0000); 65];
    let mut seen_cnt = 0u16;
    let res = us.map_batch_with(1, &ops_65, |a, off, cnt| {
        assert_eq!(a, 1);
        assert_eq!(off, MMU_BATCH_STAGING.offset as u32);
        assert_eq!(cnt, 64);
        seen_cnt = cnt;
        Ok(MmuProgress {
            done: 0,
            status: HvStatus::Enomem.as_u32(),
            resume_vaddr: 0,
        })
    });
    assert_eq!(seen_cnt, 64);
    assert_eq!(
        res,
        Ok(MmuProgress {
            done: 0,
            status: HvStatus::Enomem.as_u32(),
            resume_vaddr: 0,
        })
    );
}

/// Verifies `map_batch_with` rejects `reported_done > valid_prefix` as
/// `FrameError::InvalidState` across all symbolic `reported_done` / `status_ok`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_mmu_batch_validates_reported_done() {
    with_small_staging_userspace(|us| {
        let valid_op = MmuOp::map(0x40_0000, KANI_UNTYPED_GPA, ProtFlags::READ);
        let ops_3 = [valid_op; 3];
        let reported_done: u32 = kani::any();
        let status_ok: bool = kani::any();
        let status = if status_ok {
            HvStatus::Ok
        } else {
            HvStatus::Enomem
        };

        let res = us.map_batch_with(1, &ops_3, |_a, _off, cnt| {
            assert!(cnt as usize <= 2);
            assert!(cnt as usize <= MMU_WORK_BUDGET as usize);
            Ok(MmuProgress {
                done: reported_done,
                status: status.as_u32(),
                resume_vaddr: 0,
            })
        });

        if reported_done as usize > 2 {
            assert_eq!(res, Err(FrameError::InvalidState));
        } else {
            let prog = res.unwrap();
            assert_eq!(prog.done, reported_done);
            assert_eq!(prog.status, status.as_u32());
        }
    });
}

/// Verifies `map_batch_all_with` rejects bogus/non-advancing progress as
/// `FrameError::InvalidState` and advances monotonically to completion.
#[kani::proof]
#[kani::unwind(3)]
fn proof_map_batch_all_progress_monotonic() {
    with_small_staging_userspace(|us| {
        let valid_op = MmuOp::unmap(0x40_0000);
        let ops = [valid_op; 2];

        let d1: u32 = kani::any();
        let ok1: bool = kani::any();
        let mut step = 0usize;
        let batch_res = us.map_batch_all_with(1, &ops, |_a, _off, cnt| {
            assert!(cnt as usize <= MMU_WORK_BUDGET as usize);
            step += 1;
            assert!(step <= 2);
            if step == 1 {
                Ok(MmuProgress {
                    done: d1,
                    status: if ok1 {
                        HvStatus::Ok.as_u32()
                    } else {
                        HvStatus::Enomem.as_u32()
                    },
                    resume_vaddr: 0,
                })
            } else {
                Ok(MmuProgress {
                    done: u32::from(cnt),
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                })
            }
        });

        if d1 as usize > 2 || (ok1 && d1 == 0) {
            assert_eq!(batch_res, Err(FrameError::InvalidState));
        } else if !ok1 {
            let p = batch_res.unwrap();
            assert_eq!(p.done, d1);
            assert_eq!(p.status, HvStatus::Enomem.as_u32());
        } else {
            let p = batch_res.unwrap();
            assert_eq!(p.done, 2);
            assert_eq!(p.status, HvStatus::Ok.as_u32());
        }
    });
}

/// Verifies `unmap_all_with` rejects non-advancing, out-of-range, or unaligned
/// `Ok` `resume_vaddr` as `FrameError::InvalidState` without mutating the
/// shadow map, and advances monotonically otherwise.
#[kani::proof]
#[kani::unwind(5)]
fn proof_unmap_all_progress_monotonic() {
    with_small_staging_userspace(|us| {
        let va = 0x2000_0000u64;
        let len = 2 * PAGE_SIZE;
        let end = va + len;
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        us.shadow.entries[0] = ShadowEntry {
            vaddr: va,
            gpa: KANI_UNTYPED_GPA,
            prot: rw,
            asid: 1,
        };
        us.shadow.len = 1;

        let resume1: u64 = kani::any();
        let unmap_ok1: bool = kani::any();
        let mut ustep = 0usize;
        let unmap_res = us.unmap_all_with(1, va, len, |_a, cur, rem| {
            assert!(cur >= va && cur < end);
            assert_eq!(cur + rem, end);
            ustep += 1;
            assert!(ustep <= 2);
            if ustep == 1 {
                Ok(MmuProgress {
                    done: 0,
                    status: if unmap_ok1 {
                        HvStatus::Ok.as_u32()
                    } else {
                        HvStatus::Einval.as_u32()
                    },
                    resume_vaddr: resume1,
                })
            } else {
                Ok(MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: cur + rem,
                })
            }
        });

        if !unmap_ok1 {
            let p = unmap_res.unwrap();
            assert_eq!(p.status, HvStatus::Einval.as_u32());
            assert_eq!(p.resume_vaddr, resume1);
        } else if resume1 <= va || resume1 > end || !resume1.is_multiple_of(PAGE_SIZE) {
            assert_eq!(unmap_res, Err(FrameError::InvalidState));
            assert_eq!(us.shadow.lookup(1, va), Some((KANI_UNTYPED_GPA, rw)));
        } else {
            let p = unmap_res.unwrap();
            assert_eq!(p.status, HvStatus::Ok.as_u32());
            assert_eq!(p.resume_vaddr, end);
            assert!(us.shadow.lookup(1, va).is_none());
        }
    });
}

/// Verifies `check_user_range`, `check_user_vaddr_page`, `untyped_offset`, and
/// `check_untyped_page` for overflow freedom and exact range confinement.
#[kani::proof]
#[kani::unwind(1)]
fn proof_user_range_and_untyped_offset_overflow_free() {
    let user_vaddr: u64 = kani::any();
    let len: usize = kani::any();
    match OstdUserSpace::check_user_range(user_vaddr, len) {
        Ok(end) => {
            assert_eq!(user_vaddr.checked_add(len as u64), Some(end));
            assert!(end <= USER_VA_LIMIT);
        }
        Err(FrameError::InvalidRange) => {
            let invalid = match user_vaddr.checked_add(len as u64) {
                Some(end) => end > USER_VA_LIMIT,
                None => true,
            };
            assert!(invalid);
        }
        Err(_) => unreachable!("check_user_range must only fail with InvalidRange"),
    }

    match OstdUserSpace::check_user_vaddr_page(user_vaddr) {
        Ok(()) => {
            assert_eq!(user_vaddr % PAGE_SIZE, 0);
            assert!(user_vaddr < USER_VA_LIMIT);
        }
        Err(FrameError::Unaligned) => assert_ne!(user_vaddr % PAGE_SIZE, 0),
        Err(FrameError::InvalidRange) => {
            assert_eq!(user_vaddr % PAGE_SIZE, 0);
            assert!(user_vaddr >= USER_VA_LIMIT);
        }
        Err(_) => unreachable!("unexpected error from check_user_vaddr_page"),
    }

    with_kani_userspace(|us, _staging| {
        let gpa: u64 = kani::any();
        let access_len: usize = kani::any();
        match us.untyped_offset(gpa, access_len) {
            Ok(start) => {
                let end = start.checked_add(access_len).unwrap();
                assert!(end <= KANI_UNTYPED_LEN);
                assert_eq!(KANI_UNTYPED_GPA + start as u64, gpa);
                assert!(!ranges_overlap(
                    gpa,
                    gpa + access_len as u64,
                    KANI_KERNEL_BASE,
                    KANI_KERNEL_BASE + KANI_KERNEL_LEN
                ));
                assert!(!ranges_overlap(
                    gpa,
                    gpa + access_len as u64,
                    KANI_DMA_BASE,
                    KANI_DMA_BASE + KANI_DMA_LEN
                ));
            }
            Err(FrameError::OutOfBounds) => {
                let oob = match gpa.checked_sub(KANI_UNTYPED_GPA) {
                    None => true,
                    Some(rel) => match usize::try_from(rel) {
                        Err(_) => true,
                        Ok(start) => match start.checked_add(access_len) {
                            None => true,
                            Some(end) => end > KANI_UNTYPED_LEN,
                        },
                    },
                };
                assert!(oob);
            }
            Err(_) => unreachable!("untyped_offset must only fail with OutOfBounds"),
        }

        match us.check_untyped_page(gpa) {
            Ok(start) => {
                assert_eq!(gpa % PAGE_SIZE, 0);
                assert!(start + PAGE_SIZE as usize <= KANI_UNTYPED_LEN);
                assert_eq!(KANI_UNTYPED_GPA + start as u64, gpa);
            }
            Err(FrameError::Unaligned) => assert_ne!(gpa % PAGE_SIZE, 0),
            Err(FrameError::OutOfBounds) => assert_eq!(gpa % PAGE_SIZE, 0),
            Err(_) => unreachable!("unexpected error from check_untyped_page"),
        }
    });
}

/// Verifies `validate_user_copy_range` with fully symbolic `entry_gpa`,
/// `entry_asid`, `query_asid`, `prot_bits`, `offset` (covering unmapped page 1),
/// `len`, and `require_write`: rejects any ASID mismatch, unmapped page,
/// missing permission, or GPA outside `user_untyped` (overflow/kernel/DMA).
#[kani::proof]
#[kani::unwind(6)]
fn proof_validate_user_copy_range_permissions_and_disjointness() {
    with_small_staging_userspace(|us| {
        let mapped_va = 0x40_0000u64;
        let prot_bits: u32 = kani::any();
        kani::assume(prot_bits > 0 && prot_bits <= 7);
        let prot = ProtFlags::from_bits(prot_bits).unwrap();

        let entry_gpa: u64 = kani::any();
        let entry_asid: u16 = kani::any();
        let query_asid: u16 = kani::any();
        kani::assume((1..=MAX_USER_ASIDS).contains(&entry_asid));
        kani::assume((1..=MAX_USER_ASIDS).contains(&query_asid));

        us.shadow.entries[0] = ShadowEntry {
            vaddr: mapped_va,
            gpa: entry_gpa,
            prot,
            asid: entry_asid,
        };
        us.shadow.len = 1;

        let req_write: bool = kani::any();
        let offset: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(offset <= 2 * PAGE_SIZE + 8);
        kani::assume(len <= 8);

        let user_vaddr = mapped_va + offset;
        let res = us.validate_user_copy_range(query_asid, user_vaddr, len, req_write);

        if len == 0 {
            assert_eq!(res, Ok(()));
        } else {
            let required = if req_write {
                ProtFlags::WRITE
            } else {
                ProtFlags::READ
            };
            let within_mapped_page =
                user_vaddr >= mapped_va && (user_vaddr + len as u64) <= mapped_va + PAGE_SIZE;
            let gpa_ok = if within_mapped_page {
                let page_off = user_vaddr - mapped_va;
                entry_gpa
                    .checked_add(page_off)
                    .and_then(|g| us.untyped_offset(g, len).ok())
                    .is_some()
            } else {
                false
            };
            if query_asid == entry_asid && within_mapped_page && prot.contains(required) && gpa_ok {
                assert_eq!(res, Ok(()));
            } else {
                assert_eq!(res, Err(FrameError::Fault));
            }
        }
    });
}

/// Exercises real `copy_to_user` over bounded domain `delta <= 1, len <= 2`
/// across a `READ|WRITE` page (`va0`) into a `READ`-only page (`va1`),
/// asserting exact permission fault when crossing onto `va1` and verifying
/// every written byte via `read_untyped`.
#[kani::proof]
#[kani::unwind(4)]
fn proof_copy_to_user_bounds_and_permissions() {
    with_small_staging_userspace(|us| {
        let va0 = 0x50_0000u64;
        let va1 = va0 + PAGE_SIZE;

        us.shadow.entries[0] = ShadowEntry {
            vaddr: va0,
            gpa: KANI_UNTYPED_GPA,
            prot: ProtFlags::READ.union(ProtFlags::WRITE),
            asid: 2,
        };
        us.shadow.entries[1] = ShadowEntry {
            vaddr: va1,
            gpa: KANI_UNTYPED_GPA + PAGE_SIZE,
            prot: ProtFlags::READ,
            asid: 2,
        };
        us.shadow.len = 2;

        // Bounded domain: `delta <= 1, len <= 2` (covers page-0 end, boundary
        // crossing into RO page 1, and RO page-1 start).
        let delta: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(delta <= 1);
        kani::assume(len <= 2);
        let vaddr = va1 - delta;

        let src = [0xA5u8, 0x5Au8];
        let write_res = us.copy_to_user(2, vaddr, &src[..len]);
        let touches_ro_page = len > 0 && (vaddr + len as u64) > va1;
        if touches_ro_page {
            assert_eq!(write_res, Err(FrameError::Fault));
        } else {
            assert_eq!(write_res, Ok(()));
            if len > 0 {
                let mut check = [0u8; 2];
                let target_gpa = KANI_UNTYPED_GPA + (vaddr - va0);
                us.read_untyped(target_gpa, &mut check[..len]).unwrap();
                assert_eq!(&check[..len], &src[..len]);
            }
        }
    });
}

/// Exercises real `copy_from_user` over bounded domain `delta <= 1, len <= 2`
/// across a `READ|WRITE` page (`va0`) into a `READ`-only page (`va1`),
/// asserting every read byte matches the seeded `user_untyped` boundary
/// (including `delta == 0, len == 2`).
#[kani::proof]
#[kani::unwind(4)]
fn proof_copy_from_user_bounds_and_permissions() {
    with_small_staging_userspace(|us| {
        let va0 = 0x50_0000u64;
        let va1 = va0 + PAGE_SIZE;

        us.shadow.entries[0] = ShadowEntry {
            vaddr: va0,
            gpa: KANI_UNTYPED_GPA,
            prot: ProtFlags::READ.union(ProtFlags::WRITE),
            asid: 2,
        };
        us.shadow.entries[1] = ShadowEntry {
            vaddr: va1,
            gpa: KANI_UNTYPED_GPA + PAGE_SIZE,
            prot: ProtFlags::READ,
            asid: 2,
        };
        us.shadow.len = 2;

        // Seed 3 sentinel bytes spanning `va1 - 1`, `va1`, and `va1 + 1`.
        us.write_untyped(KANI_UNTYPED_GPA + PAGE_SIZE - 1, &[0x11, 0x22, 0x33])
            .unwrap();

        let delta: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(delta <= 1);
        kani::assume(len <= 2);
        let vaddr = va1 - delta;

        let mut dst = [0u8; 2];
        assert_eq!(us.copy_from_user(2, vaddr, &mut dst[..len]), Ok(()));
        if len > 0 {
            let expected0 = if delta == 1 { 0x11 } else { 0x22 };
            assert_eq!(dst[0], expected0);
            if len == 2 {
                let expected1 = if delta == 1 { 0x22 } else { 0x33 };
                assert_eq!(dst[1], expected1);
            }
        }
    });
}

/// Verifies `OstdDmaRegion` byte and atomic `u16`/`u32` bounds, alignment, and
/// overflow checks across all symbolic offsets `off: usize`.
#[kani::proof]
#[kani::unwind(3)]
fn proof_ostd_dma_region_bounds_and_alignment() {
    #[repr(C, align(4))]
    struct SmallDma([AtomicU8; 16]);

    let mut buf = SmallDma([const { AtomicU8::new(0) }; 16]);
    let off: usize = kani::any();

    OstdDmaRegion::with_atomic_slice(&mut buf.0, |dma| {
        let mut out2 = [0u8; 2];
        match dma.read_bytes(off, &mut out2) {
            Ok(()) => assert!(off <= 14),
            Err(FrameError::OutOfBounds) => assert!(off > 14),
            Err(_) => unreachable!("unexpected error from read_bytes"),
        }

        match dma.load_u16_acquire(off) {
            Ok(_) => assert!(off % 2 == 0 && off <= 14),
            Err(FrameError::Unaligned) => assert_ne!(off % 2, 0),
            Err(FrameError::OutOfBounds) => assert!(off % 2 == 0 && off > 14),
            Err(_) => unreachable!("unexpected error from load_u16_acquire"),
        }

        match dma.store_u32_release(off, 0x1234_5678) {
            Ok(()) => assert!(off % 4 == 0 && off <= 12),
            Err(FrameError::Unaligned) => assert_ne!(off % 4, 0),
            Err(FrameError::OutOfBounds) => assert!(off % 4 == 0 && off > 12),
            Err(_) => unreachable!("unexpected error from store_u32_release"),
        }
    })
    .unwrap();
}
