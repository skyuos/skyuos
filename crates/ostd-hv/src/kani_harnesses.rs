//! Bounded Kani proof harnesses for `ostd-hv` (`FR40-ostd-hv-proofs`, design §4.3).
//!
//! Covers:
//! - Static three-way GPA/VA split disjointness (`TypedMem`, `DmaArena`, `UserSpace`,
//!   and `VcpuSharedState`) and mutual exclusivity of membership checks.
//! - Overflow-free range helpers and `dma_off_to_gpa` arena confinement.
//! - `MmuBatch` staging array bounds (`count <= 64 == MMU_WORK_BUDGET`), partial-progress
//!   validation, and resume monotonicity for `map_batch_all` and `unmap_all`.
//! - Overflow-free `check_user_range`, `untyped_offset`, permission-aware
//!   `validate_user_copy_range`, and real `copy_from_user` / `copy_to_user`
//!   disjointness from `TypedMem` and `DmaArena`.
//! - Bounds, alignment, and overflow checks on `OstdDmaRegion`.
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are unaffected.

use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::sync::atomic::AtomicU8;

use frame_api::{FrameError, UntypedSliceOps, VmSpaceOps};
use hv_abi::{
    HvStatus, MmuOp, MmuProgress, ProtFlags, VcpuSharedState, LARGE_PAGE_SIZE, MAX_USER_ASIDS,
    MMU_BATCH_STAGING, MMU_BATCH_STAGING_CAPACITY, MMU_WORK_BUDGET, PAGE_SIZE,
    STATIC_DMA_ARENA_SIZE, USER_VA_LIMIT,
};

use crate::dma::OstdDmaRegion;
use crate::events_time::VcpuStateView;
use crate::layout::{checked_segment_end, range_within, ranges_overlap, GpaSplit};

use super::{OstdUserSpace, ShadowEntry};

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
    let mut untyped = KaniPageBuf::<KANI_UNTYPED_LEN>::zeroed();
    // 2 * 24 bytes = 48 bytes = 12 u32 words.
    let mut staging = KaniStagingBuf::<12>::zeroed();
    let vcpu = KaniVcpuState::new();
    // SAFETY: `untyped` and `staging` are distinct, live, aligned buffers valid
    // for the closure lifetime; `vcpu` is a live 64-byte-aligned `VcpuSharedState`.
    let mut us = unsafe {
        OstdUserSpace::from_raw_parts(
            KANI_UNTYPED_GPA,
            untyped.as_mut_ptr(),
            KANI_UNTYPED_LEN,
            staging.as_mut_ptr(),
            MMU_BATCH_STAGING.offset as u32,
            2,
            vcpu.view(),
        )
    }
    .expect("valid Kani small-staging OstdUserSpace");
    f(&mut us)
}

/// Verifies `GpaSplit::from_validated_segments` (invoked by `GpaSplit::from_boot_info`)
/// enforces pairwise disjointness of `TypedMem`, `DmaArena`, `UserSpace` (in both
/// GPA and identity VA), `VcpuSharedState` separation, alignment, overflow safety,
/// and mutual exclusivity of `gpa_in_*` membership queries.
#[kani::proof]
#[kani::unwind(1)]
fn proof_gpa_split_from_boot_info_disjoint_and_aligned() {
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

/// Verifies `check_asid`, `MMU_BATCH_STAGING` capacity (`<= 64`), `stage_ops`
/// overflow rejection, symbolic chunk capping, and invalid-prefix rejection.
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

    // Real `stage_ops` on a full 64-op staging buffer rejects 65 ops cleanly.
    with_kani_userspace(|us, _staging| {
        let valid_op = MmuOp::unmap(0x40_0000);
        let ops_65 = [valid_op; 65];
        assert_eq!(us.stage_ops(&ops_65), Err(FrameError::InvalidRange));
        assert_eq!(us.staging_capacity(), 64);

        let sym_len: usize = kani::any();
        let capped = sym_len.min(us.staging_capacity());
        assert!(capped <= 64);
        assert!(capped <= MMU_WORK_BUDGET as usize);
        assert!(capped <= sym_len);
        assert!(capped * size_of::<MmuOp>() <= MMU_BATCH_STAGING.len);

        // `map_batch_with` rejects an invalid leading op without invoking the hypercall.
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

/// Verifies `unmap_all_with` rejects non-advancing or out-of-range
/// `resume_vaddr` as `FrameError::InvalidState`, rejects unaligned intermediate
/// cursors as `FrameError::Unaligned`, and advances monotonically otherwise.
#[kani::proof]
#[kani::unwind(5)]
fn proof_unmap_all_progress_monotonic() {
    with_small_staging_userspace(|us| {
        let va = 0x2000_0000u64;
        let len = 2 * PAGE_SIZE;
        let end = va + len;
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
        } else if resume1 <= va || resume1 > end {
            assert_eq!(unmap_res, Err(FrameError::InvalidState));
        } else if resume1 < end && !resume1.is_multiple_of(PAGE_SIZE) {
            assert_eq!(unmap_res, Err(FrameError::Unaligned));
        } else {
            let p = unmap_res.unwrap();
            assert_eq!(p.status, HvStatus::Ok.as_u32());
            assert_eq!(p.resume_vaddr, end);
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

/// Verifies `validate_user_copy_range` enforces overflow safety, `USER_VA_LIMIT`,
/// exact `READ`/`WRITE` permissions, and rejects any shadow entry whose GPA lies
/// outside `user_untyped` (e.g., in `kernel_typed` or `dma_arena`).
#[kani::proof]
#[kani::unwind(6)]
fn proof_validate_user_copy_range_permissions_and_disjointness() {
    with_kani_userspace(|us, _staging| {
        let mapped_va = 0x40_0000u64;
        let prot_bits: u32 = kani::any();
        kani::assume(prot_bits > 0 && prot_bits <= 7);
        let prot = ProtFlags::from_bits(prot_bits).unwrap();

        let corrupt_gpa: bool = kani::any();
        let entry_gpa = if corrupt_gpa {
            // Point directly at `DMA_ARENA` (disjoint from `user_untyped`).
            KANI_DMA_BASE
        } else {
            KANI_UNTYPED_GPA
        };
        // Seed slot 0 directly so CBMC avoids scanning all 256 shadow entries on insert.
        us.shadow.entries[0] = ShadowEntry {
            vaddr: mapped_va,
            gpa: entry_gpa,
            prot,
            asid: 1,
        };
        us.shadow.len = 1;

        let req_write: bool = kani::any();
        let offset: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(offset <= PAGE_SIZE + 8);
        kani::assume(len <= 8);

        let user_vaddr = mapped_va + offset;
        let res = us.validate_user_copy_range(1, user_vaddr, len, req_write);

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
            if within_mapped_page && prot.contains(required) && !corrupt_gpa {
                assert_eq!(res, Ok(()));
            } else {
                assert_eq!(res, Err(FrameError::Fault));
            }
        }
    });
}

/// Exercises real `copy_to_user` with symbolic offsets/lengths across a
/// `READ|WRITE` -> `READ`-only page boundary and overflowing user address.
#[kani::proof]
#[kani::unwind(5)]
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

        let delta: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(delta <= 1);
        kani::assume(len <= 2);
        let vaddr = va1 - delta;

        let src = [0xA5u8; 2];
        let write_res = us.copy_to_user(2, vaddr, &src[..len]);
        let touches_ro_page = len > 0 && (vaddr + len as u64) > va1;
        if touches_ro_page {
            assert_eq!(write_res, Err(FrameError::Fault));
        } else {
            assert_eq!(write_res, Ok(()));
        }

        assert_eq!(
            us.copy_to_user(2, u64::MAX - 1, &src),
            Err(FrameError::InvalidRange)
        );
    });
}

/// Exercises real `copy_from_user` with symbolic offsets/lengths across a
/// two-page boundary and overflowing user address.
#[kani::proof]
#[kani::unwind(5)]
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

        let delta: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(delta <= 1);
        kani::assume(len <= 2);
        let vaddr = va1 - delta;

        let mut dst = [0u8; 2];
        assert_eq!(us.copy_from_user(2, vaddr, &mut dst[..len]), Ok(()));

        assert_eq!(
            us.copy_from_user(2, u64::MAX - 1, &mut dst),
            Err(FrameError::InvalidRange)
        );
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
