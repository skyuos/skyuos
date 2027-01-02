//! Demand-zero and copy-on-write (CoW) user page-fault handling.
//!
//! Resolves [`hv_abi::UserExitReason::PageFault`] exits against [`VmMapSet`] and
//! [`FrameAllocator`] under `#![no_std]` and `#![forbid(unsafe_code)]`.

use frame_api::{FrameError, VerifiedFrame, VmSpaceOps};
use hv_abi::{HvStatus, MmuProgress, ProtFlags, USER_VA_LIMIT};

use crate::errno::Errno;
use crate::frame_alloc::{FrameAllocator, PageFrame};
use crate::run_loop::PageFaultHandler;
use crate::task::{is_valid_user_asid, Task};
use crate::vm_mappings::{align_down_page, effective_pte_prot, PageSlot, RwxPageMode, VmMapSet};

/// x86-64 `#PF` error code bit 0: `0` = non-present page, `1` = page-level protection violation.
pub const PF_ERR_PRESENT: u64 = 1 << 0;
/// x86-64 `#PF` error code bit 1: `0` = read access, `1` = write access.
pub const PF_ERR_WRITE: u64 = 1 << 1;
/// x86-64 `#PF` error code bit 2: `0` = supervisor access, `1` = user-mode access.
pub const PF_ERR_USER: u64 = 1 << 2;
/// x86-64 `#PF` error code bit 3: reserved bit set in a page-table entry.
pub const PF_ERR_RESERVED: u64 = 1 << 3;
/// x86-64 `#PF` error code bit 4: instruction fetch (`NX` violation or non-present fetch).
pub const PF_ERR_INSTR_FETCH: u64 = 1 << 4;

/// Decoded x86-64 `#PF` architectural error code (Intel SDM Vol. 3A §4.7).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PageFaultErrorCode(u64);

impl PageFaultErrorCode {
    /// Wraps a raw architectural `#PF` error code.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw architectural `#PF` error code.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` if the fault was caused by a page-level protection violation (`P = 1`).
    pub const fn is_present(self) -> bool {
        (self.0 & PF_ERR_PRESENT) != 0
    }

    /// Returns `true` if the faulting access was a write (`W/R = 1`).
    pub const fn is_write(self) -> bool {
        (self.0 & PF_ERR_WRITE) != 0
    }

    /// Returns `true` if the faulting access occurred in user mode (`U/S = 1`).
    pub const fn is_user(self) -> bool {
        (self.0 & PF_ERR_USER) != 0
    }

    /// Returns `true` if a reserved bit was set in a page-table entry (`RSVD = 1`).
    pub const fn is_reserved_bit(self) -> bool {
        (self.0 & PF_ERR_RESERVED) != 0
    }

    /// Returns `true` if the faulting access was an instruction fetch (`I/D = 1`).
    pub const fn is_instr_fetch(self) -> bool {
        (self.0 & PF_ERR_INSTR_FETCH) != 0
    }
}

/// Resolution produced by [`resolve_page_fault`] when a fault is handled successfully.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageFaultOutcome {
    /// A [`PageSlot::DemandZero`] slot was backed by a newly zeroed frame and mapped.
    DemandZero {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Newly allocated zeroed backing frame.
        frame: PageFrame,
    },
    /// A sole-owner CoW page (`ref_count == 1`) was upgraded in place without copying.
    CowUpgraded {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Existing backing frame promoted to the VMA's full permissions.
        frame: PageFrame,
    },
    /// A shared CoW page (`ref_count > 1`) was copied into a new frame and remapped.
    CowCopied {
        /// Page-aligned faulting virtual address.
        page_va: u64,
        /// Original shared frame (refcount decremented by `1`).
        old_frame: PageFrame,
        /// Newly allocated private frame holding the copied 4 KiB contents.
        new_frame: PageFrame,
    },
}

pub(crate) fn check_single_mmu_progress(
    res: Result<MmuProgress, FrameError>,
) -> Result<(), FrameError> {
    let progress = res?;
    match progress.status_code() {
        Ok(HvStatus::Ok) if progress.done == 1 => Ok(()),
        Ok(HvStatus::Ok) => Err(FrameError::InvalidState),
        Ok(status) => Err(FrameError::from(status)),
        Err(_) => Err(FrameError::InvalidState),
    }
}

/// Returns the error code that the access at `fault_addr` would get now. Another CPU may have
/// changed the page since it got `error_code`.
///
/// Returns `None` if the page allows the access now. Then the program only has to try again.
pub fn current_error_code(vmas: &VmMapSet, fault_addr: u64, error_code: u64) -> Option<u64> {
    let ec = PageFaultErrorCode::from_raw(error_code);
    let page_va = align_down_page(fault_addr);
    let vma = vmas.find(page_va).filter(|_| !ec.is_reserved_bit());
    let Some((vma, slot)) = vma.and_then(|vma| Some((vma, vma.page_slot(page_va)?))) else {
        return Some(error_code);
    };
    let PageSlot::Present { cow, .. } = slot else {
        return Some(error_code & !PF_ERR_PRESENT);
    };
    let prot = effective_pte_prot(vma.prot, cow).bits();
    let needed = if ec.is_instr_fetch() {
        ProtFlags::EXEC
    } else if ec.is_write() {
        ProtFlags::WRITE
    } else {
        // Every mapped page can be read.
        return (vma.prot == ProtFlags::NONE).then_some(error_code);
    };
    // A page that is both writable and executable has only one of these rights at a time. If it
    // belongs to a file, `cow` says which one. Otherwise, the recorded mode can be wrong after a
    // fork. So the page always gets the right that the access needs. If it already has that,
    // nothing changes.
    let may_have_other_right = !cow
        && vma.file_backing.is_none()
        && vma.prot.contains(ProtFlags::WRITE.union(ProtFlags::EXEC));
    (may_have_other_right || prot & needed.bits() == 0).then_some(error_code | PF_ERR_PRESENT)
}

/// Resolves a demand-zero or copy-on-write page fault in user `asid`.
///
/// Faults with `PF_ERR_USER == 0` are still accepted when `fault_addr < USER_VA_LIMIT` so
/// checked kernel user-copy helpers (`copy_from_user` / `copy_to_user`) can share the same
/// resolution path.
///
/// # Error mapping
/// - [`Errno::EINVAL`]: invalid `asid`.
/// - [`Errno::EFAULT`]: reserved-bit error, `fault_addr >= USER_VA_LIMIT`, unmapped address, or
///   desynchronized PTE presence vs [`PageSlot`] state.
/// - [`Errno::EACCES`]: protection violation (`PROT_NONE`, write to non-writable non-CoW mapping,
///   exec on NX mapping, read on non-readable mapping, or unexpected fault on a present slot).
/// - [`Errno::ENOMEM`]: frame allocator or page-table quota exhausted (all partial allocations
///   and PTE updates are rolled back with zero leaks).
pub fn resolve_page_fault<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    fault_addr: u64,
    error_code: u64,
) -> Result<PageFaultOutcome, Errno> {
    resolve_page_fault_with_rip(space, alloc, vmas, asid, fault_addr, error_code, None)
}

/// Like [`resolve_page_fault`], also accepting the faulting instruction pointer `fault_rip` so
/// same-page self-modifying code (SMC) under strict hardware `W^X` (`HV08`) is detected and
/// rejected deterministically with [`Errno::EACCES`] (`SIGSEGV`) instead of spin-faulting forever.
#[allow(clippy::too_many_arguments)]
pub fn resolve_page_fault_with_rip<S: VmSpaceOps>(
    space: &mut S,
    alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    asid: u16,
    fault_addr: u64,
    error_code: u64,
    fault_rip: Option<u64>,
) -> Result<PageFaultOutcome, Errno> {
    if !is_valid_user_asid(asid) {
        return Err(Errno::EINVAL);
    }

    let ec = PageFaultErrorCode::from_raw(error_code);
    if ec.is_reserved_bit() || fault_addr >= USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }

    let page_va = align_down_page(fault_addr);
    let vma = vmas.find(page_va).ok_or(Errno::EFAULT)?;
    let vma_prot = vma.prot;
    let is_file_backed = vma.file_backing.is_some();
    let is_shared_file = vma.is_shared_file();
    let shared_anon_obj = vma.shared_anon.as_ref().map(|b| {
        (
            b.clone_handle(),
            b.obj_start_page + (page_va - vma.start) / hv_abi::PAGE_SIZE,
        )
    });
    let slot = vma.page_slot(page_va).ok_or(Errno::EFAULT)?;

    // Validate logical VMA permissions before touching frames or PTEs.
    if vma_prot == ProtFlags::NONE {
        return Err(Errno::EACCES);
    }
    if ec.is_instr_fetch() && !vma_prot.contains(ProtFlags::EXEC) {
        return Err(Errno::EACCES);
    }
    if ec.is_write() && !vma_prot.contains(ProtFlags::WRITE) {
        return Err(Errno::EACCES);
    }
    if !ec.is_write() && !ec.is_instr_fetch() && !vma_prot.contains(ProtFlags::READ) {
        return Err(Errno::EACCES);
    }

    match slot {
        PageSlot::DemandZero => {
            if is_file_backed {
                // File-backed demand faults must go through `file_mmap::resolve_file_page_fault`.
                return Err(Errno::EFAULT);
            }
            // A hardware-present fault on a DemandZero slot indicates desynchronized PTE state.
            if ec.is_present() {
                return Err(Errno::EFAULT);
            }
            // For the page tables and the lists of pages.
            vmas.heap().check_for_paging(0, 0)?;
            let is_rwx = vma_prot.contains(ProtFlags::WRITE) && vma_prot.contains(ProtFlags::EXEC);
            let initial_rwx_mode = if ec.is_instr_fetch() {
                RwxPageMode::Exec
            } else {
                RwxPageMode::Write
            };
            let pte_prot = if ec.is_instr_fetch() && is_rwx {
                ProtFlags::from_bits(vma_prot.bits() & !ProtFlags::WRITE.bits())
                    .unwrap_or(ProtFlags::EXEC)
            } else {
                effective_pte_prot(vma_prot, false)
            };
            if let Some((backing, obj_page)) = shared_anon_obj {
                if let Some(existing) = backing.get_frame(obj_page) {
                    let rc = alloc.ref_count(existing.gpa()).map_err(Errno::from)?;
                    if rc == 0 || rc.checked_add(1).is_none() {
                        return Err(Errno::EAGAIN);
                    }
                    vmas.ensure_dense_slot(page_va)?;
                    check_single_mmu_progress(space.map_untyped(
                        asid,
                        page_va,
                        existing.gpa(),
                        pte_prot,
                    ))
                    .map_err(Errno::from)?;
                    alloc.inc_ref(existing.gpa()).map_err(Errno::from)?;
                    vmas.set_page_slot_unchecked(
                        page_va,
                        PageSlot::Present {
                            frame: existing,
                            cow: false,
                        },
                    )?;
                    if is_rwx {
                        vmas.set_rwx_state(page_va, initial_rwx_mode, fault_rip);
                    }
                    return Ok(PageFaultOutcome::DemandZero {
                        page_va,
                        frame: existing,
                    });
                }
                vmas.ensure_dense_slot(page_va)?;
                let new_frame = alloc.alloc_zeroed(space).map_err(Errno::from)?;
                if let Err(err) = check_single_mmu_progress(space.map_untyped(
                    asid,
                    page_va,
                    new_frame.gpa(),
                    pte_prot,
                )) {
                    let _ = alloc.dec_ref(new_frame.gpa());
                    return Err(Errno::from(err));
                }
                if let Err(err) = alloc.inc_ref(new_frame.gpa()) {
                    let _ = space.unmap(asid, page_va, hv_abi::PAGE_SIZE);
                    let _ = alloc.dec_ref(new_frame.gpa());
                    return Err(Errno::from(err));
                }
                backing.insert_frame(obj_page, new_frame);
                vmas.set_page_slot_unchecked(
                    page_va,
                    PageSlot::Present {
                        frame: new_frame,
                        cow: false,
                    },
                )?;
                if is_rwx {
                    vmas.set_rwx_state(page_va, initial_rwx_mode, fault_rip);
                }
                return Ok(PageFaultOutcome::DemandZero {
                    page_va,
                    frame: new_frame,
                });
            }
            vmas.ensure_dense_slot(page_va)?;
            let new_frame = alloc.alloc_zeroed(space).map_err(Errno::from)?;
            if let Err(err) = check_single_mmu_progress(space.map_untyped(
                asid,
                page_va,
                new_frame.gpa(),
                pte_prot,
            )) {
                let _ = alloc.dec_ref(new_frame.gpa());
                return Err(Errno::from(err));
            }
            vmas.set_page_slot_unchecked(
                page_va,
                PageSlot::Present {
                    frame: new_frame,
                    cow: false,
                },
            )?;
            if is_rwx {
                vmas.set_rwx_state(page_va, initial_rwx_mode, fault_rip);
            }
            Ok(PageFaultOutcome::DemandZero {
                page_va,
                frame: new_frame,
            })
        }
        PageSlot::Present {
            frame: old_frame,
            cow: true,
        } => {
            if !ec.is_present() {
                return Err(Errno::EFAULT);
            }
            if !ec.is_write() {
                return Err(Errno::EACCES);
            }

            let rc = alloc.ref_count(old_frame.gpa()).map_err(Errno::from)?;
            if rc == 0 {
                return Err(Errno::EAGAIN);
            }

            let full_prot = effective_pte_prot(vma_prot, false);
            if rc == 1 || is_shared_file {
                // Sole-owner fast-path: upgrade PTE in place with zero copy or frame allocation.
                check_single_mmu_progress(space.protect(asid, page_va, old_frame.gpa(), full_prot))
                    .map_err(Errno::from)?;
                vmas.set_page_slot_unchecked(
                    page_va,
                    PageSlot::Present {
                        frame: old_frame,
                        cow: false,
                    },
                )?;
                if is_shared_file {
                    vmas.note_changed_file_page(page_va);
                }
                return Ok(PageFaultOutcome::CowUpgraded {
                    page_va,
                    frame: old_frame,
                });
            }

            // Multi-owner CoW: allocate a new frame, copy 4 KiB, remap in place, then release the
            // old reference (guaranteed > 1 so it stays alive for the other owner(s)).
            let new_frame = alloc.alloc().map_err(Errno::from)?;
            if let Err(err) = space.copy_untyped_page(old_frame.gpa(), new_frame.gpa()) {
                let _ = alloc.dec_ref_and_scrub(new_frame.gpa(), space);
                return Err(Errno::from(err));
            }
            if let Err(err) = check_single_mmu_progress(space.map_untyped(
                asid,
                page_va,
                new_frame.gpa(),
                full_prot,
            )) {
                // Wipe copied private user bytes before releasing the unused frame (fail-closed).
                let _ = alloc.dec_ref_and_scrub(new_frame.gpa(), space);
                return Err(Errno::from(err));
            }
            vmas.set_page_slot_unchecked(
                page_va,
                PageSlot::Present {
                    frame: new_frame,
                    cow: false,
                },
            )?;
            let _ = alloc.dec_ref(old_frame.gpa()).map_err(Errno::from)?;
            Ok(PageFaultOutcome::CowCopied {
                page_va,
                old_frame,
                new_frame,
            })
        }
        PageSlot::Present { frame, cow: false } => {
            if ec.is_present()
                && vma_prot.contains(ProtFlags::WRITE)
                && vma_prot.contains(ProtFlags::EXEC)
            {
                let (target_prot, target_mode) = if ec.is_instr_fetch() {
                    (
                        ProtFlags::from_bits(vma_prot.bits() & !ProtFlags::WRITE.bits())
                            .unwrap_or(ProtFlags::EXEC),
                        RwxPageMode::Exec,
                    )
                } else if ec.is_write() {
                    // Under strict hardware W^X (HV08), a store instruction residing on the
                    // same 4 KiB page it writes to would spin-fault forever between RW and RX.
                    // Reject deterministically with EACCES so the kernel delivers SIGSEGV.
                    if fault_rip.is_some_and(|rip| align_down_page(rip) == page_va) {
                        return Err(Errno::EACCES);
                    }
                    (
                        ProtFlags::from_bits(vma_prot.bits() & !ProtFlags::EXEC.bits())
                            .unwrap_or(ProtFlags::WRITE),
                        RwxPageMode::Write,
                    )
                } else {
                    return Err(Errno::EACCES);
                };
                vmas.heap().check_for_paging(0, 0)?;
                check_single_mmu_progress(space.protect(asid, page_va, frame.gpa(), target_prot))
                    .map_err(Errno::from)?;
                vmas.set_rwx_state(page_va, target_mode, fault_rip);
                return Ok(PageFaultOutcome::CowUpgraded { page_va, frame });
            }
            if ec.is_present() {
                Err(Errno::EACCES)
            } else {
                Err(Errno::EFAULT)
            }
        }
    }
}

/// [`PageFaultHandler`] adapter binding one active user `asid` and [`VmMapSet`] to
/// [`KernelLoop`](crate::run_loop::KernelLoop).
///
/// Multi-process callers (`LX09`) should implement [`PageFaultHandler`] over their ASID map and
/// delegate to [`resolve_page_fault`] directly.
#[derive(Debug)]
pub struct SingleSpaceFaultHandler<'a> {
    asid: u16,
    /// Shared frame allocator backing demand-zero and CoW allocations.
    pub alloc: &'a mut FrameAllocator,
    /// Active VMA set for `asid`.
    pub vmas: &'a mut VmMapSet,
    last_outcome: Option<PageFaultOutcome>,
}

impl<'a> SingleSpaceFaultHandler<'a> {
    /// Creates a new fault handler bound to `asid`.
    pub fn new(asid: u16, alloc: &'a mut FrameAllocator, vmas: &'a mut VmMapSet) -> Self {
        Self {
            asid,
            alloc,
            vmas,
            last_outcome: None,
        }
    }

    /// Returns the resolution produced by the most recent successful fault, if any.
    pub const fn last_outcome(&self) -> Option<PageFaultOutcome> {
        self.last_outcome
    }
}

impl<F: VerifiedFrame> PageFaultHandler<F> for SingleSpaceFaultHandler<'_> {
    fn handle_page_fault(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<(), Errno> {
        if task.asid() != self.asid {
            return Err(Errno::EINVAL);
        }
        let outcome = resolve_page_fault(
            frame.user_space_mut(),
            self.alloc,
            self.vmas,
            self.asid,
            fault_addr,
            error_code,
        )?;
        self.last_outcome = Some(outcome);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::boxed::Box;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::vec;
    use std::vec::Vec;

    use frame_mock::{MockConfig, MockFrame, MockUserSpace};
    use hv_abi::{MmuOp, UserExitInfo, UserExitReason, UserRegs, MAX_USER_ASIDS, PAGE_SIZE};
    use snapfs_core::{ObjHandle, ObjectId};

    use super::*;
    use crate::file_mmap::{FileCacheKey, FileStamp};
    use crate::run_loop::{KernelLoop, NoopEventHandler, StepOutcome};
    use crate::syscall::DefaultSyscallHandler;
    use crate::task::TaskId;
    use crate::vm_mappings::{MmapFlags, USER_MMAP_MIN};

    const ASID_P: u16 = 1;
    const ASID_C: u16 = 2;
    const RW: ProtFlags = ProtFlags::READ.union(ProtFlags::WRITE);
    const RX: ProtFlags = ProtFlags::READ.union(ProtFlags::EXEC);
    const ANON_PRIV: MmapFlags = MmapFlags::PRIVATE.union(MmapFlags::ANONYMOUS);
    const ANON_FIXED: MmapFlags = ANON_PRIV.union(MmapFlags::FIXED);

    const ERR_READ_NP: u64 = PF_ERR_USER;
    const ERR_WRITE_NP: u64 = PF_ERR_WRITE | PF_ERR_USER;
    const ERR_EXEC_NP: u64 = PF_ERR_INSTR_FETCH | PF_ERR_USER;
    const ERR_READ_P: u64 = PF_ERR_PRESENT | PF_ERR_USER;
    const ERR_WRITE_P: u64 = PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER;
    const ERR_EXEC_P: u64 = PF_ERR_PRESENT | PF_ERR_INSTR_FETCH | PF_ERR_USER;

    fn setup() -> (MockFrame, FrameAllocator, VmMapSet) {
        let frame = MockFrame::default();
        let alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let vmas = VmMapSet::new();
        (frame, alloc, vmas)
    }

    struct FaultInjectVm {
        inner: MockUserSpace,
        fail_copy: Option<FrameError>,
        fail_map: Option<FrameError>,
        fail_map_progress: Option<HvStatus>,
    }

    impl FaultInjectVm {
        fn new(ram_bytes: u64, pt_quota: u32) -> Self {
            let frame = MockFrame::new(MockConfig {
                user_untyped_len: ram_bytes,
                pt_quota_frames: pt_quota,
                ..MockConfig::default()
            });
            let (base, len) = frame.user_space().untyped_ram_range();
            Self {
                inner: MockUserSpace::new(base, len as usize, pt_quota),
                fail_copy: None,
                fail_map: None,
                fail_map_progress: None,
            }
        }
    }

    impl VmSpaceOps for FaultInjectVm {
        fn untyped_ram_range(&self) -> (u64, u64) {
            self.inner.untyped_ram_range()
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            if let Some(err) = self.fail_map.take() {
                return Err(err);
            }
            if let Some(status) = self.fail_map_progress.take() {
                return Ok(MmuProgress {
                    done: 0,
                    status: status.as_u32(),
                    resume_vaddr: 0,
                });
            }
            self.inner.map_untyped(asid, vaddr, gpa, prot)
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            self.inner.map_batch(asid, ops)
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            self.inner.unmap(asid, vaddr, len)
        }

        fn protect(
            &mut self,
            asid: u16,
            vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            self.inner.protect(asid, vaddr, gpa, prot)
        }

        fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            self.inner.run_user(asid, regs)
        }

        fn copy_from_user(
            &self,
            asid: u16,
            user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_from_user(asid, user_vaddr, dst)
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            user_vaddr: u64,
            src: &[u8],
        ) -> Result<(), FrameError> {
            self.inner.copy_to_user(asid, user_vaddr, src)
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            self.inner.read_untyped(gpa, dst)
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            self.inner.write_untyped(gpa, src)
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            self.inner.zero_untyped_page(gpa)
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            if let Some(err) = self.fail_copy.take() {
                return Err(err);
            }
            self.inner.copy_untyped_page(src_gpa, dst_gpa)
        }
    }

    #[test]
    fn demand_zero_read_write_exec_and_teardown() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = 0x2000_0000u64;

        // Dirty the first untyped page so we prove demand-zero scrubs stale bytes.
        let (ram_base, _) = vm.untyped_ram_range();
        vm.write_untyped(ram_base, &[0xAB; PAGE_SIZE as usize])
            .unwrap();

        let rw_va = vmas
            .mmap_demand_zero(vm, &mut alloc, ASID_P, base, 2 * PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        let ro_va = vmas
            .mmap_demand_zero(
                vm,
                &mut alloc,
                ASID_P,
                base + 2 * PAGE_SIZE,
                PAGE_SIZE,
                ProtFlags::READ,
                ANON_FIXED,
            )
            .unwrap();
        let rx_va = vmas
            .mmap_demand_zero(
                vm,
                &mut alloc,
                ASID_P,
                base + 3 * PAGE_SIZE,
                PAGE_SIZE,
                RX,
                ANON_FIXED,
            )
            .unwrap();

        // Zero frames and zero PT frames allocated before any fault!
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
        assert_eq!(vmas.total_pages(), 4);
        assert_eq!(vmas.allocated_pages(), 0);

        // 1. Demand-zero read at unaligned offset inside page 0.
        let outcome = resolve_page_fault(
            vm,
            &mut alloc,
            &mut vmas,
            ASID_P,
            rw_va + 0x123,
            ERR_READ_NP,
        )
        .unwrap();
        let f0 = match outcome {
            PageFaultOutcome::DemandZero { page_va, frame } => {
                assert_eq!(page_va, rw_va);
                frame
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.ref_count(f0.gpa()), Ok(1));
        let mut buf = [0xFFu8; PAGE_SIZE as usize];
        vm.copy_from_user(ASID_P, rw_va, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        // Page 0 was mapped RW, so writes succeed immediately without a second fault.
        vm.copy_to_user(ASID_P, rw_va, b"zero-ok").unwrap();

        // 2. Demand-zero write on page 1.
        let p1_va = rw_va + PAGE_SIZE;
        let outcome =
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, p1_va + 8, ERR_WRITE_NP).unwrap();
        assert!(
            matches!(outcome, PageFaultOutcome::DemandZero { page_va, .. } if page_va == p1_va)
        );
        vm.copy_to_user(ASID_P, p1_va, b"write-first").unwrap();
        assert_eq!(alloc.used_pages(), 2);

        // 3. Demand-zero read on RO page succeeds, subsequent write fails with EACCES.
        resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, ro_va, ERR_READ_NP).unwrap();
        assert_eq!(vm.copy_to_user(ASID_P, ro_va, b"x"), Err(FrameError::Fault));
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, ro_va, ERR_WRITE_P),
            Err(Errno::EACCES)
        );

        // 4. Demand-zero exec on RX page succeeds; write fails with EACCES.
        resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, rx_va, ERR_EXEC_NP).unwrap();
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, rx_va, ERR_WRITE_P),
            Err(Errno::EACCES)
        );
        assert_eq!(alloc.used_pages(), 4);
        assert_eq!(vmas.allocated_pages(), 4);

        // Teardown frees every physical frame and every PT frame.
        vmas.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert!(vmas.is_empty());
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn cow_sole_owner_fast_path_upgrades_without_copy_or_alloc() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let va = 0x3000_0000u64;

        vmas.mmap(vm, &mut alloc, ASID_P, va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        vm.copy_to_user(ASID_P, va, b"sole-owner").unwrap();
        let orig_frame = vmas.find(va).unwrap().page_frame(va).unwrap();

        vmas.mark_cow_range(vm, ASID_P, va, PAGE_SIZE).unwrap();
        assert!(vmas.page_slot(va).unwrap().2.is_cow());
        assert_eq!(vm.copy_to_user(ASID_P, va, b"trap"), Err(FrameError::Fault));

        // Exhaust allocator completely to prove sole-owner fast-path allocates zero frames!
        let mut drained = Vec::new();
        while let Ok(f) = alloc.alloc() {
            drained.push(f);
        }
        assert_eq!(alloc.free_pages(), 0);

        let outcome =
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, va, ERR_WRITE_P).unwrap();
        assert_eq!(
            outcome,
            PageFaultOutcome::CowUpgraded {
                page_va: va,
                frame: orig_frame,
            }
        );
        assert!(!vmas.page_slot(va).unwrap().2.is_cow());
        assert_eq!(alloc.ref_count(orig_frame.gpa()), Ok(1));

        // Page is writable again and original contents are preserved.
        let mut buf = [0u8; 10];
        vm.copy_from_user(ASID_P, va, &mut buf).unwrap();
        assert_eq!(&buf, b"sole-owner");
        vm.copy_to_user(ASID_P, va, b"upgraded!!").unwrap();

        for f in drained {
            assert_eq!(alloc.dec_ref(f.gpa()), Ok(true));
        }
        vmas.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn cow_shared_copy_preserves_original_and_frees_all_on_teardown() {
        let (mut frame, mut alloc, mut parent) = setup();
        let vm = frame.user_space_mut();
        let va = 0x3200_0000u64;

        parent
            .mmap(vm, &mut alloc, ASID_P, va, 2 * PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        vm.copy_to_user(ASID_P, va, b"shared-payload").unwrap();
        let dz_va = va + 2 * PAGE_SIZE;
        parent
            .mmap_demand_zero(vm, &mut alloc, ASID_P, dz_va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        let shared_frame = parent.find(va).unwrap().page_frame(va).unwrap();
        assert_eq!(alloc.used_pages(), 2);

        let mut child = VmMapSet::new();
        parent
            .share_cow_into(vm, &mut alloc, ASID_P, ASID_C, &mut child)
            .unwrap();

        // Present frames bumped to refcount 2; DemandZero stayed unallocated.
        assert_eq!(alloc.used_pages(), 2);
        assert_eq!(alloc.ref_count(shared_frame.gpa()), Ok(2));
        assert!(parent.page_slot(va).unwrap().2.is_cow());
        assert!(child.page_slot(va).unwrap().2.is_cow());
        assert!(child.page_slot(dz_va).unwrap().2.is_demand_zero());
        assert_eq!(vm.copy_to_user(ASID_P, va, b"x"), Err(FrameError::Fault));
        assert_eq!(vm.copy_to_user(ASID_C, va, b"x"), Err(FrameError::Fault));

        // Parent writes page 0 -> CoW copy allocates a new frame, old frame refcount drops to 1.
        let outcome_p =
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P).unwrap();
        let parent_new = match outcome_p {
            PageFaultOutcome::CowCopied {
                page_va,
                old_frame,
                new_frame,
            } => {
                assert_eq!(page_va, va);
                assert_eq!(old_frame, shared_frame);
                assert_ne!(new_frame, shared_frame);
                new_frame
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(alloc.ref_count(shared_frame.gpa()), Ok(1));
        assert_eq!(alloc.ref_count(parent_new.gpa()), Ok(1));
        assert_eq!(alloc.used_pages(), 3);

        // Parent sees copied bytes and overwrites them; child still sees ORIGINAL contents!
        let mut buf = [0u8; 14];
        vm.copy_from_user(ASID_P, va, &mut buf).unwrap();
        assert_eq!(&buf, b"shared-payload");
        vm.copy_to_user(ASID_P, va, b"parent-private").unwrap();
        vm.copy_from_user(ASID_C, va, &mut buf).unwrap();
        assert_eq!(&buf, b"shared-payload");

        // Child now writes page 0 -> sole-owner fast-path upgrades original frame in place!
        let outcome_c =
            resolve_page_fault(vm, &mut alloc, &mut child, ASID_C, va, ERR_WRITE_P).unwrap();
        assert_eq!(
            outcome_c,
            PageFaultOutcome::CowUpgraded {
                page_va: va,
                frame: shared_frame,
            }
        );
        vm.copy_to_user(ASID_C, va, b"child-modified").unwrap();
        vm.copy_from_user(ASID_P, va, &mut buf).unwrap();
        assert_eq!(&buf, b"parent-private");
        assert_eq!(alloc.used_pages(), 3);

        // Demand-zero fault on child does not allocate parent's slot.
        resolve_page_fault(vm, &mut alloc, &mut child, ASID_C, dz_va, ERR_WRITE_NP).unwrap();
        assert!(parent.page_slot(dz_va).unwrap().2.is_demand_zero());
        assert!(child.page_slot(dz_va).unwrap().2.is_present());
        assert_eq!(alloc.used_pages(), 4);

        // Tear down child first, then parent; zero frames and zero PT frames remain.
        child.teardown(vm, &mut alloc, ASID_C).unwrap();
        assert_eq!(alloc.used_pages(), 2);
        assert_eq!(alloc.ref_count(parent_new.gpa()), Ok(1));
        assert_eq!(alloc.ref_count(shared_frame.gpa()), Ok(0));

        parent.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn cow_preserves_protection_across_mprotect_and_ro_or_wo_share() {
        let (mut frame, mut alloc, mut parent) = setup();
        let vm = frame.user_space_mut();
        let rw_va = 0x3400_0000u64;
        let ro_va = rw_va + PAGE_SIZE;
        let wo_va = rw_va + 2 * PAGE_SIZE;

        parent
            .mmap(vm, &mut alloc, ASID_P, rw_va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        parent
            .mmap(
                vm,
                &mut alloc,
                ASID_P,
                ro_va,
                PAGE_SIZE,
                ProtFlags::READ,
                ANON_FIXED,
            )
            .unwrap();
        parent
            .mmap(
                vm,
                &mut alloc,
                ASID_P,
                wo_va,
                PAGE_SIZE,
                ProtFlags::WRITE,
                ANON_FIXED,
            )
            .unwrap();
        vm.copy_to_user(ASID_P, rw_va, b"rwdata").unwrap();
        vm.write_untyped(
            parent.find(ro_va).unwrap().page_frame(ro_va).unwrap().gpa(),
            b"rodata",
        )
        .unwrap();
        vm.copy_to_user(ASID_P, wo_va, b"wodata").unwrap();

        let mut child = VmMapSet::new();
        parent
            .share_cow_into(vm, &mut alloc, ASID_P, ASID_C, &mut child)
            .unwrap();

        // RW -> READ -> write must fail with EACCES (no CoW copy).
        parent
            .mprotect(vm, ASID_P, rw_va, PAGE_SIZE, ProtFlags::READ)
            .unwrap();
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, rw_va, ERR_WRITE_P),
            Err(Errno::EACCES)
        );
        // READ -> RW while still shared must keep PTE write-protected so next write CoW-copies.
        parent.mprotect(vm, ASID_P, rw_va, PAGE_SIZE, RW).unwrap();
        assert_eq!(
            vm.copy_to_user(ASID_P, rw_va, b"no"),
            Err(FrameError::Fault)
        );
        let res =
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, rw_va, ERR_WRITE_P).unwrap();
        assert!(matches!(res, PageFaultOutcome::CowCopied { .. }));

        // PROT_NONE -> RW on child keeps CoW intact and triggers copy on write.
        child
            .mprotect(vm, ASID_C, rw_va, PAGE_SIZE, ProtFlags::NONE)
            .unwrap();
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut child, ASID_C, rw_va, ERR_READ_NP),
            Err(Errno::EACCES)
        );
        child.mprotect(vm, ASID_C, rw_va, PAGE_SIZE, RW).unwrap();
        assert_eq!(
            vm.copy_to_user(ASID_C, rw_va, b"no"),
            Err(FrameError::Fault)
        );

        // Shared RO page promoted via mprotect(RW) must stay CoW and preserve child's bytes.
        parent.mprotect(vm, ASID_P, ro_va, PAGE_SIZE, RW).unwrap();
        assert_eq!(
            vm.copy_to_user(ASID_P, ro_va, b"no"),
            Err(FrameError::Fault)
        );
        let ro_res =
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, ro_va, ERR_WRITE_P).unwrap();
        assert!(matches!(ro_res, PageFaultOutcome::CowCopied { .. }));
        vm.copy_to_user(ASID_P, ro_va, b"modded").unwrap();
        let mut buf = [0u8; 6];
        vm.copy_from_user(ASID_C, ro_va, &mut buf).unwrap();
        assert_eq!(&buf, b"rodata");

        // Shared WRITE-only page stays trapped on write and rejects reads with EACCES.
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, wo_va, ERR_READ_P),
            Err(Errno::EACCES)
        );
        let wo_res =
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, wo_va, ERR_WRITE_P).unwrap();
        assert!(matches!(wo_res, PageFaultOutcome::CowCopied { .. }));

        child.teardown(vm, &mut alloc, ASID_C).unwrap();
        parent.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn protection_violations_out_of_range_and_invalid_states() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let base = 0x3600_0000u64;

        vmas.mmap(
            vm,
            &mut alloc,
            ASID_P,
            base,
            PAGE_SIZE,
            ProtFlags::READ,
            ANON_FIXED,
        )
        .unwrap();
        vmas.mmap(
            vm,
            &mut alloc,
            ASID_P,
            base + PAGE_SIZE,
            PAGE_SIZE,
            ProtFlags::NONE,
            ANON_FIXED,
        )
        .unwrap();
        vmas.mmap_demand_zero(
            vm,
            &mut alloc,
            ASID_P,
            base + 2 * PAGE_SIZE,
            PAGE_SIZE,
            RW,
            ANON_FIXED,
        )
        .unwrap();

        // Invalid ASID.
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, 0, base, ERR_READ_P),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                MAX_USER_ASIDS + 1,
                base,
                ERR_READ_P
            ),
            Err(Errno::EINVAL)
        );
        // Reserved bit and out-of-range / unmapped addresses.
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                base,
                ERR_READ_P | PF_ERR_RESERVED
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                USER_VA_LIMIT,
                ERR_READ_NP
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                0xFFFF_8000_0000_0000,
                ERR_READ_NP
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                USER_MMAP_MIN,
                ERR_READ_NP
            ),
            Err(Errno::EFAULT)
        );

        // Protection violations.
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, base, ERR_WRITE_P),
            Err(Errno::EACCES)
        );
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, base, ERR_EXEC_P),
            Err(Errno::EACCES)
        );
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                base + PAGE_SIZE,
                ERR_READ_NP
            ),
            Err(Errno::EACCES)
        );
        // Desynchronized PTE presence flags fail closed with EFAULT.
        assert_eq!(
            resolve_page_fault(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                base + 2 * PAGE_SIZE,
                ERR_READ_P
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, base, ERR_READ_NP),
            Err(Errno::EFAULT)
        );

        vmas.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn frame_and_pt_quota_exhaustion_roll_back_cleanly() {
        // 1. Frame exhaustion on demand-zero and multi-owner CoW leaves state untouched.
        let mut frame = MockFrame::new(MockConfig {
            user_untyped_len: PAGE_SIZE,
            ..MockConfig::default()
        });
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let vm = frame.user_space_mut();
        let va = 0x3800_0000u64;
        let dz_va = va + PAGE_SIZE;

        let mut parent = VmMapSet::new();
        parent
            .mmap_demand_zero(vm, &mut alloc, ASID_P, dz_va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        // Occupy the sole physical frame via eager mmap.
        parent
            .mmap(vm, &mut alloc, ASID_P, va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        assert_eq!(alloc.free_pages(), 0);

        // Demand-zero OOM.
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, dz_va, ERR_WRITE_NP),
            Err(Errno::ENOMEM)
        );
        assert!(parent.page_slot(dz_va).unwrap().2.is_demand_zero());

        // Share CoW with child (zero extra data frames needed), then CoW write fails with ENOMEM.
        let mut child = VmMapSet::new();
        parent
            .share_cow_into(vm, &mut alloc, ASID_P, ASID_C, &mut child)
            .unwrap();
        let shared = parent.find(va).unwrap().page_frame(va).unwrap();
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P),
            Err(Errno::ENOMEM)
        );
        assert_eq!(alloc.ref_count(shared.gpa()), Ok(2));
        assert!(parent.page_slot(va).unwrap().2.is_cow());
        assert_eq!(vm.copy_to_user(ASID_P, va, b"x"), Err(FrameError::Fault));

        child.teardown(vm, &mut alloc, ASID_C).unwrap();
        parent.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);

        // 2. PT quota exhaustion on demand-zero rolls back allocated frame.
        let mut qframe = MockFrame::with_pt_quota(3); // 4-level walk needs 4 frames!
        let mut qalloc = FrameAllocator::from_vm_space(qframe.user_space()).unwrap();
        let qvm = qframe.user_space_mut();
        let mut qvmas = VmMapSet::new();
        qvmas
            .mmap_demand_zero(qvm, &mut qalloc, ASID_P, va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        assert_eq!(
            resolve_page_fault(qvm, &mut qalloc, &mut qvmas, ASID_P, va, ERR_WRITE_NP),
            Err(Errno::ENOMEM)
        );
        assert_eq!(qalloc.used_pages(), 0);
        assert_eq!(qvm.pt_frames_used(), 0);
        assert!(qvmas.page_slot(va).unwrap().2.is_demand_zero());

        // 3. PT quota exhaustion during share_cow_into rolls back parent protections and child PTEs.
        let mut sframe = MockFrame::with_pt_quota(6); // parent takes 4, child needs 4 (fails!)
        let mut salloc = FrameAllocator::from_vm_space(sframe.user_space()).unwrap();
        let svm = sframe.user_space_mut();
        let mut sparent = VmMapSet::new();
        sparent
            .mmap(svm, &mut salloc, ASID_P, va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        let s_orig = sparent.find(va).unwrap().page_frame(va).unwrap();
        let mut schild = VmMapSet::new();
        assert_eq!(
            sparent.share_cow_into(svm, &mut salloc, ASID_P, ASID_C, &mut schild),
            Err(Errno::ENOMEM)
        );
        assert!(schild.is_empty());
        assert_eq!(salloc.ref_count(s_orig.gpa()), Ok(1));
        assert!(!sparent.page_slot(va).unwrap().2.is_cow());
        assert_eq!(svm.pt_frames_used(), 4);
        // Parent remains writable after rollback.
        svm.copy_to_user(ASID_P, va, b"still-rw").unwrap();

        sparent.teardown(svm, &mut salloc, ASID_P).unwrap();
        assert_eq!(salloc.used_pages(), 0);
        assert_eq!(svm.pt_frames_used(), 0);
    }

    #[test]
    fn cow_copy_and_map_errors_roll_back_and_scrub() {
        let mut vm = FaultInjectVm::new(4 * PAGE_SIZE, 16);
        let mut alloc = FrameAllocator::from_vm_space(&vm).unwrap();
        let va = 0x3A00_0000u64;

        let mut parent = VmMapSet::new();
        parent
            .mmap(&mut vm, &mut alloc, ASID_P, va, PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        vm.copy_to_user(ASID_P, va, b"secret-bytes").unwrap();
        let shared = parent.find(va).unwrap().page_frame(va).unwrap();

        let mut child = VmMapSet::new();
        parent
            .share_cow_into(&mut vm, &mut alloc, ASID_P, ASID_C, &mut child)
            .unwrap();

        // copy_untyped_page failure releases new_frame and preserves CoW state.
        vm.fail_copy = Some(FrameError::Fault);
        assert_eq!(
            resolve_page_fault(&mut vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P),
            Err(Errno::EFAULT)
        );
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.ref_count(shared.gpa()), Ok(2));
        assert!(parent.page_slot(va).unwrap().2.is_cow());

        // The same if the only page left is one of a file, which still has its data.
        let mut others = Vec::new();
        while alloc.free_pages() > 0 {
            others.push(alloc.alloc().unwrap());
        }
        let file_page = others.pop().unwrap();
        vm.write_untyped(file_page.gpa(), &[0xEE; PAGE_SIZE as usize])
            .unwrap();
        let key = FileCacheKey {
            handle: ObjHandle::new(ObjectId::new(7), 1),
            page_index: 0,
        };
        assert!(alloc
            .file_pages
            .insert(key, file_page, FileStamp::default()));
        vm.fail_copy = Some(FrameError::Fault);
        assert_eq!(
            resolve_page_fault(&mut vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P),
            Err(Errno::EFAULT)
        );
        assert_eq!(alloc.ref_count(file_page.gpa()), Ok(0));
        let mut check = vec![0xFFu8; PAGE_SIZE as usize];
        vm.read_untyped(file_page.gpa(), &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0));
        for page in others.into_iter().rev() {
            alloc.dec_ref(page.gpa()).unwrap();
        }

        // map_untyped returning HvStatus::Enomem after copy scrubs copied bytes and frees frame.
        vm.fail_map_progress = Some(HvStatus::Enomem);
        assert_eq!(
            resolve_page_fault(&mut vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P),
            Err(Errno::ENOMEM)
        );
        assert_eq!(alloc.used_pages(), 1);
        assert_eq!(alloc.ref_count(shared.gpa()), Ok(2));
        // Confirm the next frame after `shared` (the rolled-back copy target) was zero-scrubbed.
        let mut check = vec![0xFFu8; PAGE_SIZE as usize];
        vm.read_untyped(shared.gpa() + PAGE_SIZE, &mut check)
            .unwrap();
        assert!(check.iter().all(|&b| b == 0));

        // map_untyped returning Err(FrameError::InvalidState) also rolls back cleanly.
        vm.fail_map = Some(FrameError::InvalidState);
        assert_eq!(
            resolve_page_fault(&mut vm, &mut alloc, &mut parent, ASID_P, va, ERR_WRITE_P),
            Err(Errno::EAGAIN)
        );
        assert_eq!(alloc.used_pages(), 1);

        child.teardown(&mut vm, &mut alloc, ASID_C).unwrap();
        parent.teardown(&mut vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.inner.pt_frames_used(), 0);
    }

    #[test]
    fn kernel_loop_integrates_single_space_fault_handler_and_multi_batch_cow_share() {
        let mut frame = MockFrame::default();
        let mut alloc = FrameAllocator::from_vm_space(frame.user_space()).unwrap();
        let mut parent = VmMapSet::new();
        let dz_va = 0x4000_0000u64;
        let cow_va = 0x4100_0000u64;

        // Multi-batch CoW sharing (> 64 pages).
        parent
            .mmap(
                frame.user_space_mut(),
                &mut alloc,
                ASID_P,
                cow_va,
                80 * PAGE_SIZE,
                RW,
                ANON_FIXED,
            )
            .unwrap();
        let mut child = VmMapSet::new();
        parent
            .share_cow_into(
                frame.user_space_mut(),
                &mut alloc,
                ASID_P,
                ASID_C,
                &mut child,
            )
            .unwrap();
        assert_eq!(alloc.used_pages(), 80);
        // Validation rejects same ASID and non-empty dst.
        let mut empty = VmMapSet::new();
        assert_eq!(
            parent.share_cow_into(
                frame.user_space_mut(),
                &mut alloc,
                ASID_P,
                ASID_P,
                &mut empty
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parent.share_cow_into(
                frame.user_space_mut(),
                &mut alloc,
                ASID_P,
                ASID_C,
                &mut child
            ),
            Err(Errno::EINVAL)
        );

        parent
            .mmap_demand_zero(
                frame.user_space_mut(),
                &mut alloc,
                ASID_P,
                dz_va,
                PAGE_SIZE,
                RW,
                ANON_FIXED,
            )
            .unwrap();

        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        frame.user_space_mut().set_run_user_callback(Some(Box::new(
            move |_asid, _regs| match step_cb.fetch_add(1, Ordering::Relaxed) {
                0 => UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    vector: 14,
                    fault_addr: dz_va,
                    error_code: ERR_WRITE_NP,
                },
                1 => UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    vector: 14,
                    fault_addr: cow_va + 70 * PAGE_SIZE,
                    error_code: ERR_WRITE_P,
                },
                _ => UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    vector: 14,
                    fault_addr: 0xDEAD_0000,
                    error_code: ERR_READ_NP,
                },
            },
        )));

        let tid = TaskId::new(1).unwrap();
        let mut task = Task::new(tid, tid, ASID_P, UserRegs::default()).unwrap();
        let handler = SingleSpaceFaultHandler::new(ASID_P, &mut alloc, &mut parent);
        let mut kloop = KernelLoop::new(DefaultSyscallHandler, handler, NoopEventHandler);

        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultHandled {
                fault_addr: dz_va,
                error_code: ERR_WRITE_NP,
            }
        );
        assert!(matches!(
            kloop.page_faults.last_outcome(),
            Some(PageFaultOutcome::DemandZero { page_va, .. }) if page_va == dz_va
        ));
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultHandled {
                fault_addr: cow_va + 70 * PAGE_SIZE,
                error_code: ERR_WRITE_P,
            }
        );
        assert!(matches!(
            kloop.page_faults.last_outcome(),
            Some(PageFaultOutcome::CowCopied { page_va, .. }) if page_va == cow_va + 70 * PAGE_SIZE
        ));
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultFatal {
                fault_addr: 0xDEAD_0000,
                error_code: ERR_READ_NP,
                errno: Errno::EFAULT,
            }
        );
        assert!(!task.is_runnable());

        child
            .teardown(frame.user_space_mut(), &mut alloc, ASID_C)
            .unwrap();
        parent
            .teardown(frame.user_space_mut(), &mut alloc, ASID_P)
            .unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(frame.user_space().pt_frames_used(), 0);
    }

    #[test]
    fn mprotect_on_demand_zero_updates_metadata_without_allocating_frames() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let va = 0x4200_0000u64;

        vmas.mmap_demand_zero(vm, &mut alloc, ASID_P, va, 2 * PAGE_SIZE, RW, ANON_FIXED)
            .unwrap();
        vmas.mprotect(vm, ASID_P, va, PAGE_SIZE, ProtFlags::READ)
            .unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
        assert_eq!(
            resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, va, ERR_WRITE_NP),
            Err(Errno::EACCES)
        );
        resolve_page_fault(vm, &mut alloc, &mut vmas, ASID_P, va, ERR_READ_NP).unwrap();
        assert_eq!(alloc.used_pages(), 1);

        vmas.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(alloc.used_pages(), 0);
        assert_eq!(vm.pt_frames_used(), 0);
    }

    #[test]
    fn rwx_jit_toggle_succeeds_and_same_page_smc_terminates() {
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let code_va = 0x4300_0000u64;
        let jit_va = 0x4300_1000u64;
        let rwx = ProtFlags::READ
            .union(ProtFlags::WRITE)
            .union(ProtFlags::EXEC);

        vmas.mmap_demand_zero(vm, &mut alloc, ASID_P, jit_va, PAGE_SIZE, rwx, ANON_FIXED)
            .unwrap();

        // 1. Cross-page JIT write fault from code_va populates jit_va in RW mode.
        resolve_page_fault_with_rip(
            vm,
            &mut alloc,
            &mut vmas,
            ASID_P,
            jit_va,
            ERR_WRITE_NP,
            Some(code_va + 0x10),
        )
        .unwrap();
        assert_eq!(vmas.rwx_mode(jit_va), Some(RwxPageMode::Write));
        assert_eq!(vmas.last_rwx_fault(), Some((code_va + 0x10, jit_va)));

        // 2. Instruction fetch on jit_va flips RW -> RX cleanly.
        resolve_page_fault_with_rip(
            vm,
            &mut alloc,
            &mut vmas,
            ASID_P,
            jit_va,
            ERR_EXEC_P,
            Some(jit_va),
        )
        .unwrap();
        assert_eq!(vmas.rwx_mode(jit_va), Some(RwxPageMode::Exec));

        // 3. Cross-page write from code_va flips RX -> RW cleanly.
        resolve_page_fault_with_rip(
            vm,
            &mut alloc,
            &mut vmas,
            ASID_P,
            jit_va + 0x20,
            ERR_WRITE_P,
            Some(code_va + 0x20),
        )
        .unwrap();
        assert_eq!(vmas.rwx_mode(jit_va), Some(RwxPageMode::Write));

        // 4. Jump back to jit_va (RW -> RX).
        resolve_page_fault_with_rip(
            vm,
            &mut alloc,
            &mut vmas,
            ASID_P,
            jit_va,
            ERR_EXEC_P,
            Some(jit_va),
        )
        .unwrap();
        assert_eq!(vmas.rwx_mode(jit_va), Some(RwxPageMode::Exec));

        // 5. Same-page SMC: instruction at jit_va + 0x04 tries to write into jit_va + 0x80
        //    -> MUST fail deterministically with EACCES (SIGSEGV) instead of flipping to RW.
        assert_eq!(
            resolve_page_fault_with_rip(
                vm,
                &mut alloc,
                &mut vmas,
                ASID_P,
                jit_va + 0x80,
                ERR_WRITE_P,
                Some(jit_va + 0x04),
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(vmas.rwx_mode(jit_va), Some(RwxPageMode::Exec));

        vmas.teardown(vm, &mut alloc, ASID_P).unwrap();
        assert_eq!(vmas.rwx_mode(jit_va), None);
        assert_eq!(vmas.last_rwx_fault(), None);
    }

    #[test]
    fn a_writable_and_executable_page_gets_the_right_that_an_access_needs() {
        const VA: u64 = 0x4300_0000;
        let (mut frame, mut alloc, mut vmas) = setup();
        let vm = frame.user_space_mut();
        let rwx = RW.union(ProtFlags::EXEC);
        vmas.mmap_demand_zero(vm, &mut alloc, ASID_P, VA, PAGE_SIZE, rwx, ANON_FIXED)
            .unwrap();
        // Returns whether the kernel sets the page's rights for this access.
        let mut sets_rights = |vm: &mut MockUserSpace, vmas: &mut VmMapSet, error_code| {
            let error_code = current_error_code(vmas, VA, error_code);
            if let Some(error_code) = error_code {
                resolve_page_fault(vm, &mut alloc, vmas, ASID_P, VA, error_code).unwrap();
            }
            error_code.is_some()
        };
        assert!(sets_rights(vm, &mut vmas, ERR_WRITE_NP));
        assert!(sets_rights(vm, &mut vmas, ERR_EXEC_P));
        // Another CPU may have been first.
        assert!(sets_rights(vm, &mut vmas, ERR_EXEC_P));
        assert!(!sets_rights(vm, &mut vmas, ERR_READ_NP));

        // After a fork, the page can still be executed. The next write takes that away.
        vmas.mark_cow_range(vm, ASID_P, VA, PAGE_SIZE).unwrap();
        assert!(!sets_rights(vm, &mut vmas, ERR_EXEC_P));
        assert!(sets_rights(vm, &mut vmas, ERR_WRITE_P));
        assert!(sets_rights(vm, &mut vmas, ERR_EXEC_P));
    }

    #[test]
    fn a_child_keeps_the_code_that_its_parent_changes() {
        const VA: u64 = 0x4300_0000;
        // mov $1, %eax; ret
        const OLD_CODE: [u8; 6] = [0xb8, 1, 0, 0, 0, 0xc3];
        const NEW_CODE: [u8; 6] = [0xb8, 2, 0, 0, 0, 0xc3];
        let (mut frame, mut alloc, mut parent) = setup();
        let vm = frame.user_space_mut();
        let rwx = RW.union(ProtFlags::EXEC);
        parent
            .mmap_demand_zero(vm, &mut alloc, ASID_P, VA, PAGE_SIZE, rwx, ANON_FIXED)
            .unwrap();
        let fault = |vm: &mut MockUserSpace, alloc: &mut _, vmas: &mut VmMapSet, error_code| {
            let error_code = current_error_code(vmas, VA, error_code).unwrap();
            resolve_page_fault(vm, alloc, vmas, ASID_P, VA, error_code).unwrap()
        };
        fault(vm, &mut alloc, &mut parent, ERR_WRITE_NP);
        vm.copy_to_user(ASID_P, VA, &OLD_CODE).unwrap();
        fault(vm, &mut alloc, &mut parent, ERR_EXEC_P);

        let mut child = VmMapSet::new();
        parent
            .share_cow_into(vm, &mut alloc, ASID_P, ASID_C, &mut child)
            .unwrap();
        let copied = fault(vm, &mut alloc, &mut parent, ERR_WRITE_P);
        assert!(matches!(copied, PageFaultOutcome::CowCopied { .. }));
        vm.copy_to_user(ASID_P, VA, &NEW_CODE).unwrap();
        fault(vm, &mut alloc, &mut parent, ERR_EXEC_P);
        // It can be executed now, so it can't be written.
        let written = vm.copy_to_user(ASID_P, VA, &OLD_CODE);
        assert_eq!(written, Err(FrameError::Fault));

        for (asid, expected) in [(ASID_P, NEW_CODE), (ASID_C, OLD_CODE)] {
            let mut code = [0; 6];
            vm.copy_from_user(asid, VA, &mut code).unwrap();
            assert_eq!(code, expected);
        }
    }
}
