//! Bare-metal x86-64 `SYSCALL` shim and [`BareMetalP0Frame`] implementation.
//!
//! Only compiled for `target_arch = "x86_64"` and `target_os = "none"`.

use core::arch::asm;
use core::ptr::addr_of_mut;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    AttestationReq, BounceIoComp, BounceIoDesc, HvCallNumber, HvStatus, P0Call, PartitionLoadSpec,
    PartitionOp, SnapCommitAckNotice, VcpuSharedState,
};

use crate::arena::{RawArenaView, RawBounceStagingView};
use crate::{
    find_agent_arena, read_time_snapshot, validate_agent_arena_slots, AgentArenaSlot,
    BounceStagingRange, P0Frame,
};

/// Register outputs returned from `cvm-hv` after a `SYSCALL` transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallResult {
    /// `RAX`: zero-extended [`HvStatus`] discriminant.
    pub status: u64,
    /// `RDX`: primary call-specific return value (`0` on error).
    pub rdx: u64,
    /// `RSI`: secondary return value (`0` on error).
    pub rsi: u64,
    /// `RDI`: tertiary return value (`0` on error).
    pub rdi: u64,
}

/// Invokes `cvm-hv` via x86-64 `SYSCALL` using `[rax, rdi, rsi, rdx, r10]`.
///
/// Hardware clobbers `RCX` and `R11`; `cvm-hv` clobbers `RAX`, `RDI`, `RSI`,
/// `RDX`, `R8`, `R9`, and `R10`, and preserves callee-saved registers and `RSP`.
///
/// # Safety
///
/// Must execute in Partition 0 `CPL3` with valid `LSTAR` configured by `cvm-hv`,
/// and any GPA operands inside `regs` must reference properly aligned, live,
/// accessible Partition 0 buffers of the length implied by the call.
pub unsafe fn p0_syscall(regs: [u64; 5]) -> SyscallResult {
    let [rax, rdi, rsi, rdx, r10] = regs;
    let out_rax: u64;
    let out_rdi: u64;
    let out_rsi: u64;
    let out_rdx: u64;
    // SAFETY: Caller guarantees Partition 0 CPL3 context and valid GPA operands.
    // `options(nostack)` is used without `nomem`/`pure` because hypercalls may
    // read or write Partition 0 buffers addressed by the register arguments.
    unsafe {
        asm!(
            "syscall",
            inout("rax") rax => out_rax,
            inout("rdi") rdi => out_rdi,
            inout("rsi") rsi => out_rsi,
            inout("rdx") rdx => out_rdx,
            inout("r10") r10 => _,
            out("r8") _,
            out("r9") _,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    SyscallResult {
        status: out_rax,
        rdx: out_rdx,
        rsi: out_rsi,
        rdi: out_rdi,
    }
}

/// Executes a [`P0Call`] by encoding it with [`P0Call::to_raw_regs`].
///
/// # Safety
///
/// Same preconditions as [`p0_syscall`].
pub unsafe fn invoke_p0_call(call: P0Call) -> Result<u64, FrameError> {
    // SAFETY: Forwarded from caller.
    let res = unsafe { p0_syscall(call.to_raw_regs()) };
    decode_status(res.status)?;
    Ok(res.rdx)
}

fn decode_status(raw: u64) -> Result<(), FrameError> {
    match HvStatus::try_from(raw) {
        Ok(HvStatus::Ok) => Ok(()),
        Ok(err) => Err(FrameError::from(err)),
        Err(_) => Err(FrameError::Hypercall(HvStatus::Eio)),
    }
}

fn read_rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `RDTSC` is unprivileged when `CR4.TSD = 0`, matching design §5.
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Bare-metal [`P0Frame`] backed by `cvm-hv` `SYSCALL` transitions, this
/// worker's [`VcpuSharedState`], mapped agent [`AgentArenaSlot`] slices, and a
/// dedicated untyped bounce-staging GPA range and view.
pub struct BareMetalP0Frame<'a> {
    worker_id: u16,
    shared_state: *mut VcpuSharedState,
    arenas: &'a [AgentArenaSlot<RawArenaView>],
    agent_ids: &'a [u16],
    va_to_gpa_offset: u64,
    bounce_staging: BounceStagingRange,
    staging_view: RawBounceStagingView,
}

impl<'a> BareMetalP0Frame<'a> {
    /// Creates a new [`BareMetalP0Frame`].
    ///
    /// `va_to_gpa_offset` is subtracted from Partition 0 virtual addresses to
    /// obtain GPAs passed to `cvm-hv` (use `0` for identity-mapped RAM).
    /// `agent_ids` must match `arenas[i].partition_id` in exact order so
    /// [`P0Frame::agent_ids`] returns a zero-allocation slice.
    /// `bounce_staging` defines the sole Partition 0 GPA range permitted as
    /// `BounceIoDesc::buf_gpa` targets in [`P0Frame::submit_bounce_io`], and
    /// `staging_view` provides safe atomic access over that same region.
    ///
    /// # Safety
    ///
    /// - `shared_state` must point to this worker's mapped, 64-byte-aligned
    ///   [`VcpuSharedState`] for lifetime `'a`, with no non-atomic Rust
    ///   references aliasing it.
    /// - `arenas` must have strictly increasing nonzero partition IDs matching
    ///   `agent_ids` and the configured `StaticPartitionMap`.
    /// - `[bounce_staging.base, bounce_staging.base + bounce_staging.len)` must
    ///   be a dedicated, mapped, untyped Partition 0 GPA range completely
    ///   disjoint from Rust stack, heap, code, and static data (so async
    ///   `Read`/`NetRx` bounce completions cannot violate Rust aliasing rules),
    ///   and must correspond to the exact memory backing `staging_view`.
    pub unsafe fn new(
        worker_id: u16,
        shared_state: *mut VcpuSharedState,
        arenas: &'a [AgentArenaSlot<RawArenaView>],
        agent_ids: &'a [u16],
        va_to_gpa_offset: u64,
        bounce_staging: BounceStagingRange,
        staging_view: RawBounceStagingView,
    ) -> Result<Self, FrameError> {
        if shared_state.is_null() {
            return Err(FrameError::InvalidRange);
        }
        if !(shared_state as usize).is_multiple_of(core::mem::align_of::<VcpuSharedState>()) {
            return Err(FrameError::Unaligned);
        }
        validate_agent_arena_slots(arenas)?;
        if agent_ids.len() != arenas.len() {
            return Err(FrameError::InvalidRange);
        }
        for (slot, &id) in arenas.iter().zip(agent_ids.iter()) {
            if slot.partition_id != id {
                return Err(FrameError::InvalidRange);
            }
        }
        let staging = BounceStagingRange::new(bounce_staging.base, bounce_staging.len)?;
        if staging.len != staging_view.len() as u64 {
            return Err(FrameError::InvalidRange);
        }
        Ok(Self {
            worker_id,
            shared_state,
            arenas,
            agent_ids,
            va_to_gpa_offset,
            bounce_staging: staging,
            staging_view,
        })
    }

    fn ptr_to_gpa<T>(&self, ptr: *const T) -> Result<u64, FrameError> {
        (ptr as usize as u64)
            .checked_sub(self.va_to_gpa_offset)
            .ok_or(FrameError::InvalidRange)
    }
}

impl P0Frame for BareMetalP0Frame<'_> {
    type ArenaView = RawArenaView;
    type StagingView = RawBounceStagingView;

    fn worker_id(&self) -> u16 {
        self.worker_id
    }

    fn agent_count(&self) -> u16 {
        self.arenas.len() as u16
    }

    fn agent_ids(&self) -> &[u16] {
        self.agent_ids
    }

    fn agent_arena(&self, partition_id: u16) -> Option<&Self::ArenaView> {
        find_agent_arena(self.arenas, partition_id)
    }

    fn bounce_staging_range(&self) -> BounceStagingRange {
        self.bounce_staging
    }

    fn bounce_staging_view(&self) -> &Self::StagingView {
        &self.staging_view
    }

    fn take_pending_events(&mut self) -> u32 {
        // SAFETY: `shared_state` is valid and aligned for `AtomicU32`.
        unsafe {
            let ptr = addr_of_mut!((*self.shared_state).pending_events);
            AtomicU32::from_ptr(ptr).swap(0, Ordering::AcqRel)
        }
    }

    fn set_poll_active(&mut self, active: bool) {
        // SAFETY: `shared_state` is valid and aligned for `AtomicU32`.
        unsafe {
            let ptr = addr_of_mut!((*self.shared_state).poll_active);
            AtomicU32::from_ptr(ptr).store(u32::from(active), Ordering::Release);
        }
        // Full fence matches design §7.1 poll-to-sleep ordering so subsequent
        // queue re-reads cannot be hoisted ahead of clearing `poll_active`.
        fence(Ordering::SeqCst);
    }

    fn inject_agent_event(
        &mut self,
        target_partition: u16,
        event_mask: u32,
    ) -> Result<(), FrameError> {
        // SAFETY: Scalar-only `P0Call`.
        unsafe {
            invoke_p0_call(P0Call::InjectAgentEvent {
                target_partition,
                event_mask,
            })?;
        }
        Ok(())
    }

    fn submit_bounce_io(&mut self, descs: &[BounceIoDesc]) -> Result<u16, FrameError> {
        let count = u16::try_from(descs.len()).map_err(|_| FrameError::InvalidRange)?;
        for desc in descs {
            self.bounce_staging.validate_desc(desc)?;
        }
        let desc_gpa = if count == 0 {
            0
        } else {
            self.ptr_to_gpa(descs.as_ptr())?
        };
        // SAFETY: `descs` lives for the duration of the synchronous syscall, and
        // every non-`Flush` `buf_gpa` range was validated inside `self.bounce_staging`.
        let accepted = unsafe { invoke_p0_call(P0Call::BounceIoSubmit { desc_gpa, count })? };
        let accepted = u16::try_from(accepted).map_err(|_| FrameError::InvalidRange)?;
        if accepted > count {
            return Err(FrameError::InvalidRange);
        }
        Ok(accepted)
    }

    fn poll_bounce_io(&mut self, out: &mut [BounceIoComp]) -> Result<u16, FrameError> {
        let cap = u16::try_from(out.len()).map_err(|_| FrameError::InvalidRange)?;
        let comp_gpa = if cap == 0 {
            0
        } else {
            self.ptr_to_gpa(out.as_mut_ptr())?
        };
        // SAFETY: `out` is uniquely borrowed and live for the synchronous syscall.
        let written = unsafe { invoke_p0_call(P0Call::BounceIoPoll { comp_gpa, cap })? };
        let written = u16::try_from(written).map_err(|_| FrameError::InvalidRange)?;
        if written > cap {
            return Err(FrameError::InvalidRange);
        }
        Ok(written)
    }

    fn poll_snap_commit_acks(
        &mut self,
        out: &mut [SnapCommitAckNotice],
    ) -> Result<u16, FrameError> {
        let cap = u16::try_from(out.len()).map_err(|_| FrameError::InvalidRange)?;
        let out_gpa = if cap == 0 {
            0
        } else {
            self.ptr_to_gpa(out.as_mut_ptr())?
        };
        // SAFETY: `out` is uniquely borrowed and live for the synchronous syscall.
        let written = unsafe { invoke_p0_call(P0Call::PollSnapCommitAcks { out_gpa, cap })? };
        let written = u16::try_from(written).map_err(|_| FrameError::InvalidRange)?;
        if written > cap {
            return Err(FrameError::InvalidRange);
        }
        Ok(written)
    }

    fn request_attestation(
        &mut self,
        req: &AttestationReq,
        resp_buf: &mut [u8],
    ) -> Result<usize, FrameError> {
        req.validate().map_err(FrameError::from)?;
        let resp_cap = u32::try_from(resp_buf.len()).map_err(|_| FrameError::InvalidRange)?;
        let req_gpa = self.ptr_to_gpa(req as *const AttestationReq)?;
        let resp_gpa = if resp_cap == 0 {
            0
        } else {
            self.ptr_to_gpa(resp_buf.as_mut_ptr())?
        };
        // SAFETY: Both `req` and `resp_buf` are live for the synchronous syscall.
        let written = unsafe {
            invoke_p0_call(P0Call::GetAttestationReport {
                req_gpa,
                resp_gpa,
                resp_cap,
            })?
        };
        let written = usize::try_from(written).map_err(|_| FrameError::InvalidRange)?;
        if written > resp_buf.len() {
            return Err(FrameError::OutOfBounds);
        }
        Ok(written)
    }

    fn partition_control(
        &mut self,
        target_partition: u16,
        op: PartitionOp,
        arg: Option<&PartitionLoadSpec>,
    ) -> Result<u64, FrameError> {
        let arg_gpa = match (op, arg) {
            (PartitionOp::LoadElf, Some(spec)) => {
                spec.validate().map_err(FrameError::from)?;
                self.ptr_to_gpa(spec as *const PartitionLoadSpec)?
            }
            (PartitionOp::LoadElf, None) => return Err(FrameError::InvalidRange),
            (_, Some(_)) => return Err(FrameError::InvalidRange),
            (_, None) => 0,
        };
        // SAFETY: `spec`, if present, stays live for the synchronous syscall.
        unsafe {
            invoke_p0_call(P0Call::PartitionControl {
                target_partition,
                op,
                arg_gpa,
            })
        }
    }

    #[cfg(feature = "test-console")]
    fn console_write(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), FrameError> {
        let len = u32::try_from(bytes.len()).map_err(|_| FrameError::InvalidRange)?;
        let buf_gpa = if len == 0 {
            0
        } else {
            self.ptr_to_gpa(bytes.as_ptr())?
        };
        // SAFETY: `bytes` stays live for the synchronous syscall.
        unsafe {
            invoke_p0_call(P0Call::ConsoleWrite {
                agent_partition,
                buf_gpa,
                len,
            })?;
        }
        Ok(())
    }

    fn arm_timer(&mut self, deadline_ns: u64) {
        // SAFETY: `SetTimer` takes scalar arguments only and is permitted for P0 (WS06).
        let _ = unsafe { p0_syscall([HvCallNumber::SetTimer.as_u64(), deadline_ns, 0, 0, 0]) };
    }

    fn poll_or_halt(&mut self) {
        // SAFETY: `PollOrHalt` takes no pointers and is permitted for P0 (WS06).
        let _ = unsafe { p0_syscall([HvCallNumber::PollOrHalt.as_u64(), 0, 0, 0, 0]) };
    }

    fn monotonic_ns(&self) -> u64 {
        // SAFETY: `shared_state` satisfies `read_time_snapshot`'s preconditions.
        let (tsc_mult, tsc_shift, tsc_epoch_raw, monotonic_epoch_ns) =
            unsafe { read_time_snapshot(self.shared_state) };
        let state = VcpuSharedState {
            tsc_mult,
            tsc_shift,
            tsc_epoch_raw,
            monotonic_epoch_ns,
            ..VcpuSharedState::new()
        };
        state
            .monotonic_ns_from_tsc(read_rdtsc())
            .unwrap_or(monotonic_epoch_ns)
    }
}
