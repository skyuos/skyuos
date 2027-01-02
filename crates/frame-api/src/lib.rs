//! Guest framekernel trait contracts ([`VerifiedFrame`], [`VmSpaceOps`], [`UntypedSliceOps`]),
//! [`EventMask`], and [`FrameError`].
//!
//! These contracts form the compile-time boundary between the minimal `unsafe` trusted frame
//! (`ostd-hv`, or the host-side `frame-mock`) and the `#![forbid(unsafe_code)]` guest OS crates
//! (`virtio-guest`, `net-core`, `linux-abi`) as specified in design §4.1.

#![no_std]
#![forbid(unsafe_code)]

pub mod p0;
pub use p0::{
    find_agent_arena, find_agent_arena_index, validate_agent_arena_slots, AgentArenaSlot,
    BounceStagingRange, P0Frame,
};

use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use hv_abi::{
    BootInfo, HvStatus, MmuOp, MmuProgress, ProtFlags, RunUserXsaveTag, SnapAck, SnapCtrlError,
    UserExitInfo, UserRegs, EV_ALL_VALID, EV_SNAP_DOORBELL, EV_TIMER, EV_VCPU, EV_VIRTIO_BLK,
    EV_VIRTIO_NET,
};

/// Bitmask of pending guest events mirrored from [`hv_abi::VcpuSharedState::pending_events`].
///
/// Only the defined event bits ([`EV_ALL_VALID`]) may be set; constructors either reject
/// ([`EventMask::from_bits`]) or mask off ([`EventMask::from_bits_truncate`]) unknown bits.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EventMask(u32);

impl EventMask {
    /// Empty event mask (no pending events).
    pub const EMPTY: Self = Self(0);
    /// Guest monotonic timer expired (`HvCall::SetTimer`).
    pub const TIMER: Self = Self(EV_TIMER);
    /// `virtio-blk` completion queue has new used entries.
    pub const VIRTIO_BLK: Self = Self(EV_VIRTIO_BLK);
    /// `virtio-net` RX or TX completion queue has new used entries.
    pub const VIRTIO_NET: Self = Self(EV_VIRTIO_NET);
    /// Snapshot control doorbell (checkpoint tick from Partition 0 or `SnapRelease` queued).
    pub const SNAP_DOORBELL: Self = Self(EV_SNAP_DOORBELL);
    /// Another vCPU wants the attention of this one (`HvCall::InterruptVcpu`).
    pub const VCPU: Self = Self(EV_VCPU);
    /// Bitmask of all valid guest event bits (`0x1F`).
    pub const ALL_VALID: Self = Self(EV_ALL_VALID);

    /// Constructs an [`EventMask`], truncating any unknown bits outside [`Self::ALL_VALID`].
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & EV_ALL_VALID)
    }

    /// Constructs an [`EventMask`] if no bits outside [`Self::ALL_VALID`] are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !EV_ALL_VALID) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw `u32` bit representation.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no event bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Sets all bits present in `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears all bits present in `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for EventMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for EventMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.insert(rhs);
    }
}

impl BitAnd for EventMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for EventMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Errors returned by [`UntypedSliceOps`], [`VmSpaceOps`], and [`VerifiedFrame`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameError {
    /// Underlying hypercall returned a status without a more specific variant.
    Hypercall(HvStatus),
    /// Offset or byte range overflows `usize` or lies outside the accessible region.
    OutOfBounds,
    /// Offset or address does not satisfy required alignment.
    Unaligned,
    /// ASID is not a valid user ASID (`1..=hv_abi::MAX_USER_ASIDS`).
    InvalidAsid,
    /// Address, length, or flags argument is invalid (e.g., `>= USER_VA_LIMIT` or overflow).
    InvalidRange,
    /// Guest physical or user virtual memory access faulted (unmapped or inaccessible).
    Fault,
    /// Page-table quota or backing memory is exhausted.
    NoMemory,
    /// Operation cannot proceed in the current ring or frame state (e.g., `G2P` ring full).
    InvalidState,
    /// A snapshot control record failed encoding or validation.
    InvalidRecord,
}

impl From<HvStatus> for FrameError {
    /// Maps hypercall error statuses to [`FrameError`].
    ///
    /// Mapping:
    /// - [`HvStatus::Enomem`] → [`FrameError::NoMemory`]
    /// - [`HvStatus::Efault`] → [`FrameError::Fault`]
    /// - [`HvStatus::Einval`] → [`FrameError::InvalidRange`]
    /// - All other statuses (e.g., `Eperm`, `Eio`, `Ebusy`, `Enosys`) → [`FrameError::Hypercall`]
    ///
    /// Intended for non-`Ok` statuses; callers should check for [`HvStatus::Ok`] before converting.
    fn from(status: HvStatus) -> Self {
        match status {
            HvStatus::Enomem => Self::NoMemory,
            HvStatus::Efault => Self::Fault,
            HvStatus::Einval => Self::InvalidRange,
            other => Self::Hypercall(other),
        }
    }
}

impl From<SnapCtrlError> for FrameError {
    fn from(_: SnapCtrlError) -> Self {
        Self::InvalidRecord
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hypercall(status) => write!(f, "hypercall failed: {status:?}"),
            Self::OutOfBounds => f.write_str("offset or length out of bounds"),
            Self::Unaligned => f.write_str("unaligned offset or address"),
            Self::InvalidAsid => f.write_str("invalid user ASID"),
            Self::InvalidRange => f.write_str("invalid address range or arguments"),
            Self::Fault => f.write_str("memory access fault"),
            Self::NoMemory => f.write_str("out of memory or page-table quota"),
            Self::InvalidState => f.write_str("invalid frame or ring state"),
            Self::InvalidRecord => f.write_str("invalid snapshot control record"),
        }
    }
}

impl core::error::Error for FrameError {}

/// Bounds-checked shared-memory access to untyped DMA memory (`[STATIC_DMA_ARENA]`).
///
/// Write and atomic-store methods take `&self` because DMA arenas are concurrently shared
/// between the guest and Partition 0 (or modeled via shared atomic buffers in `frame-mock`).
/// This allows safe crates such as `virtio-guest` and `partition0-io` to implement lockless
/// `EVENT_IDX` split rings under `#![forbid(unsafe_code)]`.
///
/// Multi-byte atomic operations use little-endian byte order and require natural alignment
/// (`2` bytes for `u16`, `4` bytes for `u32`). Implementations must validate alignment and
/// bounds before performing any access so errors leave destination buffers and shared memory
/// unchanged.
pub trait UntypedSliceOps {
    /// Returns the total size in bytes of this untyped region.
    fn len(&self) -> usize;

    /// Returns `true` if this region has zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copies `dst.len()` bytes starting at byte offset `off` into `dst`.
    ///
    /// Returns [`FrameError::OutOfBounds`] if `off + dst.len()` overflows or exceeds `self.len()`.
    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError>;

    /// Copies `src.len()` bytes into this region starting at byte offset `off`.
    ///
    /// Returns [`FrameError::OutOfBounds`] if `off + src.len()` overflows or exceeds `self.len()`.
    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError>;

    /// Performs an `Acquire`-ordered atomic load of a little-endian `u16` at `off`.
    ///
    /// Returns [`FrameError::Unaligned`] if `off` is not 2-byte aligned, or
    /// [`FrameError::OutOfBounds`] if `off + 2` overflows or exceeds `self.len()`.
    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError>;

    /// Performs a `Release`-ordered atomic store of a little-endian `u16` at `off`.
    ///
    /// Returns [`FrameError::Unaligned`] if `off` is not 2-byte aligned, or
    /// [`FrameError::OutOfBounds`] if `off + 2` overflows or exceeds `self.len()`.
    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError>;

    /// Performs an `Acquire`-ordered atomic load of a little-endian `u32` at `off`.
    ///
    /// Returns [`FrameError::Unaligned`] if `off` is not 4-byte aligned, or
    /// [`FrameError::OutOfBounds`] if `off + 4` overflows or exceeds `self.len()`.
    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError>;

    /// Performs a `Release`-ordered atomic store of a little-endian `u32` at `off`.
    ///
    /// Returns [`FrameError::Unaligned`] if `off` is not 4-byte aligned, or
    /// [`FrameError::OutOfBounds`] if `off + 4` overflows or exceeds `self.len()`.
    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError>;

    /// Emits a sequentially consistent (`SeqCst`) memory fence.
    ///
    /// Used by lockless `EVENT_IDX` publish-then-check and update-then-recheck sequences
    /// (design §7.1).
    fn fence_seq_cst(&self);
}

/// Operations on user-mode address spaces (`asid = 1..=hv_abi::MAX_USER_ASIDS`).
///
/// # MMU Call Result Contract
///
/// All four MMU operations ([`map_untyped`](Self::map_untyped), [`map_batch`](Self::map_batch),
/// [`unmap`](Self::unmap), and [`protect`](Self::protect)) return `Result<MmuProgress, FrameError>`
/// with uniform semantics:
/// - `Err(FrameError)` is returned for pre-call, framing, or transport errors where no valid
///   [`MmuProgress`] was produced (for example, invalid `asid` → [`FrameError::InvalidAsid`], or
///   DMA staging failure → [`FrameError::OutOfBounds`]).
/// - `Ok(progress)` is returned whenever the hypervisor (or mock) produced a valid
///   [`MmuProgress`], **including** when `progress.status_code() != Ok(HvStatus::Ok)` (such as
///   partial completion stopped by [`HvStatus::Enomem`], [`HvStatus::Einval`], or
///   [`HvStatus::Efault`]). Callers must inspect `progress.status_code()` and resume from
///   `progress.done` (for `map_batch`) or `progress.resume_vaddr` (for `unmap`). Everything prior
///   to that point is already applied and TLB-invalidated.
pub trait VmSpaceOps {
    /// Returns `(base_gpa, len)` of the `[USER_AND_CACHE_UNTYPED]` guest physical memory segment.
    fn untyped_ram_range(&self) -> (u64, u64);

    /// Installs or updates a single 4 KiB leaf PTE in user `asid`.
    ///
    /// `vaddr` must be 4 KiB-aligned and strictly below [`hv_abi::USER_VA_LIMIT`]; `[gpa, gpa + PAGE_SIZE)`
    /// must be 4 KiB-aligned and lie completely within [`untyped_ram_range`](Self::untyped_ram_range).
    /// `prot` must not be [`ProtFlags::NONE`] (present x86-64 leaves are hardware-readable).
    ///
    /// On success, `progress.done == 1`, `progress.status == HvStatus::Ok as u32`, and
    /// `progress.resume_vaddr == 0`.
    fn map_untyped(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError>;

    /// Stages at most [`hv_abi::MMU_WORK_BUDGET`] (64) operations from `ops` into
    /// [`hv_abi::arena::MMU_BATCH_STAGING`] and applies them to user `asid`.
    ///
    /// For [`hv_abi::MmuOpKind::Map`] and [`hv_abi::MmuOpKind::Protect`] entries, `[op.gpa, op.gpa + PAGE_SIZE)`
    /// must be 4 KiB-aligned and lie completely within [`untyped_ram_range`](Self::untyped_ram_range).
    ///
    /// Ops in `[0, progress.done as usize)` are applied before return, and `progress.resume_vaddr`
    /// is `0`. Callers resume from `&ops[progress.done as usize..]` when `ops.len() > done` and
    /// `progress.status == HvStatus::Ok as u32`. An empty `ops` slice returns `Ok` with `done = 0`
    /// and `status = HvStatus::Ok`.
    fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError>;

    /// Unmaps `[vaddr, vaddr + len)` in user `asid`, spending at most [`hv_abi::MMU_WORK_BUDGET`]
    /// work units.
    ///
    /// Everything in `[vaddr, progress.resume_vaddr)` is unmapped and TLB-invalidated before
    /// return, and `progress.done == 0`. Callers resume from `progress.resume_vaddr` while
    /// `progress.status == HvStatus::Ok as u32` and `progress.resume_vaddr < vaddr + len`.
    fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError>;

    /// Updates protection flags on an already-present 4 KiB mapping at `(asid, vaddr)` matching `gpa`.
    ///
    /// Matches a single-op `MmuOp::protect` call (`cvm-hv`'s `protect_4k`):
    /// - `[gpa, gpa + PAGE_SIZE)` must be 4 KiB-aligned and lie completely within
    ///   [`untyped_ram_range`](Self::untyped_ram_range).
    /// - If `(asid, vaddr)` is unmapped or mapped to a different GPA, returns
    ///   `Err(FrameError::InvalidRange)` or `Ok(MmuProgress { done: 0, status: HvStatus::Einval.as_u32(), resume_vaddr: 0 })`.
    /// - Rejects [`ProtFlags::NONE`] (on x86-64 every present leaf PTE is hardware-readable;
    ///   `linux-abi`'s `VmMapping` implements `mprotect(PROT_NONE)` via [`unmap`](Self::unmap)
    ///   while retaining the backing GPA in guest VMA metadata so a later `mprotect(PROT_READ | ...)`
    ///   can remap it).
    ///
    /// On success, `progress.done == 1`, `progress.status == HvStatus::Ok as u32`, and
    /// `progress.resume_vaddr == 0`.
    fn protect(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError>;

    /// Switches to user `asid` and executes using `regs` until an exit occurs.
    ///
    /// `regs` is updated in place **only** when `Ok(exit_info)` is returned. On `Err(_)`,
    /// `regs` is left unmodified (design §3.2).
    fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError>;

    /// Returns what [`Vcpu::run_user`] needs to run the current task in `asid` once the calling
    /// vCPU has given back the kernel lock.
    ///
    /// The saved SIMD state of all tasks is up to date when this returns. So another vCPU may run
    /// one of them at the same time.
    ///
    /// The vCPU must run it, because [`Self::stop_user_code`] waits for the end of that from now
    /// on.
    fn prepare_user_run(&mut self, asid: u16) -> Result<UserRun, FrameError> {
        let xsave = RunUserXsaveTag::default();
        Ok(UserRun { asid, xsave })
    }

    /// Makes all other vCPUs leave user code of `asid`, and waits until they have.
    ///
    /// They can't start any again before the caller gives back the kernel lock.
    fn stop_user_code(&mut self, _asid: u16) {}

    /// Stores `new` in the aligned `u32` at `user_vaddr` if it is `current`, in one atomic step
    /// for user code on other vCPUs. Returns what was there before.
    ///
    /// The default is for frames with one vCPU, where no user code runs at the same time.
    fn compare_exchange_user(
        &mut self,
        asid: u16,
        user_vaddr: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, FrameError> {
        let mut old = [0; 4];
        self.copy_from_user(asid, user_vaddr, &mut old)?;
        let old = u32::from_le_bytes(old);
        if old == current {
            self.copy_to_user(asid, user_vaddr, &new.to_le_bytes())?;
        }
        Ok(old)
    }

    /// Copies `dst.len()` bytes from `user_vaddr` in user `asid` into `dst`.
    ///
    /// Enforces ASID validity, range bounds, and read mapping permissions.
    fn copy_from_user(&self, asid: u16, user_vaddr: u64, dst: &mut [u8]) -> Result<(), FrameError>;

    /// Copies `src.len()` bytes from `src` into `user_vaddr` in user `asid`.
    ///
    /// Enforces ASID validity, range bounds, and write mapping permissions.
    fn copy_to_user(&mut self, asid: u16, user_vaddr: u64, src: &[u8]) -> Result<(), FrameError>;

    /// Copies `dst.len()` bytes from untyped RAM starting at guest physical address `gpa`.
    ///
    /// Validates that `[gpa, gpa + dst.len())` lies completely within
    /// [`untyped_ram_range`](Self::untyped_ram_range), returning [`FrameError::OutOfBounds`]
    /// (leaving `dst` unmodified) on overflow or out-of-range access.
    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError>;

    /// Copies `src.len()` bytes into untyped RAM starting at guest physical address `gpa`.
    ///
    /// Enables safe `linux-abi` code to populate read-only or executable ELF and file-mmap pages
    /// before installing them in a single [`map_batch`](Self::map_batch) (preserving W^X).
    ///
    /// Validates that `[gpa, gpa + src.len())` lies completely within
    /// [`untyped_ram_range`](Self::untyped_ram_range), returning [`FrameError::OutOfBounds`]
    /// (leaving untyped RAM unmodified) on overflow or out-of-range access.
    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError>;

    /// Zero-fills the 4 KiB page `[gpa, gpa + PAGE_SIZE)` in untyped RAM.
    ///
    /// Validates that `gpa` is [`hv_abi::PAGE_SIZE`]-aligned (otherwise [`FrameError::Unaligned`])
    /// and that `[gpa, gpa + PAGE_SIZE)` lies completely within
    /// [`untyped_ram_range`](Self::untyped_ram_range) (otherwise [`FrameError::OutOfBounds`]).
    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError>;

    /// Copies the 4 KiB page `[src_gpa, src_gpa + PAGE_SIZE)` to `[dst_gpa, dst_gpa + PAGE_SIZE)`
    /// in untyped RAM (e.g., for copy-on-write page faults).
    ///
    /// Validates that both `src_gpa` and `dst_gpa` are [`hv_abi::PAGE_SIZE`]-aligned (otherwise
    /// [`FrameError::Unaligned`]) and that both 4 KiB ranges lie completely within
    /// [`untyped_ram_range`](Self::untyped_ram_range) (otherwise [`FrameError::OutOfBounds`]).
    /// Self-copies (`src_gpa == dst_gpa`) must succeed as a no-op.
    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError>;

    /// Identifies the active task lifetime (`ctx_id > 0`) for the next [`Self::run_user`] call.
    ///
    /// Default no-op for mock and single-context implementations.
    fn set_current_task_ctx(&mut self, _ctx_id: u64) {}

    /// Marks `ctx_id`'s saved SIMD/XSAVE state to be reset to clean defaults on next entry
    /// (called on successful `execve`).
    fn reset_task_xsave(&mut self, _ctx_id: u64) {}

    /// Records that `child_ctx_id` should inherit `parent_ctx_id`'s saved SIMD/XSAVE state
    /// (including `MXCSR`) on its first [`Self::run_user`] entry instead of clean defaults.
    fn clone_task_xsave(&mut self, _parent_ctx_id: u64, _child_ctx_id: u64) {}

    /// Releases `ctx_id`'s saved SIMD/XSAVE slot after the task exits.
    fn release_task_xsave(&mut self, _ctx_id: u64) {}

    /// Copies `ctx_id`'s saved XSAVE area into `dst`, returning the number of bytes written.
    ///
    /// Default returns `Err(FrameError::Hypercall(HvStatus::Enosys))` for backends that do not
    /// expose per-task XSAVE slots directly.
    fn read_task_xsave(&mut self, _ctx_id: u64, _dst: &mut [u8]) -> Result<usize, FrameError> {
        Err(FrameError::Hypercall(HvStatus::Enosys))
    }

    /// Replaces `ctx_id`'s saved XSAVE area from `src`.
    ///
    /// Default returns `Err(FrameError::Hypercall(HvStatus::Enosys))` for backends that do not
    /// expose per-task XSAVE slots directly.
    fn write_task_xsave(&mut self, _ctx_id: u64, _src: &[u8]) -> Result<(), FrameError> {
        Err(FrameError::Hypercall(HvStatus::Enosys))
    }
}

/// What a vCPU runs after it has given back the kernel lock. [`VmSpaceOps::prepare_user_run`]
/// makes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct UserRun {
    /// The user address space.
    pub asid: u16,
    /// Whose SIMD state to load, and what else to do with the saved ones.
    pub xsave: RunUserXsaveTag,
}

/// What a vCPU can do while it does not hold the kernel lock.
pub trait Vcpu {
    /// Number of this vCPU, from 0.
    fn index(&self) -> usize;

    /// Runs user code until an exit occurs. Events of this vCPU end it too.
    ///
    /// `regs` is updated in place **only** when `Ok(exit_info)` is returned.
    fn run_user(&mut self, run: &UserRun, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError>;

    /// Returns the same time as [`VerifiedFrame::monotonic_ns`].
    fn monotonic_ns(&self) -> u64;

    /// Waits for an event of this vCPU, or the time that it has set with
    /// [`VerifiedFrame::arm_timer`].
    fn halt_until_event(&mut self);

    /// Waits until another vCPU calls [`Self::interrupt`] for this one, or has done so since the
    /// last wait. Can end earlier. All other events stay pending.
    fn wait_for_interrupt(&mut self);

    /// Ends [`Self::wait_for_interrupt`] of `vcpu`.
    fn interrupt(&mut self, vcpu: usize);
}

/// A kernel that only one vCPU at a time can use.
pub trait KernelLock<K> {
    /// Waits until no other vCPU is in the kernel, and calls `call` with it. Only data that any vCPU
    /// can use gets in or out. `vcpu` is the one that calls this.
    fn with<R: Send>(&self, vcpu: &mut impl Vcpu, call: impl FnOnce(&mut K) -> R + Send) -> R;
}

/// Core contract implemented by the trusted guest frame (`ostd-hv` or `frame-mock`).
///
/// Safe guest crates (`virtio-guest`, `net-core`, `linux-abi`) depend solely on this trait
/// contract and its associated types (design §4.1).
pub trait VerifiedFrame {
    /// Handle to user-mode address spaces (`asid = 1..=hv_abi::MAX_USER_ASIDS`).
    type UserSpace: VmSpaceOps;

    /// Handle to `[STATIC_DMA_ARENA]` shared with Partition 0 and `cvm-hv`.
    type DmaRegion: UntypedSliceOps;

    /// Returns the validated [`BootInfo`] page mapped at partition creation.
    fn boot_info(&self) -> &BootInfo;

    /// Borrows the user address-space operations handle.
    fn user_space(&self) -> &Self::UserSpace;

    /// Mutably borrows the user address-space operations handle.
    fn user_space_mut(&mut self) -> &mut Self::UserSpace;

    /// Borrows the `[STATIC_DMA_ARENA]` DMA region handle.
    fn dma_region(&self) -> &Self::DmaRegion;

    /// Mutably borrows the `[STATIC_DMA_ARENA]` DMA region handle.
    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion;

    /// Atomically swaps `VcpuSharedState.pending_events` with `0` and returns the cleared mask.
    fn take_pending_events(&mut self) -> EventMask;

    /// Sets or clears `VcpuSharedState.evt_masked`.
    ///
    /// Masking defers guest event delivery only; it does not postpone the host scheduling quantum
    /// (design §4.2).
    fn set_events_masked(&mut self, masked: bool);

    /// Rings the coalesced multi-queue doorbell for Partition 0 (`HvCall::DmaNotify`).
    fn dma_notify(&mut self, dev_queue_mask: u32);

    /// Arms this partition's monotonic guest timer (`HvCall::SetTimer`).
    fn arm_timer(&mut self, deadline_ns: u64);

    /// Returns the current monotonic timestamp in nanoseconds.
    fn monotonic_ns(&self) -> u64;

    /// Returns the current wall-clock timestamp in nanoseconds (design §4.1).
    ///
    /// Implementations deriving wall-clock time from `monotonic_ns` plus the signed
    /// [`hv_abi::VcpuSharedState::wall_offset_ns`] should saturate negative results to `0`.
    fn wall_clock_ns(&self) -> u64;

    /// Yields the vCPU until a pending event arrives or the armed timer expires
    /// (`HvCall::PollOrHalt`).
    fn halt_until_event(&mut self);

    /// Number of vCPUs of this guest.
    fn vcpu_count(&self) -> usize {
        1
    }

    /// Has to be the first call after vCPU `vcpu` has taken the kernel lock. Events, timers and
    /// waiting are then those of this vCPU, and devices send their events to it.
    fn enter_vcpu(&mut self, _vcpu: usize) {}

    /// Makes devices send their events to vCPU `vcpu`. Has to be the last call before the caller
    /// gives back the kernel lock.
    fn send_device_events_to(&mut self, _vcpu: usize) {}

    /// Sends [`EventMask::VCPU`] to another vCPU, which makes it enter the kernel.
    fn interrupt_vcpu(&mut self, _vcpu: usize) {}

    /// Encodes `ack` into the next slot of [`hv_abi::arena::SNAP_CTRL_G2P_RING`] and invokes
    /// `HvCall::SnapCommitAck` with that slot's DMA arena offset.
    ///
    /// [`hv_abi::SnapCtrlRingHeader`] at `SNAP_CTRL_G2P_RING.offset` (`head` at `+0`, `tail` at
    /// `+4`) is the **single source of truth** for cursor state; implementations must not keep a
    /// divergent shadow cursor. Implementations must:
    /// 1. Encode `ack` (`SnapAck::encode`), returning [`FrameError::InvalidRecord`] on failure.
    /// 2. `Acquire`-load `tail` (`+4`) and `head` (`+0`) from `SNAP_CTRL_G2P_RING`.
    /// 3. Verify `head.wrapping_sub(tail) < SNAP_CTRL_G2P_SLOTS as u32`; if full, return
    ///    [`FrameError::InvalidState`] without modifying the ring.
    /// 4. Write the 128-byte encoded `SnapAck` at `snap_ctrl_g2p_slot_offset(head)`.
    /// 5. `Release`-store `head.wrapping_add(1)` to `SNAP_CTRL_G2P_RING.offset` immediately before
    ///    invoking `HvCall::SnapCommitAck { ack_dma_off }`.
    ///
    /// If `HvCall::SnapCommitAck` returns a synchronous error after step 5, `head` remains
    /// advanced because Partition 0 may already have observed the published slot.
    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError>;
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::format;
    use std::string::ToString;
    use std::vec;
    use std::vec::Vec;

    use core::cell::RefCell;
    use core::mem::offset_of;
    use core::sync::atomic::{fence, Ordering};

    use hv_abi::{
        snap_ctrl_g2p_slot_offset, HvStatus, MmuOp, MmuOpKind, MmuProgress, ProtFlags, SnapAck,
        SnapCtrlRingHeader, UserExitInfo, UserExitReason, UserRegs, EV_ALL_VALID, EV_SNAP_DOORBELL,
        EV_TIMER, EV_VIRTIO_BLK, EV_VIRTIO_NET, MMU_WORK_BUDGET, PAGE_SIZE, SNAP_CTRL_G2P_DATA,
        SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOTS,
    };

    use super::*;

    const G2P_HEAD_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);
    const G2P_TAIL_OFF: usize = SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

    struct DummyDma {
        bytes: RefCell<Vec<u8>>,
        fences: RefCell<usize>,
    }

    impl DummyDma {
        fn new(size: usize) -> Self {
            Self {
                bytes: RefCell::new(vec![0u8; size]),
                fences: RefCell::new(0),
            }
        }
    }

    impl UntypedSliceOps for DummyDma {
        fn len(&self) -> usize {
            self.bytes.borrow().len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
            let buf = self.bytes.borrow();
            let end = off.checked_add(dst.len()).ok_or(FrameError::OutOfBounds)?;
            let src = buf.get(off..end).ok_or(FrameError::OutOfBounds)?;
            dst.copy_from_slice(src);
            Ok(())
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
            let mut buf = self.bytes.borrow_mut();
            let end = off.checked_add(src.len()).ok_or(FrameError::OutOfBounds)?;
            let dst = buf.get_mut(off..end).ok_or(FrameError::OutOfBounds)?;
            dst.copy_from_slice(src);
            Ok(())
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
            if !off.is_multiple_of(2) {
                return Err(FrameError::Unaligned);
            }
            let mut raw = [0u8; 2];
            self.read_bytes(off, &mut raw)?;
            Ok(u16::from_le_bytes(raw))
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
            if !off.is_multiple_of(2) {
                return Err(FrameError::Unaligned);
            }
            self.write_bytes(off, &val.to_le_bytes())
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
            if !off.is_multiple_of(4) {
                return Err(FrameError::Unaligned);
            }
            let mut raw = [0u8; 4];
            self.read_bytes(off, &mut raw)?;
            Ok(u32::from_le_bytes(raw))
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
            if !off.is_multiple_of(4) {
                return Err(FrameError::Unaligned);
            }
            self.write_bytes(off, &val.to_le_bytes())
        }

        fn fence_seq_cst(&self) {
            *self.fences.borrow_mut() += 1;
            fence(Ordering::SeqCst);
        }
    }

    struct DummyVmSpace {
        untyped_base: u64,
        ram: Vec<u8>,
        last_batch_len: usize,
    }

    impl DummyVmSpace {
        fn new(untyped_base: u64, untyped_len: usize) -> Self {
            Self {
                untyped_base,
                ram: vec![0u8; untyped_len],
                last_batch_len: 0,
            }
        }

        fn ram_offset(&self, gpa: u64, len: usize) -> Result<usize, FrameError> {
            let rel = gpa
                .checked_sub(self.untyped_base)
                .ok_or(FrameError::OutOfBounds)?;
            let start = usize::try_from(rel).map_err(|_| FrameError::OutOfBounds)?;
            let end = start.checked_add(len).ok_or(FrameError::OutOfBounds)?;
            if end > self.ram.len() {
                return Err(FrameError::OutOfBounds);
            }
            Ok(start)
        }

        fn check_page_gpa(&self, gpa: u64) -> Result<usize, FrameError> {
            if !gpa.is_multiple_of(PAGE_SIZE) {
                return Err(FrameError::Unaligned);
            }
            self.ram_offset(gpa, PAGE_SIZE as usize)
        }
    }

    impl VmSpaceOps for DummyVmSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            (self.untyped_base, self.ram.len() as u64)
        }

        fn map_untyped(
            &mut self,
            asid: u16,
            _vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            if prot == ProtFlags::NONE {
                return Err(FrameError::InvalidRange);
            }
            self.check_page_gpa(gpa)?;
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        }

        fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            let count = ops.len().min(MMU_WORK_BUDGET as usize);
            for (idx, op) in ops[..count].iter().enumerate() {
                let Ok((kind, prot)) = hv_abi::decode_mmu_op_flags(op.flags) else {
                    return Ok(MmuProgress {
                        done: idx as u32,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: 0,
                    });
                };
                if matches!(kind, MmuOpKind::Map | MmuOpKind::Protect)
                    && (prot == ProtFlags::NONE || self.check_page_gpa(op.gpa).is_err())
                {
                    return Ok(MmuProgress {
                        done: idx as u32,
                        status: HvStatus::Einval.as_u32(),
                        resume_vaddr: 0,
                    });
                }
            }
            self.last_batch_len = count;
            Ok(MmuProgress {
                done: count as u32,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        }

        fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            let end = vaddr.checked_add(len).ok_or(FrameError::InvalidRange)?;
            let step = (u64::from(MMU_WORK_BUDGET) * PAGE_SIZE).min(len);
            let _ = end;
            Ok(MmuProgress {
                done: 0,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: vaddr + step,
            })
        }

        fn protect(
            &mut self,
            asid: u16,
            _vaddr: u64,
            gpa: u64,
            prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            if prot == ProtFlags::NONE {
                return Err(FrameError::InvalidRange);
            }
            self.check_page_gpa(gpa)?;
            Ok(MmuProgress {
                done: 1,
                status: HvStatus::Ok.as_u32(),
                resume_vaddr: 0,
            })
        }

        fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            regs.rax = 0;
            Ok(UserExitInfo {
                reason: UserExitReason::Syscall as u32,
                vector: 0,
                fault_addr: 0,
                error_code: 0,
            })
        }

        fn copy_from_user(
            &self,
            asid: u16,
            _user_vaddr: u64,
            dst: &mut [u8],
        ) -> Result<(), FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            dst.fill(0xAA);
            Ok(())
        }

        fn copy_to_user(
            &mut self,
            asid: u16,
            _user_vaddr: u64,
            _src: &[u8],
        ) -> Result<(), FrameError> {
            if asid == 0 || asid > hv_abi::MAX_USER_ASIDS {
                return Err(FrameError::InvalidAsid);
            }
            Ok(())
        }

        fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
            let start = self.ram_offset(gpa, dst.len())?;
            dst.copy_from_slice(&self.ram[start..start + dst.len()]);
            Ok(())
        }

        fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
            let start = self.ram_offset(gpa, src.len())?;
            self.ram[start..start + src.len()].copy_from_slice(src);
            Ok(())
        }

        fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
            let start = self.check_page_gpa(gpa)?;
            self.ram[start..start + PAGE_SIZE as usize].fill(0);
            Ok(())
        }

        fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
            let src = self.check_page_gpa(src_gpa)?;
            let dst = self.check_page_gpa(dst_gpa)?;
            if src == dst {
                return Ok(());
            }
            let len = PAGE_SIZE as usize;
            self.ram.copy_within(src..src + len, dst);
            Ok(())
        }
    }

    struct DummyFrame {
        boot: BootInfo,
        vm: DummyVmSpace,
        dma: DummyDma,
        pending: EventMask,
        masked: bool,
        last_notify: u32,
        last_timer: u64,
        halted: usize,
        last_ack_off: Option<u32>,
    }

    impl VerifiedFrame for DummyFrame {
        type UserSpace = DummyVmSpace;
        type DmaRegion = DummyDma;

        fn boot_info(&self) -> &BootInfo {
            &self.boot
        }

        fn user_space(&self) -> &Self::UserSpace {
            &self.vm
        }

        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            &mut self.vm
        }

        fn dma_region(&self) -> &Self::DmaRegion {
            &self.dma
        }

        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            &mut self.dma
        }

        fn take_pending_events(&mut self) -> EventMask {
            let prev = self.pending;
            self.pending = EventMask::EMPTY;
            prev
        }

        fn set_events_masked(&mut self, masked: bool) {
            self.masked = masked;
        }

        fn dma_notify(&mut self, dev_queue_mask: u32) {
            self.last_notify = dev_queue_mask;
        }

        fn arm_timer(&mut self, deadline_ns: u64) {
            self.last_timer = deadline_ns;
        }

        fn monotonic_ns(&self) -> u64 {
            1_000_000
        }

        fn wall_clock_ns(&self) -> u64 {
            1_700_000_000_000_000_000
        }

        fn halt_until_event(&mut self) {
            self.halted += 1;
        }

        fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
            let encoded = ack.encode()?;
            let tail = self.dma.load_u32_acquire(G2P_TAIL_OFF)?;
            let head = self.dma.load_u32_acquire(G2P_HEAD_OFF)?;
            if head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS as u32 {
                return Err(FrameError::InvalidState);
            }
            let off = snap_ctrl_g2p_slot_offset(head);
            self.dma.write_bytes(off, &encoded)?;
            self.dma
                .store_u32_release(G2P_HEAD_OFF, head.wrapping_add(1))?;
            self.last_ack_off = Some(off as u32);
            Ok(())
        }
    }

    #[test]
    fn event_mask_constants_match_hv_abi() {
        assert_eq!(EventMask::EMPTY.bits(), 0);
        assert!(EventMask::EMPTY.is_empty());
        assert_eq!(EventMask::TIMER.bits(), EV_TIMER);
        assert_eq!(EventMask::VIRTIO_BLK.bits(), EV_VIRTIO_BLK);
        assert_eq!(EventMask::VIRTIO_NET.bits(), EV_VIRTIO_NET);
        assert_eq!(EventMask::SNAP_DOORBELL.bits(), EV_SNAP_DOORBELL);
        assert_eq!(EventMask::VCPU.bits(), EV_VCPU);
        assert_eq!(EventMask::ALL_VALID.bits(), EV_ALL_VALID);
        assert_eq!(
            EventMask::TIMER
                | EventMask::VIRTIO_BLK
                | EventMask::VIRTIO_NET
                | EventMask::SNAP_DOORBELL
                | EventMask::VCPU,
            EventMask::ALL_VALID
        );
    }

    #[test]
    fn event_mask_bitwise_and_validation() {
        assert_eq!(EventMask::from_bits(0), Some(EventMask::EMPTY));
        assert_eq!(
            EventMask::from_bits(EV_ALL_VALID),
            Some(EventMask::ALL_VALID)
        );
        assert_eq!(EventMask::from_bits(EV_ALL_VALID | (1 << 5)), None);
        assert_eq!(EventMask::from_bits(1 << 31), None);

        assert_eq!(
            EventMask::from_bits_truncate(EV_TIMER | (1 << 5) | (1 << 31)),
            EventMask::TIMER
        );

        let mut mask = EventMask::default();
        assert!(mask.is_empty());
        mask.insert(EventMask::TIMER);
        mask |= EventMask::VIRTIO_NET;
        assert!(mask.contains(EventMask::TIMER));
        assert!(mask.contains(EventMask::VIRTIO_NET));
        assert!(!mask.contains(EventMask::VIRTIO_BLK));
        assert_eq!(
            mask.union(EventMask::VIRTIO_BLK),
            EventMask::TIMER | EventMask::VIRTIO_BLK | EventMask::VIRTIO_NET
        );
        assert_eq!(
            mask.intersection(EventMask::VIRTIO_NET | EventMask::SNAP_DOORBELL),
            EventMask::VIRTIO_NET
        );
        mask &= EventMask::TIMER | EventMask::SNAP_DOORBELL;
        assert_eq!(mask, EventMask::TIMER);
        mask.remove(EventMask::TIMER);
        assert!(mask.is_empty());
    }

    #[test]
    fn frame_error_conversions_and_display() {
        assert_eq!(FrameError::from(HvStatus::Enomem), FrameError::NoMemory);
        assert_eq!(FrameError::from(HvStatus::Efault), FrameError::Fault);
        assert_eq!(FrameError::from(HvStatus::Einval), FrameError::InvalidRange);
        assert_eq!(
            FrameError::from(HvStatus::Eperm),
            FrameError::Hypercall(HvStatus::Eperm)
        );
        assert_eq!(
            FrameError::from(HvStatus::Eio),
            FrameError::Hypercall(HvStatus::Eio)
        );
        assert_eq!(
            FrameError::from(HvStatus::Ebusy),
            FrameError::Hypercall(HvStatus::Ebusy)
        );
        assert_eq!(
            FrameError::from(HvStatus::Enosys),
            FrameError::Hypercall(HvStatus::Enosys)
        );
        assert_eq!(
            FrameError::from(SnapCtrlError::NonZeroReserved),
            FrameError::InvalidRecord
        );

        let all = [
            FrameError::Hypercall(HvStatus::Enosys),
            FrameError::OutOfBounds,
            FrameError::Unaligned,
            FrameError::InvalidAsid,
            FrameError::InvalidRange,
            FrameError::Fault,
            FrameError::NoMemory,
            FrameError::InvalidState,
            FrameError::InvalidRecord,
        ];
        for err in all {
            assert!(!err.to_string().is_empty());
        }
        assert_eq!(
            format!("{}", FrameError::Hypercall(HvStatus::Eperm)),
            "hypercall failed: Eperm"
        );
    }

    fn exercise_generic_frame<F: VerifiedFrame>(frame: &mut F) {
        let _ = frame.boot_info();
        let (ram_base, ram_len) = frame.user_space().untyped_ram_range();
        assert_eq!((ram_base, ram_len), (0x0200_0000, 4 * PAGE_SIZE));
        let gpa0 = ram_base;
        let gpa1 = ram_base + PAGE_SIZE;
        assert!(!frame.dma_region().is_empty());

        // Exercise shared-reference DMA writes, aligned atomics, bounds/alignment errors, and fence.
        let dma = frame.dma_region();
        dma.write_bytes(0, &[1, 2, 3, 4]).unwrap();
        let mut buf = [0u8; 4];
        dma.read_bytes(0, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
        assert_eq!(
            dma.read_bytes(usize::MAX, &mut buf),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            dma.write_bytes(dma.len() - 2, &[9, 9, 9, 9]),
            Err(FrameError::OutOfBounds)
        );

        dma.store_u16_release(8, 0xBEEF).unwrap();
        assert_eq!(dma.load_u16_acquire(8), Ok(0xBEEF));
        assert_eq!(dma.load_u16_acquire(9), Err(FrameError::Unaligned));
        assert_eq!(dma.store_u16_release(9, 1), Err(FrameError::Unaligned));

        dma.store_u32_release(12, 0xCAFE_BABE).unwrap();
        assert_eq!(dma.load_u32_acquire(12), Ok(0xCAFE_BABE));
        assert_eq!(dma.load_u32_acquire(14), Err(FrameError::Unaligned));
        assert_eq!(dma.store_u32_release(14, 1), Err(FrameError::Unaligned));
        dma.fence_seq_cst();

        let _ = frame.dma_region_mut().len();

        // Exercise VmSpaceOps untyped RAM accessors (write, read, copy, self-copy, zero, errors).
        let vm = frame.user_space_mut();
        vm.write_untyped(gpa0, b"skyu").unwrap();
        let mut rbuf = [0u8; 4];
        vm.read_untyped(gpa0, &mut rbuf).unwrap();
        assert_eq!(&rbuf, b"skyu");
        assert_eq!(
            vm.read_untyped(ram_base - 1, &mut rbuf),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            vm.write_untyped(ram_base + ram_len - 2, b"abcd"),
            Err(FrameError::OutOfBounds)
        );
        vm.copy_untyped_page(gpa0, gpa1).unwrap();
        vm.read_untyped(gpa1, &mut rbuf).unwrap();
        assert_eq!(&rbuf, b"skyu");
        vm.copy_untyped_page(gpa1, gpa1).unwrap();
        vm.read_untyped(gpa1, &mut rbuf).unwrap();
        assert_eq!(&rbuf, b"skyu");
        vm.zero_untyped_page(gpa1).unwrap();
        vm.read_untyped(gpa1, &mut rbuf).unwrap();
        assert_eq!(rbuf, [0; 4]);
        assert_eq!(vm.zero_untyped_page(gpa1 + 1), Err(FrameError::Unaligned));
        assert_eq!(
            vm.zero_untyped_page(ram_base + ram_len),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            vm.copy_untyped_page(gpa0, gpa1 + 8),
            Err(FrameError::Unaligned)
        );
        assert_eq!(
            vm.copy_untyped_page(ram_base + ram_len, gpa0),
            Err(FrameError::OutOfBounds)
        );

        // Exercise VmSpaceOps MMU and user-execution methods in map -> protect -> run/copy -> unmap order.
        assert_eq!(
            vm.map_untyped(0, 0x1000, gpa0, ProtFlags::READ),
            Err(FrameError::InvalidAsid)
        );
        assert_eq!(
            vm.map_untyped(1, 0x1000, 0, ProtFlags::READ),
            Err(FrameError::OutOfBounds)
        );
        assert_eq!(
            vm.map_untyped(1, 0x1000, gpa0, ProtFlags::NONE),
            Err(FrameError::InvalidRange)
        );
        let p = vm
            .map_untyped(1, 0x1000, gpa0, ProtFlags::READ.union(ProtFlags::WRITE))
            .unwrap();
        assert_eq!(p.done, 1);
        assert_eq!(p.status_code(), Ok(HvStatus::Ok));

        let ops = [MmuOp::map(0x2000, gpa1, ProtFlags::READ); 70];
        let bp = vm.map_batch(1, &ops).unwrap();
        assert_eq!(bp.done, MMU_WORK_BUDGET);
        assert_eq!(bp.status_code(), Ok(HvStatus::Ok));

        let mut ubuf = [0xAA; 4];
        vm.copy_to_user(1, 0x1000, &ubuf).unwrap();

        assert_eq!(
            vm.protect(1, 0x1000, gpa0, ProtFlags::NONE),
            Err(FrameError::InvalidRange)
        );
        let pp = vm.protect(1, 0x1000, gpa0, ProtFlags::READ).unwrap();
        assert_eq!(pp.done, 1);
        assert_eq!(pp.status_code(), Ok(HvStatus::Ok));

        let mut regs = UserRegs {
            rax: 42,
            ..UserRegs::default()
        };
        let exit = vm.run_user(1, &mut regs).unwrap();
        assert_eq!(exit.exit_reason(), Ok(UserExitReason::Syscall));
        assert_eq!(regs.rax, 0);

        ubuf.fill(0);
        vm.copy_from_user(1, 0x1000, &mut ubuf).unwrap();
        assert_eq!(ubuf, [0xAA; 4]);

        let up = vm.unmap(1, 0x1000, 100 * PAGE_SIZE).unwrap();
        assert_eq!(up.done, 0);
        assert_eq!(
            up.resume_vaddr,
            0x1000 + u64::from(MMU_WORK_BUDGET) * PAGE_SIZE
        );

        // Exercise VerifiedFrame methods.
        frame.set_events_masked(true);
        let ev = frame.take_pending_events();
        assert_eq!(ev, EventMask::TIMER | EventMask::VIRTIO_BLK);
        assert!(frame.take_pending_events().is_empty());
        frame.dma_notify(0x03);
        frame.arm_timer(5_000_000);
        assert_eq!(frame.monotonic_ns(), 1_000_000);
        assert_eq!(frame.wall_clock_ns(), 1_700_000_000_000_000_000);
        frame.halt_until_event();

        let ack = SnapAck::committed([0x11; 16], 1, 2, [0x22; 64]);
        frame.ack_snapshot_commit(&ack).unwrap();
    }

    #[test]
    fn dummy_frame_exercises_all_trait_methods() {
        let mut frame = DummyFrame {
            boot: BootInfo::zeroed(),
            vm: DummyVmSpace::new(0x0200_0000, 4 * PAGE_SIZE as usize),
            dma: DummyDma::new(SNAP_CTRL_G2P_DATA.end()),
            pending: EventMask::TIMER | EventMask::VIRTIO_BLK,
            masked: false,
            last_notify: 0,
            last_timer: 0,
            halted: 0,
            last_ack_off: None,
        };

        exercise_generic_frame(&mut frame);

        assert!(frame.masked);
        assert_eq!(frame.last_notify, 0x03);
        assert_eq!(frame.last_timer, 5_000_000);
        assert_eq!(frame.halted, 1);
        assert_eq!(frame.vm.last_batch_len, MMU_WORK_BUDGET as usize);
        assert_eq!(*frame.dma.fences.borrow(), 1);
        assert_eq!(frame.dma.load_u32_acquire(G2P_HEAD_OFF), Ok(1));
        assert_eq!(frame.dma.load_u32_acquire(G2P_TAIL_OFF), Ok(0));
        let ack_off = frame.last_ack_off.unwrap() as usize;
        assert_eq!(ack_off, snap_ctrl_g2p_slot_offset(0));
        let mut raw = [0u8; hv_abi::SNAP_ACK_LEN];
        frame.dma.read_bytes(ack_off, &mut raw).unwrap();
        assert_eq!(
            SnapAck::decode(&raw),
            Ok(SnapAck::committed([0x11; 16], 1, 2, [0x22; 64]))
        );

        // Invalid Skipped payload surfaces as FrameError::InvalidRecord without advancing head.
        let mut bad_ack = SnapAck::skipped([0x33; 16]);
        bad_ack.txg = 99;
        assert_eq!(
            frame.ack_snapshot_commit(&bad_ack),
            Err(FrameError::InvalidRecord)
        );
        assert_eq!(frame.dma.load_u32_acquire(G2P_HEAD_OFF), Ok(1));

        // Ring-full check reads SnapCtrlRingHeader directly as the single source of truth.
        frame
            .dma
            .store_u32_release(G2P_HEAD_OFF, SNAP_CTRL_G2P_SLOTS as u32)
            .unwrap();
        let valid_ack = SnapAck::committed([0x44; 16], 3, 4, [0x55; 64]);
        assert_eq!(
            frame.ack_snapshot_commit(&valid_ack),
            Err(FrameError::InvalidState)
        );
    }
}
