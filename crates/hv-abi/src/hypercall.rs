//! Agent hypercall ABI, `MmuOp`/`MmuProgress` layouts, `UserRegs`/`UserExitInfo`,
//! and the x86-64 `SYSCALL` register calling convention.
//!
//! Settled in `WS04-hv-abi-hypercalls` (design §3.2).

/// Guest-installable leaf page size (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

/// Static kernel-ASID leaf page size (2 MiB).
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// Maximum work units `cvm-hv` performs in a single `MmuUnmap` or `MmuBatch` call.
pub const MMU_WORK_BUDGET: u32 = 64;

/// Exclusive upper bound on guest-installable canonical user virtual addresses (`2^47`).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Reserved ASID for the statically mapped guest kernel (`ostd-hv` + safe OS crates).
pub const KERNEL_ASID: u16 = 0;

/// Maximum number of concurrent user process ASIDs (`1..=MAX_USER_ASIDS`).
pub const MAX_USER_ASIDS: u16 = 63;

/// Maximum number of threads of all user processes together. `cvm-hv` keeps the `XSAVE` state of so
/// many.
pub const MAX_USER_THREADS: usize = 256;

/// Bit mask for `ProtFlags` within [`MmuOp::flags`] (bits `0..3`).
pub const MMU_OP_PROT_MASK: u32 = 0x7;

/// Bit shift for [`MmuOpKind`] within [`MmuOp::flags`] (bits `8..10`).
pub const MMU_OP_KIND_SHIFT: u32 = 8;

/// Bit mask for [`MmuOpKind`] within [`MmuOp::flags`] (bits `8..10`).
pub const MMU_OP_KIND_MASK: u32 = 0x3 << MMU_OP_KIND_SHIFT;

/// Hypercall status codes returned in `RAX` (and stored in [`MmuProgress::status`]).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HvStatus {
    /// Call completed successfully.
    Ok = 0,
    /// Operation not permitted for the calling partition or privilege level.
    Eperm = 1,
    /// Underlying I/O or platform operation failed.
    Eio = 5,
    /// Out of quota or memory (e.g., agent page-table quota exhausted).
    Enomem = 12,
    /// Bad guest physical address or unmapped/inaccessible buffer.
    Efault = 14,
    /// Resource temporarily busy or already in use.
    Ebusy = 16,
    /// Invalid argument, alignment, flag bits, or nonzero reserved register/field.
    Einval = 22,
    /// Unknown or unsupported hypercall number.
    Enosys = 38,
}

impl HvStatus {
    /// Returns the raw `u32` status code.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the zero-extended `u64` status code for return in `RAX`.
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u32> for HvStatus {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Eperm),
            5 => Ok(Self::Eio),
            12 => Ok(Self::Enomem),
            14 => Ok(Self::Efault),
            16 => Ok(Self::Ebusy),
            22 => Ok(Self::Einval),
            38 => Ok(Self::Enosys),
            other => Err(other),
        }
    }
}

impl TryFrom<u64> for HvStatus {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        let raw = u32::try_from(value).map_err(|_| value)?;
        Self::try_from(raw).map_err(|_| value)
    }
}

/// Numeric hypercall identifiers passed in `RAX`.
///
/// Values `0..=9` belong to the agent partition ABI (Partitions `1..=N`).
/// Values `0x0100..` are reserved for the privileged Partition 0 interface (`WS06`).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HvCallNumber {
    MmuMap = 0,
    MmuUnmap = 1,
    MmuBatch = 2,
    RunUserAsid = 3,
    DmaNotify = 4,
    SetTimer = 5,
    PollOrHalt = 6,
    SnapCommitAck = 7,
    StartVcpu = 8,
    InterruptVcpu = 9,
}

impl HvCallNumber {
    /// Returns the raw `u64` hypercall number.
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u64> for HvCallNumber {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::MmuMap),
            1 => Ok(Self::MmuUnmap),
            2 => Ok(Self::MmuBatch),
            3 => Ok(Self::RunUserAsid),
            4 => Ok(Self::DmaNotify),
            5 => Ok(Self::SetTimer),
            6 => Ok(Self::PollOrHalt),
            7 => Ok(Self::SnapCommitAck),
            8 => Ok(Self::StartVcpu),
            9 => Ok(Self::InterruptVcpu),
            other => Err(other),
        }
    }
}

/// Page protection bits for user leaf PTEs (`MmuMap` and `MmuOp.flags`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtFlags(u32);

impl ProtFlags {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);

    const ALL_BITS: u32 = Self::READ.0 | Self::WRITE.0 | Self::EXEC.0;

    /// Constructs `ProtFlags` if no bits outside `READ | WRITE | EXEC` are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_BITS) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw bit representation.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Operation kind encoded in bits `8..10` of [`MmuOp::flags`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MmuOpKind {
    Map = 1,
    Unmap = 2,
    Protect = 3,
}

impl TryFrom<u32> for MmuOpKind {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Map),
            2 => Ok(Self::Unmap),
            3 => Ok(Self::Protect),
            other => Err(other),
        }
    }
}

/// Packs an [`MmuOpKind`] and [`ProtFlags`] into [`MmuOp::flags`].
pub const fn encode_mmu_op_flags(kind: MmuOpKind, prot: ProtFlags) -> u32 {
    ((kind as u32) << MMU_OP_KIND_SHIFT) | prot.bits()
}

/// Decodes [`MmuOp::flags`] into `(MmuOpKind, ProtFlags)`, rejecting nonzero reserved bits,
/// unknown kinds, and unknown protection bits with [`HvStatus::Einval`].
pub fn decode_mmu_op_flags(flags: u32) -> Result<(MmuOpKind, ProtFlags), HvStatus> {
    if (flags & !(MMU_OP_KIND_MASK | MMU_OP_PROT_MASK)) != 0 {
        return Err(HvStatus::Einval);
    }
    let raw_kind = (flags & MMU_OP_KIND_MASK) >> MMU_OP_KIND_SHIFT;
    let kind = MmuOpKind::try_from(raw_kind).map_err(|_| HvStatus::Einval)?;
    let prot = ProtFlags::from_bits(flags & MMU_OP_PROT_MASK).ok_or(HvStatus::Einval)?;
    Ok((kind, prot))
}

/// Single-page MMU operation staged in `[STATIC_DMA_ARENA]` for `MmuBatch`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmuOp {
    /// 4 KiB-aligned user virtual address strictly below [`USER_VA_LIMIT`].
    pub vaddr: u64,
    /// Target 4 KiB-aligned GPA for `Map`/`Protect`; must be `0` for `Unmap`.
    pub gpa: u64,
    /// Encoded [`MmuOpKind`] (bits `8..10`) and [`ProtFlags`] (bits `0..3`).
    pub flags: u32,
    /// Reserved padding; must be `0`.
    pub pad: u32,
}

impl MmuOp {
    /// Builds a `Map` operation for a single 4 KiB page.
    pub const fn map(vaddr: u64, gpa: u64, prot: ProtFlags) -> Self {
        Self {
            vaddr,
            gpa,
            flags: encode_mmu_op_flags(MmuOpKind::Map, prot),
            pad: 0,
        }
    }

    /// Builds an `Unmap` operation for a single 4 KiB page.
    pub const fn unmap(vaddr: u64) -> Self {
        Self {
            vaddr,
            gpa: 0,
            flags: encode_mmu_op_flags(MmuOpKind::Unmap, ProtFlags::NONE),
            pad: 0,
        }
    }

    /// Builds a `Protect` operation for a single 4 KiB page.
    pub const fn protect(vaddr: u64, gpa: u64, prot: ProtFlags) -> Self {
        Self {
            vaddr,
            gpa,
            flags: encode_mmu_op_flags(MmuOpKind::Protect, prot),
            pad: 0,
        }
    }

    /// Validates all ABI-level invariants of this operation.
    ///
    /// Hypervisors still verify `gpa < part.ram_len` against the calling partition's static slice
    /// after copying the batch out of shared DMA memory.
    pub fn validate(&self) -> Result<(), HvStatus> {
        if self.pad != 0 {
            return Err(HvStatus::Einval);
        }
        let (kind, prot) = decode_mmu_op_flags(self.flags)?;
        if (self.vaddr & (PAGE_SIZE - 1)) != 0 || self.vaddr >= USER_VA_LIMIT {
            return Err(HvStatus::Einval);
        }
        match kind {
            MmuOpKind::Unmap => {
                if self.gpa != 0 || prot != ProtFlags::NONE {
                    return Err(HvStatus::Einval);
                }
            }
            MmuOpKind::Map | MmuOpKind::Protect => {
                if (self.gpa & (PAGE_SIZE - 1)) != 0 {
                    return Err(HvStatus::Einval);
                }
            }
        }
        Ok(())
    }
}

/// Progress and terminal status returned by `MmuMap`, `MmuUnmap`, and `MmuBatch`.
///
/// Per-call field values (design §3.2):
/// - `MmuMap`: `done = 1` on [`HvStatus::Ok`] (`0` on error), `resume_vaddr = 0`.
/// - `MmuBatch`: `done` = count of ops `[0, done)` applied before completion or stopping error,
///   `resume_vaddr = 0`.
/// - `MmuUnmap`: `done = 0`, `resume_vaddr` = first unprocessed virtual address (`vaddr + len`
///   when complete; `0` on pre-scan `EINVAL` when no range scanning occurred).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmuProgress {
    /// Count of applied pages/ops for `MmuMap`/`MmuBatch`; `0` for `MmuUnmap`.
    pub done: u32,
    /// Raw [`HvStatus`] code (`Ok`, or the error that stopped the call).
    pub status: u32,
    /// First unprocessed virtual address for `MmuUnmap` (`0` for `MmuMap`/`MmuBatch` or pre-scan `EINVAL`).
    pub resume_vaddr: u64,
}

impl MmuProgress {
    /// Validates and returns the typed [`HvStatus`].
    pub fn status_code(&self) -> Result<HvStatus, u32> {
        HvStatus::try_from(self.status)
    }

    /// Packs this progress record into the MMU return registers `[rax, rdx, rsi]`:
    /// - `rax`: `status` zero-extended to `u64`
    /// - `rdx`: `done` zero-extended to `u64`
    /// - `rsi`: `resume_vaddr`
    pub const fn encode_regs(&self) -> [u64; 3] {
        [self.status as u64, self.done as u64, self.resume_vaddr]
    }

    /// Decodes MMU return registers `[rax, rdx, rsi]` into an [`MmuProgress`].
    ///
    /// Rejects nonzero upper 32 bits in `rax` or `rdx`, and unknown [`HvStatus`] codes in `rax`,
    /// with [`HvStatus::Einval`].
    pub fn decode_regs(regs: [u64; 3]) -> Result<Self, HvStatus> {
        let [rax, rdx, rsi] = regs;
        let status = HvStatus::try_from(rax).map_err(|_| HvStatus::Einval)?;
        let done = narrow_u32(rdx)?;
        Ok(Self {
            done,
            status: status.as_u32(),
            resume_vaddr: rsi,
        })
    }
}

/// The 8 agent-facing hypercalls (design §3.2).
///
/// # x86-64 `SYSCALL` Register Convention
///
/// Inputs (never uses `RCX` or `R11`):
/// - `RAX`: call number ([`HvCallNumber`])
/// - `RDI`: `arg0`
/// - `RSI`: `arg1`
/// - `RDX`: `arg2`
/// - `R10`: `arg3`
///
/// Narrow arguments (`u16`/`u32`) are zero-extended; nonzero upper bits are rejected with
/// [`HvStatus::Einval`]. Unused argument registers must be zero (nonzero rejected with
/// [`HvStatus::Einval`]).
///
/// Outputs:
/// - `RAX`: [`HvStatus`] zero-extended to `u64` (upper 32 bits are `0`)
/// - MMU calls (`MmuMap`, `MmuUnmap`, `MmuBatch`): `RDX = MmuProgress.done as u64` (upper 32 bits
///   `0`), `RSI = MmuProgress.resume_vaddr`; see [`MmuProgress`] for per-call values
/// - `RunUserAsid`: **only when `RAX == HvStatus::Ok`**, `RDX = (exit_reason as u64) | ((vector as u64) << 32)`,
///   `RSI = fault_addr`, `RDI = error_code`, and guest [`UserRegs`] is updated in place at
///   `regs_gpa`. On any error (`RAX != HvStatus::Ok`), `RDX = RSI = RDI = 0` and `UserRegs` is
///   untouched; callers must check `RAX` before interpreting `RDX` since `UserExitReason::Syscall == 0`.
///
/// Clobbers: `RCX`, `R11` (hardware), and caller-saved `RAX, RDI, RSI, RDX, R8, R9, R10`
/// (unused caller-saved outputs are zeroed by `cvm-hv`). `RBX, RBP, R12..R15, RSP` are preserved.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvCall {
    /// Install or update a single 4 KiB leaf PTE in user `asid` (`1..=MAX_USER_ASIDS`).
    MmuMap {
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    } = 0,

    /// Unmap `[vaddr, vaddr + len)` in user `asid`, spending at most [`MMU_WORK_BUDGET`] units.
    MmuUnmap { asid: u16, vaddr: u64, len: u64 } = 1,

    /// Apply up to [`MMU_WORK_BUDGET`] one-page [`MmuOp`] entries from `[STATIC_DMA_ARENA]`.
    MmuBatch {
        asid: u16,
        batch_dma_off: u32,
        count: u16,
    } = 2,

    /// Switch `CR3` to user `asid` and resume execution using [`UserRegs`] at `regs_gpa`.
    RunUserAsid { asid: u16, regs_gpa: u64 } = 3,

    /// Bitmask doorbell notifying Partition 0 of queued virtio descriptors.
    DmaNotify { dev_queue_mask: u32 } = 4,

    /// Arm this partition's monotonic guest timer (`EV_TIMER`).
    SetTimer { deadline_ns: u64 } = 5,

    /// Yield vCPU until `VcpuSharedState.pending_events != 0` or the timer deadline expires.
    PollOrHalt = 6,

    /// Signal Partition 0 that a snapshot TXG is durable and held at `ack_dma_off`.
    SnapCommitAck { ack_dma_off: u32 } = 7,

    /// Start vCPU `vcpu` of this partition at `entry` in `asid = 0`, with `stack` in `rsp` and
    /// `arg` in `rdi`. Each vCPU starts once; vCPU 0 runs from the beginning.
    StartVcpu {
        vcpu: u16,
        entry: u64,
        stack: u64,
        arg: u64,
    } = 8,

    /// Send [`EV_VCPU`](crate::EV_VCPU) to vCPU `vcpu` of this partition, which wakes it or stops
    /// its user code.
    InterruptVcpu { vcpu: u16 } = 9,
}

impl HvCall {
    /// Returns the numeric hypercall identifier for this call.
    pub const fn number(&self) -> HvCallNumber {
        match self {
            Self::MmuMap { .. } => HvCallNumber::MmuMap,
            Self::MmuUnmap { .. } => HvCallNumber::MmuUnmap,
            Self::MmuBatch { .. } => HvCallNumber::MmuBatch,
            Self::RunUserAsid { .. } => HvCallNumber::RunUserAsid,
            Self::DmaNotify { .. } => HvCallNumber::DmaNotify,
            Self::SetTimer { .. } => HvCallNumber::SetTimer,
            Self::PollOrHalt => HvCallNumber::PollOrHalt,
            Self::SnapCommitAck { .. } => HvCallNumber::SnapCommitAck,
            Self::StartVcpu { .. } => HvCallNumber::StartVcpu,
            Self::InterruptVcpu { .. } => HvCallNumber::InterruptVcpu,
        }
    }

    /// Encodes this hypercall into `[rax, rdi, rsi, rdx, r10]`.
    pub const fn to_raw_regs(&self) -> [u64; 5] {
        match *self {
            Self::MmuMap {
                asid,
                vaddr,
                gpa,
                prot,
            } => [
                HvCallNumber::MmuMap as u64,
                asid as u64,
                vaddr,
                gpa,
                prot.bits() as u64,
            ],
            Self::MmuUnmap { asid, vaddr, len } => {
                [HvCallNumber::MmuUnmap as u64, asid as u64, vaddr, len, 0]
            }
            Self::MmuBatch {
                asid,
                batch_dma_off,
                count,
            } => [
                HvCallNumber::MmuBatch as u64,
                asid as u64,
                batch_dma_off as u64,
                count as u64,
                0,
            ],
            Self::RunUserAsid { asid, regs_gpa } => [
                HvCallNumber::RunUserAsid as u64,
                asid as u64,
                regs_gpa,
                0,
                0,
            ],
            Self::DmaNotify { dev_queue_mask } => [
                HvCallNumber::DmaNotify as u64,
                dev_queue_mask as u64,
                0,
                0,
                0,
            ],
            Self::SetTimer { deadline_ns } => [HvCallNumber::SetTimer as u64, deadline_ns, 0, 0, 0],
            Self::PollOrHalt => [HvCallNumber::PollOrHalt as u64, 0, 0, 0, 0],
            Self::SnapCommitAck { ack_dma_off } => [
                HvCallNumber::SnapCommitAck as u64,
                ack_dma_off as u64,
                0,
                0,
                0,
            ],
            Self::StartVcpu {
                vcpu,
                entry,
                stack,
                arg,
            } => [
                HvCallNumber::StartVcpu as u64,
                vcpu as u64,
                entry,
                stack,
                arg,
            ],
            Self::InterruptVcpu { vcpu } => {
                [HvCallNumber::InterruptVcpu as u64, vcpu as u64, 0, 0, 0]
            }
        }
    }

    /// Decodes `[rax, rdi, rsi, rdx, r10]` into an [`HvCall`].
    ///
    /// Performs ABI framing checks only:
    /// - Unknown call numbers return [`HvStatus::Enosys`].
    /// - Nonzero upper bits in `u16`/`u32` arguments return [`HvStatus::Einval`].
    /// - Nonzero unused argument registers return [`HvStatus::Einval`].
    /// - Invalid [`ProtFlags`] bits in `MmuMap` return [`HvStatus::Einval`].
    ///
    /// Semantic checks (e.g., rejecting `asid == 0`, `asid > MAX_USER_ASIDS`, `count > 64`,
    /// or `gpa >= part.ram_len`) are performed by the hypervisor dispatcher.
    pub fn from_raw_regs(regs: [u64; 5]) -> Result<Self, HvStatus> {
        let [rax, rdi, rsi, rdx, r10] = regs;
        let nr = HvCallNumber::try_from(rax).map_err(|_| HvStatus::Enosys)?;
        match nr {
            HvCallNumber::MmuMap => {
                let asid = narrow_u16(rdi)?;
                let raw_prot = narrow_u32(r10)?;
                let prot = ProtFlags::from_bits(raw_prot).ok_or(HvStatus::Einval)?;
                Ok(Self::MmuMap {
                    asid,
                    vaddr: rsi,
                    gpa: rdx,
                    prot,
                })
            }
            HvCallNumber::MmuUnmap => {
                let asid = narrow_u16(rdi)?;
                expect_zero(r10)?;
                Ok(Self::MmuUnmap {
                    asid,
                    vaddr: rsi,
                    len: rdx,
                })
            }
            HvCallNumber::MmuBatch => {
                let asid = narrow_u16(rdi)?;
                let batch_dma_off = narrow_u32(rsi)?;
                let count = narrow_u16(rdx)?;
                expect_zero(r10)?;
                Ok(Self::MmuBatch {
                    asid,
                    batch_dma_off,
                    count,
                })
            }
            HvCallNumber::RunUserAsid => {
                let asid = narrow_u16(rdi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::RunUserAsid {
                    asid,
                    regs_gpa: rsi,
                })
            }
            HvCallNumber::DmaNotify => {
                let dev_queue_mask = narrow_u32(rdi)?;
                expect_zero(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::DmaNotify { dev_queue_mask })
            }
            HvCallNumber::SetTimer => {
                expect_zero(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::SetTimer { deadline_ns: rdi })
            }
            HvCallNumber::PollOrHalt => {
                expect_zero(rdi)?;
                expect_zero(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::PollOrHalt)
            }
            HvCallNumber::SnapCommitAck => {
                let ack_dma_off = narrow_u32(rdi)?;
                expect_zero(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::SnapCommitAck { ack_dma_off })
            }
            HvCallNumber::StartVcpu => Ok(Self::StartVcpu {
                vcpu: narrow_u16(rdi)?,
                entry: rsi,
                stack: rdx,
                arg: r10,
            }),
            HvCallNumber::InterruptVcpu => {
                let vcpu = narrow_u16(rdi)?;
                expect_zero(rsi)?;
                expect_zero(rdx)?;
                expect_zero(r10)?;
                Ok(Self::InterruptVcpu { vcpu })
            }
        }
    }
}

fn narrow_u16(val: u64) -> Result<u16, HvStatus> {
    u16::try_from(val).map_err(|_| HvStatus::Einval)
}

fn narrow_u32(val: u64) -> Result<u32, HvStatus> {
    u32::try_from(val).map_err(|_| HvStatus::Einval)
}

fn expect_zero(val: u64) -> Result<(), HvStatus> {
    if val == 0 {
        Ok(())
    } else {
        Err(HvStatus::Einval)
    }
}

/// Guest user-mode register frame read and updated in place at `regs_gpa` by `RunUserAsid`.
///
/// Contains all 16 x86-64 GPRs plus `rip`, `rflags`, `fs_base`, and `gs_base` (160 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

/// Reason a `RunUserAsid` invocation returned to the guest kernel (`asid = 0`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UserExitReason {
    /// User mode executed `SYSCALL`.
    Syscall = 0,
    /// User mode raised `#PF` (vector 14); `fault_addr` holds `CR2` and `error_code` the CPU code.
    PageFault = 1,
    /// User mode raised another architectural exception; `vector` holds the vector number.
    Exception = 2,
    /// An unmasked bit in `VcpuSharedState.pending_events` interrupted or preempted entry.
    PendingEvent = 3,
}

impl TryFrom<u32> for UserExitReason {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Syscall),
            1 => Ok(Self::PageFault),
            2 => Ok(Self::Exception),
            3 => Ok(Self::PendingEvent),
            other => Err(other),
        }
    }
}

/// Exit metadata returned by `RunUserAsid` alongside the updated [`UserRegs`] frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserExitInfo {
    /// Raw [`UserExitReason`] code (`0..=3`).
    pub reason: u32,
    /// Architectural exception vector (meaningful for `PageFault` / `Exception`; `0` otherwise).
    pub vector: u32,
    /// Faulting linear address (`CR2`) for `PageFault`; `0` otherwise.
    pub fault_addr: u64,
    /// CPU-pushed error code for exceptions that supply one; `0` otherwise.
    pub error_code: u64,
}

impl UserExitInfo {
    /// Validates and returns the typed [`UserExitReason`].
    pub fn exit_reason(&self) -> Result<UserExitReason, u32> {
        UserExitReason::try_from(self.reason)
    }

    /// Packs this exit record into the `RunUserAsid` output registers `[rdi, rsi, rdx]`:
    /// - `rdi`: `error_code`
    /// - `rsi`: `fault_addr`
    /// - `rdx`: `(reason as u64) | ((vector as u64) << 32)`
    pub const fn encode_regs(&self) -> [u64; 3] {
        [
            self.error_code,
            self.fault_addr,
            (self.reason as u64) | ((self.vector as u64) << 32),
        ]
    }

    /// Decodes `RunUserAsid` output registers `[rdi, rsi, rdx]` into a [`UserExitInfo`].
    ///
    /// Returns [`HvStatus::Einval`] if the low 32 bits of `rdx` do not match a valid
    /// [`UserExitReason`].
    pub fn decode_regs(regs: [u64; 3]) -> Result<Self, HvStatus> {
        let [error_code, fault_addr, packed] = regs;
        let reason = packed as u32;
        let vector = (packed >> 32) as u32;
        UserExitReason::try_from(reason).map_err(|_| HvStatus::Einval)?;
        Ok(Self {
            reason,
            vector,
            fault_addr,
            error_code,
        })
    }
}

/// Mask for the 61-bit task XSAVE context ID carried in `R10` on `RunUserAsid`.
///
/// Bits `61..=63` carry control flags ([`RUN_USER_XSAVE_SYNC_WRITE_BIT`],
/// [`RUN_USER_XSAVE_SYNC_READ_BIT`], and [`RUN_USER_XSAVE_RESET_BIT`]).
pub const RUN_USER_XSAVE_CTX_ID_MASK: u64 = 0x1FFF_FFFF_FFFF_FFFF;
/// `R10` bit 63: reset `ctx_id`'s saved XSAVE slot to clean architectural defaults before entry
/// (used after `execve`).
pub const RUN_USER_XSAVE_RESET_BIT: u64 = 1u64 << 63;
/// `R10` bit 62: synchronous XSAVE read (`asid == 0`, copies `ctx_id`'s slot to guest buffer `rsi`).
pub const RUN_USER_XSAVE_SYNC_READ_BIT: u64 = 1u64 << 62;
/// `R10` bit 61: synchronous XSAVE write (`asid == 0`, validates & writes guest buffer `rsi` to `ctx_id`).
pub const RUN_USER_XSAVE_SYNC_WRITE_BIT: u64 = 1u64 << 61;
/// Bit shift packing `clone_parent_id` into the high 32 bits of `R9`.
pub const RUN_USER_XSAVE_CLONE_SHIFT: u32 = 32;
/// Mask extracting each 32-bit context ID from `R9` (`(parent << 32) | child`).
pub const RUN_USER_XSAVE_CLONE_MASK: u64 = 0xFFFF_FFFF;
/// Fixed 64-byte-aligned byte count transferred by [`RunUserXsaveSyncOp`]
/// (512 FXSAVE + 64 XSAVE header + 256 YMM_Hi128; fits both SSE and AVX).
pub const XSAVE_SYNC_BYTES: usize = 832;

/// Combined mask of the two synchronous XSAVE sync bits in `R10`.
const RUN_USER_XSAVE_SYNC_MASK: u64 = RUN_USER_XSAVE_SYNC_READ_BIT | RUN_USER_XSAVE_SYNC_WRITE_BIT;

/// Typed per-task XSAVE context tags passed in auxiliary registers `(r10, r8, r9)` on normal
/// `HvCallNumber::RunUserAsid` (`asid >= 1`) entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunUserXsaveTag {
    /// Active task context ID (`0` = legacy clean slot 0).
    pub ctx_id: u64,
    /// Reset `ctx_id`'s slot to clean architectural defaults before user entry (`execve`).
    pub reset: bool,
    /// Optional dead context ID to reclaim (`0` = none), carried in `r8`.
    pub free_ctx_id: u64,
    /// Optional parent context ID to eagerly clone before release/resume (`0` = none), high 32 of `r9`.
    pub clone_parent_id: u64,
    /// Optional child context ID receiving the cloned state (`0` = none), low 32 of `r9`.
    pub clone_child_id: u64,
}

impl RunUserXsaveTag {
    /// Encodes this tag into `(r10, r8, r9)`.
    pub const fn encode_r10_r8_r9(self) -> (u64, u64, u64) {
        let id = self.ctx_id & RUN_USER_XSAVE_CTX_ID_MASK;
        let r10 = if self.reset {
            id | RUN_USER_XSAVE_RESET_BIT
        } else {
            id
        };
        let r8 = self.free_ctx_id;
        let r9 = if self.clone_parent_id != 0 && self.clone_child_id != 0 {
            ((self.clone_parent_id & RUN_USER_XSAVE_CLONE_MASK) << RUN_USER_XSAVE_CLONE_SHIFT)
                | (self.clone_child_id & RUN_USER_XSAVE_CLONE_MASK)
        } else {
            0
        };
        (r10, r8, r9)
    }

    /// Decodes `(r10, r8, r9)` for a normal `RunUserAsid` entry.
    ///
    /// Rejects either synchronous sync bit ([`RUN_USER_XSAVE_SYNC_READ_BIT`] /
    /// [`RUN_USER_XSAVE_SYNC_WRITE_BIT`]) with [`HvStatus::Einval`].
    pub const fn decode_r10_r8_r9(r10: u64, r8: u64, r9: u64) -> Result<Self, HvStatus> {
        if (r10 & RUN_USER_XSAVE_SYNC_MASK) != 0 {
            return Err(HvStatus::Einval);
        }
        let reset = (r10 & RUN_USER_XSAVE_RESET_BIT) != 0;
        let ctx_id = r10 & RUN_USER_XSAVE_CTX_ID_MASK;
        let clone_parent_id = (r9 >> RUN_USER_XSAVE_CLONE_SHIFT) & RUN_USER_XSAVE_CLONE_MASK;
        let clone_child_id = r9 & RUN_USER_XSAVE_CLONE_MASK;
        Ok(Self {
            ctx_id,
            reset,
            free_ctx_id: r8,
            clone_parent_id,
            clone_child_id,
        })
    }

    /// The value of `R10` that frees and clones state (`r8` and `r9`) without running user code.
    ///
    /// With several vCPUs, the guest kernel has to do that before it lets another vCPU run the
    /// threads.
    pub const UPDATE_R10: u64 = RUN_USER_XSAVE_SYNC_MASK;

    /// Decodes a call with [`Self::UPDATE_R10`], `RDI = KERNEL_ASID (0)` and `RSI = RDX = 0`.
    ///
    /// Returns `Ok(None)` if this is another call.
    pub const fn decode_update(
        rax: u64,
        rdi: u64,
        rsi: u64,
        rdx: u64,
        r10: u64,
        r8: u64,
        r9: u64,
    ) -> Result<Option<Self>, HvStatus> {
        if rax != HvCallNumber::RunUserAsid as u64 || r10 != Self::UPDATE_R10 {
            return Ok(None);
        }
        if rdi != KERNEL_ASID as u64 || rsi != 0 || rdx != 0 {
            return Err(HvStatus::Einval);
        }
        match Self::decode_r10_r8_r9(0, r8, r9) {
            Ok(tag) => Ok(Some(tag)),
            Err(status) => Err(status),
        }
    }
}

/// Synchronous kernel-to-hypervisor XSAVE buffer transfer invoked via
/// `RAX = HvCallNumber::RunUserAsid`, `RDI = KERNEL_ASID (0)`, `RSI = buf_gpa`, `RDX = 0`,
/// `R10 = encode_r10()`, `R8 = 0`, `R9 = 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunUserXsaveSyncOp {
    /// Copies `ctx_id`'s saved XSAVE area (`XSAVE_SYNC_BYTES` bytes) into guest buffer `rsi`.
    Read { ctx_id: u64 },
    /// Validates and writes guest buffer `rsi` (`XSAVE_SYNC_BYTES` bytes) into `ctx_id`'s slot.
    Write { ctx_id: u64 },
}

impl RunUserXsaveSyncOp {
    /// Encodes the sync flag and context ID into `R10`.
    pub const fn encode_r10(self) -> u64 {
        match self {
            Self::Read { ctx_id } => {
                (ctx_id & RUN_USER_XSAVE_CTX_ID_MASK) | RUN_USER_XSAVE_SYNC_READ_BIT
            }
            Self::Write { ctx_id } => {
                (ctx_id & RUN_USER_XSAVE_CTX_ID_MASK) | RUN_USER_XSAVE_SYNC_WRITE_BIT
            }
        }
    }

    /// Returns the targeted context ID.
    pub const fn ctx_id(self) -> u64 {
        match self {
            Self::Read { ctx_id } | Self::Write { ctx_id } => ctx_id,
        }
    }

    /// Strictly decodes raw hypercall registers `(rax, rdi, rsi, rdx, r10, r8, r9)` into
    /// `Ok(Some((op, buf_gpa)))` if this is a valid XSAVE sync request, `Ok(None)` if this is
    /// not a sync request (so callers fall through to normal `HvCall::from_raw_regs` dispatch,
    /// where `asid == 0, r10 == 0` still returns `HvStatus::Einval`), or `Err(HvStatus::Einval)`
    /// if a sync bit is set with malformed arguments.
    pub const fn decode_regs(
        rax: u64,
        rdi: u64,
        rsi: u64,
        rdx: u64,
        r10: u64,
        r8: u64,
        r9: u64,
    ) -> Result<Option<(Self, u64)>, HvStatus> {
        let sync_bits = r10 & RUN_USER_XSAVE_SYNC_MASK;
        if rax != HvCallNumber::RunUserAsid as u64 || rdi != KERNEL_ASID as u64 || sync_bits == 0 {
            return Ok(None);
        }
        // Require exactly one sync bit, RESET == 0, unused regs == 0, nonzero ctx_id, and
        // nonzero 64-byte-aligned buffer GPA.
        if sync_bits == RUN_USER_XSAVE_SYNC_MASK
            || (r10 & RUN_USER_XSAVE_RESET_BIT) != 0
            || rdx != 0
            || r8 != 0
            || r9 != 0
            || rsi == 0
            || (rsi & 63) != 0
        {
            return Err(HvStatus::Einval);
        }
        let ctx_id = r10 & RUN_USER_XSAVE_CTX_ID_MASK;
        if ctx_id == 0 {
            return Err(HvStatus::Einval);
        }
        let op = if sync_bits == RUN_USER_XSAVE_SYNC_READ_BIT {
            Self::Read { ctx_id }
        } else {
            Self::Write { ctx_id }
        };
        Ok(Some((op, rsi)))
    }
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(LARGE_PAGE_SIZE, 2 * 1024 * 1024);
        assert_eq!(MMU_WORK_BUDGET, 64);
        assert_eq!(USER_VA_LIMIT, 1u64 << 47);
        assert_eq!(KERNEL_ASID, 0);
        assert_eq!(MAX_USER_ASIDS, 63);
        assert_eq!(MMU_OP_PROT_MASK, 0x7);
        assert_eq!(MMU_OP_KIND_SHIFT, 8);
        assert_eq!(MMU_OP_KIND_MASK, 0x300);
    }

    #[test]
    fn layout_mmu_op() {
        assert_eq!(size_of::<MmuOp>(), 24);
        assert_eq!(align_of::<MmuOp>(), 8);
        assert_eq!(offset_of!(MmuOp, vaddr), 0);
        assert_eq!(offset_of!(MmuOp, gpa), 8);
        assert_eq!(offset_of!(MmuOp, flags), 16);
        assert_eq!(offset_of!(MmuOp, pad), 20);
    }

    #[test]
    fn layout_mmu_progress() {
        assert_eq!(size_of::<MmuProgress>(), 16);
        assert_eq!(align_of::<MmuProgress>(), 8);
        assert_eq!(offset_of!(MmuProgress, done), 0);
        assert_eq!(offset_of!(MmuProgress, status), 4);
        assert_eq!(offset_of!(MmuProgress, resume_vaddr), 8);
    }

    #[test]
    fn layout_user_regs() {
        assert_eq!(size_of::<UserRegs>(), 160);
        assert_eq!(align_of::<UserRegs>(), 8);
        assert_eq!(offset_of!(UserRegs, rax), 0);
        assert_eq!(offset_of!(UserRegs, rbx), 8);
        assert_eq!(offset_of!(UserRegs, rcx), 16);
        assert_eq!(offset_of!(UserRegs, rdx), 24);
        assert_eq!(offset_of!(UserRegs, rsi), 32);
        assert_eq!(offset_of!(UserRegs, rdi), 40);
        assert_eq!(offset_of!(UserRegs, rbp), 48);
        assert_eq!(offset_of!(UserRegs, rsp), 56);
        assert_eq!(offset_of!(UserRegs, r8), 64);
        assert_eq!(offset_of!(UserRegs, r9), 72);
        assert_eq!(offset_of!(UserRegs, r10), 80);
        assert_eq!(offset_of!(UserRegs, r11), 88);
        assert_eq!(offset_of!(UserRegs, r12), 96);
        assert_eq!(offset_of!(UserRegs, r13), 104);
        assert_eq!(offset_of!(UserRegs, r14), 112);
        assert_eq!(offset_of!(UserRegs, r15), 120);
        assert_eq!(offset_of!(UserRegs, rip), 128);
        assert_eq!(offset_of!(UserRegs, rflags), 136);
        assert_eq!(offset_of!(UserRegs, fs_base), 144);
        assert_eq!(offset_of!(UserRegs, gs_base), 152);
    }

    #[test]
    fn layout_user_exit_info() {
        assert_eq!(size_of::<UserExitInfo>(), 24);
        assert_eq!(align_of::<UserExitInfo>(), 8);
        assert_eq!(offset_of!(UserExitInfo, reason), 0);
        assert_eq!(offset_of!(UserExitInfo, vector), 4);
        assert_eq!(offset_of!(UserExitInfo, fault_addr), 8);
        assert_eq!(offset_of!(UserExitInfo, error_code), 16);
        assert_eq!(size_of::<ProtFlags>(), 4);
        assert_eq!(align_of::<ProtFlags>(), 4);
    }

    #[test]
    fn status_try_from_round_trip() {
        let all = [
            (HvStatus::Ok, 0),
            (HvStatus::Eperm, 1),
            (HvStatus::Eio, 5),
            (HvStatus::Enomem, 12),
            (HvStatus::Efault, 14),
            (HvStatus::Ebusy, 16),
            (HvStatus::Einval, 22),
            (HvStatus::Enosys, 38),
        ];
        for (status, raw) in all {
            assert_eq!(status.as_u32(), raw);
            assert_eq!(status.as_u64(), u64::from(raw));
            assert_eq!(HvStatus::try_from(raw), Ok(status));
            assert_eq!(HvStatus::try_from(u64::from(raw)), Ok(status));
            assert_eq!(
                HvStatus::try_from(u64::from(raw) | (1u64 << 32)),
                Err(u64::from(raw) | (1u64 << 32))
            );
        }
        assert_eq!(HvStatus::try_from(2u32), Err(2u32));
        assert_eq!(HvStatus::try_from(99u32), Err(99u32));
        assert_eq!(HvStatus::try_from(2u64), Err(2u64));
        assert_eq!(HvStatus::try_from(u64::MAX), Err(u64::MAX));
    }

    #[test]
    fn call_number_try_from_round_trip() {
        let all = [
            (HvCallNumber::MmuMap, 0),
            (HvCallNumber::MmuUnmap, 1),
            (HvCallNumber::MmuBatch, 2),
            (HvCallNumber::RunUserAsid, 3),
            (HvCallNumber::DmaNotify, 4),
            (HvCallNumber::SetTimer, 5),
            (HvCallNumber::PollOrHalt, 6),
            (HvCallNumber::SnapCommitAck, 7),
            (HvCallNumber::StartVcpu, 8),
            (HvCallNumber::InterruptVcpu, 9),
        ];
        for (nr, raw) in all {
            assert_eq!(nr.as_u64(), raw);
            assert_eq!(HvCallNumber::try_from(raw), Ok(nr));
        }
        assert_eq!(HvCallNumber::try_from(10), Err(10));
        assert_eq!(HvCallNumber::try_from(0x0100), Err(0x0100));
        assert_eq!(HvCallNumber::try_from(u64::MAX), Err(u64::MAX));
    }

    #[test]
    fn prot_flags_ops() {
        assert_eq!(ProtFlags::NONE.bits(), 0);
        assert_eq!(ProtFlags::READ.bits(), 1);
        assert_eq!(ProtFlags::WRITE.bits(), 2);
        assert_eq!(ProtFlags::EXEC.bits(), 4);

        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        assert!(rw.contains(ProtFlags::READ));
        assert!(rw.contains(ProtFlags::WRITE));
        assert!(!rw.contains(ProtFlags::EXEC));
        assert!(rw.contains(ProtFlags::NONE));
        assert_eq!(ProtFlags::from_bits(rw.bits()), Some(rw));
        assert_eq!(ProtFlags::from_bits(0x7), Some(rw.union(ProtFlags::EXEC)));
        assert_eq!(ProtFlags::from_bits(1 << 3), None);
        assert_eq!(ProtFlags::from_bits(u32::MAX), None);
    }

    #[test]
    fn mmu_op_flags_encode_decode() {
        for kind in [MmuOpKind::Map, MmuOpKind::Unmap, MmuOpKind::Protect] {
            for raw_prot in 0..=7u32 {
                let prot = ProtFlags::from_bits(raw_prot).unwrap();
                let flags = encode_mmu_op_flags(kind, prot);
                assert_eq!(decode_mmu_op_flags(flags), Ok((kind, prot)));
            }
        }
        // Kind == 0 is invalid.
        assert_eq!(decode_mmu_op_flags(0), Err(HvStatus::Einval));
        assert_eq!(
            decode_mmu_op_flags(ProtFlags::READ.bits()),
            Err(HvStatus::Einval)
        );
        // Invalid prot bit (bit 3) and reserved bits.
        assert_eq!(
            decode_mmu_op_flags((1 << MMU_OP_KIND_SHIFT) | (1 << 3)),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            decode_mmu_op_flags((1 << MMU_OP_KIND_SHIFT) | (1 << 10)),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            decode_mmu_op_flags((1 << MMU_OP_KIND_SHIFT) | (1 << 31)),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn mmu_op_validation() {
        let map_ok = MmuOp::map(0x4000, 0x20_0000, ProtFlags::READ.union(ProtFlags::EXEC));
        assert_eq!(map_ok.validate(), Ok(()));

        let unmap_ok = MmuOp::unmap(0x4000);
        assert_eq!(unmap_ok.validate(), Ok(()));

        let protect_ok = MmuOp::protect(USER_VA_LIMIT - PAGE_SIZE, 0x30_0000, ProtFlags::NONE);
        assert_eq!(protect_ok.validate(), Ok(()));

        // Nonzero pad.
        let mut bad = map_ok;
        bad.pad = 1;
        assert_eq!(bad.validate(), Err(HvStatus::Einval));

        // Unaligned vaddr and vaddr at/above USER_VA_LIMIT.
        assert_eq!(
            MmuOp::map(0x4001, 0x20_0000, ProtFlags::READ).validate(),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            MmuOp::map(USER_VA_LIMIT, 0x20_0000, ProtFlags::READ).validate(),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            MmuOp::unmap(USER_VA_LIMIT + PAGE_SIZE).validate(),
            Err(HvStatus::Einval)
        );

        // Unaligned GPA for Map / Protect.
        assert_eq!(
            MmuOp::map(0x4000, 0x20_0008, ProtFlags::READ).validate(),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            MmuOp::protect(0x4000, 0x20_0100, ProtFlags::WRITE).validate(),
            Err(HvStatus::Einval)
        );

        // Unmap requires gpa == 0 and prot == NONE.
        let mut unmap_gpa = unmap_ok;
        unmap_gpa.gpa = PAGE_SIZE;
        assert_eq!(unmap_gpa.validate(), Err(HvStatus::Einval));

        let mut unmap_prot = unmap_ok;
        unmap_prot.flags = encode_mmu_op_flags(MmuOpKind::Unmap, ProtFlags::READ);
        assert_eq!(unmap_prot.validate(), Err(HvStatus::Einval));
    }

    #[test]
    fn hv_call_raw_regs_round_trip() {
        let rw = ProtFlags::READ.union(ProtFlags::WRITE);
        let calls = [
            HvCall::MmuMap {
                asid: 7,
                vaddr: 0x0040_1000,
                gpa: 0x0200_0000,
                prot: rw,
            },
            HvCall::MmuUnmap {
                asid: 12,
                vaddr: 0x0080_0000,
                len: 16 * PAGE_SIZE,
            },
            HvCall::MmuBatch {
                asid: 63,
                batch_dma_off: 0x10_0000,
                count: 64,
            },
            HvCall::RunUserAsid {
                asid: 1,
                regs_gpa: 0x0100_2000,
            },
            HvCall::DmaNotify {
                dev_queue_mask: 0x0000_000f,
            },
            HvCall::SetTimer {
                deadline_ns: 0x1234_5678_9abc_def0,
            },
            HvCall::PollOrHalt,
            HvCall::SnapCommitAck {
                ack_dma_off: 0x0020_4000,
            },
            HvCall::StartVcpu {
                vcpu: 3,
                entry: 0x0010_0000,
                stack: 0x0080_0000,
                arg: u64::MAX,
            },
            HvCall::InterruptVcpu { vcpu: 2 },
        ];

        for call in calls {
            let regs = call.to_raw_regs();
            assert_eq!(regs[0], call.number().as_u64());
            assert_eq!(HvCall::from_raw_regs(regs), Ok(call));
        }

        // Verify exact register slots for MmuMap and MmuBatch.
        assert_eq!(
            HvCall::MmuMap {
                asid: 3,
                vaddr: 0x1000,
                gpa: 0x2000,
                prot: ProtFlags::EXEC,
            }
            .to_raw_regs(),
            [0, 3, 0x1000, 0x2000, 4]
        );
        assert_eq!(
            HvCall::MmuBatch {
                asid: 5,
                batch_dma_off: 0x3000,
                count: 16,
            }
            .to_raw_regs(),
            [2, 5, 0x3000, 16, 0]
        );
    }

    #[test]
    fn hv_call_rejects_invalid_raw_regs() {
        // Unknown call numbers (including Partition 0 reserved range 0x0100..).
        assert_eq!(
            HvCall::from_raw_regs([10, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );
        assert_eq!(
            HvCall::from_raw_regs([0x0100, 0, 0, 0, 0]),
            Err(HvStatus::Enosys)
        );

        // Nonzero upper bits in narrow arguments.
        assert_eq!(
            HvCall::from_raw_regs([0, 1 << 16, 0x1000, 0x2000, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([0, 1, 0x1000, 0x2000, 1 << 32]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([2, 1, 1 << 32, 4, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([2, 1, 0x100, 1 << 16, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([4, 1 << 32, 0, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([7, 1 << 32, 0, 0, 0]),
            Err(HvStatus::Einval)
        );

        // Invalid ProtFlags bits in MmuMap.
        assert_eq!(
            HvCall::from_raw_regs([0, 1, 0x1000, 0x2000, 0x8]),
            Err(HvStatus::Einval)
        );

        // Nonzero unused argument registers.
        assert_eq!(
            HvCall::from_raw_regs([1, 1, 0x1000, 0x1000, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([2, 1, 0x100, 4, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([3, 1, 0x2000, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([3, 1, 0x2000, 0, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([4, 1, 1, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([5, 100, 0, 1, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([6, 1, 0, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([6, 0, 0, 0, 1]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            HvCall::from_raw_regs([7, 0x40, 0, 1, 0]),
            Err(HvStatus::Einval)
        );
        for regs in [
            [8, 1 << 16, 0, 0, 0],
            [9, 1 << 16, 0, 0, 0],
            [9, 1, 1, 0, 0],
            [9, 1, 0, 1, 0],
            [9, 1, 0, 0, 1],
        ] {
            assert_eq!(HvCall::from_raw_regs(regs), Err(HvStatus::Einval));
        }
    }

    #[test]
    fn mmu_progress_encode_decode_regs() {
        let cases = [
            // MmuMap Ok
            (
                MmuProgress {
                    done: 1,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0,
                },
                HvStatus::Ok,
                [0, 1, 0],
            ),
            // MmuMap error
            (
                MmuProgress {
                    done: 0,
                    status: HvStatus::Enomem.as_u32(),
                    resume_vaddr: 0,
                },
                HvStatus::Enomem,
                [12, 0, 0],
            ),
            // MmuBatch partial/stopping error
            (
                MmuProgress {
                    done: 17,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                },
                HvStatus::Einval,
                [22, 17, 0],
            ),
            // MmuUnmap partial progress
            (
                MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0x0044_0000,
                },
                HvStatus::Ok,
                [0, 0, 0x0044_0000],
            ),
            // MmuUnmap complete (resume_vaddr == end)
            (
                MmuProgress {
                    done: 0,
                    status: HvStatus::Ok.as_u32(),
                    resume_vaddr: 0x0080_0000,
                },
                HvStatus::Ok,
                [0, 0, 0x0080_0000],
            ),
            // MmuUnmap pre-scan EINVAL
            (
                MmuProgress {
                    done: 0,
                    status: HvStatus::Einval.as_u32(),
                    resume_vaddr: 0,
                },
                HvStatus::Einval,
                [22, 0, 0],
            ),
        ];

        for (progress, expected_status, expected_regs) in cases {
            assert_eq!(progress.status_code(), Ok(expected_status));
            assert_eq!(progress.encode_regs(), expected_regs);
            assert_eq!(MmuProgress::decode_regs(expected_regs), Ok(progress));
        }

        // Unknown status code in status_code() and decode_regs().
        let bad_status = MmuProgress {
            done: 0,
            status: 99,
            resume_vaddr: 0,
        };
        assert_eq!(bad_status.status_code(), Err(99));
        assert_eq!(MmuProgress::decode_regs([99, 0, 0]), Err(HvStatus::Einval));

        // Reject nonzero upper 32 bits in rax (status) or rdx (done).
        assert_eq!(
            MmuProgress::decode_regs([1u64 << 32, 0, 0]),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            MmuProgress::decode_regs([0, 1u64 << 32, 0]),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn user_exit_reason_and_info_round_trip() {
        let cases = [
            (
                UserExitReason::Syscall,
                UserExitInfo {
                    reason: 0,
                    vector: 0,
                    fault_addr: 0,
                    error_code: 0,
                },
                [0, 0, 0],
            ),
            (
                UserExitReason::PageFault,
                UserExitInfo {
                    reason: 1,
                    vector: 14,
                    fault_addr: 0x0000_7fff_dead_beef,
                    error_code: 0x0000_0000_0000_0006,
                },
                [
                    0x0000_0000_0000_0006,
                    0x0000_7fff_dead_beef,
                    1u64 | (14u64 << 32),
                ],
            ),
            (
                UserExitReason::Exception,
                UserExitInfo {
                    reason: 2,
                    vector: 6,
                    fault_addr: 0,
                    error_code: 0,
                },
                [0, 0, 2u64 | (6u64 << 32)],
            ),
            (
                UserExitReason::PendingEvent,
                UserExitInfo {
                    reason: 3,
                    vector: 0,
                    fault_addr: 0,
                    error_code: 0,
                },
                [0, 0, 3],
            ),
        ];

        for (expected_reason, info, expected_regs) in cases {
            assert_eq!(UserExitReason::try_from(info.reason), Ok(expected_reason));
            assert_eq!(info.exit_reason(), Ok(expected_reason));
            assert_eq!(info.encode_regs(), expected_regs);
            assert_eq!(UserExitInfo::decode_regs(expected_regs), Ok(info));
        }

        assert_eq!(UserExitReason::try_from(4), Err(4));
        assert_eq!(
            UserExitInfo::decode_regs([0, 0, 4 | (14u64 << 32)]),
            Err(HvStatus::Einval)
        );
    }

    #[test]
    fn user_exit_info_codec_is_lossless_on_noncanonical_fields() {
        let info = UserExitInfo {
            reason: UserExitReason::Syscall as u32,
            vector: 14,
            fault_addr: 0x0000_7fff_dead_beef,
            error_code: 0x0000_0000_0000_0006,
        };
        let regs = info.encode_regs();
        assert_eq!(
            regs,
            [0x0000_0000_0000_0006, 0x0000_7fff_dead_beef, 14u64 << 32]
        );
        assert_eq!(UserExitInfo::decode_regs(regs), Ok(info));
    }

    #[test]
    fn an_xsave_update_runs_no_user_code() {
        let tag = RunUserXsaveTag {
            free_ctx_id: 7,
            clone_parent_id: 3,
            clone_child_id: 9,
            ..RunUserXsaveTag::default()
        };
        let (_, r8, r9) = tag.encode_r10_r8_r9();
        let call = HvCallNumber::RunUserAsid as u64;
        let r10 = RunUserXsaveTag::UPDATE_R10;
        let decode = RunUserXsaveTag::decode_update;
        assert_eq!(decode(call, 0, 0, 0, r10, r8, r9), Ok(Some(tag)));
        // Anything else that the call could mean is an error, and other calls are not for this.
        for [rdi, rsi, rdx] in [[1, 0, 0], [0, 0x1000, 0], [0, 0, 1]] {
            assert_eq!(
                decode(call, rdi, rsi, rdx, r10, r8, r9),
                Err(HvStatus::Einval)
            );
        }
        assert_eq!(decode(call, 5, 0x1000, 0, 42, r8, r9), Ok(None));
        assert_eq!(decode(call + 1, 0, 0, 0, r10, r8, r9), Ok(None));
        for bit in [RUN_USER_XSAVE_SYNC_READ_BIT, RUN_USER_XSAVE_SYNC_WRITE_BIT] {
            assert_eq!(decode(call, 0, 0x1000, 0, 42 | bit, 0, 0), Ok(None));
        }
    }

    #[test]
    fn run_user_xsave_tag_and_sync_op_round_trips() {
        let tag = RunUserXsaveTag {
            ctx_id: 42,
            reset: true,
            free_ctx_id: 7,
            clone_parent_id: 3,
            clone_child_id: 9,
        };
        let (r10, r8, r9) = tag.encode_r10_r8_r9();
        assert_eq!(RunUserXsaveTag::decode_r10_r8_r9(r10, r8, r9), Ok(tag));
        // Normal tag decode rejects sync bits.
        assert_eq!(
            RunUserXsaveTag::decode_r10_r8_r9(42 | RUN_USER_XSAVE_SYNC_READ_BIT, 0, 0),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveTag::decode_r10_r8_r9(42 | RUN_USER_XSAVE_SYNC_WRITE_BIT, 0, 0),
            Err(HvStatus::Einval)
        );

        let run_rax = HvCallNumber::RunUserAsid as u64;
        // r10 == 0 with asid == 0 is NOT a sync request (falls through to normal RunUserAsid
        // dispatch where cvm-hv rejects asid == 0 with HvStatus::Einval).
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x1000, 0, 0, 0, 0),
            Ok(None)
        );
        assert_eq!(
            HvCall::from_raw_regs([run_rax, 0, 0x1000, 0, 0]),
            Ok(HvCall::RunUserAsid {
                asid: 0,
                regs_gpa: 0x1000,
            })
        );
        // Normal user entry (asid == 1) with sync bit ignored by sync decoder (returns Ok(None)).
        let read_r10 = RunUserXsaveSyncOp::Read { ctx_id: 5 }.encode_r10();
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 1, 0x1000, 0, read_r10, 0, 0),
            Ok(None)
        );
        // Valid Read / Write round-trips.
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x2040, 0, read_r10, 0, 0),
            Ok(Some((RunUserXsaveSyncOp::Read { ctx_id: 5 }, 0x2040)))
        );
        let write_r10 = RunUserXsaveSyncOp::Write { ctx_id: 9 }.encode_r10();
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x4000, 0, write_r10, 0, 0),
            Ok(Some((RunUserXsaveSyncOp::Write { ctx_id: 9 }, 0x4000)))
        );
        // Malformed sync requests rejected with Einval.
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(
                run_rax,
                0,
                0x2000,
                0,
                read_r10 | RUN_USER_XSAVE_SYNC_WRITE_BIT,
                0,
                0
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(
                run_rax,
                0,
                0x2000,
                0,
                read_r10 | RUN_USER_XSAVE_RESET_BIT,
                0,
                0
            ),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x2000, 1, read_r10, 0, 0),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x2000, 0, read_r10, 1, 0),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x2000, 0, read_r10, 0, 1),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0x2008, 0, read_r10, 0, 0),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(run_rax, 0, 0, 0, read_r10, 0, 0),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            RunUserXsaveSyncOp::decode_regs(
                run_rax,
                0,
                0x2000,
                0,
                RUN_USER_XSAVE_SYNC_READ_BIT,
                0,
                0
            ),
            Err(HvStatus::Einval)
        );
    }
}
