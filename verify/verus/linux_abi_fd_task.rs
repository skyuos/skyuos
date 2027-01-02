//! Verus state-machine proofs for Linux ABI FD capability isolation,
//! deadlock-free `epoll` and `futex` wait queues, and ELF loader batch bounds
//! (`LX40-verus-fd-task`).
//!
//! Model-level specification (correspondence to Rust source is by inspection,
//! matching the `HV40`/`FS40`/`VG41`/`IO42` convention) mirroring `main` at
//! commit `359f2ea`:
//! - `crates/linux-abi/src/fd_table.rs` (`FDTable`, `open`/`dup`/`dup2`/`dup3`/`close`/`close_on_exec`)
//! - `crates/linux-abi/src/epoll.rs` (`EpollTable`, `MAX_EPOLL_NESTING_DEPTH`, `would_create_cycle`, `ancestor_depth`, `descendant_depth`)
//! - `crates/linux-abi/src/wait_queue.rs` (`PollEvents::matches`, `POLLERR`, `POLLHUP`)
//! - `crates/linux-abi/src/futex_rseq.rs` (`FutexTable`, `wait`/`wake`/`requeue`/`interrupt_waiter`/`expire_timeouts`)
//! - `crates/linux-abi/src/execve.rs` (`validate_and_build_elf`, `validate_stack_geometry`, `stage_elf_segments`, `run_map_batch_counted`, `execve_elf`)
//! - `crates/linux-abi/src/vm_mappings.rs` (`USER_MMAP_MIN`)
//! - `crates/hv-abi/src/hypercall.rs` (`PAGE_SIZE`, `MMU_WORK_BUDGET`, `USER_VA_LIMIT`)
//! - `crates/cvm-hv/src/mmu_map.rs:159` (W^X enforcement at the hypervisor `MmuMap`/`MmuBatch` boundary)
//!
//! Mirrored constants (drift check note: kept standalone outside production
//! crates to make zero edits to `Cargo.toml`, `Cargo.lock`, or `crates/linux-abi`):
//! - `DEFAULT_MAX_FDS = 1024`, `MAX_FD_LIMIT = 0x7fff_ffff` (`i32::MAX`)
//! - `FD_CLOEXEC = 1`, `O_CLOEXEC = 0x8_0000` (`0o2000000`)
//! - `MAX_EPOLL_NESTING_DEPTH = 4`
//! - `POLLERR = 0x0008`, `POLLHUP = 0x0010`
//! - `FUTEX_BITSET_MATCH_ANY = 0xffff_ffff`
//! - `PAGE_SIZE = 4096`, `MMU_WORK_BUDGET = 64`, `USER_VA_LIMIT = 1 << 47`
//! - `USER_MMAP_MIN = 0x0001_0000`, `USER_STACK_TOP = 0x7fff_ffff_f000`
//! - `DEFAULT_STACK_SIZE = 8 * 1024 * 1024`, `DEFAULT_MAX_PREPOP_PAGES = 64`
//! - `MAX_ELF_TOTAL_MEMSZ = 512 * 1024 * 1024`, `MAX_PHNUM = 128`
//! - `PF_X = 1`, `PF_W = 2`, `PF_R = 4`
//!
//! What is proved (zero `assume` / `admit` / `external_body` / `external_fn` /
//! `external_type` / `external_code` / `axiom` / `unsafe`, zero Z3 warnings):
//! 1. **FD capability isolation (`fd_table.rs`):**
//!    - Per-process `ProcFdTable` non-interference: `open`/`dup`/`dup2`/`dup3`/
//!      `close`/`execve` in process `p1` never mutates any `p2 != p1`.
//!    - `O_CLOEXEC`/`FD_CLOEXEC` descriptors are strictly closed on committed
//!      `execve`; non-`cloexec` descriptors persist unchanged; failed `execve`
//!      leaves the FD table untouched.
//!    - Closed and out-of-range FD slots are strictly inaccessible (`fd_get == None`).
//!    - Strict count/range bounds (`0 <= fd < max_fds`, `open_count == slots.len() <= max_fds <= MAX_FD_LIMIT`).
//!    - Exact OFD refcount conservation across all operations (`open`, `dup`, `dup2`, `dup3`, `close`, `close_on_exec`).
//!    - Lowest-free-slot allocation on `open` and `dup` (with pigeonhole `EMFILE` exactness).
//! 2. **Deadlock-free `epoll` and `futex` wait queues (`epoll.rs`, `wait_queue.rs`, `futex_rseq.rs`):**
//!    - `epoll`: DAG acyclicity and exact path-length bound `<= MAX_EPOLL_NESTING_DEPTH` (4).
//!      Self-monitoring, cycle-forming, and over-depth `EPOLL_CTL_ADD` are rejected
//!      with `Errno::Einval` (matching `crates/linux-abi/src/epoll.rs:825-886`)
//!      leaving state unchanged. Proves bounded cycle-free readiness traversal
//!      in both downward (`has_live_ready_event`) and upward (`mark_queue_ready`) directions.
//!    - `wait_queue`: `PollEvents::matches` soundness (`POLLERR`/`POLLHUP` always match,
//!      empty readiness never matches).
//!    - `futex`: atomic word-check-before-park (`FUTEX_WAIT` never parks when `*uaddr != expected`),
//!      `FUTEX_WAKE` wakes up to `max_wake` live FIFO waiters matching the bitset while
//!      reaping stale entries without lost wakeups or zombie entries, `FUTEX_REQUEUE` /
//!      `FUTEX_CMP_REQUEUE` transfer up to `max_requeue` live FIFO waiters cleanly with
//!      exact conservation (zero duplication or loss), and single-queue-per-task membership
//!      (`tid_to_key` bijection) + bounded queue lengths (`<= max_tasks`) prevent self-deadlock.
//! 3. **ELF loader batch bounds (`execve.rs`, `cvm-hv/src/mmu_map.rs:159`):**
//!    - Every `MmuBatch` pre-population call is strictly bounded by `MMU_WORK_BUDGET` (64)
//!      with exact total op conservation.
//!    - Segment pre-populated pages are capped by `DEFAULT_MAX_PREPOP_PAGES` (64) and
//!      total `p_memsz` by `MAX_ELF_TOTAL_MEMSZ` (512 MiB).
//!    - Strict W^X (`!(PF_W && PF_X)`) on all committed non-guard VMAs and mapped pages
//!      (enforced at the `cvm-hv` hypervisor boundary; `PF_W | PF_X` triggers `Einval` + rollback).
//!    - Canonical page-aligned ranges inside `[USER_MMAP_MIN, USER_VA_LIMIT)`.
//!    - Pairwise non-overlapping segment VMAs plus disjoint stack and `PROT_NONE` guard VMA.
//!    - Atomic rollback on any pre-point-of-no-return error leaving caller address space
//!      and FD table unchanged.
//!
//! Explicit scope limits & divergences from Rust source:
//! - Model-level correspondence is by inspection against commit `359f2ea`; no automated
//!   refinement links Verus ghost specs to Rust MIR.
//! - **`epoll` error code:** `crates/linux-abi/src/epoll.rs:825-827,877-886` returns
//!   `Errno::EINVAL` (not `Errno::ELOOP`) for self-monitoring, cycles, and depth `> 4`.
//!   This model faithfully mirrors `Errno::Einval`.
//! - **W^X enforcement layer:** `crates/linux-abi/src/execve.rs` (`Elf64Phdr::prot_flags`
//!   and `validate_and_build_elf`) does NOT reject `PF_W | PF_X` (and `PT_GNU_STACK` with
//!   `PF_X` sets `stack_prot = R|W|X`); W^X is enforced by the hypervisor in
//!   `crates/cvm-hv/src/mmu_map.rs:159` (verified in `HV41`), returning `HvStatus::Einval`
//!   -> `Errno::EINVAL` during `MmuBatch`. This model mirrors the combined
//!   `execve_elf` + hypervisor boundary.
//! - **Pre-population budget scope:** `DEFAULT_MAX_PREPOP_PAGES = 64` caps full file-backed
//!   and pure-BSS segment pages in `stage_elf_segments`; partial leading/trailing BSS-tail
//!   pages and initial stack pages holding `argv`/`envp`/`auxv` are populated outside that
//!   budget (`execve.rs:452-454`). The model distinguishes `last_prepop_segment_pages <= 64`
//!   from `total_ops` (which includes stack pages and is chunked into `<= 64`-op `MmuBatch` calls).
//! - **Same-ASID `FatalRollback`:** On same-ASID `execve_elf`, if restoring previous PTEs
//!   fails after a `map_batch` failure, `execve_elf` returns `ExecveError::FatalRollback`
//!   (`execve.rs:2056,2073`) and the caller must kill the task. The model covers recoverable
//!   rollback (new-ASID commit or successful same-ASID restore); unrecoverable rollback is
//!   explicitly outside the model.
//! - **Futex queue bound:** `crates/linux-abi/src/futex_rseq.rs` has no hardcoded
//!   `MAX_FUTEX_WAITERS` constant; wait queues are naturally bounded by the number of live
//!   tasks (`tid_to_key.dom().len() <= live_tasks.len()`). The model parameterizes this
//!   bound by `FutexState::max_tasks`.
//! - **Sequential semantics:** Matches `crates/linux-abi` design §4.2 (one vCPU at a time runs the
//!   kernel, no `Rc`/`RefCell`/`unsafe`, events masked during syscall execution).
//! - **FD `fcntl` / `F_DUPFD*` / `F_SETFL` / `close_all` / `fork`:** `open`, `dup`, `dup2`,
//!   `dup3`, `close`, and `close_on_exec` are modeled; `F_SETFL` and multi-process shared
//!   OFD retention across `fork` are not modeled here.
//! - **ELF parsing details:** Byte-level `Elf64Header::parse`, `PT_INTERP` path validation,
//!   `FilePageCache` CoW refcounting, and `argv`/`envp`/`auxv` byte serialization are
//!   abstracted; `execve_elf` assumes the parsed `LoadSeg` sequence and pre-computed
//!   `stack_prepop_pages` (`>= 1 && <= stack_size / PAGE_SIZE`).

use vstd::prelude::*;

verus! {

// =============================================================================
// Mirrored constants (crates/linux-abi/src/ & crates/hv-abi/src/ @ 359f2ea)
// =============================================================================

pub spec const DEFAULT_MAX_FDS: nat = 1024;
pub spec const MAX_FD_LIMIT: nat = 0x7fff_ffff; // i32::MAX
pub spec const FD_CLOEXEC: u32 = 1;
pub spec const O_CLOEXEC: u32 = 0x8_0000; // 0o2000000

pub spec const MAX_EPOLL_NESTING_DEPTH: nat = 4;
pub spec const EPOLL_CTL_ADD: u32 = 1;
pub spec const EPOLL_CTL_DEL: u32 = 2;
pub spec const EPOLL_CTL_MOD: u32 = 3;

pub spec const POLLERR: u32 = 0x0008;
pub spec const POLLHUP: u32 = 0x0010;
pub spec const POLL_ALWAYS_REPORTED: u32 = POLLERR | POLLHUP;

pub spec const FUTEX_WAIT: u32 = 0;
pub spec const FUTEX_WAKE: u32 = 1;
pub spec const FUTEX_REQUEUE: u32 = 3;
pub spec const FUTEX_CMP_REQUEUE: u32 = 4;
pub spec const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

pub spec const PAGE_SIZE: nat = 4096;
pub spec const MMU_WORK_BUDGET: nat = 64;
pub spec const USER_VA_LIMIT: nat = 0x8000_0000_0000; // 1 << 47
pub spec const USER_MMAP_MIN: nat = 0x0001_0000;
pub spec const USER_STACK_TOP: nat = 0x7fff_ffff_f000;
pub spec const DEFAULT_STACK_SIZE: nat = 8 * 1024 * 1024;
pub spec const DEFAULT_MAX_PREPOP_PAGES: nat = 64;
pub spec const MAX_ELF_TOTAL_MEMSZ: nat = 512 * 1024 * 1024;
pub spec const MAX_PHNUM: nat = 128;
pub spec const MAX_STACK_BYTES: nat = 2 * 1024 * 1024;

pub spec const PF_X: u32 = 1;
pub spec const PF_W: u32 = 2;
pub spec const PF_R: u32 = 4;

// Linux errno subset mirrored from crates/linux-abi/src/errno.rs
#[derive(PartialEq, Eq)]
pub enum Errno {
    Enoent,
    E2big,
    Enoexec,
    Ebadf,
    Eagain,
    Enomem,
    Eexist,
    Einval,
    Emfile,
    Eintr,
    Etimedout,
}

// =============================================================================
// Shared finite-set / map cardinality helpers (no `if` inside closures)
// =============================================================================

pub open spec fn slots_referencing_ofd(slots: Map<int, FdSlot>, oid: nat) -> Set<int> {
    slots.dom().filter(|fd: int| slots[fd].ofd == oid)
}

pub open spec fn ofd_refcount(slots: Map<int, FdSlot>, oid: nat) -> nat {
    slots_referencing_ofd(slots, oid).len()
}

proof fn lemma_slots_ref_insert_match(
    slots: Map<int, FdSlot>,
    fd: int,
    slot: FdSlot,
    oid: nat,
)
    requires
        !slots.contains_key(fd),
        slot.ofd == oid,
    ensures
        slots_referencing_ofd(slots.insert(fd, slot), oid)
            =~= slots_referencing_ofd(slots, oid).insert(fd),
        ofd_refcount(slots.insert(fd, slot), oid) == ofd_refcount(slots, oid) + 1,
{
    let old_set = slots_referencing_ofd(slots, oid);
    let new_set = slots_referencing_ofd(slots.insert(fd, slot), oid);
    assert(new_set =~= old_set.insert(fd)) by {
        assert forall|k: int| new_set.contains(k) == old_set.insert(fd).contains(k) by {
            if k == fd {
                assert(slots.insert(fd, slot)[fd].ofd == oid);
            } else {
                assert(slots.insert(fd, slot).contains_key(k) == slots.contains_key(k));
                if slots.contains_key(k) {
                    assert(slots.insert(fd, slot)[k] == slots[k]);
                }
            }
        }
    }
    assert(!old_set.contains(fd));
}

proof fn lemma_slots_ref_insert_nomatch(
    slots: Map<int, FdSlot>,
    fd: int,
    slot: FdSlot,
    oid: nat,
)
    requires
        !slots.contains_key(fd),
        slot.ofd != oid,
    ensures
        slots_referencing_ofd(slots.insert(fd, slot), oid)
            =~= slots_referencing_ofd(slots, oid),
        ofd_refcount(slots.insert(fd, slot), oid) == ofd_refcount(slots, oid),
{
    let old_set = slots_referencing_ofd(slots, oid);
    let new_set = slots_referencing_ofd(slots.insert(fd, slot), oid);
    assert(new_set =~= old_set) by {
        assert forall|k: int| new_set.contains(k) == old_set.contains(k) by {
            if k == fd {
                assert(slots.insert(fd, slot)[fd].ofd != oid);
            } else {
                assert(slots.insert(fd, slot).contains_key(k) == slots.contains_key(k));
                if slots.contains_key(k) {
                    assert(slots.insert(fd, slot)[k] == slots[k]);
                }
            }
        }
    }
}

proof fn lemma_slots_ref_remove_match(
    slots: Map<int, FdSlot>,
    fd: int,
    oid: nat,
)
    requires
        slots.contains_key(fd),
        slots[fd].ofd == oid,
    ensures
        slots_referencing_ofd(slots.remove(fd), oid)
            =~= slots_referencing_ofd(slots, oid).remove(fd),
        ofd_refcount(slots, oid) >= 1,
        ofd_refcount(slots.remove(fd), oid) == ofd_refcount(slots, oid) - 1,
{
    let old_set = slots_referencing_ofd(slots, oid);
    let new_set = slots_referencing_ofd(slots.remove(fd), oid);
    assert(new_set =~= old_set.remove(fd)) by {
        assert forall|k: int| new_set.contains(k) == old_set.remove(fd).contains(k) by {
            if k == fd {
                assert(!slots.remove(fd).contains_key(fd));
            } else {
                assert(slots.remove(fd).contains_key(k) == slots.contains_key(k));
                if slots.contains_key(k) {
                    assert(slots.remove(fd)[k] == slots[k]);
                }
            }
        }
    }
    assert(old_set.contains(fd));
}

proof fn lemma_slots_ref_remove_nomatch(
    slots: Map<int, FdSlot>,
    fd: int,
    oid: nat,
)
    requires
        slots.contains_key(fd),
        slots[fd].ofd != oid,
    ensures
        slots_referencing_ofd(slots.remove(fd), oid)
            =~= slots_referencing_ofd(slots, oid),
        ofd_refcount(slots.remove(fd), oid) == ofd_refcount(slots, oid),
{
    let old_set = slots_referencing_ofd(slots, oid);
    let new_set = slots_referencing_ofd(slots.remove(fd), oid);
    assert(new_set =~= old_set) by {
        assert forall|k: int| new_set.contains(k) == old_set.contains(k) by {
            if k == fd {
                assert(!slots.remove(fd).contains_key(fd));
            } else {
                assert(slots.remove(fd).contains_key(k) == slots.contains_key(k));
                if slots.contains_key(k) {
                    assert(slots.remove(fd)[k] == slots[k]);
                }
            }
        }
    }
}

proof fn lemma_slots_ref_subset_of_dom_len(slots: Map<int, FdSlot>, oid: nat)
    requires
    ensures
        ofd_refcount(slots, oid) <= slots.dom().len(),
{
    let sub = slots_referencing_ofd(slots, oid);
    assert(sub.subset_of(slots.dom()));
    vstd::set_lib::lemma_len_subset(sub, slots.dom());
}

// =============================================================================
// Subsystem 1: Per-process FD capability isolation (fd_table.rs)
// =============================================================================

pub struct FdSlot {
    pub ofd: nat,
    pub cloexec: bool,
}

pub struct OfdEntry {
    pub kind: nat,
    pub flags: u32,
    pub refcount: nat,
}

pub struct ProcFdTable {
    pub max_fds: nat,
    pub open_count: nat,
    pub slots: Map<int, FdSlot>,
    pub ofds: Map<nat, OfdEntry>,
    pub next_ofd: nat,
}

impl ProcFdTable {
    pub open spec fn empty(max_fds: nat) -> ProcFdTable {
        ProcFdTable {
            max_fds,
            open_count: 0,
            slots: Map::empty(),
            ofds: Map::empty(),
            next_ofd: 0,
        }
    }

    pub open spec fn wf(&self) -> bool {
        &&& self.max_fds <= MAX_FD_LIMIT
        &&& self.open_count == self.slots.dom().len()
        &&& self.open_count <= self.max_fds
        &&& forall|fd: int|
            #[trigger] self.slots.contains_key(fd) ==> (0 <= fd && fd < self.max_fds as int)
        &&& forall|fd: int|
            #[trigger] self.slots.contains_key(fd) ==> self.ofds.contains_key(self.slots[fd].ofd)
        &&& forall|oid: nat|
            #[trigger] self.ofds.contains_key(oid) ==> (
                oid < self.next_ofd
                && self.ofds[oid].refcount >= 1
                && self.ofds[oid].refcount == ofd_refcount(self.slots, oid)
            )
    }

    pub open spec fn is_open(&self, fd: int) -> bool {
        0 <= fd && fd < self.max_fds as int && self.slots.contains_key(fd)
    }

    pub open spec fn fd_get(&self, fd: int) -> Option<OfdEntry> {
        if self.is_open(fd) && self.ofds.contains_key(self.slots[fd].ofd) {
            Some(self.ofds[self.slots[fd].ofd])
        } else {
            None
        }
    }
}

pub open spec fn find_free_from(slots: Map<int, FdSlot>, cur: int, max_fds: int) -> Option<int>
    decreases (max_fds - cur),
{
    if cur >= max_fds {
        None
    } else if !slots.contains_key(cur) {
        Some(cur)
    } else {
        find_free_from(slots, cur + 1, max_fds)
    }
}

proof fn lemma_find_free_from_spec(slots: Map<int, FdSlot>, cur: int, max_fds: int)
    ensures
        match find_free_from(slots, cur, max_fds) {
            Some(fd) => {
                &&& cur <= fd && fd < max_fds
                &&& !slots.contains_key(fd)
                &&& forall|j: int| cur <= j && j < fd ==> slots.contains_key(j)
            },
            None => forall|j: int| cur <= j && j < max_fds ==> slots.contains_key(j),
        },
    decreases (max_fds - cur),
{
    if cur >= max_fds {
    } else if !slots.contains_key(cur) {
    } else {
        lemma_find_free_from_spec(slots, cur + 1, max_fds);
    }
}

pub open spec fn int_range_set(lo: int, hi: int) -> Set<int>
    decreases (hi - lo),
{
    if lo >= hi {
        Set::empty()
    } else {
        int_range_set(lo, hi - 1).insert(hi - 1)
    }
}

proof fn lemma_int_range_set_len(lo: int, hi: int)
    requires
        lo <= hi,
    ensures
        forall|x: int| int_range_set(lo, hi).contains(x) <==> (lo <= x && x < hi),
        int_range_set(lo, hi).len() == (hi - lo) as nat,
    decreases (hi - lo),
{
    if lo == hi {
    } else {
        lemma_int_range_set_len(lo, hi - 1);
        assert(!int_range_set(lo, hi - 1).contains(hi - 1));
    }
}

proof fn lemma_free_slot_iff_len_lt_max(t: ProcFdTable)
    requires
        t.wf(),
    ensures
        find_free_from(t.slots, 0, t.max_fds as int).is_some() <==> t.open_count < t.max_fds,
{
    let full = int_range_set(0, t.max_fds as int);
    lemma_int_range_set_len(0, t.max_fds as int);
    lemma_find_free_from_spec(t.slots, 0, t.max_fds as int);
    assert(t.slots.dom().subset_of(full));
    match find_free_from(t.slots, 0, t.max_fds as int) {
        Some(fd) => {
            assert(full.contains(fd));
            assert(!t.slots.dom().contains(fd));
            assert(t.slots.dom().subset_of(full.remove(fd)));
            vstd::set_lib::lemma_len_subset(t.slots.dom(), full.remove(fd));
            assert(t.open_count < t.max_fds);
        },
        None => {
            assert(t.slots.dom() =~= full);
            assert(t.open_count == t.max_fds);
        },
    }
}

pub open spec fn dec_or_drop_ofd(ofds: Map<nat, OfdEntry>, oid: nat) -> Map<nat, OfdEntry> {
    if ofds.contains_key(oid) {
        let e = ofds[oid];
        if e.refcount <= 1 {
            ofds.remove(oid)
        } else {
            ofds.insert(oid, OfdEntry { kind: e.kind, flags: e.flags, refcount: (e.refcount - 1) as nat })
        }
    } else {
        ofds
    }
}

pub open spec fn inc_ofd(ofds: Map<nat, OfdEntry>, oid: nat) -> Map<nat, OfdEntry> {
    let e = ofds[oid];
    ofds.insert(oid, OfdEntry { kind: e.kind, flags: e.flags, refcount: e.refcount + 1 })
}

// Helper for close_on_exec: keeps non-cloexec slots and recomputes live OFDs
pub open spec fn non_cloexec_slots(slots: Map<int, FdSlot>) -> Map<int, FdSlot> {
    slots.remove_keys(slots.dom().filter(|fd: int| slots[fd].cloexec))
}

pub open spec fn live_ofds_after_filter(
    old_ofds: Map<nat, OfdEntry>,
    new_slots: Map<int, FdSlot>,
) -> Map<nat, OfdEntry> {
    Map::new(
        old_ofds.dom().filter(|oid: nat| ofd_refcount(new_slots, oid) >= 1),
        |oid: nat| OfdEntry {
            kind: old_ofds[oid].kind,
            flags: old_ofds[oid].flags,
            refcount: ofd_refcount(new_slots, oid),
        },
    )
}

pub open spec fn fd_open(t: ProcFdTable, kind: nat, flags: u32, cloexec: bool) -> (ProcFdTable, Result<int, Errno>) {
    match find_free_from(t.slots, 0, t.max_fds as int) {
        None => (t, Err(Errno::Emfile)),
        Some(fd) => {
            let oid = t.next_ofd;
            let slot = FdSlot { ofd: oid, cloexec };
            let entry = OfdEntry { kind, flags, refcount: 1 };
            (
                ProcFdTable {
                    max_fds: t.max_fds,
                    open_count: t.open_count + 1,
                    slots: t.slots.insert(fd, slot),
                    ofds: t.ofds.insert(oid, entry),
                    next_ofd: oid + 1,
                },
                Ok(fd),
            )
        },
    }
}

pub open spec fn fd_dup(t: ProcFdTable, oldfd: int) -> (ProcFdTable, Result<int, Errno>) {
    if !t.is_open(oldfd) {
        (t, Err(Errno::Ebadf))
    } else {
        match find_free_from(t.slots, 0, t.max_fds as int) {
            None => (t, Err(Errno::Emfile)),
            Some(newfd) => {
                let oid = t.slots[oldfd].ofd;
                let slot = FdSlot { ofd: oid, cloexec: false };
                (
                    ProcFdTable {
                        max_fds: t.max_fds,
                        open_count: t.open_count + 1,
                        slots: t.slots.insert(newfd, slot),
                        ofds: inc_ofd(t.ofds, oid),
                        next_ofd: t.next_ofd,
                    },
                    Ok(newfd),
                )
            },
        }
    }
}

pub open spec fn fd_replace_slot(
    t: ProcFdTable,
    newfd: int,
    target_oid: nat,
    cloexec: bool,
) -> ProcFdTable {
    let new_slot = FdSlot { ofd: target_oid, cloexec };
    if t.slots.contains_key(newfd) {
        let prev_oid = t.slots[newfd].ofd;
        if prev_oid == target_oid {
            ProcFdTable {
                max_fds: t.max_fds,
                open_count: t.open_count,
                slots: t.slots.insert(newfd, new_slot),
                ofds: t.ofds,
                next_ofd: t.next_ofd,
            }
        } else {
            let ofds1 = inc_ofd(t.ofds, target_oid);
            let ofds2 = dec_or_drop_ofd(ofds1, prev_oid);
            ProcFdTable {
                max_fds: t.max_fds,
                open_count: t.open_count,
                slots: t.slots.insert(newfd, new_slot),
                ofds: ofds2,
                next_ofd: t.next_ofd,
            }
        }
    } else {
        ProcFdTable {
            max_fds: t.max_fds,
            open_count: t.open_count + 1,
            slots: t.slots.insert(newfd, new_slot),
            ofds: inc_ofd(t.ofds, target_oid),
            next_ofd: t.next_ofd,
        }
    }
}

pub open spec fn fd_dup2(t: ProcFdTable, oldfd: int, newfd: int) -> (ProcFdTable, Result<int, Errno>) {
    if !t.is_open(oldfd) {
        (t, Err(Errno::Ebadf))
    } else if newfd < 0 || newfd >= t.max_fds as int {
        (t, Err(Errno::Ebadf))
    } else if oldfd == newfd {
        // Matches fd_table.rs:608: no-op preserving FD_CLOEXEC
        (t, Ok(newfd))
    } else {
        let oid = t.slots[oldfd].ofd;
        (fd_replace_slot(t, newfd, oid, false), Ok(newfd))
    }
}

pub open spec fn fd_dup3(
    t: ProcFdTable,
    oldfd: int,
    newfd: int,
    flags: u32,
) -> (ProcFdTable, Result<int, Errno>) {
    if (flags & !O_CLOEXEC) != 0 || oldfd == newfd {
        (t, Err(Errno::Einval))
    } else if !t.is_open(oldfd) {
        (t, Err(Errno::Ebadf))
    } else if newfd < 0 || newfd >= t.max_fds as int {
        (t, Err(Errno::Ebadf))
    } else {
        let oid = t.slots[oldfd].ofd;
        let cloexec = (flags & O_CLOEXEC) != 0;
        (fd_replace_slot(t, newfd, oid, cloexec), Ok(newfd))
    }
}

pub open spec fn fd_close(t: ProcFdTable, fd: int) -> (ProcFdTable, Result<(), Errno>) {
    if !t.is_open(fd) {
        (t, Err(Errno::Ebadf))
    } else {
        let oid = t.slots[fd].ofd;
        (
            ProcFdTable {
                max_fds: t.max_fds,
                open_count: (t.open_count - 1) as nat,
                slots: t.slots.remove(fd),
                ofds: dec_or_drop_ofd(t.ofds, oid),
                next_ofd: t.next_ofd,
            },
            Ok(()),
        )
    }
}

pub open spec fn fd_close_on_exec(t: ProcFdTable) -> ProcFdTable {
    let new_slots = non_cloexec_slots(t.slots);
    let new_ofds = live_ofds_after_filter(t.ofds, new_slots);
    ProcFdTable {
        max_fds: t.max_fds,
        open_count: new_slots.dom().len(),
        slots: new_slots,
        ofds: new_ofds,
        next_ofd: t.next_ofd,
    }
}

proof fn lemma_fd_open_preserves_wf(t: ProcFdTable, kind: nat, flags: u32, cloexec: bool)
    requires
        t.wf(),
    ensures
        fd_open(t, kind, flags, cloexec).0.wf(),
        match fd_open(t, kind, flags, cloexec).1 {
            Ok(fd) => {
                &&& 0 <= fd && fd < t.max_fds as int
                &&& !t.slots.contains_key(fd)
                &&& forall|j: int| 0 <= j && j < fd ==> t.slots.contains_key(j)
                &&& fd_open(t, kind, flags, cloexec).0.is_open(fd)
                &&& fd_open(t, kind, flags, cloexec).0.slots[fd].cloexec == cloexec
            },
            Err(Errno::Emfile) => {
                &&& t.open_count == t.max_fds
                &&& fd_open(t, kind, flags, cloexec).0 == t
            },
            Err(_) => false,
        },
{
    lemma_find_free_from_spec(t.slots, 0, t.max_fds as int);
    lemma_free_slot_iff_len_lt_max(t);
    match find_free_from(t.slots, 0, t.max_fds as int) {
        None => {},
        Some(fd) => {
            let oid = t.next_ofd;
            let slot = FdSlot { ofd: oid, cloexec };
            let t2 = fd_open(t, kind, flags, cloexec).0;
            assert(!t.ofds.contains_key(oid)) by {
                if t.ofds.contains_key(oid) {
                    assert(oid < t.next_ofd);
                }
            }
            assert(t2.slots.dom() =~= t.slots.dom().insert(fd));
            assert(t2.open_count == t2.slots.dom().len());
            assert(t2.open_count <= t2.max_fds);
            assert(slots_referencing_ofd(t.slots, oid) =~= Set::empty()) by {
                assert forall|k: int| !slots_referencing_ofd(t.slots, oid).contains(k) by {
                    if t.slots.contains_key(k) {
                        let koid = t.slots[k].ofd;
                        assert(t.slots.contains_key(k));
                        assert(t.ofds.contains_key(koid));
                        assert(koid < t.next_ofd);
                    }
                }
            }
            lemma_slots_ref_insert_match(t.slots, fd, slot, oid);
            assert(t2.slots.dom().len() == t.slots.dom().len() + 1);
            assert(t2.open_count <= t2.max_fds);
            assert forall|x: nat| #[trigger] t2.ofds.contains_key(x) implies (
                x < t2.next_ofd
                && t2.ofds[x].refcount >= 1
                && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
            ) by {
                if x == oid {
                    assert(ofd_refcount(t2.slots, oid) == 1);
                } else {
                    assert(t.ofds.contains_key(x));
                    lemma_slots_ref_insert_nomatch(t.slots, fd, slot, x);
                }
            }
        },
    }
}

proof fn lemma_fd_dup_preserves_wf(t: ProcFdTable, oldfd: int)
    requires
        t.wf(),
    ensures
        fd_dup(t, oldfd).0.wf(),
        match fd_dup(t, oldfd).1 {
            Ok(newfd) => {
                &&& t.is_open(oldfd)
                &&& 0 <= newfd && newfd < t.max_fds as int
                &&& !t.slots.contains_key(newfd)
                &&& forall|j: int| 0 <= j && j < newfd ==> t.slots.contains_key(j)
                &&& fd_dup(t, oldfd).0.slots[newfd].ofd == t.slots[oldfd].ofd
                &&& !fd_dup(t, oldfd).0.slots[newfd].cloexec
            },
            Err(Errno::Ebadf) => !t.is_open(oldfd) && fd_dup(t, oldfd).0 == t,
            Err(Errno::Emfile) => t.open_count == t.max_fds && fd_dup(t, oldfd).0 == t,
            Err(_) => false,
        },
{
    lemma_find_free_from_spec(t.slots, 0, t.max_fds as int);
    lemma_free_slot_iff_len_lt_max(t);
    if !t.is_open(oldfd) {
    } else {
        match find_free_from(t.slots, 0, t.max_fds as int) {
            None => {},
            Some(newfd) => {
                let oid = t.slots[oldfd].ofd;
                let slot = FdSlot { ofd: oid, cloexec: false };
                let t2 = fd_dup(t, oldfd).0;
                assert(t2.slots.dom() =~= t.slots.dom().insert(newfd));
                assert forall|x: nat| t2.ofds.contains_key(x) implies (
                    x < t2.next_ofd
                    && t2.ofds[x].refcount >= 1
                    && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
                ) by {
                    if x == oid {
                        lemma_slots_ref_insert_match(t.slots, newfd, slot, oid);
                    } else {
                        lemma_slots_ref_insert_nomatch(t.slots, newfd, slot, x);
                    }
                }
            },
        }
    }
}

proof fn lemma_fd_replace_slot_preserves_wf(
    t: ProcFdTable,
    newfd: int,
    target_oid: nat,
    cloexec: bool,
)
    requires
        t.wf(),
        0 <= newfd && newfd < t.max_fds as int,
        t.ofds.contains_key(target_oid),
    ensures
        fd_replace_slot(t, newfd, target_oid, cloexec).wf(),
        fd_replace_slot(t, newfd, target_oid, cloexec).is_open(newfd),
        fd_replace_slot(t, newfd, target_oid, cloexec).slots[newfd] == (FdSlot { ofd: target_oid, cloexec }),
{
    let new_slot = FdSlot { ofd: target_oid, cloexec };
    let t2 = fd_replace_slot(t, newfd, target_oid, cloexec);
    if t.slots.contains_key(newfd) {
        let prev_oid = t.slots[newfd].ofd;
        assert(t2.slots.dom() =~= t.slots.dom());
        if prev_oid == target_oid {
            assert forall|x: nat| #[trigger] t2.ofds.contains_key(x) implies (
                x < t2.next_ofd
                && t2.ofds[x].refcount >= 1
                && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
            ) by {
                assert(slots_referencing_ofd(t2.slots, x) =~= slots_referencing_ofd(t.slots, x)) by {
                    assert forall|k: int|
                        slots_referencing_ofd(t2.slots, x).contains(k)
                            == slots_referencing_ofd(t.slots, x).contains(k)
                    by {
                        if k == newfd {
                            assert(t2.slots[newfd].ofd == target_oid);
                            assert(t.slots[newfd].ofd == target_oid);
                        } else if t.slots.contains_key(k) {
                            assert(t2.slots[k] == t.slots[k]);
                        }
                    }
                }
            }
        } else {
            let mid = t.slots.remove(newfd);
            assert(t2.slots =~= mid.insert(newfd, new_slot));
            assert(!mid.contains_key(newfd));
            assert forall|x: nat| t2.ofds.contains_key(x) implies (
                x < t2.next_ofd
                && t2.ofds[x].refcount >= 1
                && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
            ) by {
                if x == target_oid {
                    lemma_slots_ref_remove_nomatch(t.slots, newfd, x);
                    lemma_slots_ref_insert_match(mid, newfd, new_slot, x);
                } else if x == prev_oid {
                    lemma_slots_ref_remove_match(t.slots, newfd, x);
                    lemma_slots_ref_insert_nomatch(mid, newfd, new_slot, x);
                } else {
                    lemma_slots_ref_remove_nomatch(t.slots, newfd, x);
                    lemma_slots_ref_insert_nomatch(mid, newfd, new_slot, x);
                }
            }
            assert forall|fd: int| t2.slots.contains_key(fd) implies t2.ofds.contains_key(t2.slots[fd].ofd) by {
                if fd == newfd {
                    assert(t2.slots[newfd].ofd == target_oid);
                    assert(target_oid != prev_oid);
                } else {
                    let koid = t.slots[fd].ofd;
                    assert(t.ofds.contains_key(koid));
                    if koid == prev_oid {
                        assert(t.slots.contains_key(fd));
                        assert(t.slots.contains_key(newfd));
                        assert(fd != newfd);
                        let s = slots_referencing_ofd(t.slots, prev_oid);
                        assert(s.contains(fd) && s.contains(newfd));
                        assert(s.remove(newfd).contains(fd));
                        assert(s.remove(newfd).len() >= 1) by {
                            if s.remove(newfd).len() == 0 {
                                assert(s.remove(newfd) =~= Set::empty());
                            }
                        }
                        assert(s.len() == s.remove(newfd).len() + 1);
                        assert(s.len() >= 2);
                        assert(t.ofds.contains_key(prev_oid));
                        assert(t.ofds[prev_oid].refcount == ofd_refcount(t.slots, prev_oid));
                        assert(t.ofds[prev_oid].refcount >= 2);
                    }
                }
            }
        }
    } else {
        assert(t2.slots.dom() =~= t.slots.dom().insert(newfd));
        let full = int_range_set(0, t.max_fds as int);
        lemma_int_range_set_len(0, t.max_fds as int);
        assert(t2.slots.dom().subset_of(full));
        vstd::set_lib::lemma_len_subset(t2.slots.dom(), full);
        assert forall|x: nat| t2.ofds.contains_key(x) implies (
            x < t2.next_ofd
            && t2.ofds[x].refcount >= 1
            && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
        ) by {
            if x == target_oid {
                lemma_slots_ref_insert_match(t.slots, newfd, new_slot, x);
            } else {
                lemma_slots_ref_insert_nomatch(t.slots, newfd, new_slot, x);
            }
        }
    }
}

proof fn lemma_fd_dup2_preserves_wf(t: ProcFdTable, oldfd: int, newfd: int)
    requires
        t.wf(),
    ensures
        fd_dup2(t, oldfd, newfd).0.wf(),
        oldfd == newfd && t.is_open(oldfd) ==> fd_dup2(t, oldfd, newfd).0 == t,
        !t.is_open(oldfd) ==> fd_dup2(t, oldfd, newfd).0 == t && fd_dup2(t, oldfd, newfd).1 == Err::<int, Errno>(Errno::Ebadf),
{
    if t.is_open(oldfd) && 0 <= newfd && newfd < t.max_fds as int && oldfd != newfd {
        lemma_fd_replace_slot_preserves_wf(t, newfd, t.slots[oldfd].ofd, false);
    }
}

proof fn lemma_fd_dup3_preserves_wf(t: ProcFdTable, oldfd: int, newfd: int, flags: u32)
    requires
        t.wf(),
    ensures
        fd_dup3(t, oldfd, newfd, flags).0.wf(),
        ((flags & !O_CLOEXEC) != 0 || oldfd == newfd) ==> (
            fd_dup3(t, oldfd, newfd, flags).0 == t
            && fd_dup3(t, oldfd, newfd, flags).1 == Err::<int, Errno>(Errno::Einval)
        ),
{
    if (flags & !O_CLOEXEC) == 0 && oldfd != newfd && t.is_open(oldfd) && 0 <= newfd && newfd < t.max_fds as int {
        lemma_fd_replace_slot_preserves_wf(t, newfd, t.slots[oldfd].ofd, (flags & O_CLOEXEC) != 0);
    }
}

proof fn lemma_fd_close_preserves_wf(t: ProcFdTable, fd: int)
    requires
        t.wf(),
    ensures
        fd_close(t, fd).0.wf(),
        match fd_close(t, fd).1 {
            Ok(()) => {
                &&& t.is_open(fd)
                &&& !fd_close(t, fd).0.is_open(fd)
                &&& fd_close(t, fd).0.fd_get(fd).is_none()
            },
            Err(Errno::Ebadf) => !t.is_open(fd) && fd_close(t, fd).0 == t,
            Err(_) => false,
        },
{
    if !t.is_open(fd) {
    } else {
        let oid = t.slots[fd].ofd;
        let t2 = fd_close(t, fd).0;
        assert(t2.slots.dom() =~= t.slots.dom().remove(fd));
        assert(t2.open_count == t2.slots.dom().len());
        assert(t2.open_count < t.open_count);
        assert forall|x: nat| t2.ofds.contains_key(x) implies (
            x < t2.next_ofd
            && t2.ofds[x].refcount >= 1
            && t2.ofds[x].refcount == ofd_refcount(t2.slots, x)
        ) by {
            if x == oid {
                lemma_slots_ref_remove_match(t.slots, fd, x);
            } else {
                lemma_slots_ref_remove_nomatch(t.slots, fd, x);
            }
        }
        assert forall|k: int| t2.slots.contains_key(k) implies t2.ofds.contains_key(t2.slots[k].ofd) by {
            let koid = t2.slots[k].ofd;
            assert(k != fd);
            assert(t.ofds.contains_key(koid));
            if koid == oid {
                let s = slots_referencing_ofd(t.slots, oid);
                assert(s.contains(k) && s.contains(fd));
                assert(s.remove(fd).contains(k));
                assert(s.remove(fd).len() >= 1) by {
                    if s.remove(fd).len() == 0 {
                        assert(s.remove(fd) =~= Set::empty());
                    }
                }
                assert(s.len() == s.remove(fd).len() + 1);
                assert(t.ofds.contains_key(oid));
                assert(t.ofds[oid].refcount == ofd_refcount(t.slots, oid));
                assert(t.ofds[oid].refcount >= 2);
            }
        }
    }
}

proof fn lemma_fd_close_on_exec_preserves_wf(t: ProcFdTable)
    requires
        t.wf(),
    ensures
        fd_close_on_exec(t).wf(),
        // Every remaining open FD is NOT cloexec
        forall|fd: int|
            fd_close_on_exec(t).is_open(fd) ==> !fd_close_on_exec(t).slots[fd].cloexec,
        // Every previously cloexec FD is closed and inaccessible
        forall|fd: int|
            t.is_open(fd) && t.slots[fd].cloexec ==> (
                !fd_close_on_exec(t).is_open(fd)
                && fd_close_on_exec(t).fd_get(fd).is_none()
            ),
        // Every previously non-cloexec FD stays open with the same OFD and cloexec == false
        forall|fd: int|
            t.is_open(fd) && !t.slots[fd].cloexec ==> (
                fd_close_on_exec(t).is_open(fd)
                && fd_close_on_exec(t).slots[fd] == t.slots[fd]
            ),
{
    let t2 = fd_close_on_exec(t);
    assert(t2.slots.dom().subset_of(t.slots.dom()));
    vstd::set_lib::lemma_len_subset(t2.slots.dom(), t.slots.dom());
    assert(t2.ofds.dom().subset_of(t.ofds.dom()));
    assert forall|fd: int| #[trigger] t2.slots.contains_key(fd) implies (0 <= fd && fd < t2.max_fds as int) by {
        assert(t.slots.contains_key(fd));
    }
    assert forall|fd: int| #[trigger] t2.slots.contains_key(fd) implies t2.ofds.contains_key(t2.slots[fd].ofd) by {
        let oid = t2.slots[fd].ofd;
        assert(t.slots.contains_key(fd));
        assert(t.ofds.contains_key(oid));
        let s = slots_referencing_ofd(t2.slots, oid);
        assert(s.contains(fd));
        assert(s.len() >= 1) by {
            if s.len() == 0 {
                assert(s =~= Set::empty());
            }
        }
        assert(t2.ofds.contains_key(oid));
    }
    assert forall|oid: nat| #[trigger] t2.ofds.contains_key(oid) implies (
        oid < t2.next_ofd
        && t2.ofds[oid].refcount >= 1
        && t2.ofds[oid].refcount == ofd_refcount(t2.slots, oid)
    ) by {
        assert(t.ofds.contains_key(oid));
    }
}

// =============================================================================
// Subsystem 2a: Deadlock-free `epoll` DAG (epoll.rs) & WaitQueue poll matching
// =============================================================================

pub open spec fn poll_matches(interest: u32, ready: u32) -> bool {
    if ready == 0 {
        false
    } else {
        interest == 0 || (interest & ready) != 0 || (ready & POLL_ALWAYS_REPORTED) != 0
    }
}

proof fn lemma_poll_matches_sound(interest: u32, ready: u32)
    ensures
        !poll_matches(interest, 0),
        (ready & POLLERR) != 0 ==> poll_matches(interest, ready),
        (ready & POLLHUP) != 0 ==> poll_matches(interest, ready),
{
    if (ready & POLLERR) != 0 {
        assert(ready != 0) by (bit_vector)
            requires (ready & 0x0008u32) != 0;
        assert((ready & (0x0008u32 | 0x0010u32)) != 0) by (bit_vector)
            requires (ready & 0x0008u32) != 0;
    }
    if (ready & POLLHUP) != 0 {
        assert(ready != 0) by (bit_vector)
            requires (ready & 0x0010u32) != 0;
        assert((ready & (0x0008u32 | 0x0010u32)) != 0) by (bit_vector)
            requires (ready & 0x0010u32) != 0;
    }
}

pub open spec fn has_edge(edges: Map<nat, Set<nat>>, u: nat, v: nat) -> bool {
    edges.contains_key(u) && edges[u].contains(v)
}

pub open spec fn path_of_len(edges: Map<nat, Set<nat>>, src: nat, dst: nat, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        src == dst
    } else {
        exists|mid: nat| has_edge(edges, src, mid) && path_of_len(edges, mid, dst, (k - 1) as nat)
    }
}

pub open spec fn has_path(edges: Map<nat, Set<nat>>, src: nat, dst: nat) -> bool {
    exists|k: nat| path_of_len(edges, src, dst, k)
}

pub open spec fn has_nonempty_path(edges: Map<nat, Set<nat>>, src: nat, dst: nat) -> bool {
    exists|k: nat| k >= 1 && path_of_len(edges, src, dst, k)
}

pub open spec fn path_concat_lemma_req(k1: nat, k2: nat) -> nat { k1 + k2 }

proof fn lemma_path_concat(
    edges: Map<nat, Set<nat>>,
    a: nat,
    b: nat,
    c: nat,
    k1: nat,
    k2: nat,
)
    requires
        path_of_len(edges, a, b, k1),
        path_of_len(edges, b, c, k2),
    ensures
        path_of_len(edges, a, c, k1 + k2),
    decreases k1,
{
    if k1 == 0 {
        assert(a == b);
    } else {
        let mid: nat = choose|m: nat| has_edge(edges, a, m) && path_of_len(edges, m, b, (k1 - 1) as nat);
        lemma_path_concat(edges, mid, b, c, (k1 - 1) as nat, k2);
        assert(has_edge(edges, a, mid) && path_of_len(edges, mid, c, ((k1 + k2) - 1) as nat));
    }
}

proof fn lemma_path_mono_add_edge(
    edges: Map<nat, Set<nat>>,
    p: nat,
    c: nat,
    src: nat,
    dst: nat,
    k: nat,
)
    requires
        path_of_len(edges, src, dst, k),
    ensures
        path_of_len(add_edge_map(edges, p, c), src, dst, k),
    decreases k,
{
    let edges2 = add_edge_map(edges, p, c);
    if k == 0 {
    } else {
        let mid: nat = choose|m: nat| has_edge(edges, src, m) && path_of_len(edges, m, dst, (k - 1) as nat);
        lemma_path_mono_add_edge(edges, p, c, mid, dst, (k - 1) as nat);
        assert(has_edge(edges2, src, mid));
    }
}

proof fn lemma_path_mono_subset(
    sub: Map<nat, Set<nat>>,
    sup: Map<nat, Set<nat>>,
    src: nat,
    dst: nat,
    k: nat,
)
    requires
        forall|u: nat, v: nat| has_edge(sub, u, v) ==> has_edge(sup, u, v),
        path_of_len(sub, src, dst, k),
    ensures
        path_of_len(sup, src, dst, k),
    decreases k,
{
    if k == 0 {
    } else {
        let mid: nat = choose|m: nat| has_edge(sub, src, m) && path_of_len(sub, m, dst, (k - 1) as nat);
        lemma_path_mono_subset(sub, sup, mid, dst, (k - 1) as nat);
    }
}

pub open spec fn add_edge_map(edges: Map<nat, Set<nat>>, p: nat, c: nat) -> Map<nat, Set<nat>> {
    let cur = if edges.contains_key(p) { edges[p] } else { Set::empty() };
    edges.insert(p, cur.insert(c))
}

pub open spec fn remove_edge_map(edges: Map<nat, Set<nat>>, p: nat, c: nat) -> Map<nat, Set<nat>> {
    if edges.contains_key(p) {
        edges.insert(p, edges[p].remove(c))
    } else {
        edges
    }
}

pub open spec fn remove_node_edges(edges: Map<nat, Set<nat>>, id: nat) -> Map<nat, Set<nat>> {
    Map::new(
        edges.dom().remove(id),
        |u: nat| edges[u].remove(id),
    )
}

// Decomposes any path in `add_edge_map(edges, p, c)` into either a path in `edges`
// or a prefix `src ->* p`, edge `p -> c`, and suffix `c ->* dst` (assuming no cycle via c->*p).
proof fn lemma_add_edge_path_split(
    edges: Map<nat, Set<nat>>,
    p: nat,
    c: nat,
    src: nat,
    dst: nat,
    k: nat,
)
    requires
        !has_path(edges, c, p),
        path_of_len(add_edge_map(edges, p, c), src, dst, k),
    ensures
        path_of_len(edges, src, dst, k)
        || exists|k1: nat, k2: nat|
            k == k1 + 1 + k2
            && path_of_len(edges, src, p, k1)
            && path_of_len(edges, c, dst, k2),
    decreases k,
{
    let edges2 = add_edge_map(edges, p, c);
    if k == 0 {
        assert(src == dst);
    } else {
        let mid: nat = choose|m: nat| has_edge(edges2, src, m) && path_of_len(edges2, m, dst, (k - 1) as nat);
        lemma_add_edge_path_split(edges, p, c, mid, dst, (k - 1) as nat);
        let is_new_edge = src == p && mid == c && !has_edge(edges, p, c);
        if is_new_edge {
            if path_of_len(edges, c, dst, (k - 1) as nat) {
                assert(k == 0nat + 1 + (k - 1) as nat);
                assert(path_of_len(edges, p, p, 0));
            } else {
                // Impossible: would give c ->* p in `edges`
                let (k1, k2): (nat, nat) = choose|a: nat, b: nat|
                    (k - 1) as nat == a + 1 + b
                    && path_of_len(edges, c, p, a)
                    && path_of_len(edges, c, dst, b);
                assert(has_path(edges, c, p));
            }
        } else {
            assert(has_edge(edges, src, mid));
            if path_of_len(edges, mid, dst, (k - 1) as nat) {
                assert(path_of_len(edges, src, dst, k));
            } else {
                let (k1, k2): (nat, nat) = choose|a: nat, b: nat|
                    (k - 1) as nat == a + 1 + b
                    && path_of_len(edges, mid, p, a)
                    && path_of_len(edges, c, dst, b);
                assert(path_of_len(edges, src, p, k1 + 1));
                assert(k == (k1 + 1) + 1 + k2);
            }
        }
    }
}

pub open spec fn depth_bounded_from(edges: Map<nat, Set<nat>>, node: nat, bound: nat) -> bool {
    forall|dst: nat, k: nat| path_of_len(edges, node, dst, k) ==> k <= bound
}

pub open spec fn depth_bounded_to(edges: Map<nat, Set<nat>>, node: nat, bound: nat) -> bool {
    forall|src: nat, k: nat| path_of_len(edges, src, node, k) ==> k <= bound
}

pub open spec fn all_paths_bounded(edges: Map<nat, Set<nat>>, max_d: nat) -> bool {
    forall|src: nat, dst: nat, k: nat| path_of_len(edges, src, dst, k) ==> k <= max_d
}

pub open spec fn is_acyclic(edges: Map<nat, Set<nat>>) -> bool {
    forall|u: nat| !has_nonempty_path(edges, u, u)
}

pub struct EpollState {
    pub instances: Set<nat>,
    pub edges: Map<nat, Set<nat>>,
}

impl EpollState {
    pub open spec fn empty() -> EpollState {
        EpollState {
            instances: Set::empty(),
            edges: Map::empty(),
        }
    }

    pub open spec fn wf(&self) -> bool {
        &&& self.edges.dom().subset_of(self.instances)
        &&& forall|u: nat, v: nat|
            has_edge(self.edges, u, v) ==> (self.instances.contains(u) && self.instances.contains(v))
        &&& is_acyclic(self.edges)
        &&& all_paths_bounded(self.edges, MAX_EPOLL_NESTING_DEPTH)
    }
}

// Predicate: there exists valid ancestor/descendant depth bounds whose sum + 1 <= MAX_EPOLL_NESTING_DEPTH
// (matching epoll.rs:880-886: `ancestor_depth(ep_id) + 1 + descendant_depth(child_id) <= MAX_EPOLL_NESTING_DEPTH`)
pub open spec fn add_edge_within_depth(edges: Map<nat, Set<nat>>, p: nat, c: nat) -> bool {
    exists|anc: nat, desc: nat|
        depth_bounded_to(edges, p, anc)
        && depth_bounded_from(edges, c, desc)
        && anc + 1 + desc <= MAX_EPOLL_NESTING_DEPTH
}

pub open spec fn epoll_create(s: EpollState, id: nat) -> (EpollState, Result<(), Errno>) {
    if s.instances.contains(id) {
        (s, Err(Errno::Eexist))
    } else {
        (
            EpollState {
                instances: s.instances.insert(id),
                edges: s.edges,
            },
            Ok(()),
        )
    }
}

pub open spec fn epoll_ctl_add(
    s: EpollState,
    parent: nat,
    child: nat,
) -> (EpollState, Result<(), Errno>) {
    if !s.instances.contains(parent) || !s.instances.contains(child) {
        (s, Err(Errno::Einval))
    } else if parent == child {
        // epoll.rs:825: self-monitoring rejected with EINVAL
        (s, Err(Errno::Einval))
    } else if has_edge(s.edges, parent, child) {
        (s, Err(Errno::Eexist))
    } else if has_path(s.edges, child, parent) {
        // epoll.rs:877: cycle-forming edge rejected with EINVAL
        (s, Err(Errno::Einval))
    } else if !add_edge_within_depth(s.edges, parent, child) {
        // epoll.rs:884: over-depth edge rejected with EINVAL
        (s, Err(Errno::Einval))
    } else {
        (
            EpollState {
                instances: s.instances,
                edges: add_edge_map(s.edges, parent, child),
            },
            Ok(()),
        )
    }
}

pub open spec fn epoll_ctl_del(
    s: EpollState,
    parent: nat,
    child: nat,
) -> (EpollState, Result<(), Errno>) {
    if !s.instances.contains(parent) || !has_edge(s.edges, parent, child) {
        (s, Err(Errno::Enoent))
    } else {
        (
            EpollState {
                instances: s.instances,
                edges: remove_edge_map(s.edges, parent, child),
            },
            Ok(()),
        )
    }
}

pub open spec fn epoll_destroy(s: EpollState, id: nat) -> (EpollState, Result<(), Errno>) {
    if !s.instances.contains(id) {
        (s, Err(Errno::Enoent))
    } else {
        (
            EpollState {
                instances: s.instances.remove(id),
                edges: remove_node_edges(s.edges, id),
            },
            Ok(()),
        )
    }
}

proof fn lemma_epoll_create_preserves_wf(s: EpollState, id: nat)
    requires
        s.wf(),
    ensures
        epoll_create(s, id).0.wf(),
{
    let s2 = epoll_create(s, id).0;
    assert(s2.edges =~= s.edges);
}

proof fn lemma_epoll_ctl_add_preserves_wf(s: EpollState, parent: nat, child: nat)
    requires
        s.wf(),
    ensures
        epoll_ctl_add(s, parent, child).0.wf(),
        (parent == child || has_path(s.edges, child, parent) || !add_edge_within_depth(s.edges, parent, child))
            ==> epoll_ctl_add(s, parent, child).0 == s,
        (s.instances.contains(parent) && s.instances.contains(child) && !has_edge(s.edges, parent, child)
            && (parent == child || has_path(s.edges, child, parent) || !add_edge_within_depth(s.edges, parent, child)))
            ==> epoll_ctl_add(s, parent, child).1 == Err::<(), Errno>(Errno::Einval),
{
    let (s2, res) = epoll_ctl_add(s, parent, child);
    if res.is_ok() {
        assert(!has_path(s.edges, child, parent));
        assert(add_edge_within_depth(s.edges, parent, child));
        let (anc, desc): (nat, nat) = choose|a: nat, d: nat|
            depth_bounded_to(s.edges, parent, a)
            && depth_bounded_from(s.edges, child, d)
            && a + 1 + d <= MAX_EPOLL_NESTING_DEPTH;

        assert(s2.edges.dom().subset_of(s2.instances));
        assert forall|u: nat, v: nat| has_edge(s2.edges, u, v) implies (s2.instances.contains(u) && s2.instances.contains(v)) by {
            if u == parent && v == child {
            } else {
                assert(has_edge(s.edges, u, v));
            }
        }

        // 1. Prove acyclicity of s2.edges
        assert forall|u: nat| !has_nonempty_path(s2.edges, u, u) by {
            if has_nonempty_path(s2.edges, u, u) {
                let k: nat = choose|k: nat| k >= 1 && path_of_len(s2.edges, u, u, k);
                lemma_add_edge_path_split(s.edges, parent, child, u, u, k);
                if path_of_len(s.edges, u, u, k) {
                    assert(has_nonempty_path(s.edges, u, u));
                } else {
                    let (k1, k2): (nat, nat) = choose|k1: nat, k2: nat|
                        k == k1 + 1 + k2
                        && path_of_len(s.edges, u, parent, k1)
                        && path_of_len(s.edges, child, u, k2);
                    lemma_path_concat(s.edges, child, u, parent, k2, k1);
                    assert(has_path(s.edges, child, parent));
                }
            }
        }

        // 2. Prove all paths bounded by MAX_EPOLL_NESTING_DEPTH
        assert forall|src: nat, dst: nat, k: nat|
            path_of_len(s2.edges, src, dst, k) implies k <= MAX_EPOLL_NESTING_DEPTH
        by {
            if path_of_len(s2.edges, src, dst, k) {
                lemma_add_edge_path_split(s.edges, parent, child, src, dst, k);
                if path_of_len(s.edges, src, dst, k) {
                    assert(k <= MAX_EPOLL_NESTING_DEPTH);
                } else {
                    let (k1, k2): (nat, nat) = choose|k1: nat, k2: nat|
                        k == k1 + 1 + k2
                        && path_of_len(s.edges, src, parent, k1)
                        && path_of_len(s.edges, child, dst, k2);
                    assert(k1 <= anc);
                    assert(k2 <= desc);
                    assert(k <= MAX_EPOLL_NESTING_DEPTH);
                }
            }
        }
    }
}

proof fn lemma_epoll_ctl_del_preserves_wf(s: EpollState, parent: nat, child: nat)
    requires
        s.wf(),
    ensures
        epoll_ctl_del(s, parent, child).0.wf(),
{
    let (s2, res) = epoll_ctl_del(s, parent, child);
    if res.is_ok() {
        assert forall|u: nat, v: nat| has_edge(s2.edges, u, v) implies has_edge(s.edges, u, v) by {}
        assert forall|u: nat| !has_nonempty_path(s2.edges, u, u) by {
            if has_nonempty_path(s2.edges, u, u) {
                let k: nat = choose|k: nat| k >= 1 && path_of_len(s2.edges, u, u, k);
                lemma_path_mono_subset(s2.edges, s.edges, u, u, k);
                assert(has_nonempty_path(s.edges, u, u));
            }
        }
        assert forall|src: nat, dst: nat, k: nat|
            path_of_len(s2.edges, src, dst, k) implies k <= MAX_EPOLL_NESTING_DEPTH
        by {
            if path_of_len(s2.edges, src, dst, k) {
                lemma_path_mono_subset(s2.edges, s.edges, src, dst, k);
            }
        }
    }
}

proof fn lemma_epoll_destroy_preserves_wf(s: EpollState, id: nat)
    requires
        s.wf(),
    ensures
        epoll_destroy(s, id).0.wf(),
{
    let (s2, res) = epoll_destroy(s, id);
    if res.is_ok() {
        assert(s2.edges.dom().subset_of(s2.instances));
        assert forall|u: nat, v: nat| has_edge(s2.edges, u, v) implies has_edge(s.edges, u, v) by {}
        assert forall|u: nat, v: nat|
            has_edge(s2.edges, u, v) implies (s2.instances.contains(u) && s2.instances.contains(v))
        by {}
        assert forall|u: nat| !has_nonempty_path(s2.edges, u, u) by {
            if has_nonempty_path(s2.edges, u, u) {
                let k: nat = choose|k: nat| k >= 1 && path_of_len(s2.edges, u, u, k);
                lemma_path_mono_subset(s2.edges, s.edges, u, u, k);
                assert(has_nonempty_path(s.edges, u, u));
            }
        }
        assert forall|src: nat, dst: nat, k: nat|
            path_of_len(s2.edges, src, dst, k) implies k <= MAX_EPOLL_NESTING_DEPTH
        by {
            if path_of_len(s2.edges, src, dst, k) {
                lemma_path_mono_subset(s2.edges, s.edges, src, dst, k);
            }
        }
    }
}

// Bounded cycle-free readiness walk (mirrors epoll.rs:1260,1312 `has_live_ready_event`)
pub open spec fn has_live_ready_walk(
    edges: Map<nat, Set<nat>>,
    leaf_ready: Set<nat>,
    node: nat,
    remaining_depth: nat,
) -> bool
    decreases remaining_depth,
{
    leaf_ready.contains(node)
    || (remaining_depth > 0
        && exists|child: nat|
            has_edge(edges, node, child)
            && has_live_ready_walk(edges, leaf_ready, child, (remaining_depth - 1) as nat))
}

proof fn lemma_ready_walk_complete_within_depth(
    edges: Map<nat, Set<nat>>,
    leaf_ready: Set<nat>,
    src: nat,
    dst: nat,
    k: nat,
    budget: nat,
)
    requires
        path_of_len(edges, src, dst, k),
        leaf_ready.contains(dst),
        k <= budget,
    ensures
        has_live_ready_walk(edges, leaf_ready, src, budget),
    decreases k,
{
    if k == 0 {
        assert(src == dst);
    } else {
        let mid: nat = choose|m: nat| has_edge(edges, src, m) && path_of_len(edges, m, dst, (k - 1) as nat);
        lemma_ready_walk_complete_within_depth(edges, leaf_ready, mid, dst, (k - 1) as nat, (budget - 1) as nat);
        assert(budget > 0);
        assert(has_edge(edges, src, mid) && has_live_ready_walk(edges, leaf_ready, mid, (budget - 1) as nat));
    }
}

// Completeness & termination of bounded depth-4 readiness walk on any well-formed EpollState
proof fn theorem_epoll_bounded_cycle_free_readiness(
    s: EpollState,
    leaf_ready: Set<nat>,
    src: nat,
    dst: nat,
)
    requires
        s.wf(),
        has_path(s.edges, src, dst),
        leaf_ready.contains(dst),
    ensures
        has_live_ready_walk(s.edges, leaf_ready, src, MAX_EPOLL_NESTING_DEPTH),
        forall|k: nat| path_of_len(s.edges, src, dst, k) ==> k <= MAX_EPOLL_NESTING_DEPTH,
        !has_nonempty_path(s.edges, src, src),
{
    let k: nat = choose|k: nat| path_of_len(s.edges, src, dst, k);
    assert(k <= MAX_EPOLL_NESTING_DEPTH);
    lemma_ready_walk_complete_within_depth(s.edges, leaf_ready, src, dst, k, MAX_EPOLL_NESTING_DEPTH);
}

// =============================================================================
// Subsystem 2b: Deadlock-free `futex` wait queues (futex_rseq.rs)
// =============================================================================

#[derive(PartialEq, Eq)]
pub enum FutexKey {
    Private { asid: u16, uaddr: u64 },
    Shared { backing_id: u64, offset: u64 },
}

#[derive(PartialEq, Eq)]
pub enum TaskStatus {
    Runnable,
    Blocked,
    Exited,
}

pub struct FutexWaiter {
    pub tid: nat,
    pub bitset: u32,
    pub sleep_gen: nat,
}

pub open spec fn seq_tids_unique(q: Seq<FutexWaiter>) -> bool {
    forall|i: int, j: int|
        0 <= i && i < q.len() && 0 <= j && j < q.len() && i != j ==> q[i].tid != q[j].tid
}

pub open spec fn seq_contains_tid(q: Seq<FutexWaiter>, tid: nat) -> bool {
    exists|i: int| 0 <= i && i < q.len() && q[i].tid == tid
}

pub open spec fn waiter_is_live(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    w: FutexWaiter,
) -> bool {
    live_tasks.contains(w.tid)
    && status.contains_key(w.tid)
    && status[w.tid] == TaskStatus::Blocked
    && gen.contains_key(w.tid)
    && gen[w.tid] == w.sleep_gen
}

pub open spec fn sum_queue_lens(queues: Map<FutexKey, Seq<FutexWaiter>>) -> nat {
    queues.values().fold(0nat, |acc: nat, q: Seq<FutexWaiter>| acc + q.len())
}

pub open spec fn remove_tid_from_seq(q: Seq<FutexWaiter>, tid: nat) -> Seq<FutexWaiter>
    decreases q.len(),
{
    if q.len() == 0 {
        Seq::empty()
    } else if q[0].tid == tid {
        remove_tid_from_seq(q.subrange(1, q.len() as int), tid)
    } else {
        seq![q[0]].add(remove_tid_from_seq(q.subrange(1, q.len() as int), tid))
    }
}

#[verifier::spinoff_prover]
proof fn lemma_remove_tid_from_seq_props(q: Seq<FutexWaiter>, tid: nat)
    requires
        seq_tids_unique(q),
    ensures
        seq_tids_unique(remove_tid_from_seq(q, tid)),
        !seq_contains_tid(remove_tid_from_seq(q, tid), tid),
        forall|t: nat| t != tid ==> (seq_contains_tid(remove_tid_from_seq(q, tid), t) == seq_contains_tid(q, t)),
        seq_contains_tid(q, tid) ==> remove_tid_from_seq(q, tid).len() == (q.len() - 1) as nat,
        !seq_contains_tid(q, tid) ==> remove_tid_from_seq(q, tid) =~= q,
    decreases q.len(),
{
    if q.len() == 0 {
    } else {
        let tail = q.subrange(1, q.len() as int);
        assert(seq_tids_unique(tail)) by {
            assert forall|i: int, j: int|
                0 <= i && i < tail.len() && 0 <= j && j < tail.len() && i != j
                implies tail[i].tid != tail[j].tid
            by {
                assert(tail[i] == q[i + 1]);
                assert(tail[j] == q[j + 1]);
            }
        }
        lemma_remove_tid_from_seq_props(tail, tid);
        let rt = remove_tid_from_seq(tail, tid);
        if q[0].tid == tid {
            assert(!seq_contains_tid(tail, tid)) by {
                if seq_contains_tid(tail, tid) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == tid;
                    assert(q[0].tid == q[i + 1].tid);
                }
            }
            assert(rt =~= tail);
            assert(seq_contains_tid(q, tid)) by {
                assert(q[0].tid == tid);
            }
            assert forall|t: nat| t != tid implies (seq_contains_tid(rt, t) == seq_contains_tid(q, t)) by {
                assert(rt =~= tail);
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(q[i + 1].tid == t);
                    assert(seq_contains_tid(q, t));
                }
                if seq_contains_tid(q, t) {
                    let i: int = choose|i: int| 0 <= i && i < q.len() && q[i].tid == t;
                    assert(i >= 1);
                    assert(tail[i - 1].tid == t);
                    assert(seq_contains_tid(tail, t));
                }
            }
        } else {
            let res = seq![q[0]].add(rt);
            assert(res.len() == rt.len() + 1);
            assert(seq_tids_unique(res)) by {
                assert forall|i: int, j: int|
                    0 <= i && i < res.len() && 0 <= j && j < res.len() && i != j
                    implies res[i].tid != res[j].tid
                by {
                    if i == 0 {
                        assert(res[j] == rt[j - 1]);
                        let t = rt[j - 1].tid;
                        if t == q[0].tid {
                            assert(seq_contains_tid(rt, q[0].tid));
                            assert(seq_contains_tid(tail, q[0].tid));
                            let k: int = choose|k: int| 0 <= k && k < tail.len() && tail[k].tid == q[0].tid;
                            assert(q[0].tid == q[k + 1].tid);
                        }
                    } else if j == 0 {
                        assert(res[i] == rt[i - 1]);
                        let t = rt[i - 1].tid;
                        if t == q[0].tid {
                            assert(seq_contains_tid(rt, q[0].tid));
                            assert(seq_contains_tid(tail, q[0].tid));
                            let k: int = choose|k: int| 0 <= k && k < tail.len() && tail[k].tid == q[0].tid;
                            assert(q[0].tid == q[k + 1].tid);
                        }
                    } else {
                        assert(res[i] == rt[i - 1]);
                        assert(res[j] == rt[j - 1]);
                    }
                }
            }
            assert(!seq_contains_tid(res, tid)) by {
                if seq_contains_tid(res, tid) {
                    let i: int = choose|i: int| 0 <= i && i < res.len() && res[i].tid == tid;
                    if i == 0 {
                        assert(q[0].tid == tid);
                    } else {
                        assert(rt[i - 1].tid == tid);
                        assert(seq_contains_tid(rt, tid));
                    }
                }
            }
            assert forall|t: nat| t != tid implies (seq_contains_tid(res, t) == seq_contains_tid(q, t)) by {
                if t == q[0].tid {
                    assert(res[0].tid == t);
                    assert(q[0].tid == t);
                } else {
                    if seq_contains_tid(res, t) {
                        let i: int = choose|i: int| 0 <= i && i < res.len() && res[i].tid == t;
                        assert(i >= 1);
                        assert(rt[i - 1].tid == t);
                        assert(seq_contains_tid(rt, t));
                        assert(seq_contains_tid(tail, t));
                        let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j].tid == t;
                        assert(q[j + 1].tid == t);
                        assert(seq_contains_tid(q, t));
                    }
                    if seq_contains_tid(q, t) {
                        let i: int = choose|i: int| 0 <= i && i < q.len() && q[i].tid == t;
                        assert(i >= 1);
                        assert(tail[i - 1].tid == t);
                        assert(seq_contains_tid(tail, t));
                        assert(seq_contains_tid(rt, t));
                        let j: int = choose|j: int| 0 <= j && j < rt.len() && rt[j].tid == t;
                        assert(res[j + 1].tid == t);
                        assert(seq_contains_tid(res, t));
                    }
                }
            }
            if seq_contains_tid(q, tid) {
                let i: int = choose|i: int| 0 <= i && i < q.len() && q[i].tid == tid;
                assert(i >= 1);
                assert(tail[i - 1].tid == tid);
                assert(seq_contains_tid(tail, tid));
            } else {
                assert(!seq_contains_tid(tail, tid));
                assert(rt =~= tail);
                assert(res =~= q);
            }
        }
    }
}

pub open spec fn fifo_wake_split(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_wake: nat,
    bitset: u32,
) -> (Seq<FutexWaiter>, Seq<FutexWaiter>, Seq<FutexWaiter>)
    // returns (woken, reaped_stale, remaining)
    decreases q.len(),
{
    if q.len() == 0 {
        (Seq::empty(), Seq::empty(), Seq::empty())
    } else if max_wake == 0 {
        (Seq::empty(), Seq::empty(), q)
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        if !waiter_is_live(live_tasks, status, gen, head) {
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset);
            (w, seq![head].add(stale), rem)
        } else if (head.bitset & bitset) != 0 {
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, (max_wake - 1) as nat, bitset);
            (seq![head].add(w), stale, rem)
        } else {
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset);
            (w, stale, seq![head].add(rem))
        }
    }
}

pub open spec fn fifo_requeue_split(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_requeue: nat,
) -> (Seq<FutexWaiter>, Seq<FutexWaiter>, Seq<FutexWaiter>)
    // returns (moved, reaped_stale, remaining)
    decreases q.len(),
{
    if q.len() == 0 || max_requeue == 0 {
        (Seq::empty(), Seq::empty(), q)
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        if !waiter_is_live(live_tasks, status, gen, head) {
            let (m, stale, rem) = fifo_requeue_split(live_tasks, status, gen, tail, max_requeue);
            (m, seq![head].add(stale), rem)
        } else {
            let (m, stale, rem) = fifo_requeue_split(live_tasks, status, gen, tail, (max_requeue - 1) as nat);
            (seq![head].add(m), stale, rem)
        }
    }
}

pub open spec fn seq_to_tid_set(q: Seq<FutexWaiter>) -> Set<nat>
    decreases q.len(),
{
    if q.len() == 0 {
        Set::empty()
    } else {
        seq_to_tid_set(q.subrange(1, q.len() as int)).insert(q[0].tid)
    }
}

proof fn lemma_seq_to_tid_set_spec(q: Seq<FutexWaiter>)
    ensures
        forall|t: nat| seq_to_tid_set(q).contains(t) == seq_contains_tid(q, t),
    decreases q.len(),
{
    if q.len() == 0 {
    } else {
        let tail = q.subrange(1, q.len() as int);
        lemma_seq_to_tid_set_spec(tail);
        assert forall|t: nat|
            seq_to_tid_set(q).contains(t) == seq_contains_tid(q, t)
        by {
            if t == q[0].tid {
                assert(q[0].tid == t);
            } else {
                if seq_contains_tid(q, t) {
                    let i: int = choose|i: int| 0 <= i && i < q.len() && q[i].tid == t;
                    assert(i >= 1);
                    assert(tail[i - 1].tid == t);
                }
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(q[i + 1].tid == t);
                }
            }
        }
    }
}

proof fn lemma_cons_tids_unique(head: FutexWaiter, xs: Seq<FutexWaiter>)
    requires
        seq_tids_unique(xs),
        !seq_to_tid_set(xs).contains(head.tid),
    ensures
        seq_tids_unique(seq![head].add(xs)),
{
    lemma_seq_to_tid_set_spec(xs);
    let res = seq![head].add(xs);
    assert forall|i: int, j: int|
        0 <= i && i < res.len() && 0 <= j && j < res.len() && i != j
        implies res[i].tid != res[j].tid
    by {
        if i == 0 {
            assert(res[j] == xs[j - 1]);
            if xs[j - 1].tid == head.tid {
                assert(seq_contains_tid(xs, head.tid));
            }
        } else if j == 0 {
            assert(res[i] == xs[i - 1]);
            if xs[i - 1].tid == head.tid {
                assert(seq_contains_tid(xs, head.tid));
            }
        } else {
            assert(res[i] == xs[i - 1]);
            assert(res[j] == xs[j - 1]);
        }
    }
}

proof fn lemma_seq_to_tid_set_cons(head: FutexWaiter, xs: Seq<FutexWaiter>)
    ensures
        seq_to_tid_set(seq![head].add(xs)) =~= seq_to_tid_set(xs).insert(head.tid),
{
    let res = seq![head].add(xs);
    assert(res.len() >= 1);
    assert(res[0] == head);
    assert(res.subrange(1, res.len() as int) =~= xs);
}

proof fn lemma_fifo_wake_split_spec(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_wake: nat,
    bitset: u32,
)
    requires
        seq_tids_unique(q),
    ensures
        ({
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, q, max_wake, bitset);
            &&& w.len() <= max_wake
            &&& w.len() + stale.len() + rem.len() == q.len()
            &&& seq_tids_unique(w)
            &&& seq_tids_unique(stale)
            &&& seq_tids_unique(rem)
            &&& seq_to_tid_set(w).disjoint(seq_to_tid_set(rem))
            &&& seq_to_tid_set(w).disjoint(seq_to_tid_set(stale))
            &&& seq_to_tid_set(rem).disjoint(seq_to_tid_set(stale))
            &&& seq_to_tid_set(w).union(seq_to_tid_set(stale)).union(seq_to_tid_set(rem)) =~= seq_to_tid_set(q)
            &&& forall|i: int| 0 <= i && i < w.len() ==> (
                waiter_is_live(live_tasks, status, gen, w[i])
                && (w[i].bitset & bitset) != 0
            )
            // No lost wakeup: if fewer than max_wake were woken, no remaining live waiter matches bitset
            &&& (w.len() < max_wake ==> forall|i: int| 0 <= i && i < rem.len() ==> (
                !waiter_is_live(live_tasks, status, gen, rem[i]) || (rem[i].bitset & bitset) == 0
            ))
        }),
    decreases q.len(),
{
    if q.len() == 0 {
    } else if max_wake == 0 {
        lemma_seq_to_tid_set_spec(q);
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        assert(seq_tids_unique(tail)) by {
            assert forall|i: int, j: int|
                0 <= i && i < tail.len() && 0 <= j && j < tail.len() && i != j
                implies tail[i].tid != tail[j].tid
            by {
                assert(tail[i] == q[i + 1]);
                assert(tail[j] == q[j + 1]);
            }
        }
        assert(!seq_contains_tid(tail, head.tid)) by {
            if seq_contains_tid(tail, head.tid) {
                let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == head.tid;
                assert(q[0].tid == q[i + 1].tid);
            }
        }
        lemma_seq_to_tid_set_spec(tail);
        lemma_seq_to_tid_set_spec(q);
        if !waiter_is_live(live_tasks, status, gen, head) {
            lemma_fifo_wake_split_spec(live_tasks, status, gen, tail, max_wake, bitset);
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset);
            let stale2 = seq![head].add(stale);
            lemma_seq_to_tid_set_spec(w);
            lemma_seq_to_tid_set_spec(stale);
            lemma_seq_to_tid_set_spec(stale2);
            lemma_seq_to_tid_set_spec(rem);
            lemma_seq_to_tid_set_cons(head, stale);
            lemma_cons_tids_unique(head, stale);
        } else if (head.bitset & bitset) != 0 {
            lemma_fifo_wake_split_spec(live_tasks, status, gen, tail, (max_wake - 1) as nat, bitset);
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, (max_wake - 1) as nat, bitset);
            let w2 = seq![head].add(w);
            lemma_seq_to_tid_set_spec(w);
            lemma_seq_to_tid_set_spec(w2);
            lemma_seq_to_tid_set_spec(stale);
            lemma_seq_to_tid_set_spec(rem);
            lemma_seq_to_tid_set_cons(head, w);
            lemma_cons_tids_unique(head, w);
            assert forall|i: int| 0 <= i && i < w2.len() implies (
                waiter_is_live(live_tasks, status, gen, w2[i]) && (w2[i].bitset & bitset) != 0
            ) by {
                if i > 0 {
                    assert(w2[i] == w[i - 1]);
                }
            }
        } else {
            lemma_fifo_wake_split_spec(live_tasks, status, gen, tail, max_wake, bitset);
            let (w, stale, rem) = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset);
            let rem2 = seq![head].add(rem);
            lemma_seq_to_tid_set_spec(w);
            lemma_seq_to_tid_set_spec(stale);
            lemma_seq_to_tid_set_spec(rem);
            lemma_seq_to_tid_set_spec(rem2);
            lemma_seq_to_tid_set_cons(head, rem);
            lemma_cons_tids_unique(head, rem);
            if w.len() < max_wake {
                assert forall|i: int| 0 <= i && i < rem2.len() implies (
                    !waiter_is_live(live_tasks, status, gen, rem2[i]) || (rem2[i].bitset & bitset) == 0
                ) by {
                    if i > 0 {
                        assert(rem2[i] == rem[i - 1]);
                    }
                }
            }
        }
    }
}

proof fn lemma_fifo_requeue_split_spec(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_requeue: nat,
)
    requires
        seq_tids_unique(q),
    ensures
        ({
            let (m, stale, rem) = fifo_requeue_split(live_tasks, status, gen, q, max_requeue);
            &&& m.len() <= max_requeue
            &&& m.len() + stale.len() + rem.len() == q.len()
            &&& seq_tids_unique(m)
            &&& seq_tids_unique(stale)
            &&& seq_tids_unique(rem)
            &&& seq_to_tid_set(m).disjoint(seq_to_tid_set(rem))
            &&& seq_to_tid_set(m).disjoint(seq_to_tid_set(stale))
            &&& seq_to_tid_set(rem).disjoint(seq_to_tid_set(stale))
            &&& seq_to_tid_set(m).union(seq_to_tid_set(stale)).union(seq_to_tid_set(rem)) =~= seq_to_tid_set(q)
            &&& forall|i: int| 0 <= i && i < m.len() ==> waiter_is_live(live_tasks, status, gen, m[i])
        }),
    decreases q.len(),
{
    if q.len() == 0 || max_requeue == 0 {
        lemma_seq_to_tid_set_spec(q);
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        assert(seq_tids_unique(tail)) by {
            assert forall|i: int, j: int|
                0 <= i && i < tail.len() && 0 <= j && j < tail.len() && i != j
                implies tail[i].tid != tail[j].tid
            by {
                assert(tail[i] == q[i + 1]);
                assert(tail[j] == q[j + 1]);
            }
        }
        assert(!seq_contains_tid(tail, head.tid)) by {
            if seq_contains_tid(tail, head.tid) {
                let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == head.tid;
                assert(q[0].tid == q[i + 1].tid);
            }
        }
        lemma_seq_to_tid_set_spec(tail);
        lemma_seq_to_tid_set_spec(q);
        lemma_fifo_requeue_split_spec(live_tasks, status, gen, tail, if !waiter_is_live(live_tasks, status, gen, head) { max_requeue } else { (max_requeue - 1) as nat });
        if !waiter_is_live(live_tasks, status, gen, head) {
            let (m, stale, rem) = fifo_requeue_split(live_tasks, status, gen, tail, max_requeue);
            let stale2 = seq![head].add(stale);
            lemma_seq_to_tid_set_spec(m);
            lemma_seq_to_tid_set_spec(stale);
            lemma_seq_to_tid_set_spec(stale2);
            lemma_seq_to_tid_set_spec(rem);
            lemma_seq_to_tid_set_cons(head, stale);
            lemma_cons_tids_unique(head, stale);
        } else {
            let (m, stale, rem) = fifo_requeue_split(live_tasks, status, gen, tail, (max_requeue - 1) as nat);
            let m2 = seq![head].add(m);
            lemma_seq_to_tid_set_spec(m);
            lemma_seq_to_tid_set_spec(m2);
            lemma_seq_to_tid_set_spec(stale);
            lemma_seq_to_tid_set_spec(rem);
            lemma_seq_to_tid_set_cons(head, m);
            lemma_cons_tids_unique(head, m);
            assert forall|i: int| 0 <= i && i < m2.len() implies waiter_is_live(live_tasks, status, gen, m2[i]) by {
                if i > 0 {
                    assert(m2[i] == m[i - 1]);
                }
            }
        }
    }
}

pub open spec fn set_status_for_seq(
    m: Map<nat, TaskStatus>,
    s: Seq<FutexWaiter>,
    val: TaskStatus,
) -> Map<nat, TaskStatus>
    decreases s.len(),
{
    if s.len() == 0 {
        m
    } else {
        set_status_for_seq(m.insert(s[0].tid, val), s.subrange(1, s.len() as int), val)
    }
}

pub open spec fn set_rax_for_seq(
    m: Map<nat, int>,
    s: Seq<FutexWaiter>,
    val: int,
) -> Map<nat, int>
    decreases s.len(),
{
    if s.len() == 0 {
        m
    } else {
        set_rax_for_seq(m.insert(s[0].tid, val), s.subrange(1, s.len() as int), val)
    }
}

pub open spec fn remove_seq_from_tid_map(
    m: Map<nat, FutexKey>,
    s: Seq<FutexWaiter>,
) -> Map<nat, FutexKey>
    decreases s.len(),
{
    if s.len() == 0 {
        m
    } else {
        remove_seq_from_tid_map(m.remove(s[0].tid), s.subrange(1, s.len() as int))
    }
}

pub open spec fn set_key_for_seq(
    m: Map<nat, FutexKey>,
    s: Seq<FutexWaiter>,
    k: FutexKey,
) -> Map<nat, FutexKey>
    decreases s.len(),
{
    if s.len() == 0 {
        m
    } else {
        set_key_for_seq(m.insert(s[0].tid, k), s.subrange(1, s.len() as int), k)
    }
}

proof fn lemma_set_status_for_seq_spec(
    m: Map<nat, TaskStatus>,
    s: Seq<FutexWaiter>,
    val: TaskStatus,
)
    ensures
        set_status_for_seq(m, s, val).dom() =~= m.dom().union(seq_to_tid_set(s)),
        forall|t: nat| seq_contains_tid(s, t) ==> set_status_for_seq(m, s, val)[t] == val,
        forall|t: nat| !seq_contains_tid(s, t) && m.contains_key(t) ==> set_status_for_seq(m, s, val)[t] == m[t],
    decreases s.len(),
{
    if s.len() == 0 {
    } else {
        let tail = s.subrange(1, s.len() as int);
        lemma_set_status_for_seq_spec(m.insert(s[0].tid, val), tail, val);
        lemma_seq_to_tid_set_spec(s);
        lemma_seq_to_tid_set_spec(tail);
        assert forall|t: nat|
            seq_contains_tid(s, t) implies set_status_for_seq(m, s, val)[t] == val
        by {
            if t == s[0].tid {
                if seq_contains_tid(tail, t) {
                } else {
                    assert(set_status_for_seq(m.insert(s[0].tid, val), tail, val)[t] == m.insert(s[0].tid, val)[t]);
                }
            } else {
                let i: int = choose|i: int| 0 <= i && i < s.len() && s[i].tid == t;
                assert(i >= 1 && tail[i - 1].tid == t);
                assert(seq_contains_tid(tail, t));
            }
        }
        assert forall|t: nat|
            !seq_contains_tid(s, t) && m.contains_key(t) implies set_status_for_seq(m, s, val)[t] == m[t]
        by {
            assert(s[0].tid != t);
            assert(!seq_contains_tid(tail, t)) by {
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(s[i + 1].tid == t);
                }
            }
        }
    }
}

proof fn lemma_set_rax_for_seq_spec(
    m: Map<nat, int>,
    s: Seq<FutexWaiter>,
    val: int,
)
    ensures
        set_rax_for_seq(m, s, val).dom() =~= m.dom().union(seq_to_tid_set(s)),
        forall|t: nat| seq_contains_tid(s, t) ==> set_rax_for_seq(m, s, val)[t] == val,
        forall|t: nat| !seq_contains_tid(s, t) && m.contains_key(t) ==> set_rax_for_seq(m, s, val)[t] == m[t],
    decreases s.len(),
{
    if s.len() == 0 {
    } else {
        let tail = s.subrange(1, s.len() as int);
        lemma_set_rax_for_seq_spec(m.insert(s[0].tid, val), tail, val);
        lemma_seq_to_tid_set_spec(s);
        lemma_seq_to_tid_set_spec(tail);
        assert forall|t: nat|
            seq_contains_tid(s, t) implies set_rax_for_seq(m, s, val)[t] == val
        by {
            if t == s[0].tid {
                if !seq_contains_tid(tail, t) {
                    assert(set_rax_for_seq(m.insert(s[0].tid, val), tail, val)[t] == m.insert(s[0].tid, val)[t]);
                }
            } else {
                let i: int = choose|i: int| 0 <= i && i < s.len() && s[i].tid == t;
                assert(i >= 1 && tail[i - 1].tid == t);
                assert(seq_contains_tid(tail, t));
            }
        }
        assert forall|t: nat|
            !seq_contains_tid(s, t) && m.contains_key(t) implies set_rax_for_seq(m, s, val)[t] == m[t]
        by {
            assert(s[0].tid != t);
            assert(!seq_contains_tid(tail, t)) by {
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(s[i + 1].tid == t);
                }
            }
        }
    }
}

proof fn lemma_remove_seq_from_tid_map_spec(
    m: Map<nat, FutexKey>,
    s: Seq<FutexWaiter>,
)
    ensures
        remove_seq_from_tid_map(m, s).dom() =~= m.dom().difference(seq_to_tid_set(s)),
        forall|t: nat| !seq_contains_tid(s, t) && m.contains_key(t) ==> remove_seq_from_tid_map(m, s)[t] == m[t],
    decreases s.len(),
{
    if s.len() == 0 {
    } else {
        let tail = s.subrange(1, s.len() as int);
        lemma_remove_seq_from_tid_map_spec(m.remove(s[0].tid), tail);
        lemma_seq_to_tid_set_spec(s);
        lemma_seq_to_tid_set_spec(tail);
        assert forall|t: nat|
            !seq_contains_tid(s, t) && m.contains_key(t) implies remove_seq_from_tid_map(m, s)[t] == m[t]
        by {
            assert(s[0].tid != t);
            assert(!seq_contains_tid(tail, t)) by {
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(s[i + 1].tid == t);
                }
            }
        }
    }
}

proof fn lemma_set_key_for_seq_spec(
    m: Map<nat, FutexKey>,
    s: Seq<FutexWaiter>,
    k: FutexKey,
)
    ensures
        set_key_for_seq(m, s, k).dom() =~= m.dom().union(seq_to_tid_set(s)),
        forall|t: nat| seq_contains_tid(s, t) ==> set_key_for_seq(m, s, k)[t] == k,
        forall|t: nat| !seq_contains_tid(s, t) && m.contains_key(t) ==> set_key_for_seq(m, s, k)[t] == m[t],
    decreases s.len(),
{
    if s.len() == 0 {
    } else {
        let tail = s.subrange(1, s.len() as int);
        lemma_set_key_for_seq_spec(m.insert(s[0].tid, k), tail, k);
        lemma_seq_to_tid_set_spec(s);
        lemma_seq_to_tid_set_spec(tail);
        assert forall|t: nat|
            seq_contains_tid(s, t) implies set_key_for_seq(m, s, k)[t] == k
        by {
            if t == s[0].tid {
                if !seq_contains_tid(tail, t) {
                    assert(set_key_for_seq(m.insert(s[0].tid, k), tail, k)[t] == m.insert(s[0].tid, k)[t]);
                }
            } else {
                let i: int = choose|i: int| 0 <= i && i < s.len() && s[i].tid == t;
                assert(i >= 1 && tail[i - 1].tid == t);
                assert(seq_contains_tid(tail, t));
            }
        }
        assert forall|t: nat|
            !seq_contains_tid(s, t) && m.contains_key(t) implies set_key_for_seq(m, s, k)[t] == m[t]
        by {
            assert(s[0].tid != t);
            assert(!seq_contains_tid(tail, t)) by {
                if seq_contains_tid(tail, t) {
                    let i: int = choose|i: int| 0 <= i && i < tail.len() && tail[i].tid == t;
                    assert(s[i + 1].tid == t);
                }
            }
        }
    }
}

pub open spec fn put_queue(
    queues: Map<FutexKey, Seq<FutexWaiter>>,
    k: FutexKey,
    q: Seq<FutexWaiter>,
) -> Map<FutexKey, Seq<FutexWaiter>> {
    if q.len() == 0 {
        queues.remove(k)
    } else {
        queues.insert(k, q)
    }
}

pub struct FutexState {
    pub max_tasks: nat,
    pub live_tasks: Set<nat>,
    pub task_status: Map<nat, TaskStatus>,
    pub task_rax: Map<nat, int>,
    pub task_gen: Map<nat, nat>,
    pub mem: Map<FutexKey, u32>,
    pub queues: Map<FutexKey, Seq<FutexWaiter>>,
    pub tid_to_key: Map<nat, FutexKey>,
    pub total_waiters: nat,
}

impl FutexState {
    pub open spec fn empty(max_tasks: nat) -> FutexState {
        FutexState {
            max_tasks,
            live_tasks: Set::empty(),
            task_status: Map::empty(),
            task_rax: Map::empty(),
            task_gen: Map::empty(),
            mem: Map::empty(),
            queues: Map::empty(),
            tid_to_key: Map::empty(),
            total_waiters: 0,
        }
    }

    pub open spec fn wf(&self) -> bool {
        &&& self.live_tasks.len() <= self.max_tasks
        &&& self.tid_to_key.dom().subset_of(self.live_tasks)
        &&& self.total_waiters == self.tid_to_key.dom().len()
        &&& self.total_waiters <= self.max_tasks
        &&& forall|t: nat| self.live_tasks.contains(t) ==> (
            self.task_status.contains_key(t)
            && self.task_rax.contains_key(t)
            && self.task_gen.contains_key(t)
        )
        // Every queue is non-empty, duplicate-free, bounded, and agrees with tid_to_key
        &&& forall|k: FutexKey| self.queues.contains_key(k) ==> (
            self.queues[k].len() >= 1
            && self.queues[k].len() <= self.max_tasks
            && seq_tids_unique(self.queues[k])
            && forall|i: int| 0 <= i && i < self.queues[k].len() ==> (
                self.tid_to_key.contains_key(self.queues[k][i].tid)
                && self.tid_to_key[self.queues[k][i].tid] == k
                && self.queues[k][i].bitset != 0
                && self.queues[k][i].sleep_gen <= self.task_gen[self.queues[k][i].tid]
            )
        )
        // Reverse completeness: every mapped tid actually resides in its queue (and in no other queue!)
        &&& forall|t: nat| self.tid_to_key.contains_key(t) ==> (
            self.queues.contains_key(self.tid_to_key[t])
            && seq_contains_tid(self.queues[self.tid_to_key[t]], t)
        )
    }

    pub open spec fn word_val(&self, k: FutexKey) -> u32 {
        if self.mem.contains_key(k) { self.mem[k] } else { 0 }
    }
}

// Single-queue-per-task consequence directly from wf()
proof fn lemma_futex_single_queue_per_task(s: FutexState, k1: FutexKey, k2: FutexKey, tid: nat)
    requires
        s.wf(),
        s.queues.contains_key(k1),
        s.queues.contains_key(k2),
        seq_contains_tid(s.queues[k1], tid),
        seq_contains_tid(s.queues[k2], tid),
    ensures
        k1 == k2,
{
    let i1: int = choose|i: int| 0 <= i && i < s.queues[k1].len() && s.queues[k1][i].tid == tid;
    let i2: int = choose|i: int| 0 <= i && i < s.queues[k2].len() && s.queues[k2][i].tid == tid;
    assert(s.tid_to_key[tid] == k1);
    assert(s.tid_to_key[tid] == k2);
}

pub open spec fn cancel_waiter_state(s: FutexState, tid: nat) -> FutexState {
    if !s.tid_to_key.contains_key(tid) {
        s
    } else {
        let k = s.tid_to_key[tid];
        let q = s.queues[k];
        let q2 = remove_tid_from_seq(q, tid);
        FutexState {
            max_tasks: s.max_tasks,
            live_tasks: s.live_tasks,
            task_status: s.task_status,
            task_rax: s.task_rax,
            task_gen: s.task_gen,
            mem: s.mem,
            queues: put_queue(s.queues, k, q2),
            tid_to_key: s.tid_to_key.remove(tid),
            total_waiters: (s.total_waiters - 1) as nat,
        }
    }
}

proof fn lemma_cancel_waiter_preserves_wf(s: FutexState, tid: nat)
    requires
        s.wf(),
    ensures
        cancel_waiter_state(s, tid).wf(),
        !cancel_waiter_state(s, tid).tid_to_key.contains_key(tid),
{
    if s.tid_to_key.contains_key(tid) {
        let k = s.tid_to_key[tid];
        let q = s.queues[k];
        lemma_remove_tid_from_seq_props(q, tid);
        let q2 = remove_tid_from_seq(q, tid);
        let s2 = cancel_waiter_state(s, tid);
        assert(s2.tid_to_key.dom() =~= s.tid_to_key.dom().remove(tid));
        assert(s2.total_waiters == s2.tid_to_key.dom().len());
        assert forall|kk: FutexKey| s2.queues.contains_key(kk) implies (
            s2.queues[kk].len() >= 1
            && s2.queues[kk].len() <= s2.max_tasks
            && seq_tids_unique(s2.queues[kk])
            && forall|i: int| 0 <= i && i < s2.queues[kk].len() ==> (
                s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                && s2.queues[kk][i].bitset != 0
                && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
            )
        ) by {
            if kk == k {
                assert forall|i: int| 0 <= i && i < q2.len() implies (
                    s2.tid_to_key.contains_key(q2[i].tid)
                    && s2.tid_to_key[q2[i].tid] == k
                    && q2[i].bitset != 0
                    && q2[i].sleep_gen <= s2.task_gen[q2[i].tid]
                ) by {
                    let wt = q2[i].tid;
                    assert(seq_contains_tid(q2, wt));
                    assert(wt != tid);
                    assert(seq_contains_tid(q, wt));
                    let j: int = choose|j: int| 0 <= j && j < q.len() && q[j].tid == wt;
                    assert(s.tid_to_key[wt] == k);
                    assert(q[j].bitset != 0);
                    // Wait: q2[i] itself is an element of q
                    assert(q2[i].bitset != 0 && q2[i].sleep_gen <= s.task_gen[wt]) by {
                        lemma_remove_tid_subset_elem(q, tid, i);
                    }
                }
            } else {
                assert forall|i: int| 0 <= i && i < s2.queues[kk].len() implies (
                    s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                    && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                    && s2.queues[kk][i].bitset != 0
                    && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
                ) by {
                    assert(s.tid_to_key[s2.queues[kk][i].tid] == kk);
                    assert(s2.queues[kk][i].tid != tid);
                }
            }
        }
        assert forall|t: nat| s2.tid_to_key.contains_key(t) implies (
            s2.queues.contains_key(s2.tid_to_key[t])
            && seq_contains_tid(s2.queues[s2.tid_to_key[t]], t)
        ) by {
            assert(t != tid);
            let tk = s.tid_to_key[t];
            if tk == k {
                assert(seq_contains_tid(q2, t));
                assert(q2.len() >= 1);
            }
        }
    }
}

proof fn lemma_remove_tid_subset_elem(q: Seq<FutexWaiter>, tid: nat, i: int)
    requires
        0 <= i && i < remove_tid_from_seq(q, tid).len(),
    ensures
        exists|j: int| 0 <= j && j < q.len() && q[j] == remove_tid_from_seq(q, tid)[i],
    decreases q.len(),
{
    let tail = q.subrange(1, q.len() as int);
    if q[0].tid == tid {
        lemma_remove_tid_subset_elem(tail, tid, i);
        let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == remove_tid_from_seq(tail, tid)[i];
        assert(q[j + 1] == tail[j]);
    } else if i == 0 {
        assert(q[0] == remove_tid_from_seq(q, tid)[0]);
    } else {
        lemma_remove_tid_subset_elem(tail, tid, i - 1);
        let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == remove_tid_from_seq(tail, tid)[i - 1];
        assert(q[j + 1] == tail[j]);
    }
}

pub open spec fn futex_spawn_task(s: FutexState, tid: nat) -> (FutexState, Result<(), Errno>) {
    if s.live_tasks.contains(tid) {
        (s, Err(Errno::Eexist))
    } else if s.live_tasks.len() >= s.max_tasks {
        (s, Err(Errno::Enomem))
    } else {
        (
            FutexState {
                max_tasks: s.max_tasks,
                live_tasks: s.live_tasks.insert(tid),
                task_status: s.task_status.insert(tid, TaskStatus::Runnable),
                task_rax: s.task_rax.insert(tid, 0),
                task_gen: s.task_gen.insert(tid, 0),
                mem: s.mem,
                queues: s.queues,
                tid_to_key: s.tid_to_key,
                total_waiters: s.total_waiters,
            },
            Ok(()),
        )
    }
}

pub open spec fn futex_write_word(s: FutexState, key: FutexKey, val: u32) -> FutexState {
    FutexState {
        max_tasks: s.max_tasks,
        live_tasks: s.live_tasks,
        task_status: s.task_status,
        task_rax: s.task_rax,
        task_gen: s.task_gen,
        mem: s.mem.insert(key, val),
        queues: s.queues,
        tid_to_key: s.tid_to_key,
        total_waiters: s.total_waiters,
    }
}

pub open spec fn futex_wait(
    s: FutexState,
    tid: nat,
    key: FutexKey,
    expected: u32,
    bitset: u32,
) -> (FutexState, Result<(), Errno>) {
    if !s.live_tasks.contains(tid) {
        (s, Err(Errno::Einval))
    } else if bitset == 0 {
        (s, Err(Errno::Einval))
    } else if s.word_val(key) != expected {
        // Atomic compare-before-park: never parks if *uaddr != expected!
        (s, Err(Errno::Eagain))
    } else {
        let s1 = cancel_waiter_state(s, tid);
        let new_gen = s1.task_gen[tid] + 1;
        let waiter = FutexWaiter { tid, bitset, sleep_gen: new_gen };
        let old_q = if s1.queues.contains_key(key) { s1.queues[key] } else { Seq::empty() };
        (
            FutexState {
                max_tasks: s1.max_tasks,
                live_tasks: s1.live_tasks,
                task_status: s1.task_status.insert(tid, TaskStatus::Blocked),
                task_rax: s1.task_rax,
                task_gen: s1.task_gen.insert(tid, new_gen),
                mem: s1.mem,
                queues: s1.queues.insert(key, old_q.push(waiter)),
                tid_to_key: s1.tid_to_key.insert(tid, key),
                total_waiters: s1.total_waiters + 1,
            },
            Ok(()),
        )
    }
}

pub open spec fn futex_wake(
    s: FutexState,
    key: FutexKey,
    max_wake: nat,
    bitset: u32,
) -> (FutexState, Result<nat, Errno>) {
    if bitset == 0 {
        (s, Err(Errno::Einval))
    } else if max_wake == 0 || !s.queues.contains_key(key) {
        (s, Ok(0))
    } else {
        let q = s.queues[key];
        let (woken, stale, rem) = fifo_wake_split(s.live_tasks, s.task_status, s.task_gen, q, max_wake, bitset);
        let tid_map1 = remove_seq_from_tid_map(s.tid_to_key, woken);
        let tid_map2 = remove_seq_from_tid_map(tid_map1, stale);
        (
            FutexState {
                max_tasks: s.max_tasks,
                live_tasks: s.live_tasks,
                task_status: set_status_for_seq(s.task_status, woken, TaskStatus::Runnable),
                task_rax: set_rax_for_seq(s.task_rax, woken, 0),
                task_gen: s.task_gen,
                mem: s.mem,
                queues: put_queue(s.queues, key, rem),
                tid_to_key: tid_map2,
                total_waiters: tid_map2.dom().len(),
            },
            Ok(woken.len()),
        )
    }
}

pub open spec fn futex_requeue(
    s: FutexState,
    uaddr_key: FutexKey,
    src_key: FutexKey,
    dst_key: FutexKey,
    max_wake: nat,
    max_requeue: nat,
    cmp_val: Option<u32>,
) -> (FutexState, Result<(nat, nat), Errno>) {
    match cmp_val {
        Some(expected) if s.word_val(uaddr_key) != expected => (s, Err(Errno::Eagain)),
        _ => {
            let (s1, w_res) = futex_wake(s, src_key, max_wake, FUTEX_BITSET_MATCH_ANY);
            let woken_cnt = match w_res { Ok(n) => n, Err(_) => 0 };
            if src_key == dst_key || max_requeue == 0 || !s1.queues.contains_key(src_key) {
                (s1, Ok((woken_cnt, 0)))
            } else {
                let src_q = s1.queues[src_key];
                let (moved, stale, rem) = fifo_requeue_split(s1.live_tasks, s1.task_status, s1.task_gen, src_q, max_requeue);
                let dst_old = if s1.queues.contains_key(dst_key) { s1.queues[dst_key] } else { Seq::empty() };
                let dst_new = dst_old.add(moved);
                let q1 = put_queue(s1.queues, src_key, rem);
                let q2 = put_queue(q1, dst_key, dst_new);
                let tm1 = remove_seq_from_tid_map(s1.tid_to_key, stale);
                let tm2 = set_key_for_seq(tm1, moved, dst_key);
                (
                    FutexState {
                        max_tasks: s1.max_tasks,
                        live_tasks: s1.live_tasks,
                        task_status: s1.task_status,
                        task_rax: s1.task_rax,
                        task_gen: s1.task_gen,
                        mem: s1.mem,
                        queues: q2,
                        tid_to_key: tm2,
                        total_waiters: tm2.dom().len(),
                    },
                    Ok((woken_cnt, moved.len())),
                )
            }
        },
    }
}

pub open spec fn futex_timeout_expire(s: FutexState, tid: nat) -> (FutexState, Result<(), Errno>) {
    if !s.live_tasks.contains(tid) || s.task_status[tid] != TaskStatus::Blocked {
        (s, Err(Errno::Enoent))
    } else {
        let s1 = cancel_waiter_state(s, tid);
        (
            FutexState {
                max_tasks: s1.max_tasks,
                live_tasks: s1.live_tasks,
                task_status: s1.task_status.insert(tid, TaskStatus::Runnable),
                task_rax: s1.task_rax.insert(tid, -110int),
                task_gen: s1.task_gen.insert(tid, s1.task_gen[tid] + 1),
                mem: s1.mem,
                queues: s1.queues,
                tid_to_key: s1.tid_to_key,
                total_waiters: s1.total_waiters,
            },
            Ok(()),
        )
    }
}

pub open spec fn futex_interrupt(s: FutexState, tid: nat) -> (FutexState, Result<(), Errno>) {
    if !s.live_tasks.contains(tid) || s.task_status[tid] != TaskStatus::Blocked {
        (s, Err(Errno::Enoent))
    } else {
        let s1 = cancel_waiter_state(s, tid);
        (
            FutexState {
                max_tasks: s1.max_tasks,
                live_tasks: s1.live_tasks,
                task_status: s1.task_status.insert(tid, TaskStatus::Runnable),
                task_rax: s1.task_rax.insert(tid, -4int),
                task_gen: s1.task_gen.insert(tid, s1.task_gen[tid] + 1),
                mem: s1.mem,
                queues: s1.queues,
                tid_to_key: s1.tid_to_key,
                total_waiters: s1.total_waiters,
            },
            Ok(()),
        )
    }
}

proof fn lemma_futex_spawn_preserves_wf(s: FutexState, tid: nat)
    requires
        s.wf(),
    ensures
        futex_spawn_task(s, tid).0.wf(),
{
}

proof fn lemma_futex_wait_preserves_wf(
    s: FutexState,
    tid: nat,
    key: FutexKey,
    expected: u32,
    bitset: u32,
)
    requires
        s.wf(),
    ensures
        futex_wait(s, tid, key, expected, bitset).0.wf(),
        s.word_val(key) != expected && s.live_tasks.contains(tid) && bitset != 0 ==> (
            futex_wait(s, tid, key, expected, bitset).0 == s
            && futex_wait(s, tid, key, expected, bitset).1 == Err::<(), Errno>(Errno::Eagain)
        ),
        futex_wait(s, tid, key, expected, bitset).1.is_ok() ==> (
            s.word_val(key) == expected
            && futex_wait(s, tid, key, expected, bitset).0.tid_to_key[tid] == key
            && futex_wait(s, tid, key, expected, bitset).0.task_status[tid] == TaskStatus::Blocked
        ),
{
    let (s2, res) = futex_wait(s, tid, key, expected, bitset);
    if res.is_ok() {
        lemma_cancel_waiter_preserves_wf(s, tid);
        let s1 = cancel_waiter_state(s, tid);
        assert(!s1.tid_to_key.contains_key(tid));
        assert(s2.tid_to_key.dom() =~= s1.tid_to_key.dom().insert(tid));
        assert(s2.tid_to_key.dom().subset_of(s2.live_tasks));
        vstd::set_lib::lemma_len_subset(s2.tid_to_key.dom(), s2.live_tasks);
        let old_q = if s1.queues.contains_key(key) { s1.queues[key] } else { Seq::empty() };
        let new_q = s2.queues[key];
        assert(new_q.len() == old_q.len() + 1);
        assert(new_q.len() <= s2.max_tasks) by {
            // Every element of old_q has a unique tid in s1.tid_to_key.dom()
            assert(old_q.len() <= s1.tid_to_key.dom().len()) by {
                lemma_unique_seq_len_le_set(old_q, s1.tid_to_key.dom());
            }
        }
        assert(seq_tids_unique(new_q)) by {
            assert forall|i: int, j: int|
                0 <= i && i < new_q.len() && 0 <= j && j < new_q.len() && i != j
                implies new_q[i].tid != new_q[j].tid
            by {
                if i == old_q.len() as int {
                    assert(s1.tid_to_key.contains_key(old_q[j].tid));
                } else if j == old_q.len() as int {
                    assert(s1.tid_to_key.contains_key(old_q[i].tid));
                }
            }
        }
        assert forall|t: nat| s2.tid_to_key.contains_key(t) implies (
            s2.queues.contains_key(s2.tid_to_key[t])
            && seq_contains_tid(s2.queues[s2.tid_to_key[t]], t)
        ) by {
            if t == tid {
                assert(new_q[old_q.len() as int].tid == tid);
                assert(seq_contains_tid(new_q, tid));
            } else {
                let tk = s1.tid_to_key[t];
                if tk == key {
                    let j: int = choose|j: int| 0 <= j && j < old_q.len() && old_q[j].tid == t;
                    assert(new_q[j].tid == t);
                    assert(seq_contains_tid(new_q, t));
                }
            }
        }
    }
}

proof fn lemma_unique_seq_len_le_set(q: Seq<FutexWaiter>, s: Set<nat>)
    requires
        seq_tids_unique(q),
        forall|i: int| 0 <= i && i < q.len() ==> s.contains(q[i].tid),
    ensures
        q.len() <= s.len(),
    decreases q.len(),
{
    if q.len() == 0 {
    } else {
        let tail = q.subrange(1, q.len() as int);
        assert(s.contains(q[0].tid));
        let s2 = s.remove(q[0].tid);
        assert(s2.len() == s.len() - 1);
        assert(seq_tids_unique(tail)) by {
            assert forall|i: int, j: int|
                0 <= i && i < tail.len() && 0 <= j && j < tail.len() && i != j
                implies tail[i].tid != tail[j].tid
            by {
                assert(tail[i] == q[i + 1]);
                assert(tail[j] == q[j + 1]);
            }
        }
        assert forall|i: int| 0 <= i && i < tail.len() implies s2.contains(tail[i].tid) by {
            assert(tail[i] == q[i + 1]);
            assert(s.contains(q[i + 1].tid));
            assert(q[i + 1].tid != q[0].tid);
        }
        lemma_unique_seq_len_le_set(tail, s2);
    }
}

proof fn lemma_futex_wake_preserves_wf(
    s: FutexState,
    key: FutexKey,
    max_wake: nat,
    bitset: u32,
)
    requires
        s.wf(),
    ensures
        futex_wake(s, key, max_wake, bitset).0.wf(),
        match futex_wake(s, key, max_wake, bitset).1 {
            Ok(n) => n <= max_wake,
            Err(Errno::Einval) => bitset == 0 && futex_wake(s, key, max_wake, bitset).0 == s,
            Err(_) => false,
        },
{
    if bitset == 0 || max_wake == 0 || !s.queues.contains_key(key) {
    } else {
        let q = s.queues[key];
        let (woken, stale, rem) = fifo_wake_split(s.live_tasks, s.task_status, s.task_gen, q, max_wake, bitset);
        lemma_fifo_wake_split_spec(s.live_tasks, s.task_status, s.task_gen, q, max_wake, bitset);
        lemma_seq_to_tid_set_spec(woken);
        lemma_seq_to_tid_set_spec(stale);
        lemma_seq_to_tid_set_spec(rem);
        lemma_seq_to_tid_set_spec(q);
        let tm1 = remove_seq_from_tid_map(s.tid_to_key, woken);
        lemma_remove_seq_from_tid_map_spec(s.tid_to_key, woken);
        let tm2 = remove_seq_from_tid_map(tm1, stale);
        lemma_remove_seq_from_tid_map_spec(tm1, stale);
        lemma_set_status_for_seq_spec(s.task_status, woken, TaskStatus::Runnable);
        lemma_set_rax_for_seq_spec(s.task_rax, woken, 0);
        let s2 = futex_wake(s, key, max_wake, bitset).0;
        assert(tm2.dom().subset_of(s.tid_to_key.dom()));
        vstd::set_lib::lemma_len_subset(tm2.dom(), s.tid_to_key.dom());
        assert(s2.total_waiters <= s.total_waiters);
        assert forall|kk: FutexKey| s2.queues.contains_key(kk) implies (
            s2.queues[kk].len() >= 1
            && s2.queues[kk].len() <= s2.max_tasks
            && seq_tids_unique(s2.queues[kk])
            && forall|i: int| 0 <= i && i < s2.queues[kk].len() ==> (
                s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                && s2.queues[kk][i].bitset != 0
                && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
            )
        ) by {
            if kk == key {
                assert(rem.len() <= q.len());
                assert forall|i: int| 0 <= i && i < rem.len() implies (
                    s2.tid_to_key.contains_key(rem[i].tid)
                    && s2.tid_to_key[rem[i].tid] == key
                    && rem[i].bitset != 0
                    && rem[i].sleep_gen <= s2.task_gen[rem[i].tid]
                ) by {
                    let wt = rem[i].tid;
                    assert(seq_contains_tid(rem, wt));
                    assert(seq_to_tid_set(rem).contains(wt));
                    assert(seq_to_tid_set(q).contains(wt));
                    assert(seq_contains_tid(q, wt));
                    let j: int = choose|j: int| 0 <= j && j < q.len() && q[j].tid == wt;
                    assert(!seq_contains_tid(woken, wt));
                    assert(!seq_contains_tid(stale, wt));
                    assert(tm2.contains_key(wt) && tm2[wt] == key);
                    lemma_wake_rem_elem_in_q(s.live_tasks, s.task_status, s.task_gen, q, max_wake, bitset, i);
                }
            } else {
                assert forall|i: int| 0 <= i && i < s2.queues[kk].len() implies (
                    s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                    && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                    && s2.queues[kk][i].bitset != 0
                    && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
                ) by {
                    let wt = s2.queues[kk][i].tid;
                    assert(s.tid_to_key[wt] == kk);
                    assert(!seq_to_tid_set(q).contains(wt)) by {
                        if seq_to_tid_set(q).contains(wt) {
                            lemma_futex_single_queue_per_task(s, kk, key, wt);
                        }
                    }
                    assert(!seq_contains_tid(woken, wt));
                    assert(!seq_contains_tid(stale, wt));
                }
            }
        }
        assert forall|t: nat| s2.tid_to_key.contains_key(t) implies (
            s2.queues.contains_key(s2.tid_to_key[t])
            && seq_contains_tid(s2.queues[s2.tid_to_key[t]], t)
        ) by {
            let tk = s.tid_to_key[t];
            assert(!seq_contains_tid(woken, t));
            assert(!seq_contains_tid(stale, t));
            if tk == key {
                assert(seq_to_tid_set(q).contains(t));
                assert(seq_to_tid_set(rem).contains(t));
                assert(rem.len() >= 1) by {
                    let i: int = choose|i: int| 0 <= i && i < rem.len() && rem[i].tid == t;
                }
            }
        }
    }
}

proof fn lemma_wake_rem_elem_in_q(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_wake: nat,
    bitset: u32,
    i: int,
)
    requires
        0 <= i && i < fifo_wake_split(live_tasks, status, gen, q, max_wake, bitset).2.len(),
    ensures
        exists|j: int| 0 <= j && j < q.len() && q[j] == fifo_wake_split(live_tasks, status, gen, q, max_wake, bitset).2[i],
    decreases q.len(),
{
    if max_wake == 0 {
        assert(q[i] == fifo_wake_split(live_tasks, status, gen, q, max_wake, bitset).2[i]);
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        if !waiter_is_live(live_tasks, status, gen, head) {
            lemma_wake_rem_elem_in_q(live_tasks, status, gen, tail, max_wake, bitset, i);
            let rem = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset).2;
            let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == rem[i];
            assert(q[j + 1] == tail[j]);
        } else if (head.bitset & bitset) != 0 {
            lemma_wake_rem_elem_in_q(live_tasks, status, gen, tail, (max_wake - 1) as nat, bitset, i);
            let rem = fifo_wake_split(live_tasks, status, gen, tail, (max_wake - 1) as nat, bitset).2;
            let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == rem[i];
            assert(q[j + 1] == tail[j]);
        } else if i == 0 {
            assert(q[0] == fifo_wake_split(live_tasks, status, gen, q, max_wake, bitset).2[0]);
        } else {
            lemma_wake_rem_elem_in_q(live_tasks, status, gen, tail, max_wake, bitset, i - 1);
            let rem = fifo_wake_split(live_tasks, status, gen, tail, max_wake, bitset).2;
            let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == rem[i - 1];
            assert(q[j + 1] == tail[j]);
        }
    }
}

proof fn lemma_requeue_elem_in_q(
    live_tasks: Set<nat>,
    status: Map<nat, TaskStatus>,
    gen: Map<nat, nat>,
    q: Seq<FutexWaiter>,
    max_requeue: nat,
    is_moved: bool,
    i: int,
)
    requires
        is_moved ==> (0 <= i && i < fifo_requeue_split(live_tasks, status, gen, q, max_requeue).0.len()),
        !is_moved ==> (0 <= i && i < fifo_requeue_split(live_tasks, status, gen, q, max_requeue).2.len()),
    ensures
        is_moved ==> exists|j: int| 0 <= j && j < q.len() && q[j] == fifo_requeue_split(live_tasks, status, gen, q, max_requeue).0[i],
        !is_moved ==> exists|j: int| 0 <= j && j < q.len() && q[j] == fifo_requeue_split(live_tasks, status, gen, q, max_requeue).2[i],
    decreases q.len(),
{
    if max_requeue == 0 || q.len() == 0 {
        if !is_moved {
            assert(q[i] == fifo_requeue_split(live_tasks, status, gen, q, max_requeue).2[i]);
        }
    } else {
        let head = q[0];
        let tail = q.subrange(1, q.len() as int);
        if !waiter_is_live(live_tasks, status, gen, head) {
            lemma_requeue_elem_in_q(live_tasks, status, gen, tail, max_requeue, is_moved, i);
            if is_moved {
                let m = fifo_requeue_split(live_tasks, status, gen, tail, max_requeue).0;
                let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == m[i];
                assert(q[j + 1] == tail[j]);
            } else {
                let r = fifo_requeue_split(live_tasks, status, gen, tail, max_requeue).2;
                let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == r[i];
                assert(q[j + 1] == tail[j]);
            }
        } else if is_moved {
            if i == 0 {
                assert(q[0] == fifo_requeue_split(live_tasks, status, gen, q, max_requeue).0[0]);
            } else {
                lemma_requeue_elem_in_q(live_tasks, status, gen, tail, (max_requeue - 1) as nat, true, i - 1);
                let m = fifo_requeue_split(live_tasks, status, gen, tail, (max_requeue - 1) as nat).0;
                let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == m[i - 1];
                assert(q[j + 1] == tail[j]);
            }
        } else {
            lemma_requeue_elem_in_q(live_tasks, status, gen, tail, (max_requeue - 1) as nat, false, i);
            let r = fifo_requeue_split(live_tasks, status, gen, tail, (max_requeue - 1) as nat).2;
            let j: int = choose|j: int| 0 <= j && j < tail.len() && tail[j] == r[i];
            assert(q[j + 1] == tail[j]);
        }
    }
}

#[verifier::spinoff_prover]
proof fn lemma_futex_requeue_preserves_wf(
    s: FutexState,
    uaddr_key: FutexKey,
    src_key: FutexKey,
    dst_key: FutexKey,
    max_wake: nat,
    max_requeue: nat,
    cmp_val: Option<u32>,
)
    requires
        s.wf(),
    ensures
        futex_requeue(s, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val).0.wf(),
        match cmp_val {
            Some(expected) if s.word_val(uaddr_key) != expected => {
                &&& futex_requeue(s, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val).0 == s
                &&& futex_requeue(s, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val).1 == Err::<(nat, nat), Errno>(Errno::Eagain)
            },
            _ => true,
        },
{
    match cmp_val {
        Some(expected) if s.word_val(uaddr_key) != expected => {},
        _ => {
            lemma_futex_wake_preserves_wf(s, src_key, max_wake, FUTEX_BITSET_MATCH_ANY);
            let (s1, _) = futex_wake(s, src_key, max_wake, FUTEX_BITSET_MATCH_ANY);
            if src_key == dst_key || max_requeue == 0 || !s1.queues.contains_key(src_key) {
            } else {
                let src_q = s1.queues[src_key];
                let (moved, stale, rem) = fifo_requeue_split(s1.live_tasks, s1.task_status, s1.task_gen, src_q, max_requeue);
                lemma_fifo_requeue_split_spec(s1.live_tasks, s1.task_status, s1.task_gen, src_q, max_requeue);
                lemma_seq_to_tid_set_spec(moved);
                lemma_seq_to_tid_set_spec(stale);
                lemma_seq_to_tid_set_spec(rem);
                lemma_seq_to_tid_set_spec(src_q);
                let dst_old = if s1.queues.contains_key(dst_key) { s1.queues[dst_key] } else { Seq::empty() };
                let dst_new = dst_old.add(moved);
                let tm1 = remove_seq_from_tid_map(s1.tid_to_key, stale);
                lemma_remove_seq_from_tid_map_spec(s1.tid_to_key, stale);
                let tm2 = set_key_for_seq(tm1, moved, dst_key);
                lemma_set_key_for_seq_spec(tm1, moved, dst_key);
                let s2 = futex_requeue(s, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val).0;

                assert(tm2.dom().subset_of(s1.tid_to_key.dom())) by {
                    assert forall|t: nat| tm2.contains_key(t) implies s1.tid_to_key.contains_key(t) by {
                        if seq_to_tid_set(moved).contains(t) {
                            assert(seq_to_tid_set(src_q).contains(t));
                            assert(seq_contains_tid(src_q, t));
                            let j: int = choose|j: int| 0 <= j && j < src_q.len() && src_q[j].tid == t;
                        }
                    }
                }
                vstd::set_lib::lemma_len_subset(tm2.dom(), s1.tid_to_key.dom());

                assert(seq_tids_unique(dst_new)) by {
                    assert forall|i: int, j: int|
                        0 <= i && i < dst_new.len() && 0 <= j && j < dst_new.len() && i != j
                        implies dst_new[i].tid != dst_new[j].tid
                    by {
                        if i < dst_old.len() as int && j < dst_old.len() as int {
                            assert(dst_new[i] == dst_old[i]);
                            assert(dst_new[j] == dst_old[j]);
                        } else if i >= dst_old.len() as int && j >= dst_old.len() as int {
                            assert(dst_new[i] == moved[i - dst_old.len() as int]);
                            assert(dst_new[j] == moved[j - dst_old.len() as int]);
                        } else {
                            let (a, b) = if i < dst_old.len() as int { (i, j - dst_old.len() as int) } else { (j, i - dst_old.len() as int) };
                            let wt = dst_old[a].tid;
                            if wt == moved[b].tid {
                                assert(s1.queues.contains_key(dst_key));
                                assert(seq_contains_tid(s1.queues[dst_key], wt));
                                assert(seq_contains_tid(moved, wt));
                                assert(seq_to_tid_set(moved).contains(wt));
                                assert(seq_to_tid_set(src_q).contains(wt));
                                lemma_futex_single_queue_per_task(s1, dst_key, src_key, wt);
                            }
                        }
                    }
                }
                assert(dst_new.len() <= s2.max_tasks) by {
                    assert forall|i: int| 0 <= i && i < dst_new.len() implies tm2.dom().contains(dst_new[i].tid) by {
                        if i < dst_old.len() as int {
                            let wt = dst_old[i].tid;
                            assert(s1.tid_to_key[wt] == dst_key);
                            assert(!seq_to_tid_set(src_q).contains(wt)) by {
                                if seq_to_tid_set(src_q).contains(wt) {
                                    lemma_futex_single_queue_per_task(s1, dst_key, src_key, wt);
                                }
                            }
                            assert(!seq_contains_tid(stale, wt));
                        } else {
                            assert(seq_contains_tid(moved, dst_new[i].tid));
                        }
                    }
                    lemma_unique_seq_len_le_set(dst_new, tm2.dom());
                }
                assert forall|kk: FutexKey| s2.queues.contains_key(kk) implies (
                    s2.queues[kk].len() >= 1
                    && s2.queues[kk].len() <= s2.max_tasks
                    && seq_tids_unique(s2.queues[kk])
                    && forall|i: int| 0 <= i && i < s2.queues[kk].len() ==> (
                        s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                        && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                        && s2.queues[kk][i].bitset != 0
                        && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
                    )
                ) by {
                    if kk == dst_key {
                        assert forall|i: int| 0 <= i && i < dst_new.len() implies (
                            s2.tid_to_key.contains_key(dst_new[i].tid)
                            && s2.tid_to_key[dst_new[i].tid] == dst_key
                            && dst_new[i].bitset != 0
                            && dst_new[i].sleep_gen <= s2.task_gen[dst_new[i].tid]
                        ) by {
                            if i < dst_old.len() as int {
                                let wt = dst_old[i].tid;
                                assert(s1.tid_to_key[wt] == dst_key);
                                assert(!seq_to_tid_set(src_q).contains(wt)) by {
                                    if seq_to_tid_set(src_q).contains(wt) {
                                        lemma_futex_single_queue_per_task(s1, dst_key, src_key, wt);
                                    }
                                }
                                assert(!seq_contains_tid(stale, wt));
                                assert(!seq_contains_tid(moved, wt));
                            } else {
                                let mi = i - dst_old.len() as int;
                                lemma_requeue_elem_in_q(s1.live_tasks, s1.task_status, s1.task_gen, src_q, max_requeue, true, mi);
                                assert(seq_contains_tid(moved, moved[mi].tid));
                            }
                        }
                    } else if kk == src_key {
                        assert(rem.len() <= src_q.len());
                        assert forall|i: int| 0 <= i && i < rem.len() implies (
                            s2.tid_to_key.contains_key(rem[i].tid)
                            && s2.tid_to_key[rem[i].tid] == src_key
                            && rem[i].bitset != 0
                            && rem[i].sleep_gen <= s2.task_gen[rem[i].tid]
                        ) by {
                            let wt = rem[i].tid;
                            assert(seq_contains_tid(rem, wt));
                            assert(seq_to_tid_set(rem).contains(wt));
                            assert(seq_to_tid_set(src_q).contains(wt));
                            assert(seq_contains_tid(src_q, wt));
                            let j: int = choose|j: int| 0 <= j && j < src_q.len() && src_q[j].tid == wt;
                            assert(!seq_contains_tid(stale, wt));
                            assert(!seq_contains_tid(moved, wt));
                            lemma_requeue_elem_in_q(s1.live_tasks, s1.task_status, s1.task_gen, src_q, max_requeue, false, i);
                        }
                    } else {
                        assert forall|i: int| 0 <= i && i < s2.queues[kk].len() implies (
                            s2.tid_to_key.contains_key(s2.queues[kk][i].tid)
                            && s2.tid_to_key[s2.queues[kk][i].tid] == kk
                            && s2.queues[kk][i].bitset != 0
                            && s2.queues[kk][i].sleep_gen <= s2.task_gen[s2.queues[kk][i].tid]
                        ) by {
                            let wt = s2.queues[kk][i].tid;
                            assert(s1.tid_to_key[wt] == kk);
                            assert(!seq_to_tid_set(src_q).contains(wt)) by {
                                if seq_to_tid_set(src_q).contains(wt) {
                                    lemma_futex_single_queue_per_task(s1, kk, src_key, wt);
                                }
                            }
                            assert(!seq_contains_tid(stale, wt));
                            assert(!seq_contains_tid(moved, wt));
                        }
                    }
                }
                assert forall|t: nat| s2.tid_to_key.contains_key(t) implies (
                    s2.queues.contains_key(s2.tid_to_key[t])
                    && seq_contains_tid(s2.queues[s2.tid_to_key[t]], t)
                ) by {
                    if seq_contains_tid(moved, t) {
                        let mi: int = choose|i: int| 0 <= i && i < moved.len() && moved[i].tid == t;
                        assert(dst_new[dst_old.len() as int + mi].tid == t);
                        assert(dst_new.len() >= 1);
                    } else {
                        let tk = s1.tid_to_key[t];
                        assert(!seq_contains_tid(stale, t));
                        if tk == src_key {
                            assert(seq_to_tid_set(src_q).contains(t));
                            assert(seq_to_tid_set(rem).contains(t));
                            assert(seq_contains_tid(rem, t));
                            let ri: int = choose|i: int| 0 <= i && i < rem.len() && rem[i].tid == t;
                            assert(rem.len() >= 1);
                        } else if tk == dst_key {
                            let oi: int = choose|i: int| 0 <= i && i < dst_old.len() && dst_old[i].tid == t;
                            assert(dst_new[oi].tid == t);
                            assert(dst_new.len() >= 1);
                        }
                    }
                }
            }
        }
    }
}

proof fn lemma_futex_timeout_preserves_wf(s: FutexState, tid: nat)
    requires
        s.wf(),
    ensures
        futex_timeout_expire(s, tid).0.wf(),
{
    let (s2, res) = futex_timeout_expire(s, tid);
    if res.is_ok() {
        lemma_cancel_waiter_preserves_wf(s, tid);
    }
}

proof fn lemma_futex_interrupt_preserves_wf(s: FutexState, tid: nat)
    requires
        s.wf(),
    ensures
        futex_interrupt(s, tid).0.wf(),
{
    let (s2, res) = futex_interrupt(s, tid);
    if res.is_ok() {
        lemma_cancel_waiter_preserves_wf(s, tid);
    }
}

// =============================================================================
// Subsystem 3: ELF loader batch bounds & atomic rollback (execve.rs)
// =============================================================================

pub struct LoadSeg {
    pub va_start: nat,
    pub va_end: nat,
    pub filesz: nat,
    pub memsz: nat,
    pub flags: u32,
    pub prepop_pages: nat,
}

pub struct VmaRegion {
    pub start: nat,
    pub end: nat,
    pub prot: u32,
    pub is_guard: bool,
}

pub struct AddrSpace {
    pub asid: nat,
    pub vmas: Seq<VmaRegion>,
    pub brk_base: nat,
}

pub open spec fn is_page_aligned(x: nat) -> bool {
    x % PAGE_SIZE == 0
}

pub open spec fn is_wx_safe(prot: u32) -> bool {
    !(((prot & PF_W) != 0) && ((prot & PF_X) != 0))
}

pub open spec fn seg_valid(seg: LoadSeg) -> bool {
    &&& seg.memsz > 0
    &&& seg.filesz <= seg.memsz
    &&& is_page_aligned(seg.va_start)
    &&& is_page_aligned(seg.va_end)
    &&& USER_MMAP_MIN <= seg.va_start
    &&& seg.va_start < seg.va_end
    &&& seg.va_end <= USER_VA_LIMIT
    &&& (seg.flags & !(PF_R | PF_W | PF_X)) == 0
    &&& seg.prepop_pages <= (((seg.va_end - seg.va_start) as nat) / PAGE_SIZE)
}

pub open spec fn segs_all_valid(segs: Seq<LoadSeg>) -> bool {
    forall|i: int| 0 <= i && i < segs.len() ==> seg_valid(segs[i])
}

pub open spec fn segs_all_wx_safe(segs: Seq<LoadSeg>) -> bool {
    forall|i: int| 0 <= i && i < segs.len() ==> is_wx_safe(segs[i].flags)
}

pub open spec fn segs_sorted_disjoint(segs: Seq<LoadSeg>) -> bool {
    forall|i: int, j: int|
        0 <= i && i < j && j < segs.len() ==> segs[i].va_end <= segs[j].va_start
}

pub open spec fn total_memsz(segs: Seq<LoadSeg>) -> nat
    decreases segs.len(),
{
    if segs.len() == 0 {
        0
    } else {
        segs[0].memsz + total_memsz(segs.subrange(1, segs.len() as int))
    }
}

pub open spec fn total_prepop_pages(segs: Seq<LoadSeg>) -> nat
    decreases segs.len(),
{
    if segs.len() == 0 {
        0
    } else {
        segs[0].prepop_pages + total_prepop_pages(segs.subrange(1, segs.len() as int))
    }
}

pub open spec fn stack_and_guard_valid(
    stack_top: nat,
    stack_size: nat,
    segs: Seq<LoadSeg>,
) -> bool {
    &&& is_page_aligned(stack_top)
    &&& is_page_aligned(stack_size)
    &&& stack_size >= PAGE_SIZE
    &&& stack_top <= USER_VA_LIMIT
    &&& stack_top >= stack_size + PAGE_SIZE
    &&& (stack_top - stack_size - PAGE_SIZE) >= USER_MMAP_MIN
    &&& forall|i: int| 0 <= i && i < segs.len() ==> (
        !(segs[i].va_start < stack_top && (stack_top - stack_size - PAGE_SIZE) < segs[i].va_end)
    )
}

pub open spec fn vmas_wf(vmas: Seq<VmaRegion>) -> bool {
    &&& forall|i: int| 0 <= i && i < vmas.len() ==> (
        is_page_aligned(vmas[i].start)
        && is_page_aligned(vmas[i].end)
        && USER_MMAP_MIN <= vmas[i].start
        && vmas[i].start < vmas[i].end
        && vmas[i].end <= USER_VA_LIMIT
        && (vmas[i].is_guard ==> vmas[i].prot == 0)
        && is_wx_safe(vmas[i].prot)
    )
    &&& forall|i: int, j: int|
        0 <= i && i < vmas.len() && 0 <= j && j < vmas.len() && i != j ==> (
            vmas[i].end <= vmas[j].start || vmas[j].end <= vmas[i].start
        )
}

pub open spec fn segs_to_vmas(segs: Seq<LoadSeg>) -> Seq<VmaRegion>
    decreases segs.len(),
{
    if segs.len() == 0 {
        Seq::empty()
    } else {
        seq![VmaRegion {
            start: segs[0].va_start,
            end: segs[0].va_end,
            prot: segs[0].flags,
            is_guard: false,
        }].add(segs_to_vmas(segs.subrange(1, segs.len() as int)))
    }
}

proof fn lemma_segs_to_vmas_spec(segs: Seq<LoadSeg>)
    ensures
        segs_to_vmas(segs).len() == segs.len(),
        forall|i: int| 0 <= i && i < segs.len() ==> (
            segs_to_vmas(segs)[i] == VmaRegion {
                start: segs[i].va_start,
                end: segs[i].va_end,
                prot: segs[i].flags,
                is_guard: false,
            }
        ),
    decreases segs.len(),
{
    if segs.len() == 0 {
    } else {
        let tail = segs.subrange(1, segs.len() as int);
        lemma_segs_to_vmas_spec(tail);
        assert forall|i: int| 0 <= i && i < segs.len() implies (
            segs_to_vmas(segs)[i] == VmaRegion {
                start: segs[i].va_start,
                end: segs[i].va_end,
                prot: segs[i].flags,
                is_guard: false,
            }
        ) by {
            if i > 0 {
                assert(segs_to_vmas(segs)[i] == segs_to_vmas(tail)[i - 1]);
                assert(tail[i - 1] == segs[i]);
            }
        }
    }
}

pub open spec fn chunk_batches(total_ops: nat) -> Seq<nat>
    decreases total_ops,
{
    if total_ops == 0 {
        Seq::empty()
    } else if total_ops <= MMU_WORK_BUDGET {
        seq![total_ops]
    } else {
        seq![MMU_WORK_BUDGET].add(chunk_batches((total_ops - MMU_WORK_BUDGET) as nat))
    }
}

pub open spec fn sum_batches(batches: Seq<nat>) -> nat
    decreases batches.len(),
{
    if batches.len() == 0 {
        0
    } else {
        batches[0] + sum_batches(batches.subrange(1, batches.len() as int))
    }
}

proof fn lemma_chunk_batches_spec(total_ops: nat)
    ensures
        forall|i: int| 0 <= i && i < chunk_batches(total_ops).len() ==> (
            1 <= chunk_batches(total_ops)[i] && chunk_batches(total_ops)[i] <= MMU_WORK_BUDGET
        ),
        sum_batches(chunk_batches(total_ops)) == total_ops,
    decreases total_ops,
{
    if total_ops == 0 {
    } else if total_ops <= MMU_WORK_BUDGET {
        let b = chunk_batches(total_ops);
        assert(b[0] == total_ops);
        assert(b.subrange(1, 1) =~= Seq::empty());
        assert(sum_batches(Seq::empty()) == 0);
    } else {
        let rest = (total_ops - MMU_WORK_BUDGET) as nat;
        lemma_chunk_batches_spec(rest);
        let b = chunk_batches(total_ops);
        let br = chunk_batches(rest);
        assert(b.subrange(1, b.len() as int) =~= br);
        assert forall|i: int| 0 <= i && i < b.len() implies (1 <= b[i] && b[i] <= MMU_WORK_BUDGET) by {
            if i > 0 {
                assert(b[i] == br[i - 1]);
            }
        }
    }
}

pub struct ExecveState {
    pub spaces: Map<nat, AddrSpace>,
    pub last_batches: Seq<nat>,
    pub last_prepop_segment_pages: nat,
    pub last_total_memsz: nat,
    pub last_committed: bool,
    pub last_error: Option<Errno>,
}

impl ExecveState {
    pub open spec fn empty() -> ExecveState {
        ExecveState {
            spaces: Map::empty(),
            last_batches: Seq::empty(),
            last_prepop_segment_pages: 0,
            last_total_memsz: 0,
            last_committed: false,
            last_error: None,
        }
    }

    pub open spec fn wf(&self) -> bool {
        &&& forall|pid: nat| self.spaces.contains_key(pid) ==> (
            vmas_wf(self.spaces[pid].vmas)
            && is_page_aligned(self.spaces[pid].brk_base)
            && USER_MMAP_MIN <= self.spaces[pid].brk_base
            && self.spaces[pid].brk_base <= USER_VA_LIMIT
        )
        &&& forall|i: int| 0 <= i && i < self.last_batches.len() ==> (
            1 <= self.last_batches[i] && self.last_batches[i] <= MMU_WORK_BUDGET
        )
        &&& self.last_prepop_segment_pages <= DEFAULT_MAX_PREPOP_PAGES
        &&& self.last_total_memsz <= MAX_ELF_TOTAL_MEMSZ
    }
}

pub open spec fn execve_attempt(
    ex: ExecveState,
    pid: nat,
    new_asid: nat,
    segs: Seq<LoadSeg>,
    stack_top: nat,
    stack_size: nat,
    stack_executable: bool,
    stack_prepop_pages: nat,
    pre_commit_fail: Option<Errno>,
) -> (ExecveState, Result<(), Errno>) {
    if new_asid == 0 || new_asid > 63 {
        (ExecveState { last_committed: false, last_error: Some(Errno::Einval), ..ex }, Err(Errno::Einval))
    } else if segs.len() == 0 || segs.len() > MAX_PHNUM {
        (ExecveState { last_committed: false, last_error: Some(Errno::Enoexec), ..ex }, Err(Errno::Enoexec))
    } else if !segs_all_valid(segs) || !segs_sorted_disjoint(segs) {
        (ExecveState { last_committed: false, last_error: Some(Errno::Enoexec), ..ex }, Err(Errno::Enoexec))
    } else if total_memsz(segs) > MAX_ELF_TOTAL_MEMSZ {
        (ExecveState { last_committed: false, last_error: Some(Errno::Enomem), ..ex }, Err(Errno::Enomem))
    } else if total_prepop_pages(segs) > DEFAULT_MAX_PREPOP_PAGES {
        (ExecveState { last_committed: false, last_error: Some(Errno::Enomem), ..ex }, Err(Errno::Enomem))
    } else if !stack_and_guard_valid(stack_top, stack_size, segs) {
        (ExecveState { last_committed: false, last_error: Some(Errno::Enoexec), ..ex }, Err(Errno::Enoexec))
    } else if stack_prepop_pages > (stack_size / PAGE_SIZE) as nat {
        (ExecveState { last_committed: false, last_error: Some(Errno::Einval), ..ex }, Err(Errno::Einval))
    } else if !segs_all_wx_safe(segs) || stack_executable {
        // W^X boundary (cvm-hv/src/mmu_map.rs:159): PF_W|PF_X rejected with EINVAL & full rollback
        (ExecveState { last_committed: false, last_error: Some(Errno::Einval), ..ex }, Err(Errno::Einval))
    } else {
        match pre_commit_fail {
            Some(err) => {
                // Any pre-point-of-no-return error rolls back completely; caller address space unchanged!
                (ExecveState { last_committed: false, last_error: Some(err), ..ex }, Err(err))
            },
            None => {
                let stack_bottom = (stack_top - stack_size) as nat;
                let guard_bottom = (stack_bottom - PAGE_SIZE) as nat;
                let guard_vma = VmaRegion {
                    start: guard_bottom,
                    end: stack_bottom,
                    prot: 0,
                    is_guard: true,
                };
                let stack_vma = VmaRegion {
                    start: stack_bottom,
                    end: stack_top,
                    prot: PF_R | PF_W,
                    is_guard: false,
                };
                let new_vmas = segs_to_vmas(segs).push(guard_vma).push(stack_vma);
                let brk_base = segs[segs.len() as int - 1].va_end;
                let new_space = AddrSpace {
                    asid: new_asid,
                    vmas: new_vmas,
                    brk_base,
                };
                let seg_prepop = total_prepop_pages(segs);
                let total_ops = seg_prepop + stack_prepop_pages;
                (
                    ExecveState {
                        spaces: ex.spaces.insert(pid, new_space),
                        last_batches: chunk_batches(total_ops),
                        last_prepop_segment_pages: seg_prepop,
                        last_total_memsz: total_memsz(segs),
                        last_committed: true,
                        last_error: None,
                    },
                    Ok(()),
                )
            },
        }
    }
}

proof fn lemma_execve_attempt_preserves_wf(
    ex: ExecveState,
    pid: nat,
    new_asid: nat,
    segs: Seq<LoadSeg>,
    stack_top: nat,
    stack_size: nat,
    stack_executable: bool,
    stack_prepop_pages: nat,
    pre_commit_fail: Option<Errno>,
)
    requires
        ex.wf(),
    ensures
        execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail).0.wf(),
        // Atomic rollback on any error leaves caller's address space map completely unchanged
        execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail).1.is_err() ==> (
            execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail).0.spaces == ex.spaces
        ),
        // Committed image satisfies W^X, batch bound, memsz bound, prepop bound, guard disjointness
        execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail).1.is_ok() ==> ({
            let ex2 = execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail).0;
            &&& ex2.spaces.contains_key(pid)
            &&& vmas_wf(ex2.spaces[pid].vmas)
            &&& ex2.last_prepop_segment_pages <= DEFAULT_MAX_PREPOP_PAGES
            &&& ex2.last_total_memsz <= MAX_ELF_TOTAL_MEMSZ
            &&& sum_batches(ex2.last_batches) == total_prepop_pages(segs) + stack_prepop_pages
        }),
{
    let (ex2, res) = execve_attempt(ex, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail);
    if res.is_ok() {
        lemma_segs_to_vmas_spec(segs);
        let seg_prepop = total_prepop_pages(segs);
        let total_ops = seg_prepop + stack_prepop_pages;
        lemma_chunk_batches_spec(total_ops);
        let stack_bottom = (stack_top - stack_size) as nat;
        let guard_bottom = (stack_bottom - PAGE_SIZE) as nat;
        let sv = segs_to_vmas(segs);
        let vmas = ex2.spaces[pid].vmas;
        assert(vmas.len() == segs.len() + 2);
        assert(is_wx_safe(0u32)) by (bit_vector);
        assert(is_wx_safe(PF_R | PF_W)) by (bit_vector);
        assert((PF_R | PF_W) != 0) by (bit_vector);
        assert(guard_bottom % PAGE_SIZE == 0) by {
            assert(stack_top % PAGE_SIZE == 0 && stack_size % PAGE_SIZE == 0);
            assert(stack_bottom % PAGE_SIZE == 0);
        }
        assert(vmas_wf(vmas)) by {
            assert forall|i: int| 0 <= i && i < vmas.len() implies (
                is_page_aligned(vmas[i].start)
                && is_page_aligned(vmas[i].end)
                && USER_MMAP_MIN <= vmas[i].start
                && vmas[i].start < vmas[i].end
                && vmas[i].end <= USER_VA_LIMIT
                && (vmas[i].is_guard ==> vmas[i].prot == 0)
                && is_wx_safe(vmas[i].prot)
            ) by {
                if i < segs.len() as int {
                    assert(vmas[i] == sv[i]);
                } else if i == segs.len() as int {
                    assert(vmas[i].start == guard_bottom && vmas[i].end == stack_bottom);
                } else {
                    assert(vmas[i].start == stack_bottom && vmas[i].end == stack_top);
                }
            }
            assert forall|i: int, j: int|
                0 <= i && i < vmas.len() && 0 <= j && j < vmas.len() && i != j
                implies (vmas[i].end <= vmas[j].start || vmas[j].end <= vmas[i].start)
            by {
                if i < segs.len() as int && j < segs.len() as int {
                    if i < j {
                        assert(segs[i].va_end <= segs[j].va_start);
                    } else {
                        assert(segs[j].va_end <= segs[i].va_start);
                    }
                } else if i < segs.len() as int && j >= segs.len() as int {
                    assert(segs[i].va_end <= guard_bottom || stack_top <= segs[i].va_start);
                } else if j < segs.len() as int && i >= segs.len() as int {
                    assert(segs[j].va_end <= guard_bottom || stack_top <= segs[j].va_start);
                }
            }
        }
    }
}

// =============================================================================
// Unified SystemState, Step, next, reachable, and composed trace theorems
// =============================================================================

pub struct SystemState {
    pub fds: Map<nat, ProcFdTable>,
    pub epoll: EpollState,
    pub futex: FutexState,
    pub exec: ExecveState,
}

impl SystemState {
    pub open spec fn init(max_tasks: nat) -> SystemState {
        SystemState {
            fds: Map::empty(),
            epoll: EpollState::empty(),
            futex: FutexState::empty(max_tasks),
            exec: ExecveState::empty(),
        }
    }

    pub open spec fn wf(&self) -> bool {
        &&& forall|p: nat| self.fds.contains_key(p) ==> self.fds[p].wf()
        &&& self.epoll.wf()
        &&& self.futex.wf()
        &&& self.exec.wf()
    }
}

pub enum Step {
    FdSpawnProc { pid: nat, max_fds: nat },
    FdOpen { pid: nat, kind: nat, flags: u32, cloexec: bool },
    FdDup { pid: nat, oldfd: int },
    FdDup2 { pid: nat, oldfd: int, newfd: int },
    FdDup3 { pid: nat, oldfd: int, newfd: int, flags: u32 },
    FdClose { pid: nat, fd: int },
    EpollCreate { id: nat },
    EpollCtlAdd { parent: nat, child: nat },
    EpollCtlDel { parent: nat, child: nat },
    EpollDestroy { id: nat },
    FutexSpawnTask { tid: nat },
    FutexWriteWord { key: FutexKey, val: u32 },
    FutexWait { tid: nat, key: FutexKey, expected: u32, bitset: u32 },
    FutexWake { key: FutexKey, max_wake: nat, bitset: u32 },
    FutexRequeue {
        uaddr_key: FutexKey,
        src_key: FutexKey,
        dst_key: FutexKey,
        max_wake: nat,
        max_requeue: nat,
        cmp_val: Option<u32>,
    },
    FutexTimeoutExpire { tid: nat },
    FutexInterrupt { tid: nat },
    Execve {
        pid: nat,
        new_asid: nat,
        segs: Seq<LoadSeg>,
        stack_top: nat,
        stack_size: nat,
        stack_executable: bool,
        stack_prepop_pages: nat,
        pre_commit_fail: Option<Errno>,
    },
}

pub open spec fn step_enabled(s: SystemState, step: Step) -> bool {
    match step {
        Step::FdSpawnProc { pid, max_fds } => !s.fds.contains_key(pid) && max_fds <= MAX_FD_LIMIT,
        Step::FdOpen { pid, .. }
        | Step::FdDup { pid, .. }
        | Step::FdDup2 { pid, .. }
        | Step::FdDup3 { pid, .. }
        | Step::FdClose { pid, .. }
        | Step::Execve { pid, .. } => s.fds.contains_key(pid),
        _ => true,
    }
}

pub open spec fn step_apply(s: SystemState, step: Step) -> SystemState {
    match step {
        Step::FdSpawnProc { pid, max_fds } => {
            SystemState { fds: s.fds.insert(pid, ProcFdTable::empty(max_fds)), ..s }
        },
        Step::FdOpen { pid, kind, flags, cloexec } => {
            let (t2, _) = fd_open(s.fds[pid], kind, flags, cloexec);
            SystemState { fds: s.fds.insert(pid, t2), ..s }
        },
        Step::FdDup { pid, oldfd } => {
            let (t2, _) = fd_dup(s.fds[pid], oldfd);
            SystemState { fds: s.fds.insert(pid, t2), ..s }
        },
        Step::FdDup2 { pid, oldfd, newfd } => {
            let (t2, _) = fd_dup2(s.fds[pid], oldfd, newfd);
            SystemState { fds: s.fds.insert(pid, t2), ..s }
        },
        Step::FdDup3 { pid, oldfd, newfd, flags } => {
            let (t2, _) = fd_dup3(s.fds[pid], oldfd, newfd, flags);
            SystemState { fds: s.fds.insert(pid, t2), ..s }
        },
        Step::FdClose { pid, fd } => {
            let (t2, _) = fd_close(s.fds[pid], fd);
            SystemState { fds: s.fds.insert(pid, t2), ..s }
        },
        Step::EpollCreate { id } => {
            let (e2, _) = epoll_create(s.epoll, id);
            SystemState { epoll: e2, ..s }
        },
        Step::EpollCtlAdd { parent, child } => {
            let (e2, _) = epoll_ctl_add(s.epoll, parent, child);
            SystemState { epoll: e2, ..s }
        },
        Step::EpollCtlDel { parent, child } => {
            let (e2, _) = epoll_ctl_del(s.epoll, parent, child);
            SystemState { epoll: e2, ..s }
        },
        Step::EpollDestroy { id } => {
            let (e2, _) = epoll_destroy(s.epoll, id);
            SystemState { epoll: e2, ..s }
        },
        Step::FutexSpawnTask { tid } => {
            let (f2, _) = futex_spawn_task(s.futex, tid);
            SystemState { futex: f2, ..s }
        },
        Step::FutexWriteWord { key, val } => {
            SystemState { futex: futex_write_word(s.futex, key, val), ..s }
        },
        Step::FutexWait { tid, key, expected, bitset } => {
            let (f2, _) = futex_wait(s.futex, tid, key, expected, bitset);
            SystemState { futex: f2, ..s }
        },
        Step::FutexWake { key, max_wake, bitset } => {
            let (f2, _) = futex_wake(s.futex, key, max_wake, bitset);
            SystemState { futex: f2, ..s }
        },
        Step::FutexRequeue { uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val } => {
            let (f2, _) = futex_requeue(s.futex, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val);
            SystemState { futex: f2, ..s }
        },
        Step::FutexTimeoutExpire { tid } => {
            let (f2, _) = futex_timeout_expire(s.futex, tid);
            SystemState { futex: f2, ..s }
        },
        Step::FutexInterrupt { tid } => {
            let (f2, _) = futex_interrupt(s.futex, tid);
            SystemState { futex: f2, ..s }
        },
        Step::Execve { pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail } => {
            let (ex2, res) = execve_attempt(
                s.exec, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
            );
            // Commit point: close O_CLOEXEC descriptors ONLY on successful execve (execve.rs:2087)
            let new_fds = match res {
                Ok(()) => s.fds.insert(pid, fd_close_on_exec(s.fds[pid])),
                Err(_) => s.fds,
            };
            SystemState { fds: new_fds, exec: ex2, ..s }
        },
    }
}

pub open spec fn next(s: SystemState, s_next: SystemState) -> bool {
    exists|step: Step| step_enabled(s, step) && s_next == step_apply(s, step)
}

pub open spec fn reachable_in(max_tasks: nat, s: SystemState, n: nat) -> bool
    decreases n,
{
    if n == 0 {
        s == SystemState::init(max_tasks)
    } else {
        exists|prev: SystemState| reachable_in(max_tasks, prev, (n - 1) as nat) && next(prev, s)
    }
}

pub open spec fn reachable(max_tasks: nat, s: SystemState) -> bool {
    exists|n: nat| reachable_in(max_tasks, s, n)
}

proof fn lemma_init_wf(max_tasks: nat)
    ensures
        SystemState::init(max_tasks).wf(),
{
}

proof fn lemma_step_preserves_wf(s: SystemState, step: Step)
    requires
        s.wf(),
        step_enabled(s, step),
    ensures
        step_apply(s, step).wf(),
        step_apply(s, step).futex.max_tasks == s.futex.max_tasks,
{
    match step {
        Step::FdSpawnProc { pid, max_fds } => {},
        Step::FdOpen { pid, kind, flags, cloexec } => {
            lemma_fd_open_preserves_wf(s.fds[pid], kind, flags, cloexec);
        },
        Step::FdDup { pid, oldfd } => {
            lemma_fd_dup_preserves_wf(s.fds[pid], oldfd);
        },
        Step::FdDup2 { pid, oldfd, newfd } => {
            lemma_fd_dup2_preserves_wf(s.fds[pid], oldfd, newfd);
        },
        Step::FdDup3 { pid, oldfd, newfd, flags } => {
            lemma_fd_dup3_preserves_wf(s.fds[pid], oldfd, newfd, flags);
        },
        Step::FdClose { pid, fd } => {
            lemma_fd_close_preserves_wf(s.fds[pid], fd);
        },
        Step::EpollCreate { id } => {
            lemma_epoll_create_preserves_wf(s.epoll, id);
        },
        Step::EpollCtlAdd { parent, child } => {
            lemma_epoll_ctl_add_preserves_wf(s.epoll, parent, child);
        },
        Step::EpollCtlDel { parent, child } => {
            lemma_epoll_ctl_del_preserves_wf(s.epoll, parent, child);
        },
        Step::EpollDestroy { id } => {
            lemma_epoll_destroy_preserves_wf(s.epoll, id);
        },
        Step::FutexSpawnTask { tid } => {
            lemma_futex_spawn_preserves_wf(s.futex, tid);
        },
        Step::FutexWriteWord { key, val } => {},
        Step::FutexWait { tid, key, expected, bitset } => {
            lemma_futex_wait_preserves_wf(s.futex, tid, key, expected, bitset);
        },
        Step::FutexWake { key, max_wake, bitset } => {
            lemma_futex_wake_preserves_wf(s.futex, key, max_wake, bitset);
        },
        Step::FutexRequeue { uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val } => {
            lemma_futex_requeue_preserves_wf(s.futex, uaddr_key, src_key, dst_key, max_wake, max_requeue, cmp_val);
        },
        Step::FutexTimeoutExpire { tid } => {
            lemma_futex_timeout_preserves_wf(s.futex, tid);
        },
        Step::FutexInterrupt { tid } => {
            lemma_futex_interrupt_preserves_wf(s.futex, tid);
        },
        Step::Execve { pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail } => {
            lemma_execve_attempt_preserves_wf(
                s.exec, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
            );
            lemma_fd_close_on_exec_preserves_wf(s.fds[pid]);
        },
    }
}

proof fn lemma_next_preserves_wf(s: SystemState, s_next: SystemState)
    requires
        s.wf(),
        next(s, s_next),
    ensures
        s_next.wf(),
        s_next.futex.max_tasks == s.futex.max_tasks,
{
    let step: Step = choose|step: Step| step_enabled(s, step) && s_next == step_apply(s, step);
    lemma_step_preserves_wf(s, step);
}

proof fn lemma_reachable_in_wf(max_tasks: nat, s: SystemState, n: nat)
    requires
        reachable_in(max_tasks, s, n),
    ensures
        s.wf(),
        s.futex.max_tasks == max_tasks,
    decreases n,
{
    if n == 0 {
        lemma_init_wf(max_tasks);
    } else {
        let prev: SystemState = choose|p: SystemState| reachable_in(max_tasks, p, (n - 1) as nat) && next(p, s);
        lemma_reachable_in_wf(max_tasks, prev, (n - 1) as nat);
        lemma_next_preserves_wf(prev, s);
    }
}

proof fn lemma_reachable_wf(max_tasks: nat, s: SystemState)
    requires
        reachable(max_tasks, s),
    ensures
        s.wf(),
        s.futex.max_tasks == max_tasks,
{
    let n: nat = choose|n: nat| reachable_in(max_tasks, s, n);
    lemma_reachable_in_wf(max_tasks, s, n);
}

// =============================================================================
// Composed trace-level safety theorems over reachable(max_tasks, s)
// =============================================================================

proof fn theorem_reachable_fd_non_interference(
    max_tasks: nat,
    s: SystemState,
    step: Step,
    p1: nat,
    p2: nat,
)
    requires
        reachable(max_tasks, s),
        step_enabled(s, step),
        p1 != p2,
        s.fds.contains_key(p2),
        match step {
            Step::FdOpen { pid, .. }
            | Step::FdDup { pid, .. }
            | Step::FdDup2 { pid, .. }
            | Step::FdDup3 { pid, .. }
            | Step::FdClose { pid, .. }
            | Step::Execve { pid, .. } => pid == p1,
            _ => false,
        },
    ensures
        step_apply(s, step).wf(),
        step_apply(s, step).fds[p2] == s.fds[p2],
{
    lemma_reachable_wf(max_tasks, s);
    lemma_step_preserves_wf(s, step);
}

proof fn theorem_reachable_execve_cloexec_and_rollback(
    max_tasks: nat,
    s: SystemState,
    pid: nat,
    new_asid: nat,
    segs: Seq<LoadSeg>,
    stack_top: nat,
    stack_size: nat,
    stack_executable: bool,
    stack_prepop_pages: nat,
    pre_commit_fail: Option<Errno>,
)
    requires
        reachable(max_tasks, s),
        s.fds.contains_key(pid),
    ensures
        ({
            let step = Step::Execve {
                pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
            };
            let s2 = step_apply(s, step);
            let res = execve_attempt(
                s.exec, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
            ).1;
            &&& s2.wf()
            // On commit: all cloexec FDs closed, non-cloexec FDs preserved, image satisfies W^X & batch bounds
            &&& (res.is_ok() ==> (
                (forall|fd: int| s2.fds[pid].is_open(fd) ==> !s2.fds[pid].slots[fd].cloexec)
                && (forall|fd: int| s.fds[pid].is_open(fd) && s.fds[pid].slots[fd].cloexec ==> !s2.fds[pid].is_open(fd))
                && (forall|fd: int| s.fds[pid].is_open(fd) && !s.fds[pid].slots[fd].cloexec ==> s2.fds[pid].is_open(fd))
                && vmas_wf(s2.exec.spaces[pid].vmas)
                && s2.exec.last_prepop_segment_pages <= DEFAULT_MAX_PREPOP_PAGES
                && s2.exec.last_total_memsz <= MAX_ELF_TOTAL_MEMSZ
            ))
            // On any pre-commit failure: both FD table and address space remain untouched!
            &&& (res.is_err() ==> (
                s2.fds == s.fds
                && s2.exec.spaces == s.exec.spaces
            ))
        }),
{
    lemma_reachable_wf(max_tasks, s);
    let step = Step::Execve {
        pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
    };
    lemma_step_preserves_wf(s, step);
    lemma_execve_attempt_preserves_wf(
        s.exec, pid, new_asid, segs, stack_top, stack_size, stack_executable, stack_prepop_pages, pre_commit_fail,
    );
    lemma_fd_close_on_exec_preserves_wf(s.fds[pid]);
}

proof fn theorem_reachable_epoll_dag_safety(max_tasks: nat, s: SystemState)
    requires
        reachable(max_tasks, s),
    ensures
        is_acyclic(s.epoll.edges),
        all_paths_bounded(s.epoll.edges, MAX_EPOLL_NESTING_DEPTH),
{
    lemma_reachable_wf(max_tasks, s);
}

proof fn theorem_reachable_futex_deadlock_free(max_tasks: nat, s: SystemState)
    requires
        reachable(max_tasks, s),
    ensures
        s.futex.total_waiters == s.futex.tid_to_key.dom().len(),
        s.futex.total_waiters <= max_tasks,
        forall|k1: FutexKey, k2: FutexKey, tid: nat|
            s.futex.queues.contains_key(k1)
            && s.futex.queues.contains_key(k2)
            && seq_contains_tid(s.futex.queues[k1], tid)
            && seq_contains_tid(s.futex.queues[k2], tid)
            ==> k1 == k2,
        forall|k: FutexKey| s.futex.queues.contains_key(k) ==> (
            s.futex.queues[k].len() <= max_tasks
            && seq_tids_unique(s.futex.queues[k])
        ),
{
    lemma_reachable_wf(max_tasks, s);
    assert forall|k1: FutexKey, k2: FutexKey, tid: nat|
        s.futex.queues.contains_key(k1)
        && s.futex.queues.contains_key(k2)
        && seq_contains_tid(s.futex.queues[k1], tid)
        && seq_contains_tid(s.futex.queues[k2], tid)
        implies k1 == k2
    by {
        lemma_futex_single_queue_per_task(s.futex, k1, k2, tid);
    }
}

// =============================================================================
// Concrete reachable(max_tasks, s) non-vacuity witnesses
// =============================================================================

proof fn lemma_step_reachable(max_tasks: nat, s: SystemState, n: nat, step: Step)
    requires
        reachable_in(max_tasks, s, n),
        step_enabled(s, step),
    ensures
        reachable_in(max_tasks, step_apply(s, step), n + 1),
{
    assert(next(s, step_apply(s, step)));
}

#[verifier::rlimit(40)]
proof fn witness_fd_isolation_and_cloexec()
    ensures
        exists|s: SystemState|
            reachable(4, s)
            && s.fds.contains_key(1)
            && s.fds.contains_key(2)
            && s.fds[2].is_open(0)
            && s.fds[1].is_open(0)
            && !s.fds[1].is_open(1)
            && s.fds[1].is_open(2)
            && s.exec.spaces.contains_key(1)
            && s.exec.last_batches.len() == 2
            && s.exec.last_batches[0] == 64
            && s.exec.last_batches[1] == 2,
{
    let s0 = SystemState::init(4);
    assert(reachable_in(4, s0, 0));

    let st1 = Step::FdSpawnProc { pid: 1, max_fds: DEFAULT_MAX_FDS };
    let s1 = step_apply(s0, st1);
    lemma_step_reachable(4, s0, 0, st1);

    let st2 = Step::FdSpawnProc { pid: 2, max_fds: DEFAULT_MAX_FDS };
    let s2 = step_apply(s1, st2);
    lemma_step_reachable(4, s1, 1, st2);

    // Process 1 opens fd 0 (non-cloexec) and fd 1 (O_CLOEXEC); dup(0) takes lowest free fd 2
    assert(!s2.fds[1].slots.contains_key(0));
    assert(find_free_from(s2.fds[1].slots, 0, DEFAULT_MAX_FDS as int) == Some(0int));
    let st3 = Step::FdOpen { pid: 1, kind: 10, flags: 0, cloexec: false };
    let s3 = step_apply(s2, st3);
    lemma_step_reachable(4, s2, 2, st3);
    assert(s3.fds[1].slots.contains_key(0));
    assert(!s3.fds[1].slots.contains_key(1));
    assert(find_free_from(s3.fds[1].slots, 1, DEFAULT_MAX_FDS as int) == Some(1int));
    assert(find_free_from(s3.fds[1].slots, 0, DEFAULT_MAX_FDS as int) == Some(1int));

    let st4 = Step::FdOpen { pid: 1, kind: 20, flags: 0, cloexec: true };
    let s4 = step_apply(s3, st4);
    lemma_step_reachable(4, s3, 3, st4);
    assert(s4.fds[1].slots.contains_key(0) && s4.fds[1].slots.contains_key(1));
    assert(!s4.fds[1].slots.contains_key(2));
    assert(find_free_from(s4.fds[1].slots, 2, DEFAULT_MAX_FDS as int) == Some(2int));
    assert(find_free_from(s4.fds[1].slots, 1, DEFAULT_MAX_FDS as int) == Some(2int));
    assert(find_free_from(s4.fds[1].slots, 0, DEFAULT_MAX_FDS as int) == Some(2int));

    let st5 = Step::FdDup { pid: 1, oldfd: 0 };
    let s5 = step_apply(s4, st5);
    lemma_step_reachable(4, s4, 4, st5);
    assert(s5.fds[1].is_open(0) && s5.fds[1].is_open(1) && s5.fds[1].is_open(2));
    assert(!s5.fds[1].slots[0].cloexec && s5.fds[1].slots[1].cloexec && !s5.fds[1].slots[2].cloexec);

    // Process 2 opens fd 0 (O_CLOEXEC) — must remain untouched when Process 1 execves!
    let st6 = Step::FdOpen { pid: 2, kind: 30, flags: 0, cloexec: true };
    let s6 = step_apply(s5, st6);
    lemma_step_reachable(4, s5, 5, st6);
    assert(find_free_from(s5.fds[2].slots, 0, DEFAULT_MAX_FDS as int) == Some(0int));

    // Valid Execve on process 1 with 64 prepop segment pages + 2 stack pages = 66 ops (batches: [64, 2])
    let text_seg = LoadSeg {
        va_start: 0x40_0000,
        va_end: 0x40_0000 + 64 * PAGE_SIZE,
        filesz: 64 * PAGE_SIZE,
        memsz: 64 * PAGE_SIZE,
        flags: PF_R | PF_X,
        prepop_pages: 64,
    };
    let segs = seq![text_seg];
    let st7 = Step::Execve {
        pid: 1,
        new_asid: 1,
        segs,
        stack_top: USER_STACK_TOP,
        stack_size: DEFAULT_STACK_SIZE,
        stack_executable: false,
        stack_prepop_pages: 2,
        pre_commit_fail: None,
    };
    let s7 = step_apply(s6, st7);
    lemma_step_reachable(4, s6, 6, st7);

    assert(seg_valid(text_seg)) by {
        assert(((PF_R | PF_X) & !(PF_R | PF_W | PF_X)) == 0u32) by (bit_vector);
    }
    assert(is_wx_safe(PF_R | PF_X)) by (bit_vector);
    assert(total_memsz(segs) == 64 * PAGE_SIZE) by {
        assert(segs.len() == 1 && segs[0].memsz == 64 * PAGE_SIZE);
        assert(segs.subrange(1, 1) =~= Seq::empty());
        assert(total_memsz(Seq::empty()) == 0);
    }
    assert(total_prepop_pages(segs) == 64) by {
        assert(segs.len() == 1 && segs[0].prepop_pages == 64);
        assert(segs.subrange(1, 1) =~= Seq::empty());
        assert(total_prepop_pages(Seq::empty()) == 0);
    }
    assert(stack_and_guard_valid(USER_STACK_TOP, DEFAULT_STACK_SIZE, segs));
    assert(chunk_batches(66) =~= seq![64nat, 2nat]) by {
        assert(chunk_batches(2) =~= seq![2nat]);
    }
    assert(s7.exec.last_committed);
    assert(s7.exec.last_batches =~= seq![64nat, 2nat]);
    assert(s7.fds[1].is_open(0));
    assert(!s7.fds[1].is_open(1)); // O_CLOEXEC closed!
    assert(s7.fds[1].is_open(2));  // dup(0) cleared FD_CLOEXEC so preserved!
    assert(s7.fds[2].is_open(0));  // process 2 untouched!
    assert(reachable(4, s7));
}

#[verifier::rlimit(20)]
proof fn witness_execve_wx_reject_and_rollback()
    ensures
        exists|s: SystemState|
            reachable(4, s)
            && s.fds[1].is_open(0)
            && !s.exec.last_committed
            && s.exec.last_error == Some(Errno::Einval)
            && !s.exec.spaces.contains_key(1),
{
    let s0 = SystemState::init(4);
    let st1 = Step::FdSpawnProc { pid: 1, max_fds: DEFAULT_MAX_FDS };
    let s1 = step_apply(s0, st1);
    lemma_step_reachable(4, s0, 0, st1);

    let st2 = Step::FdOpen { pid: 1, kind: 1, flags: 0, cloexec: true };
    let s2 = step_apply(s1, st2);
    lemma_step_reachable(4, s1, 1, st2);
    assert(find_free_from(s1.fds[1].slots, 0, DEFAULT_MAX_FDS as int) == Some(0int));

    // Hostile PF_W | PF_X segment rejected with Einval; fd 0 (even though O_CLOEXEC!) stays open
    let wx_seg = LoadSeg {
        va_start: 0x40_0000,
        va_end: 0x40_1000,
        filesz: 4096,
        memsz: 4096,
        flags: PF_R | PF_W | PF_X,
        prepop_pages: 1,
    };
    let segs = seq![wx_seg];
    let st3 = Step::Execve {
        pid: 1,
        new_asid: 1,
        segs,
        stack_top: USER_STACK_TOP,
        stack_size: DEFAULT_STACK_SIZE,
        stack_executable: false,
        stack_prepop_pages: 1,
        pre_commit_fail: None,
    };
    let s3 = step_apply(s2, st3);
    lemma_step_reachable(4, s2, 2, st3);
    assert(seg_valid(wx_seg)) by {
        assert(((PF_R | PF_W | PF_X) & !(PF_R | PF_W | PF_X)) == 0u32) by (bit_vector);
    }
    assert(!is_wx_safe(PF_R | PF_W | PF_X)) by (bit_vector);
    assert(total_memsz(segs) == 4096) by {
        assert(segs.len() == 1 && segs[0].memsz == 4096);
        assert(segs.subrange(1, 1) =~= Seq::empty());
        assert(total_memsz(Seq::empty()) == 0);
    }
    assert(total_prepop_pages(segs) == 1) by {
        assert(segs.len() == 1 && segs[0].prepop_pages == 1);
        assert(segs.subrange(1, 1) =~= Seq::empty());
        assert(total_prepop_pages(Seq::empty()) == 0);
    }
    assert(stack_and_guard_valid(USER_STACK_TOP, DEFAULT_STACK_SIZE, segs));
    assert(!s3.exec.last_committed);
    assert(s3.exec.last_error == Some(Errno::Einval));
    assert(s3.fds[1].is_open(0));
    assert(reachable(4, s3));
}

proof fn lemma_seq_singleton_ops(
    ms: Map<nat, TaskStatus>,
    mr: Map<nat, int>,
    mk: Map<nat, FutexKey>,
    w1: FutexWaiter,
    w2: FutexWaiter,
    w3: FutexWaiter,
    k2: FutexKey,
)
    requires
        w1.tid == 1 && w2.tid == 2 && w3.tid == 3,
    ensures
        set_status_for_seq(ms, seq![w1], TaskStatus::Runnable) =~= ms.insert(1, TaskStatus::Runnable),
        set_rax_for_seq(mr, seq![w1], 0) =~= mr.insert(1, 0),
        remove_seq_from_tid_map(mk, seq![w1]) =~= mk.remove(1),
        remove_seq_from_tid_map(mk, Seq::empty()) =~= mk,
        set_key_for_seq(mk, seq![w2, w3], k2) =~= mk.insert(2, k2).insert(3, k2),
{
    let s1 = seq![w1];
    let s23 = seq![w2, w3];
    let s3 = seq![w3];
    assert(s1.len() == 1 && s1[0] == w1);
    assert(s1.subrange(1, 1) =~= Seq::<FutexWaiter>::empty());
    assert(s23.len() == 2 && s23[0] == w2 && s23[1] == w3);
    assert(s23.subrange(1, 2) =~= s3);
    assert(s3.len() == 1 && s3[0] == w3);
    assert(s3.subrange(1, 1) =~= Seq::<FutexWaiter>::empty());
    assert(set_status_for_seq(ms, s1, TaskStatus::Runnable)
        == set_status_for_seq(ms.insert(1, TaskStatus::Runnable), Seq::empty(), TaskStatus::Runnable));
    assert(set_rax_for_seq(mr, s1, 0)
        == set_rax_for_seq(mr.insert(1, 0), Seq::empty(), 0));
    assert(set_status_for_seq(ms.insert(1, TaskStatus::Runnable), Seq::empty(), TaskStatus::Runnable)
        =~= ms.insert(1, TaskStatus::Runnable));
    assert(set_rax_for_seq(mr.insert(1, 0), Seq::empty(), 0)
        =~= mr.insert(1, 0));
    assert(remove_seq_from_tid_map(mk, s1)
        == remove_seq_from_tid_map(mk.remove(1), Seq::empty()));
    assert(remove_seq_from_tid_map(mk.remove(1), Seq::empty()) =~= mk.remove(1));
    assert(set_key_for_seq(mk, s23, k2)
        == set_key_for_seq(mk.insert(2, k2), s3, k2));
    assert(set_key_for_seq(mk.insert(2, k2), s3, k2)
        == set_key_for_seq(mk.insert(2, k2).insert(3, k2), Seq::empty(), k2));
    assert(set_key_for_seq(mk.insert(2, k2).insert(3, k2), Seq::empty(), k2)
        =~= mk.insert(2, k2).insert(3, k2));
}

proof fn lemma_witness_futex_requeue_exact(
    f7: FutexState,
    k1: FutexKey,
    k2: FutexKey,
)
    requires
        k1 != k2,
        f7.word_val(k1) == 42,
        f7.live_tasks =~= set![1nat, 2nat, 3nat],
        f7.tid_to_key.dom() =~= set![1nat, 2nat, 3nat],
        f7.queues.contains_key(k1),
        f7.queues[k1].len() == 3,
        f7.queues[k1][0].tid == 1,
        f7.queues[k1][1].tid == 2,
        f7.queues[k1][2].tid == 3,
        f7.queues[k1][0].bitset == FUTEX_BITSET_MATCH_ANY,
        waiter_is_live(f7.live_tasks, f7.task_status, f7.task_gen, f7.queues[k1][0]),
        waiter_is_live(f7.live_tasks, f7.task_status, f7.task_gen, f7.queues[k1][1]),
        waiter_is_live(f7.live_tasks, f7.task_status, f7.task_gen, f7.queues[k1][2]),
        !f7.queues.contains_key(k2),
    ensures
        ({
            let f8 = futex_requeue(f7, k1, k1, k2, 1, 2, Some(42)).0;
            &&& f8.total_waiters == 2
            &&& f8.task_status[1] == TaskStatus::Runnable
            &&& f8.task_rax[1] == 0
            &&& f8.tid_to_key[2] == k2
            &&& f8.tid_to_key[3] == k2
            &&& f8.queues.contains_key(k2)
            &&& f8.queues[k2].len() == 2
            &&& f8.queues[k2][0].tid == 2
            &&& f8.queues[k2][1].tid == 3
        }),
{
    let q7 = f7.queues[k1];
    let w1 = q7[0];
    let w2 = q7[1];
    let w3 = q7[2];
    assert((FUTEX_BITSET_MATCH_ANY & FUTEX_BITSET_MATCH_ANY) != 0u32) by (bit_vector);
    assert(q7.subrange(1, 3) =~= seq![w2, w3]);
    assert(fifo_wake_split(f7.live_tasks, f7.task_status, f7.task_gen, seq![w2, w3], 0, FUTEX_BITSET_MATCH_ANY)
        == (Seq::<FutexWaiter>::empty(), Seq::<FutexWaiter>::empty(), seq![w2, w3]));
    assert(fifo_wake_split(f7.live_tasks, f7.task_status, f7.task_gen, q7, 1, FUTEX_BITSET_MATCH_ANY)
        == (seq![w1], Seq::<FutexWaiter>::empty(), seq![w2, w3]));

    lemma_seq_singleton_ops(f7.task_status, f7.task_rax, f7.tid_to_key, w1, w2, w3, k2);
    let (s_mid, w_res) = futex_wake(f7, k1, 1, FUTEX_BITSET_MATCH_ANY);
    assert(w_res == Ok::<nat, Errno>(1));
    assert(s_mid.task_status =~= f7.task_status.insert(1, TaskStatus::Runnable));
    assert(s_mid.task_rax =~= f7.task_rax.insert(1, 0));
    assert(s_mid.tid_to_key =~= f7.tid_to_key.remove(1));
    assert(s_mid.queues[k1] =~= seq![w2, w3]);
    assert(!s_mid.queues.contains_key(k2));

    assert(waiter_is_live(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, w2));
    assert(waiter_is_live(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, w3));
    assert(seq![w2, w3].subrange(1, 2) =~= seq![w3]);
    assert(seq![w3].subrange(1, 1) =~= Seq::<FutexWaiter>::empty());
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, Seq::empty(), 0)
        == (Seq::<FutexWaiter>::empty(), Seq::<FutexWaiter>::empty(), Seq::<FutexWaiter>::empty()));
    assert(seq![w3].add(Seq::<FutexWaiter>::empty()) =~= seq![w3]);
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w3], 1).0 =~= seq![w3]);
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w3], 1).1 =~= Seq::<FutexWaiter>::empty());
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w3], 1).2 =~= Seq::<FutexWaiter>::empty());
    assert(seq![w2].add(seq![w3]) =~= seq![w2, w3]);
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w2, w3], 2).0 =~= seq![w2, w3]);
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w2, w3], 2).1 =~= Seq::<FutexWaiter>::empty());
    assert(fifo_requeue_split(s_mid.live_tasks, s_mid.task_status, s_mid.task_gen, seq![w2, w3], 2).2 =~= Seq::<FutexWaiter>::empty());

    lemma_seq_singleton_ops(s_mid.task_status, s_mid.task_rax, s_mid.tid_to_key, w1, w2, w3, k2);
    let f8 = futex_requeue(f7, k1, k1, k2, 1, 2, Some(42)).0;
    assert(f8.tid_to_key =~= s_mid.tid_to_key.insert(2, k2).insert(3, k2));
    assert(f8.tid_to_key.dom() =~= set![2nat, 3nat]);
    assert(f8.total_waiters == 2);
    assert(f8.queues[k2] =~= seq![w2, w3]);
}

proof fn lemma_witness_futex_park_one(s: SystemState, n: nat, tid: nat, k: FutexKey, val: u32) -> (s2: SystemState)
    requires
        reachable_in(4, s, n),
        s.futex.live_tasks.contains(tid),
        s.futex.word_val(k) == val,
        !s.futex.tid_to_key.contains_key(tid),
    ensures
        reachable_in(4, s2, n + 1),
        s2 == step_apply(s, Step::FutexWait { tid, key: k, expected: val, bitset: FUTEX_BITSET_MATCH_ANY }),
        s2.futex.live_tasks == s.futex.live_tasks,
        s2.futex.word_val(k) == val,
        s2.futex.tid_to_key.dom() =~= s.futex.tid_to_key.dom().insert(tid),
        s2.futex.queues.contains_key(k),
        s2.futex.queues[k] =~= (if s.futex.queues.contains_key(k) { s.futex.queues[k] } else { Seq::empty() }).push(
            FutexWaiter { tid, bitset: FUTEX_BITSET_MATCH_ANY, sleep_gen: s.futex.task_gen[tid] + 1 }
        ),
        s2.futex.task_status[tid] == TaskStatus::Blocked,
        s2.futex.task_gen[tid] == s.futex.task_gen[tid] + 1,
        forall|o: nat| o != tid && s.futex.live_tasks.contains(o) ==> (
            s2.futex.task_status[o] == s.futex.task_status[o]
            && s2.futex.task_gen[o] == s.futex.task_gen[o]
        ),
        forall|ok: FutexKey| ok != k ==> s2.futex.queues.contains_key(ok) == s.futex.queues.contains_key(ok),
{
    let st = Step::FutexWait { tid, key: k, expected: val, bitset: FUTEX_BITSET_MATCH_ANY };
    let s2 = step_apply(s, st);
    lemma_step_reachable(4, s, n, st);
    s2
}

proof fn lemma_witness_futex_spawn_one(s: SystemState, n: nat, tid: nat) -> (s2: SystemState)
    requires
        reachable_in(4, s, n),
        !s.futex.live_tasks.contains(tid),
        s.futex.live_tasks.len() < 4,
        s.futex.max_tasks == 4,
    ensures
        reachable_in(4, s2, n + 1),
        s2.futex.max_tasks == 4,
        s2.futex.live_tasks =~= s.futex.live_tasks.insert(tid),
        s2.futex.tid_to_key == s.futex.tid_to_key,
        s2.futex.queues == s.futex.queues,
        s2.futex.mem == s.futex.mem,
        s2.futex.task_gen[tid] == 0,
        s2.futex.task_status[tid] == TaskStatus::Runnable,
        forall|o: nat| o != tid && s.futex.live_tasks.contains(o) ==> (
            s2.futex.task_gen[o] == s.futex.task_gen[o]
            && s2.futex.task_status[o] == s.futex.task_status[o]
        ),
{
    let st = Step::FutexSpawnTask { tid };
    let s2 = step_apply(s, st);
    lemma_step_reachable(4, s, n, st);
    s2
}

proof fn lemma_witness_futex_setup(k1: FutexKey, k2: FutexKey) -> (s7: SystemState)
    requires
        k1 != k2,
    ensures
        reachable_in(4, s7, 7),
        s7.futex.word_val(k1) == 42,
        s7.futex.live_tasks =~= set![1nat, 2nat, 3nat],
        s7.futex.tid_to_key.dom() =~= set![1nat, 2nat, 3nat],
        s7.futex.queues.contains_key(k1),
        s7.futex.queues[k1].len() == 3,
        s7.futex.queues[k1][0].tid == 1,
        s7.futex.queues[k1][1].tid == 2,
        s7.futex.queues[k1][2].tid == 3,
        s7.futex.queues[k1][0].bitset == FUTEX_BITSET_MATCH_ANY,
        waiter_is_live(s7.futex.live_tasks, s7.futex.task_status, s7.futex.task_gen, s7.futex.queues[k1][0]),
        waiter_is_live(s7.futex.live_tasks, s7.futex.task_status, s7.futex.task_gen, s7.futex.queues[k1][1]),
        waiter_is_live(s7.futex.live_tasks, s7.futex.task_status, s7.futex.task_gen, s7.futex.queues[k1][2]),
        !s7.futex.queues.contains_key(k2),
{
    let s0 = SystemState::init(4);
    assert(s0.futex.live_tasks =~= Set::empty());
    let s1 = lemma_witness_futex_spawn_one(s0, 0, 1);
    let s2 = lemma_witness_futex_spawn_one(s1, 1, 2);
    let s3 = lemma_witness_futex_spawn_one(s2, 2, 3);
    assert(s3.futex.live_tasks =~= set![1nat, 2nat, 3nat]);
    let s4 = step_apply(s3, Step::FutexWriteWord { key: k1, val: 42 });
    lemma_step_reachable(4, s3, 3, Step::FutexWriteWord { key: k1, val: 42 });
    // Mismatching expected value (99 != 42) does NOT park task 1
    assert(step_apply(s4, Step::FutexWait { tid: 1, key: k1, expected: 99, bitset: FUTEX_BITSET_MATCH_ANY }) == s4);
    let s5 = lemma_witness_futex_park_one(s4, 4, 1, k1, 42);
    let s6 = lemma_witness_futex_park_one(s5, 5, 2, k1, 42);
    let s7 = lemma_witness_futex_park_one(s6, 6, 3, k1, 42);
    assert(s7.futex.queues[k1].len() == 3);
    assert(s7.futex.tid_to_key.dom() =~= set![1nat, 2nat, 3nat]);
    assert(!s7.futex.queues.contains_key(k2));
    s7
}

proof fn witness_futex_wait_wake_requeue()
    ensures
        exists|s: SystemState|
            reachable(4, s)
            && s.futex.total_waiters == 2
            && s.futex.task_status[1] == TaskStatus::Runnable
            && s.futex.task_rax[1] == 0
            && s.futex.tid_to_key[2] == (FutexKey::Private { asid: 1, uaddr: 0x2000 })
            && s.futex.tid_to_key[3] == (FutexKey::Private { asid: 1, uaddr: 0x2000 })
            && s.futex.queues[FutexKey::Private { asid: 1, uaddr: 0x2000 }].len() == 2
            && s.futex.queues[FutexKey::Private { asid: 1, uaddr: 0x2000 }][0].tid == 2
            && s.futex.queues[FutexKey::Private { asid: 1, uaddr: 0x2000 }][1].tid == 3,
{
    let k1 = FutexKey::Private { asid: 1, uaddr: 0x1000 };
    let k2 = FutexKey::Private { asid: 1, uaddr: 0x2000 };
    let s7 = lemma_witness_futex_setup(k1, k2);
    let st_rq = Step::FutexRequeue {
        uaddr_key: k1,
        src_key: k1,
        dst_key: k2,
        max_wake: 1,
        max_requeue: 2,
        cmp_val: Some(42),
    };
    let s8 = step_apply(s7, st_rq);
    lemma_step_reachable(4, s7, 7, st_rq);
    lemma_witness_futex_requeue_exact(s7.futex, k1, k2);
    assert(reachable(4, s8));
}

#[verifier::rlimit(20)]
proof fn witness_epoll_depth_and_cycle_rejection()
    ensures
        exists|s: SystemState|
            reachable(4, s)
            && s.epoll.instances.contains(0)
            && s.epoll.instances.contains(1)
            && has_edge(s.epoll.edges, 0, 1)
            && epoll_ctl_add(s.epoll, 1, 0).1 == Err::<(), Errno>(Errno::Einval)
            && epoll_ctl_add(s.epoll, 1, 0).0 == s.epoll,
{
    let s0 = SystemState::init(4);
    let s1 = step_apply(s0, Step::EpollCreate { id: 0 });
    lemma_step_reachable(4, s0, 0, Step::EpollCreate { id: 0 });
    let s2 = step_apply(s1, Step::EpollCreate { id: 1 });
    lemma_step_reachable(4, s1, 1, Step::EpollCreate { id: 1 });

    assert(!has_path(s2.epoll.edges, 1, 0)) by {
        assert forall|k: nat| !path_of_len(s2.epoll.edges, 1, 0, k) by {
            if k > 0 {
                assert(!s2.epoll.edges.contains_key(1));
            }
        }
    }
    assert(depth_bounded_to(s2.epoll.edges, 0, 0)) by {
        assert forall|src: nat, k: nat| path_of_len(s2.epoll.edges, src, 0, k) implies k <= 0 by {
            if k > 0 {
                let mid: nat = choose|m: nat| has_edge(s2.epoll.edges, src, m) && path_of_len(s2.epoll.edges, m, 0, (k - 1) as nat);
                assert(!s2.epoll.edges.contains_key(src));
            }
        }
    }
    assert(depth_bounded_from(s2.epoll.edges, 1, 0)) by {
        assert forall|dst: nat, k: nat| path_of_len(s2.epoll.edges, 1, dst, k) implies k <= 0 by {
            if k > 0 {
                assert(!s2.epoll.edges.contains_key(1));
            }
        }
    }
    assert(add_edge_within_depth(s2.epoll.edges, 0, 1));

    let s3 = step_apply(s2, Step::EpollCtlAdd { parent: 0, child: 1 });
    lemma_step_reachable(4, s2, 2, Step::EpollCtlAdd { parent: 0, child: 1 });

    assert(has_edge(s3.epoll.edges, 0, 1));
    assert(path_of_len(s3.epoll.edges, 0, 1, 1)) by {
        assert(path_of_len(s3.epoll.edges, 1, 1, 0));
    }
    assert(has_path(s3.epoll.edges, 0, 1));
    // Cycle-forming edge 1 -> 0 is rejected with EINVAL and leaves state unchanged!
    assert(epoll_ctl_add(s3.epoll, 1, 0).1 == Err::<(), Errno>(Errno::Einval));
    assert(epoll_ctl_add(s3.epoll, 1, 0).0 == s3.epoll);
    assert(reachable(4, s3));
}

fn main() {}
} // verus!
