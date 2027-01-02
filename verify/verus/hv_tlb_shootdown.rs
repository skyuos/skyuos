//! Verus model of page-table changes while other cores run user code on the same tables
//! (`crates/cvm-hv/src/shootdown.rs`, design §3.4).
//!
//! # What is proved
//!
//! - When a call that changes page tables returns, no core can use an entry that the call removed
//!   or replaced ([`theorem_no_stale_entries_between_changes`]).
//! - A page-table frame is used again only when no core can still read it as a table
//!   ([`theorem_free_frames_are_in_no_tlb`]).
//! - The call waits only for cores that run the same ASID, and for each of them only until it
//!   leaves user mode once ([`theorem_waits_only_for_the_same_user`] and
//!   [`theorem_leaving_once_is_enough`]).
//!
//! # Mirrored code
//!
//! | Step | Code |
//! | :--- | :--- |
//! | `Lock`, `Unlock` | `IT02_MEMORY` in `it02_runner.rs` |
//! | `Enter` | `run_user_asid`: `copy_guest_half` and `UserCores::enter`, with the lock held |
//! | `Load` | The processor reads an entry and puts it in the TLB |
//! | `Leave` | An exit from user mode, and `UserCores::leave` |
//! | `Replace` | `IT02PtMem::write_entry` |
//! | `AllocFrame`, `FreeFrame` | `FramePool::{alloc, free}` |
//! | `LookAt`, `WaitFor` | The two loops of `UserCores::stop_others` |
//! | `Finish` | `FramePool::reuse_freed` in `flush_other_cores` |
//!
//! # Scope
//!
//! 1. Nothing links this model to the Rust code automatically.
//! 2. Each step is atomic, and all cores see the steps in the same order. In the code, the lock
//!    orders everything except `leave`, which is a store with `Release` that `stop_others` reads
//!    with `Acquire`.
//! 3. The processor is assumed to drop its TLB when it loads `CR3` (`CR4.PCIDE` is never set), to
//!    have nothing in it from memory that is no table, and to take an IPI before the next user
//!    instruction.
//! 4. The entries of one ASID are a set. That they have the right shape is the subject of
//!    `hv_pte_confinement.rs` and `hv_mmu_bounds.rs`. The accessed and dirty bits, which the
//!    processor sets by itself, are left out.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// An address space: an ASID of a partition. They are never both 0.
pub struct User {
    pub partition: u16,
    pub asid: u16,
}

/// A present page-table entry.
pub struct Entry {
    /// The frame with the table that the entry is in.
    pub table: nat,
    pub index: nat,
    /// The table that the entry points to, unless it maps a page.
    pub next: Option<nat>,
    /// Everything else: the page and the permissions.
    pub value: u64,
}

impl Entry {
    /// Whether the processor needs `frame` to be a page table when it uses the entry.
    pub open spec fn relies_on(self, frame: nat) -> bool {
        self.table == frame || self.next == Some(frame)
    }
}

pub enum FrameState {
    Free,
    /// A table of this address space.
    Used(User),
    /// Freed by the change that is going on.
    Freed,
}

pub struct Core {
    /// `UserCores::cores[core]`: the upper half.
    pub round: u32,
    /// The lower half: what the core runs, if anything.
    pub user: Option<User>,
    /// The entries that the core can use without looking at the tables: those in its own copy of
    /// the top level, and those in its TLB.
    pub cached: Set<Entry>,
}

/// What the core with the lock does.
pub enum Phase {
    Open,
    Locked { core: int },
    /// Changes the tables of `user`, and has removed or replaced the entries `removed`.
    Changing { core: int, user: User, removed: Set<Entry> },
    /// Has looked at the first `seen.len()` cores, and interrupted those that run `user`. For
    /// these, `seen` has the round.
    Looking { core: int, user: User, removed: Set<Entry>, seen: Seq<Option<u32>> },
    /// The first `gone` cores have left.
    Waiting { core: int, user: User, removed: Set<Entry>, seen: Seq<Option<u32>>, gone: int },
}

pub struct State {
    pub cores: Seq<Core>,
    pub entries: spec_fn(User) -> Set<Entry>,
    pub frames: spec_fn(nat) -> FrameState,
    pub phase: Phase,
}

impl Phase {
    pub open spec fn holder(self) -> Option<int> {
        match self {
            Phase::Open => None,
            Phase::Locked { core } => Some(core),
            Phase::Changing { core, .. } => Some(core),
            Phase::Looking { core, .. } => Some(core),
            Phase::Waiting { core, .. } => Some(core),
        }
    }

    /// The address space that is being changed.
    pub open spec fn changes(self) -> Option<User> {
        match self {
            Phase::Open | Phase::Locked { .. } => None,
            Phase::Changing { user, .. } => Some(user),
            Phase::Looking { user, .. } => Some(user),
            Phase::Waiting { user, .. } => Some(user),
        }
    }

    pub open spec fn removed(self) -> Set<Entry> {
        match self {
            Phase::Open | Phase::Locked { .. } => Set::empty(),
            Phase::Changing { removed, .. } => removed,
            Phase::Looking { removed, .. } => removed,
            Phase::Waiting { removed, .. } => removed,
        }
    }
}

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

pub open spec fn next_round(round: u32) -> u32 {
    if round == u32::MAX { 0 } else { (round + 1) as u32 }
}

pub enum Step {
    Lock { core: int },
    Unlock,
    /// The holder of the lock goes to user mode, with a copy of some of the entries.
    Enter { user: User, copied: Set<Entry> },
    Load { core: int, entry: Entry },
    Leave { core: int },
    Begin { user: User },
    Replace { old: Option<Entry>, new: Option<Entry> },
    AllocFrame { frame: nat },
    FreeFrame { frame: nat },
    /// Nothing was removed, so no core needs to be interrupted.
    Skip,
    BeginLooking,
    LookAt,
    BeginWaiting,
    WaitFor,
    Finish,
}

impl State {
    pub open spec fn runs(self, core: int, user: User) -> bool {
        self.cores[core].user == Some(user)
    }

    /// Whether `frame` is a table of `user`.
    pub open spec fn has_table(self, user: User, frame: nat) -> bool {
        (self.frames)(frame) == FrameState::Used(user)
    }

    /// Whether the tables that `entry` needs belong to `user`.
    pub open spec fn can_hold(self, user: User, entry: Entry) -> bool {
        self.has_table(user, entry.table)
            && (entry.next matches Some(next) ==> self.has_table(user, next))
    }

    /// The round of `core` if it runs `user` and isn't `this_core`, as in the first loop of
    /// `stop_others`.
    pub open spec fn look(self, core: int, this_core: int, user: User) -> Option<u32> {
        if core != this_core && self.runs(core, user) {
            Some(self.cores[core].round)
        } else {
            None
        }
    }

    /// The condition that ends the wait for `core` in the second loop of `stop_others`.
    pub open spec fn has_left(self, core: int, seen: Option<u32>, user: User) -> bool {
        match seen {
            None => true,
            Some(round) => !(self.runs(core, user) && self.cores[core].round == round),
        }
    }

    pub open spec fn with_core(self, core: int, state: Core) -> State {
        State { cores: self.cores.update(core, state), ..self }
    }

    pub open spec fn with_frame(self, frame: nat, state: FrameState) -> State {
        State { frames: |f: nat| if f == frame { state } else { (self.frames)(f) }, ..self }
    }

    /// The change is done.
    pub open spec fn finished(self) -> State {
        State {
            frames: |f: nat| match (self.frames)(f) {
                FrameState::Freed => FrameState::Free,
                state => state,
            },
            phase: Phase::Open,
            ..self
        }
    }
}

pub open spec fn enabled(s: State, step: Step) -> bool {
    match step {
        Step::Lock { core } =>
            s.phase == Phase::Open && 0 <= core < s.cores.len() && s.cores[core].user is None,
        Step::Unlock => s.phase is Locked,
        Step::Enter { user, copied } => s.phase is Locked && copied.subset_of((s.entries)(user)),
        Step::Load { core, entry } => 0 <= core < s.cores.len() && match s.cores[core].user {
            Some(user) => (s.entries)(user).contains(entry),
            None => false,
        },
        Step::Leave { core } => 0 <= core < s.cores.len() && s.cores[core].user is Some,
        Step::Begin { .. } => s.phase is Locked,
        Step::Replace { old, new } => match s.phase {
            Phase::Changing { user, .. } =>
                (old matches Some(old) ==> (s.entries)(user).contains(old))
                    && (new matches Some(new) ==> s.can_hold(user, new)),
            _ => false,
        },
        Step::AllocFrame { frame } =>
            s.phase is Changing && (s.frames)(frame) == FrameState::Free,
        Step::FreeFrame { frame } => match s.phase {
            Phase::Changing { user, .. } => s.has_table(user, frame)
                && forall|e: Entry| #[trigger] (s.entries)(user).contains(e)
                    ==> !e.relies_on(frame),
            _ => false,
        },
        Step::Skip => s.phase is Changing
            && forall|e: Entry| !#[trigger] s.phase.removed().contains(e),
        Step::BeginLooking => s.phase is Changing,
        Step::LookAt => match s.phase {
            Phase::Looking { seen, .. } => seen.len() < s.cores.len(),
            _ => false,
        },
        Step::BeginWaiting => match s.phase {
            Phase::Looking { seen, .. } => seen.len() == s.cores.len(),
            _ => false,
        },
        Step::WaitFor => match s.phase {
            Phase::Waiting { user, seen, gone, .. } =>
                gone < s.cores.len() && s.has_left(gone, seen[gone], user),
            _ => false,
        },
        Step::Finish => match s.phase {
            Phase::Waiting { gone, .. } => gone == s.cores.len(),
            _ => false,
        },
    }
}

pub open spec fn apply(s: State, step: Step) -> State {
    match step {
        Step::Lock { core } => State { phase: Phase::Locked { core }, ..s },
        Step::Unlock => State { phase: Phase::Open, ..s },
        Step::Enter { user, copied } => {
            let core = s.phase->Locked_core;
            let entered = Core {
                round: next_round(s.cores[core].round),
                user: Some(user),
                cached: copied,
            };
            State { phase: Phase::Open, ..s.with_core(core, entered) }
        },
        Step::Load { core, entry } => {
            let old = s.cores[core];
            s.with_core(core, Core { cached: old.cached.insert(entry), ..old })
        },
        Step::Leave { core } => s.with_core(
            core,
            Core { round: next_round(s.cores[core].round), user: None, cached: Set::empty() },
        ),
        Step::Begin { user } => {
            let core = s.phase->Locked_core;
            State { phase: Phase::Changing { core, user, removed: Set::empty() }, ..s }
        },
        Step::Replace { old, new } => match s.phase {
            Phase::Changing { core, user, removed } => {
                let without = match old {
                    Some(old) => (s.entries)(user).remove(old),
                    None => (s.entries)(user),
                };
                let entries = match new {
                    Some(new) => without.insert(new),
                    None => without,
                };
                // `write_entry` does nothing for the others if it stores what was there.
                let removed = match old {
                    Some(entry) if old != new => removed.insert(entry),
                    _ => removed,
                };
                State {
                    entries: |u: User| if u == user { entries } else { (s.entries)(u) },
                    phase: Phase::Changing { core, user, removed },
                    ..s
                }
            },
            _ => s,
        },
        Step::AllocFrame { frame } =>
            s.with_frame(frame, FrameState::Used(s.phase->Changing_user)),
        Step::FreeFrame { frame } => s.with_frame(frame, FrameState::Freed),
        Step::Skip => s.finished(),
        Step::BeginLooking => match s.phase {
            Phase::Changing { core, user, removed } =>
                State { phase: Phase::Looking { core, user, removed, seen: Seq::empty() }, ..s },
            _ => s,
        },
        Step::LookAt => match s.phase {
            Phase::Looking { core, user, removed, seen } => {
                let seen = seen.push(s.look(seen.len() as int, core, user));
                State { phase: Phase::Looking { core, user, removed, seen }, ..s }
            },
            _ => s,
        },
        Step::BeginWaiting => match s.phase {
            Phase::Looking { core, user, removed, seen } =>
                State { phase: Phase::Waiting { core, user, removed, seen, gone: 0 }, ..s },
            _ => s,
        },
        Step::WaitFor => match s.phase {
            Phase::Waiting { core, user, removed, seen, gone } => State {
                phase: Phase::Waiting { core, user, removed, seen, gone: gone + 1 },
                ..s
            },
            _ => s,
        },
        Step::Finish => s.finished(),
    }
}

// ---------------------------------------------------------------------------
// Invariant
// ---------------------------------------------------------------------------

impl State {
    /// The entries of each address space are in tables of that address space.
    pub open spec fn tables_ok(self) -> bool {
        forall|user: User, e: Entry| #[trigger] (self.entries)(user).contains(e)
            ==> self.can_hold(user, e)
    }

    /// Whether `frame` is a table of `user`, or was one before the change that is going on.
    pub open spec fn had_table(self, user: User, frame: nat) -> bool {
        self.has_table(user, frame) || (self.frames)(frame) == FrameState::Freed
    }

    /// Whether the tables that `entry` needs belong to `user`, or did before this change.
    pub open spec fn could_hold(self, user: User, entry: Entry) -> bool {
        self.had_table(user, entry.table)
            && (entry.next matches Some(next) ==> self.had_table(user, next))
    }

    /// The same for the removed entries, except that their tables may be freed by now.
    pub open spec fn removed_ok(self) -> bool {
        self.phase.changes() matches Some(user) ==> forall|e: Entry|
            #[trigger] self.phase.removed().contains(e) ==> self.could_hold(user, e)
    }

    /// A core uses only entries of what it runs. They are in the tables, or were there before the
    /// change that is going on.
    pub open spec fn cached_ok(self) -> bool {
        forall|c: int, e: Entry| #![trigger self.cores[c].cached.contains(e)]
            0 <= c < self.cores.len() && self.cores[c].cached.contains(e)
                ==> match self.cores[c].user {
                None => false,
                Some(user) => (self.entries)(user).contains(e)
                    || (self.phase.changes() == Some(user) && self.phase.removed().contains(e)),
            }
    }

    /// A core that has been looked at and still runs the address space hasn't left since. Those
    /// that have been waited for don't run it.
    pub open spec fn seen_ok(self) -> bool {
        match self.phase {
            Phase::Looking { user, seen, .. } => seen.len() <= self.cores.len()
                && forall|c: int| #![trigger seen[c]] #![trigger self.cores[c]]
                    0 <= c < seen.len() && self.cores[c].user == Some(user)
                        ==> seen[c] == Some(self.cores[c].round),
            Phase::Waiting { user, seen, gone, .. } => seen.len() == self.cores.len()
                && 0 <= gone <= seen.len()
                && forall|c: int| #![trigger seen[c]] #![trigger self.cores[c]]
                    0 <= c < seen.len() && self.cores[c].user == Some(user)
                        ==> gone <= c && seen[c] == Some(self.cores[c].round),
            _ => true,
        }
    }

    pub open spec fn inv(self) -> bool {
        self.tables_ok() && self.removed_ok() && self.cached_ok() && self.seen_ok()
            // The core with the lock is not in user mode.
            && (self.phase.holder() matches Some(core) ==>
                0 <= core < self.cores.len() && self.cores[core].user is None)
            && (self.phase.changes() is None ==>
                forall|f: nat| #[trigger] (self.frames)(f) != FrameState::Freed)
    }
}

/// At the start there are no tables, and no core runs user code.
pub open spec fn init(cores: nat) -> State {
    State {
        cores: Seq::new(cores, |c: int| Core { round: 0, user: None, cached: Set::empty() }),
        entries: |user: User| Set::empty(),
        frames: |frame: nat| FrameState::Free,
        phase: Phase::Open,
    }
}

pub proof fn lemma_init(cores: nat)
    ensures
        init(cores).inv(),
{
}

proof fn lemma_step_keeps_tables_ok(s: State, step: Step)
    requires
        s.inv(),
        enabled(s, step),
    ensures
        apply(s, step).tables_ok(),
{
    if let Step::Replace { new, .. } = step {
        let t = apply(s, step);
        assert forall|u: User, e: Entry| #[trigger] (t.entries)(u).contains(e)
            implies t.can_hold(u, e) by {
            assert((s.entries)(u).contains(e) || new == Some(e));
        }
    }
}

proof fn lemma_step_keeps_removed_ok(s: State, step: Step)
    requires
        s.inv(),
        enabled(s, step),
    ensures
        apply(s, step).removed_ok(),
{
    let t = apply(s, step);
    if let Some(user) = t.phase.changes() {
        assert forall|e: Entry| #[trigger] t.phase.removed().contains(e)
            implies t.could_hold(user, e) by {
            if s.phase.removed().contains(e) {
                assert(s.could_hold(user, e));
            } else {
                assert(s.can_hold(user, e));
            }
        }
    }
}

proof fn lemma_step_keeps_cached_ok(s: State, step: Step)
    requires
        s.inv(),
        enabled(s, step),
    ensures
        apply(s, step).cached_ok(),
{
    let t = apply(s, step);
    match step {
        Step::Replace { .. } => {
            assert forall|c: int, e: Entry| #![trigger t.cores[c].cached.contains(e)]
                0 <= c < t.cores.len() && t.cores[c].cached.contains(e)
                implies match t.cores[c].user {
                    None => false,
                    Some(u) => (t.entries)(u).contains(e)
                        || (t.phase.changes() == Some(u) && t.phase.removed().contains(e)),
                } by {
                assert(s.cores[c].cached.contains(e));
            }
        },
        Step::Finish => {
            // No core runs what has changed, so no core has a removed entry any more.
            assert forall|c: int, e: Entry| #![trigger t.cores[c].cached.contains(e)]
                0 <= c < t.cores.len() && t.cores[c].cached.contains(e)
                implies t.cores[c].user matches Some(u) && (t.entries)(u).contains(e) by {
                assert(s.cores[c].cached.contains(e));
                assert(s.cores[c].user != Some(s.phase->Waiting_user));
            }
        },
        _ => {},
    }
}

proof fn lemma_step_keeps_seen_ok(s: State, step: Step)
    requires
        s.inv(),
        enabled(s, step),
    ensures
        apply(s, step).seen_ok(),
{
}

pub proof fn lemma_step_keeps_inv(s: State, step: Step)
    requires
        s.inv(),
        enabled(s, step),
    ensures
        apply(s, step).inv(),
{
    lemma_step_keeps_tables_ok(s, step);
    lemma_step_keeps_removed_ok(s, step);
    lemma_step_keeps_cached_ok(s, step);
    lemma_step_keeps_seen_ok(s, step);
}

// ---------------------------------------------------------------------------
// Theorems
// ---------------------------------------------------------------------------

/// A state that can be reached in `steps`.
pub open spec fn run(s: State, steps: Seq<Step>) -> Option<State>
    decreases steps.len(),
{
    if steps.len() == 0 {
        Some(s)
    } else if enabled(s, steps[0]) {
        run(apply(s, steps[0]), steps.skip(1))
    } else {
        None
    }
}

pub proof fn theorem_every_reachable_state_is_ok(s: State, steps: Seq<Step>)
    requires
        s.inv(),
    ensures
        run(s, steps) matches Some(end) ==> end.inv(),
    decreases steps.len(),
{
    if steps.len() != 0 && enabled(s, steps[0]) {
        lemma_step_keeps_inv(s, steps[0]);
        theorem_every_reachable_state_is_ok(apply(s, steps[0]), steps.skip(1));
    }
}

/// While no change is going on, and so also when a call returns, each core uses only entries that
/// are in the tables of what it runs.
pub proof fn theorem_no_stale_entries_between_changes(s: State, core: int, entry: Entry)
    requires
        s.inv(),
        s.phase.changes() is None,
        0 <= core < s.cores.len(),
        s.cores[core].cached.contains(entry),
    ensures
        s.cores[core].user matches Some(user) && (s.entries)(user).contains(entry),
{
}

/// A change doesn't disturb cores that run something else.
pub proof fn theorem_others_have_no_stale_entries(s: State, core: int, user: User, entry: Entry)
    requires
        s.inv(),
        0 <= core < s.cores.len(),
        s.runs(core, user),
        s.phase.changes() != Some(user),
        s.cores[core].cached.contains(entry),
    ensures
        (s.entries)(user).contains(entry),
{
}

/// No core can read a free frame as a page table. So whoever gets the frame next can write
/// anything to it.
pub proof fn theorem_free_frames_are_in_no_tlb(s: State, core: int, entry: Entry, frame: nat)
    requires
        s.inv(),
        (s.frames)(frame) == FrameState::Free,
        0 <= core < s.cores.len(),
        s.cores[core].cached.contains(entry),
    ensures
        !entry.relies_on(frame),
{
    let user = s.cores[core].user->Some_0;
    if (s.entries)(user).contains(entry) {
        assert(s.can_hold(user, entry));
    } else {
        assert(s.phase.removed().contains(entry));
    }
}

/// A core that runs something else, or nothing, is neither interrupted nor waited for.
pub proof fn theorem_waits_only_for_the_same_user(s: State, core: int)
    requires
        s.phase is Looking,
        s.phase->Looking_seen.len() == core,
        core < s.cores.len(),
        !s.runs(core, s.phase->Looking_user) || core == s.phase->Looking_core,
    ensures
        apply(s, Step::LookAt).phase->Looking_seen[core] is None,
        forall|t: State, user: User| #[trigger] t.has_left(core, None, user),
{
}

/// As soon as the core that is waited for leaves user mode, which its IPI makes it do, the wait
/// for it ends.
pub proof fn theorem_leaving_once_is_enough(s: State)
    requires
        s.inv(),
        s.phase is Waiting,
        s.phase->Waiting_gone < s.cores.len(),
        !enabled(s, Step::WaitFor),
    ensures
        enabled(s, Step::Leave { core: s.phase->Waiting_gone }),
        enabled(apply(s, Step::Leave { core: s.phase->Waiting_gone }), Step::WaitFor),
{
}

/// A core can't come back to user mode while another one changes tables. So a round that wraps
/// around doesn't matter.
pub proof fn theorem_nobody_enters_during_a_change(s: State, user: User, copied: Set<Entry>)
    requires
        s.phase.changes() is Some,
    ensures
        !enabled(s, Step::Enter { user, copied }),
{
}

// ---------------------------------------------------------------------------
// Witnesses: the steps can happen, and the wait is needed
// ---------------------------------------------------------------------------

pub open spec fn some_user() -> User {
    User { partition: 1, asid: 7 }
}

/// An entry of the top-level table 0, which points to the table 1.
pub open spec fn some_entry() -> Entry {
    Entry { table: 0, index: 3, next: Some(1), value: 7 }
}

/// Core 1 maps something and runs it. Then core 0 removes the entry and frees the table, while
/// core 1 has the entry in its TLB.
pub open spec fn steps_before_looking() -> Seq<Step> {
    seq![
        Step::Lock { core: 1 },
        Step::Begin { user: some_user() },
        Step::AllocFrame { frame: 0 },
        Step::AllocFrame { frame: 1 },
        Step::Replace { old: None, new: Some(some_entry()) },
        Step::Skip,
        Step::Lock { core: 1 },
        Step::Enter { user: some_user(), copied: Set::empty() },
        Step::Load { core: 1, entry: some_entry() },
        Step::Lock { core: 0 },
        Step::Begin { user: some_user() },
        Step::Replace { old: Some(some_entry()), new: None },
        Step::FreeFrame { frame: 1 },
    ]
}

pub open spec fn steps_of_stop_others() -> Seq<Step> {
    seq![
        Step::BeginLooking,
        Step::LookAt,
        Step::LookAt,
        Step::BeginWaiting,
        Step::WaitFor,
        Step::Leave { core: 1 },
        Step::WaitFor,
        Step::Finish,
    ]
}

/// Without the wait, core 1 would use an entry that is gone, and a table that is freed.
pub proof fn witness_a_removed_entry_stays_in_use() -> (s: State)
    ensures
        run(init(2), steps_before_looking()) == Some(s),
        s.cores[1].cached.contains(some_entry()),
        !(s.entries)(some_user()).contains(some_entry()),
        (s.frames)(1) == FrameState::Freed,
        s.phase is Changing && s.phase->Changing_core == 0,
        s.phase.changes() == Some(some_user()),
        s.cores.len() == 2 && s.runs(1, some_user()),
{
    reveal_with_fuel(run, 14);
    let s = run(init(2), steps_before_looking())->Some_0;
    s
}

/// With it, the change ends and the table can be used again. This continues from the state above.
pub proof fn witness_a_change_ends(s: State) -> (end: State)
    requires
        (s.frames)(1) == FrameState::Freed,
        s.phase is Changing && s.phase->Changing_core == 0,
        s.phase.changes() == Some(some_user()),
        s.cores.len() == 2 && s.runs(1, some_user()),
    ensures
        run(s, steps_of_stop_others()) == Some(end),
        end.phase == Phase::Open,
        (end.frames)(1) == FrameState::Free,
{
    reveal_with_fuel(run, 9);
    let end = run(s, steps_of_stop_others())->Some_0;
    end
}

} // verus!

fn main() {}
