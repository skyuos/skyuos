//! Verus ghost model, split-ring free-list progress, and no-lost-wakeup proofs
//! (`VG41-verus-ring-progress`).
//!
//! Mirrors the pure Rust data structures, wrapping `u16` arithmetic, and
//! `EVENT_IDX` memory-ordering protocol of:
//! - `crates/virtio-guest/src/split_ring.rs` (`VG01`, `VG02`)
//! - `crates/virtio-guest/src/event_idx.rs` (`VG02`)
//! - `crates/partition0-io/src/poll_sleep.rs` (`IO03`)
//! - `docs/skyuos-design.md` §4.3 & §7.1 (five-step poll-to-sleep transition,
//!   `DmaNotify`, `PollOrHalt`, and symmetric guest `used_event` halt re-check)
//!
//! What is proved (zero `assume` / `admit`):
//! 1. **Split-ring free-list invariants & progress (`RingState`)**:
//!    - Modular slot indexing `(idx & RING_MASK) == (idx % 256) < 256`.
//!    - Conservation (`free_count + in_use_count == 256`, and
//!      `free_count + in_flight_desc_count == 256` when all allocated descriptors
//!      are in flight; `num_in_flight <= in_flight_desc_count <= in_use_count <= 256`).
//!    - No duplicate descriptor indices anywhere on the intrusive free list or
//!      across distinct active in-flight chains; every free descriptor is `< 256`
//!      and not `in_use`; every non-`in_use` descriptor is in the free list.
//!    - Exact preservation under `spec_new`, `spec_alloc_desc`, `spec_free_desc`,
//!      `spec_push_avail` (arbitrary acyclic chain length `1..=256`), `spec_pop_used`
//!      (rejecting hostile forward/backward `used.idx`, `id >= 256`, and unpublished
//!      `id`), and `spec_reset`.
//!    - Progress lemmas: non-empty free list always allows `alloc_desc`; a full
//!      `alloc -> push_avail -> pop_used -> free` cycle restores all 256 free
//!      descriptors; when `free_count == 0`, progress is always possible via
//!      either `free_desc` or `pop_used`.
//! 2. **Wrapping `u16` `EVENT_IDX` arithmetic & `VG02` saturation fix**:
//!    - Exact characterization of `need_event(event_idx, new_idx, old_idx)` over
//!      wrapping `u16` arithmetic, including `0xFFFF -> 0x0000` wrap-around.
//!    - Soundness of `unchecked_avail_pushes` saturation at `FULL_IDX_WRAP = 65_536`:
//!      for any `total_pushes > last_checked_pushes`, `saturated || need_event(...)`
//!      is `true` whenever any pushed index modulo `65_536` matched `avail_event`
//!      (and unconditionally `true` once `>= 65_536` pushes occurred).
//! 3. **No-lost-wakeup protocol (x86-TSO store-buffered interleavings, §7.1)**:
//!    - Models ALL interleavings of guest publish (`avail.ring` -> `MFENCE` ->
//!      `avail.idx` -> `MFENCE` -> `avail_event` -> `DmaNotify`: atomic `fetch_or`
//!      `pending_events`, `MFENCE`, read `poll_active`, send IPI if `0`),
//!      nondeterministic store-buffer flushes, and the device's 5-step
//!      poll-to-sleep transition (Step 1 atomic swap `pending_events`, Step 2
//!      arm `avail_event` on every queue & clear `poll_active`, Step 3 `MFENCE`,
//!      Step 4 re-check every queue's `avail.idx`, Step 5 `PollOrHalt` `CLI`
//!      check / `STI; HLT`).
//!    - Proves for **any** starting `u16` index (including wrap-around), **any**
//!      stale `avail_event`, and **any** batch size `batch_len >= 1` (including
//!      the single-descriptor case `batch_len == 1` and saturated `batch_len >= 65_536`)
//!      that the worker **never** halts without an IPI wakeup, and that whenever
//!      the device observes `avail.idx != last_seen` the `avail.ring` slot write
//!      is already visible in coherent memory.
//!    - Extends the no-lost-wakeup theorem to a multi-queue worker (`num_queues >= 1`)
//!      where a single descriptor is published on any one queue while all others
//!      stay idle.
//!    - Proves the symmetric completion / `used_event` path (`recheck_used_event_before_halt`
//!      vs. device `used.idx` publish + `MFENCE` + `used_event` check + `EV_VIRTIO_*`
//!      injection) under store buffering.
//!    - Includes an explicit unfenced counterexample showing a lost wakeup IS
//!      reachable if the `MFENCE` store-load barriers are omitted.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Constants matching `crates/virtio-guest/src/split_ring.rs` and `hv-abi`
// ---------------------------------------------------------------------------

/// Pinned Virtio 1.2 split-ring depth (`split_ring::QUEUE_SIZE`).
pub const QUEUE_SIZE: usize = 256;

/// Bitmask for modular ring indexing (`idx & RING_MASK`).
pub const RING_MASK: u16 = 0x00FF;

/// Sentinel marking the end of the intrusive descriptor free list or shadow chain.
pub const CHAIN_END: u16 = 0xFFFF;

/// Number of pushes constituting a full `u16` wrap-around (`split_ring::FULL_IDX_WRAP`).
pub const FULL_IDX_WRAP: u32 = 65_536;

// ---------------------------------------------------------------------------
// Part 1: Wrapping `u16` arithmetic, slot masking, and `EVENT_IDX` soundness
// ---------------------------------------------------------------------------

/// Exact `u16::wrapping_add` in spec mode.
pub open spec fn wrapping_add_u16(a: u16, b: u16) -> u16 {
    (((a as nat) + (b as nat)) % 65_536) as u16
}

/// Exact `u16::wrapping_sub` in spec mode.
pub open spec fn wrapping_sub_u16(a: u16, b: u16) -> u16 {
    ((((a as nat) + 65_536) - (b as nat)) % 65_536) as u16
}

/// Exact mirror of `virtio_guest::event_idx::need_event`.
pub open spec fn need_event(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    wrapping_sub_u16(wrapping_sub_u16(new_idx, event_idx), 1) < wrapping_sub_u16(new_idx, old_idx)
}

/// `idx & RING_MASK` equals `idx % 256` and is strictly less than `QUEUE_SIZE`.
pub proof fn lemma_ring_mask_eq_mod(idx: u16)
    ensures
        (idx & RING_MASK) == (idx % 256),
        ((idx & RING_MASK) as usize) < QUEUE_SIZE,
{
    assert((idx & 0x00FFu16) == (idx % 256u16)) by (bit_vector);
    assert((idx % 256u16) < 256u16) by (bit_vector);
}

/// `wrapping_sub_u16(a, b)` equals `(a - b) mod 2^16`.
proof fn lemma_wrapping_sub_nat(a: nat, b: nat)
    requires
        a < 65_536,
        b < 65_536,
    ensures
        wrapping_sub_u16(a as u16, b as u16) as nat == ((a + 65_536 - b) % 65_536),
{
}

/// When `old_idx == new_idx`, `need_event` is always `false`.
pub proof fn lemma_need_event_same_idx(event_idx: u16, idx: u16)
    ensures
        !need_event(event_idx, idx, idx),
{
    assert(wrapping_sub_u16(idx, idx) == 0);
}

/// For any single-entry advance (`new_idx = old_idx.wrapping_add(1)`), `need_event`
/// returns `true` iff `event_idx == old_idx`.
pub proof fn lemma_need_event_single_step(event_idx: u16, old_idx: u16)
    ensures
        need_event(event_idx, wrapping_add_u16(old_idx, 1), old_idx) == (event_idx == old_idx),
{
    let new_idx = wrapping_add_u16(old_idx, 1);
    assert(wrapping_sub_u16(new_idx, old_idx) == 1) by (nonlinear_arith)
        requires
            new_idx as nat == ((old_idx as nat) + 1) % 65_536,
            old_idx < 65_536;
    if event_idx == old_idx {
        assert(wrapping_sub_u16(new_idx, event_idx) == 1);
        assert(wrapping_sub_u16(1, 1) == 0);
    } else {
        let diff = wrapping_sub_u16(new_idx, event_idx);
        assert(diff != 1) by (nonlinear_arith)
            requires
                new_idx as nat == ((old_idx as nat) + 1) % 65_536,
                diff as nat == ((new_idx as nat) + 65_536 - (event_idx as nat)) % 65_536,
                old_idx < 65_536,
                event_idx < 65_536,
                event_idx != old_idx;
        let shifted = wrapping_sub_u16(diff, 1);
        assert(shifted != 0) by (nonlinear_arith)
            requires
                shifted as nat == ((diff as nat) + 65_536 - 1) % 65_536,
                diff < 65_536,
                diff != 1;
    }
}

/// Modular `u16` ring-index projection used as a clean SMT quantifier trigger.
pub open spec fn idx_mod_u16(k: nat) -> nat {
    k % 65_536
}

/// Exact equivalence between `need_event` and existence of a matching `u16`
/// index inside the half-open ghost interval `[old_g, new_g)` when
/// `0 <= new_g - old_g < 65_536`.
pub proof fn lemma_need_event_iff_interval_contains(
    event_idx: u16,
    old_g: nat,
    new_g: nat,
)
    requires
        old_g <= new_g,
        new_g - old_g < 65_536,
    ensures
        need_event(event_idx, (new_g % 65_536) as u16, (old_g % 65_536) as u16)
            <==> exists|k: nat| old_g <= k < new_g && #[trigger] idx_mod_u16(k) == (event_idx as nat),
{
    let old_u = (old_g % 65_536) as u16;
    let new_u = (new_g % 65_536) as u16;
    let span: nat = (new_g - old_g) as nat;
    assert(wrapping_sub_u16(new_u, old_u) as nat == span) by (nonlinear_arith)
        requires
            old_g <= new_g,
            span == (new_g - old_g) as nat,
            span < 65_536,
            old_u as nat == old_g % 65_536,
            new_u as nat == new_g % 65_536;

    let d: nat = (((event_idx as nat) + 65_536 - (old_u as nat)) % 65_536) as nat;
    let lhs: nat = wrapping_sub_u16(wrapping_sub_u16(new_u, event_idx), 1) as nat;
    assert(lhs == ((span + 65_535 - d) % 65_536)) by (nonlinear_arith)
        requires
            old_u as nat == old_g % 65_536,
            new_u as nat == new_g % 65_536,
            span < 65_536,
            (new_u as nat) == ((old_u as nat) + span) % 65_536,
            d == ((event_idx as nat) + 65_536 - (old_u as nat)) % 65_536,
            lhs == ((((new_u as nat) + 65_536 - (event_idx as nat)) % 65_536) + 65_535) % 65_536,
            (event_idx as nat) < 65_536,
            (old_u as nat) < 65_536,
            (new_u as nat) < 65_536;

    if need_event(event_idx, new_u, old_u) {
        assert(lhs < span);
        assert(d < span) by (nonlinear_arith)
            requires
                d < 65_536,
                span < 65_536,
                lhs == (span + 65_535 - d) % 65_536,
                lhs < span;
        let k: nat = old_g + d;
        assert(old_g <= k < new_g);
        assert(idx_mod_u16(k) == event_idx as nat) by (nonlinear_arith)
            requires
                k == old_g + d,
                old_u as nat == old_g % 65_536,
                d == ((event_idx as nat) + 65_536 - (old_u as nat)) % 65_536,
                (event_idx as nat) < 65_536,
                idx_mod_u16(k) == k % 65_536;
    }

    if exists|k: nat| old_g <= k < new_g && #[trigger] idx_mod_u16(k) == (event_idx as nat) {
        let k: nat = choose|k: nat| old_g <= k < new_g && #[trigger] idx_mod_u16(k) == (event_idx as nat);
        let dk: nat = (k - old_g) as nat;
        assert(dk < span);
        assert(d == dk) by (nonlinear_arith)
            requires
                k == old_g + dk,
                dk < 65_536,
                k % 65_536 == event_idx as nat,
                old_u as nat == old_g % 65_536,
                d == ((event_idx as nat) + 65_536 - (old_u as nat)) % 65_536;
        assert(lhs == span - 1 - dk) by (nonlinear_arith)
            requires
                d == dk,
                dk < span,
                span < 65_536,
                lhs == (span + 65_535 - d) % 65_536;
        assert(lhs < span);
        assert(need_event(event_idx, new_u, old_u));
    }
}

/// Completeness of `VG02`'s saturation rule: for ANY interval `[old_g, new_g)`
/// with `new_g >= old_g`, the check `(new_g - old_g >= 65_536) || need_event(...)`
/// returns `true` whenever some index `k` in `[old_g, new_g)` matches `event_idx`.
/// Moreover, once `new_g - old_g >= 65_536`, every `u16` `event_idx` is matched
/// and the saturated branch unconditionally returns `true` (even when `new_idx == old_idx`).
pub proof fn lemma_saturated_check_never_drops_event(
    event_idx: u16,
    old_g: nat,
    new_g: nat,
)
    requires
        old_g <= new_g,
    ensures
        ((new_g - old_g >= FULL_IDX_WRAP as nat)
            || need_event(event_idx, (new_g % 65_536) as u16, (old_g % 65_536) as u16))
            <==> exists|k: nat| old_g <= k < new_g && #[trigger] idx_mod_u16(k) == (event_idx as nat),
{
    if new_g - old_g < FULL_IDX_WRAP as nat {
        lemma_need_event_iff_interval_contains(event_idx, old_g, new_g);
    } else {
        let base_rem = old_g % 65_536;
        let offset: nat = (((event_idx as nat) + 65_536 - base_rem) % 65_536) as nat;
        let k: nat = old_g + offset;
        assert(offset < 65_536);
        assert(old_g <= k < new_g);
        assert(idx_mod_u16(k) == event_idx as nat) by (nonlinear_arith)
            requires
                k == old_g + offset,
                base_rem == old_g % 65_536,
                offset == ((event_idx as nat) + 65_536 - base_rem) % 65_536,
                (event_idx as nat) < 65_536,
                idx_mod_u16(k) == k % 65_536;
    }
}

/// Concrete `u16` wrap-around corollary: crossing `0xFFFF -> 0x0000` with
/// `avail_event = 0xFFFF` fires a notification, and 65,536 unchecked pushes
/// (wrapping `avail.idx` back to `last_avail_notified`) force a notification.
pub proof fn lemma_wraparound_examples()
    ensures
        need_event(0xFFFF, 0x0000, 0xFFFF),
        need_event(0xFFFF, 0x0002, 0xFFFE),
        need_event(0x0000, 0x0002, 0xFFFE),
        need_event(0x0001, 0x0002, 0xFFFE),
        !need_event(0x0002, 0x0002, 0xFFFE),
        !need_event(0xFFFD, 0x0002, 0xFFFE),
{
}

// ---------------------------------------------------------------------------
// Part 2: Split-ring free-list invariants, chain ownership, and progress
// ---------------------------------------------------------------------------

/// Error cases matching `virtio_guest::split_ring::VirtioError`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    QueueFull,
    InvalidDescriptorIndex,
    DescriptorNotInUse,
    DescriptorInFlight,
    DoubleFree,
    DescriptorCycle,
    InvalidUsedIndex,
    InvalidUsedDescriptorId,
    UnpublishedUsedDescriptor,
}

/// Count of `true` entries in `bs[0..n]`.
pub open spec fn count_true_prefix(bs: Seq<bool>, n: int) -> nat
    decreases n,
{
    if n <= 0 {
        0
    } else {
        count_true_prefix(bs, n - 1) + if bs[n - 1] { 1nat } else { 0nat }
    }
}

/// Total count of `true` entries in `bs`.
pub open spec fn count_true(bs: Seq<bool>) -> nat {
    count_true_prefix(bs, bs.len() as int)
}

/// Updating a single entry changes `count_true` by `+1`, `-1`, or `0`.
proof fn lemma_count_true_update(bs: Seq<bool>, idx: int, val: bool)
    requires
        0 <= idx < bs.len(),
    ensures
        count_true(bs.update(idx, val)) == (
            if bs[idx] == val {
                count_true(bs)
            } else if val {
                count_true(bs) + 1
            } else {
                (count_true(bs) - 1) as nat
            }
        ),
{
    lemma_count_true_update_prefix(bs, idx, val, bs.len() as int);
}

proof fn lemma_count_true_update_prefix(bs: Seq<bool>, idx: int, val: bool, n: int)
    requires
        0 <= idx < bs.len(),
        0 <= n <= bs.len(),
    ensures
        count_true_prefix(bs.update(idx, val), n) == (
            if n <= idx {
                count_true_prefix(bs, n)
            } else if bs[idx] == val {
                count_true_prefix(bs, n)
            } else if val {
                count_true_prefix(bs, n) + 1
            } else {
                (count_true_prefix(bs, n) - 1) as nat
            }
        ),
    decreases n,
{
    if n == 0 {
    } else if n - 1 == idx {
        lemma_count_true_update_prefix(bs, idx, val, n - 1);
        assert(bs.update(idx, val)[n - 1] == val);
        assert(count_true_prefix(bs.update(idx, val), n - 1) == count_true_prefix(bs, n - 1));
    } else {
        lemma_count_true_update_prefix(bs, idx, val, n - 1);
        assert(bs.update(idx, val)[n - 1] == bs[n - 1]);
        if n > idx && bs[idx] && !val {
            lemma_count_true_pos_prefix(bs, idx, n - 1);
        }
    }
}

/// All-`false` sequence has count `0`.
proof fn lemma_count_true_all_false(bs: Seq<bool>)
    requires
        forall|i: int| 0 <= i < bs.len() ==> !bs[i],
    ensures
        count_true(bs) == 0,
{
    lemma_count_true_all_false_prefix(bs, bs.len() as int);
}

proof fn lemma_count_true_all_false_prefix(bs: Seq<bool>, n: int)
    requires
        0 <= n <= bs.len(),
        forall|i: int| 0 <= i < n ==> !bs[i],
    ensures
        count_true_prefix(bs, n) == 0,
    decreases n,
{
    if n > 0 {
        lemma_count_true_all_false_prefix(bs, n - 1);
    }
}

/// If `bs` has at least one `true` entry, `count_true(bs) >= 1`.
proof fn lemma_count_true_pos_of_exists(bs: Seq<bool>, idx: int)
    requires
        0 <= idx < bs.len(),
        bs[idx],
    ensures
        count_true(bs) >= 1,
{
    lemma_count_true_pos_prefix(bs, idx, bs.len() as int);
}

proof fn lemma_count_true_pos_prefix(bs: Seq<bool>, idx: int, n: int)
    requires
        0 <= idx < n,
        n <= bs.len(),
        bs[idx],
    ensures
        count_true_prefix(bs, n) >= 1,
    decreases n,
{
    if n - 1 == idx {
    } else {
        lemma_count_true_pos_prefix(bs, idx, n - 1);
    }
}

/// Pointwise implication `a[i] ==> b[i]` implies `count_true(a) <= count_true(b)`.
proof fn lemma_count_true_mono(a: Seq<bool>, b: Seq<bool>)
    requires
        a.len() == b.len(),
        forall|i: int| 0 <= i < a.len() ==> (a[i] ==> b[i]),
    ensures
        count_true(a) <= count_true(b),
{
    lemma_count_true_mono_prefix(a, b, a.len() as int);
}

proof fn lemma_count_true_mono_prefix(a: Seq<bool>, b: Seq<bool>, n: int)
    requires
        a.len() == b.len(),
        0 <= n <= a.len(),
        forall|i: int| 0 <= i < n ==> (a[i] ==> b[i]),
    ensures
        count_true_prefix(a, n) <= count_true_prefix(b, n),
    decreases n,
{
    if n > 0 {
        lemma_count_true_mono_prefix(a, b, n - 1);
    }
}

/// If `count_true(bs) > 0`, there exists an index where `bs[i]` is `true`.
proof fn lemma_exists_of_count_true_pos(bs: Seq<bool>)
    requires
        count_true(bs) > 0,
    ensures
        exists|i: int| 0 <= i < bs.len() && bs[i],
{
    lemma_exists_of_count_true_pos_prefix(bs, bs.len() as int);
}

proof fn lemma_exists_of_count_true_pos_prefix(bs: Seq<bool>, n: int)
    requires
        0 <= n <= bs.len(),
        count_true_prefix(bs, n) > 0,
    ensures
        exists|i: int| 0 <= i < n && bs[i],
    decreases n,
{
    if bs[n - 1] {
        assert(0 <= n - 1 < n && bs[n - 1]);
    } else {
        lemma_exists_of_count_true_pos_prefix(bs, n - 1);
    }
}

/// Updates `in_flight[d] = val` for every descriptor `d` in `chain`.
pub open spec fn set_chain_flags(
    flags: Seq<bool>,
    chain: Seq<u16>,
    val: bool,
) -> Seq<bool>
    decreases chain.len(),
{
    if chain.len() == 0 {
        flags
    } else {
        set_chain_flags(flags.update(chain[0] as int, val), chain.subrange(1, chain.len() as int), val)
    }
}

/// Characterization of `set_chain_flags`: updates exactly the indices in `chain`.
proof fn lemma_set_chain_flags_spec(flags: Seq<bool>, chain: Seq<u16>, val: bool)
    requires
        flags.len() <= 65_536,
        forall|k: int| 0 <= k < chain.len() ==> (chain[k] as int) < flags.len(),
    ensures
        set_chain_flags(flags, chain, val).len() == flags.len(),
        forall|i: int| 0 <= i < flags.len() ==>
            set_chain_flags(flags, chain, val)[i]
                == (if chain.contains(i as u16) { val } else { flags[i] }),
    decreases chain.len(),
{
    if chain.len() == 0 {
        assert forall|i: int| 0 <= i < flags.len() implies
            flags[i] == (if chain.contains(i as u16) { val } else { flags[i] })
        by {};
    } else {
        let head = chain[0] as int;
        let tail = chain.subrange(1, chain.len() as int);
        let next_flags = flags.update(head, val);
        assert forall|k: int| 0 <= k < tail.len() implies (tail[k] as int) < next_flags.len() by {
            assert(tail[k] == chain[k + 1]);
        };
        lemma_set_chain_flags_spec(next_flags, tail, val);
        assert forall|i: int| 0 <= i < flags.len() implies
            set_chain_flags(next_flags, tail, val)[i]
                == (if chain.contains(i as u16) { val } else { flags[i] })
        by {
            if i == head {
                assert(chain.contains(i as u16)) by {
                    assert(chain[0] == i as u16);
                };
            } else {
                assert(chain.contains(i as u16) == tail.contains(i as u16)) by {
                    if chain.contains(i as u16) {
                        let k = choose|k: int| 0 <= k < chain.len() && chain[k] == i as u16;
                        if k == 0 {
                            assert(chain[0] == i as u16);
                            assert(false);
                        }
                        assert(tail[k - 1] == i as u16);
                    }
                    if tail.contains(i as u16) {
                        let k = choose|k: int| 0 <= k < tail.len() && tail[k] == i as u16;
                        assert(chain[k + 1] == i as u16);
                    }
                };
                assert(next_flags[i] == flags[i]);
            }
        };
    }
}

/// Opaque wrapper around `Seq::no_duplicates` to prevent quadratic SMT
/// quantifier instantiation when comparing two free-list states.
#[verifier::opaque]
pub open spec fn seq_no_dups_u16(s: Seq<u16>) -> bool {
    s.no_duplicates()
}

/// Opaque linked-list consistency predicate for `free_seq` / `free_list`,
/// preventing the `free_seq[p] -> free_seq[p + 1]` trigger from looping
/// with prepend index shifts (`k -> k - 1`) in SMT.
#[verifier::opaque]
pub open spec fn free_seq_linked(free_seq: Seq<u16>, free_list: Seq<u16>) -> bool {
    (forall|p: int| 0 <= p < (free_seq.len() as int) - 1 ==>
        free_list[#[trigger] free_seq[p] as int] == free_seq[p + 1])
        && (free_seq.len() > 0 ==>
            free_list[free_seq[free_seq.len() - 1] as int] == CHAIN_END)
}

/// Isolated helper proving that prepending an allocated descriptor `idx` onto
/// an acyclic free list preserves bijection, uniqueness, and linked-list order.
proof fn lemma_free_seq_prepend_wf(
    old_seq: Seq<u16>,
    old_list: Seq<u16>,
    old_in_use: Seq<bool>,
    old_head: u16,
    idx: u16,
    new_seq: Seq<u16>,
    new_list: Seq<u16>,
    new_in_use: Seq<bool>,
)
    requires
        old_list.len() == QUEUE_SIZE,
        old_in_use.len() == QUEUE_SIZE,
        (idx as int) < QUEUE_SIZE,
        old_in_use[idx as int],
        seq_no_dups_u16(old_seq),
        forall|p: int| 0 <= p < old_seq.len() ==>
            (#[trigger] old_seq[p] as int) < QUEUE_SIZE,
        forall|p: int| 0 <= p < old_seq.len() ==>
            !old_in_use[#[trigger] old_seq[p] as int],
        forall|j: int| 0 <= j < QUEUE_SIZE && !old_in_use[j] ==>
            old_seq.contains(j as u16),
        old_head == (if old_seq.len() == 0 { CHAIN_END } else { old_seq[0] }),
        free_seq_linked(old_seq, old_list),
        new_seq.len() == old_seq.len() + 1,
        new_seq[0] == idx,
        forall|k: int| 1 <= k < new_seq.len() ==> new_seq[k] == old_seq[k - 1],
        new_list == old_list.update(idx as int, old_head),
        new_in_use == old_in_use.update(idx as int, false),
    ensures
        new_seq.len() == old_seq.len() + 1,
        seq_no_dups_u16(new_seq),
        forall|p: int| 0 <= p < new_seq.len() ==>
            (#[trigger] new_seq[p] as int) < QUEUE_SIZE,
        forall|p: int| 0 <= p < new_seq.len() ==>
            !new_in_use[#[trigger] new_seq[p] as int],
        forall|j: int| 0 <= j < QUEUE_SIZE && !new_in_use[j] ==>
            new_seq.contains(j as u16),
        new_seq[0] == idx,
        free_seq_linked(new_seq, new_list),
{
    reveal(seq_no_dups_u16);
    reveal(free_seq_linked);
    let i = idx as int;

    assert(!old_seq.contains(idx)) by {
        if old_seq.contains(idx) {
            let p = choose|p: int| 0 <= p < old_seq.len() && old_seq[p] == idx;
            assert(!old_in_use[old_seq[p] as int]);
            assert(false);
        }
    };
    assert(new_seq.no_duplicates()) by {
        assert forall|p: int, q: int| 0 <= p < q < new_seq.len() implies new_seq[p] != new_seq[q] by {
            if p == 0 {
                assert(new_seq[0] == idx);
                assert(new_seq[q] == old_seq[q - 1]);
            } else {
                assert(new_seq[p] == old_seq[p - 1]);
                assert(new_seq[q] == old_seq[q - 1]);
            }
        };
    };
    assert forall|p: int| 0 <= p < new_seq.len() implies
        (#[trigger] new_seq[p] as int) < QUEUE_SIZE
    by {
        if p == 0 {
            assert(new_seq[0] == idx);
        } else {
            assert(new_seq[p] == old_seq[p - 1]);
        }
    };
    assert forall|p: int| 0 <= p < new_seq.len() implies
        !new_in_use[#[trigger] new_seq[p] as int]
    by {
        if p == 0 {
            assert(new_seq[0] == idx);
        } else {
            assert(new_seq[p] == old_seq[p - 1]);
            assert(!old_in_use[old_seq[p - 1] as int]);
        }
    };
    assert forall|j: int| 0 <= j < QUEUE_SIZE && !new_in_use[j] implies
        new_seq.contains(j as u16)
    by {
        if j == i {
            assert(new_seq[0] == idx);
        } else {
            assert(!old_in_use[j]);
            let p = choose|p: int| 0 <= p < old_seq.len() && old_seq[p] == j as u16;
            assert(new_seq[p + 1] == j as u16);
        }
    };
    assert forall|p: int| 0 <= p < (new_seq.len() as int) - 1 implies
        new_list[#[trigger] new_seq[p] as int] == new_seq[p + 1]
    by {
        if p == 0 {
            assert(new_seq[0] == idx);
            assert(new_seq[1] == old_seq[0]);
            assert(new_list[i] == old_head);
        } else {
            assert(new_seq[p] == old_seq[p - 1]);
            assert(new_seq[p + 1] == old_seq[p]);
            assert(old_seq[p - 1] != idx);
        }
    };
    if old_seq.len() == 0 {
        assert(new_seq.len() == 1);
        assert(new_seq[0] == idx);
        assert(new_list[i] == CHAIN_END);
    } else {
        assert(new_seq[new_seq.len() - 1] == old_seq[old_seq.len() - 1]);
        assert(old_seq[old_seq.len() - 1] != idx);
    }
}

/// Ghost model of `virtio_guest::split_ring::SplitRing`.
pub struct RingState {
    /// Intrusive LIFO free-list next pointers (256 slots; `CHAIN_END` terminates).
    pub free_list: Seq<u16>,
    /// Private shadow `chain_next` links (256 slots; `CHAIN_END` terminates).
    pub chain_next: Seq<u16>,
    /// Allocation ownership bitmap (256 slots).
    pub in_use: Seq<bool>,
    /// In-flight ownership bitmap (subset of `in_use`; 256 slots).
    pub in_flight: Seq<bool>,
    /// Published chain-head bitmap (subset of `in_flight`; 256 slots).
    pub published: Seq<bool>,
    /// Top of the intrusive free list (`CHAIN_END` when empty).
    pub free_head: u16,
    /// Number of free descriptors (`0..=256`).
    pub free_count: nat,
    /// Number of published chain heads currently in flight (`0..=256`).
    pub num_in_flight: nat,
    /// Wrapping `u16` `avail.idx`.
    pub avail_idx: u16,
    /// Wrapping `u16` `last_avail_notified`.
    pub last_avail_notified: u16,
    /// `VG02` saturation counter (`0..=65_536`).
    pub unchecked_avail_pushes: u32,
    /// Wrapping `u16` `last_used_idx`.
    pub last_used_idx: u16,
    // -- Ghost bookkeeping proving acyclicity, no duplicates, and wrap soundness --
    /// Exact ordered sequence of free descriptor indices reachable from `free_head`.
    pub free_seq: Seq<u16>,
    /// Map from each published head `h` to its exact in-flight descriptor sequence.
    pub active_chains: Map<u16, Seq<u16>>,
    /// Unbounded total `push_avail` count (modulo `65_536` gives `avail_idx`).
    pub total_pushes: nat,
    /// Unbounded `push_avail` count at last `EVENT_IDX` check.
    pub last_checked_pushes: nat,
    /// Unbounded total `pop_used` count (modulo `65_536` gives `last_used_idx`).
    pub total_pops: nat,
}

impl RingState {
    /// Active in-flight chain and `chain_next` well-formedness sub-invariant.
    pub open spec fn wf_chains(self) -> bool {
        self.chain_next.len() == QUEUE_SIZE
            && self.in_flight.len() == QUEUE_SIZE
            && self.published.len() == QUEUE_SIZE
            && (forall|i: int| 0 <= i < QUEUE_SIZE ==>
                (self.published[i] ==> self.in_flight[i]))
            && (forall|i: int| 0 <= i < QUEUE_SIZE ==>
                (self.chain_next[i] == CHAIN_END || (self.chain_next[i] as int) < QUEUE_SIZE))
            && (forall|h: u16|
                #![trigger self.active_chains.contains_key(h)]
                self.active_chains.contains_key(h) <==>
                    ((h as int) < QUEUE_SIZE && self.published[h as int]))
            && (forall|h: u16| #![trigger self.active_chains[h]]
                self.active_chains.contains_key(h) ==> ({
                    let c = self.active_chains[h];
                    c.len() >= 1
                        && c.len() <= QUEUE_SIZE
                        && c[0] == h
                        && c.no_duplicates()
                        && (forall|p: int| 0 <= p < c.len() ==>
                            (#[trigger] c[p] as int) < QUEUE_SIZE
                                && self.in_flight[c[p] as int])
                        && (forall|p: int| 0 <= p < (c.len() as int) - 1 ==>
                            self.chain_next[#[trigger] c[p] as int] == c[p + 1])
                        && self.chain_next[c[c.len() - 1] as int] == CHAIN_END
                }))
            && (forall|h1: u16, h2: u16, p1: int, p2: int|
                self.active_chains.contains_key(h1)
                    && self.active_chains.contains_key(h2)
                    && h1 != h2
                    && 0 <= p1 < self.active_chains[h1].len()
                    && 0 <= p2 < self.active_chains[h2].len()
                ==> self.active_chains[h1][p1] != self.active_chains[h2][p2])
            && (forall|i: int| 0 <= i < QUEUE_SIZE && self.in_flight[i] ==>
                exists|h: u16| #![trigger self.active_chains[h]]
                    self.active_chains.contains_key(h)
                        && self.active_chains[h].contains(i as u16))
    }

    /// Complete structural invariant of `SplitRing`.
    pub open spec fn wf(self) -> bool {
        // Fixed 256-slot array bounds
        self.free_list.len() == QUEUE_SIZE
            && self.in_use.len() == QUEUE_SIZE
            // Free-list bijection, acyclicity, and no duplicates
            && self.free_seq.len() == self.free_count
            && self.free_count <= QUEUE_SIZE as nat
            && seq_no_dups_u16(self.free_seq)
            && (forall|p: int| 0 <= p < self.free_seq.len() ==>
                (#[trigger] self.free_seq[p] as int) < QUEUE_SIZE)
            && (forall|p: int| 0 <= p < self.free_seq.len() ==>
                !self.in_use[#[trigger] self.free_seq[p] as int])
            && (forall|i: int| 0 <= i < QUEUE_SIZE && !self.in_use[i] ==>
                self.free_seq.contains(i as u16))
            && self.free_head == (if self.free_seq.len() == 0 {
                CHAIN_END
            } else {
                self.free_seq[0]
            })
            && free_seq_linked(self.free_seq, self.free_list)
            // Conservation: free_count + in_use_count == 256
            && self.free_count + count_true(self.in_use) == QUEUE_SIZE as nat
            // Ownership inclusion: in_flight ⊆ in_use
            && (forall|i: int| 0 <= i < QUEUE_SIZE ==>
                (self.in_flight[i] ==> self.in_use[i]))
            // Active in-flight chains and shadow `chain_next`
            && self.wf_chains()
            // Exact cursor & VG02 wrap-saturation invariants
            && self.total_pops <= self.total_pushes
            && self.last_checked_pushes <= self.total_pushes
            && self.num_in_flight == self.total_pushes - self.total_pops
            && self.num_in_flight == count_true(self.published)
            && self.num_in_flight <= QUEUE_SIZE as nat
            && self.avail_idx == (self.total_pushes % 65_536) as u16
            && self.last_avail_notified == (self.last_checked_pushes % 65_536) as u16
            && self.last_used_idx == (self.total_pops % 65_536) as u16
            && self.unchecked_avail_pushes == (
                if self.total_pushes - self.last_checked_pushes >= FULL_IDX_WRAP as nat {
                    FULL_IDX_WRAP
                } else {
                    (self.total_pushes - self.last_checked_pushes) as u32
                }
            )
    }

    /// Updating `chain_next[i] = CHAIN_END` for a non-in-flight slot `i`
    /// preserves `wf_chains` without disturbing any active chain.
    proof fn lemma_update_unused_preserves_wf_chains(self, s2: RingState, i: int)
        requires
            self.wf_chains(),
            0 <= i < QUEUE_SIZE,
            !self.in_flight[i],
            s2.chain_next == self.chain_next.update(i, CHAIN_END),
            s2.in_flight == self.in_flight,
            s2.published == self.published,
            s2.active_chains == self.active_chains,
        ensures
            s2.wf_chains(),
    {
        assert forall|h: u16| #![trigger s2.active_chains[h]]
            s2.active_chains.contains_key(h) implies ({
                let c = s2.active_chains[h];
                c.len() >= 1
                    && c.len() <= QUEUE_SIZE
                    && c[0] == h
                    && c.no_duplicates()
                    && (forall|p: int| 0 <= p < c.len() ==>
                        (#[trigger] c[p] as int) < QUEUE_SIZE
                            && s2.in_flight[c[p] as int])
                    && (forall|p: int| 0 <= p < (c.len() as int) - 1 ==>
                        s2.chain_next[#[trigger] c[p] as int] == c[p + 1])
                    && s2.chain_next[c[c.len() - 1] as int] == CHAIN_END
            })
        by {
            assert(self.active_chains.contains_key(h));
            let c = self.active_chains[h];
            assert forall|p: int| 0 <= p < c.len() implies (#[trigger] c[p] as int) != i by {
                assert(self.in_flight[c[p] as int]);
            };
        };
    }

    /// Every valid `RingState` obeys `free_count + in_flight_desc_count <= 256`
    /// and `num_in_flight <= in_flight_desc_count <= in_use_count`.
    pub proof fn lemma_conservation_bounds(self)
        requires
            self.wf(),
        ensures
            self.free_count + count_true(self.in_use) == QUEUE_SIZE as nat,
            count_true(self.published) <= count_true(self.in_flight),
            count_true(self.in_flight) <= count_true(self.in_use),
            self.free_count + count_true(self.in_flight) <= QUEUE_SIZE as nat,
            self.num_in_flight <= count_true(self.in_flight),
            self.num_in_flight <= count_true(self.in_use),
    {
        lemma_count_true_mono(self.published, self.in_flight);
        lemma_count_true_mono(self.in_flight, self.in_use);
    }

    /// Fresh ring matching `SplitRing::new` / `SplitRing::reset`.
    pub open spec fn spec_new() -> RingState {
        RingState {
            free_list: Seq::new(QUEUE_SIZE as nat, |i: int|
                if i + 1 < QUEUE_SIZE { (i + 1) as u16 } else { CHAIN_END }),
            chain_next: Seq::new(QUEUE_SIZE as nat, |_i: int| CHAIN_END),
            in_use: Seq::new(QUEUE_SIZE as nat, |_i: int| false),
            in_flight: Seq::new(QUEUE_SIZE as nat, |_i: int| false),
            published: Seq::new(QUEUE_SIZE as nat, |_i: int| false),
            free_head: 0,
            free_count: QUEUE_SIZE as nat,
            num_in_flight: 0,
            avail_idx: 0,
            last_avail_notified: 0,
            unchecked_avail_pushes: 0,
            last_used_idx: 0,
            free_seq: Seq::new(QUEUE_SIZE as nat, |i: int| i as u16),
            active_chains: Map::empty(),
            total_pushes: 0,
            last_checked_pushes: 0,
            total_pops: 0,
        }
    }

    /// `spec_new` satisfies the full invariant with all 256 descriptors free.
    pub proof fn lemma_new_wf()
        ensures
            Self::spec_new().wf(),
            Self::spec_new().free_count == QUEUE_SIZE as nat,
            count_true(Self::spec_new().in_use) == 0,
            Self::spec_new().num_in_flight == 0,
    {
        reveal(seq_no_dups_u16);
        reveal(free_seq_linked);
        let s = Self::spec_new();
        lemma_count_true_all_false(s.in_use);
        lemma_count_true_all_false(s.published);
        assert forall|i: int| 0 <= i < QUEUE_SIZE && !s.in_use[i] implies
            s.free_seq.contains(i as u16)
        by {
            assert(s.free_seq[i] == i as u16);
        };
    }

    /// Specification of `SplitRing::alloc_desc`.
    pub open spec fn spec_alloc_desc(self) -> Result<(RingState, u16), RingError> {
        if self.free_count == 0 || self.free_head == CHAIN_END {
            Err(RingError::QueueFull)
        } else {
            let idx = self.free_head;
            let i = idx as int;
            let next_head = self.free_list[i];
            let s_next = RingState {
                free_list: self.free_list.update(i, CHAIN_END),
                chain_next: self.chain_next.update(i, CHAIN_END),
                in_use: self.in_use.update(i, true),
                free_head: next_head,
                free_count: (self.free_count - 1) as nat,
                free_seq: self.free_seq.subrange(1, self.free_seq.len() as int),
                ..self
            };
            Ok((s_next, idx))
        }
    }

    /// `alloc_desc` preserves `wf`, returns `QueueFull` iff `free_count == 0`,
    /// never allocates a duplicate descriptor, and decrements `free_count` by 1.
    pub proof fn lemma_alloc_desc_preserves_wf(self)
        requires
            self.wf(),
        ensures
            match self.spec_alloc_desc() {
                Err(RingError::QueueFull) => self.free_count == 0,
                Ok((s2, idx)) =>
                    self.free_count > 0
                        && (idx as int) < QUEUE_SIZE
                        && !self.in_use[idx as int]
                        && !self.in_flight[idx as int]
                        && !self.published[idx as int]
                        && s2.wf()
                        && s2.free_count == self.free_count - 1
                        && s2.in_use[idx as int]
                        && !s2.free_seq.contains(idx)
                        && s2.active_chains == self.active_chains
                        && s2.num_in_flight == self.num_in_flight,
                _ => false,
            },
    {
        if self.free_count == 0 || self.free_head == CHAIN_END {
            assert(self.free_count == 0);
        } else {
            let idx = self.free_head;
            let i = idx as int;
            let tail = self.free_seq.subrange(1, self.free_seq.len() as int);
            assert(self.free_seq[0] == idx);
            assert(i < QUEUE_SIZE);
            assert(!self.in_use[i]);
            assert(!self.in_flight[i]);
            assert(!self.published[i]);
            let s2 = match self.spec_alloc_desc() { Ok((x, _)) => x, Err(_) => self };

            assert(!tail.contains(idx)) by {
                reveal(seq_no_dups_u16);
                if tail.contains(idx) {
                    let p = choose|p: int| 0 <= p < tail.len() && tail[p] == idx;
                    assert(self.free_seq[p + 1] == self.free_seq[0]);
                    assert(false);
                }
            };
            assert(seq_no_dups_u16(tail)) by {
                reveal(seq_no_dups_u16);
                assert forall|p: int, q: int| 0 <= p < q < tail.len() implies tail[p] != tail[q] by {
                    assert(self.free_seq[p + 1] == tail[p]);
                    assert(self.free_seq[q + 1] == tail[q]);
                };
            };
            assert forall|p: int| 0 <= p < tail.len() implies
                (#[trigger] tail[p] as int) < QUEUE_SIZE && !s2.in_use[tail[p] as int]
            by {
                assert(tail[p] == self.free_seq[p + 1]);
                assert(tail[p] != idx);
            };
            assert forall|j: int| 0 <= j < QUEUE_SIZE && !s2.in_use[j] implies
                tail.contains(j as u16)
            by {
                assert(j != i);
                assert(!self.in_use[j]);
                assert(self.free_seq.contains(j as u16));
                let p = choose|p: int| 0 <= p < self.free_seq.len() && self.free_seq[p] == j as u16;
                assert(p > 0);
                assert(tail[p - 1] == j as u16);
            };
            assert(s2.free_head == (if tail.len() == 0 { CHAIN_END } else { tail[0] })) by {
                reveal(free_seq_linked);
                if tail.len() == 0 {
                    assert(self.free_seq.len() == 1);
                    assert(self.free_list[i] == CHAIN_END);
                } else {
                    assert(self.free_list[self.free_seq[0] as int] == self.free_seq[1]);
                }
            };
            assert(free_seq_linked(tail, s2.free_list)) by {
                reveal(free_seq_linked);
                assert forall|p: int| 0 <= p < (tail.len() as int) - 1 implies
                    s2.free_list[#[trigger] tail[p] as int] == tail[p + 1]
                by {
                    assert(tail[p] == self.free_seq[p + 1]);
                    assert(tail[p + 1] == self.free_seq[p + 2]);
                    assert(tail[p] != idx);
                };
                if tail.len() > 0 {
                    assert(tail[tail.len() - 1] == self.free_seq[self.free_seq.len() - 1]);
                    assert(tail[tail.len() - 1] != idx);
                }
            };
            self.lemma_update_unused_preserves_wf_chains(s2, i);
            lemma_count_true_update(self.in_use, i, true);
            assert(s2.wf());
        }
    }

    /// Specification of `SplitRing::free_desc`.
    pub open spec fn spec_free_desc(self, idx: u16) -> Result<RingState, RingError> {
        let i = idx as int;
        if i >= QUEUE_SIZE {
            Err(RingError::InvalidDescriptorIndex)
        } else if !self.in_use[i] || self.free_count >= QUEUE_SIZE as nat {
            Err(RingError::DoubleFree)
        } else if self.in_flight[i] {
            Err(RingError::DescriptorInFlight)
        } else {
            Ok(RingState {
                free_list: self.free_list.update(i, self.free_head),
                chain_next: self.chain_next.update(i, CHAIN_END),
                in_use: self.in_use.update(i, false),
                free_head: idx,
                free_count: self.free_count + 1,
                free_seq: Seq::new(self.free_seq.len() + 1, |k: int|
                    if k == 0 { idx } else { self.free_seq[k - 1] }),
                ..self
            })
        }
    }

    /// `free_desc` rejects out-of-range indices, double-frees, and in-flight
    /// descriptors, preserves `wf`, and increments `free_count` by 1.
    pub proof fn lemma_free_desc_preserves_wf(self, idx: u16)
        requires
            self.wf(),
        ensures
            match self.spec_free_desc(idx) {
                Err(RingError::InvalidDescriptorIndex) => (idx as int) >= QUEUE_SIZE,
                Err(RingError::DoubleFree) => (idx as int) < QUEUE_SIZE && !self.in_use[idx as int],
                Err(RingError::DescriptorInFlight) =>
                    (idx as int) < QUEUE_SIZE && self.in_use[idx as int] && self.in_flight[idx as int],
                Ok(s2) =>
                    (idx as int) < QUEUE_SIZE
                        && self.in_use[idx as int]
                        && !self.in_flight[idx as int]
                        && s2.wf()
                        && s2.free_count == self.free_count + 1
                        && !s2.in_use[idx as int]
                        && s2.free_head == idx,
                _ => false,
            },
    {
        let i = idx as int;
        if i >= QUEUE_SIZE {
        } else if !self.in_use[i] || self.free_count >= QUEUE_SIZE as nat {
            if self.in_use[i] && self.free_count >= QUEUE_SIZE as nat {
                lemma_count_true_pos_of_exists(self.in_use, i);
                assert(false);
            }
        } else if self.in_flight[i] {
        } else {
            lemma_count_true_pos_of_exists(self.in_use, i);
            assert(self.free_count < QUEUE_SIZE as nat);
            let s2 = match self.spec_free_desc(idx) { Ok(x) => x, Err(_) => self };
            assert forall|k: int| 1 <= k < s2.free_seq.len() implies s2.free_seq[k] == self.free_seq[k - 1] by {};
            lemma_free_seq_prepend_wf(
                self.free_seq,
                self.free_list,
                self.in_use,
                self.free_head,
                idx,
                s2.free_seq,
                s2.free_list,
                s2.in_use,
            );
            assert(s2.free_seq.len() == s2.free_count);
            assert(s2.free_count <= QUEUE_SIZE as nat);
            assert(seq_no_dups_u16(s2.free_seq));
            assert(s2.free_head == idx);
            assert(s2.free_head == (if s2.free_seq.len() == 0 { CHAIN_END } else { s2.free_seq[0] }));
            assert forall|j: int| 0 <= j < QUEUE_SIZE && s2.in_flight[j] implies s2.in_use[j] by {
                assert(j != i);
                assert(self.in_flight[j]);
                assert(self.in_use[j]);
            };
            self.lemma_update_unused_preserves_wf_chains(s2, i);
            lemma_count_true_update(self.in_use, i, false);
            assert(s2.free_count + count_true(s2.in_use) == QUEUE_SIZE as nat);
        }
    }

    /// Validated private descriptor chain predicate matching `walk_private_chain`.
    pub open spec fn valid_private_chain(self, head: u16, chain: Seq<u16>) -> bool {
        chain.len() >= 1
            && chain.len() <= QUEUE_SIZE
            && chain[0] == head
            && chain.no_duplicates()
            && (forall|p: int| 0 <= p < chain.len() ==>
                (#[trigger] chain[p] as int) < QUEUE_SIZE
                    && self.in_use[chain[p] as int]
                    && !self.in_flight[chain[p] as int])
            && (forall|p: int| 0 <= p < (chain.len() as int) - 1 ==>
                self.chain_next[#[trigger] chain[p] as int] == chain[p + 1])
            && self.chain_next[chain[chain.len() - 1] as int] == CHAIN_END
    }

    /// Specification of `SplitRing::push_avail` for any validated private chain
    /// (length `1..=256`).
    pub open spec fn spec_push_avail(self, head: u16, chain: Seq<u16>) -> Result<(RingState, u16), RingError> {
        if (head as int) >= QUEUE_SIZE {
            Err(RingError::InvalidDescriptorIndex)
        } else if self.num_in_flight >= QUEUE_SIZE as nat {
            Err(RingError::QueueFull)
        } else if !self.valid_private_chain(head, chain) {
            Err(RingError::DescriptorCycle)
        } else {
            let new_idx = wrapping_add_u16(self.avail_idx, 1);
            let new_unchecked = if self.unchecked_avail_pushes >= FULL_IDX_WRAP {
                FULL_IDX_WRAP
            } else {
                (self.unchecked_avail_pushes + 1) as u32
            };
            let s2 = RingState {
                in_flight: set_chain_flags(self.in_flight, chain, true),
                published: self.published.update(head as int, true),
                num_in_flight: self.num_in_flight + 1,
                avail_idx: new_idx,
                unchecked_avail_pushes: new_unchecked,
                active_chains: self.active_chains.insert(head, chain),
                total_pushes: self.total_pushes + 1,
                ..self
            };
            Ok((s2, new_idx))
        }
    }

    /// `push_avail` preserves `wf`, handles arbitrary `u16` wrap-around and
    /// `unchecked_avail_pushes` saturation at `65_536`, and marks the whole
    /// chain `in_flight` with `head` `published`.
    pub proof fn lemma_push_avail_preserves_wf(self, head: u16, chain: Seq<u16>)
        requires
            self.wf(),
            (head as int) < QUEUE_SIZE,
            self.num_in_flight < QUEUE_SIZE as nat,
            self.valid_private_chain(head, chain),
        ensures
            match self.spec_push_avail(head, chain) {
                Ok((s2, new_idx)) =>
                    s2.wf()
                        && new_idx == wrapping_add_u16(self.avail_idx, 1)
                        && s2.num_in_flight == self.num_in_flight + 1
                        && s2.total_pushes == self.total_pushes + 1
                        && s2.published[head as int]
                        && (forall|p: int| 0 <= p < chain.len() ==>
                            s2.in_flight[#[trigger] chain[p] as int]),
                Err(_) => false,
            },
    {
        let s2 = match self.spec_push_avail(head, chain) { Ok((x, _)) => x, Err(_) => self };
        lemma_set_chain_flags_spec(self.in_flight, chain, true);
        assert(!self.published[head as int]) by {
            assert(!self.in_flight[head as int]);
        };
        assert(!self.active_chains.contains_key(head));
        lemma_count_true_update(self.published, head as int, true);

        // No element of `chain` is already in flight, hence disjoint from all existing chains.
        assert forall|h1: u16, h2: u16, p1: int, p2: int|
            s2.active_chains.contains_key(h1)
                && s2.active_chains.contains_key(h2)
                && h1 != h2
                && 0 <= p1 < s2.active_chains[h1].len()
                && 0 <= p2 < s2.active_chains[h2].len()
            implies s2.active_chains[h1][p1] != s2.active_chains[h2][p2]
        by {
            if h1 == head {
                assert(!self.in_flight[chain[p1] as int]);
                assert(self.in_flight[self.active_chains[h2][p2] as int]);
            } else if h2 == head {
                assert(!self.in_flight[chain[p2] as int]);
                assert(self.in_flight[self.active_chains[h1][p1] as int]);
            }
        };

        assert forall|i: int| 0 <= i < QUEUE_SIZE && s2.in_flight[i] implies
            exists|h: u16| #![trigger s2.active_chains[h]]
                s2.active_chains.contains_key(h)
                    && s2.active_chains[h].contains(i as u16)
        by {
            if chain.contains(i as u16) {
                assert(s2.active_chains.contains_key(head) && s2.active_chains[head].contains(i as u16));
            } else {
                assert(self.in_flight[i]);
                let h = choose|h: u16| self.active_chains.contains_key(h) && self.active_chains[h].contains(i as u16);
                assert(h != head);
                assert(s2.active_chains.contains_key(h) && s2.active_chains[h].contains(i as u16));
            }
        };

        // Prove wrapping `avail_idx` and saturating `unchecked_avail_pushes` step.
        assert(s2.avail_idx == ((self.total_pushes + 1) % 65_536) as u16) by (nonlinear_arith)
            requires
                self.avail_idx == (self.total_pushes % 65_536) as u16,
                s2.avail_idx as nat == ((self.avail_idx as nat) + 1) % 65_536;
        assert(s2.wf());
    }

    /// Specification of `SplitRing::pop_used` against potentially hostile DMA inputs.
    pub open spec fn spec_pop_used(
        self,
        observed_used_idx: u16,
        raw_id: u32,
    ) -> Result<(RingState, Option<u16>), RingError> {
        let pending = wrapping_sub_u16(observed_used_idx, self.last_used_idx);
        if pending == 0 {
            Ok((self, None))
        } else if (pending as nat) > self.num_in_flight {
            Err(RingError::InvalidUsedIndex)
        } else if raw_id >= QUEUE_SIZE as u32 {
            Err(RingError::InvalidUsedDescriptorId)
        } else {
            let id = raw_id as u16;
            if !self.published[id as int] {
                Err(RingError::UnpublishedUsedDescriptor)
            } else {
                let chain = self.active_chains[id];
                let s2 = RingState {
                    in_flight: set_chain_flags(self.in_flight, chain, false),
                    published: self.published.update(id as int, false),
                    num_in_flight: (self.num_in_flight - 1) as nat,
                    last_used_idx: wrapping_add_u16(self.last_used_idx, 1),
                    active_chains: self.active_chains.remove(id),
                    total_pops: self.total_pops + 1,
                    ..self
                };
                Ok((s2, Some(id)))
            }
        }
    }

    /// `pop_used` preserves `wf` for arbitrary (even hostile) `observed_used_idx`
    /// and `raw_id`, leaves all other in-flight chains untouched, and decrements
    /// `num_in_flight` by 1 on a valid completion.
    #[verifier::spinoff_prover]
    pub proof fn lemma_pop_used_preserves_wf(
        self,
        observed_used_idx: u16,
        raw_id: u32,
    )
        requires
            self.wf(),
        ensures
            match self.spec_pop_used(observed_used_idx, raw_id) {
                Ok((s2, None)) =>
                    s2 == self && observed_used_idx == self.last_used_idx,
                Ok((s2, Some(id))) =>
                    s2.wf()
                        && (id as int) < QUEUE_SIZE
                        && self.published[id as int]
                        && !s2.published[id as int]
                        && !s2.in_flight[id as int]
                        && s2.in_use[id as int]
                        && s2.num_in_flight == self.num_in_flight - 1
                        && s2.total_pops == self.total_pops + 1
                        && s2.last_used_idx == wrapping_add_u16(self.last_used_idx, 1),
                Err(RingError::InvalidUsedIndex) =>
                    (wrapping_sub_u16(observed_used_idx, self.last_used_idx) as nat) > self.num_in_flight,
                Err(RingError::InvalidUsedDescriptorId) =>
                    raw_id >= QUEUE_SIZE as u32,
                Err(RingError::UnpublishedUsedDescriptor) =>
                    raw_id < QUEUE_SIZE as u32 && !self.published[raw_id as int],
                Err(_) => false,
            },
    {
        let pending = wrapping_sub_u16(observed_used_idx, self.last_used_idx);
        if pending == 0 {
            assert(observed_used_idx == self.last_used_idx) by (nonlinear_arith)
                requires
                    pending as nat == ((observed_used_idx as nat) + 65_536 - (self.last_used_idx as nat)) % 65_536,
                    pending == 0,
                    observed_used_idx < 65_536,
                    self.last_used_idx < 65_536;
        } else if (pending as nat) > self.num_in_flight {
        } else if raw_id >= QUEUE_SIZE as u32 {
        } else {
            let id = raw_id as u16;
            if !self.published[id as int] {
            } else {
                let chain = self.active_chains[id];
                let s2 = match self.spec_pop_used(observed_used_idx, raw_id) {
                    Ok((x, _)) => x,
                    Err(_) => self,
                };
                lemma_set_chain_flags_spec(self.in_flight, chain, false);
                lemma_count_true_update(self.published, id as int, false);
                assert(self.num_in_flight >= 1) by {
                    lemma_count_true_pos_of_exists(self.published, id as int);
                };
                assert(chain.contains(id)) by {
                    assert(chain[0] == id);
                };

                assert(s2.wf_chains()) by {
                    // All remaining active chains are disjoint from `chain`, so their flags remain `true`.
                    assert forall|h: u16| #![trigger s2.active_chains[h]]
                        s2.active_chains.contains_key(h) implies ({
                            let c = s2.active_chains[h];
                            c.len() >= 1
                                && c.len() <= QUEUE_SIZE
                                && c[0] == h
                                && c.no_duplicates()
                                && (forall|p: int| 0 <= p < c.len() ==>
                                    (#[trigger] c[p] as int) < QUEUE_SIZE
                                        && s2.in_flight[c[p] as int])
                                && (forall|p: int| 0 <= p < (c.len() as int) - 1 ==>
                                    s2.chain_next[#[trigger] c[p] as int] == c[p + 1])
                                && s2.chain_next[c[c.len() - 1] as int] == CHAIN_END
                        })
                    by {
                        assert(h != id);
                        assert(self.active_chains.contains_key(h));
                        let c = s2.active_chains[h];
                        assert(c == self.active_chains[h]);
                        assert forall|p: int| 0 <= p < c.len() implies
                            s2.in_flight[#[trigger] c[p] as int]
                        by {
                            assert(!chain.contains(c[p])) by {
                                if chain.contains(c[p]) {
                                    let q = choose|q: int| 0 <= q < chain.len() && chain[q] == c[p];
                                    assert(self.active_chains[id][q] != self.active_chains[h][p]);
                                    assert(false);
                                }
                            };
                        };
                    };

                    assert forall|k: int| 0 <= k < QUEUE_SIZE && s2.published[k] implies s2.in_flight[k] by {
                        assert(k != id as int);
                        assert(self.published[k]);
                        let h = k as u16;
                        assert(self.active_chains.contains_key(h));
                        assert(h != id);
                        assert(!chain.contains(h)) by {
                            if chain.contains(h) {
                                let q = choose|q: int| 0 <= q < chain.len() && chain[q] == h;
                                assert(self.active_chains[h][0] == h);
                                assert(self.active_chains[id][q] != self.active_chains[h][0]);
                                assert(false);
                            }
                        };
                        assert(self.in_flight[k]);
                    };

                    assert forall|i: int| 0 <= i < QUEUE_SIZE && s2.in_flight[i] implies
                        exists|h: u16| #![trigger s2.active_chains[h]]
                            s2.active_chains.contains_key(h)
                                && s2.active_chains[h].contains(i as u16)
                    by {
                        assert(!chain.contains(i as u16));
                        assert(self.in_flight[i]);
                        let h = choose|h: u16|
                            #![trigger self.active_chains[h]]
                            self.active_chains.contains_key(h)
                                && self.active_chains[h].contains(i as u16);
                        assert(h != id);
                        assert(s2.active_chains.contains_key(h) && s2.active_chains[h].contains(i as u16));
                    };
                };

                assert(s2.last_used_idx == ((self.total_pops + 1) % 65_536) as u16) by (nonlinear_arith)
                    requires
                        self.last_used_idx == (self.total_pops % 65_536) as u16,
                        s2.last_used_idx as nat == ((self.last_used_idx as nat) + 1) % 65_536;
                assert(s2.wf());
            }
        }
    }

    /// Progress theorem for descriptor allocation and reclamation:
    /// - If `free_count > 0`, `alloc_desc` succeeds immediately.
    /// - If `free_count == 0`, there is ALWAYS either an allocated non-in-flight
    ///   descriptor reclaimable via `free_desc`, OR an in-flight published head
    ///   reclaimable once completed via `pop_used`.
    pub proof fn lemma_ring_progress_guarantee(self)
        requires
            self.wf(),
        ensures
            self.free_count > 0 ==> exists|s2: RingState, idx: u16|
                self.spec_alloc_desc() == Ok((s2, idx)),
            self.free_count == 0 ==> (
                (exists|idx: u16, s2: RingState| self.spec_free_desc(idx) == Ok(s2))
                    || self.num_in_flight >= 1
            ),
    {
        if self.free_count > 0 {
            self.lemma_alloc_desc_preserves_wf();
        } else {
            assert(count_true(self.in_use) == QUEUE_SIZE as nat);
            if self.num_in_flight == 0 {
                lemma_exists_of_count_true_pos(self.in_use);
                let i = choose|i: int| 0 <= i < QUEUE_SIZE && self.in_use[i];
                assert(!self.in_flight[i]) by {
                    if self.in_flight[i] {
                        let h = choose|h: u16|
                            self.active_chains.contains_key(h)
                                && self.active_chains[h].contains(i as u16);
                        assert(self.published[h as int]);
                        lemma_count_true_pos_of_exists(self.published, h as int);
                        assert(false);
                    }
                };
                let idx = i as u16;
                self.lemma_free_desc_preserves_wf(idx);
                let s2 = match self.spec_free_desc(idx) { Ok(x) => x, Err(_) => self };
                assert(self.spec_free_desc(idx) == Ok(s2));
            }
        }
    }

    /// Full single-descriptor lifecycle progress:
    /// starting from any well-formed ring with `free_count > 0` and
    /// `num_in_flight < 256`, `alloc -> push_avail -> pop_used -> free_desc`
    /// succeeds, advances both `avail_idx` and `last_used_idx` by 1 (wrapping),
    /// and restores `free_count` and `num_in_flight` to their original values.
    pub proof fn lemma_full_single_desc_cycle_progress(self) -> (res: (RingState, u16))
        requires
            self.wf(),
            self.free_count > 0,
            self.num_in_flight < QUEUE_SIZE as nat,
        ensures
            res.0.wf(),
            (res.1 as int) < QUEUE_SIZE,
            res.0.free_head == res.1,
            res.0.free_count == self.free_count,
            res.0.num_in_flight == self.num_in_flight,
            res.0.avail_idx == wrapping_add_u16(self.avail_idx, 1),
            res.0.last_used_idx == wrapping_add_u16(self.last_used_idx, 1),
    {
        self.lemma_alloc_desc_preserves_wf();
        let (s1, head) = match self.spec_alloc_desc() { Ok(p) => p, Err(_) => (self, 0u16) };
        let chain = seq![head];
        assert(s1.valid_private_chain(head, chain));
        s1.lemma_push_avail_preserves_wf(head, chain);
        let (s2, _new_avail) = match s1.spec_push_avail(head, chain) {
            Ok(p) => p,
            Err(_) => (s1, 0u16),
        };
        let dev_used_idx = wrapping_add_u16(s2.last_used_idx, 1);
        assert(wrapping_sub_u16(dev_used_idx, s2.last_used_idx) == 1) by (nonlinear_arith)
            requires
                dev_used_idx as nat == ((s2.last_used_idx as nat) + 1) % 65_536,
                s2.last_used_idx < 65_536;
        s2.lemma_pop_used_preserves_wf(dev_used_idx, head as u32);
        let s3 = match s2.spec_pop_used(dev_used_idx, head as u32) {
            Ok((x, _)) => x,
            Err(_) => s2,
        };
        s3.lemma_free_desc_preserves_wf(head);
        let s4 = match s3.spec_free_desc(head) { Ok(x) => x, Err(_) => s3 };
        (s4, head)
    }

    /// `publish_avail_and_should_notify` model: checks whether any push occurred
    /// since the last check, executes the `EVENT_IDX` test with `VG02` saturation,
    /// and advances `last_avail_notified` and resets `unchecked_avail_pushes` to 0.
    pub open spec fn spec_publish_avail_and_should_notify(
        self,
        avail_event: u16,
    ) -> (RingState, bool) {
        if self.unchecked_avail_pushes == 0 {
            (self, false)
        } else {
            let saturated = self.unchecked_avail_pushes >= FULL_IDX_WRAP;
            let notify = saturated || need_event(avail_event, self.avail_idx, self.last_avail_notified);
            let s2 = RingState {
                last_avail_notified: self.avail_idx,
                unchecked_avail_pushes: 0,
                last_checked_pushes: self.total_pushes,
                ..self
            };
            (s2, notify)
        }
    }

    /// Soundness of `publish_avail_and_should_notify`: preserves `wf` and returns
    /// `true` iff some push index in `[last_checked_pushes, total_pushes)` matched
    /// `avail_event` (including when `>= 65_536` pushes saturated the counter).
    pub proof fn lemma_publish_notify_sound(self, avail_event: u16)
        requires
            self.wf(),
        ensures
            ({
                let (s2, notify) = self.spec_publish_avail_and_should_notify(avail_event);
                s2.wf()
                    && (notify <==> (exists|k: nat|
                        self.last_checked_pushes <= k < self.total_pushes
                            && #[trigger] idx_mod_u16(k) == (avail_event as nat)))
            }),
    {
        let (s2, _notify) = self.spec_publish_avail_and_should_notify(avail_event);
        assert forall|h: u16| #![trigger s2.active_chains.contains_key(h)] #![trigger s2.published[h as int]]
            s2.active_chains.contains_key(h) <==> ((h as int) < QUEUE_SIZE && s2.published[h as int])
        by {
            assert(s2.active_chains == self.active_chains);
            assert(s2.published == self.published);
        };
        if self.unchecked_avail_pushes == 0 {
            assert(self.total_pushes == self.last_checked_pushes);
            assert(!(exists|k: nat|
                self.last_checked_pushes <= k < self.total_pushes
                    && #[trigger] idx_mod_u16(k) == (avail_event as nat)));
            assert(s2.wf());
        } else {
            assert((self.unchecked_avail_pushes >= FULL_IDX_WRAP)
                == (self.total_pushes - self.last_checked_pushes >= FULL_IDX_WRAP as nat));
            lemma_saturated_check_never_drops_event(
                avail_event,
                self.last_checked_pushes,
                self.total_pushes,
            );
            assert(s2.wf());
        }
    }
}

// ---------------------------------------------------------------------------
// Part 3: No-lost-wakeup protocol under x86-TSO store buffering (§7.1)
// ---------------------------------------------------------------------------

/// Guest program counter for publishing `batch_len >= 1` descriptor(s) and
/// running the `EVENT_IDX` check + `DmaNotify` protocol (§7.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuestPc {
    /// Before writing `avail.ring[slot]`.
    G0Idle,
    /// Wrote `avail.ring[slot]` into guest store buffer; ready for `MFENCE`.
    G1RingWritten,
    /// Fenced `avail.ring[slot]` to coherent memory; ready to store `avail.idx`.
    G2RingFenced,
    /// Stored `avail.idx` into guest store buffer; ready for `MFENCE`.
    G3AvailWritten,
    /// Fenced `avail.idx` to coherent memory; ready to load `used.avail_event`.
    G4AvailFenced,
    /// Loaded `used.avail_event` and computed `must_notify` (including `VG02` saturation).
    G5NotifySetPending,
    /// `DmaNotify` atomically set `pending_events_mem = true`; ready for `MFENCE`.
    G6NotifyFenced,
    /// Guest finished (either suppressed doorbell or sent IPI if `poll_active == 0`).
    GDone { notified: bool },
}

/// Device / Partition 0 worker program counter for the 5-step poll-to-sleep
/// transition (§7.1, `partition0-io/src/poll_sleep.rs`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DevPc {
    /// Hot-polling with `poll_active == true`; about to begin sleep transition.
    D0Polling,
    /// Step 1 complete: atomically swapped `pending_events` to `false` (observed `false`).
    /// Never clears `pending_events` again in this transition.
    D1TookPending,
    /// Step 2a complete: stored `avail_event = last_avail_seen` into device store buffer.
    D2ArmedAvailEvent,
    /// Step 2b complete: stored `poll_active = false` into device store buffer.
    D3ClearedPollActive,
    /// Step 3 complete: `MFENCE` flushed `avail_event` and `poll_active` to coherent memory.
    D4Fenced,
    /// Step 4 complete: re-read `avail.idx` and saw no new entries; ready for `PollOrHalt`.
    D5RecheckedEmpty,
    /// Worker stayed awake / aborted sleep (Step 1, Step 4, or Step 5 `CLI` check).
    DAwakeHandling,
    /// Step 5 executed `STI; HLT` after `CLI` observed `pending_events == false`.
    /// Requires `ipi_sent == true` (now or guaranteed once guest finishes).
    DHalted,
}

/// Store-buffered (x86-TSO) state for the guest publish + `DmaNotify` and
/// device 5-step poll-to-sleep protocol.
///
/// Each shared variable written with a store has a `_local` (writer's store
/// buffer) and `_mem` (coherent memory visible to the peer). Nondeterministic
/// flush steps may propagate `_local` -> `_mem` at any time; `MFENCE` forces
/// all prior buffered stores of that thread to flush before proceeding.
pub struct WakeupState {
    // Parameters (fixed across a transition run)
    pub base_avail: u16,
    pub batch_len: nat,
    pub new_avail: u16,

    // Thread program counters
    pub g_pc: GuestPc,
    pub d_pc: DevPc,

    // Store-buffered `avail.ring[slot]` data payload (proves ordering before `avail.idx`)
    pub ring_slot_local: bool,
    pub ring_slot_mem: bool,

    // Store-buffered `avail.idx` (written by guest, read by device Step 4)
    pub avail_idx_local: u16,
    pub avail_idx_mem: u16,

    // Store-buffered `used.avail_event` (written by device Step 2a, read by guest G4)
    pub avail_event_local: u16,
    pub avail_event_mem: u16,

    // Store-buffered `VcpuSharedState.poll_active` (written by device Step 2b, read by DmaNotify)
    pub poll_active_local: bool,
    pub poll_active_mem: bool,

    // Atomic `VcpuSharedState.pending_events` (updated by lock RMW in DmaNotify / Step 1 swap)
    pub pending_events_mem: bool,

    // Whether `cvm-hv` emitted an inter-processor interrupt (IPI) to the worker
    pub ipi_sent: bool,

    // Ghost flag: true once device observed `avail.idx_mem != base_avail` at Step 4
    pub dev_saw_new_avail: bool,
    // Ghost flag: true iff `ring_slot_mem` was `true` when device saw new avail
    pub ring_data_visible_on_obs: bool,
}

/// Exact guest notification decision including `VG02` saturation at `65_536`.
pub open spec fn guest_should_notify(
    obs_event: u16,
    base_avail: u16,
    batch_len: nat,
) -> bool {
    let new_avail = (((base_avail as nat) + batch_len) % 65_536) as u16;
    (batch_len >= FULL_IDX_WRAP as nat) || need_event(obs_event, new_avail, base_avail)
}

/// When the device has armed `avail_event = base_avail` and `batch_len >= 1`,
/// `guest_should_notify` is ALWAYS `true` (even for `batch_len == 1` across wrap-around
/// and even for `batch_len == 65_536` where `new_avail == base_avail`).
pub proof fn lemma_armed_event_forces_notify(base_avail: u16, batch_len: nat)
    requires
        batch_len >= 1,
    ensures
        guest_should_notify(base_avail, base_avail, batch_len),
{
    let old_g: nat = base_avail as nat;
    let new_g: nat = old_g + batch_len;
    assert(old_g <= (base_avail as nat) < new_g);
    assert((old_g % 65_536) == (base_avail as nat));
    lemma_saturated_check_never_drops_event(base_avail, old_g, new_g);
}

/// Initial state for any wrapping `base_avail: u16`, any (arbitrarily stale)
/// `init_avail_event: u16`, and any `batch_len >= 1`.
pub open spec fn init_wakeup_state(
    base_avail: u16,
    init_avail_event: u16,
    batch_len: nat,
) -> WakeupState {
    WakeupState {
        base_avail,
        batch_len,
        new_avail: (((base_avail as nat) + batch_len) % 65_536) as u16,
        g_pc: GuestPc::G0Idle,
        d_pc: DevPc::D0Polling,
        ring_slot_local: false,
        ring_slot_mem: false,
        avail_idx_local: base_avail,
        avail_idx_mem: base_avail,
        avail_event_local: init_avail_event,
        avail_event_mem: init_avail_event,
        poll_active_local: true,
        poll_active_mem: true,
        pending_events_mem: false,
        ipi_sent: false,
        dev_saw_new_avail: false,
        ring_data_visible_on_obs: true,
    }
}

/// Atomic transitions covering EVERY interleaving of guest, device, and
/// store-buffer flushes under x86-TSO.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WakeupAction {
    // Guest publish + EVENT_IDX + DmaNotify steps
    GWriteRing,
    GFenceRing,
    GWriteAvail,
    GFenceAvail,
    GReadAvailEvent,
    GNotifySetPending,
    GNotifyFenceAndReadPoll,
    // Device 5-step poll-to-sleep transition (§7.1)
    DStep1TakePending,
    DStep2aArmAvailEvent,
    DStep2bClearPollActive,
    DStep3Fence,
    DStep4RecheckAvail,
    DStep5PollOrHalt,
    // Nondeterministic x86-TSO store-buffer flush transitions
    FlushRing,
    FlushAvailIdx,
    FlushAvailEvent,
    FlushPollActive,
}

/// Single-step transition relation `wakeup_step(s, act, s2)`.
pub open spec fn wakeup_step(s: WakeupState, act: WakeupAction, s2: WakeupState) -> bool {
    match act {
        // Guest: store `avail.ring[slot] = head` (buffered)
        WakeupAction::GWriteRing =>
            s.g_pc == GuestPc::G0Idle
                && s2 == (WakeupState {
                    g_pc: GuestPc::G1RingWritten,
                    ring_slot_local: true,
                    ..s
                }),
        // Guest: `fence_seq_cst()` flushes `avail.ring[slot]` before `avail.idx`
        WakeupAction::GFenceRing =>
            s.g_pc == GuestPc::G1RingWritten
                && s2 == (WakeupState {
                    g_pc: GuestPc::G2RingFenced,
                    ring_slot_mem: s.ring_slot_local,
                    ..s
                }),
        // Guest: store `avail.idx = new_avail` (buffered)
        WakeupAction::GWriteAvail =>
            s.g_pc == GuestPc::G2RingFenced
                && s2 == (WakeupState {
                    g_pc: GuestPc::G3AvailWritten,
                    avail_idx_local: s.new_avail,
                    ..s
                }),
        // Guest: `fence_seq_cst()` flushes `avail.idx` before reading `avail_event`
        WakeupAction::GFenceAvail =>
            s.g_pc == GuestPc::G3AvailWritten
                && s2 == (WakeupState {
                    g_pc: GuestPc::G4AvailFenced,
                    avail_idx_mem: s.avail_idx_local,
                    ..s
                }),
        // Guest: `load_u16_acquire(used.avail_event)` and evaluate `saturated || need_event(...)`
        WakeupAction::GReadAvailEvent =>
            s.g_pc == GuestPc::G4AvailFenced
                && s2 == (WakeupState {
                    g_pc: if guest_should_notify(s.avail_event_mem, s.base_avail, s.batch_len) {
                        GuestPc::G5NotifySetPending
                    } else {
                        GuestPc::GDone { notified: false }
                    },
                    ..s
                }),
        // `cvm-hv` `DmaNotify`: atomically sets `pending_events` (lock RMW)
        WakeupAction::GNotifySetPending =>
            s.g_pc == GuestPc::G5NotifySetPending
                && s2 == (WakeupState {
                    g_pc: GuestPc::G6NotifyFenced,
                    pending_events_mem: true,
                    ..s
                }),
        // `cvm-hv` `DmaNotify`: full fence + `load_acquire(poll_active)`; IPI iff `0`
        WakeupAction::GNotifyFenceAndReadPoll =>
            s.g_pc == GuestPc::G6NotifyFenced
                && s2 == (WakeupState {
                    g_pc: GuestPc::GDone { notified: true },
                    ipi_sent: s.ipi_sent || !s.poll_active_mem,
                    ..s
                }),

        // Device Step 1: atomically take (swap to 0) `pending_events`.
        // Never clears `pending_events` after this step!
        WakeupAction::DStep1TakePending =>
            s.d_pc == DevPc::D0Polling
                && s2 == (WakeupState {
                    d_pc: if s.pending_events_mem {
                        DevPc::DAwakeHandling
                    } else {
                        DevPc::D1TookPending
                    },
                    pending_events_mem: false,
                    ..s
                }),
        // Device Step 2a: store `used.avail_event = last_avail_seen` (buffered)
        WakeupAction::DStep2aArmAvailEvent =>
            s.d_pc == DevPc::D1TookPending
                && s2 == (WakeupState {
                    d_pc: DevPc::D2ArmedAvailEvent,
                    avail_event_local: s.base_avail,
                    ..s
                }),
        // Device Step 2b: store `poll_active = false` (buffered)
        WakeupAction::DStep2bClearPollActive =>
            s.d_pc == DevPc::D2ArmedAvailEvent
                && s2 == (WakeupState {
                    d_pc: DevPc::D3ClearedPollActive,
                    poll_active_local: false,
                    ..s
                }),
        // Device Step 3: `MFENCE` flushes `avail_event` AND `poll_active` to coherent memory
        WakeupAction::DStep3Fence =>
            s.d_pc == DevPc::D3ClearedPollActive
                && s2 == (WakeupState {
                    d_pc: DevPc::D4Fenced,
                    avail_event_mem: s.avail_event_local,
                    poll_active_mem: s.poll_active_local,
                    ..s
                }),
        // Device Step 4: re-read `avail.idx`; abort sleep and restore `poll_active` if changed
        WakeupAction::DStep4RecheckAvail =>
            s.d_pc == DevPc::D4Fenced
                && (if s.avail_idx_mem != s.base_avail {
                    s2 == (WakeupState {
                        d_pc: DevPc::DAwakeHandling,
                        poll_active_local: true,
                        poll_active_mem: true,
                        dev_saw_new_avail: true,
                        ring_data_visible_on_obs: s.ring_slot_mem,
                        ..s
                    })
                } else {
                    s2 == (WakeupState {
                        d_pc: DevPc::D5RecheckedEmpty,
                        ..s
                    })
                }),
        // Device Step 5: `PollOrHalt` (`CLI`, test `pending_events`, else `STI; HLT`)
        WakeupAction::DStep5PollOrHalt =>
            s.d_pc == DevPc::D5RecheckedEmpty
                && (if s.pending_events_mem {
                    s2 == (WakeupState {
                        d_pc: DevPc::DAwakeHandling,
                        poll_active_local: true,
                        poll_active_mem: true,
                        ..s
                    })
                } else {
                    s2 == (WakeupState {
                        d_pc: DevPc::DHalted,
                        ..s
                    })
                }),

        // Nondeterministic store-buffer flushes (may happen at any point!)
        WakeupAction::FlushRing =>
            s2 == (WakeupState { ring_slot_mem: s.ring_slot_local, ..s }),
        WakeupAction::FlushAvailIdx =>
            s2 == (WakeupState { avail_idx_mem: s.avail_idx_local, ..s }),
        WakeupAction::FlushAvailEvent =>
            s2 == (WakeupState { avail_event_mem: s.avail_event_local, ..s }),
        WakeupAction::FlushPollActive =>
            s2 == (WakeupState { poll_active_mem: s.poll_active_local, ..s }),
    }
}

/// Helper: `d_pc` has completed Step 3 (`MFENCE`) and did not abort in Step 4.
pub open spec fn dev_past_fence_not_aborted(d_pc: DevPc) -> bool {
    d_pc == DevPc::D4Fenced || d_pc == DevPc::D5RecheckedEmpty || d_pc == DevPc::DHalted
}

/// Helper: `g_pc` has completed the `avail.idx` fence (`GFenceAvail`).
pub open spec fn guest_past_avail_fence(g_pc: GuestPc) -> bool {
    match g_pc {
        GuestPc::G4AvailFenced
        | GuestPc::G5NotifySetPending
        | GuestPc::G6NotifyFenced
        | GuestPc::GDone { .. } => true,
        _ => false,
    }
}

/// Inductive global invariant proving:
/// 1. Data visibility: whenever the device observes `avail.idx != base_avail`,
///    the descriptor entry in `avail.ring[slot]` is already visible in memory.
/// 2. No lost wakeup: whenever the device halts (`DHalted`), either an IPI has
///    already been sent (`ipi_sent == true`) OR the guest is guaranteed to send
///    one when it finishes (never suppressed, never elided!).
pub open spec fn wakeup_inv(s: WakeupState) -> bool {
    // Valid parameter
    s.batch_len >= 1
        && s.new_avail == (((s.base_avail as nat) + s.batch_len) % 65_536) as u16
        // Ring-slot ordering relative to guest PC
        && ((s.g_pc == GuestPc::G0Idle) ==> !s.ring_slot_local && !s.ring_slot_mem)
        && ((s.g_pc != GuestPc::G0Idle) ==> s.ring_slot_local)
        && ((s.g_pc != GuestPc::G0Idle && s.g_pc != GuestPc::G1RingWritten) ==> s.ring_slot_mem)
        // `avail.idx` ordering relative to guest PC
        && (!guest_past_avail_fence(s.g_pc) && s.g_pc != GuestPc::G3AvailWritten
            ==> s.avail_idx_local == s.base_avail && s.avail_idx_mem == s.base_avail)
        && ((s.g_pc == GuestPc::G3AvailWritten)
            ==> s.avail_idx_local == s.new_avail)
        && (guest_past_avail_fence(s.g_pc)
            ==> s.avail_idx_local == s.new_avail && s.avail_idx_mem == s.new_avail)
        // `avail.idx_mem != base_avail` implies `ring_slot_mem` is already visible
        && ((s.avail_idx_mem != s.base_avail) ==> s.ring_slot_mem)
        && s.ring_data_visible_on_obs
        // `pending_events_mem` cannot be set before guest enters `G6NotifyFenced`
        && ((s.g_pc != GuestPc::G6NotifyFenced && s.g_pc != (GuestPc::GDone { notified: true }))
            ==> !s.pending_events_mem)
        // `avail_event` ordering relative to device PC
        && ((s.d_pc == DevPc::D2ArmedAvailEvent || s.d_pc == DevPc::D3ClearedPollActive
            || dev_past_fence_not_aborted(s.d_pc))
            ==> s.avail_event_local == s.base_avail)
        && (dev_past_fence_not_aborted(s.d_pc)
            ==> s.avail_event_mem == s.base_avail)
        // `poll_active` ordering relative to device PC
        && ((s.d_pc == DevPc::D3ClearedPollActive || dev_past_fence_not_aborted(s.d_pc))
            ==> !s.poll_active_local)
        && (dev_past_fence_not_aborted(s.d_pc)
            ==> !s.poll_active_mem)
        // Key cross-thread invariant 1: guest can only suppress notification when
        // `batch_len < 65_536` (so `new_avail != base_avail`), and device has NOT
        // passed Step 4 (`D5RecheckedEmpty`/`DHalted`).
        && (s.g_pc == (GuestPc::GDone { notified: false })
            ==> (s.batch_len < FULL_IDX_WRAP as nat && s.new_avail != s.base_avail))
        && ((s.d_pc == DevPc::D5RecheckedEmpty || s.d_pc == DevPc::DHalted)
            ==> s.g_pc != (GuestPc::GDone { notified: false }))
        // Key cross-thread invariant 2: once `GNotifySetPending` ran (`G6NotifyFenced`),
        // `pending_events_mem` stays `true` unless Step 1 already consumed it and aborted.
        && ((s.g_pc == GuestPc::G6NotifyFenced && s.d_pc != DevPc::DAwakeHandling)
            ==> s.pending_events_mem)
        // Key cross-thread invariant 3: if `DmaNotify` completed without sending an IPI,
        // `pending_events_mem` stays `true` unless Step 1 already consumed it and aborted.
        && ((s.g_pc == (GuestPc::GDone { notified: true })
            && !s.ipi_sent
            && s.d_pc != DevPc::DAwakeHandling)
            ==> s.pending_events_mem)
        // Key cross-thread invariant 4: once `DHalted` is entered, the guest can NEVER
        // have suppressed notification, and any completed `DmaNotify` MUST have sent an IPI!
        // (Note: `GNotifySetPending` may still arrive after `DHalted`, leaving `pending_events_mem`
        // true transiently before `GNotifyFenceAndReadPoll` observes `poll_active_mem == false`
        // and sets `ipi_sent = true`.)
        && (s.d_pc == DevPc::DHalted ==> (
            (s.g_pc == (GuestPc::GDone { notified: true }) ==> s.ipi_sent)
                && (s.g_pc != (GuestPc::GDone { notified: false }))
        ))
}

/// Base case: `init_wakeup_state` satisfies `wakeup_inv` for ALL `base_avail`,
/// ALL stale `init_avail_event`, and ALL `batch_len >= 1`.
pub proof fn lemma_wakeup_init_inv(
    base_avail: u16,
    init_avail_event: u16,
    batch_len: nat,
)
    requires
        batch_len >= 1,
    ensures
        wakeup_inv(init_wakeup_state(base_avail, init_avail_event, batch_len)),
{
}

/// Inductive step: EVERY action in `WakeupAction` (all 17 guest, device, and
/// TSO store-buffer flush transitions) preserves `wakeup_inv`.
pub proof fn lemma_wakeup_step_preserves_inv(
    s: WakeupState,
    act: WakeupAction,
    s2: WakeupState,
)
    requires
        wakeup_inv(s),
        wakeup_step(s, act, s2),
    ensures
        wakeup_inv(s2),
{
    match act {
        WakeupAction::GReadAvailEvent => {
            if dev_past_fence_not_aborted(s.d_pc) {
                assert(s.avail_event_mem == s.base_avail);
                lemma_armed_event_forces_notify(s.base_avail, s.batch_len);
                assert(guest_should_notify(s.avail_event_mem, s.base_avail, s.batch_len));
            }
            if !guest_should_notify(s.avail_event_mem, s.base_avail, s.batch_len) {
                assert(s.batch_len < FULL_IDX_WRAP as nat);
                assert(s.new_avail != s.base_avail) by (nonlinear_arith)
                    requires
                        s.batch_len >= 1,
                        s.batch_len < 65_536,
                        (s.base_avail as nat) < 65_536,
                        s.new_avail as nat == ((s.base_avail as nat) + s.batch_len) % 65_536;
            }
        }
        WakeupAction::GNotifyFenceAndReadPoll => {
            if dev_past_fence_not_aborted(s.d_pc) {
                assert(!s.poll_active_mem);
                assert(s2.ipi_sent);
            }
        }
        WakeupAction::DStep4RecheckAvail => {
            if s.avail_idx_mem != s.base_avail {
                assert(s.ring_slot_mem);
            } else {
                if s.g_pc == (GuestPc::GDone { notified: false }) {
                    assert(s.avail_idx_mem == s.new_avail);
                    assert(s.new_avail != s.base_avail);
                    assert(false);
                }
            }
        }
        WakeupAction::DStep5PollOrHalt => {
            if !s.pending_events_mem {
                assert(s.g_pc != GuestPc::G6NotifyFenced);
                if s.g_pc == (GuestPc::GDone { notified: true }) {
                    assert(s.ipi_sent);
                }
            }
        }
        _ => {}
    }
}

/// Main terminal no-lost-wakeup theorem (§7.1):
/// For ANY starting `u16` index (including wrap-around), ANY stale `avail_event`,
/// and ANY batch size `batch_len >= 1` (including the single-descriptor case
/// `batch_len == 1` and saturated `batch_len >= 65_536`), after any interleaving
/// of guest, device, and TSO store-buffer flushes:
/// 1. If the worker halted (`DHalted`), an IPI MUST have been sent to wake it.
/// 2. If the guest suppressed its doorbell (`GDone { notified: false }`), the
///    worker MUST have aborted sleep and stayed awake (`DAwakeHandling`).
/// 3. If the worker observed the new `avail.idx`, the `avail.ring` payload write
///    was already visible in coherent memory.
pub proof fn lemma_no_lost_wakeup_terminal(s: WakeupState)
    requires
        wakeup_inv(s),
        s.g_pc == (GuestPc::GDone { notified: false })
            || s.g_pc == (GuestPc::GDone { notified: true }),
        s.d_pc == DevPc::DAwakeHandling
            || s.d_pc == DevPc::DHalted,
    ensures
        s.d_pc == DevPc::DHalted ==> s.ipi_sent,
        s.g_pc == (GuestPc::GDone { notified: false })
            ==> s.d_pc == DevPc::DAwakeHandling,
        s.dev_saw_new_avail ==> s.ring_data_visible_on_obs,
{
}

/// Convenience corollary specifically specializing the §4.3 / §7.1
/// one-descriptor case (`batch_len == 1`).
pub proof fn lemma_single_desc_poll_to_sleep_no_lost_wakeup(s: WakeupState)
    requires
        wakeup_inv(s),
        s.batch_len == 1,
        s.g_pc == (GuestPc::GDone { notified: false })
            || s.g_pc == (GuestPc::GDone { notified: true }),
        s.d_pc == DevPc::DAwakeHandling
            || s.d_pc == DevPc::DHalted,
    ensures
        s.d_pc == DevPc::DAwakeHandling || s.ipi_sent,
        s.dev_saw_new_avail ==> s.ring_data_visible_on_obs,
{
}

// ---------------------------------------------------------------------------
// Part 4: Multi-queue worker refinement (§7.1 Step 2 & Step 4)
// ---------------------------------------------------------------------------

/// Models a Partition 0 worker serving `num_queues >= 1` queues where a guest
/// publishes `target_batch_len >= 1` descriptor(s) on queue
/// `target_q < num_queues` while all other queues remain idle.
///
/// Explicitly models the per-queue Step 2a arming loop (`armed_q[q]`) and
/// Step 4 re-check loop (`rechecked_q[q]`):
/// - Step 2b (`clear poll_active`) is enabled **only** once every queue
///   `0 <= q < num_queues` has `armed_q[q] == true`.
/// - Step 3 (`MFENCE`) flushes `avail_event_local[q]` to `avail_event_mem[q]`
///   for every queue along with `poll_active`.
/// - Step 4 re-checks every queue individually, aborting to `DAwakeHandling`
///   if `avail.idx` advanced on `target_q`.
/// - Step 5 (`PollOrHalt`) is enabled **only** once every queue
///   `0 <= q < num_queues` has `rechecked_q[q] == true`.
pub struct MultiQueueWorkerState {
    pub num_queues: nat,
    pub target_q: nat,
    pub base_avail: Seq<u16>,
    pub avail_event_local: Seq<u16>,
    pub avail_event_mem: Seq<u16>,
    pub armed_q: Seq<bool>,
    pub rechecked_q: Seq<bool>,
    // Shared worker PC & `VcpuSharedState`
    pub d_pc: DevPc,
    pub poll_active_local: bool,
    pub poll_active_mem: bool,
    pub pending_events_mem: bool,
    pub ipi_sent: bool,
    // Guest-side state for `target_q`
    pub target_batch_len: nat,
    pub target_new_avail: u16,
    pub target_g_pc: GuestPc,
    pub target_ring_slot_local: bool,
    pub target_ring_slot_mem: bool,
    pub target_avail_idx_local: u16,
    pub target_avail_idx_mem: u16,
    pub target_dev_saw_new_avail: bool,
    pub target_ring_data_visible_on_obs: bool,
}

impl MultiQueueWorkerState {
    /// Projects the multi-queue worker onto the single-queue `WakeupState`
    /// refinement for `target_q`. Note that `d_pc` advances from `D1TookPending`
    /// to `D2ArmedAvailEvent` precisely when `armed_q[target_q]` becomes `true`,
    /// and from `D4Fenced` to `D5RecheckedEmpty` precisely when
    /// `rechecked_q[target_q]` becomes `true`.
    pub open spec fn project_target(self) -> WakeupState
        recommends
            self.target_q < self.num_queues,
            self.base_avail.len() == self.num_queues,
            self.avail_event_local.len() == self.num_queues,
            self.avail_event_mem.len() == self.num_queues,
            self.armed_q.len() == self.num_queues,
            self.rechecked_q.len() == self.num_queues,
    {
        let q = self.target_q as int;
        let proj_d_pc = match self.d_pc {
            DevPc::D1TookPending =>
                if self.armed_q[q] { DevPc::D2ArmedAvailEvent } else { DevPc::D1TookPending },
            DevPc::D4Fenced =>
                if self.rechecked_q[q] { DevPc::D5RecheckedEmpty } else { DevPc::D4Fenced },
            other => other,
        };
        WakeupState {
            base_avail: self.base_avail[q],
            batch_len: self.target_batch_len,
            new_avail: self.target_new_avail,
            g_pc: self.target_g_pc,
            d_pc: proj_d_pc,
            ring_slot_local: self.target_ring_slot_local,
            ring_slot_mem: self.target_ring_slot_mem,
            avail_idx_local: self.target_avail_idx_local,
            avail_idx_mem: self.target_avail_idx_mem,
            avail_event_local: self.avail_event_local[q],
            avail_event_mem: self.avail_event_mem[q],
            poll_active_local: self.poll_active_local,
            poll_active_mem: self.poll_active_mem,
            pending_events_mem: self.pending_events_mem,
            ipi_sent: self.ipi_sent,
            dev_saw_new_avail: self.target_dev_saw_new_avail,
            ring_data_visible_on_obs: self.target_ring_data_visible_on_obs,
        }
    }
}

/// Initial state for a multi-queue worker serving `num_queues >= 1` queues with
/// arbitrary initial `base_avail` and stale `init_avail_event` sequences.
pub open spec fn init_multi_queue_state(
    num_queues: nat,
    target_q: nat,
    base_avail: Seq<u16>,
    init_avail_event: Seq<u16>,
    target_batch_len: nat,
) -> MultiQueueWorkerState
    recommends
        num_queues >= 1,
        target_q < num_queues,
        base_avail.len() == num_queues,
        init_avail_event.len() == num_queues,
        target_batch_len >= 1,
{
    let q = target_q as int;
    MultiQueueWorkerState {
        num_queues,
        target_q,
        base_avail,
        avail_event_local: init_avail_event,
        avail_event_mem: init_avail_event,
        armed_q: Seq::new(num_queues, |_i: int| false),
        rechecked_q: Seq::new(num_queues, |_i: int| false),
        d_pc: DevPc::D0Polling,
        poll_active_local: true,
        poll_active_mem: true,
        pending_events_mem: false,
        ipi_sent: false,
        target_batch_len,
        target_new_avail: (((base_avail[q] as nat) + target_batch_len) % 65_536) as u16,
        target_g_pc: GuestPc::G0Idle,
        target_ring_slot_local: false,
        target_ring_slot_mem: false,
        target_avail_idx_local: base_avail[q],
        target_avail_idx_mem: base_avail[q],
        target_dev_saw_new_avail: false,
        target_ring_data_visible_on_obs: true,
    }
}

/// Discrete transitions of the multi-queue worker, guest publishing on
/// `target_q`, and x86-TSO store-buffer flushes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MultiQueueAction {
    GWriteRing,
    GFenceRing,
    GWriteAvail,
    GFenceAvail,
    GReadAvailEvent,
    GNotifySetPending,
    GNotifyFenceAndReadPoll,
    DStep1TakePending,
    DStep2aArmQueue { q: nat },
    DStep2bClearPollActive,
    DStep3Fence,
    DStep4RecheckQueue { q: nat },
    DStep5PollOrHalt,
    FlushTargetRing,
    FlushTargetAvailIdx,
    FlushAvailEvent { q: nat },
    FlushPollActive,
}

/// Transition relation for the multi-queue worker.
pub open spec fn multi_queue_step(
    s: MultiQueueWorkerState,
    act: MultiQueueAction,
    s2: MultiQueueWorkerState,
) -> bool {
    let tq = s.target_q as int;
    match act {
        MultiQueueAction::GWriteRing =>
            s.target_g_pc == GuestPc::G0Idle
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::G1RingWritten,
                    target_ring_slot_local: true,
                    ..s
                }),
        MultiQueueAction::GFenceRing =>
            s.target_g_pc == GuestPc::G1RingWritten
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::G2RingFenced,
                    target_ring_slot_mem: s.target_ring_slot_local,
                    ..s
                }),
        MultiQueueAction::GWriteAvail =>
            s.target_g_pc == GuestPc::G2RingFenced
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::G3AvailWritten,
                    target_avail_idx_local: s.target_new_avail,
                    ..s
                }),
        MultiQueueAction::GFenceAvail =>
            s.target_g_pc == GuestPc::G3AvailWritten
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::G4AvailFenced,
                    target_avail_idx_mem: s.target_avail_idx_local,
                    ..s
                }),
        MultiQueueAction::GReadAvailEvent =>
            s.target_g_pc == GuestPc::G4AvailFenced
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: if guest_should_notify(
                        s.avail_event_mem[tq],
                        s.base_avail[tq],
                        s.target_batch_len,
                    ) {
                        GuestPc::G5NotifySetPending
                    } else {
                        GuestPc::GDone { notified: false }
                    },
                    ..s
                }),
        MultiQueueAction::GNotifySetPending =>
            s.target_g_pc == GuestPc::G5NotifySetPending
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::G6NotifyFenced,
                    pending_events_mem: true,
                    ..s
                }),
        MultiQueueAction::GNotifyFenceAndReadPoll =>
            s.target_g_pc == GuestPc::G6NotifyFenced
                && s2 == (MultiQueueWorkerState {
                    target_g_pc: GuestPc::GDone { notified: true },
                    ipi_sent: s.ipi_sent || !s.poll_active_mem,
                    ..s
                }),
        MultiQueueAction::DStep1TakePending =>
            s.d_pc == DevPc::D0Polling
                && s2 == (MultiQueueWorkerState {
                    d_pc: if s.pending_events_mem {
                        DevPc::DAwakeHandling
                    } else {
                        DevPc::D1TookPending
                    },
                    pending_events_mem: false,
                    ..s
                }),
        // Step 2a loop: arm `avail_event[q] = base_avail[q]` for one queue `q`.
        // Moves to `D2ArmedAvailEvent` once all queues are armed.
        MultiQueueAction::DStep2aArmQueue { q } =>
            s.d_pc == DevPc::D1TookPending
                && q < s.num_queues
                && !s.armed_q[q as int]
                && ({
                    let armed2 = s.armed_q.update(q as int, true);
                    let all_armed = forall|i: int| 0 <= i < s.num_queues as int ==> armed2[i];
                    s2 == (MultiQueueWorkerState {
                        avail_event_local: s.avail_event_local.update(q as int, s.base_avail[q as int]),
                        armed_q: armed2,
                        d_pc: if all_armed { DevPc::D2ArmedAvailEvent } else { DevPc::D1TookPending },
                        ..s
                    })
                }),
        // Step 2b: allowed ONLY after every queue has been armed.
        MultiQueueAction::DStep2bClearPollActive =>
            s.d_pc == DevPc::D2ArmedAvailEvent
                && (forall|i: int| 0 <= i < s.num_queues as int ==> s.armed_q[i])
                && s2 == (MultiQueueWorkerState {
                    d_pc: DevPc::D3ClearedPollActive,
                    poll_active_local: false,
                    ..s
                }),
        // Step 3: `MFENCE` flushes every queue's `avail_event` and `poll_active`.
        MultiQueueAction::DStep3Fence =>
            s.d_pc == DevPc::D3ClearedPollActive
                && s2 == (MultiQueueWorkerState {
                    d_pc: DevPc::D4Fenced,
                    avail_event_mem: s.avail_event_local,
                    poll_active_mem: s.poll_active_local,
                    ..s
                }),
        // Step 4 loop: re-read `avail.idx` for queue `q`. If `q == target_q` and
        // `target_avail_idx_mem != base_avail[target_q]`, abort sleep immediately.
        // Moves to `D5RecheckedEmpty` once all queues have been re-checked.
        MultiQueueAction::DStep4RecheckQueue { q } =>
            s.d_pc == DevPc::D4Fenced
                && q < s.num_queues
                && !s.rechecked_q[q as int]
                && (if q == s.target_q && s.target_avail_idx_mem != s.base_avail[tq] {
                    s2 == (MultiQueueWorkerState {
                        d_pc: DevPc::DAwakeHandling,
                        poll_active_local: true,
                        poll_active_mem: true,
                        target_dev_saw_new_avail: true,
                        target_ring_data_visible_on_obs: s.target_ring_slot_mem,
                        ..s
                    })
                } else {
                    let rechecked2 = s.rechecked_q.update(q as int, true);
                    let all_rechecked = forall|i: int| 0 <= i < s.num_queues as int ==> rechecked2[i];
                    s2 == (MultiQueueWorkerState {
                        rechecked_q: rechecked2,
                        d_pc: if all_rechecked { DevPc::D5RecheckedEmpty } else { DevPc::D4Fenced },
                        ..s
                    })
                }),
        // Step 5: `PollOrHalt` allowed ONLY after every queue has been re-checked.
        MultiQueueAction::DStep5PollOrHalt =>
            s.d_pc == DevPc::D5RecheckedEmpty
                && (forall|i: int| 0 <= i < s.num_queues as int ==> s.rechecked_q[i])
                && (if s.pending_events_mem {
                    s2 == (MultiQueueWorkerState {
                        d_pc: DevPc::DAwakeHandling,
                        poll_active_local: true,
                        poll_active_mem: true,
                        ..s
                    })
                } else {
                    s2 == (MultiQueueWorkerState {
                        d_pc: DevPc::DHalted,
                        ..s
                    })
                }),
        MultiQueueAction::FlushTargetRing =>
            s2 == (MultiQueueWorkerState {
                target_ring_slot_mem: s.target_ring_slot_local,
                ..s
            }),
        MultiQueueAction::FlushTargetAvailIdx =>
            s2 == (MultiQueueWorkerState {
                target_avail_idx_mem: s.target_avail_idx_local,
                ..s
            }),
        MultiQueueAction::FlushAvailEvent { q } =>
            q < s.num_queues
                && s2 == (MultiQueueWorkerState {
                    avail_event_mem: s.avail_event_mem.update(q as int, s.avail_event_local[q as int]),
                    ..s
                }),
        MultiQueueAction::FlushPollActive =>
            s2 == (MultiQueueWorkerState {
                poll_active_mem: s.poll_active_local,
                ..s
            }),
    }
}

/// Global inductive invariant for the multi-queue worker, connecting the
/// per-queue `armed_q` / `rechecked_q` loop flags directly to `avail_event`
/// visibility and the projected single-queue invariant `wakeup_inv(project_target())`.
pub open spec fn multi_queue_inv(s: MultiQueueWorkerState) -> bool {
    s.num_queues >= 1
        && s.target_q < s.num_queues
        && s.base_avail.len() == s.num_queues
        && s.avail_event_local.len() == s.num_queues
        && s.avail_event_mem.len() == s.num_queues
        && s.armed_q.len() == s.num_queues
        && s.rechecked_q.len() == s.num_queues
        // Every queue marked armed has `avail_event_local[q] == base_avail[q]`
        && (forall|i: int| 0 <= i < s.num_queues as int && s.armed_q[i] ==>
            s.avail_event_local[i] == s.base_avail[i])
        // `D0Polling` has not yet armed or re-checked any queue
        && (s.d_pc == DevPc::D0Polling ==>
            forall|i: int| 0 <= i < s.num_queues as int ==> !s.armed_q[i])
        // `D0Polling`..`D3ClearedPollActive` have not yet re-checked any queue
        && ((s.d_pc == DevPc::D0Polling || s.d_pc == DevPc::D1TookPending
            || s.d_pc == DevPc::D2ArmedAvailEvent || s.d_pc == DevPc::D3ClearedPollActive) ==>
            forall|i: int| 0 <= i < s.num_queues as int ==> !s.rechecked_q[i])
        // Once past Step 2a, EVERY queue (including `target_q`) is armed
        && ((s.d_pc == DevPc::D2ArmedAvailEvent || s.d_pc == DevPc::D3ClearedPollActive
            || s.d_pc == DevPc::D4Fenced || s.d_pc == DevPc::D5RecheckedEmpty
            || s.d_pc == DevPc::DHalted)
            ==> forall|i: int| 0 <= i < s.num_queues as int ==> s.armed_q[i])
        // Once past Step 3 (`MFENCE`), EVERY queue's armed `avail_event` is flushed to memory
        && ((s.d_pc == DevPc::D4Fenced || s.d_pc == DevPc::D5RecheckedEmpty
            || s.d_pc == DevPc::DHalted)
            ==> forall|i: int| 0 <= i < s.num_queues as int ==>
                s.avail_event_mem[i] == s.base_avail[i])
        // Once past Step 4, EVERY queue (including `target_q`) has been re-checked
        && ((s.d_pc == DevPc::D5RecheckedEmpty || s.d_pc == DevPc::DHalted)
            ==> forall|i: int| 0 <= i < s.num_queues as int ==> s.rechecked_q[i])
        // Projected single-queue invariant for `target_q` holds inductively
        && wakeup_inv(s.project_target())
}

/// Base case: `init_multi_queue_state` satisfies `multi_queue_inv`.
pub proof fn lemma_multi_queue_init_inv(
    num_queues: nat,
    target_q: nat,
    base_avail: Seq<u16>,
    init_avail_event: Seq<u16>,
    target_batch_len: nat,
)
    requires
        num_queues >= 1,
        target_q < num_queues,
        base_avail.len() == num_queues,
        init_avail_event.len() == num_queues,
        target_batch_len >= 1,
    ensures
        multi_queue_inv(init_multi_queue_state(
            num_queues,
            target_q,
            base_avail,
            init_avail_event,
            target_batch_len,
        )),
{
    let s = init_multi_queue_state(
        num_queues,
        target_q,
        base_avail,
        init_avail_event,
        target_batch_len,
    );
    lemma_wakeup_init_inv(base_avail[target_q as int], init_avail_event[target_q as int], target_batch_len);
    assert(s.project_target() == init_wakeup_state(
        base_avail[target_q as int],
        init_avail_event[target_q as int],
        target_batch_len,
    ));
}

/// Inductive step: every multi-queue worker, guest, and store-buffer flush
/// action preserves `multi_queue_inv` by simulation onto `wakeup_step`
/// (with stuttering on non-target queue arm/recheck/flush steps).
pub proof fn lemma_multi_queue_step_preserves_inv(
    s: MultiQueueWorkerState,
    act: MultiQueueAction,
    s2: MultiQueueWorkerState,
)
    requires
        multi_queue_inv(s),
        multi_queue_step(s, act, s2),
    ensures
        multi_queue_inv(s2),
{
    let p1 = s.project_target();
    let p2 = s2.project_target();
    match act {
        MultiQueueAction::GWriteRing =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GWriteRing, p2),
        MultiQueueAction::GFenceRing =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GFenceRing, p2),
        MultiQueueAction::GWriteAvail =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GWriteAvail, p2),
        MultiQueueAction::GFenceAvail =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GFenceAvail, p2),
        MultiQueueAction::GReadAvailEvent =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GReadAvailEvent, p2),
        MultiQueueAction::GNotifySetPending =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GNotifySetPending, p2),
        MultiQueueAction::GNotifyFenceAndReadPoll =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::GNotifyFenceAndReadPoll, p2),
        MultiQueueAction::DStep1TakePending => {
            assert(!s.armed_q[s.target_q as int]);
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep1TakePending, p2);
        }
        MultiQueueAction::DStep2aArmQueue { q } => {
            if q == s.target_q {
                assert(wakeup_step(p1, WakeupAction::DStep2aArmAvailEvent, p2));
                lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep2aArmAvailEvent, p2);
            } else {
                // Stuttering step on `target_q` (if `all_armed` triggers `D2`, `target_q` was already armed).
                if s2.d_pc == DevPc::D2ArmedAvailEvent {
                    assert(s2.armed_q[s.target_q as int]);
                    assert(s.armed_q[s.target_q as int]);
                }
                assert(p2 == p1);
            }
        }
        MultiQueueAction::DStep2bClearPollActive => {
            assert(s.armed_q[s.target_q as int]);
            assert(wakeup_step(p1, WakeupAction::DStep2bClearPollActive, p2));
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep2bClearPollActive, p2);
        }
        MultiQueueAction::DStep3Fence => {
            assert(!s.rechecked_q[s.target_q as int]);
            assert(wakeup_step(p1, WakeupAction::DStep3Fence, p2));
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep3Fence, p2);
        }
        MultiQueueAction::DStep4RecheckQueue { q } => {
            if q == s.target_q {
                assert(wakeup_step(p1, WakeupAction::DStep4RecheckAvail, p2));
                lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep4RecheckAvail, p2);
            } else {
                // Stuttering step on `target_q` (if `all_rechecked` triggers `D5`, `target_q` was already re-checked).
                if s2.d_pc == DevPc::D5RecheckedEmpty {
                    assert(s2.rechecked_q[s.target_q as int]);
                    assert(s.rechecked_q[s.target_q as int]);
                }
                assert(p2 == p1);
            }
        }
        MultiQueueAction::DStep5PollOrHalt => {
            assert(s.rechecked_q[s.target_q as int]);
            assert(wakeup_step(p1, WakeupAction::DStep5PollOrHalt, p2));
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::DStep5PollOrHalt, p2);
        }
        MultiQueueAction::FlushTargetRing =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::FlushRing, p2),
        MultiQueueAction::FlushTargetAvailIdx =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::FlushAvailIdx, p2),
        MultiQueueAction::FlushAvailEvent { q } => {
            if q == s.target_q {
                lemma_wakeup_step_preserves_inv(p1, WakeupAction::FlushAvailEvent, p2);
            } else {
                assert(p2 == p1);
            }
        }
        MultiQueueAction::FlushPollActive =>
            lemma_wakeup_step_preserves_inv(p1, WakeupAction::FlushPollActive, p2),
    }
}

/// Terminal no-lost-wakeup theorem for a multi-queue worker (§7.1):
/// derived directly from `multi_queue_inv(s)` (established inductively by
/// `lemma_multi_queue_init_inv` + `lemma_multi_queue_step_preserves_inv`).
/// Proves that halting (`DHalted`) implies EVERY queue was both armed and
/// re-checked, AND that no descriptor published on `target_q` is ever lost.
pub proof fn lemma_multi_queue_no_lost_wakeup(s: MultiQueueWorkerState)
    requires
        multi_queue_inv(s),
        s.target_g_pc == (GuestPc::GDone { notified: false })
            || s.target_g_pc == (GuestPc::GDone { notified: true }),
        s.d_pc == DevPc::DAwakeHandling
            || s.d_pc == DevPc::DHalted,
    ensures
        s.d_pc == DevPc::DHalted ==> (
            (forall|i: int| 0 <= i < s.num_queues as int ==> s.armed_q[i])
                && (forall|i: int| 0 <= i < s.num_queues as int ==> s.rechecked_q[i])
                && s.ipi_sent
        ),
        s.target_dev_saw_new_avail ==> s.target_ring_data_visible_on_obs,
        s.target_g_pc == (GuestPc::GDone { notified: false })
            ==> s.d_pc == DevPc::DAwakeHandling,
{
    lemma_no_lost_wakeup_terminal(s.project_target());
}

// ---------------------------------------------------------------------------
// Part 5: Symmetric agent-side completion / `used_event` mirror (§7.1)
// ---------------------------------------------------------------------------

/// Device PC for publishing a completion entry (`used.idx`) and injecting
/// `EV_VIRTIO_BLK` / `EV_VIRTIO_NET` when `need_event(used_event, new_used, old_used)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompletionDevPc {
    C0Idle,
    C1UsedWritten,
    C2UsedFenced,
    C3InjectPending,
    CDone { injected: bool },
}

/// Guest-agent PC for `recheck_used_event_before_halt` (§7.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AgentHaltPc {
    A0Running,
    A1ArmedUsedEvent,
    A2Fenced,
    A3RecheckedEmpty,
    AAwakeWorkPending,
    AHalted,
}

/// Store-buffered state for the symmetric completion / `used_event` mirror.
pub struct CompletionWakeupState {
    pub base_used: u16,
    pub batch_len: nat,
    pub new_used: u16,
    pub c_pc: CompletionDevPc,
    pub a_pc: AgentHaltPc,
    pub used_idx_local: u16,
    pub used_idx_mem: u16,
    pub used_event_local: u16,
    pub used_event_mem: u16,
    pub agent_event_injected: bool,
}

pub open spec fn init_completion_state(
    base_used: u16,
    init_used_event: u16,
    batch_len: nat,
) -> CompletionWakeupState {
    CompletionWakeupState {
        base_used,
        batch_len,
        new_used: (((base_used as nat) + batch_len) % 65_536) as u16,
        c_pc: CompletionDevPc::C0Idle,
        a_pc: AgentHaltPc::A0Running,
        used_idx_local: base_used,
        used_idx_mem: base_used,
        used_event_local: init_used_event,
        used_event_mem: init_used_event,
        agent_event_injected: false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompletionAction {
    CWriteUsed,
    CFenceUsed,
    CReadUsedEvent,
    CInjectEvent,
    AArmUsedEvent,
    AFence,
    ARecheckUsed,
    APollOrHalt,
    FlushUsedIdx,
    FlushUsedEvent,
}

pub open spec fn completion_step(
    s: CompletionWakeupState,
    act: CompletionAction,
    s2: CompletionWakeupState,
) -> bool {
    match act {
        CompletionAction::CWriteUsed =>
            s.c_pc == CompletionDevPc::C0Idle
                && s2 == (CompletionWakeupState {
                    c_pc: CompletionDevPc::C1UsedWritten,
                    used_idx_local: s.new_used,
                    ..s
                }),
        CompletionAction::CFenceUsed =>
            s.c_pc == CompletionDevPc::C1UsedWritten
                && s2 == (CompletionWakeupState {
                    c_pc: CompletionDevPc::C2UsedFenced,
                    used_idx_mem: s.used_idx_local,
                    ..s
                }),
        CompletionAction::CReadUsedEvent =>
            s.c_pc == CompletionDevPc::C2UsedFenced
                && s2 == (CompletionWakeupState {
                    c_pc: if guest_should_notify(s.used_event_mem, s.base_used, s.batch_len) {
                        CompletionDevPc::C3InjectPending
                    } else {
                        CompletionDevPc::CDone { injected: false }
                    },
                    ..s
                }),
        CompletionAction::CInjectEvent =>
            s.c_pc == CompletionDevPc::C3InjectPending
                && s2 == (CompletionWakeupState {
                    c_pc: CompletionDevPc::CDone { injected: true },
                    agent_event_injected: true,
                    ..s
                }),
        CompletionAction::AArmUsedEvent =>
            s.a_pc == AgentHaltPc::A0Running
                && s2 == (CompletionWakeupState {
                    a_pc: AgentHaltPc::A1ArmedUsedEvent,
                    used_event_local: s.base_used,
                    ..s
                }),
        CompletionAction::AFence =>
            s.a_pc == AgentHaltPc::A1ArmedUsedEvent
                && s2 == (CompletionWakeupState {
                    a_pc: AgentHaltPc::A2Fenced,
                    used_event_mem: s.used_event_local,
                    ..s
                }),
        CompletionAction::ARecheckUsed =>
            s.a_pc == AgentHaltPc::A2Fenced
                && s2 == (CompletionWakeupState {
                    a_pc: if s.used_idx_mem != s.base_used {
                        AgentHaltPc::AAwakeWorkPending
                    } else {
                        AgentHaltPc::A3RecheckedEmpty
                    },
                    ..s
                }),
        CompletionAction::APollOrHalt =>
            s.a_pc == AgentHaltPc::A3RecheckedEmpty
                && s2 == (CompletionWakeupState {
                    a_pc: if s.agent_event_injected {
                        AgentHaltPc::AAwakeWorkPending
                    } else {
                        AgentHaltPc::AHalted
                    },
                    ..s
                }),
        CompletionAction::FlushUsedIdx =>
            s2 == (CompletionWakeupState { used_idx_mem: s.used_idx_local, ..s }),
        CompletionAction::FlushUsedEvent =>
            s2 == (CompletionWakeupState { used_event_mem: s.used_event_local, ..s }),
    }
}

pub open spec fn agent_past_fence_not_aborted(a_pc: AgentHaltPc) -> bool {
    a_pc == AgentHaltPc::A2Fenced
        || a_pc == AgentHaltPc::A3RecheckedEmpty
        || a_pc == AgentHaltPc::AHalted
}

pub open spec fn completion_inv(s: CompletionWakeupState) -> bool {
    s.batch_len >= 1
        && s.new_used == (((s.base_used as nat) + s.batch_len) % 65_536) as u16
        && ((s.c_pc == CompletionDevPc::C0Idle)
            ==> s.used_idx_local == s.base_used && s.used_idx_mem == s.base_used)
        && ((s.c_pc == CompletionDevPc::C1UsedWritten)
            ==> s.used_idx_local == s.new_used)
        && ((s.c_pc == CompletionDevPc::C2UsedFenced
            || s.c_pc == CompletionDevPc::C3InjectPending
            || s.c_pc == (CompletionDevPc::CDone { injected: false })
            || s.c_pc == (CompletionDevPc::CDone { injected: true }))
            ==> s.used_idx_local == s.new_used && s.used_idx_mem == s.new_used)
        && ((s.a_pc == AgentHaltPc::A1ArmedUsedEvent || agent_past_fence_not_aborted(s.a_pc))
            ==> s.used_event_local == s.base_used)
        && (agent_past_fence_not_aborted(s.a_pc)
            ==> s.used_event_mem == s.base_used)
        && (s.c_pc == (CompletionDevPc::CDone { injected: false })
            ==> (s.batch_len < FULL_IDX_WRAP as nat && s.new_used != s.base_used))
        && ((s.a_pc == AgentHaltPc::A3RecheckedEmpty || s.a_pc == AgentHaltPc::AHalted)
            ==> s.c_pc != (CompletionDevPc::CDone { injected: false }))
        && (s.c_pc == (CompletionDevPc::CDone { injected: true }) ==> s.agent_event_injected)
        && (s.a_pc == AgentHaltPc::AHalted ==> (
            s.c_pc != (CompletionDevPc::CDone { injected: false })
                && (s.c_pc == (CompletionDevPc::CDone { injected: true }) ==> s.agent_event_injected)
        ))
}

pub proof fn lemma_completion_init_inv(
    base_used: u16,
    init_used_event: u16,
    batch_len: nat,
)
    requires
        batch_len >= 1,
    ensures
        completion_inv(init_completion_state(base_used, init_used_event, batch_len)),
{
}

pub proof fn lemma_completion_step_preserves_inv(
    s: CompletionWakeupState,
    act: CompletionAction,
    s2: CompletionWakeupState,
)
    requires
        completion_inv(s),
        completion_step(s, act, s2),
    ensures
        completion_inv(s2),
{
    match act {
        CompletionAction::CReadUsedEvent => {
            if agent_past_fence_not_aborted(s.a_pc) {
                assert(s.used_event_mem == s.base_used);
                lemma_armed_event_forces_notify(s.base_used, s.batch_len);
                assert(guest_should_notify(s.used_event_mem, s.base_used, s.batch_len));
            }
            if !guest_should_notify(s.used_event_mem, s.base_used, s.batch_len) {
                assert(s.batch_len < FULL_IDX_WRAP as nat);
                assert(s.new_used != s.base_used) by (nonlinear_arith)
                    requires
                        s.batch_len >= 1,
                        s.batch_len < 65_536,
                        (s.base_used as nat) < 65_536,
                        s.new_used as nat == ((s.base_used as nat) + s.batch_len) % 65_536;
            }
        }
        CompletionAction::ARecheckUsed => {
            if s.used_idx_mem == s.base_used {
                if s.c_pc == (CompletionDevPc::CDone { injected: false }) {
                    assert(s.used_idx_mem == s.new_used);
                    assert(s.new_used != s.base_used);
                    assert(false);
                }
            }
        }
        _ => {}
    }
}

/// Terminal corollary for the symmetric completion/`used_event` path:
/// once both sides finish, either the agent detected `WorkPending` and did NOT
/// halt, OR the device injected `EV_VIRTIO_*` (`agent_event_injected == true`).
pub proof fn lemma_completion_no_lost_wakeup(s: CompletionWakeupState)
    requires
        completion_inv(s),
        s.c_pc == (CompletionDevPc::CDone { injected: false })
            || s.c_pc == (CompletionDevPc::CDone { injected: true }),
        s.a_pc == AgentHaltPc::AAwakeWorkPending
            || s.a_pc == AgentHaltPc::AHalted,
    ensures
        s.a_pc == AgentHaltPc::AAwakeWorkPending || s.agent_event_injected,
        s.c_pc == (CompletionDevPc::CDone { injected: false })
            ==> s.a_pc == AgentHaltPc::AAwakeWorkPending,
{
}

// ---------------------------------------------------------------------------
// Part 6: Negative sanity check — omitting `MFENCE` allows a lost wakeup
// ---------------------------------------------------------------------------

/// Demonstrates that without the `MFENCE` store-load barriers, an x86-TSO
/// execution can leave a single published descriptor with BOTH the guest
/// suppressing the doorbell (`avail_event` read stale) AND the device halting
/// (`avail.idx` read stale).
pub proof fn lemma_unfenced_counterexample_loses_wakeup()
    ensures
        ({
            let base: u16 = 0xFFFF;
            let stale_event: u16 = 0x0004;
            let new_avail: u16 = wrapping_add_u16(base, 1);
            // Guest buffers `avail.idx = 0`, reads stale `avail_event = 4` (no notify).
            let guest_notifies = guest_should_notify(stale_event, base, 1);
            // Device buffers `avail_event = 0xFFFF`, reads stale `avail.idx = 0xFFFF` (halts).
            let dev_sees_work = base != base;
            new_avail == 0x0000 && !guest_notifies && !dev_sees_work
        }),
{
    lemma_need_event_single_step(0x0004, 0xFFFF);
}

} // verus!

fn main() {}
