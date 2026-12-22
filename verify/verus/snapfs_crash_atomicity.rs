//! # SnapFS Crash Atomicity, Uberblock Ring & Intent-Log Replay Proofs (`FS42`)
//!
//! Standalone model-level Verus proof covering atomic 32-slot uberblock-ring
//! recovery, four-phase TXG commit barriers, coalesced multi-record intent-log
//! group appends (`append_group`), per-block crash subsets/tears (including
//! out-of-order wrapped log writes and chunked ring zeroing), post-recovery
//! checkpoints under an uncommitted key, fail-volume latching, and exactly-once
//! replay across crashes and log-ring wraparound.
//!
//! ## Mirrored Source Baseline (correspondence by inspection)
//!
//! Duplicates `PoolLayout` constants/helpers from `verify/verus/snapfs_pool_model.rs`
//! (does **not** extend it) and models `crates/snapfs-core/src/{uberblock.rs,
//! intent_log.rs, intent_log_replay.rs, txg.rs, fs.rs}` at `main` commit
//! `55c38901c39153cb8c0556f6cd7b7a546a39dda5` (`Create` handle replay in
//! `objset.rs` is outside this abstract record-sequence model). No automated
//! refinement or compile-time drift guard links this file to compiled Rust.
//!
//! ## What Is Proved (zero `assume` / `admit` / `external_body` / `axiom`)
//!
//! 1. **Modular ring & 32-slot uberblock arithmetic (Section 1):**
//!    `lemma_next_txg_slot_ne`, `lemma_ring_add_eval`, `lemma_ring_add_assoc`
//!    (via `vstd::arithmetic::div_mod`), `lemma_ring_add_inj`, and odd
//!    `log_blocks` half-ring parity (`2 * len_blocks <= log_blocks + 1`).
//! 2. **Dual 32-slot uberblock scanner & rewind guard (Section 2):**
//!    Opaque `spec_scan_one_ring`, `spec_open_newest_uberblock`,
//!    `spec_open_newest_uberblock_min_txg`, `lemma_scan_one_ring_sound`,
//!    `lemma_open_newest_uberblock_sound`, O(1) `lemma_open_newest_uberblock_eq`,
//!    and `lemma_open_newest_uberblock_rejects_rewind` (wired directly into
//!    `Step::StartRecovery { min_txg }`).
//! 3. **Intent-log replay spec, locality & `StaleTxg` defense-in-depth (Section 3):**
//!    `spec_decode_one_record`, `spec_tail_blocked_at` (key/header/tail check
//!    independent of `used_blocks` and `min_txg`), `spec_replay_from`,
//!    `lemma_replay_from_sound`, `lemma_replay_from_blocks_eq_sum`,
//!    `lemma_replay_ignores_after_first_invalid`, opaque `sum_len_blocks`,
//!    `ops_txg_mono` / `ops_txg_mono_range`, `lemma_group_slots_disjoint_from_active`,
//!    and `lemma_replay_exact_prefix`.
//! 4. **Unified state machine & inductive invariants (Sections 4–5):**
//!    Single `enum Step` covering four-phase TXG commit (`BeginTxgWriteData`
//!    with CoW data-block bounds & disjointness from `dur_data_blocks`,
//!    `FlushBarrier1`, `WriteUbPrimary`, `WriteUbMirror`, `FlushBarrier2`),
//!    coalesced `append_group` (`BeginLogAppendGroup` / `FlushLogAppend`),
//!    free-ring zeroing (`BeginZeroFreeRing` / `FlushZeroFreeRing`),
//!    `HostileFreeSlotWrite` (no `key_committed` restriction!), `IoFailLatch`,
//!    `PowerLossCrash` (per-block `Set<nat>` persisted/torn masks for log
//!    groups and ring zeroing, `Set<BlockId>` partial subset for data blocks,
//!    and independent keep/drop/tear per uberblock slot), and stepwise recovery
//!    (`StartRecovery { min_txg }` / `ReplayStep` / `ReplayFinish` /
//!    `FinishRecoveryRemount`).
//! 5. **Trace-level & two-state safety theorems (Section 6):**
//!    - `theorem_atomic_uberblock_recovery`: recovery always finds a valid
//!      uberblock at exact `T` or `T + 1` with all referenced tree blocks
//!      durable on disk.
//!    - `theorem_exactly_once_replay`: replaying a crashed/recovering state
//!      recovers `pre_crash_acked + prefix`, where `prefix` is a contiguous
//!      prefix (`0..=group.len()`) of the unacknowledged in-flight
//!      `append_group` (zero skipped, zero duplicated, zero records after the
//!      first missing/torn/wrong-key/gapped block).
//!    - `theorem_monotone_commit`: every transition keeps `committed_txg`
//!      non-decreasing and `acked_ops` a prefix of its successor.
//!    - `theorem_failed_latch_freezes_state`: once `failed` is latched, every
//!      non-crash/non-recovery step keeps `failed == true` and leaves
//!      `committed_txg`, `committed_ub`, and `acked_ops` unchanged.
//! 6. **Concrete `reachable(s)` witnesses (Section 6):**
//!    - (a) Mid-TXG crash before Barrier #2 (primary UB torn) rolling back to `T`.
//!    - (b) Crash after Barrier #2 recovering `T + 1`.
//!    - (c) Pre-Barrier-2 crash with primary UB flushed recovering `T + 1`.
//!    - (d) Acknowledged `fsync` + hostile wrong-key tail (`0x99`) +
//!      `lemma_replay_ignores_after_first_invalid` + mid-replay second crash.
//!    - (e) Coalesced `append_group` crash with out-of-order wrapped write
//!      (wrapped `op1` persisted without tail `op0` -> `op1` ignored) and
//!      partial-group prefix (`op0` persisted, `op1` torn -> `[op0]` recovered).
//!    - (f) Full post-recovery lifecycle: crash -> recover ->
//!      `FinishRecoveryRemount` (`!key_committed && used_blocks > 0`) ->
//!      post-recovery checkpoint TXG advancing watermark under `!key_committed`
//!      -> crash -> second recovery -> `FinishRecoveryRemount` -> zero ring ->
//!      key rotation (`new_key: Some`) -> append under new key.
//!    - (g) Log-ring wraparound: full ring -> checkpoint -> multi-block wrap
//!      `3 -> 0` -> exact `[op0, op1, op2]` recovery.
//!    - (h) `IoFailLatch` witness refusing `FlushBarrier2` / `FlushLogAppend`
//!      until `PowerLossCrash`.
//!    - (i) Standalone `StaleTxg` stopping-point witness (plus odd
//!      `log_blocks = 5, len_blocks = 3` half-ring parity check).
//!
//! ## Explicit Scope Limits
//!
//! - **Abstracted cryptography & payloads:** BLAKE3-256 uberblock checksums
//!   and keyed BLAKE3-128 intent-log MACs are modeled symbolically as
//!   `checksum_valid` booleans and unforgeable `key: u64` tags. `LogicalOp`
//!   and `Set<BlockId>` abstract POSIX `IntentOp` codecs and Merkle tree bytes.
//! - **CoW non-reuse composition dependency (`FS41`):** `BeginTxgWriteData`
//!   requires `new_blocks` to be data blocks disjoint from `dur_data_blocks`;
//!   proving the real allocator never reuses in-use/snapshot blocks lives in
//!   `verify/verus/snapfs_block_conservation.rs` (`FS41`).
//! - **Mirror-redundancy scope limit:** Single-ring media loss after commit
//!   is not modeled; `state_wf` requires the committed uberblock to remain
//!   valid in at least one ring (`primary || mirror`) after a partial-ring
//!   crash remount (both hold it after normal `FlushBarrier2`).
//! - **Data-block tearing:** `PowerLossCrash` models arbitrary per-block
//!   flushed subsets (`Set<BlockId>`) of `buf_data_blocks`, not byte-level
//!   partial writes inside a single 4 KiB data block.
//! - **`StaleTxg` role:** In the live state machine, `state_wf` already
//!   enforces `ops_txg_mono` and `spec_tail_blocked_at`, so `StaleTxg` is
//!   defense-in-depth at the replay-scanner layer (demonstrated standalone by
//!   `lemma_witness_stale_txg_stops_replay`).
//! - **Non-overflowing counters & `HostileFreeSlotWrite`:** `committed_txg`
//!   and `next_seq` assume no `u64` wrap (`< u64::MAX - 1` / group bounds).
//!   `HostileFreeSlotWrite` inserts hostile key tags into `used_keys` so fresh
//!   rotated session keys remain disjoint.
//! - **Model-level correspondence:** By inspection; no automated refinement
//!   links this proof to compiled `snapfs-core` Rust code.
//! - **Safety only:** No liveness or fairness claims for `fsync`/checkpointing.
//! - **Z3 rlimit overrides:** 11 helper/witness functions carry explicit
//!   `#[verifier::rlimit(...)]` attributes (`20`–`50`, max `50`); zero CLI flags required.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Section 1: Constants, PoolLayout, and modular ring arithmetic
// ---------------------------------------------------------------------------

/// Number of 4 KiB slots in each uberblock ring (primary and mirror).
pub const UBERBLOCK_RING_SLOTS: u64 = 32;

/// Minimum allowed intent log length in 4 KiB blocks.
pub const MIN_LOG_BLOCKS: u64 = 4;

/// Minimum allowed CoW data region length in 4 KiB blocks.
pub const MIN_DATA_BLOCKS: u64 = 64;

/// On-disk uberblock format version (`uberblock.rs`).
pub const UBERBLOCK_VERSION: u32 = 1;

/// Ghost alias for a 4 KiB physical block index.
pub type BlockId = u64;

/// Ghost alias for a transaction group number.
pub type Txg = u64;

/// Ghost alias for a 256-bit per-session intent-log key (`0` = invalid).
pub type LogKey = u64;

/// Minimal ghost model of `snapfs_core::uberblock::PoolLayout` (duplicated
/// from `verify/verus/snapfs_pool_model.rs` so this file stays standalone).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PoolLayout {
    pub total_blocks: u64,
    pub log_blocks: u64,
}

impl PoolLayout {
    pub open spec fn wf(self) -> bool {
        self.log_blocks >= MIN_LOG_BLOCKS
            && (self.log_blocks as nat)
                + (2 * UBERBLOCK_RING_SLOTS as nat)
                + (MIN_DATA_BLOCKS as nat)
                <= self.total_blocks as nat
    }

    pub open spec fn log_start(self) -> BlockId {
        (2 * UBERBLOCK_RING_SLOTS) as u64
    }

    pub open spec fn is_data_block(self, b: BlockId) -> bool {
        b >= self.log_start() + self.log_blocks && b < self.total_blocks
    }

    pub open spec fn primary_ub_slot(self, txg: Txg) -> nat {
        (txg as nat) % (UBERBLOCK_RING_SLOTS as nat)
    }

    pub open spec fn mirror_ub_slot(self, txg: Txg) -> nat {
        (txg as nat) % (UBERBLOCK_RING_SLOTS as nat)
    }
}

/// `(base + off) % m` on `u64` ring indices (`m > 0`).
pub open spec fn ring_add(base: u64, off: u64, m: u64) -> u64 {
    (((base as nat) + (off as nat)) % (m as nat)) as u64
}

/// Alternating uberblock ring slot safety: consecutive TXGs never collide.
pub proof fn lemma_next_txg_slot_ne(txg: u64)
    requires
        txg < u64::MAX,
    ensures
        ((txg as nat) % (UBERBLOCK_RING_SLOTS as nat))
            != (((txg + 1) as nat) % (UBERBLOCK_RING_SLOTS as nat)),
{
    let m: int = UBERBLOCK_RING_SLOTS as int;
    let t: int = txg as int;
    let r: int = t % m;
    assert(0 <= r && r < m) by (nonlinear_arith)
        requires m == 32, r == t % m, t >= 0;
    assert((t + 1) % m == if r + 1 < m { r + 1 } else { 0 }) by (nonlinear_arith)
        requires m == 32, r == t % m, 0 <= r < m;
}

/// Characterization of `ring_add` when `base < m` and `off <= m`.
pub proof fn lemma_ring_add_eval(base: u64, off: u64, m: u64)
    requires
        m > 0,
        base < m,
        off <= m,
    ensures
        (ring_add(base, off, m) as nat)
            == if (base as nat) + (off as nat) < (m as nat) {
                (base as nat) + (off as nat)
            } else {
                ((base as nat) + (off as nat) - (m as nat)) as nat
            },
        ring_add(base, off, m) < m,
{
    let b: int = base as int;
    let o: int = off as int;
    let mi: int = m as int;
    assert((b + o) % mi == if b + o < mi { b + o } else { b + o - mi }) by (nonlinear_arith)
        requires mi > 0, 0 <= b < mi, 0 <= o <= mi;
}

/// Associativity of `ring_add` via `vstd::arithmetic::div_mod`.
pub proof fn lemma_ring_add_assoc(a: u64, b: u64, c: u64, m: u64)
    requires
        m > 0,
        (b as nat) + (c as nat) <= u64::MAX as nat,
    ensures
        ring_add(ring_add(a, b, m), c, m) == ring_add(a, (b + c) as u64, m),
{
    let ai: int = a as int;
    let bi: int = b as int;
    let ci: int = c as int;
    let mi: int = m as int;
    let x: int = ai + bi;
    let q1: int = x / mi;
    let r1: int = x % mi;
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(x, mi);
    vstd::arithmetic::div_mod::lemma_mod_bound(x, mi);
    vstd::arithmetic::div_mod::lemma_mod_multiples_vanish(q1, r1 + ci, mi);
    assert(mi * q1 + (r1 + ci) == ai + (bi + ci));
    assert((ai + (bi + ci)) % mi == (r1 + ci) % mi);
}

/// Injectivity of `ring_add(base, off, m)` for `off < m`.
pub proof fn lemma_ring_add_inj(base: u64, off1: u64, off2: u64, m: u64)
    requires
        m > 0,
        base < m,
        off1 < m,
        off2 < m,
        ring_add(base, off1, m) == ring_add(base, off2, m),
    ensures
        off1 == off2,
{
    lemma_ring_add_eval(base, off1, m);
    lemma_ring_add_eval(base, off2, m);
}

// ---------------------------------------------------------------------------
// Section 2: Dual 32-slot uberblock rings & recovery scanner
// ---------------------------------------------------------------------------

/// Abstract decoded uberblock entry mirroring `snapfs_core::uberblock::Uberblock`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UbEntry {
    pub version: u32,
    pub txg: Txg,
    pub log_replay_from: u64,
    pub log_head_block: u64,
    pub log_key: LogKey,
    pub checksum_valid: bool,
}

impl UbEntry {
    pub open spec fn is_valid_for(self, layout: PoolLayout, slot: nat) -> bool {
        self.version == UBERBLOCK_VERSION
            && self.txg >= 1
            && self.checksum_valid
            && self.log_key != 0
            && self.log_head_block < layout.log_blocks
            && layout.primary_ub_slot(self.txg) == slot
    }
}

/// Raw physical state of one 4 KiB uberblock ring slot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RawUbSlot {
    Empty,
    Torn,
    Valid(UbEntry),
}

impl RawUbSlot {
    pub open spec fn decode_valid_for(self, layout: PoolLayout, slot: nat) -> Option<UbEntry> {
        match self {
            RawUbSlot::Valid(ub) => {
                if ub.is_valid_for(layout, slot) { Some(ub) } else { None }
            }
            _ => None,
        }
    }
}

/// Keep the candidate with strictly greater `txg` (ties prefer existing `best`).
pub open spec fn pick_newer_ub(best: Option<UbEntry>, cand: Option<UbEntry>) -> Option<UbEntry> {
    match (best, cand) {
        (None, c) => c,
        (Some(b), None) => Some(b),
        (Some(b), Some(c)) => if c.txg > b.txg { Some(c) } else { Some(b) },
    }
}

/// Scan the first `count` slots of one uberblock ring (`0..count`).
#[verifier::opaque]
pub open spec fn spec_scan_one_ring(
    ring: Seq<RawUbSlot>,
    layout: PoolLayout,
    count: nat,
) -> Option<UbEntry>
    decreases count,
{
    if count == 0 || count > ring.len() {
        None
    } else {
        let prev = spec_scan_one_ring(ring, layout, (count - 1) as nat);
        let idx = (count - 1) as nat;
        let cand = ring[idx as int].decode_valid_for(layout, idx);
        pick_newer_ub(prev, cand)
    }
}

/// Mirror of `snapfs_core::uberblock::open_newest_uberblock` (without `min_txg`).
pub open spec fn spec_open_newest_uberblock(
    primary: Seq<RawUbSlot>,
    mirror: Seq<RawUbSlot>,
    layout: PoolLayout,
) -> Option<UbEntry> {
    let p_best = spec_scan_one_ring(primary, layout, UBERBLOCK_RING_SLOTS as nat);
    let m_best = spec_scan_one_ring(mirror, layout, UBERBLOCK_RING_SLOTS as nat);
    pick_newer_ub(p_best, m_best)
}

/// Result of `open_newest_uberblock` with rewind guard `min_txg`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpenUbResult {
    Ok(Option<UbEntry>),
    RewindRejected { found: Txg, min_txg: Txg },
}

/// Mirror of `open_newest_uberblock` including the `min_txg` rewind guard.
pub open spec fn spec_open_newest_uberblock_min_txg(
    primary: Seq<RawUbSlot>,
    mirror: Seq<RawUbSlot>,
    layout: PoolLayout,
    min_txg: Option<Txg>,
) -> OpenUbResult {
    let best = spec_open_newest_uberblock(primary, mirror, layout);
    match min_txg {
        None => OpenUbResult::Ok(best),
        Some(required) => {
            let found = match best {
                Some(ub) => ub.txg,
                None => 0u64,
            };
            if found < required {
                OpenUbResult::RewindRejected { found, min_txg: required }
            } else {
                OpenUbResult::Ok(best)
            }
        }
    }
}

/// Soundness of `spec_scan_one_ring`.
pub proof fn lemma_scan_one_ring_sound(
    ring: Seq<RawUbSlot>,
    layout: PoolLayout,
    count: nat,
)
    requires
        count <= ring.len(),
    ensures
        match spec_scan_one_ring(ring, layout, count) {
            None => forall|i: nat| i < count ==>
                (#[trigger] ring[i as int].decode_valid_for(layout, i)).is_none(),
            Some(best) => {
                (exists|i: nat| i < count
                    && (#[trigger] ring[i as int].decode_valid_for(layout, i)) == Some(best))
                    && (forall|i: nat| i < count ==> match #[trigger] ring[i as int].decode_valid_for(layout, i) {
                        Some(ub) => ub.txg <= best.txg,
                        None => true,
                    })
            }
        },
    decreases count,
{
    reveal(spec_scan_one_ring);
    if count > 0 {
        lemma_scan_one_ring_sound(ring, layout, (count - 1) as nat);
        let prev = spec_scan_one_ring(ring, layout, (count - 1) as nat);
        let idx = (count - 1) as nat;
        let cand = ring[idx as int].decode_valid_for(layout, idx);
        match pick_newer_ub(prev, cand) {
            None => {
                assert forall|i: nat| i < count
                    implies (#[trigger] ring[i as int].decode_valid_for(layout, i)).is_none()
                by {
                    if i == idx {
                        assert(cand.is_none());
                    }
                };
            }
            Some(best) => {
                if cand == Some(best) {
                    assert(idx < count && ring[idx as int].decode_valid_for(layout, idx) == Some(best));
                } else {
                    let iw = choose|i: nat|
                        i < idx && (#[trigger] ring[i as int].decode_valid_for(layout, i)) == Some(best);
                    assert(iw < count && ring[iw as int].decode_valid_for(layout, iw) == Some(best));
                }
                assert forall|i: nat| i < count
                    implies match #[trigger] ring[i as int].decode_valid_for(layout, i) {
                        Some(ub) => ub.txg <= best.txg,
                        None => true,
                    }
                by {
                    if i < idx {
                        match (prev, ring[i as int].decode_valid_for(layout, i)) {
                            (Some(pb), Some(ub)) => assert(ub.txg <= pb.txg && pb.txg <= best.txg),
                            (None, Some(_)) => assert(false),
                            (_, None) => {}
                        }
                    }
                };
            }
        }
    }
}

/// Soundness of `spec_open_newest_uberblock` over both 32-slot rings.
pub proof fn lemma_open_newest_uberblock_sound(
    primary: Seq<RawUbSlot>,
    mirror: Seq<RawUbSlot>,
    layout: PoolLayout,
)
    requires
        primary.len() == UBERBLOCK_RING_SLOTS as nat,
        mirror.len() == UBERBLOCK_RING_SLOTS as nat,
    ensures
        match spec_open_newest_uberblock(primary, mirror, layout) {
            None => {
                (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
                    (#[trigger] primary[i as int].decode_valid_for(layout, i)).is_none())
                && (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
                    (#[trigger] mirror[i as int].decode_valid_for(layout, i)).is_none())
            }
            Some(best) => {
                ((exists|i: nat| i < UBERBLOCK_RING_SLOTS as nat
                    && (#[trigger] primary[i as int].decode_valid_for(layout, i)) == Some(best))
                 || (exists|i: nat| i < UBERBLOCK_RING_SLOTS as nat
                    && (#[trigger] mirror[i as int].decode_valid_for(layout, i)) == Some(best)))
                && (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
                    match #[trigger] primary[i as int].decode_valid_for(layout, i) {
                        Some(ub) => ub.txg <= best.txg,
                        None => true,
                    })
                && (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
                    match #[trigger] mirror[i as int].decode_valid_for(layout, i) {
                        Some(ub) => ub.txg <= best.txg,
                        None => true,
                    })
            }
        },
{
    lemma_scan_one_ring_sound(primary, layout, UBERBLOCK_RING_SLOTS as nat);
    lemma_scan_one_ring_sound(mirror, layout, UBERBLOCK_RING_SLOTS as nat);
}

/// O(1) exact identification helper for `spec_open_newest_uberblock`.
pub proof fn lemma_open_newest_uberblock_eq(
    primary: Seq<RawUbSlot>,
    mirror: Seq<RawUbSlot>,
    layout: PoolLayout,
    target: UbEntry,
)
    requires
        primary.len() == UBERBLOCK_RING_SLOTS as nat,
        mirror.len() == UBERBLOCK_RING_SLOTS as nat,
        (exists|i: nat| i < UBERBLOCK_RING_SLOTS as nat
            && (#[trigger] primary[i as int].decode_valid_for(layout, i)) == Some(target))
        || (exists|i: nat| i < UBERBLOCK_RING_SLOTS as nat
            && (#[trigger] mirror[i as int].decode_valid_for(layout, i)) == Some(target)),
        forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] primary[i as int].decode_valid_for(layout, i) {
                Some(ub) => ub.txg < target.txg || ub == target,
                None => true,
            },
        forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] mirror[i as int].decode_valid_for(layout, i) {
                Some(ub) => ub.txg < target.txg || ub == target,
                None => true,
            },
    ensures
        spec_open_newest_uberblock(primary, mirror, layout) == Some(target),
{
    lemma_open_newest_uberblock_sound(primary, mirror, layout);
    match spec_open_newest_uberblock(primary, mirror, layout) {
        None => assert(false),
        Some(best) => {
            assert(target.txg <= best.txg);
            assert(best.txg < target.txg || best == target);
        }
    }
}

/// Rewind guard: rejects recovery whenever every valid slot is `< min_txg`.
pub proof fn lemma_open_newest_uberblock_rejects_rewind(
    primary: Seq<RawUbSlot>,
    mirror: Seq<RawUbSlot>,
    layout: PoolLayout,
    min_txg: Txg,
)
    requires
        primary.len() == UBERBLOCK_RING_SLOTS as nat,
        mirror.len() == UBERBLOCK_RING_SLOTS as nat,
        min_txg >= 1,
        forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] primary[i as int].decode_valid_for(layout, i) {
                Some(ub) => ub.txg < min_txg,
                None => true,
            },
        forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] mirror[i as int].decode_valid_for(layout, i) {
                Some(ub) => ub.txg < min_txg,
                None => true,
            },
    ensures
        match spec_open_newest_uberblock_min_txg(primary, mirror, layout, Some(min_txg)) {
            OpenUbResult::RewindRejected { .. } => true,
            _ => false,
        },
{
    lemma_open_newest_uberblock_sound(primary, mirror, layout);
}

// ---------------------------------------------------------------------------
// Section 3: Intent-log records, replay spec, locality & opaque helpers
// ---------------------------------------------------------------------------

/// Abstract logical intent-log record (header + payload footprint abstracted).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LogicalOp {
    pub seq: u64,
    pub txg: Txg,
    pub start_block: u64,
    pub len_blocks: u64,
    pub key: LogKey,
    pub op_id: u64,
}

impl LogicalOp {
    /// Block-level half-ring bound matching production's byte bound
    /// `enc_len <= ring_bytes / 2` for both even and odd `log_blocks`
    /// (e.g. `log_blocks = 5` accepts `len_blocks = 3`, since `3 * 2 = 6 <= 5 + 1`).
    pub open spec fn half_ring_ok(self, log_blocks: u64) -> bool {
        self.len_blocks >= 1
            && (self.len_blocks as nat) * 2 <= (log_blocks as nat) + 1
            && self.len_blocks <= log_blocks
    }

    /// Physical block content for part `part_idx` of this record.
    pub open spec fn block_at(self, part_idx: u64) -> RawLogBlock {
        RawLogBlock::Record {
            key: self.key,
            seq: self.seq,
            txg: self.txg,
            start_block: self.start_block,
            len_blocks: self.len_blocks,
            part_idx,
            op_id: self.op_id,
        }
    }

    /// Whether `slot` is occupied by any part `0..len_blocks` of this record.
    pub open spec fn occupies_slot(self, slot: u64, log_blocks: u64) -> bool {
        exists|j: u64| j < self.len_blocks && (#[trigger] ring_add(self.start_block, j, log_blocks)) == slot
    }
}

/// Raw physical state of one 4 KiB intent-log ring block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RawLogBlock {
    Zero,
    Torn,
    Record {
        key: LogKey,
        seq: u64,
        txg: Txg,
        start_block: u64,
        len_blocks: u64,
        part_idx: u64,
        op_id: u64,
    },
}

/// Reason why intent-log replay stopped (`intent_log_replay.rs`).
#[allow(inconsistent_fields)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReplayStopReason {
    RingExhausted,
    EndOfLog { block: u64 },
    MacMismatch { block: u64 },
    CorruptRecord { block: u64 },
    SeqGap { block: u64, expected: u64, found: u64 },
    StaleTxg { block: u64, found: Txg, min_txg: Txg },
}

/// Result of attempting to decode one record at `cursor_block`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DecodeStepResult {
    Decoded(LogicalOp),
    Stopped(ReplayStopReason),
}

pub open spec fn is_stopped(r: DecodeStepResult) -> bool {
    match r {
        DecodeStepResult::Stopped(_) => true,
        _ => false,
    }
}

/// Output of `spec_replay_from`.
pub struct ReplayResult {
    pub records: Seq<LogicalOp>,
    pub next_seq: u64,
    pub head_block: u64,
    pub replayed_blocks: u64,
    pub stop_reason: ReplayStopReason,
}

/// Check that continuation parts `from_part..op.len_blocks` match `op.block_at(j)`.
pub open spec fn spec_record_tail_matches(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    cursor_block: u64,
    op: LogicalOp,
    from_part: u64,
) -> bool
    decreases (if op.len_blocks > from_part { op.len_blocks - from_part } else { 0 }),
{
    if from_part >= op.len_blocks {
        true
    } else {
        let slot = ring_add(cursor_block, from_part, log_blocks);
        dur_log[slot as int] == op.block_at(from_part)
            && spec_record_tail_matches(dur_log, log_blocks, cursor_block, op, (from_part + 1) as u64)
    }
}

pub proof fn lemma_record_tail_matches_iff(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    cursor_block: u64,
    op: LogicalOp,
    from_part: u64,
)
    requires
        log_blocks > 0,
        dur_log.len() == log_blocks as nat,
    ensures
        spec_record_tail_matches(dur_log, log_blocks, cursor_block, op, from_part)
            <==> forall|j: u64|
                from_part <= j && j < op.len_blocks ==>
                    dur_log[ring_add(cursor_block, j, log_blocks) as int] == #[trigger] op.block_at(j),
    decreases (if op.len_blocks > from_part { op.len_blocks - from_part } else { 0 }),
{
    if from_part < op.len_blocks {
        lemma_record_tail_matches_iff(dur_log, log_blocks, cursor_block, op, (from_part + 1) as u64);
    }
}

/// Key/header/tail stopping predicate independent of `used_blocks` and `min_txg`.
/// Guarantees that advancing the checkpoint watermark (even under `!key_committed`)
/// or overwriting free slots with non-forging blocks never unblocks the free tail.
pub open spec fn spec_tail_blocked_at(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    log_key: LogKey,
    head: u64,
    expected_seq: u64,
) -> bool {
    match dur_log[head as int] {
        RawLogBlock::Zero | RawLogBlock::Torn => true,
        RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
            key != log_key
                || part_idx != 0
                || start_block != head
                || txg == 0
                || len_blocks == 0
                || (len_blocks as nat) * 2 > (m as nat) + 1
                || len_blocks > m
                || seq != expected_seq
                || !spec_record_tail_matches(
                    dur_log,
                    m,
                    head,
                    LogicalOp { seq, txg, start_block, len_blocks, key, op_id },
                    1,
                )
        }
    }
}

/// Single-step intent-log decoder mirroring `intent_log_replay.rs`.
pub open spec fn spec_decode_one_record(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    log_key: LogKey,
    cursor_block: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    effective_min_txg: Txg,
) -> DecodeStepResult {
    if replayed_blocks >= log_blocks {
        DecodeStepResult::Stopped(ReplayStopReason::RingExhausted)
    } else if cursor_block >= log_blocks || dur_log.len() != log_blocks as nat || expected_seq == u64::MAX {
        DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
    } else {
        let remaining = (log_blocks - replayed_blocks) as u64;
        match dur_log[cursor_block as int] {
            RawLogBlock::Zero => {
                DecodeStepResult::Stopped(ReplayStopReason::EndOfLog { block: cursor_block })
            }
            RawLogBlock::Torn => {
                DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
            }
            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                if log_key == 0 || key != log_key {
                    DecodeStepResult::Stopped(ReplayStopReason::MacMismatch { block: cursor_block })
                } else if part_idx != 0 || start_block != cursor_block || txg == 0 {
                    DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
                } else if len_blocks == 0 || (len_blocks as nat) * 2 > (log_blocks as nat) + 1 || len_blocks > remaining {
                    DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
                } else {
                    let cand = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                    if !spec_record_tail_matches(dur_log, log_blocks, cursor_block, cand, 1) {
                        DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
                    } else if seq != expected_seq {
                        DecodeStepResult::Stopped(ReplayStopReason::SeqGap {
                            block: cursor_block,
                            expected: expected_seq,
                            found: seq,
                        })
                    } else if txg < effective_min_txg {
                        DecodeStepResult::Stopped(ReplayStopReason::StaleTxg {
                            block: cursor_block,
                            found: txg,
                            min_txg: effective_min_txg,
                        })
                    } else {
                        DecodeStepResult::Decoded(cand)
                    }
                }
            }
        }
    }
}

pub proof fn lemma_tail_blocked_implies_stopped(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    log_key: LogKey,
    head: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    min_txg: Txg,
)
    requires
        m > 0,
        head < m,
        dur_log.len() == m as nat,
        spec_tail_blocked_at(dur_log, m, log_key, head, expected_seq),
    ensures
        is_stopped(spec_decode_one_record(dur_log, m, log_key, head, expected_seq, replayed_blocks, min_txg)),
{
}

/// Recursive circular intent-log replay from `(cursor_block, expected_seq)`.
pub open spec fn spec_replay_from(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    log_key: LogKey,
    cursor_block: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    effective_min_txg: Txg,
) -> ReplayResult
    decreases (if log_blocks > replayed_blocks { log_blocks - replayed_blocks } else { 0 }),
{
    match spec_decode_one_record(
        dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
    ) {
        DecodeStepResult::Stopped(reason) => ReplayResult {
            records: Seq::empty(),
            next_seq: expected_seq,
            head_block: cursor_block,
            replayed_blocks,
            stop_reason: reason,
        },
        DecodeStepResult::Decoded(op) => {
            let next_cursor = ring_add(cursor_block, op.len_blocks, log_blocks);
            let next_replayed = (replayed_blocks + op.len_blocks) as u64;
            let next_seq = (expected_seq + 1) as u64;
            let tail = spec_replay_from(
                dur_log, log_blocks, log_key, next_cursor, next_seq, next_replayed, op.txg,
            );
            ReplayResult {
                records: seq![op] + tail.records,
                next_seq: tail.next_seq,
                head_block: tail.head_block,
                replayed_blocks: tail.replayed_blocks,
                stop_reason: tail.stop_reason,
            }
        }
    }
}

pub open spec fn spec_replay_intent_log(
    dur_log: Seq<RawLogBlock>,
    layout: PoolLayout,
    ub: UbEntry,
) -> ReplayResult {
    spec_replay_from(dur_log, layout.log_blocks, ub.log_key, ub.log_head_block, ub.log_replay_from, 0, 1)
}

/// Soundness of `spec_replay_from`: bounds, consecutive `seq`, monotonic `txg`.
pub proof fn lemma_replay_from_sound(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    log_key: LogKey,
    cursor_block: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    effective_min_txg: Txg,
)
    requires
        log_blocks > 0,
        replayed_blocks <= log_blocks,
        cursor_block < log_blocks,
        dur_log.len() == log_blocks as nat,
    ensures
        ({
            let r = spec_replay_from(
                dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
            );
            r.replayed_blocks >= replayed_blocks
                && r.replayed_blocks <= log_blocks
                && r.head_block < log_blocks
                && (expected_seq as nat) + r.records.len() == (r.next_seq as nat)
                && (r.records.len() as nat) <= (r.replayed_blocks - replayed_blocks) as nat
                && (forall|i: int| 0 <= i && i < r.records.len() ==> {
                    let rec = #[trigger] r.records[i];
                    rec.seq as nat == (expected_seq as nat) + (i as nat)
                        && rec.key == log_key
                        && rec.txg >= effective_min_txg
                        && rec.half_ring_ok(log_blocks)
                })
        }),
    decreases (if log_blocks > replayed_blocks { log_blocks - replayed_blocks } else { 0 }),
{
    match spec_decode_one_record(
        dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
    ) {
        DecodeStepResult::Stopped(_) => {}
        DecodeStepResult::Decoded(op) => {
            let next_cursor = ring_add(cursor_block, op.len_blocks, log_blocks);
            let next_replayed = (replayed_blocks + op.len_blocks) as u64;
            let next_seq = (expected_seq + 1) as u64;
            lemma_ring_add_eval(cursor_block, op.len_blocks, log_blocks);
            lemma_replay_from_sound(
                dur_log, log_blocks, log_key, next_cursor, next_seq, next_replayed, op.txg,
            );
        }
    }
}

/// Stopping-point locality: any modification strictly outside `cursor_block`
/// (and its tail if matching `log_key`) cannot alter a `Stopped` decode result.
pub proof fn lemma_replay_ignores_after_first_invalid(
    log1: Seq<RawLogBlock>,
    log2: Seq<RawLogBlock>,
    log_blocks: u64,
    log_key: LogKey,
    cursor_block: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    effective_min_txg: Txg,
)
    requires
        log_blocks > 0,
        log1.len() == log_blocks as nat,
        log2.len() == log_blocks as nat,
        cursor_block < log_blocks,
        is_stopped(spec_decode_one_record(
            log1, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
        )),
        log1[cursor_block as int] == log2[cursor_block as int],
        match log1[cursor_block as int] {
            RawLogBlock::Zero | RawLogBlock::Torn => true,
            RawLogBlock::Record { key, len_blocks, .. } => {
                len_blocks == 0
                    || (len_blocks as nat) * 2 > (log_blocks as nat) + 1
                    || log_key == 0
                    || key != log_key
                    || (forall|j: u64| 1 <= j && j < len_blocks ==>
                        log1[(#[trigger] ring_add(cursor_block, j, log_blocks)) as int]
                            == log2[ring_add(cursor_block, j, log_blocks) as int])
            }
        },
    ensures
        spec_replay_from(
            log1, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
        ).records =~= Seq::<LogicalOp>::empty(),
        spec_replay_from(
            log2, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
        ).records =~= Seq::<LogicalOp>::empty(),
        spec_replay_from(
            log1, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
        ).stop_reason
            == spec_replay_from(
                log2, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
            ).stop_reason,
{
    match log1[cursor_block as int] {
        RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
            if log_key != 0 && key == log_key && len_blocks > 0 && (len_blocks as nat) * 2 <= (log_blocks as nat) + 1 {
                let cand = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                lemma_record_tail_matches_iff(log1, log_blocks, cursor_block, cand, 1);
                lemma_record_tail_matches_iff(log2, log_blocks, cursor_block, cand, 1);
            }
        }
        _ => {}
    }
}

/// Sum of `len_blocks` across `ops[lo..hi]` (opaque to prevent Z3 matching loops).
#[verifier::opaque]
pub open spec fn sum_len_blocks(ops: Seq<LogicalOp>, lo: int, hi: int) -> nat
    decreases (if hi > lo { hi - lo } else { 0 }),
{
    if lo < 0 || hi <= lo || hi > ops.len() {
        0
    } else {
        (ops[hi - 1].len_blocks as nat) + sum_len_blocks(ops, lo, hi - 1)
    }
}

pub proof fn lemma_sum_len_blocks_empty(ops: Seq<LogicalOp>, lo: int, hi: int)
    requires
        hi <= lo || lo < 0 || hi > ops.len(),
    ensures
        sum_len_blocks(ops, lo, hi) == 0,
{
    reveal(sum_len_blocks);
}

pub proof fn lemma_sum_len_blocks_single(ops: Seq<LogicalOp>, i: int)
    requires
        0 <= i,
        i < ops.len(),
    ensures
        sum_len_blocks(ops, i, i + 1) == ops[i].len_blocks as nat,
{
    reveal(sum_len_blocks);
    lemma_sum_len_blocks_empty(ops, i, i);
}

pub proof fn lemma_sum_len_blocks_split(ops: Seq<LogicalOp>, lo: int, mid: int, hi: int)
    requires
        0 <= lo,
        lo <= mid,
        mid <= hi,
        hi <= ops.len(),
    ensures
        sum_len_blocks(ops, lo, hi) == sum_len_blocks(ops, lo, mid) + sum_len_blocks(ops, mid, hi),
    decreases hi - mid,
{
    reveal(sum_len_blocks);
    if mid < hi {
        lemma_sum_len_blocks_split(ops, lo, mid, hi - 1);
    }
}

pub proof fn lemma_sum_len_blocks_ext(a: Seq<LogicalOp>, b: Seq<LogicalOp>, lo: int, hi: int)
    requires
        0 <= lo,
        lo <= hi,
        hi <= a.len(),
        hi <= b.len(),
        forall|i: int| lo <= i && i < hi ==> a[i] == b[i],
    ensures
        sum_len_blocks(a, lo, hi) == sum_len_blocks(b, lo, hi),
    decreases hi - lo,
{
    reveal(sum_len_blocks);
    if lo < hi {
        lemma_sum_len_blocks_ext(a, b, lo, hi - 1);
    }
}

pub proof fn lemma_sum_len_blocks_shift(a: Seq<LogicalOp>, b: Seq<LogicalOp>, lo: int, hi: int)
    requires
        1 <= lo,
        lo <= hi,
        hi <= a.len(),
        hi - 1 <= b.len(),
        forall|i: int| lo <= i && i < hi ==> a[i] == b[i - 1],
    ensures
        sum_len_blocks(a, lo, hi) == sum_len_blocks(b, lo - 1, hi - 1),
    decreases hi - lo,
{
    reveal(sum_len_blocks);
    if lo < hi {
        lemma_sum_len_blocks_shift(a, b, lo, hi - 1);
    }
}

pub proof fn lemma_sum_len_blocks_subrange(ops: Seq<LogicalOp>, lo: int, hi: int)
    requires
        0 <= lo,
        lo <= hi,
        hi <= ops.len(),
    ensures
        sum_len_blocks(ops.subrange(lo, hi), 0, hi - lo) == sum_len_blocks(ops, lo, hi),
    decreases hi - lo,
{
    reveal(sum_len_blocks);
    if lo < hi {
        lemma_sum_len_blocks_ext(ops.subrange(lo, hi), ops.subrange(lo, hi - 1), 0, hi - lo - 1);
        lemma_sum_len_blocks_subrange(ops, lo, hi - 1);
    }
}

/// Concatenation identity for `sum_len_blocks(a + b, 0, len)`.
pub proof fn lemma_sum_len_blocks_concat(a: Seq<LogicalOp>, b: Seq<LogicalOp>, lo: int)
    requires
        0 <= lo,
        lo <= a.len(),
    ensures
        sum_len_blocks(a + b, lo, (a + b).len() as int)
            == sum_len_blocks(a, lo, a.len() as int) + sum_len_blocks(b, 0, b.len() as int),
{
    let ab = a + b;
    lemma_sum_len_blocks_split(ab, lo, a.len() as int, ab.len() as int);
    lemma_sum_len_blocks_ext(ab, a, lo, a.len() as int);
    assert(ab.subrange(a.len() as int, ab.len() as int) =~= b);
    lemma_sum_len_blocks_subrange(ab, a.len() as int, ab.len() as int);
}

/// Exact block-count conservation for `spec_replay_from`.
pub proof fn lemma_replay_from_blocks_eq_sum(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    log_key: LogKey,
    cursor_block: u64,
    expected_seq: u64,
    replayed_blocks: u64,
    effective_min_txg: Txg,
)
    requires
        log_blocks > 0,
        replayed_blocks <= log_blocks,
        cursor_block < log_blocks,
        dur_log.len() == log_blocks as nat,
    ensures
        ({
            let r = spec_replay_from(
                dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
            );
            (r.replayed_blocks - replayed_blocks) as nat
                == sum_len_blocks(r.records, 0, r.records.len() as int)
                && r.head_block
                    == ring_add(cursor_block, (r.replayed_blocks - replayed_blocks) as u64, log_blocks)
        }),
    decreases (if log_blocks > replayed_blocks { log_blocks - replayed_blocks } else { 0 }),
{
    let r = spec_replay_from(
        dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
    );
    match spec_decode_one_record(
        dur_log, log_blocks, log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
    ) {
        DecodeStepResult::Stopped(_) => {
            lemma_sum_len_blocks_empty(r.records, 0, 0);
            lemma_ring_add_eval(cursor_block, 0, log_blocks);
        }
        DecodeStepResult::Decoded(op) => {
            let next_cursor = ring_add(cursor_block, op.len_blocks, log_blocks);
            let next_replayed = (replayed_blocks + op.len_blocks) as u64;
            let next_seq = (expected_seq + 1) as u64;
            lemma_ring_add_eval(cursor_block, op.len_blocks, log_blocks);
            lemma_replay_from_sound(
                dur_log, log_blocks, log_key, next_cursor, next_seq, next_replayed, op.txg,
            );
            lemma_replay_from_blocks_eq_sum(
                dur_log, log_blocks, log_key, next_cursor, next_seq, next_replayed, op.txg,
            );
            let tail = spec_replay_from(
                dur_log, log_blocks, log_key, next_cursor, next_seq, next_replayed, op.txg,
            );
            assert(r.records =~= seq![op] + tail.records);
            lemma_sum_len_blocks_split(r.records, 0, 1, r.records.len() as int);
            lemma_sum_len_blocks_single(r.records, 0);
            lemma_sum_len_blocks_shift(r.records, tail.records, 1, r.records.len() as int);
            lemma_ring_add_assoc(
                cursor_block,
                op.len_blocks,
                (tail.replayed_blocks - next_replayed) as u64,
                log_blocks,
            );
        }
    }
}

/// Opaque monotonic non-decreasing TXG predicate (avoids quadratic pair triggers).
#[verifier::opaque]
pub open spec fn ops_txg_mono(ops: Seq<LogicalOp>) -> bool {
    forall|i: int, j: int|
        0 <= i && i < j && j < ops.len() ==>
            (#[trigger] ops[i]).txg <= (#[trigger] ops[j]).txg
}

pub proof fn lemma_ops_txg_mono_empty(ops: Seq<LogicalOp>)
    requires ops.len() == 0,
    ensures ops_txg_mono(ops),
{
    reveal(ops_txg_mono);
}

pub proof fn lemma_ops_txg_mono_get(ops: Seq<LogicalOp>, i: int, j: int)
    requires ops_txg_mono(ops), 0 <= i, i <= j, j < ops.len(),
    ensures ops[i].txg <= ops[j].txg,
{
    reveal(ops_txg_mono);
}

pub proof fn lemma_ops_txg_mono_concat_const(ops: Seq<LogicalOp>, extra: Seq<LogicalOp>, t: Txg)
    requires
        ops_txg_mono(ops),
        forall|i: int| 0 <= i && i < ops.len() ==> (#[trigger] ops[i]).txg <= t,
        forall|j: int| 0 <= j && j < extra.len() ==> (#[trigger] extra[j]).txg == t,
    ensures
        ops_txg_mono(ops + extra),
{
    reveal(ops_txg_mono);
}

/// Range-scoped monotonic TXGs (opaque).
#[verifier::opaque]
pub open spec fn ops_txg_mono_range(ops: Seq<LogicalOp>, lo: int, hi: int) -> bool {
    forall|i: int, j: int|
        lo <= i && i < j && j < hi ==>
            (#[trigger] ops[i]).txg <= (#[trigger] ops[j]).txg
}

pub proof fn lemma_ops_txg_mono_range_get(ops: Seq<LogicalOp>, lo: int, hi: int, i: int, j: int)
    requires ops_txg_mono_range(ops, lo, hi), lo <= i, i <= j, j < hi,
    ensures ops[i].txg <= ops[j].txg,
{
    reveal(ops_txg_mono_range);
}

pub proof fn lemma_ops_txg_mono_range_narrow(ops: Seq<LogicalOp>, lo1: int, hi1: int, lo2: int, hi2: int)
    requires ops_txg_mono_range(ops, lo1, hi1), lo1 <= lo2, hi2 <= hi1,
    ensures ops_txg_mono_range(ops, lo2, hi2),
{
    reveal(ops_txg_mono_range);
}

pub proof fn lemma_ops_txg_mono_to_range(ops: Seq<LogicalOp>, lo: int, hi: int)
    requires ops_txg_mono(ops), 0 <= lo, hi <= ops.len(),
    ensures ops_txg_mono_range(ops, lo, hi),
{
    reveal(ops_txg_mono);
    reveal(ops_txg_mono_range);
}

/// Contiguous placement of `ops[lo..hi]` starting at `base_head`.
pub open spec fn ops_placed_contiguously(
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    log_blocks: u64,
    base_head: u64,
    log_key: LogKey,
    min_txg: Txg,
) -> bool {
    (forall|i: int| lo <= i && i < hi ==> {
        let op = #[trigger] ops[i];
        let offset = sum_len_blocks(ops, lo, i);
        op.seq as nat == i as nat
            && op.txg >= 1
            && op.txg >= min_txg
            && op.key == log_key
            && op.half_ring_ok(log_blocks)
            && op.start_block == ring_add(base_head, offset as u64, log_blocks)
            && op.start_block < log_blocks
    })
    && ops_txg_mono_range(ops, lo, hi)
}

/// Every block of `ops[lo..hi]` is durably present in `dur_log`.
pub open spec fn ops_durable_in_log(
    dur_log: Seq<RawLogBlock>,
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    log_blocks: u64,
) -> bool {
    forall|i: int, j: u64|
        lo <= i && i < hi && j < ops[i].len_blocks ==>
            dur_log[ring_add(ops[i].start_block, j, log_blocks) as int]
                == #[trigger] ops[i].block_at(j)
}

/// True iff every block of `op` is durably present in `dur_log`.
pub open spec fn op_durable(dur_log: Seq<RawLogBlock>, m: u64, op: LogicalOp) -> bool {
    forall|j: u64| j < op.len_blocks ==>
        dur_log[ring_add(op.start_block, j, m) as int] == #[trigger] op.block_at(j)
}

/// Well-formedness of a coalesced `append_group` placed at `base_head` with `first_seq`.
pub open spec fn group_wf(
    group: Seq<LogicalOp>,
    m: u64,
    base_head: u64,
    first_seq: u64,
    txg: Txg,
    key: LogKey,
    used_blocks: u64,
) -> bool {
    group.len() >= 1
        && (first_seq as nat) + group.len() < u64::MAX as nat
        && (used_blocks as nat) + sum_len_blocks(group, 0, group.len() as int) <= m as nat
        && (forall|i: int| 0 <= i && i < group.len() ==> {
            let op = #[trigger] group[i];
            let off = sum_len_blocks(group, 0, i);
            op.seq as nat == (first_seq as nat) + (i as nat)
                && op.txg == txg
                && op.key == key
                && op.half_ring_ok(m)
                && op.start_block == ring_add(base_head, off as u64, m)
                && op.start_block < m
        })
}

/// Disjointness: two distinct positions within `[0, total_len)` starting at `base_head`
/// map to distinct ring slots.
pub proof fn lemma_group_slot_unique(
    group: Seq<LogicalOp>,
    m: u64,
    base_head: u64,
    first_seq: u64,
    txg: Txg,
    key: LogKey,
    used_blocks: u64,
    i1: int,
    j1: u64,
    i2: int,
    j2: u64,
)
    requires
        m > 0,
        base_head < m,
        group_wf(group, m, base_head, first_seq, txg, key, used_blocks),
        0 <= i1,
        i1 < group.len(),
        j1 < group[i1].len_blocks,
        0 <= i2,
        i2 < group.len(),
        j2 < group[i2].len_blocks,
        ring_add(group[i1].start_block, j1, m) == ring_add(group[i2].start_block, j2, m),
    ensures
        i1 == i2 && j1 == j2,
{
    let n = group.len() as int;
    let o1 = sum_len_blocks(group, 0, i1);
    let o2 = sum_len_blocks(group, 0, i2);
    lemma_sum_len_blocks_split(group, 0, i1, n);
    lemma_sum_len_blocks_split(group, i1, i1 + 1, n);
    lemma_sum_len_blocks_single(group, i1);
    lemma_sum_len_blocks_split(group, 0, i2, n);
    lemma_sum_len_blocks_split(group, i2, i2 + 1, n);
    lemma_sum_len_blocks_single(group, i2);
    lemma_ring_add_assoc(base_head, o1 as u64, j1, m);
    lemma_ring_add_assoc(base_head, o2 as u64, j2, m);
    lemma_ring_add_inj(base_head, (o1 + j1 as nat) as u64, (o2 + j2 as nat) as u64, m);
    assert(o1 + j1 as nat == o2 + j2 as nat);
    if i1 < i2 {
        lemma_sum_len_blocks_split(group, i1, i1 + 1, i2);
        lemma_sum_len_blocks_split(group, 0, i1, i2);
        assert(o1 + group[i1].len_blocks as nat <= o2);
        assert(false);
    } else if i2 < i1 {
        lemma_sum_len_blocks_split(group, i2, i2 + 1, i1);
        lemma_sum_len_blocks_split(group, 0, i2, i1);
        assert(o2 + group[i2].len_blocks as nat <= o1);
        assert(false);
    }
}

/// Disjointness: no slot of a valid pending group overlaps any active record slot
/// in `ops[lo..hi]`.
pub proof fn lemma_group_slots_disjoint_from_active(
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    m: u64,
    base_head: u64,
    log_key: LogKey,
    write_head: u64,
    group: Seq<LogicalOp>,
    first_seq: u64,
    txg: Txg,
    used: u64,
    gi: int,
    gj: u64,
)
    requires
        m > 0,
        base_head < m,
        write_head < m,
        0 <= lo,
        lo <= hi,
        hi <= ops.len(),
        used as nat == sum_len_blocks(ops, lo, hi),
        write_head == ring_add(base_head, used, m),
        ops_placed_contiguously(ops, lo, hi, m, base_head, log_key, 1),
        group_wf(group, m, write_head, first_seq, txg, log_key, used),
        0 <= gi,
        gi < group.len(),
        gj < group[gi].len_blocks,
    ensures
        forall|i: int| lo <= i && i < hi ==>
            !(#[trigger] ops[i]).occupies_slot(ring_add(group[gi].start_block, gj, m), m),
{
    let n = group.len() as int;
    let go = sum_len_blocks(group, 0, gi);
    lemma_sum_len_blocks_split(group, 0, gi, n);
    lemma_sum_len_blocks_split(group, gi, gi + 1, n);
    lemma_sum_len_blocks_single(group, gi);
    let g_rel = (go + gj as nat) as u64;
    let target = ring_add(group[gi].start_block, gj, m);
    lemma_ring_add_assoc(write_head, go as u64, gj, m);
    lemma_ring_add_assoc(base_head, used, g_rel, m);
    assert(target == ring_add(base_head, (used + g_rel) as u64, m));
    assert forall|i: int| lo <= i && i < hi
        implies !(#[trigger] ops[i]).occupies_slot(target, m)
    by {
        if ops[i].occupies_slot(target, m) {
            let k = choose|k: u64|
                k < ops[i].len_blocks && (#[trigger] ring_add(ops[i].start_block, k, m)) == target;
            let off_i = sum_len_blocks(ops, lo, i);
            lemma_sum_len_blocks_split(ops, lo, i, hi);
            lemma_sum_len_blocks_split(ops, i, i + 1, hi);
            lemma_sum_len_blocks_single(ops, i);
            lemma_ring_add_assoc(base_head, off_i as u64, k, m);
            lemma_ring_add_inj(base_head, (off_i + k as nat) as u64, (used + g_rel) as u64, m);
            assert(false);
        }
    };
}

/// Exact replay of a durable contiguous prefix `ops[lo..hi]` followed by a
/// stopping boundary at `write_head` (or full ring exhaustion).
#[verifier::spinoff_prover]
pub proof fn lemma_replay_exact_prefix(
    dur_log: Seq<RawLogBlock>,
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    log_blocks: u64,
    log_key: LogKey,
    base_head: u64,
    replayed_so_far: u64,
    effective_min_txg: Txg,
)
    requires
        log_blocks > 0,
        log_key != 0,
        base_head < log_blocks,
        dur_log.len() == log_blocks as nat,
        0 <= lo,
        lo <= hi,
        hi <= ops.len(),
        hi < u64::MAX as int,
        (replayed_so_far as nat) + sum_len_blocks(ops, lo, hi) <= log_blocks as nat,
        ops_placed_contiguously(ops, lo, hi, log_blocks, base_head, log_key, effective_min_txg),
        ops_durable_in_log(dur_log, ops, lo, hi, log_blocks),
        ({
            let used = sum_len_blocks(ops, lo, hi);
            let total_replayed = (replayed_so_far as nat + used) as u64;
            let stop_head = ring_add(base_head, used as u64, log_blocks);
            let stop_min_txg = if hi > lo { ops[hi - 1].txg } else { effective_min_txg };
            is_stopped(spec_decode_one_record(
                dur_log, log_blocks, log_key, stop_head, hi as u64, total_replayed, stop_min_txg,
            ))
        }),
    ensures
        spec_replay_from(
            dur_log, log_blocks, log_key, base_head, lo as u64, replayed_so_far, effective_min_txg,
        ).records =~= ops.subrange(lo, hi),
    decreases hi - lo,
{
    if lo == hi {
        lemma_sum_len_blocks_empty(ops, lo, hi);
        lemma_ring_add_eval(base_head, 0, log_blocks);
        assert(ops.subrange(lo, hi) =~= Seq::<LogicalOp>::empty());
    } else {
        let op = ops[lo];
        lemma_sum_len_blocks_empty(ops, lo, lo);
        lemma_ring_add_eval(base_head, 0, log_blocks);
        assert(op.start_block == base_head);
        assert(ops[lo].block_at(0) == op.block_at(0));
        assert(dur_log[base_head as int] == op.block_at(0));
        lemma_sum_len_blocks_split(ops, lo, lo + 1, hi);
        lemma_sum_len_blocks_single(ops, lo);
        assert forall|j: u64| 1 <= j && j < op.len_blocks
            implies dur_log[ring_add(base_head, j, log_blocks) as int] == #[trigger] op.block_at(j)
        by {
            assert(ops[lo].block_at(j) == op.block_at(j));
        };
        lemma_record_tail_matches_iff(dur_log, log_blocks, base_head, op, 1);
        assert(spec_decode_one_record(
            dur_log, log_blocks, log_key, base_head, lo as u64, replayed_so_far, effective_min_txg,
        ) == DecodeStepResult::Decoded(op));

        let next_head = ring_add(base_head, op.len_blocks, log_blocks);
        let next_replayed = (replayed_so_far + op.len_blocks) as u64;
        lemma_ring_add_eval(base_head, op.len_blocks, log_blocks);

        assert forall|i: int| lo + 1 <= i && i < hi implies {
            let rec = #[trigger] ops[i];
            let offset = sum_len_blocks(ops, lo + 1, i);
            rec.seq as nat == i as nat
                && rec.txg >= 1
                && rec.txg >= op.txg
                && rec.key == log_key
                && rec.half_ring_ok(log_blocks)
                && rec.start_block == ring_add(next_head, offset as u64, log_blocks)
                && rec.start_block < log_blocks
        } by {
            let off_tail = sum_len_blocks(ops, lo + 1, i);
            lemma_sum_len_blocks_split(ops, lo, lo + 1, i);
            lemma_sum_len_blocks_split(ops, lo + 1, i, hi);
            lemma_ring_add_assoc(base_head, op.len_blocks, off_tail as u64, log_blocks);
            lemma_ops_txg_mono_range_get(ops, lo, hi, lo, i);
        };
        lemma_ops_txg_mono_range_narrow(ops, lo, hi, lo + 1, hi);
        let used_tail = sum_len_blocks(ops, lo + 1, hi);
        lemma_ring_add_assoc(base_head, op.len_blocks, used_tail as u64, log_blocks);
        lemma_replay_exact_prefix(
            dur_log, ops, lo + 1, hi, log_blocks, log_key, next_head, next_replayed, op.txg,
        );
        assert(seq![op] + ops.subrange(lo + 1, hi) =~= ops.subrange(lo, hi));
    }
}

// ---------------------------------------------------------------------------
// Section 4: Disk helpers, unified state machine (`Step`, `next`, `reachable`)
// ---------------------------------------------------------------------------

/// Write all blocks of `group` cleanly into `dur_log` (used by `FlushLogAppend`).
pub open spec fn write_group_dur_log(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    group: Seq<LogicalOp>,
) -> Seq<RawLogBlock>
    decreases group.len(),
{
    if group.len() == 0 {
        dur_log
    } else {
        let prev = write_group_dur_log(dur_log, m, group.subrange(0, group.len() - 1));
        write_op_dur_log(prev, m, group[group.len() - 1], group[group.len() - 1].len_blocks)
    }
}

pub open spec fn write_op_dur_log(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    op: LogicalOp,
    count: u64,
) -> Seq<RawLogBlock>
    decreases count,
{
    if count == 0 {
        dur_log
    } else {
        let j = (count - 1) as u64;
        write_op_dur_log(dur_log, m, op, j).update(ring_add(op.start_block, j, m) as int, op.block_at(j))
    }
}

/// Apply an arbitrary per-block crash mask (`persisted_slots`, `torn_slots`) to a group.
pub open spec fn apply_op_crash_mask(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    op: LogicalOp,
    persisted: Set<nat>,
    torn: Set<nat>,
    count: u64,
) -> Seq<RawLogBlock>
    decreases count,
{
    if count == 0 {
        dur_log
    } else {
        let j = (count - 1) as u64;
        let slot = ring_add(op.start_block, j, m) as nat;
        let prev = apply_op_crash_mask(dur_log, m, op, persisted, torn, j);
        if torn.contains(slot) {
            prev.update(slot as int, RawLogBlock::Torn)
        } else if persisted.contains(slot) {
            prev.update(slot as int, op.block_at(j))
        } else {
            prev
        }
    }
}

pub open spec fn apply_group_crash_mask(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    group: Seq<LogicalOp>,
    persisted: Set<nat>,
    torn: Set<nat>,
) -> Seq<RawLogBlock>
    decreases group.len(),
{
    if group.len() == 0 {
        dur_log
    } else {
        let prev = apply_group_crash_mask(dur_log, m, group.subrange(0, group.len() - 1), persisted, torn);
        let op = group[group.len() - 1];
        apply_op_crash_mask(prev, m, op, persisted, torn, op.len_blocks)
    }
}

/// Apply an arbitrary per-block zeroing subset (`zero_slots`) on crash during `ZeroingRing`.
pub open spec fn apply_zero_crash_mask(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    zero_slots: Set<nat>,
    count: u64,
) -> Seq<RawLogBlock>
    decreases count,
{
    if count == 0 {
        dur_log
    } else {
        let slot = (count - 1) as nat;
        let prev = apply_zero_crash_mask(dur_log, m, zero_slots, (count - 1) as u64);
        if zero_slots.contains(slot) {
            prev.update(slot as int, RawLogBlock::Zero)
        } else {
            prev
        }
    }
}

pub open spec fn apply_ub_crash(
    old_slot: RawUbSlot,
    buf: Map<nat, RawUbSlot>,
    slot: nat,
    flush: bool,
    tear: bool,
) -> RawUbSlot {
    if !buf.contains_key(slot) {
        old_slot
    } else if tear {
        RawUbSlot::Torn
    } else if flush {
        buf[slot]
    } else {
        old_slot
    }
}

pub open spec fn all_zero_log(m: u64) -> Seq<RawLogBlock> {
    Seq::new(m as nat, |_i: int| RawLogBlock::Zero)
}

pub open spec fn is_all_zero_log(dur_log: Seq<RawLogBlock>, m: u64) -> bool {
    forall|sl: int| 0 <= sl && sl < m as int ==> (#[trigger] dur_log[sl]) == RawLogBlock::Zero
}

pub open spec fn is_non_forging_block(b: RawLogBlock, active_key: LogKey) -> bool {
    match b {
        RawLogBlock::Zero | RawLogBlock::Torn => true,
        RawLogBlock::Record { key, .. } => key != active_key,
    }
}

pub open spec fn insert_block_key(keys: Set<LogKey>, b: RawLogBlock) -> Set<LogKey> {
    match b {
        RawLogBlock::Record { key, .. } => keys.insert(key),
        _ => keys,
    }
}

/// Largest prefix length `k <= group.len()` such that `group[0..k]` are all durable.
pub open spec fn spec_persisted_group_prefix(
    group: Seq<LogicalOp>,
    dur_log: Seq<RawLogBlock>,
    m: u64,
    from: nat,
) -> nat
    decreases (if group.len() > from { group.len() - from } else { 0 }),
{
    if from >= group.len() {
        0
    } else if op_durable(dur_log, m, group[from as int]) {
        1 + spec_persisted_group_prefix(group, dur_log, m, from + 1)
    } else {
        0
    }
}

pub proof fn lemma_persisted_prefix_sound(
    group: Seq<LogicalOp>,
    dur_log: Seq<RawLogBlock>,
    m: u64,
    from: nat,
)
    requires
        from <= group.len(),
    ensures
        ({
            let k = spec_persisted_group_prefix(group, dur_log, m, from);
            from + k <= group.len()
                && (forall|i: int| from as int <= i && i < (from + k) as int ==>
                    op_durable(dur_log, m, #[trigger] group[i]))
                && (from + k < group.len() ==> !op_durable(dur_log, m, group[(from + k) as int]))
        }),
    decreases (if group.len() > from { group.len() - from } else { 0 }),
{
    if from < group.len() && op_durable(dur_log, m, group[from as int]) {
        lemma_persisted_prefix_sound(group, dur_log, m, from + 1);
    }
}

pub proof fn lemma_write_op_dur_log_spec(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    op: LogicalOp,
    count: u64,
    s: u64,
)
    requires
        m > 0,
        op.start_block < m,
        dur_log.len() == m as nat,
        count <= op.len_blocks,
        op.len_blocks <= m,
        s < m,
    ensures
        ({
            let out = write_op_dur_log(dur_log, m, op, count);
            out.len() == m as nat
                && (forall|j: u64| j < count && ring_add(op.start_block, j, m) == s ==>
                    out[s as int] == #[trigger] op.block_at(j))
                && ((forall|j: u64| j < count ==> ring_add(op.start_block, j, m) != s)
                    ==> out[s as int] == dur_log[s as int])
        }),
    decreases count,
{
    if count > 0 {
        let j_last = (count - 1) as u64;
        lemma_write_op_dur_log_spec(dur_log, m, op, j_last, s);
        if ring_add(op.start_block, j_last, m) == s {
            assert forall|j: u64| j < j_last implies ring_add(op.start_block, j, m) != s by {
                if ring_add(op.start_block, j, m) == s {
                    lemma_ring_add_inj(op.start_block, j, j_last, m);
                    assert(false);
                }
            };
        }
    }
}

pub proof fn lemma_apply_op_crash_mask_spec(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    op: LogicalOp,
    persisted: Set<nat>,
    torn: Set<nat>,
    count: u64,
    s: u64,
)
    requires
        m > 0,
        op.start_block < m,
        dur_log.len() == m as nat,
        count <= op.len_blocks,
        op.len_blocks <= m,
        s < m,
    ensures
        ({
            let out = apply_op_crash_mask(dur_log, m, op, persisted, torn, count);
            out.len() == m as nat
                && (forall|j: u64| j < count && (#[trigger] ring_add(op.start_block, j, m)) == s ==>
                    out[s as int] == (if torn.contains(s as nat) {
                        RawLogBlock::Torn
                    } else if persisted.contains(s as nat) {
                        op.block_at(j)
                    } else {
                        dur_log[s as int]
                    }))
                && ((forall|j: u64| j < count ==> ring_add(op.start_block, j, m) != s)
                    ==> out[s as int] == dur_log[s as int])
        }),
    decreases count,
{
    if count > 0 {
        let j_last = (count - 1) as u64;
        lemma_apply_op_crash_mask_spec(dur_log, m, op, persisted, torn, j_last, s);
        if ring_add(op.start_block, j_last, m) == s {
            assert forall|j: u64| j < j_last implies ring_add(op.start_block, j, m) != s by {
                if ring_add(op.start_block, j, m) == s {
                    lemma_ring_add_inj(op.start_block, j, j_last, m);
                    assert(false);
                }
            };
        }
    }
}

pub proof fn lemma_apply_zero_crash_mask_spec(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    zero_slots: Set<nat>,
    count: u64,
    s: u64,
)
    requires
        m > 0,
        dur_log.len() == m as nat,
        count <= m,
        s < m,
    ensures
        ({
            let out = apply_zero_crash_mask(dur_log, m, zero_slots, count);
            out.len() == m as nat
                && out[s as int] == (if (s as nat) < count as nat && zero_slots.contains(s as nat) {
                    RawLogBlock::Zero
                } else {
                    dur_log[s as int]
                })
        }),
    decreases count,
{
    if count > 0 {
        lemma_apply_zero_crash_mask_spec(dur_log, m, zero_slots, (count - 1) as u64, s);
    }
}

pub proof fn lemma_write_group_dur_log_spec(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    group: Seq<LogicalOp>,
    base_head: u64,
    first_seq: u64,
    txg: Txg,
    key: LogKey,
    used: u64,
    s: u64,
)
    requires
        m > 0,
        base_head < m,
        dur_log.len() == m as nat,
        s < m,
        group.len() == 0 || group_wf(group, m, base_head, first_seq, txg, key, used),
    ensures
        ({
            let out = write_group_dur_log(dur_log, m, group);
            out.len() == m as nat
                && (forall|i: int, j: u64|
                    0 <= i && i < group.len() && j < group[i].len_blocks
                        && ring_add(group[i].start_block, j, m) == s
                    ==> out[s as int] == #[trigger] group[i].block_at(j))
                && ((forall|i: int| 0 <= i && i < group.len() ==> !(#[trigger] group[i]).occupies_slot(s, m))
                    ==> out[s as int] == dur_log[s as int])
        }),
    decreases group.len(),
{
    if group.len() > 0 {
        let prefix = group.subrange(0, group.len() - 1);
        let last_i = group.len() - 1;
        let last_op = group[last_i];
        if prefix.len() > 0 {
            lemma_sum_len_blocks_ext(prefix, group, 0, prefix.len() as int);
            lemma_sum_len_blocks_split(group, 0, prefix.len() as int, group.len() as int);
            assert forall|i: int| 0 <= i && i < prefix.len() implies {
                let op = #[trigger] prefix[i];
                let off = sum_len_blocks(prefix, 0, i);
                op.seq as nat == (first_seq as nat) + (i as nat)
                    && op.txg == txg && op.key == key && op.half_ring_ok(m)
                    && op.start_block == ring_add(base_head, off as u64, m)
                    && op.start_block < m
            } by {
                lemma_sum_len_blocks_ext(prefix, group, 0, i);
                lemma_sum_len_blocks_split(group, 0, i, group.len() as int);
            };
        }
        lemma_write_group_dur_log_spec(dur_log, m, prefix, base_head, first_seq, txg, key, used, s);
        let prev = write_group_dur_log(dur_log, m, prefix);
        lemma_write_op_dur_log_spec(prev, m, last_op, last_op.len_blocks, s);
        assert forall|i: int, j: u64|
            0 <= i && i < group.len() && j < group[i].len_blocks
                && ring_add(group[i].start_block, j, m) == s
            implies write_op_dur_log(prev, m, last_op, last_op.len_blocks)[s as int]
                == #[trigger] group[i].block_at(j)
        by {
            if i == last_i {
                assert(group[i] == last_op);
            } else {
                assert(prefix[i] == group[i]);
                assert(prefix[i].block_at(j) == group[i].block_at(j));
                assert forall|k: u64| k < last_op.len_blocks
                    implies ring_add(last_op.start_block, k, m) != s
                by {
                    if ring_add(last_op.start_block, k, m) == s {
                        lemma_group_slot_unique(
                            group, m, base_head, first_seq, txg, key, used, i, j, last_i, k,
                        );
                        assert(false);
                    }
                };
                assert(prev[s as int] == prefix[i].block_at(j));
            }
        };
    }
}

pub proof fn lemma_apply_group_crash_mask_spec(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    group: Seq<LogicalOp>,
    base_head: u64,
    first_seq: u64,
    txg: Txg,
    key: LogKey,
    used: u64,
    persisted: Set<nat>,
    torn: Set<nat>,
    s: u64,
)
    requires
        m > 0,
        base_head < m,
        dur_log.len() == m as nat,
        s < m,
        group.len() == 0 || group_wf(group, m, base_head, first_seq, txg, key, used),
    ensures
        ({
            let out = apply_group_crash_mask(dur_log, m, group, persisted, torn);
            out.len() == m as nat
                && (forall|i: int, j: u64|
                    0 <= i && i < group.len() && j < group[i].len_blocks
                        && ring_add(group[i].start_block, j, m) == s
                    ==> out[s as int] == (if torn.contains(s as nat) {
                        RawLogBlock::Torn
                    } else if persisted.contains(s as nat) {
                        #[trigger] group[i].block_at(j)
                    } else {
                        dur_log[s as int]
                    }))
                && ((forall|i: int| 0 <= i && i < group.len() ==> !(#[trigger] group[i]).occupies_slot(s, m))
                    ==> out[s as int] == dur_log[s as int])
        }),
    decreases group.len(),
{
    if group.len() > 0 {
        let prefix = group.subrange(0, group.len() - 1);
        let last_i = group.len() - 1;
        let last_op = group[last_i];
        if prefix.len() > 0 {
            lemma_sum_len_blocks_ext(prefix, group, 0, prefix.len() as int);
            lemma_sum_len_blocks_split(group, 0, prefix.len() as int, group.len() as int);
            assert forall|i: int| 0 <= i && i < prefix.len() implies {
                let op = #[trigger] prefix[i];
                let off = sum_len_blocks(prefix, 0, i);
                op.seq as nat == (first_seq as nat) + (i as nat)
                    && op.txg == txg && op.key == key && op.half_ring_ok(m)
                    && op.start_block == ring_add(base_head, off as u64, m)
                    && op.start_block < m
            } by {
                lemma_sum_len_blocks_ext(prefix, group, 0, i);
                lemma_sum_len_blocks_split(group, 0, i, group.len() as int);
            };
        }
        lemma_apply_group_crash_mask_spec(
            dur_log, m, prefix, base_head, first_seq, txg, key, used, persisted, torn, s,
        );
        let prev = apply_group_crash_mask(dur_log, m, prefix, persisted, torn);
        lemma_apply_op_crash_mask_spec(prev, m, last_op, persisted, torn, last_op.len_blocks, s);
        assert forall|i: int, j: u64|
            0 <= i && i < group.len() && j < group[i].len_blocks
                && ring_add(group[i].start_block, j, m) == s
            implies apply_op_crash_mask(prev, m, last_op, persisted, torn, last_op.len_blocks)[s as int]
                == (if torn.contains(s as nat) {
                    RawLogBlock::Torn
                } else if persisted.contains(s as nat) {
                    #[trigger] group[i].block_at(j)
                } else {
                    dur_log[s as int]
                })
        by {
            if i == last_i {
                assert(group[i] == last_op);
                assert forall|pi: int| 0 <= pi && pi < prefix.len()
                    implies !(#[trigger] prefix[pi]).occupies_slot(s, m)
                by {
                    if prefix[pi].occupies_slot(s, m) {
                        let k = choose|k: u64|
                            k < prefix[pi].len_blocks && (#[trigger] ring_add(prefix[pi].start_block, k, m)) == s;
                        lemma_group_slot_unique(
                            group, m, base_head, first_seq, txg, key, used, pi, k, last_i, j,
                        );
                        assert(false);
                    }
                };
                assert(prev[s as int] == dur_log[s as int]);
            } else {
                assert(prefix[i] == group[i]);
                assert(prefix[i].block_at(j) == group[i].block_at(j));
                assert forall|k: u64| k < last_op.len_blocks
                    implies ring_add(last_op.start_block, k, m) != s
                by {
                    if ring_add(last_op.start_block, k, m) == s {
                        lemma_group_slot_unique(
                            group, m, base_head, first_seq, txg, key, used, i, j, last_i, k,
                        );
                        assert(false);
                    }
                };
            }
        };
    }
}

/// Build a valid coalesced group `Seq<LogicalOp>` from lengths and `op_id`s.
pub open spec fn build_group(
    m: u64,
    base_head: u64,
    first_seq: u64,
    txg: Txg,
    key: LogKey,
    lens: Seq<u64>,
    op_ids: Seq<u64>,
) -> Seq<LogicalOp>
    decreases lens.len(),
{
    if lens.len() == 0 {
        Seq::empty()
    } else {
        let prev = build_group(
            m, base_head, first_seq, txg, key,
            lens.subrange(0, lens.len() - 1),
            op_ids.subrange(0, lens.len() - 1),
        );
        let idx = lens.len() - 1;
        let off = sum_len_blocks(prev, 0, idx);
        prev.push(LogicalOp {
            seq: (first_seq + idx as u64) as u64,
            txg,
            start_block: ring_add(base_head, off as u64, m),
            len_blocks: lens[idx],
            key,
            op_id: op_ids[idx],
        })
    }
}

/// Abstract disk state separating volatile buffers from durable media.
pub struct DiskState {
    pub dur_primary_ub: Seq<RawUbSlot>,
    pub dur_mirror_ub: Seq<RawUbSlot>,
    pub dur_data_blocks: Set<BlockId>,
    pub dur_log: Seq<RawLogBlock>,
    pub buf_primary_ub: Map<nat, RawUbSlot>,
    pub buf_mirror_ub: Map<nat, RawUbSlot>,
    pub buf_data_blocks: Set<BlockId>,
}

/// Execution phase of the four-phase TXG commit, log append, and recovery.
pub enum Phase {
    Idle,
    WritingData { next_txg: Txg, ckpt_seq: u64, ckpt_head: u64, new_key: Option<LogKey> },
    Barrier1Done { ub: UbEntry, new_key: Option<LogKey> },
    WritingUbPrimary { ub: UbEntry, new_key: Option<LogKey> },
    WritingUbMirror { ub: UbEntry, new_key: Option<LogKey> },
    AppendingGroup { ops: Seq<LogicalOp> },
    ZeroingRing,
    Crashed,
    Replaying {
        ub: UbEntry,
        cursor_block: u64,
        expected_seq: u64,
        replayed_blocks: u64,
        effective_min_txg: Txg,
    },
}

pub open spec fn is_crashed_or_replaying(p: Phase) -> bool {
    match p {
        Phase::Crashed | Phase::Replaying { .. } => true,
        _ => false,
    }
}

/// Combined machine state.
pub struct State {
    pub layout: PoolLayout,
    pub disk: DiskState,
    pub phase: Phase,
    pub committed_txg: Txg,
    pub committed_ub: UbEntry,
    pub tree_blocks: Map<Txg, Set<BlockId>>,
    pub staged_data_blocks: Set<BlockId>,
    pub acked_ops: Seq<LogicalOp>,
    pub next_seq: u64,
    pub write_head_block: u64,
    pub used_blocks: u64,
    pub key_committed: bool,
    pub ring_zeroed: bool,
    pub used_keys: Set<LogKey>,
    pub failed: bool,
    pub pre_crash_acked: Seq<LogicalOp>,
    pub crashed_pending_ops: Seq<LogicalOp>,
    pub replay_applied: Seq<LogicalOp>,
    pub last_recovered_ub: Option<UbEntry>,
    pub last_recovered_ops: Option<Seq<LogicalOp>>,
    pub last_stop_reason: Option<ReplayStopReason>,
}

pub open spec fn expected_post_crash_ops(
    pre_crash_acked: Seq<LogicalOp>,
    crashed_pending_ops: Seq<LogicalOp>,
) -> Seq<LogicalOp> {
    pre_crash_acked + crashed_pending_ops
}

pub open spec fn ckpt_head_for(s: State, ckpt_seq: u64) -> u64 {
    if (ckpt_seq as nat) < s.acked_ops.len() {
        s.acked_ops[ckpt_seq as int].start_block
    } else {
        s.write_head_block
    }
}

/// Unified transition alphabet (`Step`).
pub enum Step {
    BeginTxgWriteData { new_blocks: Set<BlockId>, ckpt_seq: u64, new_key: Option<LogKey> },
    FlushBarrier1,
    WriteUbPrimary,
    WriteUbMirror,
    FlushBarrier2,
    BeginLogAppendGroup { group: Seq<LogicalOp> },
    FlushLogAppend,
    BeginZeroFreeRing,
    FlushZeroFreeRing,
    HostileFreeSlotWrite { slot: u64, bad_block: RawLogBlock },
    IoFailLatch,
    PowerLossCrash {
        flushed_data: Set<BlockId>,
        flush_ub_p: bool,
        tear_ub_p: bool,
        flush_ub_m: bool,
        tear_ub_m: bool,
        persisted_log_slots: Set<nat>,
        torn_log_slots: Set<nat>,
        persisted_zero_slots: Set<nat>,
    },
    StartRecovery { min_txg: Option<Txg> },
    ReplayStep,
    ReplayFinish,
    FinishRecoveryRemount,
}

/// Initial clean mounted state at TXG 1 with an empty zeroed intent-log ring.
pub open spec fn init(layout: PoolLayout, init_key: LogKey, init_tree: Set<BlockId>) -> State {
    let ub1 = UbEntry {
        version: UBERBLOCK_VERSION,
        txg: 1,
        log_replay_from: 0,
        log_head_block: 0,
        log_key: init_key,
        checksum_valid: true,
    };
    let empty_ring = Seq::new(UBERBLOCK_RING_SLOTS as nat, |_i: int| RawUbSlot::Empty);
    let ring1 = empty_ring.update(1, RawUbSlot::Valid(ub1));
    State {
        layout,
        disk: DiskState {
            dur_primary_ub: ring1,
            dur_mirror_ub: ring1,
            dur_data_blocks: init_tree,
            dur_log: all_zero_log(layout.log_blocks),
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            buf_data_blocks: Set::empty(),
        },
        phase: Phase::Idle,
        committed_txg: 1,
        committed_ub: ub1,
        tree_blocks: Map::empty().insert(1, init_tree),
        staged_data_blocks: Set::empty(),
        acked_ops: Seq::empty(),
        next_seq: 0,
        write_head_block: 0,
        used_blocks: 0,
        key_committed: true,
        ring_zeroed: true,
        used_keys: Set::empty().insert(init_key),
        failed: false,
        pre_crash_acked: Seq::empty(),
        crashed_pending_ops: Seq::empty(),
        replay_applied: Seq::empty(),
        last_recovered_ub: None,
        last_recovered_ops: None,
        last_stop_reason: None,
    }
}

/// Single-step transition relation.
pub open spec fn next_step(s: State, s2: State, step: Step) -> bool {
    let m = s.layout.log_blocks;
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    match step {
        Step::BeginTxgWriteData { new_blocks, ckpt_seq, new_key } => {
            s.phase == Phase::Idle
                && !s.failed
                && s.committed_txg < u64::MAX - 1
                && s.committed_ub.log_replay_from <= ckpt_seq
                && ckpt_seq <= s.next_seq
                // CoW discipline: new tree blocks must be data blocks disjoint
                // from all previously durable blocks (FS41 proves allocator safety).
                && (forall|b: BlockId| new_blocks.contains(b) ==> s.layout.is_data_block(b))
                && new_blocks.disjoint(s.disk.dur_data_blocks)
                && (match new_key {
                    None => true,
                    Some(k) => {
                        k != 0
                            && !s.used_keys.contains(k)
                            && s.ring_zeroed
                            && ckpt_seq == s.next_seq
                    }
                })
                && s2 == State {
                    disk: DiskState {
                        buf_data_blocks: s.disk.buf_data_blocks.union(new_blocks),
                        ..s.disk
                    },
                    phase: Phase::WritingData {
                        next_txg: (s.committed_txg + 1) as u64,
                        ckpt_seq,
                        ckpt_head: ckpt_head_for(s, ckpt_seq),
                        new_key,
                    },
                    staged_data_blocks: new_blocks,
                    ..s
                }
        }
        Step::FlushBarrier1 => {
            !s.failed && match s.phase {
                Phase::WritingData { next_txg, ckpt_seq, ckpt_head, new_key } => {
                    let key = match new_key {
                        Some(k) => k,
                        None => s.committed_ub.log_key,
                    };
                    let ub = UbEntry {
                        version: UBERBLOCK_VERSION,
                        txg: next_txg,
                        log_replay_from: ckpt_seq,
                        log_head_block: ckpt_head,
                        log_key: key,
                        checksum_valid: true,
                    };
                    s2 == State {
                        disk: DiskState {
                            dur_data_blocks: s.disk.dur_data_blocks.union(s.disk.buf_data_blocks),
                            buf_data_blocks: Set::empty(),
                            ..s.disk
                        },
                        phase: Phase::Barrier1Done { ub, new_key },
                        tree_blocks: s.tree_blocks.insert(next_txg, s.staged_data_blocks),
                        staged_data_blocks: Set::empty(),
                        used_keys: s.used_keys.insert(key),
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::WriteUbPrimary => {
            !s.failed && match s.phase {
                Phase::Barrier1Done { ub, new_key } => {
                    s2 == State {
                        disk: DiskState {
                            buf_primary_ub: s.disk.buf_primary_ub.insert(nslot, RawUbSlot::Valid(ub)),
                            ..s.disk
                        },
                        phase: Phase::WritingUbPrimary { ub, new_key },
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::WriteUbMirror => {
            !s.failed && match s.phase {
                Phase::WritingUbPrimary { ub, new_key } => {
                    s2 == State {
                        disk: DiskState {
                            buf_mirror_ub: s.disk.buf_mirror_ub.insert(nslot, RawUbSlot::Valid(ub)),
                            ..s.disk
                        },
                        phase: Phase::WritingUbMirror { ub, new_key },
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::FlushBarrier2 => {
            !s.failed && match s.phase {
                Phase::WritingUbMirror { ub, new_key } => {
                    let new_used = sum_len_blocks(s.acked_ops, ub.log_replay_from as int, s.next_seq as int) as u64;
                    s2 == State {
                        disk: DiskState {
                            dur_primary_ub: s.disk.dur_primary_ub.update(nslot as int, RawUbSlot::Valid(ub)),
                            dur_mirror_ub: s.disk.dur_mirror_ub.update(nslot as int, RawUbSlot::Valid(ub)),
                            buf_primary_ub: Map::empty(),
                            buf_mirror_ub: Map::empty(),
                            ..s.disk
                        },
                        phase: Phase::Idle,
                        committed_txg: ub.txg,
                        committed_ub: ub,
                        used_blocks: new_used,
                        key_committed: if new_key.is_some() { true } else { s.key_committed },
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::BeginLogAppendGroup { group } => {
            s.phase == Phase::Idle
                && !s.failed
                && s.key_committed
                && s.committed_txg < u64::MAX - 1
                && group_wf(
                    group, m, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                )
                && s2 == State {
                    phase: Phase::AppendingGroup { ops: group },
                    ring_zeroed: false,
                    ..s
                }
        }
        Step::FlushLogAppend => {
            !s.failed && match s.phase {
                Phase::AppendingGroup { ops } => {
                    let total = sum_len_blocks(ops, 0, ops.len() as int) as u64;
                    s2 == State {
                        disk: DiskState {
                            dur_log: write_group_dur_log(s.disk.dur_log, m, ops),
                            ..s.disk
                        },
                        phase: Phase::Idle,
                        acked_ops: s.acked_ops + ops,
                        next_seq: (s.next_seq + ops.len() as u64) as u64,
                        write_head_block: ring_add(s.write_head_block, total, m),
                        used_blocks: (s.used_blocks + total) as u64,
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::BeginZeroFreeRing => {
            s.phase == Phase::Idle
                && !s.failed
                && s.used_blocks == 0
                && s2 == State {
                    phase: Phase::ZeroingRing,
                    ..s
                }
        }
        Step::FlushZeroFreeRing => {
            !s.failed && s.phase == Phase::ZeroingRing
                && s2 == State {
                    disk: DiskState {
                        dur_log: all_zero_log(m),
                        ..s.disk
                    },
                    phase: Phase::Idle,
                    ring_zeroed: true,
                    ..s
                }
        }
        Step::HostileFreeSlotWrite { slot, bad_block } => {
            s.phase == Phase::Idle
                && slot < m
                && (forall|i: int|
                    s.committed_ub.log_replay_from as int <= i && i < s.next_seq as int ==>
                        !(#[trigger] s.acked_ops[i]).occupies_slot(slot, m))
                && is_non_forging_block(bad_block, s.committed_ub.log_key)
                && s2 == State {
                    disk: DiskState {
                        dur_log: s.disk.dur_log.update(slot as int, bad_block),
                        ..s.disk
                    },
                    used_keys: insert_block_key(s.used_keys, bad_block),
                    ring_zeroed: if bad_block == RawLogBlock::Zero { s.ring_zeroed } else { false },
                    ..s
                }
        }
        Step::IoFailLatch => {
            !is_crashed_or_replaying(s.phase)
                && s2 == State {
                    failed: true,
                    ..s
                }
        }
        Step::PowerLossCrash {
            flushed_data,
            flush_ub_p,
            tear_ub_p,
            flush_ub_m,
            tear_ub_m,
            persisted_log_slots,
            torn_log_slots,
            persisted_zero_slots,
        } => {
            flushed_data.subset_of(s.disk.buf_data_blocks)
                && ({
                    let new_dur_p = s.disk.dur_primary_ub.update(
                        nslot as int,
                        apply_ub_crash(s.disk.dur_primary_ub[nslot as int], s.disk.buf_primary_ub, nslot, flush_ub_p, tear_ub_p),
                    );
                    let new_dur_m = s.disk.dur_mirror_ub.update(
                        nslot as int,
                        apply_ub_crash(s.disk.dur_mirror_ub[nslot as int], s.disk.buf_mirror_ub, nslot, flush_ub_m, tear_ub_m),
                    );
                    let new_dur_data = s.disk.dur_data_blocks.union(flushed_data);
                    let (new_dur_log, new_pending, new_zeroed) = match s.phase {
                        Phase::AppendingGroup { ops } => {
                            let dl = apply_group_crash_mask(
                                s.disk.dur_log, m, ops, persisted_log_slots, torn_log_slots,
                            );
                            let k = spec_persisted_group_prefix(ops, dl, m, 0);
                            (dl, ops.subrange(0, k as int), false)
                        }
                        Phase::ZeroingRing => {
                            let dl = apply_zero_crash_mask(s.disk.dur_log, m, persisted_zero_slots, m);
                            (dl, Seq::empty(), is_all_zero_log(dl, m))
                        }
                        Phase::Crashed | Phase::Replaying { .. } => {
                            (s.disk.dur_log, s.crashed_pending_ops, s.ring_zeroed)
                        }
                        _ => (s.disk.dur_log, Seq::empty(), s.ring_zeroed),
                    };
                    s2 == State {
                        disk: DiskState {
                            dur_primary_ub: new_dur_p,
                            dur_mirror_ub: new_dur_m,
                            dur_data_blocks: new_dur_data,
                            dur_log: new_dur_log,
                            buf_primary_ub: Map::empty(),
                            buf_mirror_ub: Map::empty(),
                            buf_data_blocks: Set::empty(),
                        },
                        phase: Phase::Crashed,
                        staged_data_blocks: Set::empty(),
                        key_committed: false,
                        ring_zeroed: new_zeroed,
                        pre_crash_acked: s.acked_ops,
                        crashed_pending_ops: new_pending,
                        replay_applied: Seq::empty(),
                        ..s
                    }
                })
        }
        Step::StartRecovery { min_txg } => {
            match (
                s.phase,
                spec_open_newest_uberblock_min_txg(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout, min_txg),
            ) {
                (Phase::Crashed, OpenUbResult::Ok(Some(ub))) => {
                    s2 == State {
                        phase: Phase::Replaying {
                            ub,
                            cursor_block: ub.log_head_block,
                            expected_seq: ub.log_replay_from,
                            replayed_blocks: 0,
                            effective_min_txg: 1,
                        },
                        replay_applied: Seq::empty(),
                        last_recovered_ub: None,
                        last_recovered_ops: None,
                        last_stop_reason: None,
                        ..s
                    }
                }
                _ => false,
            }
        }
        Step::ReplayStep => {
            match s.phase {
                Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
                    s.last_recovered_ub.is_none() && match spec_decode_one_record(
                        s.disk.dur_log, m, ub.log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
                    ) {
                        DecodeStepResult::Decoded(op) => {
                            let next_cursor = ring_add(cursor_block, op.len_blocks, m);
                            s2 == State {
                                phase: Phase::Replaying {
                                    ub,
                                    cursor_block: next_cursor,
                                    expected_seq: (expected_seq + 1) as u64,
                                    replayed_blocks: (replayed_blocks + op.len_blocks) as u64,
                                    effective_min_txg: op.txg,
                                },
                                replay_applied: s.replay_applied.push(op),
                                ..s
                            }
                        }
                        DecodeStepResult::Stopped(_) => false,
                    }
                }
                _ => false,
            }
        }
        Step::ReplayFinish => {
            match s.phase {
                Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
                    s.last_recovered_ub.is_none() && match spec_decode_one_record(
                        s.disk.dur_log, m, ub.log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
                    ) {
                        DecodeStepResult::Stopped(reason) => {
                            let full_ops = s.pre_crash_acked.subrange(0, ub.log_replay_from as int) + s.replay_applied;
                            s2 == State {
                                last_recovered_ub: Some(ub),
                                last_recovered_ops: Some(full_ops),
                                last_stop_reason: Some(reason),
                                ..s
                            }
                        }
                        DecodeStepResult::Decoded(_) => false,
                    }
                }
                _ => false,
            }
        }
        Step::FinishRecoveryRemount => {
            match (s.phase, s.last_recovered_ub, s.last_recovered_ops) {
                (
                    Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, .. },
                    Some(rec_ub),
                    Some(rec_ops),
                ) => {
                    rec_ub == ub
                        && s2 == State {
                            phase: Phase::Idle,
                            committed_txg: ub.txg,
                            committed_ub: ub,
                            acked_ops: rec_ops,
                            next_seq: expected_seq,
                            write_head_block: cursor_block,
                            used_blocks: replayed_blocks,
                            key_committed: false,
                            failed: false,
                            pre_crash_acked: Seq::empty(),
                            crashed_pending_ops: Seq::empty(),
                            replay_applied: Seq::empty(),
                            ..s
                        }
                }
                _ => false,
            }
        }
    }
}

pub open spec fn next(s: State, s2: State) -> bool {
    exists|step: Step| next_step(s, s2, step)
}

pub open spec fn reachable_in(s: State, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        exists|layout: PoolLayout, init_key: LogKey, init_tree: Set<BlockId>|
            layout.wf() && init_key != 0 && s == init(layout, init_key, init_tree)
    } else {
        exists|prev: State| reachable_in(prev, (steps - 1) as nat) && next(prev, s)
    }
}

pub open spec fn reachable(s: State) -> bool {
    exists|n: nat| reachable_in(s, n)
}

// ---------------------------------------------------------------------------
// Section 5: Inductive invariant & composed preservation proof
// ---------------------------------------------------------------------------

pub open spec fn replay_phase_wf(s: State) -> bool {
    match s.phase {
        Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
            let full = spec_replay_intent_log(s.disk.dur_log, s.layout, ub);
            let rem = spec_replay_from(
                s.disk.dur_log, s.layout.log_blocks, ub.log_key,
                cursor_block, expected_seq, replayed_blocks, effective_min_txg,
            );
            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
            spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) == Some(ub)
                && ub.txg >= s.committed_txg
                && ub.txg <= s.committed_txg + 1
                && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                && s.tree_blocks.contains_key(ub.txg)
                && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                && ub.log_replay_from <= target_ops.len()
                && s.pre_crash_acked.len() >= ub.log_replay_from
                && full.records =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int)
                && s.replay_applied + rem.records =~= full.records
                && rem.next_seq == full.next_seq
                && rem.head_block == full.head_block
                && rem.replayed_blocks == full.replayed_blocks
                && rem.stop_reason == full.stop_reason
                && replayed_blocks <= s.layout.log_blocks
                && cursor_block < s.layout.log_blocks
                && expected_seq >= ub.log_replay_from
                && s.replay_applied.len() == (expected_seq - ub.log_replay_from) as nat
                && (s.last_recovered_ub.is_some() ==>
                    s.last_recovered_ub == Some(ub)
                        && s.last_recovered_ops == Some(target_ops)
                        && expected_seq == full.next_seq
                        && cursor_block == full.head_block
                        && replayed_blocks == full.replayed_blocks)
        }
        _ => true,
    }
}

/// Composed inductive invariant across uberblock rings, log ring, crash/replay,
/// and phase invariants.
pub open spec fn state_wf(s: State) -> bool {
    let m = s.layout.log_blocks;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    s.layout.wf()
        && s.disk.dur_primary_ub.len() == UBERBLOCK_RING_SLOTS as nat
        && s.disk.dur_mirror_ub.len() == UBERBLOCK_RING_SLOTS as nat
        && s.disk.dur_log.len() == m as nat
        && s.committed_txg >= 1
        && s.committed_txg < u64::MAX
        && s.committed_ub.txg == s.committed_txg
        && s.committed_ub.is_valid_for(s.layout, cslot)
        && s.used_keys.contains(s.committed_ub.log_key)
        && (s.disk.dur_primary_ub[cslot as int] == RawUbSlot::Valid(s.committed_ub)
            || s.disk.dur_mirror_ub[cslot as int] == RawUbSlot::Valid(s.committed_ub))
        && (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] s.disk.dur_primary_ub[i as int].decode_valid_for(s.layout, i) {
                None => true,
                Some(ub) => ub.txg <= s.committed_txg + 1
                    && ub.txg < u64::MAX
                    && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && (ub.txg == s.committed_txg + 1 ==>
                        is_crashed_or_replaying(s.phase)
                            && s.committed_ub.log_replay_from <= ub.log_replay_from
                            && ub.log_replay_from <= s.pre_crash_acked.len()
                            && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                            && s.used_keys.contains(ub.log_key)
                            && (ub.log_key == s.committed_ub.log_key
                                || (ub.log_replay_from == s.pre_crash_acked.len()
                                    && s.crashed_pending_ops.len() == 0))),
            })
        && (forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat ==>
            match #[trigger] s.disk.dur_mirror_ub[i as int].decode_valid_for(s.layout, i) {
                None => true,
                Some(ub) => ub.txg <= s.committed_txg + 1
                    && ub.txg < u64::MAX
                    && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && (ub.txg == s.committed_txg + 1 ==>
                        is_crashed_or_replaying(s.phase)
                            && s.committed_ub.log_replay_from <= ub.log_replay_from
                            && ub.log_replay_from <= s.pre_crash_acked.len()
                            && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                            && s.used_keys.contains(ub.log_key)
                            && (ub.log_key == s.committed_ub.log_key
                                || (ub.log_replay_from == s.pre_crash_acked.len()
                                    && s.crashed_pending_ops.len() == 0))),
            })
        && (match (
            s.disk.dur_primary_ub[nslot as int].decode_valid_for(s.layout, nslot),
            s.disk.dur_mirror_ub[nslot as int].decode_valid_for(s.layout, nslot),
        ) {
            (Some(up), Some(um)) =>
                (up.txg == s.committed_txg + 1 && um.txg == s.committed_txg + 1) ==> up == um,
            _ => true,
        })
        && (forall|k: nat| s.disk.buf_primary_ub.contains_key(k) ==>
            k == nslot && (match s.phase {
                Phase::WritingUbPrimary { ub, .. } | Phase::WritingUbMirror { ub, .. } =>
                    s.disk.buf_primary_ub[k] == RawUbSlot::Valid(ub)
                        && ub.txg == s.committed_txg + 1 && ub.txg < u64::MAX,
                _ => false,
            }))
        && (forall|k: nat| s.disk.buf_mirror_ub.contains_key(k) ==>
            k == nslot && (match s.phase {
                Phase::WritingUbMirror { ub, .. } =>
                    s.disk.buf_mirror_ub[k] == RawUbSlot::Valid(ub)
                        && ub.txg == s.committed_txg + 1 && ub.txg < u64::MAX,
                _ => false,
            }))
        && (match s.phase {
            Phase::Idle | Phase::AppendingGroup { .. } => {
                s.disk.buf_primary_ub.dom().is_empty() && s.disk.buf_mirror_ub.dom().is_empty()
            }
            Phase::ZeroingRing => {
                s.used_blocks == 0
                    && s.disk.buf_primary_ub.dom().is_empty() && s.disk.buf_mirror_ub.dom().is_empty()
            }
            Phase::WritingData { next_txg, ckpt_seq, ckpt_head, new_key } => {
                next_txg == s.committed_txg + 1 && next_txg < u64::MAX
                    && s.committed_ub.log_replay_from <= ckpt_seq && ckpt_seq <= s.next_seq
                    && ckpt_head == ckpt_head_for(s, ckpt_seq)
                    && s.staged_data_blocks.subset_of(s.disk.buf_data_blocks)
                    && s.staged_data_blocks.disjoint(s.disk.dur_data_blocks)
                    && (forall|b: BlockId| (#[trigger] s.staged_data_blocks.contains(b)) ==> s.layout.is_data_block(b))
                    && s.disk.buf_primary_ub.dom().is_empty() && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => true,
                        Some(k) => k != 0 && !s.used_keys.contains(k) && s.ring_zeroed && ckpt_seq == s.next_seq,
                    })
            }
            Phase::Barrier1Done { ub, new_key } => {
                ub.txg == s.committed_txg + 1 && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from && ub.log_replay_from <= s.next_seq
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.dom().is_empty() && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::WritingUbPrimary { ub, new_key } => {
                ub.txg == s.committed_txg + 1 && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from && ub.log_replay_from <= s.next_seq
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.contains_key(nslot)
                    && s.disk.buf_primary_ub[nslot] == RawUbSlot::Valid(ub)
                    && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::WritingUbMirror { ub, new_key } => {
                ub.txg == s.committed_txg + 1 && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from && ub.log_replay_from <= s.next_seq
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.contains_key(nslot)
                    && s.disk.buf_primary_ub[nslot] == RawUbSlot::Valid(ub)
                    && s.disk.buf_mirror_ub.contains_key(nslot)
                    && s.disk.buf_mirror_ub[nslot] == RawUbSlot::Valid(ub)
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::Crashed | Phase::Replaying { .. } => {
                s.disk.buf_primary_ub.dom().is_empty() && s.disk.buf_mirror_ub.dom().is_empty()
            }
        })
        && s.next_seq as nat == s.acked_ops.len()
        && s.next_seq < u64::MAX
        && s.committed_ub.log_replay_from <= s.next_seq
        && s.committed_ub.log_head_block < m
        && s.write_head_block < m
        && s.used_blocks as nat == sum_len_blocks(s.acked_ops, s.committed_ub.log_replay_from as int, s.next_seq as int)
        && s.used_blocks <= m
        && s.write_head_block == ring_add(s.committed_ub.log_head_block, s.used_blocks, m)
        && ops_placed_contiguously(
            s.acked_ops, s.committed_ub.log_replay_from as int, s.next_seq as int,
            m, s.committed_ub.log_head_block, s.committed_ub.log_key, 1,
        )
        && ops_durable_in_log(
            s.disk.dur_log, s.acked_ops, s.committed_ub.log_replay_from as int, s.next_seq as int, m,
        )
        && (forall|i: int| 0 <= i && i < s.acked_ops.len() ==> {
            let op = #[trigger] s.acked_ops[i];
            op.seq as nat == i as nat
                && op.txg >= 1 && op.txg <= s.committed_txg + 1
                && op.half_ring_ok(m) && op.start_block < m
        })
        && ops_txg_mono(s.acked_ops)
        && (forall|slot: int| 0 <= slot && slot < s.disk.dur_log.len() ==>
            match #[trigger] s.disk.dur_log[slot] {
                RawLogBlock::Record { key, seq, .. } =>
                    s.used_keys.contains(key)
                        && (key == s.committed_ub.log_key && s.key_committed ==> seq < s.next_seq),
                _ => true,
            })
        && (s.ring_zeroed ==> is_all_zero_log(s.disk.dur_log, m))
        // Key/header/tail free-tail invariant (holds even under `!key_committed`!).
        && (match s.phase {
            Phase::AppendingGroup { ops } => {
                s.key_committed && !s.ring_zeroed
                    && s.committed_txg < u64::MAX - 1
                    && group_wf(
                        ops, m, s.write_head_block, s.next_seq,
                        (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                    )
            }
            Phase::Crashed | Phase::Replaying { .. } => {
                let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
                let target_len = target_ops.len() as int;
                s.pre_crash_acked =~= s.acked_ops
                    && (s.crashed_pending_ops.len() == 0 || (
                        group_wf(
                            s.crashed_pending_ops, m, s.write_head_block, s.next_seq,
                            (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                        )
                        && ops_durable_in_log(
                            s.disk.dur_log, target_ops, s.committed_ub.log_replay_from as int, target_len, m,
                        )
                    ))
                    && (match spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) {
                        None => true,
                        Some(ub) => {
                            let used_t = sum_len_blocks(target_ops, ub.log_replay_from as int, target_len);
                            let stop_h = ring_add(ub.log_head_block, used_t as u64, m);
                            used_t < m as nat ==> spec_tail_blocked_at(
                                s.disk.dur_log, m, ub.log_key, stop_h, target_len as u64,
                            )
                        }
                    })
            }
            _ => {
                s.used_blocks < m ==> spec_tail_blocked_at(
                    s.disk.dur_log, m, s.committed_ub.log_key, s.write_head_block, s.next_seq,
                )
            }
        })
        && replay_phase_wf(s)
}

/// Helper: `ring_zeroed` implies `used_blocks == 0` (active records are non-Zero).
pub proof fn lemma_ring_zeroed_implies_empty(s: State)
    requires
        state_wf(s),
        s.ring_zeroed,
    ensures
        s.used_blocks == 0,
        s.committed_ub.log_replay_from == s.next_seq,
{
    let w0 = s.committed_ub.log_replay_from as int;
    let m = s.layout.log_blocks;
    if w0 < s.next_seq as int {
        let slot = s.acked_ops[w0].start_block;
        assert(ring_add(slot, 0, m) == slot) by { lemma_ring_add_eval(slot, 0, m); };
        assert(s.disk.dur_log[ring_add(slot, 0, m) as int] == s.acked_ops[w0].block_at(0));
        assert(s.disk.dur_log[slot as int] == RawLogBlock::Zero);
        assert(false);
    }
    lemma_sum_len_blocks_empty(s.acked_ops, w0, s.next_seq as int);
}

/// Helper: prove `spec_tail_blocked_at` stays true after replacing `slot` with a non-forging block.
proof fn lemma_tail_blocked_after_non_forging_write(
    dur_log: Seq<RawLogBlock>,
    m: u64,
    active_key: LogKey,
    head: u64,
    expected_seq: u64,
    slot: u64,
    bad_block: RawLogBlock,
)
    requires
        m > 0,
        head < m,
        slot < m,
        dur_log.len() == m as nat,
        spec_tail_blocked_at(dur_log, m, active_key, head, expected_seq),
        is_non_forging_block(bad_block, active_key),
    ensures
        spec_tail_blocked_at(dur_log.update(slot as int, bad_block), m, active_key, head, expected_seq),
{
    let dur2 = dur_log.update(slot as int, bad_block);
    if slot != head {
        match dur_log[head as int] {
            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                if key == active_key && part_idx == 0 && start_block == head
                    && txg != 0 && len_blocks > 0
                    && (len_blocks as nat) * 2 <= (m as nat) + 1
                    && len_blocks <= m
                    && seq == expected_seq
                {
                    let cand = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                    lemma_record_tail_matches_iff(dur_log, m, head, cand, 1);
                    lemma_record_tail_matches_iff(dur2, m, head, cand, 1);
                    let j0 = choose|j: u64|
                        1 <= j && j < len_blocks
                            && dur_log[ring_add(head, j, m) as int] != (#[trigger] cand.block_at(j));
                    let s0 = ring_add(head, j0, m);
                    if s0 == slot {
                        assert(dur2[s0 as int] == bad_block);
                        assert(dur2[s0 as int] != cand.block_at(j0));
                    } else {
                        assert(dur2[s0 as int] == dur_log[s0 as int]);
                        assert(dur2[s0 as int] != cand.block_at(j0));
                    }
                    assert(!spec_record_tail_matches(dur2, m, head, cand, 1));
                }
            }
            _ => {}
        }
    }
}

/// Base case: `init()` satisfies `state_wf`.
pub proof fn lemma_init_wf(layout: PoolLayout, init_key: LogKey, init_tree: Set<BlockId>)
    requires
        layout.wf(),
        init_key != 0,
    ensures
        state_wf(init(layout, init_key, init_tree)),
{
    let s = init(layout, init_key, init_tree);
    let m = layout.log_blocks;
    lemma_ring_add_eval(0, 0, m);
    lemma_sum_len_blocks_empty(s.acked_ops, 0, 0);
    lemma_ops_txg_mono_empty(s.acked_ops);
    lemma_ops_txg_mono_to_range(s.acked_ops, 0, 0);
    assert(s.tree_blocks.contains_key(1));
    assert(s.tree_blocks[1].subset_of(s.disk.dur_data_blocks));
    assert forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat
        implies match #[trigger] s.disk.dur_primary_ub[i as int].decode_valid_for(s.layout, i) {
            None => true,
            Some(ub) => ub.txg <= s.committed_txg + 1 && ub.txg < u64::MAX
                && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                && s.tree_blocks.contains_key(ub.txg)
                && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                && (ub.txg == s.committed_txg + 1 ==>
                    is_crashed_or_replaying(s.phase)
                        && s.committed_ub.log_replay_from <= ub.log_replay_from
                        && ub.log_replay_from <= s.pre_crash_acked.len()
                        && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                        && s.used_keys.contains(ub.log_key)
                        && (ub.log_key == s.committed_ub.log_key
                            || (ub.log_replay_from == s.pre_crash_acked.len()
                                && s.crashed_pending_ops.len() == 0))),
        }
    by {
        if i == 1 {
            assert(s.disk.dur_primary_ub[1].decode_valid_for(s.layout, 1) == Some(s.committed_ub));
        }
    };
    assert forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat
        implies match #[trigger] s.disk.dur_mirror_ub[i as int].decode_valid_for(s.layout, i) {
            None => true,
            Some(ub) => ub.txg <= s.committed_txg + 1 && ub.txg < u64::MAX
                && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                && s.tree_blocks.contains_key(ub.txg)
                && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                && (ub.txg == s.committed_txg + 1 ==>
                    is_crashed_or_replaying(s.phase)
                        && s.committed_ub.log_replay_from <= ub.log_replay_from
                        && ub.log_replay_from <= s.pre_crash_acked.len()
                        && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                        && s.used_keys.contains(ub.log_key)
                        && (ub.log_key == s.committed_ub.log_key
                            || (ub.log_replay_from == s.pre_crash_acked.len()
                                && s.crashed_pending_ops.len() == 0))),
        }
    by {
        if i == 1 {
            assert(s.disk.dur_mirror_ub[1].decode_valid_for(s.layout, 1) == Some(s.committed_ub));
        }
    };
    assert(s.disk.dur_log[0] == RawLogBlock::Zero);
}

/// Helper: prove `spec_replay_intent_log` matches `expected_post_crash_ops`
/// on a crashed/recovering state satisfying `state_wf`.
#[verifier::spinoff_prover]
proof fn lemma_crashed_replay_matches_target(s: State, ub: UbEntry)
    requires
        state_wf(s),
        is_crashed_or_replaying(s.phase),
        spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) == Some(ub),
    ensures
        ({
            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
            spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records
                =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int)
        }),
{
    let m = s.layout.log_blocks;
    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
    let target_len = target_ops.len() as int;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub));
    lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
    let lo = ub.log_replay_from as int;
    let w0 = s.committed_ub.log_replay_from as int;
    if ub.txg == s.committed_txg {
        assert(ub == s.committed_ub);
        lemma_sum_len_blocks_empty(s.acked_ops, w0, lo);
        lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
    } else if lo < s.next_seq as int {
        lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
    } else {
        assert(ub.log_head_block == s.write_head_block);
    }
    lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
    lemma_sum_len_blocks_concat(s.acked_ops, s.crashed_pending_ops, lo);
    assert(target_ops.len() < u64::MAX as nat);
    let used_t = sum_len_blocks(target_ops, lo, target_len);
    assert(used_t <= m as nat);

    assert forall|i: int| lo <= i && i < target_len implies {
        let op = #[trigger] target_ops[i];
        let offset = sum_len_blocks(target_ops, lo, i);
        op.seq as nat == i as nat
            && op.txg >= 1 && op.key == ub.log_key
            && op.half_ring_ok(m)
            && op.start_block == ring_add(ub.log_head_block, offset as u64, m)
            && op.start_block < m
    } by {
        assert(ub.log_key == s.committed_ub.log_key);
        if i < s.next_seq as int {
            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, i);
            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, i);
            lemma_sum_len_blocks_split(s.acked_ops, w0, i, s.next_seq as int);
            lemma_ring_add_assoc(
                s.committed_ub.log_head_block,
                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                sum_len_blocks(s.acked_ops, lo, i) as u64,
                m,
            );
        } else {
            let gi = i - s.next_seq as int;
            assert(target_ops[i] == s.crashed_pending_ops[gi]);
            lemma_sum_len_blocks_split(target_ops, lo, s.next_seq as int, i);
            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, s.next_seq as int);
            lemma_sum_len_blocks_shift_any(target_ops, s.crashed_pending_ops, s.next_seq as int, i);
            lemma_sum_len_blocks_split(s.crashed_pending_ops, 0, gi, s.crashed_pending_ops.len() as int);
            lemma_ring_add_assoc(
                s.committed_ub.log_head_block,
                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                m,
            );
            lemma_ring_add_assoc(
                ub.log_head_block,
                sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                sum_len_blocks(s.crashed_pending_ops, 0, gi) as u64,
                m,
            );
        }
    };

    if s.crashed_pending_ops.len() > 0 {
        assert forall|i: int| 0 <= i && i < s.crashed_pending_ops.len()
            implies (#[trigger] s.crashed_pending_ops[i]).txg == (s.committed_txg + 1) as u64
        by {};
        lemma_ops_txg_mono_concat_const(s.acked_ops, s.crashed_pending_ops, (s.committed_txg + 1) as u64);
        lemma_ops_txg_mono_to_range(target_ops, lo, target_len);
    } else {
        assert(target_ops =~= s.acked_ops);
        lemma_ops_txg_mono_to_range(target_ops, lo, target_len);
    }

    assert forall|i: int, j: u64|
        lo <= i && i < target_len && j < target_ops[i].len_blocks
        implies s.disk.dur_log[ring_add(target_ops[i].start_block, j, m) as int]
            == #[trigger] target_ops[i].block_at(j)
    by {
        if s.crashed_pending_ops.len() == 0 {
            assert(target_ops[i] == s.acked_ops[i]);
            assert(s.acked_ops[i].block_at(j) == target_ops[i].block_at(j));
        }
    };

    let stop_h = ring_add(ub.log_head_block, used_t as u64, m);
    let stop_txg = if target_len > lo { target_ops[target_len - 1].txg } else { 1u64 };
    if used_t < m as nat {
        lemma_tail_blocked_implies_stopped(
            s.disk.dur_log, m, ub.log_key, stop_h, target_len as u64, used_t as u64, stop_txg,
        );
    }
    lemma_replay_exact_prefix(
        s.disk.dur_log, target_ops, lo, target_len, m, ub.log_key, ub.log_head_block, 0, 1,
    );
}

/// Shift extensionality for `sum_len_blocks(a, mid, hi) == sum_len_blocks(b, 0, hi - mid)`.
pub proof fn lemma_sum_len_blocks_shift_any(a: Seq<LogicalOp>, b: Seq<LogicalOp>, mid: int, hi: int)
    requires
        0 <= mid,
        mid <= hi,
        hi <= a.len(),
        hi - mid <= b.len(),
        forall|i: int| mid <= i && i < hi ==> a[i] == b[i - mid],
    ensures
        sum_len_blocks(a, mid, hi) == sum_len_blocks(b, 0, hi - mid),
    decreases hi - mid,
{
    reveal(sum_len_blocks);
    if mid < hi {
        lemma_sum_len_blocks_shift_any(a, b, mid, hi - 1);
    }
}

/// Helper for `FlushBarrier2`: preserves `state_wf`.
#[verifier::rlimit(20)]
#[verifier::spinoff_prover]
proof fn lemma_step_flush_barrier2_wf(s: State, s2: State)
    requires
        state_wf(s),
        next_step(s, s2, Step::FlushBarrier2),
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    lemma_next_txg_slot_ne(s.committed_txg);
    match s.phase {
        Phase::WritingUbMirror { ub, new_key } => {
            let lo = ub.log_replay_from as int;
            let w0 = s.committed_ub.log_replay_from as int;
            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
            lemma_ring_add_assoc(
                s.committed_ub.log_head_block,
                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                m,
            );
            assert forall|i: int| lo <= i && i < s.next_seq as int implies {
                let op = #[trigger] s.acked_ops[i];
                let offset = sum_len_blocks(s.acked_ops, lo, i);
                op.seq as nat == i as nat && op.txg >= 1 && op.key == ub.log_key
                    && op.half_ring_ok(m)
                    && op.start_block == ring_add(ub.log_head_block, offset as u64, m)
                    && op.start_block < m
            } by {
                lemma_sum_len_blocks_split(s.acked_ops, w0, lo, i);
                lemma_sum_len_blocks_split(s.acked_ops, w0, i, s.next_seq as int);
                lemma_ring_add_assoc(
                    s.committed_ub.log_head_block,
                    sum_len_blocks(s.acked_ops, w0, lo) as u64,
                    sum_len_blocks(s.acked_ops, lo, i) as u64,
                    m,
                );
            };
            lemma_ops_txg_mono_range_narrow(s.acked_ops, w0, s.next_seq as int, lo, s.next_seq as int);
            if new_key.is_some() {
                lemma_ring_zeroed_implies_empty(s);
            } else if s2.used_blocks < m && s.used_blocks == m {
                lemma_ring_add_eval(s.committed_ub.log_head_block, m, m);
                assert(s.write_head_block == s.committed_ub.log_head_block);
                if s.next_seq == w0 as u64 {
                    lemma_sum_len_blocks_empty(s.acked_ops, w0, s.next_seq as int);
                    assert(false);
                }
                assert(s.acked_ops[w0].start_block == s.committed_ub.log_head_block) by {
                    lemma_sum_len_blocks_empty(s.acked_ops, w0, w0);
                    lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
                };
                assert(ring_add(s.acked_ops[w0].start_block, 0, m) == s.write_head_block) by {
                    lemma_ring_add_eval(s.write_head_block, 0, m);
                };
                assert(s.disk.dur_log[s.write_head_block as int] == s.acked_ops[w0].block_at(0));
                assert(s.acked_ops[w0].seq == w0 as u64 && (w0 as u64) < s2.next_seq);
            }
            assert(s2.used_blocks < m ==> spec_tail_blocked_at(
                s2.disk.dur_log, m, s2.committed_ub.log_key, s2.write_head_block, s2.next_seq,
            ));
        }
        _ => assert(false),
    }
}

/// Helper for `FlushLogAppend`: preserves `state_wf`.
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
proof fn lemma_step_flush_log_append_wf(s: State, s2: State)
    requires
        state_wf(s),
        next_step(s, s2, Step::FlushLogAppend),
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    match s.phase {
        Phase::AppendingGroup { ops } => {
            let w0 = s.committed_ub.log_replay_from as int;
            let old_n = s.next_seq as int;
            let new_n = (s.next_seq + ops.len() as u64) as int;
            let total = sum_len_blocks(ops, 0, ops.len() as int) as u64;
            lemma_sum_len_blocks_concat(s.acked_ops, ops, w0);
            lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, total, m);
            lemma_ring_add_eval(s.write_head_block, total, m);
            assert forall|i: int| w0 <= i && i < new_n implies {
                let rec = #[trigger] s2.acked_ops[i];
                let off = sum_len_blocks(s2.acked_ops, w0, i);
                rec.seq as nat == i as nat && rec.txg >= 1 && rec.key == s2.committed_ub.log_key
                    && rec.half_ring_ok(m)
                    && rec.start_block == ring_add(s2.committed_ub.log_head_block, off as u64, m)
                    && rec.start_block < m
            } by {
                if i < old_n {
                    lemma_sum_len_blocks_ext(s2.acked_ops, s.acked_ops, w0, i);
                    lemma_sum_len_blocks_split(s2.acked_ops, w0, i, new_n);
                } else {
                    let gi = i - old_n;
                    lemma_sum_len_blocks_split(s2.acked_ops, w0, old_n, i);
                    lemma_sum_len_blocks_ext(s2.acked_ops, s.acked_ops, w0, old_n);
                    lemma_sum_len_blocks_shift_any(s2.acked_ops, ops, old_n, i);
                    lemma_sum_len_blocks_split(ops, 0, gi, ops.len() as int);
                    lemma_ring_add_assoc(
                        s.committed_ub.log_head_block, s.used_blocks, sum_len_blocks(ops, 0, gi) as u64, m,
                    );
                }
            };
            assert forall|j: int| 0 <= j && j < ops.len()
                implies (#[trigger] ops[j]).txg == (s.committed_txg + 1) as u64
            by {};
            lemma_ops_txg_mono_concat_const(s.acked_ops, ops, (s.committed_txg + 1) as u64);
            lemma_ops_txg_mono_to_range(s2.acked_ops, w0, new_n);

            assert forall|i: int, j: u64|
                w0 <= i && i < new_n && j < s2.acked_ops[i].len_blocks
                implies s2.disk.dur_log[ring_add(s2.acked_ops[i].start_block, j, m) as int]
                    == #[trigger] s2.acked_ops[i].block_at(j)
            by {
                let slot = ring_add(s2.acked_ops[i].start_block, j, m);
                lemma_write_group_dur_log_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks, slot,
                );
                if i < old_n {
                    assert(s2.acked_ops[i] == s.acked_ops[i]);
                    assert(s.acked_ops[i].block_at(j) == s2.acked_ops[i].block_at(j));
                    assert forall|gi: int| 0 <= gi && gi < ops.len()
                        implies !(#[trigger] ops[gi]).occupies_slot(slot, m)
                    by {
                        if ops[gi].occupies_slot(slot, m) {
                            let gj = choose|gj: u64|
                                gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == slot;
                            lemma_group_slots_disjoint_from_active(
                                s.acked_ops, w0, old_n, m, s.committed_ub.log_head_block,
                                s.committed_ub.log_key, s.write_head_block, ops, s.next_seq,
                                (s.committed_txg + 1) as u64, s.used_blocks, gi, gj,
                            );
                            assert(s.acked_ops[i].occupies_slot(slot, m));
                            assert(false);
                        }
                    };
                } else {
                    let gi = i - old_n;
                    assert(s2.acked_ops[i] == ops[gi]);
                    assert(ops[gi].block_at(j) == s2.acked_ops[i].block_at(j));
                }
            };
            assert forall|slot: int| 0 <= slot && slot < m as int
                implies match #[trigger] s2.disk.dur_log[slot] {
                    RawLogBlock::Record { key, seq, .. } =>
                        s2.used_keys.contains(key)
                            && (key == s2.committed_ub.log_key && s2.key_committed ==> seq < s2.next_seq),
                    _ => true,
                }
            by {
                lemma_write_group_dur_log_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks, slot as u64,
                );
                if exists|gi: int| 0 <= gi && gi < ops.len() && (#[trigger] ops[gi]).occupies_slot(slot as u64, m) {
                    let gi = choose|gi: int| 0 <= gi && gi < ops.len() && (#[trigger] ops[gi]).occupies_slot(slot as u64, m);
                    let gj = choose|gj: u64|
                        gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == slot as u64;
                    assert(s2.disk.dur_log[slot] == ops[gi].block_at(gj));
                    assert(ops[gi].seq < s2.next_seq);
                }
            };
            if s2.used_blocks < m {
                let wh2 = s2.write_head_block;
                lemma_write_group_dur_log_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks, wh2,
                );
                assert forall|gi: int| 0 <= gi && gi < ops.len()
                    implies !(#[trigger] ops[gi]).occupies_slot(wh2, m)
                by {
                    if ops[gi].occupies_slot(wh2, m) {
                        let gj = choose|gj: u64|
                            gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == wh2;
                        let go = sum_len_blocks(ops, 0, gi);
                        lemma_sum_len_blocks_split(ops, 0, gi, ops.len() as int);
                        lemma_sum_len_blocks_split(ops, gi, gi + 1, ops.len() as int);
                        lemma_sum_len_blocks_single(ops, gi);
                        lemma_ring_add_assoc(s.write_head_block, go as u64, gj, m);
                        lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, (go + gj as nat) as u64, m);
                        lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, total, m);
                        lemma_ring_add_inj(
                            s.committed_ub.log_head_block,
                            (s.used_blocks + go as u64 + gj) as u64,
                            (s.used_blocks + total) as u64,
                            m,
                        );
                        assert(false);
                    }
                };
                assert(s2.disk.dur_log[wh2 as int] == s.disk.dur_log[wh2 as int]);
                match s.disk.dur_log[wh2 as int] {
                    RawLogBlock::Record { key, seq, .. } => {
                        if key == s.committed_ub.log_key {
                            assert(seq < s.next_seq);
                        }
                    }
                    _ => {}
                }
            }
            assert(s2.disk.dur_log.len() == m as nat) by {
                lemma_write_group_dur_log_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks, 0,
                );
            };
        }
        _ => assert(false),
    }
}

/// Helper for `PowerLossCrash`: preserves `state_wf`.
#[verifier::rlimit(50)]
#[verifier::spinoff_prover]
proof fn lemma_step_power_loss_crash_wf(
    s: State,
    s2: State,
    flushed_data: Set<BlockId>,
    flush_ub_p: bool,
    tear_ub_p: bool,
    flush_ub_m: bool,
    tear_ub_m: bool,
    persisted_log_slots: Set<nat>,
    torn_log_slots: Set<nat>,
    persisted_zero_slots: Set<nat>,
)
    requires
        state_wf(s),
        next_step(s, s2, Step::PowerLossCrash {
            flushed_data, flush_ub_p, tear_ub_p, flush_ub_m, tear_ub_m,
            persisted_log_slots, torn_log_slots, persisted_zero_slots,
        }),
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    lemma_next_txg_slot_ne(s.committed_txg);

    match s.phase {
        Phase::AppendingGroup { ops } => {
            let w0 = s.committed_ub.log_replay_from as int;
            let k = spec_persisted_group_prefix(ops, s2.disk.dur_log, m, 0);
            lemma_persisted_prefix_sound(ops, s2.disk.dur_log, m, 0);
            assert(s2.crashed_pending_ops =~= ops.subrange(0, k as int));
            let target_ops = expected_post_crash_ops(s2.pre_crash_acked, s2.crashed_pending_ops);
            let target_len = target_ops.len() as int;
            // Active records `[w0, next_seq)` remain untouched.
            assert forall|i: int, j: u64|
                w0 <= i && i < s.next_seq as int && j < s.acked_ops[i].len_blocks
                implies s2.disk.dur_log[ring_add(s.acked_ops[i].start_block, j, m) as int]
                    == #[trigger] s.acked_ops[i].block_at(j)
            by {
                let slot = ring_add(s.acked_ops[i].start_block, j, m);
                lemma_apply_group_crash_mask_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                    persisted_log_slots, torn_log_slots, slot,
                );
                assert forall|gi: int| 0 <= gi && gi < ops.len()
                    implies !(#[trigger] ops[gi]).occupies_slot(slot, m)
                by {
                    if ops[gi].occupies_slot(slot, m) {
                        let gj = choose|gj: u64|
                            gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == slot;
                        lemma_group_slots_disjoint_from_active(
                            s.acked_ops, w0, s.next_seq as int, m, s.committed_ub.log_head_block,
                            s.committed_ub.log_key, s.write_head_block, ops, s.next_seq,
                            (s.committed_txg + 1) as u64, s.used_blocks, gi, gj,
                        );
                        assert(s.acked_ops[i].occupies_slot(slot, m));
                        assert(false);
                    }
                };
            };
            // Key freshness (s2.key_committed == false).
            assert forall|slot: int| 0 <= slot && slot < m as int
                implies match #[trigger] s2.disk.dur_log[slot] {
                    RawLogBlock::Record { key, .. } => s2.used_keys.contains(key),
                    _ => true,
                }
            by {
                lemma_apply_group_crash_mask_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                    persisted_log_slots, torn_log_slots, slot as u64,
                );
                if exists|gi: int| 0 <= gi && gi < ops.len() && (#[trigger] ops[gi]).occupies_slot(slot as u64, m) {
                    let gi = choose|gi: int| 0 <= gi && gi < ops.len() && (#[trigger] ops[gi]).occupies_slot(slot as u64, m);
                    let gj = choose|gj: u64|
                        gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == slot as u64;
                    assert(s2.disk.dur_log[slot] == (if torn_log_slots.contains(slot as nat) {
                        RawLogBlock::Torn
                    } else if persisted_log_slots.contains(slot as nat) {
                        ops[gi].block_at(gj)
                    } else {
                        s.disk.dur_log[slot]
                    }));
                }
            };
            assert(s2.disk.dur_log.len() == m as nat) by {
                lemma_apply_group_crash_mask_spec(
                    s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                    (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                    persisted_log_slots, torn_log_slots, 0,
                );
            };
            if k > 0 {
                lemma_sum_len_blocks_ext(s2.crashed_pending_ops, ops, 0, k as int);
                lemma_sum_len_blocks_split(ops, 0, k as int, ops.len() as int);
                assert forall|gi: int| 0 <= gi && gi < k as int implies {
                    let op = #[trigger] s2.crashed_pending_ops[gi];
                    let off = sum_len_blocks(s2.crashed_pending_ops, 0, gi);
                    op.seq as nat == (s.next_seq as nat) + (gi as nat)
                        && op.txg == (s.committed_txg + 1) as u64 && op.key == s.committed_ub.log_key
                        && op.half_ring_ok(m)
                        && op.start_block == ring_add(s.write_head_block, off as u64, m)
                        && op.start_block < m
                } by {
                    lemma_sum_len_blocks_ext(s2.crashed_pending_ops, ops, 0, gi);
                    lemma_sum_len_blocks_split(ops, 0, gi, ops.len() as int);
                };
                assert forall|i: int, j: u64|
                    w0 <= i && i < target_len && j < target_ops[i].len_blocks
                    implies s2.disk.dur_log[ring_add(target_ops[i].start_block, j, m) as int]
                        == #[trigger] target_ops[i].block_at(j)
                by {
                    if i < s.next_seq as int {
                        assert(target_ops[i] == s.acked_ops[i]);
                        assert(s.acked_ops[i].block_at(j) == target_ops[i].block_at(j));
                    } else {
                        let gi = i - s.next_seq as int;
                        assert(target_ops[i] == ops[gi]);
                        assert(op_durable(s2.disk.dur_log, m, ops[gi]));
                        assert(ops[gi].block_at(j) == target_ops[i].block_at(j));
                    }
                };
            }
            // Tail-blocked proof at `target_len` (works for ANY per-block subset!).
            lemma_sum_len_blocks_concat(s2.pre_crash_acked, s2.crashed_pending_ops, w0);
            let used_t = sum_len_blocks(target_ops, w0, target_len);
            if used_t < m as nat {
                let stop_h = ring_add(s.committed_ub.log_head_block, used_t as u64, m);
                if k < ops.len() {
                    let bad_op = ops[k as int];
                    assert(sum_len_blocks(s2.crashed_pending_ops, 0, k as int) == sum_len_blocks(ops, 0, k as int)) by {
                        lemma_sum_len_blocks_ext(s2.crashed_pending_ops, ops, 0, k as int);
                    };
                    lemma_ring_add_assoc(
                        s.committed_ub.log_head_block, s.used_blocks, sum_len_blocks(ops, 0, k as int) as u64, m,
                    );
                    assert(stop_h == bad_op.start_block);
                    assert(target_len as u64 == bad_op.seq);
                    assert(!op_durable(s2.disk.dur_log, m, bad_op));
                    let j0 = choose|j: u64|
                        j < bad_op.len_blocks
                            && s2.disk.dur_log[ring_add(bad_op.start_block, j, m) as int] != (#[trigger] bad_op.block_at(j));
                    lemma_record_tail_matches_iff(s2.disk.dur_log, m, bad_op.start_block, bad_op, 1);
                    let hd_slot = bad_op.start_block;
                    lemma_ring_add_eval(hd_slot, 0, m);
                    lemma_apply_group_crash_mask_spec(
                        s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                        (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                        persisted_log_slots, torn_log_slots, hd_slot,
                    );
                    if s2.disk.dur_log[hd_slot as int] != bad_op.block_at(0) {
                        if !torn_log_slots.contains(hd_slot as nat) {
                            assert(!persisted_log_slots.contains(hd_slot as nat));
                            assert(s2.disk.dur_log[hd_slot as int] == s.disk.dur_log[hd_slot as int]);
                            match s.disk.dur_log[hd_slot as int] {
                                RawLogBlock::Record { key, seq, .. } => {
                                    if key == s.committed_ub.log_key {
                                        assert(seq < s.next_seq && s.next_seq <= bad_op.seq);
                                    }
                                }
                                _ => {}
                            }
                        }
                    } else {
                        assert(j0 >= 1);
                        assert(!spec_record_tail_matches(s2.disk.dur_log, m, hd_slot, bad_op, 1));
                    }
                    assert(spec_tail_blocked_at(s2.disk.dur_log, m, s.committed_ub.log_key, stop_h, target_len as u64));
                } else {
                    let total = sum_len_blocks(ops, 0, ops.len() as int) as u64;
                    assert(s2.crashed_pending_ops =~= ops);
                    lemma_apply_group_crash_mask_spec(
                        s.disk.dur_log, m, ops, s.write_head_block, s.next_seq,
                        (s.committed_txg + 1) as u64, s.committed_ub.log_key, s.used_blocks,
                        persisted_log_slots, torn_log_slots, stop_h,
                    );
                    assert forall|gi: int| 0 <= gi && gi < ops.len()
                        implies !(#[trigger] ops[gi]).occupies_slot(stop_h, m)
                    by {
                        if ops[gi].occupies_slot(stop_h, m) {
                            let gj = choose|gj: u64|
                                gj < ops[gi].len_blocks && (#[trigger] ring_add(ops[gi].start_block, gj, m)) == stop_h;
                            let go = sum_len_blocks(ops, 0, gi);
                            lemma_sum_len_blocks_split(ops, 0, gi, ops.len() as int);
                            lemma_sum_len_blocks_split(ops, gi, gi + 1, ops.len() as int);
                            lemma_sum_len_blocks_single(ops, gi);
                            lemma_ring_add_assoc(s.write_head_block, go as u64, gj, m);
                            lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, (go + gj as nat) as u64, m);
                            lemma_ring_add_inj(
                                s.committed_ub.log_head_block,
                                (s.used_blocks + go as u64 + gj) as u64,
                                used_t as u64,
                                m,
                            );
                            assert(false);
                        }
                    };
                    assert(s2.disk.dur_log[stop_h as int] == s.disk.dur_log[stop_h as int]);
                    match s.disk.dur_log[stop_h as int] {
                        RawLogBlock::Record { key, seq, .. } => {
                            if key == s.committed_ub.log_key {
                                assert(seq < s.next_seq && s.next_seq <= target_len as u64);
                            }
                        }
                        _ => {}
                    }
                    assert(spec_tail_blocked_at(s2.disk.dur_log, m, s.committed_ub.log_key, stop_h, target_len as u64));
                }
            }
        }
        Phase::ZeroingRing => {
            let w0 = s.committed_ub.log_replay_from as int;
            assert(w0 == s.next_seq as int) by {
                if w0 < s.next_seq as int {
                    lemma_sum_len_blocks_split(s.acked_ops, w0, w0 + 1, s.next_seq as int);
                    lemma_sum_len_blocks_single(s.acked_ops, w0);
                    assert(s.acked_ops[w0].half_ring_ok(m));
                    assert(false);
                }
            };
            assert forall|slot: int| 0 <= slot && slot < m as int
                implies match #[trigger] s2.disk.dur_log[slot] {
                    RawLogBlock::Record { key, .. } => s2.used_keys.contains(key),
                    _ => true,
                }
            by {
                lemma_apply_zero_crash_mask_spec(s.disk.dur_log, m, persisted_zero_slots, m, slot as u64);
            };
            assert(s2.disk.dur_log.len() == m as nat) by {
                lemma_apply_zero_crash_mask_spec(s.disk.dur_log, m, persisted_zero_slots, m, 0);
            };
            lemma_apply_zero_crash_mask_spec(s.disk.dur_log, m, persisted_zero_slots, m, s.write_head_block);
            if persisted_zero_slots.contains(s.write_head_block as nat) {
                assert(s2.disk.dur_log[s.write_head_block as int] == RawLogBlock::Zero);
            } else {
                assert(s2.disk.dur_log[s.write_head_block as int] == s.disk.dur_log[s.write_head_block as int]);
                assert(spec_tail_blocked_at(
                    s2.disk.dur_log, m, s.committed_ub.log_key, s.write_head_block, s.next_seq,
                )) by {
                    if s.disk.dur_log[s.write_head_block as int] != RawLogBlock::Zero {
                        match s.disk.dur_log[s.write_head_block as int] {
                            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                                if key == s.committed_ub.log_key && part_idx == 0
                                    && start_block == s.write_head_block && txg != 0
                                    && len_blocks > 0 && (len_blocks as nat) * 2 <= (m as nat) + 1
                                    && len_blocks <= m && seq == s.next_seq
                                {
                                    let cand = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                                    lemma_record_tail_matches_iff(s.disk.dur_log, m, start_block, cand, 1);
                                    lemma_record_tail_matches_iff(s2.disk.dur_log, m, start_block, cand, 1);
                                    let j0 = choose|j: u64|
                                        1 <= j && j < len_blocks
                                            && s.disk.dur_log[ring_add(start_block, j, m) as int] != (#[trigger] cand.block_at(j));
                                    let s0 = ring_add(start_block, j0, m);
                                    lemma_apply_zero_crash_mask_spec(s.disk.dur_log, m, persisted_zero_slots, m, s0);
                                    assert(s2.disk.dur_log[s0 as int] != cand.block_at(j0));
                                }
                            }
                            _ => {}
                        }
                    }
                };
            }
        }
        _ => {}
    }

    assert(s2.disk.dur_primary_ub[cslot as int].decode_valid_for(s2.layout, cslot) == Some(s2.committed_ub)
        || s2.disk.dur_mirror_ub[cslot as int].decode_valid_for(s2.layout, cslot) == Some(s2.committed_ub));
    lemma_open_newest_uberblock_sound(s2.disk.dur_primary_ub, s2.disk.dur_mirror_ub, s2.layout);
    if !is_crashed_or_replaying(s.phase) {
        match spec_open_newest_uberblock(s2.disk.dur_primary_ub, s2.disk.dur_mirror_ub, s2.layout) {
            None => assert(false),
            Some(ub_rec) => {
                let target_ops = expected_post_crash_ops(s2.pre_crash_acked, s2.crashed_pending_ops);
                let target_len = target_ops.len() as int;
                let lo = ub_rec.log_replay_from as int;
                let w0 = s2.committed_ub.log_replay_from as int;
                let used_t = sum_len_blocks(target_ops, lo, target_len);
                lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
                lemma_sum_len_blocks_concat(s2.pre_crash_acked, s2.crashed_pending_ops, lo);
                if used_t < m as nat && ub_rec.txg == s2.committed_txg + 1 {
                    if s2.ring_zeroed {
                        assert(s2.disk.dur_log[ring_add(ub_rec.log_head_block, used_t as u64, m) as int] == RawLogBlock::Zero);
                    } else {
                        assert(s2.crashed_pending_ops.len() == 0);
                        assert(target_ops =~= s.acked_ops);
                        let stop_h = ring_add(ub_rec.log_head_block, used_t as u64, m);
                        assert(stop_h == s2.write_head_block) by {
                            lemma_ring_add_assoc(
                                s.committed_ub.log_head_block,
                                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                                used_t as u64,
                                m,
                            );
                        };
                        if s.used_blocks == m {
                            lemma_ring_add_eval(s.committed_ub.log_head_block, m, m);
                            if s.next_seq == w0 as u64 {
                                lemma_sum_len_blocks_empty(s.acked_ops, w0, s.next_seq as int);
                                assert(false);
                            }
                            assert(s.acked_ops[w0].start_block == s.committed_ub.log_head_block) by {
                                lemma_sum_len_blocks_empty(s.acked_ops, w0, w0);
                                lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
                            };
                            assert(ring_add(s.acked_ops[w0].start_block, 0, m) == s.write_head_block) by {
                                lemma_ring_add_eval(s.write_head_block, 0, m);
                            };
                            assert(s.disk.dur_log[s.write_head_block as int] == s.acked_ops[w0].block_at(0));
                            assert(s.acked_ops[w0].seq == w0 as u64 && (w0 as u64) < s.next_seq);
                        }
                    }
                } else if used_t < m as nat && ub_rec.txg == s2.committed_txg {
                    assert(ub_rec == s2.committed_ub);
                    assert(lo == w0);
                    if s2.crashed_pending_ops.len() == 0 {
                        assert(used_t == s.used_blocks as nat);
                        assert(ring_add(ub_rec.log_head_block, used_t as u64, m) == s.write_head_block);
                    }
                    assert(spec_tail_blocked_at(
                        s2.disk.dur_log, m, ub_rec.log_key,
                        ring_add(ub_rec.log_head_block, used_t as u64, m), target_len as u64,
                    ));
                }
            }
        }
    } else {
        assert(s2.disk.dur_primary_ub =~= s.disk.dur_primary_ub);
        assert(s2.disk.dur_mirror_ub =~= s.disk.dur_mirror_ub);
    }
    assert(s.disk.dur_data_blocks.subset_of(s2.disk.dur_data_blocks));
    assert(s2.ring_zeroed ==> is_all_zero_log(s2.disk.dur_log, m));
    assert(s2.pre_crash_acked =~= s2.acked_ops);
    assert(s2.disk.dur_log.len() == m as nat);
    assert(state_wf(s2));
}

/// Helper for `FinishRecoveryRemount`: preserves `state_wf`.
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
proof fn lemma_step_finish_remount_wf(s: State, s2: State)
    requires
        state_wf(s),
        next_step(s, s2, Step::FinishRecoveryRemount),
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    match (s.phase, s.last_recovered_ub, s.last_recovered_ops) {
        (Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, .. }, Some(_), Some(rec_ops)) => {
            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
            let lo = ub.log_replay_from as int;
            let w0 = s.committed_ub.log_replay_from as int;
            let target_len = target_ops.len() as int;
            assert(rec_ops =~= target_ops);
            lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
            lemma_replay_from_sound(s.disk.dur_log, m, ub.log_key, ub.log_head_block, ub.log_replay_from, 0, 1);
            lemma_replay_from_blocks_eq_sum(s.disk.dur_log, m, ub.log_key, ub.log_head_block, ub.log_replay_from, 0, 1);
            lemma_sum_len_blocks_subrange(target_ops, lo, target_len);
            if s.crashed_pending_ops.len() > 0 {
                assert forall|j: int| 0 <= j && j < s.crashed_pending_ops.len()
                    implies (#[trigger] s.crashed_pending_ops[j]).txg == (s.committed_txg + 1) as u64
                by {};
                lemma_ops_txg_mono_concat_const(s.acked_ops, s.crashed_pending_ops, (s.committed_txg + 1) as u64);
                lemma_ops_txg_mono_to_range(rec_ops, lo, target_len);
            } else {
                assert(target_ops =~= s.acked_ops);
                lemma_ops_txg_mono_to_range(rec_ops, lo, target_len);
            }
            if ub.txg == s.committed_txg {
                assert(ub == s.committed_ub);
                lemma_sum_len_blocks_empty(s.acked_ops, w0, lo);
                lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
            }
            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
            lemma_sum_len_blocks_concat(s.acked_ops, s.crashed_pending_ops, lo);
            assert forall|i: int| lo <= i && i < target_len implies {
                let rec = #[trigger] rec_ops[i];
                let off = sum_len_blocks(rec_ops, lo, i);
                rec.seq as nat == i as nat && rec.txg >= 1 && rec.key == ub.log_key
                    && rec.half_ring_ok(m)
                    && rec.start_block == ring_add(ub.log_head_block, off as u64, m)
                    && rec.start_block < m
            } by {
                if i < s.next_seq as int {
                    lemma_sum_len_blocks_ext(rec_ops, s.acked_ops, lo, i);
                    lemma_sum_len_blocks_split(s.acked_ops, w0, lo, i);
                    lemma_sum_len_blocks_split(s.acked_ops, w0, i, s.next_seq as int);
                    lemma_ring_add_assoc(
                        s.committed_ub.log_head_block,
                        sum_len_blocks(s.acked_ops, w0, lo) as u64,
                        sum_len_blocks(s.acked_ops, lo, i) as u64,
                        m,
                    );
                } else {
                    let gi = i - s.next_seq as int;
                    lemma_sum_len_blocks_split(rec_ops, lo, s.next_seq as int, i);
                    lemma_sum_len_blocks_ext(rec_ops, s.acked_ops, lo, s.next_seq as int);
                    lemma_sum_len_blocks_shift_any(rec_ops, s.crashed_pending_ops, s.next_seq as int, i);
                    lemma_sum_len_blocks_split(s.crashed_pending_ops, 0, gi, s.crashed_pending_ops.len() as int);
                    lemma_ring_add_assoc(
                        s.committed_ub.log_head_block,
                        sum_len_blocks(s.acked_ops, w0, lo) as u64,
                        sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                        m,
                    );
                    lemma_ring_add_assoc(
                        ub.log_head_block,
                        sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                        sum_len_blocks(s.crashed_pending_ops, 0, gi) as u64,
                        m,
                    );
                }
            };
            assert forall|i: int, j: u64|
                lo <= i && i < target_len && j < rec_ops[i].len_blocks
                implies s2.disk.dur_log[ring_add(rec_ops[i].start_block, j, m) as int]
                    == #[trigger] rec_ops[i].block_at(j)
            by {
                if s.crashed_pending_ops.len() == 0 {
                    assert(rec_ops[i] == s.acked_ops[i]);
                    assert(s.acked_ops[i].block_at(j) == rec_ops[i].block_at(j));
                }
            };
        }
        _ => assert(false),
    }
}

/// Composed inductive step preservation: `state_wf(s) && next_step(s, s2, step) ==> state_wf(s2)`.
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
pub proof fn lemma_next_step_preserves_wf(s: State, s2: State, step: Step)
    requires
        state_wf(s),
        next_step(s, s2, step),
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    lemma_next_txg_slot_ne(s.committed_txg);

    match step {
        Step::BeginTxgWriteData { new_blocks, ckpt_seq, new_key } => {
            if new_key.is_some() {
                lemma_ring_zeroed_implies_empty(s);
            }
        }
        Step::FlushBarrier1 => {
            match s.phase {
                Phase::WritingData { next_txg, .. } => {
                    assert(s2.tree_blocks[next_txg].subset_of(s2.disk.dur_data_blocks));
                }
                _ => assert(false),
            }
        }
        Step::WriteUbPrimary | Step::WriteUbMirror | Step::BeginLogAppendGroup { .. }
        | Step::BeginZeroFreeRing | Step::IoFailLatch => {}
        Step::FlushBarrier2 => lemma_step_flush_barrier2_wf(s, s2),
        Step::FlushLogAppend => lemma_step_flush_log_append_wf(s, s2),
        Step::FlushZeroFreeRing => {
            let w0 = s.committed_ub.log_replay_from as int;
            if w0 < s.next_seq as int {
                lemma_sum_len_blocks_split(s.acked_ops, w0, w0 + 1, s.next_seq as int);
                lemma_sum_len_blocks_single(s.acked_ops, w0);
                assert(s.acked_ops[w0].half_ring_ok(m));
                assert(false);
            }
            assert(s2.disk.dur_log[s2.write_head_block as int] == RawLogBlock::Zero);
        }
        Step::HostileFreeSlotWrite { slot, bad_block } => {
            assert forall|i: int, j: u64|
                s.committed_ub.log_replay_from as int <= i && i < s.next_seq as int
                    && j < s.acked_ops[i].len_blocks
                implies s2.disk.dur_log[ring_add(s.acked_ops[i].start_block, j, m) as int]
                    == #[trigger] s.acked_ops[i].block_at(j)
            by {
                if ring_add(s.acked_ops[i].start_block, j, m) == slot {
                    assert(s.acked_ops[i].occupies_slot(slot, m));
                    assert(false);
                }
            };
            if s2.used_blocks < m {
                lemma_tail_blocked_after_non_forging_write(
                    s.disk.dur_log, m, s.committed_ub.log_key, s.write_head_block, s.next_seq, slot, bad_block,
                );
            }
        }
        Step::PowerLossCrash {
            flushed_data, flush_ub_p, tear_ub_p, flush_ub_m, tear_ub_m,
            persisted_log_slots, torn_log_slots, persisted_zero_slots,
        } => {
            lemma_step_power_loss_crash_wf(
                s, s2, flushed_data, flush_ub_p, tear_ub_p, flush_ub_m, tear_ub_m,
                persisted_log_slots, torn_log_slots, persisted_zero_slots,
            );
        }
        Step::StartRecovery { min_txg } => {
            match spec_open_newest_uberblock_min_txg(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout, min_txg) {
                OpenUbResult::Ok(Some(ub)) => {
                    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub)
                        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub));
                    lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
                    lemma_replay_from_sound(s.disk.dur_log, m, ub.log_key, ub.log_head_block, ub.log_replay_from, 0, 1);
                    lemma_crashed_replay_matches_target(s, ub);
                }
                _ => assert(false),
            }
        }
        Step::ReplayStep => {
            match s.phase {
                Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
                    match spec_decode_one_record(
                        s.disk.dur_log, m, ub.log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
                    ) {
                        DecodeStepResult::Decoded(op) => {
                            let rem = spec_replay_from(
                                s.disk.dur_log, m, ub.log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
                            );
                            let next_cursor = ring_add(cursor_block, op.len_blocks, m);
                            let tail = spec_replay_from(
                                s.disk.dur_log, m, ub.log_key, next_cursor,
                                (expected_seq + 1) as u64, (replayed_blocks + op.len_blocks) as u64, op.txg,
                            );
                            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
                            lemma_ring_add_eval(cursor_block, op.len_blocks, m);
                            assert(rem.records =~= seq![op] + tail.records);
                            assert(s2.replay_applied + tail.records =~= s.replay_applied + rem.records);
                            assert(s.replay_applied.len() + rem.records.len() == target_ops.len() - ub.log_replay_from as int);
                        }
                        DecodeStepResult::Stopped(_) => assert(false),
                    }
                }
                _ => assert(false),
            }
        }
        Step::ReplayFinish => {
            match s.phase {
                Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
                    let rem = spec_replay_from(
                        s.disk.dur_log, m, ub.log_key, cursor_block, expected_seq, replayed_blocks, effective_min_txg,
                    );
                    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
                    assert(rem.records =~= Seq::<LogicalOp>::empty());
                    assert(s.replay_applied =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int));
                    assert(s.pre_crash_acked.subrange(0, ub.log_replay_from as int) + s.replay_applied =~= target_ops);
                }
                _ => assert(false),
            }
        }
        Step::FinishRecoveryRemount => lemma_step_finish_remount_wf(s, s2),
    }
}

pub proof fn lemma_next_preserves_wf(s: State, s2: State)
    requires state_wf(s), next(s, s2),
    ensures state_wf(s2),
{
    let step = choose|step: Step| next_step(s, s2, step);
    lemma_next_step_preserves_wf(s, s2, step);
}

// ---------------------------------------------------------------------------
// Section 6: Trace-level safety theorems & concrete `reachable(s)` witnesses
// ---------------------------------------------------------------------------

pub proof fn theorem_trace_safety_in(s: State, n: nat)
    requires reachable_in(s, n),
    ensures state_wf(s),
    decreases n,
{
    if n == 0 {
        let (layout, init_key, init_tree) = choose|l: PoolLayout, k: LogKey, t: Set<BlockId>| l.wf() && k != 0 && s == init(l, k, t);
        lemma_init_wf(layout, init_key, init_tree);
    } else {
        let prev = choose|prev: State| reachable_in(prev, (n - 1) as nat) && next(prev, s);
        theorem_trace_safety_in(prev, (n - 1) as nat);
        lemma_next_preserves_wf(prev, s);
    }
}

pub proof fn theorem_trace_safety(s: State)
    requires reachable(s),
    ensures state_wf(s),
{
    let n = choose|n: nat| reachable_in(s, n);
    theorem_trace_safety_in(s, n);
}

/// **Theorem 1 — Atomic Uberblock Recovery**: on every reachable state,
/// `spec_open_newest_uberblock` returns a valid uberblock at exact `T` or `T + 1`
/// with all referenced tree blocks durable in `dur_data_blocks`.
pub proof fn theorem_atomic_uberblock_recovery(s: State)
    requires reachable(s),
    ensures
        ({
            let found = spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
            found.is_some() && ({
                let ub = found.unwrap();
                (ub.txg == s.committed_txg || ub.txg == s.committed_txg + 1)
                    && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
            })
        }),
{
    theorem_trace_safety(s);
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub));
    lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
}

/// **Theorem 2 — Exactly-Once Intent-Log Replay (for `append_group` prefixes)**:
/// On every reachable crashed or recovering state, recovery yields
/// `pre_crash_acked + crashed_pending_ops`, where `crashed_pending_ops` is a
/// contiguous prefix (`0..=group.len()`) of the unacknowledged in-flight group
/// (zero skipped, zero duplicated, zero records after the first missing/torn/
/// wrong-key/gapped block).
pub proof fn theorem_exactly_once_replay(s: State)
    requires
        reachable(s),
        is_crashed_or_replaying(s.phase),
    ensures
        ({
            let found = spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
            found.is_some() && ({
                let ub = found.unwrap();
                let replayed = spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records;
                let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
                let recovered = target_ops.subrange(0, ub.log_replay_from as int) + replayed;
                recovered =~= target_ops
                    && (forall|i: int| 0 <= i && i < s.acked_ops.len() ==>
                        (#[trigger] recovered[i]) == s.acked_ops[i] && recovered[i].seq as nat == i as nat)
                    && (forall|i: int, j: int|
                        0 <= i && i < recovered.len() && 0 <= j && j < recovered.len() && i != j
                        ==> (#[trigger] recovered[i]).seq != (#[trigger] recovered[j]).seq)
            })
        }),
{
    theorem_trace_safety(s);
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub));
    lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
    let ub = spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout).unwrap();
    lemma_crashed_replay_matches_target(s, ub);
    let replayed = spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records;
    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_ops);
    let recovered = target_ops.subrange(0, ub.log_replay_from as int) + replayed;
    assert(recovered =~= target_ops);
    assert forall|i: int, j: int|
        0 <= i && i < recovered.len() && 0 <= j && j < recovered.len() && i != j
        implies (#[trigger] recovered[i]).seq != (#[trigger] recovered[j]).seq
    by {
        if i < s.acked_ops.len() {
            assert(recovered[i] == s.acked_ops[i]);
        } else {
            assert(recovered[i].seq as nat == i as nat);
        }
        if j < s.acked_ops.len() {
            assert(recovered[j] == s.acked_ops[j]);
        } else {
            assert(recovered[j].seq as nat == j as nat);
        }
    };
}

/// **Theorem 3 — Monotone Commit ("Committed Never Lost")**:
/// Every transition keeps `committed_txg` non-decreasing and `acked_ops` a
/// prefix of its successor.
pub proof fn theorem_monotone_commit(s: State, s2: State)
    requires
        state_wf(s),
        next(s, s2),
    ensures
        s2.committed_txg >= s.committed_txg,
        s.acked_ops.len() <= s2.acked_ops.len(),
        s2.acked_ops.subrange(0, s.acked_ops.len() as int) =~= s.acked_ops,
{
    let step = choose|step: Step| next_step(s, s2, step);
    match step {
        Step::FlushBarrier2 => {}
        Step::FlushLogAppend => {}
        Step::FinishRecoveryRemount => {
            match (s.phase, s.last_recovered_ub, s.last_recovered_ops) {
                (Phase::Replaying { ub, .. }, Some(_), Some(rec_ops)) => {
                    assert(rec_ops =~= s.pre_crash_acked + s.crashed_pending_ops);
                    assert(s.pre_crash_acked =~= s.acked_ops);
                }
                _ => assert(false),
            }
        }
        _ => {}
    }
}

/// **Theorem 4 — Fail-Volume Latch Freezes State**:
/// Once `failed` is latched, every non-crash/non-recovery step keeps
/// `failed == true` and leaves `committed_txg`, `committed_ub`, and `acked_ops`
/// unchanged.
pub proof fn theorem_failed_latch_freezes_state(s: State, s2: State, step: Step)
    requires
        state_wf(s),
        s.failed,
        next_step(s, s2, step),
        match step {
            Step::PowerLossCrash { .. }
            | Step::StartRecovery { .. }
            | Step::ReplayStep
            | Step::ReplayFinish
            | Step::FinishRecoveryRemount => false,
            _ => true,
        },
    ensures
        s2.failed,
        s2.committed_txg == s.committed_txg,
        s2.committed_ub == s.committed_ub,
        s2.acked_ops == s.acked_ops,
{
}

// ---------------------------------------------------------------------------
// Concrete `reachable(s)` witnesses (covering all recovery & failure paths)
// ---------------------------------------------------------------------------

proof fn lemma_step_reachable(s: State, s2: State, step: Step, n: nat)
    requires reachable_in(s, n), next_step(s, s2, step),
    ensures reachable_in(s2, n + 1), reachable(s2),
{
    assert(next(s, s2));
    assert(reachable_in(s2, n + 1));
    assert(reachable(s2));
}

pub open spec fn tiny_layout() -> PoolLayout {
    PoolLayout { total_blocks: 200, log_blocks: 4 }
}

spec fn clean_crash() -> Step {
    Step::PowerLossCrash {
        flushed_data: Set::empty(),
        flush_ub_p: false, tear_ub_p: false,
        flush_ub_m: false, tear_ub_m: false,
        persisted_log_slots: Set::empty(),
        torn_log_slots: Set::empty(),
        persisted_zero_slots: Set::empty(),
    }
}

/// Helper: verify one odd-sized `log_blocks = 5` pool accepts `len_blocks = 3`.
pub proof fn lemma_odd_log_blocks_half_ring_parity()
    ensures
        (LogicalOp { seq: 0, txg: 1, start_block: 0, len_blocks: 3, key: 0xAA, op_id: 1 }).half_ring_ok(5),
        !(LogicalOp { seq: 0, txg: 1, start_block: 0, len_blocks: 4, key: 0xAA, op_id: 1 }).half_ring_ok(5),
{
}

/// **Witness (a)**: Mid-TXG crash before Barrier #2 (primary UB torn) rolls back to `T = 1`.
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_mid_txg_crash_rollback()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Crashed && s.committed_txg == 1
            && spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout)
                == Some(s.committed_ub),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));
    let new_blks = Set::empty().insert(69u64);
    assert(layout.is_data_block(69u64));
    let s1 = State {
        disk: DiskState { buf_data_blocks: s0.disk.buf_data_blocks.union(new_blks), ..s0.disk },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 0, ckpt_head: 0, new_key: None },
        staged_data_blocks: new_blks,
        ..s0
    };
    let st1 = Step::BeginTxgWriteData { new_blocks: new_blks, ckpt_seq: 0, new_key: None };
    assert(next_step(s0, s1, st1));
    lemma_step_reachable(s0, s1, st1, 0);

    let ub2 = UbEntry { version: 1, txg: 2, log_replay_from: 0, log_head_block: 0, log_key: 0xAA, checksum_valid: true };
    let s2 = State {
        disk: DiskState { dur_data_blocks: s1.disk.dur_data_blocks.union(s1.disk.buf_data_blocks), buf_data_blocks: Set::empty(), ..s1.disk },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s1.tree_blocks.insert(2, new_blks),
        staged_data_blocks: Set::empty(),
        used_keys: s1.used_keys.insert(0xAA),
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushBarrier1));
    lemma_step_reachable(s1, s2, Step::FlushBarrier1, 1);

    let s3 = State {
        disk: DiskState { buf_primary_ub: s2.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)), ..s2.disk },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None },
        ..s2
    };
    assert(next_step(s2, s3, Step::WriteUbPrimary));
    lemma_step_reachable(s2, s3, Step::WriteUbPrimary, 2);

    let crash = Step::PowerLossCrash {
        flushed_data: Set::empty(), flush_ub_p: false, tear_ub_p: true,
        flush_ub_m: false, tear_ub_m: false,
        persisted_log_slots: Set::empty(), torn_log_slots: Set::empty(), persisted_zero_slots: Set::empty(),
    };
    let s4 = State {
        disk: DiskState {
            dur_primary_ub: s3.disk.dur_primary_ub.update(2, RawUbSlot::Torn),
            dur_mirror_ub: s3.disk.dur_mirror_ub.update(2, s3.disk.dur_mirror_ub[2]),
            dur_data_blocks: s3.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s3.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        pre_crash_acked: s3.acked_ops,
        crashed_pending_ops: Seq::empty(),
        replay_applied: Seq::empty(),
        ..s3
    };
    assert(next_step(s3, s4, crash));
    lemma_step_reachable(s3, s4, crash, 3);
    theorem_atomic_uberblock_recovery(s4);
    assert(s4.disk.dur_primary_ub[1].decode_valid_for(s4.layout, 1) == Some(s4.committed_ub));
    lemma_open_newest_uberblock_eq(s4.disk.dur_primary_ub, s4.disk.dur_mirror_ub, s4.layout, s4.committed_ub);
}

/// **Witness (b) & (c)**: Pre-Barrier-2 crash with primary UB flushed recovers `T + 1`,
/// and post-Barrier-2 crash commits `T + 1`.
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_ub_flushed_pre_and_post_barrier2()
    ensures
        (exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Crashed && s.committed_txg == 1
            && spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout).is_some()
            && spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout).unwrap().txg == 2),
        (exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Crashed && s.committed_txg == 2
            && spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout)
                == Some(s.committed_ub)),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));
    let new_blks = Set::empty().insert(69u64);
    assert(layout.is_data_block(69u64));
    let s1 = State {
        disk: DiskState { buf_data_blocks: s0.disk.buf_data_blocks.union(new_blks), ..s0.disk },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 0, ckpt_head: 0, new_key: None },
        staged_data_blocks: new_blks,
        ..s0
    };
    let st1 = Step::BeginTxgWriteData { new_blocks: new_blks, ckpt_seq: 0, new_key: None };
    assert(next_step(s0, s1, st1));
    lemma_step_reachable(s0, s1, st1, 0);

    let ub2 = UbEntry { version: 1, txg: 2, log_replay_from: 0, log_head_block: 0, log_key: 0xAA, checksum_valid: true };
    let s2 = State {
        disk: DiskState { dur_data_blocks: s1.disk.dur_data_blocks.union(s1.disk.buf_data_blocks), buf_data_blocks: Set::empty(), ..s1.disk },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s1.tree_blocks.insert(2, new_blks),
        staged_data_blocks: Set::empty(),
        used_keys: s1.used_keys.insert(0xAA),
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushBarrier1));
    lemma_step_reachable(s1, s2, Step::FlushBarrier1, 1);

    let s3 = State {
        disk: DiskState { buf_primary_ub: s2.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)), ..s2.disk },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None },
        ..s2
    };
    assert(next_step(s2, s3, Step::WriteUbPrimary));
    lemma_step_reachable(s2, s3, Step::WriteUbPrimary, 2);

    // Pre-Barrier-2 crash with primary UB flushed -> recovers TXG 2!
    let c_pre = Step::PowerLossCrash {
        flushed_data: Set::empty(), flush_ub_p: true, tear_ub_p: false,
        flush_ub_m: false, tear_ub_m: false,
        persisted_log_slots: Set::empty(), torn_log_slots: Set::empty(), persisted_zero_slots: Set::empty(),
    };
    let s3_crash = State {
        disk: DiskState {
            dur_primary_ub: s3.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s3.disk.dur_mirror_ub.update(2, s3.disk.dur_mirror_ub[2]),
            dur_data_blocks: s3.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s3.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        pre_crash_acked: s3.acked_ops,
        crashed_pending_ops: Seq::empty(),
        replay_applied: Seq::empty(),
        ..s3
    };
    assert(next_step(s3, s3_crash, c_pre));
    lemma_step_reachable(s3, s3_crash, c_pre, 3);
    assert(s3_crash.disk.dur_primary_ub[2].decode_valid_for(s3_crash.layout, 2) == Some(ub2));
    lemma_open_newest_uberblock_eq(s3_crash.disk.dur_primary_ub, s3_crash.disk.dur_mirror_ub, s3_crash.layout, ub2);

    // Continue through Mirror + Barrier #2 -> post-Barrier-2 crash commits TXG 2!
    let s4 = State {
        disk: DiskState { buf_mirror_ub: s3.disk.buf_mirror_ub.insert(2, RawUbSlot::Valid(ub2)), ..s3.disk },
        phase: Phase::WritingUbMirror { ub: ub2, new_key: None },
        ..s3
    };
    assert(next_step(s3, s4, Step::WriteUbMirror));
    lemma_step_reachable(s3, s4, Step::WriteUbMirror, 3);

    lemma_sum_len_blocks_empty(s4.acked_ops, 0, 0);
    let s5 = State {
        disk: DiskState {
            dur_primary_ub: s4.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s4.disk.dur_mirror_ub.update(2, RawUbSlot::Valid(ub2)),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(),
            ..s4.disk
        },
        phase: Phase::Idle,
        committed_txg: 2,
        committed_ub: ub2,
        used_blocks: 0,
        ..s4
    };
    assert(next_step(s4, s5, Step::FlushBarrier2));
    lemma_step_reachable(s4, s5, Step::FlushBarrier2, 4);

    let s6 = State {
        disk: DiskState {
            dur_primary_ub: s5.disk.dur_primary_ub.update(3, s5.disk.dur_primary_ub[3]),
            dur_mirror_ub: s5.disk.dur_mirror_ub.update(3, s5.disk.dur_mirror_ub[3]),
            dur_data_blocks: s5.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s5.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        pre_crash_acked: s5.acked_ops,
        crashed_pending_ops: Seq::empty(),
        replay_applied: Seq::empty(),
        ..s5
    };
    assert(next_step(s5, s6, clean_crash()));
    lemma_step_reachable(s5, s6, clean_crash(), 5);
    assert(s6.disk.dur_primary_ub[2].decode_valid_for(s6.layout, 2) == Some(ub2));
    lemma_open_newest_uberblock_eq(s6.disk.dur_primary_ub, s6.disk.dur_mirror_ub, s6.layout, ub2);
}

/// **Witness (d)**: Coalesced `append_group` + hostile wrong-key tail (`0x99`) +
/// `lemma_replay_ignores_after_first_invalid` + crash mid-replay + idempotent recovery.
#[verifier::rlimit(40)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_fsync_hostile_tail_and_recrash()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.last_recovered_ops.is_some()
            && s.last_recovered_ops.unwrap().len() == 2
            && s.last_recovered_ops.unwrap()[0].op_id == 100
            && s.last_recovered_ops.unwrap()[1].op_id == 200
            && (match s.last_stop_reason {
                Some(ReplayStopReason::MacMismatch { .. }) => true,
                _ => false,
            }),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xBB, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));

    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xBB, op_id: 100 };
    let op1 = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 1, key: 0xBB, op_id: 200 };
    let grp = seq![op0, op1];
    lemma_sum_len_blocks_empty(grp, 0, 0);
    lemma_sum_len_blocks_single(grp, 0);
    lemma_sum_len_blocks_split(grp, 0, 1, 2);
    lemma_sum_len_blocks_single(grp, 1);
    lemma_ring_add_eval(0, 0, 4);
    lemma_ring_add_eval(0, 1, 4);
    assert(sum_len_blocks(grp, 0, 2) == 2);
    let s1 = State { phase: Phase::AppendingGroup { ops: grp }, ring_zeroed: false, ..s0 };
    let st1 = Step::BeginLogAppendGroup { group: grp };
    assert(next_step(s0, s1, st1));
    lemma_step_reachable(s0, s1, st1, 0);

    let dl2 = write_group_dur_log(s1.disk.dur_log, 4, grp);
    let s2 = State {
        disk: DiskState { dur_log: dl2, ..s1.disk },
        phase: Phase::Idle,
        acked_ops: s1.acked_ops + grp,
        next_seq: 2,
        write_head_block: 2,
        used_blocks: 2,
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushLogAppend));
    lemma_step_reachable(s1, s2, Step::FlushLogAppend, 1);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, 0);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, 1);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, 2);
    assert(dl2[0] == op0.block_at(0) && dl2[1] == op1.block_at(0));

    let forged = RawLogBlock::Record { key: 0x99, seq: 2, txg: 2, start_block: 2, len_blocks: 1, part_idx: 0, op_id: 999 };
    let s2_f = State {
        disk: DiskState { dur_log: s2.disk.dur_log.update(2, forged), ..s2.disk },
        used_keys: insert_block_key(s2.used_keys, forged),
        ring_zeroed: false,
        ..s2
    };
    let st_h = Step::HostileFreeSlotWrite { slot: 2, bad_block: forged };
    assert(next_step(s2, s2_f, st_h));
    lemma_step_reachable(s2, s2_f, st_h, 2);
    // Demonstrate stopping-point locality: anything written at slot 3 past wrong-key slot 2 is ignored!
    let log_extra = s2_f.disk.dur_log.update(3, RawLogBlock::Record {
        key: 0xBB, seq: 3, txg: 2, start_block: 3, len_blocks: 1, part_idx: 0, op_id: 777,
    });
    lemma_replay_ignores_after_first_invalid(s2_f.disk.dur_log, log_extra, 4, 0xBB, 2, 2, 2, 2);

    let s3 = State {
        disk: DiskState {
            dur_primary_ub: s2_f.disk.dur_primary_ub.update(2, s2_f.disk.dur_primary_ub[2]),
            dur_mirror_ub: s2_f.disk.dur_mirror_ub.update(2, s2_f.disk.dur_mirror_ub[2]),
            dur_data_blocks: s2_f.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s2_f.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        pre_crash_acked: s2_f.acked_ops,
        crashed_pending_ops: Seq::empty(),
        replay_applied: Seq::empty(),
        ..s2_f
    };
    assert(next_step(s2_f, s3, clean_crash()));
    lemma_step_reachable(s2_f, s3, clean_crash(), 3);

    let ub1 = s3.committed_ub;
    assert(s3.disk.dur_primary_ub[1].decode_valid_for(s3.layout, 1) == Some(ub1));
    lemma_open_newest_uberblock_eq(s3.disk.dur_primary_ub, s3.disk.dur_mirror_ub, s3.layout, ub1);
    let s4 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 0, expected_seq: 0, replayed_blocks: 0, effective_min_txg: 1 },
        replay_applied: Seq::empty(), last_recovered_ub: None, last_recovered_ops: None, last_stop_reason: None,
        ..s3
    };
    assert(next_step(s3, s4, Step::StartRecovery { min_txg: Some(1) }));
    lemma_step_reachable(s3, s4, Step::StartRecovery { min_txg: Some(1) }, 4);

    // Replay op0, crash mid-replay, restart recovery, replay op0 + op1, stop at forged slot 2!
    let s5 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 1, expected_seq: 1, replayed_blocks: 1, effective_min_txg: 2 },
        replay_applied: s4.replay_applied.push(op0),
        ..s4
    };
    assert(next_step(s4, s5, Step::ReplayStep));
    lemma_step_reachable(s4, s5, Step::ReplayStep, 5);

    let s6 = State {
        disk: DiskState {
            dur_primary_ub: s5.disk.dur_primary_ub.update(2, s5.disk.dur_primary_ub[2]),
            dur_mirror_ub: s5.disk.dur_mirror_ub.update(2, s5.disk.dur_mirror_ub[2]),
            dur_data_blocks: s5.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s5.disk
        },
        phase: Phase::Crashed, replay_applied: Seq::empty(), staged_data_blocks: Set::empty(), key_committed: false, ..s5
    };
    assert(next_step(s5, s6, clean_crash()));
    lemma_step_reachable(s5, s6, clean_crash(), 6);

    assert(s6.disk.dur_primary_ub[1].decode_valid_for(s6.layout, 1) == Some(ub1));
    lemma_open_newest_uberblock_eq(s6.disk.dur_primary_ub, s6.disk.dur_mirror_ub, s6.layout, ub1);
    let s7 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 0, expected_seq: 0, replayed_blocks: 0, effective_min_txg: 1 },
        replay_applied: Seq::empty(), last_recovered_ub: None, last_recovered_ops: None, last_stop_reason: None,
        ..s6
    };
    assert(next_step(s6, s7, Step::StartRecovery { min_txg: Some(1) }));
    lemma_step_reachable(s6, s7, Step::StartRecovery { min_txg: Some(1) }, 7);

    let s8 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 1, expected_seq: 1, replayed_blocks: 1, effective_min_txg: 2 },
        replay_applied: s7.replay_applied.push(op0),
        ..s7
    };
    assert(next_step(s7, s8, Step::ReplayStep));
    lemma_step_reachable(s7, s8, Step::ReplayStep, 8);

    let s9 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 2, expected_seq: 2, replayed_blocks: 2, effective_min_txg: 2 },
        replay_applied: s8.replay_applied.push(op1),
        ..s8
    };
    assert(next_step(s8, s9, Step::ReplayStep));
    lemma_step_reachable(s8, s9, Step::ReplayStep, 9);

    let full_ops = s9.pre_crash_acked.subrange(0, 0) + s9.replay_applied;
    assert(full_ops.len() == 2 && full_ops[0].op_id == 100 && full_ops[1].op_id == 200);
    let s10 = State {
        last_recovered_ub: Some(ub1),
        last_recovered_ops: Some(full_ops),
        last_stop_reason: Some(ReplayStopReason::MacMismatch { block: 2 }),
        ..s9
    };
    assert(next_step(s9, s10, Step::ReplayFinish));
    lemma_step_reachable(s9, s10, Step::ReplayFinish, 10);
    theorem_exactly_once_replay(s10);
}

/// **Witness (e)**: Out-of-order wrapped `append_group` crash (`op1` persisted
/// without `op0` -> `op1` ignored), plus partial-group prefix (`op0` persisted,
/// `op1` torn -> recovers `[op0]`).
#[verifier::rlimit(25)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_partial_group_and_ooo_wrap_crash()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Crashed
            && s.crashed_pending_ops.len() == 0,
        exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Crashed
            && s.crashed_pending_ops.len() == 1
            && s.crashed_pending_ops[0].op_id == 10,
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xBB, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));

    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xBB, op_id: 10 };
    let op1 = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 1, key: 0xBB, op_id: 20 };
    let grp = seq![op0, op1];
    lemma_sum_len_blocks_empty(grp, 0, 0);
    lemma_sum_len_blocks_single(grp, 0);
    lemma_sum_len_blocks_split(grp, 0, 1, 2);
    lemma_sum_len_blocks_single(grp, 1);
    lemma_ring_add_eval(0, 0, 4);
    lemma_ring_add_eval(0, 1, 4);
    let s1 = State { phase: Phase::AppendingGroup { ops: grp }, ring_zeroed: false, ..s0 };
    assert(next_step(s0, s1, Step::BeginLogAppendGroup { group: grp }));
    lemma_step_reachable(s0, s1, Step::BeginLogAppendGroup { group: grp }, 0);

    // Sub-case 1: `op1` (slot 1) persisted out of order without `op0` (slot 0) -> prefix = 0!
    let p_ooo = Set::empty().insert(1nat);
    let dl_ooo = apply_group_crash_mask(s1.disk.dur_log, 4, grp, p_ooo, Set::empty());
    lemma_apply_group_crash_mask_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, p_ooo, Set::empty(), 0);
    assert(dl_ooo[0] == RawLogBlock::Zero);
    assert(!op_durable(dl_ooo, 4, op0)) by {
        assert(ring_add(0, 0, 4) == 0);
    };
    assert(spec_persisted_group_prefix(grp, dl_ooo, 4, 0) == 0);
    let c_ooo = Step::PowerLossCrash {
        flushed_data: Set::empty(), flush_ub_p: false, tear_ub_p: false,
        flush_ub_m: false, tear_ub_m: false,
        persisted_log_slots: p_ooo, torn_log_slots: Set::empty(), persisted_zero_slots: Set::empty(),
    };
    let s2_ooo = State {
        disk: DiskState {
            dur_primary_ub: s1.disk.dur_primary_ub.update(2, s1.disk.dur_primary_ub[2]),
            dur_mirror_ub: s1.disk.dur_mirror_ub.update(2, s1.disk.dur_mirror_ub[2]),
            dur_data_blocks: s1.disk.dur_data_blocks.union(Set::empty()),
            dur_log: dl_ooo, buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s1.disk
        },
        phase: Phase::Crashed, staged_data_blocks: Set::empty(), key_committed: false, ring_zeroed: false,
        pre_crash_acked: s1.acked_ops, crashed_pending_ops: grp.subrange(0, 0), replay_applied: Seq::empty(), ..s1
    };
    assert(s2_ooo.crashed_pending_ops =~= grp.subrange(0, 0));
    assert(next_step(s1, s2_ooo, c_ooo));
    lemma_step_reachable(s1, s2_ooo, c_ooo, 1);

    // Sub-case 2: `op0` (slot 0) persisted, `op1` (slot 1) torn -> prefix = 1 ([op0])!
    let p_pre = Set::empty().insert(0nat);
    let t_pre = Set::empty().insert(1nat);
    let dl_pre = apply_group_crash_mask(s1.disk.dur_log, 4, grp, p_pre, t_pre);
    lemma_apply_group_crash_mask_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, p_pre, t_pre, 0);
    lemma_apply_group_crash_mask_spec(s1.disk.dur_log, 4, grp, 0, 0, 2, 0xBB, 0, p_pre, t_pre, 1);
    assert(dl_pre[0] == op0.block_at(0) && dl_pre[1] == RawLogBlock::Torn);
    assert(op_durable(dl_pre, 4, op0));
    assert(!op_durable(dl_pre, 4, op1)) by {
        assert(ring_add(1, 0, 4) == 1);
    };
    assert(spec_persisted_group_prefix(grp, dl_pre, 4, 1) == 0);
    assert(spec_persisted_group_prefix(grp, dl_pre, 4, 0) == 1);
    let c_pre = Step::PowerLossCrash {
        flushed_data: Set::empty(), flush_ub_p: false, tear_ub_p: false,
        flush_ub_m: false, tear_ub_m: false,
        persisted_log_slots: p_pre, torn_log_slots: t_pre, persisted_zero_slots: Set::empty(),
    };
    let s2_pre = State {
        disk: DiskState {
            dur_primary_ub: s1.disk.dur_primary_ub.update(2, s1.disk.dur_primary_ub[2]),
            dur_mirror_ub: s1.disk.dur_mirror_ub.update(2, s1.disk.dur_mirror_ub[2]),
            dur_data_blocks: s1.disk.dur_data_blocks.union(Set::empty()),
            dur_log: dl_pre, buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s1.disk
        },
        phase: Phase::Crashed, staged_data_blocks: Set::empty(), key_committed: false, ring_zeroed: false,
        pre_crash_acked: s1.acked_ops, crashed_pending_ops: grp.subrange(0, 1), replay_applied: Seq::empty(), ..s1
    };
    assert(next_step(s1, s2_pre, c_pre));
    lemma_step_reachable(s1, s2_pre, c_pre, 1);
}

/// **Witness (f)**: Full post-recovery lifecycle proving NO deadlock (P1-1 fixed!):
/// `append -> crash -> recover -> FinishRecoveryRemount (!key_committed, used_blocks > 0)
///  -> post-recovery checkpoint TXG (under !key_committed!) -> crash -> second recover
///  -> FinishRecoveryRemount -> BeginZeroFreeRing/FlushZeroFreeRing -> rotate (new_key: Some)
///  -> append under new key`.
#[verifier::rlimit(40)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_post_recovery_checkpoint_rotate_append()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.phase == Phase::Idle
            && s.key_committed
            && s.committed_ub.log_key == 0xCC
            && s.committed_txg == 3
            && s.acked_ops.len() == 2
            && s.acked_ops[0].op_id == 10
            && s.acked_ops[1].op_id == 20,
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));

    // Append op0 (1 block at slot 0), flush.
    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xAA, op_id: 10 };
    let grp0 = seq![op0];
    lemma_sum_len_blocks_empty(grp0, 0, 0);
    lemma_sum_len_blocks_single(grp0, 0);
    lemma_ring_add_eval(0, 0, 4);
    let s1 = State { phase: Phase::AppendingGroup { ops: grp0 }, ring_zeroed: false, ..s0 };
    assert(next_step(s0, s1, Step::BeginLogAppendGroup { group: grp0 }));
    lemma_step_reachable(s0, s1, Step::BeginLogAppendGroup { group: grp0 }, 0);

    let dl2 = write_group_dur_log(s1.disk.dur_log, 4, grp0);
    let s2 = State {
        disk: DiskState { dur_log: dl2, ..s1.disk },
        phase: Phase::Idle, acked_ops: s1.acked_ops + grp0,
        next_seq: 1, write_head_block: 1, used_blocks: 1, ..s1
    };
    assert(next_step(s1, s2, Step::FlushLogAppend));
    lemma_step_reachable(s1, s2, Step::FlushLogAppend, 1);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp0, 0, 0, 2, 0xAA, 0, 0);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp0, 0, 0, 2, 0xAA, 0, 1);

    // Crash #1 -> Recover -> Replay op0 -> FinishRecoveryRemount (`!key_committed && used_blocks == 1`!).
    let s3 = State {
        disk: DiskState {
            dur_primary_ub: s2.disk.dur_primary_ub.update(2, s2.disk.dur_primary_ub[2]),
            dur_mirror_ub: s2.disk.dur_mirror_ub.update(2, s2.disk.dur_mirror_ub[2]),
            dur_data_blocks: s2.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s2.disk
        },
        phase: Phase::Crashed, staged_data_blocks: Set::empty(), key_committed: false,
        pre_crash_acked: s2.acked_ops, crashed_pending_ops: Seq::empty(), replay_applied: Seq::empty(), ..s2
    };
    assert(next_step(s2, s3, clean_crash()));
    lemma_step_reachable(s2, s3, clean_crash(), 2);

    let ub1 = s3.committed_ub;
    assert(s3.disk.dur_primary_ub[1].decode_valid_for(s3.layout, 1) == Some(ub1));
    lemma_open_newest_uberblock_eq(s3.disk.dur_primary_ub, s3.disk.dur_mirror_ub, s3.layout, ub1);
    let s4 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 0, expected_seq: 0, replayed_blocks: 0, effective_min_txg: 1 },
        replay_applied: Seq::empty(), last_recovered_ub: None, last_recovered_ops: None, last_stop_reason: None,
        ..s3
    };
    assert(next_step(s3, s4, Step::StartRecovery { min_txg: Some(1) }));
    lemma_step_reachable(s3, s4, Step::StartRecovery { min_txg: Some(1) }, 3);

    let s5 = State {
        phase: Phase::Replaying { ub: ub1, cursor_block: 1, expected_seq: 1, replayed_blocks: 1, effective_min_txg: 2 },
        replay_applied: s4.replay_applied.push(op0), ..s4
    };
    assert(next_step(s4, s5, Step::ReplayStep));
    lemma_step_reachable(s4, s5, Step::ReplayStep, 4);

    let rec0 = s5.pre_crash_acked.subrange(0, 0) + s5.replay_applied;
    let s6 = State {
        last_recovered_ub: Some(ub1), last_recovered_ops: Some(rec0),
        last_stop_reason: Some(ReplayStopReason::EndOfLog { block: 1 }), ..s5
    };
    assert(next_step(s5, s6, Step::ReplayFinish));
    lemma_step_reachable(s5, s6, Step::ReplayFinish, 5);

    let s7 = State {
        phase: Phase::Idle, committed_txg: 1, committed_ub: ub1,
        acked_ops: rec0, next_seq: 1, write_head_block: 1, used_blocks: 1,
        key_committed: false, failed: false,
        pre_crash_acked: Seq::empty(), crashed_pending_ops: Seq::empty(), replay_applied: Seq::empty(),
        ..s6
    };
    assert(next_step(s6, s7, Step::FinishRecoveryRemount));
    lemma_step_reachable(s6, s7, Step::FinishRecoveryRemount, 6);
    assert(!s7.key_committed && s7.used_blocks == 1);

    // Post-recovery checkpoint TXG 2 advancing watermark from 0 -> 1 UNDER `!key_committed`!
    let nb2 = Set::empty().insert(69u64);
    assert(layout.is_data_block(69u64));
    let s8 = State {
        disk: DiskState { buf_data_blocks: s7.disk.buf_data_blocks.union(nb2), ..s7.disk },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 1, ckpt_head: 1, new_key: None },
        staged_data_blocks: nb2, ..s7
    };
    let st8 = Step::BeginTxgWriteData { new_blocks: nb2, ckpt_seq: 1, new_key: None };
    assert(next_step(s7, s8, st8));
    lemma_step_reachable(s7, s8, st8, 7);

    let ub2 = UbEntry { version: 1, txg: 2, log_replay_from: 1, log_head_block: 1, log_key: 0xAA, checksum_valid: true };
    let s9 = State {
        disk: DiskState { dur_data_blocks: s8.disk.dur_data_blocks.union(s8.disk.buf_data_blocks), buf_data_blocks: Set::empty(), ..s8.disk },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s8.tree_blocks.insert(2, nb2), staged_data_blocks: Set::empty(),
        used_keys: s8.used_keys.insert(0xAA), ..s8
    };
    assert(next_step(s8, s9, Step::FlushBarrier1));
    lemma_step_reachable(s8, s9, Step::FlushBarrier1, 8);

    let s10 = State {
        disk: DiskState { buf_primary_ub: s9.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)), ..s9.disk },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None }, ..s9
    };
    assert(next_step(s9, s10, Step::WriteUbPrimary));
    lemma_step_reachable(s9, s10, Step::WriteUbPrimary, 9);

    let s11 = State {
        disk: DiskState { buf_mirror_ub: s10.disk.buf_mirror_ub.insert(2, RawUbSlot::Valid(ub2)), ..s10.disk },
        phase: Phase::WritingUbMirror { ub: ub2, new_key: None }, ..s10
    };
    assert(next_step(s10, s11, Step::WriteUbMirror));
    lemma_step_reachable(s10, s11, Step::WriteUbMirror, 10);

    lemma_sum_len_blocks_empty(s11.acked_ops, 1, 1);
    let s12 = State {
        disk: DiskState {
            dur_primary_ub: s11.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s11.disk.dur_mirror_ub.update(2, RawUbSlot::Valid(ub2)),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), ..s11.disk
        },
        phase: Phase::Idle, committed_txg: 2, committed_ub: ub2, used_blocks: 0, ..s11
    };
    assert(next_step(s11, s12, Step::FlushBarrier2));
    lemma_step_reachable(s11, s12, Step::FlushBarrier2, 11);

    // Zero free ring (including partial crash-safe zeroing -> second recover -> zero)!
    let s13 = State { phase: Phase::ZeroingRing, ..s12 };
    assert(next_step(s12, s13, Step::BeginZeroFreeRing));
    lemma_step_reachable(s12, s13, Step::BeginZeroFreeRing, 12);

    let s14 = State {
        disk: DiskState { dur_log: all_zero_log(4), ..s13.disk },
        phase: Phase::Idle, ring_zeroed: true, ..s13
    };
    assert(next_step(s13, s14, Step::FlushZeroFreeRing));
    lemma_step_reachable(s13, s14, Step::FlushZeroFreeRing, 13);

    // Rotate key to fresh `0xCC` via TXG 3!
    let nb3 = Set::empty().insert(70u64);
    assert(layout.is_data_block(70u64));
    let s15 = State {
        disk: DiskState { buf_data_blocks: s14.disk.buf_data_blocks.union(nb3), ..s14.disk },
        phase: Phase::WritingData { next_txg: 3, ckpt_seq: 1, ckpt_head: 1, new_key: Some(0xCC) },
        staged_data_blocks: nb3, ..s14
    };
    let st15 = Step::BeginTxgWriteData { new_blocks: nb3, ckpt_seq: 1, new_key: Some(0xCC) };
    assert(next_step(s14, s15, st15));
    lemma_step_reachable(s14, s15, st15, 14);

    let ub3 = UbEntry { version: 1, txg: 3, log_replay_from: 1, log_head_block: 1, log_key: 0xCC, checksum_valid: true };
    let s16 = State {
        disk: DiskState { dur_data_blocks: s15.disk.dur_data_blocks.union(s15.disk.buf_data_blocks), buf_data_blocks: Set::empty(), ..s15.disk },
        phase: Phase::Barrier1Done { ub: ub3, new_key: Some(0xCC) },
        tree_blocks: s15.tree_blocks.insert(3, nb3), staged_data_blocks: Set::empty(),
        used_keys: s15.used_keys.insert(0xCC), ..s15
    };
    assert(next_step(s15, s16, Step::FlushBarrier1));
    lemma_step_reachable(s15, s16, Step::FlushBarrier1, 15);

    let s17 = State {
        disk: DiskState { buf_primary_ub: s16.disk.buf_primary_ub.insert(3, RawUbSlot::Valid(ub3)), ..s16.disk },
        phase: Phase::WritingUbPrimary { ub: ub3, new_key: Some(0xCC) }, ..s16
    };
    assert(next_step(s16, s17, Step::WriteUbPrimary));
    lemma_step_reachable(s16, s17, Step::WriteUbPrimary, 16);

    let s18 = State {
        disk: DiskState { buf_mirror_ub: s17.disk.buf_mirror_ub.insert(3, RawUbSlot::Valid(ub3)), ..s17.disk },
        phase: Phase::WritingUbMirror { ub: ub3, new_key: Some(0xCC) }, ..s17
    };
    assert(next_step(s17, s18, Step::WriteUbMirror));
    lemma_step_reachable(s17, s18, Step::WriteUbMirror, 17);

    lemma_sum_len_blocks_empty(s18.acked_ops, 1, 1);
    let s19 = State {
        disk: DiskState {
            dur_primary_ub: s18.disk.dur_primary_ub.update(3, RawUbSlot::Valid(ub3)),
            dur_mirror_ub: s18.disk.dur_mirror_ub.update(3, RawUbSlot::Valid(ub3)),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), ..s18.disk
        },
        phase: Phase::Idle, committed_txg: 3, committed_ub: ub3, used_blocks: 0, key_committed: true, ..s18
    };
    assert(next_step(s18, s19, Step::FlushBarrier2));
    lemma_step_reachable(s18, s19, Step::FlushBarrier2, 18);

    // Append op1 under fresh rotated key `0xCC`!
    let op1 = LogicalOp { seq: 1, txg: 4, start_block: 1, len_blocks: 1, key: 0xCC, op_id: 20 };
    let grp1 = seq![op1];
    lemma_sum_len_blocks_empty(grp1, 0, 0);
    lemma_sum_len_blocks_single(grp1, 0);
    lemma_ring_add_eval(1, 0, 4);
    let s20 = State { phase: Phase::AppendingGroup { ops: grp1 }, ring_zeroed: false, ..s19 };
    assert(next_step(s19, s20, Step::BeginLogAppendGroup { group: grp1 }));
    lemma_step_reachable(s19, s20, Step::BeginLogAppendGroup { group: grp1 }, 19);

    let s21 = State {
        disk: DiskState { dur_log: write_group_dur_log(s20.disk.dur_log, 4, grp1), ..s20.disk },
        phase: Phase::Idle, acked_ops: s20.acked_ops + grp1,
        next_seq: 2, write_head_block: 2, used_blocks: 1, ..s20
    };
    assert(next_step(s20, s21, Step::FlushLogAppend));
    lemma_step_reachable(s20, s21, Step::FlushLogAppend, 20);
}

/// **Witness (g)**: Full ring -> checkpoint -> multi-block wrap `3 -> 0` -> exact `[op0, op1, op2]` replay.
#[verifier::rlimit(50)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_log_ring_wrap_checkpoint_crash()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.committed_txg == 2
            && s.committed_ub.log_replay_from == 2
            && s.committed_ub.log_head_block == 3
            && s.last_recovered_ops.is_some()
            && s.last_recovered_ops.unwrap().len() == 3
            && s.last_recovered_ops.unwrap()[0].op_id == 10
            && s.last_recovered_ops.unwrap()[1].op_id == 20
            && s.last_recovered_ops.unwrap()[2].op_id == 30,
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xBB, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));

    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xBB, op_id: 10 };
    let op1 = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 2, key: 0xBB, op_id: 20 };
    let grp0 = seq![op0, op1];
    lemma_sum_len_blocks_empty(grp0, 0, 0);
    lemma_sum_len_blocks_single(grp0, 0);
    lemma_sum_len_blocks_split(grp0, 0, 1, 2);
    lemma_sum_len_blocks_single(grp0, 1);
    lemma_ring_add_eval(0, 0, 4);
    lemma_ring_add_eval(0, 1, 4);
    let s1 = State { phase: Phase::AppendingGroup { ops: grp0 }, ring_zeroed: false, ..s0 };
    assert(next_step(s0, s1, Step::BeginLogAppendGroup { group: grp0 }));
    lemma_step_reachable(s0, s1, Step::BeginLogAppendGroup { group: grp0 }, 0);

    let dl2 = write_group_dur_log(s1.disk.dur_log, 4, grp0);
    let s2 = State {
        disk: DiskState { dur_log: dl2, ..s1.disk },
        phase: Phase::Idle, acked_ops: s1.acked_ops + grp0,
        next_seq: 2, write_head_block: 3, used_blocks: 3, ..s1
    };
    assert(next_step(s1, s2, Step::FlushLogAppend));
    lemma_step_reachable(s1, s2, Step::FlushLogAppend, 1);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp0, 0, 0, 2, 0xBB, 0, 1);
    lemma_write_group_dur_log_spec(s1.disk.dur_log, 4, grp0, 0, 0, 2, 0xBB, 0, 2);
    assert(dl2[1] == op1.block_at(0) && dl2[2] == op1.block_at(1));

    // Checkpoint TXG 2 advancing watermark to `(seq=2, head=3)`.
    let nb2 = Set::empty().insert(69u64);
    assert(layout.is_data_block(69u64));
    let s3 = State {
        disk: DiskState { buf_data_blocks: s2.disk.buf_data_blocks.union(nb2), ..s2.disk },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 2, ckpt_head: 3, new_key: None },
        staged_data_blocks: nb2, ..s2
    };
    let st3 = Step::BeginTxgWriteData { new_blocks: nb2, ckpt_seq: 2, new_key: None };
    assert(next_step(s2, s3, st3));
    lemma_step_reachable(s2, s3, st3, 2);

    let ub2 = UbEntry { version: 1, txg: 2, log_replay_from: 2, log_head_block: 3, log_key: 0xBB, checksum_valid: true };
    let s4 = State {
        disk: DiskState { dur_data_blocks: s3.disk.dur_data_blocks.union(s3.disk.buf_data_blocks), buf_data_blocks: Set::empty(), ..s3.disk },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s3.tree_blocks.insert(2, nb2), staged_data_blocks: Set::empty(),
        used_keys: s3.used_keys.insert(0xBB), ..s3
    };
    assert(next_step(s3, s4, Step::FlushBarrier1));
    lemma_step_reachable(s3, s4, Step::FlushBarrier1, 3);

    let s5 = State {
        disk: DiskState { buf_primary_ub: s4.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)), ..s4.disk },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None }, ..s4
    };
    assert(next_step(s4, s5, Step::WriteUbPrimary));
    lemma_step_reachable(s4, s5, Step::WriteUbPrimary, 4);

    let s6 = State {
        disk: DiskState { buf_mirror_ub: s5.disk.buf_mirror_ub.insert(2, RawUbSlot::Valid(ub2)), ..s5.disk },
        phase: Phase::WritingUbMirror { ub: ub2, new_key: None }, ..s5
    };
    assert(next_step(s5, s6, Step::WriteUbMirror));
    lemma_step_reachable(s5, s6, Step::WriteUbMirror, 5);

    lemma_sum_len_blocks_empty(s6.acked_ops, 2, 2);
    let s7 = State {
        disk: DiskState {
            dur_primary_ub: s6.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s6.disk.dur_mirror_ub.update(2, RawUbSlot::Valid(ub2)),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), ..s6.disk
        },
        phase: Phase::Idle, committed_txg: 2, committed_ub: ub2, used_blocks: 0, ..s6
    };
    assert(next_step(s6, s7, Step::FlushBarrier2));
    lemma_step_reachable(s6, s7, Step::FlushBarrier2, 6);

    // Append `op2` (2 blocks at slot 3 -> wraps physically across slot 3 -> slot 0!).
    let op2 = LogicalOp { seq: 2, txg: 3, start_block: 3, len_blocks: 2, key: 0xBB, op_id: 30 };
    let grp1 = seq![op2];
    lemma_sum_len_blocks_empty(grp1, 0, 0);
    lemma_sum_len_blocks_single(grp1, 0);
    lemma_ring_add_eval(3, 0, 4);
    let s8 = State { phase: Phase::AppendingGroup { ops: grp1 }, ring_zeroed: false, ..s7 };
    assert(next_step(s7, s8, Step::BeginLogAppendGroup { group: grp1 }));
    lemma_step_reachable(s7, s8, Step::BeginLogAppendGroup { group: grp1 }, 7);

    let dl9 = write_group_dur_log(s8.disk.dur_log, 4, grp1);
    let s9 = State {
        disk: DiskState { dur_log: dl9, ..s8.disk },
        phase: Phase::Idle, acked_ops: s8.acked_ops + grp1,
        next_seq: 3, write_head_block: 1, used_blocks: 2, ..s8
    };
    assert(next_step(s8, s9, Step::FlushLogAppend));
    lemma_step_reachable(s8, s9, Step::FlushLogAppend, 8);
    lemma_write_group_dur_log_spec(s8.disk.dur_log, 4, grp1, 3, 2, 3, 0xBB, 0, 3);
    lemma_write_group_dur_log_spec(s8.disk.dur_log, 4, grp1, 3, 2, 3, 0xBB, 0, 0);
    lemma_write_group_dur_log_spec(s8.disk.dur_log, 4, grp1, 3, 2, 3, 0xBB, 0, 1);
    lemma_write_group_dur_log_spec(s8.disk.dur_log, 4, grp1, 3, 2, 3, 0xBB, 0, 2);
    assert(dl9[3] == op2.block_at(0) && dl9[0] == op2.block_at(1));
    assert(dl9[1] == op1.block_at(0) && dl9[2] == op1.block_at(1));

    let s10 = State {
        disk: DiskState {
            dur_primary_ub: s9.disk.dur_primary_ub.update(3, s9.disk.dur_primary_ub[3]),
            dur_mirror_ub: s9.disk.dur_mirror_ub.update(3, s9.disk.dur_mirror_ub[3]),
            dur_data_blocks: s9.disk.dur_data_blocks.union(Set::empty()),
            buf_primary_ub: Map::empty(), buf_mirror_ub: Map::empty(), buf_data_blocks: Set::empty(),
            ..s9.disk
        },
        phase: Phase::Crashed, staged_data_blocks: Set::empty(), key_committed: false,
        pre_crash_acked: s9.acked_ops, crashed_pending_ops: Seq::empty(), replay_applied: Seq::empty(), ..s9
    };
    assert(next_step(s9, s10, clean_crash()));
    lemma_step_reachable(s9, s10, clean_crash(), 9);
    assert(s10.disk.dur_primary_ub[2].decode_valid_for(s10.layout, 2) == Some(ub2));
    lemma_open_newest_uberblock_eq(s10.disk.dur_primary_ub, s10.disk.dur_mirror_ub, s10.layout, ub2);

    let s11 = State {
        phase: Phase::Replaying { ub: ub2, cursor_block: 3, expected_seq: 2, replayed_blocks: 0, effective_min_txg: 1 },
        replay_applied: Seq::empty(), last_recovered_ub: None, last_recovered_ops: None, last_stop_reason: None,
        ..s10
    };
    assert(next_step(s10, s11, Step::StartRecovery { min_txg: Some(2) }));
    lemma_step_reachable(s10, s11, Step::StartRecovery { min_txg: Some(2) }, 10);

    lemma_ring_add_eval(3, 1, 4);
    lemma_record_tail_matches_iff(s11.disk.dur_log, 4, 3, op2, 1);
    let s12 = State {
        phase: Phase::Replaying { ub: ub2, cursor_block: 1, expected_seq: 3, replayed_blocks: 2, effective_min_txg: 3 },
        replay_applied: s11.replay_applied.push(op2), ..s11
    };
    assert(next_step(s11, s12, Step::ReplayStep));
    lemma_step_reachable(s11, s12, Step::ReplayStep, 11);

    lemma_ring_add_eval(1, 1, 4);
    lemma_record_tail_matches_iff(s12.disk.dur_log, 4, 1, op1, 1);
    let full_ops = s12.pre_crash_acked.subrange(0, 2) + s12.replay_applied;
    assert(full_ops.len() == 3 && full_ops[0].op_id == 10 && full_ops[1].op_id == 20 && full_ops[2].op_id == 30);
    let s13 = State {
        last_recovered_ub: Some(ub2),
        last_recovered_ops: Some(full_ops),
        last_stop_reason: Some(ReplayStopReason::SeqGap { block: 1, expected: 3, found: 1 }),
        ..s12
    };
    assert(next_step(s12, s13, Step::ReplayFinish));
    lemma_step_reachable(s12, s13, Step::ReplayFinish, 12);
    theorem_exactly_once_replay(s13);
}

/// **Witness (h)**: `IoFailLatch` permanently blocks `FlushBarrier2` until `PowerLossCrash`.
pub proof fn lemma_witness_io_fail_latch_freezes_commit()
    ensures
        exists|s: State| #[trigger] reachable(s)
            && s.failed
            && s.committed_txg == 1
            && (forall|s2: State| !next_step(s, s2, Step::FlushBarrier2))
            && (forall|s2: State| !next_step(s, s2, Step::FlushLogAppend)),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(68u64));
    assert(reachable_in(s0, 0));
    let s1 = State { failed: true, ..s0 };
    assert(next_step(s0, s1, Step::IoFailLatch));
    lemma_step_reachable(s0, s1, Step::IoFailLatch, 0);
    assert(s1.failed && s1.committed_txg == 1);
}

/// **Witness (i)**: Standalone `StaleTxg` defense-in-depth witness — a record
/// passing MAC, `start_block`, `seq`, `len_blocks`, `half_ring_ok`, and tail
/// match is rejected strictly because `txg < effective_min_txg`.
pub proof fn lemma_witness_stale_txg_stops_replay()
    ensures
        ({
            let layout = tiny_layout();
            let op0 = LogicalOp { seq: 0, txg: 3, start_block: 0, len_blocks: 1, key: 0xAA, op_id: 1 };
            let stale = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 1, key: 0xAA, op_id: 2 };
            let dur_log = all_zero_log(4).update(0, op0.block_at(0)).update(1, stale.block_at(0));
            let ub = UbEntry { version: 1, txg: 3, log_replay_from: 0, log_head_block: 0, log_key: 0xAA, checksum_valid: true };
            let r = spec_replay_intent_log(dur_log, layout, ub);
            r.records.len() == 1
                && r.records[0] == op0
                && r.stop_reason == ReplayStopReason::StaleTxg { block: 1, found: 2, min_txg: 3 }
        }),
{
    let layout = tiny_layout();
    let op0 = LogicalOp { seq: 0, txg: 3, start_block: 0, len_blocks: 1, key: 0xAA, op_id: 1 };
    let stale = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 1, key: 0xAA, op_id: 2 };
    let dur_log = all_zero_log(4).update(0, op0.block_at(0)).update(1, stale.block_at(0));
    let ub = UbEntry { version: 1, txg: 3, log_replay_from: 0, log_head_block: 0, log_key: 0xAA, checksum_valid: true };
    assert(dur_log[0] == op0.block_at(0));
    assert(dur_log[1] == stale.block_at(0));
    assert(spec_decode_one_record(dur_log, 4, 0xAA, 0, 0, 0, 1) == DecodeStepResult::Decoded(op0));
    lemma_ring_add_eval(0, 1, 4);
    assert(spec_decode_one_record(dur_log, 4, 0xAA, 1, 1, 1, 3)
        == DecodeStepResult::Stopped(ReplayStopReason::StaleTxg { block: 1, found: 2, min_txg: 3 }));
    let tail = spec_replay_from(dur_log, 4, 0xAA, 1, 1, 1, 3);
    assert(tail.records =~= Seq::<LogicalOp>::empty());
    let r = spec_replay_intent_log(dur_log, layout, ub);
    assert(r.records =~= seq![op0]);
    assert(r.stop_reason == ReplayStopReason::StaleTxg { block: 1, found: 2, min_txg: 3 });
}

} // verus!

fn main() {}
