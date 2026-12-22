//! Verus proof of atomic uberblock-ring recovery and exactly-once intent-log
//! replay across crashes and log-ring wraparound (`FS42-proof-crash-atomicity`,
//! Milestone M7, `docs/skyuos-design.md` §6.4 & §9).
//!
//! ## Mirrored Source & Constants
//!
//! Model-level specification (correspondence to Rust source is by inspection,
//! matching the `HV40`/`FS40`/`VG41` convention) mirrored from commit `abfe33b`:
//! - `crates/snapfs-core/src/uberblock.rs` (`PoolLayout`, `UBERBLOCK_RING_SLOTS`,
//!   `DEFAULT_LOG_BLOCKS`, `MIN_LOG_BLOCKS`, `MIN_DATA_BLOCKS`,
//!   `UBERBLOCK_VERSION`, `write_uberblock_slot`, `open_newest_uberblock`)
//! - `crates/snapfs-core/src/intent_log.rs` (`LOG_RECORD_HEADER_LEN`,
//!   `LOG_RECORD_VERSION`, `IntentLogWriter`, `append_group`,
//!   `rotate_and_commit_log_key`, `zero_free_ring`, `confirm_checkpoint`)
//! - `crates/snapfs-core/src/intent_log_replay.rs` (`ReplayStopReason`,
//!   `replay_intent_log`, `replay_intent_log_from_txg`)
//! - `crates/snapfs-core/src/txg.rs` (`Pool::commit_txg`, four-phase commit
//!   durability barrier `tree blocks -> FLUSH -> uberblock -> FLUSH`,
//!   `VolumeState::Failed`)
//! - `crates/snapfs-core/src/fs.rs` (`SnapFs::open`, `rotate_log_key`)
//!
//! Standalone proof file: constants (`UBERBLOCK_RING_SLOTS = 32`,
//! `DEFAULT_LOG_BLOCKS = 2048`, `MIN_LOG_BLOCKS = 4`, `MIN_DATA_BLOCKS = 64`,
//! `LOG_RECORD_HEADER_LEN = 64`, `BLOCK_SIZE = 4096`) and `PoolLayout` helpers
//! are duplicated from `verify/verus/snapfs_pool_model.rs` so that
//! `./scripts/run-verus.sh` verifies this file independently (this file does
//! not import or extend `snapfs_pool_model.rs`).
//!
//! ## What Is Proved (zero `assume` / `admit` / `external_body` / `axiom`)
//!
//! 1. **Uberblock ring & four-phase TXG commit (`open_newest_uberblock`)**:
//!    - Soundness of scanning all 64 slots across primary (`[0, 32)`) and mirror
//!      (`[total_blocks - 32, total_blocks)`) rings: selects the strictly highest
//!      valid `txg` with matching layout, valid checksum, and `slot == txg % 32`.
//!    - Rewind guard: if `min_txg` exceeds every valid slot (or no valid slot
//!      exists with `min_txg > 0`), `spec_open_newest_uberblock_min_txg` returns
//!      `Err(RewindRejected)`.
//!    - Alternating slot safety: `(T + 1) % 32 != T % 32`, so writing candidate
//!      uberblock `T + 1` never overwrites committed uberblock `T` in either ring.
//! 2. **Intent-log replay purity, termination & hostile-tail rejection**:
//!    - Bounded termination (`replayed_blocks <= log_blocks`,
//!      `records.len() <= log_blocks`).
//!    - Strict validity of every replayed record: `key == ub.log_key != 0`,
//!      contiguous `seq == ub.log_replay_from + i`, matching `start_block`
//!      (wrapping modulo `log_blocks`), non-decreasing `txg >= effective_min_txg`,
//!      and half-ring size bound `2 * len_blocks <= log_blocks`.
//!    - Stopping-point locality (`lemma_replay_ignores_after_first_invalid`):
//!      replay stops strictly at the first zero, torn, wrong-key, wrong-`start_block`,
//!      gapped-`seq`, stale-TXG, or oversized slot; mutating any unvisited slot
//!      beyond the stopping point leaves the replay result unchanged.
//! 3. **Unified crash-atomicity state machine (`Step`, `next`, `reachable`)**:
//!    - Inductive invariant `state_wf` preserved across every step by
//!      `lemma_next_preserves_wf`, yielding `theorem_trace_safety` for all
//!      `reachable(s)`.
//!    - Power-loss crashes (`Step::PowerLossCrash`) nondeterministically drop,
//!      persist, or tear buffered data blocks, primary/mirror uberblock slots,
//!      ring-zero writes, and intent-log writes at every phase boundary.
//!    - **Atomic uberblock-ring recovery (`theorem_atomic_uberblock_recovery`)**:
//!      after any power loss, recovery yields either the exact previous committed
//!      TXG `T` or the exact new committed TXG `T + 1` (never torn, never partial,
//!      never `< T`), and every tree block referenced by the recovered uberblock
//!      is durable in `dur_data_blocks`.
//!    - **Exactly-once intent-log replay (`theorem_exactly_once_replay`)**:
//!      every acknowledged `fsync` record above the recovered uberblock's
//!      checkpoint watermark is replayed **exactly once** in `log_seq` order
//!      across crashes, repeated mid-replay crashes, and log-ring wraparound;
//!      an in-flight `fsync` append takes effect either atomically in full or
//!      not at all; unacknowledged, torn, wrong-key, gapped, and stale-TXG
//!      records after the first invalid slot are strictly ignored.
//!    - **Key-epoch freshness & fail-volume latch**: session key rotation
//!      requires an empty uncheckpointed log (`used_blocks == 0`) and prior
//!      ring zeroing; I/O failure latches `failed = true` and blocks subsequent
//!      mutations until crash recovery.
//! 4. **Concrete `reachable(s)` non-vacuity witnesses (tiny 4-block ring)**:
//!    - (a) Mid-TXG crash before Barrier #2 (primary UB torn) rolling back to `T`.
//!    - (b) Crash after Barrier #2 recovering `T + 1`.
//!    - (c) Crash after acknowledged `fsync` with hostile wrong-key tail record
//!      and a second crash mid-replay, proving idempotent exactly-once replay.
//!    - (d) Log-ring wraparound: full ring -> checkpoint TXG advancing watermark
//!      -> multi-block record physically wrapping across slot `3 -> 0` -> crash
//!      -> exact replay recovery.
//!
//! ## Explicit Scope Limits
//!
//! - **Abstracted cryptography:** BLAKE3-256 uberblock checksums and keyed
//!   BLAKE3-128 intent-log MACs are modeled symbolically as `checksum_valid`
//!   booleans and unforgeable `key: u64` tags (`HostileFreeSlotWrite` cannot
//!   produce a valid record carrying the active session `log_key`). Cryptographic
//!   collision/PRF resistance is outside this model.
//! - **Model-level correspondence:** No automated refinement links this file to
//!   compiled `snapfs-core` Rust functions; correspondence is by inspection.
//! - **Abstracted data/tree contents:** Tree blocks are modeled as opaque
//!   `Set<BlockId>` footprints per TXG rather than Merkle dnode/indirect-block
//!   bytes, and `LogicalOp` models opaque `(seq, txg, start_block, len_blocks,
//!   op_id)` records rather than POSIX `IntentOp` payload codecs.
//! - **Single-device layout & non-overflowing counters:** `txg` and `seq` assume
//!   no `u64` wrap/overflow (`BeginTxgWriteData` guards `committed_txg < u64::MAX - 1`;
//!   `BeginLogAppend` guards `next_seq < u64::MAX - 1`).
//! - **Partial checkpoint & `key_committed` guards:** Checkpoint commits in
//!   `Step::BeginTxgWriteData` may advance `ckpt_seq` to any acknowledged record
//!   boundary in `[watermark_seq, next_seq]`; key rotation requires
//!   `used_blocks == 0` and `ring_zeroed` (matching `rotate_and_commit_log_key`).
//!   When `!key_committed` (post-recovery before key rotation), partial watermark
//!   advances and off-head hostile writes are disallowed so stale partial records
//!   keyed under a prior session key cannot be completed. `HostileFreeSlotWrite`
//!   inserts any hostile record's key tag into `used_keys` so future rotated keys
//!   remain disjoint.
//! - **Surviving uberblock ring on remount:** After a crash tears one sibling
//!   uberblock slot during Phase 3, `state_wf` requires the committed uberblock
//!   to remain valid in at least one ring (`primary || mirror`) rather than both
//!   (both hold it after normal `FlushBarrier2`).
//! - **Liveness:** Proves safety (atomicity, durability, exactly-once replay,
//!   idempotence), not eventual progress or fairness of `fsync`/checkpointing.
//! - **Z3 rlimit overrides:** Three functions carry explicit
//!   `#[verifier::rlimit(...)]` attributes (`lemma_next_step_preserves_wf`: `40`,
//!   `lemma_step_crash_and_recovery_wf`: `80`,
//!   `lemma_witness_log_ring_wrap_checkpoint_crash`: `20`). No CLI flags required.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Section 1: Constants, PoolLayout, and modular ring arithmetic
// ---------------------------------------------------------------------------

/// Number of 4 KiB slots in each uberblock ring (primary and mirror).
pub const UBERBLOCK_RING_SLOTS: u64 = 32;

/// Default intent log length in 4 KiB blocks (8 MiB).
pub const DEFAULT_LOG_BLOCKS: u64 = 2048;

/// Minimum allowed intent log length in 4 KiB blocks.
pub const MIN_LOG_BLOCKS: u64 = 4;

/// Minimum allowed CoW data region length in 4 KiB blocks.
pub const MIN_DATA_BLOCKS: u64 = 64;

/// On-disk uberblock format version (`uberblock.rs`).
pub const UBERBLOCK_VERSION: u32 = 1;

/// On-disk intent-log record header version (`intent_log.rs`).
pub const LOG_RECORD_VERSION: u16 = 1;

/// Fixed byte length of the intent-log record header (`intent_log.rs`).
pub const LOG_RECORD_HEADER_LEN: usize = 64;

/// Physical 4 KiB block size in bytes.
pub const BLOCK_SIZE: usize = 4096;

/// Ghost alias for a 4 KiB physical block index.
pub type BlockId = u64;

/// Ghost alias for a transaction group number.
pub type Txg = u64;

/// Ghost alias for a 256-bit per-session intent-log key (`0` = invalid).
pub type LogKey = u64;

/// Ghost model of `snapfs_core::uberblock::PoolLayout` (duplicated from
/// `verify/verus/snapfs_pool_model.rs` so this proof file stays standalone).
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

    pub open spec fn log_start(self) -> u64 {
        UBERBLOCK_RING_SLOTS
    }

    pub open spec fn log_end(self) -> nat {
        (UBERBLOCK_RING_SLOTS as nat) + (self.log_blocks as nat)
    }

    pub open spec fn data_start(self) -> nat {
        self.log_end()
    }

    pub open spec fn data_end(self) -> nat {
        ((self.total_blocks as nat) - (UBERBLOCK_RING_SLOTS as nat)) as nat
    }

    pub open spec fn is_data_block(self, b: BlockId) -> bool {
        self.data_start() <= (b as nat) && (b as nat) < self.data_end()
    }

    pub open spec fn is_log_block(self, b: BlockId) -> bool {
        (self.log_start() as nat) <= (b as nat) && (b as nat) < self.log_end()
    }

    pub open spec fn primary_ub_slot(self, txg: Txg) -> nat {
        (txg as nat) % (UBERBLOCK_RING_SLOTS as nat)
    }

    pub open spec fn mirror_ub_slot(self, txg: Txg) -> nat {
        (txg as nat) % (UBERBLOCK_RING_SLOTS as nat)
    }
}

/// Modular addition on a ring of size `m`: `(base + off) % m`.
pub open spec fn ring_add(base: u64, off: u64, m: u64) -> u64 {
    (((base as nat) + (off as nat)) % (m as nat)) as u64
}

/// Modular distance from `a` forward to `b` on a ring of size `m`.
pub open spec fn ring_dist(a: u64, b: u64, m: u64) -> nat {
    if b >= a {
        (b - a) as nat
    } else {
        ((m as nat) - ((a - b) as nat)) as nat
    }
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

/// Associativity of `ring_add`: `ring_add(ring_add(a, b, m), c, m) == ring_add(a, b + c, m)`.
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
    let r2: int = (r1 + ci) % mi;
    vstd::arithmetic::div_mod::lemma_mod_multiples_vanish(q1, r1 + ci, mi);
    assert(mi * q1 + (r1 + ci) == ai + (bi + ci));
    assert((ai + (bi + ci)) % mi == (r1 + ci) % mi);
}

/// `ring_add` matches `ring_dist` for offsets strictly below `m`.
pub proof fn lemma_ring_dist_of_add(base: u64, off: u64, m: u64)
    requires
        m > 0,
        base < m,
        off < m,
    ensures
        ring_dist(base, ring_add(base, off, m), m) == off as nat,
{
    lemma_ring_add_eval(base, off, m);
}

/// Injectivity of `ring_add` on offsets `< m`.
pub proof fn lemma_ring_add_inj(base: u64, o1: u64, o2: u64, m: u64)
    requires
        m > 0,
        base < m,
        o1 < m,
        o2 < m,
        ring_add(base, o1, m) == ring_add(base, o2, m),
    ensures
        o1 == o2,
{
    lemma_ring_dist_of_add(base, o1, m);
    lemma_ring_dist_of_add(base, o2, m);
}

// ---------------------------------------------------------------------------
// Section 2: Uberblock ring, disk model, and recovery scanner
// ---------------------------------------------------------------------------

/// Decoded uberblock metadata modeled in this proof.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UbEntry {
    pub txg: Txg,
    pub log_replay_from: u64,
    pub log_head_block: u64,
    pub log_key: LogKey,
    pub total_blocks: u64,
    pub log_blocks: u64,
    pub checksum_valid: bool,
    pub bps_valid: bool,
}

impl UbEntry {
    pub open spec fn is_valid_for(self, layout: PoolLayout, slot: nat) -> bool {
        self.checksum_valid
            && self.bps_valid
            && self.txg >= 1
            && self.total_blocks == layout.total_blocks
            && self.log_blocks == layout.log_blocks
            && self.log_head_block < layout.log_blocks
            && self.log_key != 0
            && layout.primary_ub_slot(self.txg) == slot
    }
}

/// Raw physical state of a single 4 KiB uberblock ring slot.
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
                if ub.is_valid_for(layout, slot) {
                    Some(ub)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Raw physical state of a single 4 KiB intent-log ring block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RawLogBlock {
    /// Unwritten all-zero block (`ReplayStopReason::EndOfLog`).
    Zero,
    /// Torn or corrupted block (`ReplayStopReason::CorruptRecord`).
    Torn,
    /// Encoded block belonging to a multi-block intent-log record.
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

/// Logical acknowledged operation corresponding to one intent-log record.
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

    pub open spec fn half_ring_ok(self, log_blocks: u64) -> bool {
        self.len_blocks >= 1 && (self.len_blocks as nat) * 2 <= (log_blocks as nat)
    }

    pub open spec fn occupies_slot(self, slot: u64, log_blocks: u64) -> bool {
        exists|j: u64| j < self.len_blocks && ring_add(self.start_block, j, log_blocks) == slot
    }
}

/// Persistent + volatile-buffered disk state modeling power-loss reorder/drop.
pub struct DiskState {
    pub dur_primary_ub: Seq<RawUbSlot>,
    pub dur_mirror_ub: Seq<RawUbSlot>,
    pub buf_primary_ub: Map<nat, RawUbSlot>,
    pub buf_mirror_ub: Map<nat, RawUbSlot>,
    pub dur_data_blocks: Set<BlockId>,
    pub buf_data_blocks: Set<BlockId>,
    pub dur_log: Seq<RawLogBlock>,
    pub buf_log: Map<nat, RawLogBlock>,
    pub buf_zero_ring: bool,
}

/// Helper: pick the newer of two candidate uberblocks.
pub open spec fn pick_newer_ub(best: Option<UbEntry>, cand: Option<UbEntry>) -> Option<UbEntry> {
    match (best, cand) {
        (None, c) => c,
        (Some(b), None) => Some(b),
        (Some(b), Some(c)) => {
            if c.txg > b.txg {
                Some(c)
            } else {
                Some(b)
            }
        }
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

/// Soundness of `spec_scan_one_ring`: returns a valid slot with maximum `txg`
/// among `[0, count)`, or `None` iff no slot in `[0, count)` is valid.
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
    if count == 0 {
    } else {
        lemma_scan_one_ring_sound(ring, layout, (count - 1) as nat);
        let prev = spec_scan_one_ring(ring, layout, (count - 1) as nat);
        let idx = (count - 1) as nat;
        let cand = ring[idx as int].decode_valid_for(layout, idx);
        let res = pick_newer_ub(prev, cand);
        match res {
            None => {
                assert forall|i: nat| i < count
                    implies (#[trigger] ring[i as int].decode_valid_for(layout, i)).is_none()
                by {
                    if i < idx {
                    } else {
                        assert(i == idx);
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
                    } else {
                        assert(i == idx);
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

/// O(1) exact identification helper for `spec_open_newest_uberblock`: avoids
/// unrolling the 32-slot recursive scan inside trace witnesses.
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
    let found = spec_open_newest_uberblock(primary, mirror, layout);
    match found {
        None => assert(false),
        Some(best) => {
            assert(target.txg <= best.txg);
            assert(best.txg < target.txg || best == target);
            assert(best == target);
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
// Section 3: Pure intent-log replay spec & stopping-point locality proofs
// ---------------------------------------------------------------------------

/// Mirror of `snapfs_core::intent_log_replay::ReplayStopReason`.
#[allow(inconsistent_fields)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReplayStopReason {
    EndOfLog,
    RingExhausted,
    MacMismatch { block: u64, seq: u64 },
    SeqGap { block: u64, expected: u64, found: u64 },
    StaleTxg { block: u64, found: Txg, min_txg: Txg },
    CorruptRecord { block: u64 },
}

/// Result of a single-step decode attempt at `cursor_block`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DecodeStepResult {
    Decoded(LogicalOp),
    Stopped(ReplayStopReason),
}

pub open spec fn is_stopped(res: DecodeStepResult) -> bool {
    match res {
        DecodeStepResult::Stopped(_) => true,
        DecodeStepResult::Decoded(_) => false,
    }
}

/// Pure spec checking that blocks `1..len_blocks` belong to the exact same
/// uncorrupted record matching the header block at `cursor_block`.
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
        (slot as int) < dur_log.len()
            && dur_log[slot as int] == op.block_at(from_part)
            && spec_record_tail_matches(dur_log, log_blocks, cursor_block, op, (from_part + 1) as u64)
    }
}

/// Characterization of `spec_record_tail_matches`.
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
        lemma_record_tail_matches_iff(
            dur_log,
            log_blocks,
            cursor_block,
            op,
            (from_part + 1) as u64,
        );
    }
}

/// Mirror of one loop iteration of `replay_intent_log_from_txg`.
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
    } else if log_blocks == 0 || dur_log.len() != log_blocks as nat || cursor_block >= log_blocks {
        DecodeStepResult::Stopped(ReplayStopReason::CorruptRecord { block: cursor_block })
    } else {
        let remaining = (log_blocks - replayed_blocks) as u64;
        match dur_log[cursor_block as int] {
            RawLogBlock::Zero => DecodeStepResult::Stopped(ReplayStopReason::EndOfLog),
            RawLogBlock::Torn => DecodeStepResult::Stopped(
                ReplayStopReason::CorruptRecord { block: cursor_block },
            ),
            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                if txg == 0
                    || len_blocks == 0
                    || len_blocks > remaining
                    || (len_blocks as nat) * 2 > (log_blocks as nat)
                    || part_idx != 0
                {
                    DecodeStepResult::Stopped(
                        ReplayStopReason::CorruptRecord { block: cursor_block },
                    )
                } else if log_key == 0 || key != log_key {
                    // Check keyed BLAKE3-128 MAC before trusting header metadata
                    // (`intent_log_replay.rs` lines 289-306).
                    DecodeStepResult::Stopped(
                        ReplayStopReason::MacMismatch { block: cursor_block, seq },
                    )
                } else {
                    let op = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                    if !spec_record_tail_matches(dur_log, log_blocks, cursor_block, op, 1) {
                        DecodeStepResult::Stopped(
                            ReplayStopReason::CorruptRecord { block: cursor_block },
                        )
                    } else if start_block != cursor_block {
                        DecodeStepResult::Stopped(
                            ReplayStopReason::CorruptRecord { block: cursor_block },
                        )
                    } else if seq != expected_seq {
                        DecodeStepResult::Stopped(
                            ReplayStopReason::SeqGap {
                                block: cursor_block,
                                expected: expected_seq,
                                found: seq,
                            },
                        )
                    } else if txg < effective_min_txg {
                        DecodeStepResult::Stopped(
                            ReplayStopReason::StaleTxg {
                                block: cursor_block,
                                found: txg,
                                min_txg: effective_min_txg,
                            },
                        )
                    } else if expected_seq == u64::MAX {
                        DecodeStepResult::Stopped(
                            ReplayStopReason::CorruptRecord { block: cursor_block },
                        )
                    } else {
                        DecodeStepResult::Decoded(op)
                    }
                }
            }
        }
    }
}

/// Complete replay result of `spec_replay_from`.
pub struct ReplayResult {
    pub records: Seq<LogicalOp>,
    pub next_seq: u64,
    pub head_block: u64,
    pub replayed_blocks: u64,
    pub stop_reason: ReplayStopReason,
}

/// Pure recursive specification of `replay_intent_log_from_txg`.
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
        dur_log,
        log_blocks,
        log_key,
        cursor_block,
        expected_seq,
        replayed_blocks,
        effective_min_txg,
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
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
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

/// Top-level mirror of `snapfs_core::intent_log_replay::replay_intent_log`.
pub open spec fn spec_replay_intent_log(
    dur_log: Seq<RawLogBlock>,
    layout: PoolLayout,
    ub: UbEntry,
) -> ReplayResult {
    spec_replay_from(
        dur_log,
        layout.log_blocks,
        ub.log_key,
        ub.log_head_block,
        ub.log_replay_from,
        0,
        1,
    )
}

/// Replay soundness & bounded termination: every returned record is validly
/// keyed, contiguous in `seq`, properly placed modulo `log_blocks`, and
/// non-decreasing in `txg`.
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
                dur_log,
                log_blocks,
                log_key,
                cursor_block,
                expected_seq,
                replayed_blocks,
                effective_min_txg,
            );
            r.replayed_blocks <= log_blocks
                && r.replayed_blocks >= replayed_blocks
                && r.records.len() <= (r.replayed_blocks - replayed_blocks) as nat
                && r.next_seq as nat == expected_seq as nat + r.records.len()
                && r.head_block < log_blocks
                && (forall|i: int| 0 <= i < r.records.len() ==> {
                    let op = #[trigger] r.records[i];
                    op.key == log_key
                        && log_key != 0
                        && op.seq as nat == expected_seq as nat + i as nat
                        && op.txg >= effective_min_txg
                        && op.half_ring_ok(log_blocks)
                        && (i > 0 ==> op.txg >= r.records[i - 1].txg)
                })
        }),
    decreases (if log_blocks > replayed_blocks { log_blocks - replayed_blocks } else { 0 }),
{
    let step = spec_decode_one_record(
        dur_log,
        log_blocks,
        log_key,
        cursor_block,
        expected_seq,
        replayed_blocks,
        effective_min_txg,
    );
    match step {
        DecodeStepResult::Stopped(_) => {}
        DecodeStepResult::Decoded(op) => {
            let next_cursor = ring_add(cursor_block, op.len_blocks, log_blocks);
            let next_replayed = (replayed_blocks + op.len_blocks) as u64;
            let next_seq = (expected_seq + 1) as u64;
            lemma_ring_add_eval(cursor_block, op.len_blocks, log_blocks);
            lemma_replay_from_sound(
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
            );
            let tail = spec_replay_from(
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
            );
            let r = spec_replay_from(
                dur_log,
                log_blocks,
                log_key,
                cursor_block,
                expected_seq,
                replayed_blocks,
                effective_min_txg,
            );
            assert(r.records =~= seq![op] + tail.records);
            assert forall|i: int| 0 <= i < r.records.len() implies {
                let rec = #[trigger] r.records[i];
                rec.key == log_key
                    && log_key != 0
                    && rec.seq as nat == expected_seq as nat + i as nat
                    && rec.txg >= effective_min_txg
                    && rec.half_ring_ok(log_blocks)
                    && (i > 0 ==> rec.txg >= r.records[i - 1].txg)
            } by {
                if i == 0 {
                    assert(r.records[0] == op);
                } else {
                    assert(r.records[i] == tail.records[i - 1]);
                    if i == 1 {
                        assert(tail.records[0].txg >= op.txg);
                    } else {
                        assert(r.records[i - 1] == tail.records[i - 2]);
                    }
                }
            };
        }
    }
}

/// Exact block-count conservation for `spec_replay_from`: the number of
/// replayed blocks equals `sum_len_blocks(r.records, 0, r.records.len())` and
/// `r.head_block == ring_add(cursor_block, r.replayed_blocks - replayed_blocks, log_blocks)`.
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
                dur_log,
                log_blocks,
                log_key,
                cursor_block,
                expected_seq,
                replayed_blocks,
                effective_min_txg,
            );
            (r.replayed_blocks - replayed_blocks) as nat
                == sum_len_blocks(r.records, 0, r.records.len() as int)
                && r.head_block
                    == ring_add(cursor_block, (r.replayed_blocks - replayed_blocks) as u64, log_blocks)
        }),
    decreases (if log_blocks > replayed_blocks { log_blocks - replayed_blocks } else { 0 }),
{
    let step = spec_decode_one_record(
        dur_log,
        log_blocks,
        log_key,
        cursor_block,
        expected_seq,
        replayed_blocks,
        effective_min_txg,
    );
    let r = spec_replay_from(
        dur_log,
        log_blocks,
        log_key,
        cursor_block,
        expected_seq,
        replayed_blocks,
        effective_min_txg,
    );
    match step {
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
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
            );
            lemma_replay_from_blocks_eq_sum(
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
            );
            let tail = spec_replay_from(
                dur_log,
                log_blocks,
                log_key,
                next_cursor,
                next_seq,
                next_replayed,
                op.txg,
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

/// Shift extensionality for `sum_len_blocks`: `sum(a, 1, n) == sum(b, 0, n-1)` when `a[i] == b[i-1]`.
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

/// Subrange invariance for `sum_len_blocks`.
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
        let sub = ops.subrange(lo, hi);
        let sub_prev = ops.subrange(lo, hi - 1);
        lemma_sum_len_blocks_ext(sub, sub_prev, 0, hi - lo - 1);
        lemma_sum_len_blocks_subrange(ops, lo, hi - 1);
    }
}

/// Stopping-point locality: if `spec_decode_one_record` stops at `cursor_block`
/// (zero, torn, wrong key, wrong `start_block`, seq gap, stale TXG, or
/// oversized), then ANY modification to ring slots outside `cursor_block` (and
/// its multi-block tail if decoded) — or any unvisited slot after a stopped
/// position — is strictly ignored.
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
        replayed_blocks <= log_blocks,
        cursor_block < log_blocks,
        log1.len() == log_blocks as nat,
        log2.len() == log_blocks as nat,
        log1[cursor_block as int] == log2[cursor_block as int],
        // Either the header itself already rejects, or the record's own blocks match.
        replayed_blocks >= log_blocks || match log1[cursor_block as int] {
            RawLogBlock::Zero => true,
            RawLogBlock::Torn => true,
            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                let op = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                txg == 0
                    || len_blocks == 0
                    || len_blocks > (log_blocks - replayed_blocks) as u64
                    || (len_blocks as nat) * 2 > (log_blocks as nat)
                    || part_idx != 0
                    || log_key == 0
                    || key != log_key
                    || (forall|j: u64| 1 <= j && j < len_blocks ==>
                        log1[(#[trigger] ring_add(cursor_block, j, log_blocks)) as int]
                            == log2[ring_add(cursor_block, j, log_blocks) as int])
            }
        },
        is_stopped(
            spec_decode_one_record(
                log1,
                log_blocks,
                log_key,
                cursor_block,
                expected_seq,
                replayed_blocks,
                effective_min_txg,
            ),
        ),
    ensures
        spec_replay_from(
            log1,
            log_blocks,
            log_key,
            cursor_block,
            expected_seq,
            replayed_blocks,
            effective_min_txg,
        ) == spec_replay_from(
            log2,
            log_blocks,
            log_key,
            cursor_block,
            expected_seq,
            replayed_blocks,
            effective_min_txg,
        ),
{
    if replayed_blocks < log_blocks {
        match log1[cursor_block as int] {
            RawLogBlock::Record { key, seq, txg, start_block, len_blocks, part_idx, op_id } => {
                let op = LogicalOp { seq, txg, start_block, len_blocks, key, op_id };
                lemma_record_tail_matches_iff(log1, log_blocks, cursor_block, op, 1);
                lemma_record_tail_matches_iff(log2, log_blocks, cursor_block, op, 1);
            }
            _ => {}
        }
    }
}

/// Sum of `len_blocks` across `ops[lo..hi]`.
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

/// Base case: empty range sums to `0`.
pub proof fn lemma_sum_len_blocks_empty(ops: Seq<LogicalOp>, lo: int, hi: int)
    requires
        hi <= lo || lo < 0 || hi > ops.len(),
    ensures
        sum_len_blocks(ops, lo, hi) == 0,
{
    reveal(sum_len_blocks);
}

/// Singleton range: `sum_len_blocks(ops, i, i + 1) == ops[i].len_blocks`.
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

/// Bounds lemma for `sum_len_blocks` split at an interior index `mid`.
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

/// Extensionality for `sum_len_blocks` when two sequences agree on `[lo, hi)`.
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

/// Monotonic non-decreasing TXGs across a sequence of records (opaque so Z3
/// never instantiates the quadratic `(i, j)` pair trigger automatically).
#[verifier::opaque]
pub open spec fn ops_txg_mono(ops: Seq<LogicalOp>) -> bool {
    forall|i: int, j: int|
        0 <= i && i < j && j < ops.len() ==>
            (#[trigger] ops[i]).txg <= (#[trigger] ops[j]).txg
}

pub proof fn lemma_ops_txg_mono_empty(ops: Seq<LogicalOp>)
    requires
        ops.len() == 0,
    ensures
        ops_txg_mono(ops),
{
    reveal(ops_txg_mono);
}

pub proof fn lemma_ops_txg_mono_get(ops: Seq<LogicalOp>, i: int, j: int)
    requires
        ops_txg_mono(ops),
        0 <= i,
        i <= j,
        j < ops.len(),
    ensures
        ops[i].txg <= ops[j].txg,
{
    reveal(ops_txg_mono);
}

pub proof fn lemma_ops_txg_mono_push(ops: Seq<LogicalOp>, op: LogicalOp)
    requires
        ops_txg_mono(ops),
        ops.len() > 0 ==> ops[ops.len() - 1].txg <= op.txg,
    ensures
        ops_txg_mono(ops.push(op)),
{
    reveal(ops_txg_mono);
    let ops2 = ops.push(op);
    assert forall|i: int, j: int|
        0 <= i && i < j && j < ops2.len()
        implies (#[trigger] ops2[i]).txg <= (#[trigger] ops2[j]).txg
    by {
        if j < ops.len() {
            assert(ops2[i] == ops[i]);
            assert(ops2[j] == ops[j]);
        } else {
            assert(j == ops.len());
            assert(ops2[j] == op);
            assert(ops2[i] == ops[i]);
            if i < ops.len() - 1 {
                assert(ops[i].txg <= ops[ops.len() - 1].txg);
            }
        }
    };
}

/// Range-scoped monotonic TXGs (opaque for the same reason).
#[verifier::opaque]
pub open spec fn ops_txg_mono_range(ops: Seq<LogicalOp>, lo: int, hi: int) -> bool {
    forall|i: int, j: int|
        lo <= i && i < j && j < hi ==>
            (#[trigger] ops[i]).txg <= (#[trigger] ops[j]).txg
}

pub proof fn lemma_ops_txg_mono_range_get(ops: Seq<LogicalOp>, lo: int, hi: int, i: int, j: int)
    requires
        ops_txg_mono_range(ops, lo, hi),
        lo <= i,
        i <= j,
        j < hi,
    ensures
        ops[i].txg <= ops[j].txg,
{
    reveal(ops_txg_mono_range);
}

pub proof fn lemma_ops_txg_mono_range_narrow(ops: Seq<LogicalOp>, lo1: int, hi1: int, lo2: int, hi2: int)
    requires
        ops_txg_mono_range(ops, lo1, hi1),
        lo1 <= lo2,
        hi2 <= hi1,
    ensures
        ops_txg_mono_range(ops, lo2, hi2),
{
    reveal(ops_txg_mono_range);
}

pub proof fn lemma_ops_txg_mono_to_range(ops: Seq<LogicalOp>, lo: int, hi: int)
    requires
        ops_txg_mono(ops),
        0 <= lo,
        hi <= ops.len(),
    ensures
        ops_txg_mono_range(ops, lo, hi),
{
    reveal(ops_txg_mono);
    reveal(ops_txg_mono_range);
}

pub proof fn lemma_ops_txg_mono_range_push(ops: Seq<LogicalOp>, op: LogicalOp, lo: int)
    requires
        ops_txg_mono_range(ops, lo, ops.len() as int),
        0 <= lo,
        ops.len() > lo ==> ops[ops.len() - 1].txg <= op.txg,
    ensures
        ops_txg_mono_range(ops.push(op), lo, ops.len() as int + 1),
{
    reveal(ops_txg_mono_range);
    let ops2 = ops.push(op);
    assert forall|i: int, j: int|
        lo <= i && i < j && j < ops2.len()
        implies (#[trigger] ops2[i]).txg <= (#[trigger] ops2[j]).txg
    by {
        if j < ops.len() {
            assert(ops2[i] == ops[i]);
            assert(ops2[j] == ops[j]);
        } else {
            assert(j == ops.len());
            assert(ops2[j] == op);
            assert(ops2[i] == ops[i]);
            if i < ops.len() - 1 {
                assert(ops[i].txg <= ops[ops.len() - 1].txg);
            }
        }
    };
}

/// Each record in `ops[lo..hi]` occupies a range of `len_blocks` ring blocks
/// starting at `ring_add(base_head, sum_len_blocks(ops, lo, i), log_blocks)`.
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

/// All ring blocks of `ops[lo..hi]` are durably present in `dur_log`.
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

/// Helper: slot occupancy membership for `ops[lo..hi]`.
pub open spec fn slot_occupied_by_ops(
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    slot: u64,
    log_blocks: u64,
) -> bool {
    exists|i: int| lo <= i && i < hi && #[trigger] ops[i].occupies_slot(slot, log_blocks)
}

/// Disjointness lemma on the circular ring: if `ops[lo..hi]` occupy
/// `used = sum_len_blocks(ops, lo, hi)` blocks starting at `base_head`, and
/// `used + extra <= log_blocks`, then `[base_head + used, base_head + used + extra)`
/// modulo `log_blocks` is completely disjoint from every active slot of `ops[lo..hi]`.
pub proof fn lemma_append_slots_disjoint_from_active(
    ops: Seq<LogicalOp>,
    lo: int,
    hi: int,
    log_blocks: u64,
    base_head: u64,
    write_head: u64,
    extra: u64,
    j: u64,
)
    requires
        log_blocks > 0,
        base_head < log_blocks,
        write_head < log_blocks,
        0 <= lo,
        lo <= hi,
        hi <= ops.len(),
        sum_len_blocks(ops, lo, hi) + (extra as nat) <= log_blocks as nat,
        write_head == ring_add(base_head, sum_len_blocks(ops, lo, hi) as u64, log_blocks),
        forall|i: int| lo <= i && i < hi ==> {
            let op = #[trigger] ops[i];
            op.len_blocks >= 1
                && op.start_block == ring_add(base_head, sum_len_blocks(ops, lo, i) as u64, log_blocks)
        },
        j < extra,
    ensures
        !slot_occupied_by_ops(ops, lo, hi, ring_add(write_head, j, log_blocks), log_blocks),
{
    let used = sum_len_blocks(ops, lo, hi);
    let target = ring_add(write_head, j, log_blocks);
    lemma_ring_add_assoc(base_head, used as u64, j, log_blocks);
    assert(target == ring_add(base_head, (used + j as nat) as u64, log_blocks));
    assert(used + (j as nat) < (log_blocks as nat));

    if slot_occupied_by_ops(ops, lo, hi, target, log_blocks) {
        let i = choose|i: int| lo <= i && i < hi && #[trigger] ops[i].occupies_slot(target, log_blocks);
        let k = choose|k: u64| k < ops[i].len_blocks
            && ring_add(ops[i].start_block, k, log_blocks) == target;
        let off_i = sum_len_blocks(ops, lo, i);
        lemma_sum_len_blocks_split(ops, lo, i, hi);
        lemma_sum_len_blocks_split(ops, i, i + 1, hi);
        lemma_sum_len_blocks_single(ops, i);
        assert(off_i + (ops[i].len_blocks as nat) <= used);
        assert(off_i + (k as nat) < used);
        lemma_ring_add_assoc(base_head, off_i as u64, k, log_blocks);
        assert(target == ring_add(base_head, (off_i + k as nat) as u64, log_blocks));
        lemma_ring_add_inj(
            base_head,
            (off_i + k as nat) as u64,
            (used + j as nat) as u64,
            log_blocks,
        );
        assert(false);
    }
}

/// Helper: exact replay of a durable contiguous prefix `ops[lo..hi]` followed
/// by a stopping boundary at `write_head` (or full ring exhaustion).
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
        // Stopping condition after `ops[lo..hi]` finishes:
        ({
            let used = sum_len_blocks(ops, lo, hi);
            let total_replayed = (replayed_so_far as nat + used) as u64;
            let stop_head = ring_add(base_head, used as u64, log_blocks);
            let stop_min_txg = if hi > lo { ops[hi - 1].txg } else { effective_min_txg };
            is_stopped(
                spec_decode_one_record(
                    dur_log,
                    log_blocks,
                    log_key,
                    stop_head,
                    hi as u64,
                    total_replayed,
                    stop_min_txg,
                ),
            )
        }),
    ensures
        spec_replay_from(
            dur_log,
            log_blocks,
            log_key,
            base_head,
            lo as u64,
            replayed_so_far,
            effective_min_txg,
        ).records =~= ops.subrange(lo, hi),
    decreases hi - lo,
{
    if lo == hi {
        lemma_sum_len_blocks_empty(ops, lo, hi);
        assert(sum_len_blocks(ops, lo, hi) == 0);
        lemma_ring_add_eval(base_head, 0, log_blocks);
        assert(ops.subrange(lo, hi) =~= Seq::<LogicalOp>::empty());
    } else {
        let op = ops[lo];
        lemma_sum_len_blocks_empty(ops, lo, lo);
        assert(sum_len_blocks(ops, lo, lo) == 0);
        lemma_ring_add_eval(base_head, 0, log_blocks);
        assert(op.start_block == base_head);
        assert(ops[lo].block_at(0) == op.block_at(0));
        assert(dur_log[base_head as int] == op.block_at(0));
        lemma_sum_len_blocks_split(ops, lo, lo + 1, hi);
        lemma_sum_len_blocks_single(ops, lo);
        assert(sum_len_blocks(ops, lo, lo + 1) == op.len_blocks as nat);
        assert(op.len_blocks <= (log_blocks - replayed_so_far) as u64);

        assert forall|j: u64| 1 <= j && j < op.len_blocks
            implies dur_log[ring_add(base_head, j, log_blocks) as int] == #[trigger] op.block_at(j)
        by {
            assert(ops[lo].block_at(j) == op.block_at(j));
        };
        lemma_record_tail_matches_iff(dur_log, log_blocks, base_head, op, 1);
        assert(spec_record_tail_matches(dur_log, log_blocks, base_head, op, 1));
        assert(spec_decode_one_record(
            dur_log,
            log_blocks,
            log_key,
            base_head,
            lo as u64,
            replayed_so_far,
            effective_min_txg,
        ) == DecodeStepResult::Decoded(op));

        let next_head = ring_add(base_head, op.len_blocks, log_blocks);
        let next_replayed = (replayed_so_far + op.len_blocks) as u64;
        lemma_ring_add_eval(base_head, op.len_blocks, log_blocks);

        // Shift `ops_placed_contiguously` from `lo` to `lo + 1`.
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
            assert(ops[i].start_block == ring_add(next_head, off_tail as u64, log_blocks));
            lemma_ops_txg_mono_range_get(ops, lo, hi, lo, i);
        };
        lemma_ops_txg_mono_range_narrow(ops, lo, hi, lo + 1, hi);

        let used_tail = sum_len_blocks(ops, lo + 1, hi);
        lemma_ring_add_assoc(base_head, op.len_blocks, used_tail as u64, log_blocks);
        lemma_replay_exact_prefix(
            dur_log,
            ops,
            lo + 1,
            hi,
            log_blocks,
            log_key,
            next_head,
            next_replayed,
            op.txg,
        );
        assert(seq![op] + ops.subrange(lo + 1, hi) =~= ops.subrange(lo, hi));
    }
}

// ---------------------------------------------------------------------------
// Section 4: Unified crash-atomicity state machine (`Step`, `next`, `reachable`)
// ---------------------------------------------------------------------------

/// Execution phase of the pool, commit barriers, intent-log writer, and recovery.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Normal mounted operation; no TXG commit or log append in flight.
    Idle,
    /// Phase 1 of TXG commit: new CoW tree blocks written to volatile cache.
    WritingData {
        next_txg: Txg,
        ckpt_seq: u64,
        ckpt_head: u64,
        new_key: Option<LogKey>,
    },
    /// Phase 2 complete: Barrier #1 flushed all candidate tree blocks to disk.
    Barrier1Done {
        ub: UbEntry,
        new_key: Option<LogKey>,
    },
    /// Phase 3a: candidate uberblock written to volatile primary ring buffer.
    WritingUbPrimary {
        ub: UbEntry,
        new_key: Option<LogKey>,
    },
    /// Phase 3b: candidate uberblock written to volatile mirror ring buffer.
    WritingUbMirror {
        ub: UbEntry,
        new_key: Option<LogKey>,
    },
    /// In-flight intent-log `fsync` append buffered before covering `FLUSH`.
    AppendingLog {
        op: LogicalOp,
    },
    /// Zeroing all free ring blocks before rotating to a fresh session key.
    ZeroingRing,
    /// Power loss occurred; volatile buffers lost; awaiting recovery scan.
    Crashed,
    /// Step-by-step intent-log replay in progress from recovered uberblock `ub`.
    Replaying {
        ub: UbEntry,
        cursor_block: u64,
        expected_seq: u64,
        replayed_blocks: u64,
        effective_min_txg: Txg,
    },
}

/// Complete state of the SnapFS crash-atomicity model.
pub struct State {
    pub layout: PoolLayout,
    pub disk: DiskState,
    pub phase: Phase,
    /// Last durably committed TXG (`>= 1`).
    pub committed_txg: Txg,
    /// Last durably committed uberblock.
    pub committed_ub: UbEntry,
    /// Physical data/metadata block footprints per TXG.
    pub tree_blocks: Map<Txg, Set<BlockId>>,
    /// Candidate TXG's new data blocks (tracked for Barrier #1 durability proof).
    pub staged_data_blocks: Set<BlockId>,
    /// All acknowledged `fsync` operations in exact monotonic `seq` order.
    pub acked_ops: Seq<LogicalOp>,
    /// Next sequence number to assign on append (`== acked_ops.len()`).
    pub next_seq: u64,
    /// Ring-relative block offset where the next record will be written.
    pub write_head_block: u64,
    /// Number of ring blocks occupied by uncheckpointed records.
    pub used_blocks: u64,
    /// True iff a non-zero session `log_key` is durably committed in `committed_ub`
    /// and enabled for appends (`fs.rs::open` leaves this `false` until rotation).
    pub key_committed: bool,
    /// All session keys ever allocated (ensures fresh keys cannot collide with stale records).
    pub used_keys: Set<LogKey>,
    /// True iff `zero_free_ring` has completed and flushed since the last append/hostile write.
    pub ring_zeroed: bool,
    /// Sticky fail-volume-on-error latch (`VolumeState::Failed`).
    pub failed: bool,
    /// Replayed ops accumulated during `Phase::Replaying`.
    pub replay_applied: Seq<LogicalOp>,
    /// Outcome recorded after `Phase::Replaying` completes.
    pub last_recovered_ub: Option<UbEntry>,
    pub last_recovered_ops: Option<Seq<LogicalOp>>,
    pub last_stop_reason: Option<ReplayStopReason>,
    /// Optional pending append that survived a crash atomically (for witness/proof tracking).
    pub crashed_pending_op: Option<LogicalOp>,
    /// Optional exact target sequence before a crash (for `theorem_exactly_once_replay`).
    pub pre_crash_acked: Seq<LogicalOp>,
}

/// Named predicate for constructing an initial zeroed intent-log ring.
pub open spec fn zero_log_block(_i: int) -> RawLogBlock {
    RawLogBlock::Zero
}

/// Named predicate for constructing an initial empty uberblock ring.
pub open spec fn empty_ub_slot(_i: int) -> RawUbSlot {
    RawUbSlot::Empty
}

/// Named helper placing the genesis TXG 1 uberblock into slot 1 of a 32-slot ring.
pub open spec fn init_ub_ring(ub1: UbEntry) -> Seq<RawUbSlot> {
    Seq::new(UBERBLOCK_RING_SLOTS as nat, |i: int| empty_ub_slot(i))
        .update(1, RawUbSlot::Valid(ub1))
}

/// Genesis initial state: formatted, mounted SnapFS pool at TXG 1 with
/// committed non-zero session key `init_key`, clean zeroed intent-log ring, and
/// durable genesis tree footprint `init_tree`.
pub open spec fn init(
    layout: PoolLayout,
    init_key: LogKey,
    init_tree: Set<BlockId>,
) -> State {
    let ub1 = UbEntry {
        txg: 1,
        log_replay_from: 0,
        log_head_block: 0,
        log_key: init_key,
        total_blocks: layout.total_blocks,
        log_blocks: layout.log_blocks,
        checksum_valid: true,
        bps_valid: true,
    };
    let ring = init_ub_ring(ub1);
    let empty_log = Seq::new(layout.log_blocks as nat, |i: int| zero_log_block(i));
    State {
        layout,
        disk: DiskState {
            dur_primary_ub: ring,
            dur_mirror_ub: ring,
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            dur_data_blocks: init_tree,
            buf_data_blocks: Set::empty(),
            dur_log: empty_log,
            buf_log: Map::empty(),
            buf_zero_ring: false,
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
        used_keys: Set::empty().insert(init_key),
        ring_zeroed: true,
        failed: false,
        replay_applied: Seq::empty(),
        last_recovered_ub: None,
        last_recovered_ops: None,
        last_stop_reason: None,
        crashed_pending_op: None,
        pre_crash_acked: Seq::empty(),
    }
}

/// Single unified transition relation step enum covering TXG commits,
/// intent-log `fsync` appends, ring wraparound checkpoints, key rotation,
/// hostile free-slot writes, I/O failure latching, arbitrary power-loss
/// crashes, and idempotent crash recovery replay.
pub enum Step {
    /// Phase 1: write candidate TXG `committed_txg + 1` CoW tree blocks to volatile cache.
    BeginTxgWriteData {
        new_blocks: Set<BlockId>,
        ckpt_seq: u64,
        new_key: Option<LogKey>,
    },
    /// Phase 2: Durability Barrier #1 (`FLUSH`) making candidate tree blocks durable.
    FlushBarrier1,
    /// Phase 3a: write candidate uberblock to volatile primary ring buffer.
    WriteUbPrimary,
    /// Phase 3b: write candidate uberblock to volatile mirror ring buffer.
    WriteUbMirror,
    /// Phase 4: Durability Barrier #2 (`FLUSH`) committing candidate uberblock.
    FlushBarrier2,
    /// Begin an `fsync` intent-log append (writes all record blocks to `buf_log`).
    BeginLogAppend {
        op_id: u64,
        len_blocks: u64,
    },
    /// Covering `FLUSH` for the in-flight intent-log append; acknowledges record.
    FlushLogAppend,
    /// Begin zeroing the free ring (allowed only when `used_blocks == 0`).
    BeginZeroFreeRing,
    /// Flush the zeroed ring to durable storage.
    FlushZeroFreeRing,
    /// Plant a hostile/stale/wrong-key/torn block in a free slot outside `[W_d, next_seq)`.
    HostileFreeSlotWrite {
        slot: u64,
        bad_block: RawLogBlock,
    },
    /// Inject a write/flush I/O failure, permanently latching `failed = true`.
    IoFailLatch,
    /// Arbitrary power-loss crash at any phase boundary (drops, persists, or
    /// tears buffered writes independently).
    PowerLossCrash {
        flush_data: bool,
        flush_ub_p: bool,
        tear_ub_p: bool,
        flush_ub_m: bool,
        tear_ub_m: bool,
        /// Number of leading blocks of `AppendingLog` that persisted cleanly.
        log_persist_prefix: u64,
        tear_log_at_prefix: bool,
        flush_zero: bool,
    },
    /// Start recovery by scanning durable primary & mirror uberblock rings.
    StartRecovery,
    /// Decode and apply the next valid intent-log record during recovery.
    ReplayStep,
    /// Terminate replay at the first zero/invalid/wrong-key/torn/gapped/stale/full slot.
    ReplayFinish,
    /// Complete remount after replay, resetting volatile writer state cleanly.
    FinishRecoveryRemount,
}

/// Apply a buffered log write of `op`'s first `prefix` blocks (with optional tear).
pub open spec fn apply_log_crash(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    op: LogicalOp,
    prefix: u64,
    tear: bool,
    count: u64,
) -> Seq<RawLogBlock>
    decreases count,
{
    if count == 0 {
        dur_log
    } else {
        let j = (count - 1) as u64;
        let prev = apply_log_crash(dur_log, log_blocks, op, prefix, tear, j);
        let slot = ring_add(op.start_block, j, log_blocks);
        if j < prefix {
            prev.update(slot as int, op.block_at(j))
        } else if tear && j == prefix {
            prev.update(slot as int, RawLogBlock::Torn)
        } else {
            prev
        }
    }
}

/// Write all `count` blocks of `op` into `buf_log` (starting from `m`).
pub open spec fn insert_op_buf_log(
    m: Map<nat, RawLogBlock>,
    log_blocks: u64,
    op: LogicalOp,
    count: u64,
) -> Map<nat, RawLogBlock>
    decreases count,
{
    if count == 0 {
        m
    } else {
        let j = (count - 1) as u64;
        let prev = insert_op_buf_log(m, log_blocks, op, j);
        prev.insert(ring_add(op.start_block, j, log_blocks) as nat, op.block_at(j))
    }
}

/// Write all `count` blocks of `op` into `dur_log` (starting from `log`).
pub open spec fn write_op_dur_log(
    log: Seq<RawLogBlock>,
    log_blocks: u64,
    op: LogicalOp,
    count: u64,
) -> Seq<RawLogBlock>
    decreases count,
{
    if count == 0 {
        log
    } else {
        let j = (count - 1) as u64;
        let prev = write_op_dur_log(log, log_blocks, op, j);
        prev.update(ring_add(op.start_block, j, log_blocks) as int, op.block_at(j))
    }
}

/// Helper: post-state of `apply_log_crash`.
pub proof fn lemma_apply_log_crash_spec(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    op: LogicalOp,
    prefix: u64,
    tear: bool,
    count: u64,
    s: u64,
)
    requires
        log_blocks > 0,
        op.start_block < log_blocks,
        dur_log.len() == log_blocks as nat,
        count <= op.len_blocks,
        op.len_blocks <= log_blocks,
        s < log_blocks,
    ensures
        apply_log_crash(dur_log, log_blocks, op, prefix, tear, count).len() == log_blocks as nat,
        ({
            let out = apply_log_crash(dur_log, log_blocks, op, prefix, tear, count);
            (forall|j: u64| j < count && (#[trigger] ring_add(op.start_block, j, log_blocks)) == s ==>
                out[s as int] == (if j < prefix {
                    op.block_at(j)
                } else if tear && j == prefix {
                    RawLogBlock::Torn
                } else {
                    dur_log[s as int]
                }))
            && ((forall|j: u64| j < count ==> ring_add(op.start_block, j, log_blocks) != s)
                ==> out[s as int] == dur_log[s as int])
        }),
    decreases count,
{
    if count == 0 {
    } else {
        let j_last = (count - 1) as u64;
        lemma_apply_log_crash_spec(dur_log, log_blocks, op, prefix, tear, j_last, s);
        let slot = ring_add(op.start_block, j_last, log_blocks);
        if slot == s {
            assert forall|j: u64| j < j_last implies ring_add(op.start_block, j, log_blocks) != s by {
                if ring_add(op.start_block, j, log_blocks) == s {
                    lemma_ring_add_inj(op.start_block, j, j_last, log_blocks);
                    assert(false);
                }
            };
        }
    }
}

/// Helper: post-state of `write_op_dur_log`.
pub proof fn lemma_write_op_dur_log_spec(
    dur_log: Seq<RawLogBlock>,
    log_blocks: u64,
    op: LogicalOp,
    count: u64,
    s: u64,
)
    requires
        log_blocks > 0,
        op.start_block < log_blocks,
        dur_log.len() == log_blocks as nat,
        count <= op.len_blocks,
        op.len_blocks <= log_blocks,
        s < log_blocks,
    ensures
        write_op_dur_log(dur_log, log_blocks, op, count).len() == log_blocks as nat,
        ({
            let out = write_op_dur_log(dur_log, log_blocks, op, count);
            (forall|j: u64| j < count && ring_add(op.start_block, j, log_blocks) == s ==>
                out[s as int] == #[trigger] op.block_at(j))
            && ((forall|j: u64| j < count ==> ring_add(op.start_block, j, log_blocks) != s)
                ==> out[s as int] == dur_log[s as int])
        }),
    decreases count,
{
    if count == 0 {
    } else {
        let j_last = (count - 1) as u64;
        lemma_write_op_dur_log_spec(dur_log, log_blocks, op, j_last, s);
        let slot = ring_add(op.start_block, j_last, log_blocks);
        if slot == s {
            assert forall|j: u64| j < j_last implies ring_add(op.start_block, j, log_blocks) != s by {
                if ring_add(op.start_block, j, log_blocks) == s {
                    lemma_ring_add_inj(op.start_block, j, j_last, log_blocks);
                    assert(false);
                }
            };
        }
    }
}

/// Computes `log_head_block` corresponding to an acknowledged watermark `ckpt_seq`.
pub open spec fn ckpt_head_for(s: State, ckpt_seq: u64) -> u64 {
    if ckpt_seq == s.next_seq {
        s.write_head_block
    } else {
        s.acked_ops[ckpt_seq as int].start_block
    }
}

/// Helper: check whether a `RawLogBlock` cannot forge a valid record header
/// under the active session key `log_key` (models unforgeable keyed BLAKE3-128 MAC).
pub open spec fn is_non_forging_block(b: RawLogBlock, active_key: LogKey) -> bool {
    match b {
        RawLogBlock::Zero => true,
        RawLogBlock::Torn => true,
        RawLogBlock::Record { key, .. } => key != active_key,
    }
}

/// Record any key tag carried by a hostile/stale block into `used_keys` so
/// subsequent fresh session key rotations stay disjoint from all prior blocks.
pub open spec fn insert_block_key(used_keys: Set<LogKey>, b: RawLogBlock) -> Set<LogKey> {
    match b {
        RawLogBlock::Record { key, .. } => used_keys.insert(key),
        _ => used_keys,
    }
}

pub open spec fn is_replaying(p: Phase) -> bool {
    match p {
        Phase::Replaying { .. } => true,
        _ => false,
    }
}

pub open spec fn is_crashed_or_replaying(p: Phase) -> bool {
    match p {
        Phase::Crashed | Phase::Replaying { .. } => true,
        _ => false,
    }
}

/// Helper: update a single uberblock ring slot on crash.
pub open spec fn crash_ub_ring(
    dur_ring: Seq<RawUbSlot>,
    buf_ring: Map<nat, RawUbSlot>,
    slot: nat,
    flush: bool,
    tear: bool,
) -> Seq<RawUbSlot> {
    if buf_ring.contains_key(slot) && slot < dur_ring.len() {
        if tear {
            dur_ring.update(slot as int, RawUbSlot::Torn)
        } else if flush {
            dur_ring.update(slot as int, buf_ring[slot])
        } else {
            dur_ring
        }
    } else {
        dur_ring
    }
}

/// Unified transition relation `next(s, s')` parameterized by `Step`.
pub open spec fn next_step(s: State, s2: State, step: Step) -> bool {
    match step {
        Step::BeginTxgWriteData { new_blocks, ckpt_seq, new_key } => {
            s.phase == Phase::Idle
                && !s.failed
                && s.committed_txg < u64::MAX - 1
                && s.committed_ub.log_replay_from <= ckpt_seq
                && ckpt_seq <= s.next_seq
                && (s.key_committed || new_key.is_some() || ckpt_seq == s.committed_ub.log_replay_from)
                && (match new_key {
                    None => true,
                    Some(k) => {
                        k != 0
                            && !s.used_keys.contains(k)
                            && s.used_blocks == 0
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
                    // Invalidate session key immediately when initiating key rotation.
                    key_committed: if new_key.is_some() { false } else { s.key_committed },
                    ..s
                }
        }
        Step::FlushBarrier1 => {
            match s.phase {
                Phase::WritingData { next_txg, ckpt_seq, ckpt_head, new_key } => {
                    let key = match new_key {
                        Some(k) => k,
                        None => s.committed_ub.log_key,
                    };
                    let cand_ub = UbEntry {
                        txg: next_txg,
                        log_replay_from: ckpt_seq,
                        log_head_block: ckpt_head,
                        log_key: key,
                        total_blocks: s.layout.total_blocks,
                        log_blocks: s.layout.log_blocks,
                        checksum_valid: true,
                        bps_valid: true,
                    };
                    !s.failed
                        && s2 == State {
                            disk: DiskState {
                                dur_data_blocks: s.disk.dur_data_blocks.union(s.disk.buf_data_blocks),
                                buf_data_blocks: Set::empty(),
                                ..s.disk
                            },
                            phase: Phase::Barrier1Done { ub: cand_ub, new_key },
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
            match s.phase {
                Phase::Barrier1Done { ub, new_key } => {
                    let slot = s.layout.primary_ub_slot(ub.txg);
                    !s.failed
                        && s2 == State {
                            disk: DiskState {
                                buf_primary_ub: s.disk.buf_primary_ub.insert(slot, RawUbSlot::Valid(ub)),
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
            match s.phase {
                Phase::WritingUbPrimary { ub, new_key } => {
                    let slot = s.layout.mirror_ub_slot(ub.txg);
                    !s.failed
                        && s2 == State {
                            disk: DiskState {
                                buf_mirror_ub: s.disk.buf_mirror_ub.insert(slot, RawUbSlot::Valid(ub)),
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
            match s.phase {
                Phase::WritingUbMirror { ub, new_key } => {
                    let slot = s.layout.primary_ub_slot(ub.txg);
                    let new_used = sum_len_blocks(s.acked_ops, ub.log_replay_from as int, s.next_seq as int) as u64;
                    !s.failed
                        && s2 == State {
                            disk: DiskState {
                                dur_primary_ub: s.disk.dur_primary_ub.update(slot as int, RawUbSlot::Valid(ub)),
                                dur_mirror_ub: s.disk.dur_mirror_ub.update(slot as int, RawUbSlot::Valid(ub)),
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
        Step::BeginLogAppend { op_id, len_blocks } => {
            let op = LogicalOp {
                seq: s.next_seq,
                txg: (s.committed_txg + 1) as u64,
                start_block: s.write_head_block,
                len_blocks,
                key: s.committed_ub.log_key,
                op_id,
            };
            s.phase == Phase::Idle
                && !s.failed
                && s.key_committed
                && s.committed_txg < u64::MAX
                && s.next_seq < u64::MAX - 1
                && len_blocks >= 1
                && (len_blocks as nat) * 2 <= (s.layout.log_blocks as nat)
                && (s.used_blocks as nat) + (len_blocks as nat) <= (s.layout.log_blocks as nat)
                && s2 == State {
                    disk: DiskState {
                        buf_log: insert_op_buf_log(s.disk.buf_log, s.layout.log_blocks, op, len_blocks),
                        ..s.disk
                    },
                    phase: Phase::AppendingLog { op },
                    ring_zeroed: false,
                    ..s
                }
        }
        Step::FlushLogAppend => {
            match s.phase {
                Phase::AppendingLog { op } => {
                    let new_head = ring_add(s.write_head_block, op.len_blocks, s.layout.log_blocks);
                    !s.failed
                        && s2 == State {
                            disk: DiskState {
                                dur_log: write_op_dur_log(
                                    s.disk.dur_log,
                                    s.layout.log_blocks,
                                    op,
                                    op.len_blocks,
                                ),
                                buf_log: Map::empty(),
                                ..s.disk
                            },
                            phase: Phase::Idle,
                            acked_ops: s.acked_ops.push(op),
                            next_seq: (s.next_seq + 1) as u64,
                            write_head_block: new_head,
                            used_blocks: (s.used_blocks + op.len_blocks) as u64,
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
                    disk: DiskState {
                        buf_zero_ring: true,
                        ..s.disk
                    },
                    phase: Phase::ZeroingRing,
                    ..s
                }
        }
        Step::FlushZeroFreeRing => {
            s.phase == Phase::ZeroingRing
                && !s.failed
                && s2 == State {
                    disk: DiskState {
                        dur_log: Seq::new(s.layout.log_blocks as nat, |i: int| zero_log_block(i)),
                        buf_zero_ring: false,
                        ..s.disk
                    },
                    phase: Phase::Idle,
                    ring_zeroed: true,
                    ..s
                }
        }
        Step::HostileFreeSlotWrite { slot, bad_block } => {
            // Hostile/stale bytes (from leftover inline user data or earlier sessions)
            // may appear in any free ring slot not occupied by an active uncheckpointed
            // record, and cannot forge the secret active session `log_key`.
            s.phase == Phase::Idle
                && !s.failed
                && slot < s.layout.log_blocks
                && !slot_occupied_by_ops(
                    s.acked_ops,
                    s.committed_ub.log_replay_from as int,
                    s.next_seq as int,
                    slot,
                    s.layout.log_blocks,
                )
                && is_non_forging_block(bad_block, s.committed_ub.log_key)
                && (s.key_committed || slot == s.write_head_block)
                && s2 == State {
                    disk: DiskState {
                        dur_log: s.disk.dur_log.update(slot as int, bad_block),
                        ..s.disk
                    },
                    used_keys: insert_block_key(s.used_keys, bad_block),
                    ring_zeroed: false,
                    ..s
                }
        }
        Step::IoFailLatch => {
            !s.failed
                && !is_crashed_or_replaying(s.phase)
                && s2 == State {
                    failed: true,
                    ..s
                }
        }
        Step::PowerLossCrash {
            flush_data,
            flush_ub_p,
            tear_ub_p,
            flush_ub_m,
            tear_ub_m,
            log_persist_prefix,
            tear_log_at_prefix,
            flush_zero,
        } => {
            let slot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
            let new_dur_data = if flush_data {
                s.disk.dur_data_blocks.union(s.disk.buf_data_blocks)
            } else {
                s.disk.dur_data_blocks
            };
            let new_dur_p = crash_ub_ring(
                s.disk.dur_primary_ub,
                s.disk.buf_primary_ub,
                slot,
                flush_ub_p,
                tear_ub_p,
            );
            let new_dur_m = crash_ub_ring(
                s.disk.dur_mirror_ub,
                s.disk.buf_mirror_ub,
                slot,
                flush_ub_m,
                tear_ub_m,
            );
            let (new_dur_log, new_ring_zeroed, crashed_pend) = match s.phase {
                Phase::AppendingLog { op } => {
                    let prefix = if log_persist_prefix <= op.len_blocks {
                        log_persist_prefix
                    } else {
                        op.len_blocks
                    };
                    let log2 = apply_log_crash(
                        s.disk.dur_log,
                        s.layout.log_blocks,
                        op,
                        prefix,
                        tear_log_at_prefix,
                        op.len_blocks,
                    );
                    let atomic_persisted = if prefix == op.len_blocks {
                        Some(op)
                    } else {
                        None
                    };
                    (log2, false, atomic_persisted)
                }
                Phase::ZeroingRing => {
                    if flush_zero {
                        (
                            Seq::new(s.layout.log_blocks as nat, |i: int| zero_log_block(i)),
                            true,
                            None,
                        )
                    } else {
                        (s.disk.dur_log, s.ring_zeroed, None)
                    }
                }
                Phase::Replaying { .. } => (s.disk.dur_log, s.ring_zeroed, s.crashed_pending_op),
                Phase::Crashed => (s.disk.dur_log, s.ring_zeroed, s.crashed_pending_op),
                _ => (s.disk.dur_log, s.ring_zeroed, None),
            };
            let saved_pre_crash_acked = match s.phase {
                Phase::Replaying { .. } => s.pre_crash_acked,
                Phase::Crashed => s.pre_crash_acked,
                _ => s.acked_ops,
            };
            s2 == State {
                disk: DiskState {
                    dur_primary_ub: new_dur_p,
                    dur_mirror_ub: new_dur_m,
                    buf_primary_ub: Map::empty(),
                    buf_mirror_ub: Map::empty(),
                    dur_data_blocks: new_dur_data,
                    buf_data_blocks: Set::empty(),
                    dur_log: new_dur_log,
                    buf_log: Map::empty(),
                    buf_zero_ring: false,
                },
                phase: Phase::Crashed,
                staged_data_blocks: Set::empty(),
                ring_zeroed: new_ring_zeroed,
                key_committed: false,
                replay_applied: Seq::empty(),
                crashed_pending_op: crashed_pend,
                pre_crash_acked: saved_pre_crash_acked,
                ..s
            }
        }
        Step::StartRecovery => {
            match (s.phase, spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout)) {
                (Phase::Crashed, Some(ub)) => {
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
                        s.disk.dur_log,
                        s.layout.log_blocks,
                        ub.log_key,
                        cursor_block,
                        expected_seq,
                        replayed_blocks,
                        effective_min_txg,
                    ) {
                        DecodeStepResult::Decoded(op) => {
                            let next_cursor = ring_add(cursor_block, op.len_blocks, s.layout.log_blocks);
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
                    match spec_decode_one_record(
                        s.disk.dur_log,
                        s.layout.log_blocks,
                        ub.log_key,
                        cursor_block,
                        expected_seq,
                        replayed_blocks,
                        effective_min_txg,
                    ) {
                        DecodeStepResult::Stopped(reason) => {
                            let full_ops = s.pre_crash_acked.subrange(0, ub.log_replay_from as int)
                                + s.replay_applied;
                            s2 == State {
                                phase: Phase::Replaying {
                                    ub,
                                    cursor_block,
                                    expected_seq,
                                    replayed_blocks,
                                    effective_min_txg,
                                },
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
                            // Matches `fs.rs::open`: session key is not committed until rotation.
                            key_committed: false,
                            failed: false,
                            replay_applied: Seq::empty(),
                            crashed_pending_op: None,
                            pre_crash_acked: rec_ops,
                            ..s
                        }
                }
                _ => false,
            }
        }
    }
}

/// Existential one-step transition relation `next(s, s')`.
pub open spec fn next(s: State, s2: State) -> bool {
    exists|step: Step| next_step(s, s2, step)
}

/// Inductive reachability closure from any well-formed `init()` state.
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

/// Reachable from some valid `init()` state in finitely many steps.
pub open spec fn reachable(s: State) -> bool {
    exists|steps: nat| reachable_in(s, steps)
}

// ---------------------------------------------------------------------------
// Section 5: Inductive invariant & composed `lemma_next_preserves_wf`
// ---------------------------------------------------------------------------

/// Expected target sequence of ops after a crash given `pre_crash_acked` and
/// optional atomically persisted `crashed_pending_op`.
pub open spec fn expected_post_crash_ops(
    pre_crash_acked: Seq<LogicalOp>,
    crashed_pending_op: Option<LogicalOp>,
) -> Seq<LogicalOp> {
    match crashed_pending_op {
        None => pre_crash_acked,
        Some(op) => pre_crash_acked.push(op),
    }
}

/// Invariant over the replay phase ensuring incremental `ReplayStep`s match
/// the pure recursive `spec_replay_intent_log`.
pub open spec fn replay_phase_wf(s: State) -> bool {
    match s.phase {
        Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
            let full = spec_replay_intent_log(s.disk.dur_log, s.layout, ub);
            let rem = spec_replay_from(
                s.disk.dur_log,
                s.layout.log_blocks,
                ub.log_key,
                cursor_block,
                expected_seq,
                replayed_blocks,
                effective_min_txg,
            );
            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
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

/// Core invariant linking durable uberblock rings, tree block durability,
/// intent-log ring placement, MAC key freshness, and recovery exactness.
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
        // Committed uberblock is intact on at least one durable ring (both after
        // normal FlushBarrier2; one may survive if a crash tore the sibling slot).
        && (s.disk.dur_primary_ub[cslot as int] == RawUbSlot::Valid(s.committed_ub)
            || s.disk.dur_mirror_ub[cslot as int] == RawUbSlot::Valid(s.committed_ub))
        // Every valid on-disk uberblock slot is well-formed, has all tree blocks durable,
        // and (if TXG == committed_txg + 1) satisfies log-key & watermark validity.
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
                                    && s.crashed_pending_op.is_none()))),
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
                                    && s.crashed_pending_op.is_none()))),
            })
        // If both durable rings hold a valid candidate TXG `committed_txg + 1` at `nslot`, they match.
        && (match (
            s.disk.dur_primary_ub[nslot as int].decode_valid_for(s.layout, nslot),
            s.disk.dur_mirror_ub[nslot as int].decode_valid_for(s.layout, nslot),
        ) {
            (Some(up), Some(um)) =>
                (up.txg == s.committed_txg + 1 && um.txg == s.committed_txg + 1) ==> up == um,
            _ => true,
        })
        // Any buffered uberblock write is strictly at slot `(committed_txg + 1) % 32`
        // and only exists after Barrier #1 flushed its tree blocks.
        && (forall|k: nat| s.disk.buf_primary_ub.contains_key(k) ==>
            k == nslot && (match s.phase {
                Phase::WritingUbPrimary { ub, .. } | Phase::WritingUbMirror { ub, .. } =>
                    s.disk.buf_primary_ub[k] == RawUbSlot::Valid(ub)
                        && ub.txg == s.committed_txg + 1
                        && ub.txg < u64::MAX,
                _ => false,
            }))
        && (forall|k: nat| s.disk.buf_mirror_ub.contains_key(k) ==>
            k == nslot && (match s.phase {
                Phase::WritingUbMirror { ub, .. } =>
                    s.disk.buf_mirror_ub[k] == RawUbSlot::Valid(ub)
                        && ub.txg == s.committed_txg + 1
                        && ub.txg < u64::MAX,
                _ => false,
            }))
        // Phase-specific TXG commit invariants.
        && (match s.phase {
            Phase::Idle | Phase::AppendingLog { .. } => {
                s.disk.buf_primary_ub.dom().is_empty()
                    && s.disk.buf_mirror_ub.dom().is_empty()
            }
            Phase::ZeroingRing => {
                s.used_blocks == 0
                    && s.disk.buf_primary_ub.dom().is_empty()
                    && s.disk.buf_mirror_ub.dom().is_empty()
            }
            Phase::WritingData { next_txg, ckpt_seq, ckpt_head, new_key } => {
                next_txg == s.committed_txg + 1
                    && next_txg < u64::MAX
                    && s.committed_ub.log_replay_from <= ckpt_seq
                    && ckpt_seq <= s.next_seq
                    && (s.key_committed || new_key.is_some() || ckpt_seq == s.committed_ub.log_replay_from)
                    && ckpt_head == ckpt_head_for(s, ckpt_seq)
                    && s.staged_data_blocks.subset_of(s.disk.buf_data_blocks)
                    && s.disk.buf_primary_ub.dom().is_empty()
                    && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => true,
                        Some(k) => k != 0 && !s.used_keys.contains(k) && s.used_blocks == 0
                            && s.ring_zeroed && ckpt_seq == s.next_seq,
                    })
            }
            Phase::Barrier1Done { ub, new_key } => {
                ub.txg == s.committed_txg + 1
                    && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from
                    && ub.log_replay_from <= s.next_seq
                    && (s.key_committed || new_key.is_some() || ub.log_replay_from == s.committed_ub.log_replay_from)
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.dom().is_empty()
                    && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.used_blocks == 0
                            && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::WritingUbPrimary { ub, new_key } => {
                ub.txg == s.committed_txg + 1
                    && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from
                    && ub.log_replay_from <= s.next_seq
                    && (s.key_committed || new_key.is_some() || ub.log_replay_from == s.committed_ub.log_replay_from)
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.contains_key(nslot)
                    && s.disk.buf_primary_ub[nslot] == RawUbSlot::Valid(ub)
                    && s.disk.buf_mirror_ub.dom().is_empty()
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.used_blocks == 0
                            && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::WritingUbMirror { ub, new_key } => {
                ub.txg == s.committed_txg + 1
                    && ub.txg < u64::MAX
                    && ub.is_valid_for(s.layout, nslot)
                    && s.tree_blocks.contains_key(ub.txg)
                    && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                    && s.committed_ub.log_replay_from <= ub.log_replay_from
                    && ub.log_replay_from <= s.next_seq
                    && (s.key_committed || new_key.is_some() || ub.log_replay_from == s.committed_ub.log_replay_from)
                    && ub.log_head_block == ckpt_head_for(s, ub.log_replay_from)
                    && s.used_keys.contains(ub.log_key)
                    && s.disk.buf_primary_ub.contains_key(nslot)
                    && s.disk.buf_primary_ub[nslot] == RawUbSlot::Valid(ub)
                    && s.disk.buf_mirror_ub.contains_key(nslot)
                    && s.disk.buf_mirror_ub[nslot] == RawUbSlot::Valid(ub)
                    && (match new_key {
                        None => ub.log_key == s.committed_ub.log_key,
                        Some(k) => ub.log_key == k && s.used_blocks == 0
                            && s.ring_zeroed && ub.log_replay_from == s.next_seq,
                    })
            }
            Phase::Crashed | Phase::Replaying { .. } => {
                s.disk.buf_primary_ub.dom().is_empty()
                    && s.disk.buf_mirror_ub.dom().is_empty()
            }
        })
        // Intent-log ring placement & durability invariants.
        && s.next_seq as nat == s.acked_ops.len()
        && s.next_seq < u64::MAX
        && s.committed_ub.log_replay_from <= s.next_seq
        && s.committed_ub.log_head_block < m
        && s.write_head_block < m
        && s.used_blocks as nat == sum_len_blocks(s.acked_ops, s.committed_ub.log_replay_from as int, s.next_seq as int)
        && s.used_blocks <= m
        && s.write_head_block == ring_add(s.committed_ub.log_head_block, s.used_blocks, m)
        && ops_placed_contiguously(
            s.acked_ops,
            s.committed_ub.log_replay_from as int,
            s.next_seq as int,
            m,
            s.committed_ub.log_head_block,
            s.committed_ub.log_key,
            1,
        )
        && ops_durable_in_log(
            s.disk.dur_log,
            s.acked_ops,
            s.committed_ub.log_replay_from as int,
            s.next_seq as int,
            m,
        )
        // `acked_ops` seq & txg bounds across the entire history `[0, next_seq)`.
        && (forall|i: int| 0 <= i && i < s.acked_ops.len() ==> {
            let op = #[trigger] s.acked_ops[i];
            op.seq as nat == i as nat
                && op.txg >= 1
                && op.txg <= s.committed_txg + 1
                && op.half_ring_ok(m)
                && op.start_block < m
        })
        // Monotonic non-decreasing TXGs (opaque to prevent quadratic pair triggering).
        && ops_txg_mono(s.acked_ops)
        // Every record currently stored in `dur_log` carries a key in `used_keys`
        // (so a fresh rotated key cannot collide with any stale block), and any
        // record carrying the active session key has `seq < next_seq` (no stale
        // future-seq collision with an in-flight append).
        && (forall|slot: int| 0 <= slot && slot < s.disk.dur_log.len() ==>
            match #[trigger] s.disk.dur_log[slot] {
                RawLogBlock::Record { key, seq, .. } =>
                    s.used_keys.contains(key)
                        && (key == s.committed_ub.log_key && s.key_committed ==> seq < s.next_seq),
                _ => true,
            })
        // `ring_zeroed` accurately implies every slot in `dur_log` is `Zero`.
        && (s.ring_zeroed ==> forall|slot: int| 0 <= slot && slot < m as int ==> s.disk.dur_log[slot] == RawLogBlock::Zero)
        // Free-tail stopping condition: when not in `AppendingLog`/`Crashed`/`Replaying`,
        // `dur_log[write_head_block]` cannot accidentally decode as a valid continuation record.
        && (match s.phase {
            Phase::AppendingLog { op } => {
                s.key_committed
                    && !s.ring_zeroed
                    && op.seq == s.next_seq
                    && s.next_seq < u64::MAX - 1
                    && op.txg == s.committed_txg + 1
                    && op.start_block == s.write_head_block
                    && op.key == s.committed_ub.log_key
                    && op.half_ring_ok(m)
                    && (s.used_blocks as nat) + (op.len_blocks as nat) <= (m as nat)
                    && (s.next_seq > s.committed_ub.log_replay_from ==>
                        op.txg >= s.acked_ops[s.next_seq as int - 1].txg)
            }
            Phase::Crashed | Phase::Replaying { .. } => {
                let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
                let target_len = target_ops.len();
                s.pre_crash_acked =~= s.acked_ops
                    && (match s.crashed_pending_op {
                        None => true,
                        Some(op) => {
                            op.seq == s.next_seq
                                && s.next_seq < u64::MAX - 1
                                && op.txg == s.committed_txg + 1
                                && op.start_block == s.write_head_block
                                && op.key == s.committed_ub.log_key
                                && op.half_ring_ok(m)
                                && (s.used_blocks as nat) + (op.len_blocks as nat) <= (m as nat)
                                && (s.next_seq > s.committed_ub.log_replay_from ==>
                                    op.txg >= s.acked_ops[s.next_seq as int - 1].txg)
                                && ops_durable_in_log(
                                    s.disk.dur_log,
                                    target_ops,
                                    s.committed_ub.log_replay_from as int,
                                    target_len as int,
                                    m,
                                )
                        }
                    })
                    && (match spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) {
                        None => true,
                        Some(ub) => {
                            let used_t = sum_len_blocks(target_ops, ub.log_replay_from as int, target_len as int);
                            let stop_h = ring_add(ub.log_head_block, used_t as u64, m);
                            let stop_txg = if target_len as int > ub.log_replay_from as int {
                                target_ops[target_len as int - 1].txg
                            } else {
                                1u64
                            };
                            is_stopped(
                                spec_decode_one_record(
                                    s.disk.dur_log,
                                    m,
                                    ub.log_key,
                                    stop_h,
                                    target_len as u64,
                                    used_t as u64,
                                    stop_txg,
                                ),
                            )
                        }
                    })
            }
            _ => {
                // Non-forging tail: if `used_blocks < m`, `dur_log[write_head_block]`
                // does NOT pass `spec_decode_one_record` at `expected_seq = next_seq`.
                s.used_blocks < m ==> is_stopped(
                    spec_decode_one_record(
                        s.disk.dur_log,
                        m,
                        s.committed_ub.log_key,
                        s.write_head_block,
                        s.next_seq,
                        s.used_blocks,
                        if s.next_seq > s.committed_ub.log_replay_from {
                            s.acked_ops[s.next_seq as int - 1].txg
                        } else {
                            1u64
                        },
                    ),
                )
            }
        })
        // `replay_phase_wf` when in `Phase::Replaying`.
        && replay_phase_wf(s)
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
    assert(s.disk.dur_primary_ub[1] == RawUbSlot::Valid(s.committed_ub));
    assert(s.disk.dur_mirror_ub[1] == RawUbSlot::Valid(s.committed_ub));
    assert(s.disk.dur_log[0] == RawLogBlock::Zero);
    assert(s.tree_blocks.contains_key(1));
    assert(s.tree_blocks[1].subset_of(s.disk.dur_data_blocks));
    assert(s.write_head_block == ring_add(s.committed_ub.log_head_block, s.used_blocks, m));
    assert forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat
        implies match #[trigger] s.disk.dur_primary_ub[i as int].decode_valid_for(s.layout, i) {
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
                                && s.crashed_pending_op.is_none()))),
        }
    by {
        if i == 1 {
            assert(s.disk.dur_primary_ub[1].decode_valid_for(s.layout, 1) == Some(s.committed_ub));
        } else {
            assert(s.disk.dur_primary_ub[i as int] == RawUbSlot::Empty);
        }
    };
    assert forall|i: nat| i < UBERBLOCK_RING_SLOTS as nat
        implies match #[trigger] s.disk.dur_mirror_ub[i as int].decode_valid_for(s.layout, i) {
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
                                && s.crashed_pending_op.is_none()))),
        }
    by {
        if i == 1 {
            assert(s.disk.dur_mirror_ub[1].decode_valid_for(s.layout, 1) == Some(s.committed_ub));
        } else {
            assert(s.disk.dur_mirror_ub[i as int] == RawUbSlot::Empty);
        }
    };
    assert(is_stopped(spec_decode_one_record(s.disk.dur_log, m, s.committed_ub.log_key, 0, 0, 0, 1)));
}

/// Helper: prove `spec_replay_intent_log` matches `expected_post_crash_ops`
/// on a crashed state satisfying `state_wf`.
#[verifier::spinoff_prover]
proof fn lemma_crashed_replay_matches_target(s: State, ub: UbEntry)
    requires
        state_wf(s),
        is_crashed_or_replaying(s.phase),
        spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) == Some(ub),
    ensures
        ({
            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
            spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records
                =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int)
        }),
{
    let m = s.layout.log_blocks;
    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
    let target_len = target_ops.len() as int;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot) == Some(s.committed_ub));
    lemma_open_newest_uberblock_sound(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout);
    assert(ub.txg >= s.committed_txg && ub.txg <= s.committed_txg + 1);
    assert(ub.log_replay_from >= s.committed_ub.log_replay_from);
    assert(ub.log_replay_from <= s.pre_crash_acked.len());
    assert(ub.log_replay_from <= target_ops.len());

    let lo = ub.log_replay_from as int;
    let w0 = s.committed_ub.log_replay_from as int;
    if ub.txg == s.committed_txg {
        assert(ub == s.committed_ub);
    }

    // Shift `ops_placed_contiguously` and `ops_durable_in_log` from `w0` to `lo`,
    // and extend by `crashed_pending_op` if present.
    assert(target_ops.len() < u64::MAX as nat) by {
        match s.crashed_pending_op {
            None => assert(target_ops.len() == s.next_seq as nat),
            Some(op) => assert(op.seq == s.next_seq),
        }
    };
    if ub.txg == s.committed_txg {
        assert(ub == s.committed_ub);
        lemma_sum_len_blocks_empty(s.acked_ops, w0, lo);
        lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
        assert(ub.log_head_block == ring_add(
            s.committed_ub.log_head_block,
            sum_len_blocks(s.acked_ops, w0, lo) as u64,
            m,
        ));
    } else if lo < s.next_seq as int {
        lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
        assert(ub.log_head_block == s.acked_ops[lo].start_block);
        assert(ub.log_head_block == ring_add(
            s.committed_ub.log_head_block,
            sum_len_blocks(s.acked_ops, w0, lo) as u64,
            m,
        ));
    } else {
        assert(lo == s.next_seq as int);
        assert(ub.log_head_block == s.write_head_block);
        assert(ub.log_head_block == ring_add(
            s.committed_ub.log_head_block,
            sum_len_blocks(s.acked_ops, w0, lo) as u64,
            m,
        ));
    }
    if s.crashed_pending_op.is_some() {
        let pend = s.crashed_pending_op.unwrap();
        assert(target_ops =~= s.acked_ops.push(pend));
        lemma_sum_len_blocks_split(target_ops, lo, s.next_seq as int, target_len);
        lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, s.next_seq as int);
        lemma_sum_len_blocks_single(target_ops, s.next_seq as int);
        assert(sum_len_blocks(target_ops, lo, s.next_seq as int)
            == sum_len_blocks(s.acked_ops, lo, s.next_seq as int));
        assert(sum_len_blocks(target_ops, s.next_seq as int, target_len) == pend.len_blocks as nat);
        assert(sum_len_blocks(target_ops, lo, target_len)
            == sum_len_blocks(s.acked_ops, lo, s.next_seq as int) + pend.len_blocks as nat);
    } else {
        assert(target_ops =~= s.acked_ops);
    }
    lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
    assert(sum_len_blocks(target_ops, lo, target_len) <= m as nat);

    assert forall|i: int| lo <= i && i < target_len implies {
        let op = #[trigger] target_ops[i];
        let offset = sum_len_blocks(target_ops, lo, i);
        op.seq as nat == i as nat
            && op.txg >= 1
            && op.key == ub.log_key
            && op.half_ring_ok(m)
            && op.start_block == ring_add(ub.log_head_block, offset as u64, m)
            && op.start_block < m
    } by {
        lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
        if i < s.next_seq as int {
            assert(target_ops[i] == s.acked_ops[i]);
            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, i);
            assert(sum_len_blocks(target_ops, lo, i) == sum_len_blocks(s.acked_ops, lo, i));
            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, i);
            lemma_sum_len_blocks_split(s.acked_ops, w0, i, s.next_seq as int);
            assert(sum_len_blocks(s.acked_ops, w0, lo) + sum_len_blocks(s.acked_ops, lo, i)
                <= m as nat);
            lemma_ring_add_assoc(
                s.committed_ub.log_head_block,
                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                sum_len_blocks(s.acked_ops, lo, i) as u64,
                m,
            );
            assert(ub.log_key == s.committed_ub.log_key);
        } else {
            let pend = s.crashed_pending_op.unwrap();
            assert(target_ops[i] == pend);
            assert(i == s.next_seq as int);
            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, s.next_seq as int);
            assert(sum_len_blocks(target_ops, lo, i) == sum_len_blocks(s.acked_ops, lo, i));
            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
            assert(sum_len_blocks(s.acked_ops, w0, lo) + sum_len_blocks(s.acked_ops, lo, s.next_seq as int)
                <= m as nat);
            lemma_ring_add_assoc(
                s.committed_ub.log_head_block,
                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                m,
            );
            assert(ub.log_key == s.committed_ub.log_key);
        }
    };
    if s.crashed_pending_op.is_some() {
        let pend = s.crashed_pending_op.unwrap();
        assert(target_ops =~= s.acked_ops.push(pend));
        lemma_ops_txg_mono_to_range(s.acked_ops, lo, s.next_seq as int);
        lemma_ops_txg_mono_range_push(s.acked_ops, pend, lo);
    } else {
        lemma_ops_txg_mono_to_range(target_ops, lo, target_len);
    }

    assert forall|i: int, j: u64|
        lo <= i && i < target_len && j < target_ops[i].len_blocks
        implies s.disk.dur_log[ring_add(target_ops[i].start_block, j, m) as int]
            == #[trigger] target_ops[i].block_at(j)
    by {
        if s.crashed_pending_op.is_none() {
            assert(target_ops[i] == s.acked_ops[i]);
            assert(s.acked_ops[i].block_at(j) == target_ops[i].block_at(j));
        }
    };
    assert(ops_durable_in_log(s.disk.dur_log, target_ops, lo, target_len, m));

    let used_t = sum_len_blocks(target_ops, lo, target_len);
    let stop_h = ring_add(ub.log_head_block, used_t as u64, m);
    let stop_txg = if target_len > lo { target_ops[target_len - 1].txg } else { 1u64 };
    assert(is_stopped(spec_decode_one_record(
        s.disk.dur_log,
        m,
        ub.log_key,
        stop_h,
        target_len as u64,
        used_t as u64,
        stop_txg,
    )));

    lemma_replay_exact_prefix(
        s.disk.dur_log,
        target_ops,
        lo,
        target_len,
        m,
        ub.log_key,
        ub.log_head_block,
        0,
        1,
    );
}

/// Composed inductive step preservation: `state_wf(s) && next(s, s') ==> state_wf(s')`.
#[verifier::rlimit(40)]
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
    assert(cslot != nslot);

    match step {
        Step::BeginTxgWriteData { new_blocks, ckpt_seq, new_key } => {
            assert(s2.committed_ub == s.committed_ub);
            assert(state_wf(s2));
        }
        Step::FlushBarrier1 => {
            match s.phase {
                Phase::WritingData { next_txg, ckpt_seq, ckpt_head, new_key } => {
                    assert(s2.tree_blocks[next_txg] == s.staged_data_blocks);
                    assert(s2.tree_blocks[next_txg].subset_of(s2.disk.dur_data_blocks));
                    assert(state_wf(s2));
                }
                _ => assert(false),
            }
        }
        Step::WriteUbPrimary => {
            assert(state_wf(s2));
        }
        Step::WriteUbMirror => {
            assert(state_wf(s2));
        }
        Step::FlushBarrier2 => {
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
                    assert(s2.used_blocks <= m);
                    assert(s2.write_head_block == ring_add(ub.log_head_block, s2.used_blocks, m));
                    assert forall|i: int| lo <= i && i < s.next_seq as int implies {
                        let op = #[trigger] s.acked_ops[i];
                        let offset = sum_len_blocks(s.acked_ops, lo, i);
                        op.seq as nat == i as nat
                            && op.txg >= 1
                            && op.key == ub.log_key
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
                    if s2.used_blocks < m {
                        let min_txg2 = if s2.next_seq > s2.committed_ub.log_replay_from {
                            s2.acked_ops[s2.next_seq as int - 1].txg
                        } else {
                            1u64
                        };
                        if new_key.is_some() {
                            assert(s.ring_zeroed);
                            assert(s2.disk.dur_log[s2.write_head_block as int] == RawLogBlock::Zero);
                        } else if s.used_blocks == m {
                            // Ring was full and checkpoint reclaimed slots; `write_head_block`
                            // equals `committed_ub.log_head_block` holding oldest record `w0 < next_seq`.
                            lemma_ring_add_eval(s.committed_ub.log_head_block, m, m);
                            assert(s.write_head_block == s.committed_ub.log_head_block);
                            assert(s.next_seq > w0 as u64) by {
                                if s.next_seq == w0 as u64 {
                                    lemma_sum_len_blocks_empty(s.acked_ops, w0, s.next_seq as int);
                                    assert(s.used_blocks == 0);
                                    assert(false);
                                }
                            };
                            assert(s.acked_ops[w0].start_block == s.committed_ub.log_head_block) by {
                                lemma_sum_len_blocks_empty(s.acked_ops, w0, w0);
                                lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
                            };
                            assert(ring_add(s.acked_ops[w0].start_block, 0, m) == s.write_head_block) by {
                                lemma_ring_add_eval(s.write_head_block, 0, m);
                            };
                            assert(s.disk.dur_log[ring_add(s.acked_ops[w0].start_block, 0, m) as int]
                                == s.acked_ops[w0].block_at(0));
                            assert(s.disk.dur_log[s.write_head_block as int] == s.acked_ops[w0].block_at(0));
                            assert(s.acked_ops[w0].seq == w0 as u64 && (w0 as u64) < s2.next_seq);
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, s2.committed_ub.log_key,
                                s2.write_head_block, s2.next_seq, s2.used_blocks, min_txg2,
                            )));
                        } else {
                            if s.key_committed {
                                match s.disk.dur_log[s.write_head_block as int] {
                                    RawLogBlock::Record { key, seq, .. } => {
                                        if key == s.committed_ub.log_key {
                                            assert(seq < s.next_seq);
                                        }
                                    }
                                    _ => {}
                                }
                            } else {
                                assert(lo == w0);
                                assert(s2.used_blocks == s.used_blocks);
                            }
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, s2.committed_ub.log_key,
                                s2.write_head_block, s2.next_seq, s2.used_blocks, min_txg2,
                            )));
                        }
                    }
                    assert(state_wf(s2));
                }
                _ => assert(false),
            }
        }
        Step::BeginLogAppend { op_id, len_blocks } => {
            assert(state_wf(s2));
        }
        Step::FlushLogAppend => {
            match s.phase {
                Phase::AppendingLog { op } => {
                    let w0 = s.committed_ub.log_replay_from as int;
                    let old_n = s.next_seq as int;
                    let new_n = (s.next_seq + 1) as int;
                    assert(s2.acked_ops =~= s.acked_ops.push(op));
                    lemma_sum_len_blocks_split(s2.acked_ops, w0, old_n, new_n);
                    lemma_sum_len_blocks_ext(s2.acked_ops, s.acked_ops, w0, old_n);
                    lemma_sum_len_blocks_single(s2.acked_ops, old_n);
                    lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, op.len_blocks, m);

                    assert forall|i: int| w0 <= i && i < new_n implies {
                        let rec = #[trigger] s2.acked_ops[i];
                        let offset = sum_len_blocks(s2.acked_ops, w0, i);
                        rec.seq as nat == i as nat
                            && rec.txg >= 1
                            && rec.key == s2.committed_ub.log_key
                            && rec.half_ring_ok(m)
                            && rec.start_block == ring_add(s2.committed_ub.log_head_block, offset as u64, m)
                            && rec.start_block < m
                    } by {
                        if i < old_n {
                            lemma_sum_len_blocks_ext(s2.acked_ops, s.acked_ops, w0, i);
                        }
                        lemma_sum_len_blocks_split(s2.acked_ops, w0, i, new_n);
                    };
                    // Note: every acked op has `txg <= committed_txg + 1 == op.txg`, so pushing `op` preserves monotonicity!
                    if old_n > 0 {
                        assert(s.acked_ops[old_n - 1].txg <= s.committed_txg + 1);
                        assert(s.acked_ops[old_n - 1].txg <= op.txg);
                    }
                    lemma_ops_txg_mono_push(s.acked_ops, op);
                    lemma_ops_txg_mono_to_range(s2.acked_ops, w0, new_n);

                    assert forall|i: int, j: u64|
                        w0 <= i && i < new_n && j < s2.acked_ops[i].len_blocks
                        implies s2.disk.dur_log[ring_add(s2.acked_ops[i].start_block, j, m) as int]
                            == #[trigger] s2.acked_ops[i].block_at(j)
                    by {
                        let slot = ring_add(s2.acked_ops[i].start_block, j, m);
                        lemma_write_op_dur_log_spec(s.disk.dur_log, m, op, op.len_blocks, slot);
                        if i == old_n {
                            assert(s2.acked_ops[i] == op);
                        } else {
                            assert(s2.acked_ops[i] == s.acked_ops[i]);
                            assert(s.acked_ops[i].block_at(j) == s2.acked_ops[i].block_at(j));
                            assert forall|k: u64| k < op.len_blocks
                                implies ring_add(op.start_block, k, m) != slot
                            by {
                                if ring_add(op.start_block, k, m) == slot {
                                    lemma_append_slots_disjoint_from_active(
                                        s.acked_ops,
                                        w0,
                                        old_n,
                                        m,
                                        s.committed_ub.log_head_block,
                                        s.write_head_block,
                                        op.len_blocks,
                                        k,
                                    );
                                    assert(s.acked_ops[i].occupies_slot(slot, m));
                                    assert(false);
                                }
                            };
                        }
                    };
                    // Prove `dur_log` key/seq freshness across all ring slots.
                    assert forall|slot: int| 0 <= slot && slot < m as int
                        implies match #[trigger] s2.disk.dur_log[slot] {
                            RawLogBlock::Record { key, seq, .. } =>
                                s2.used_keys.contains(key)
                                    && (key == s2.committed_ub.log_key && s2.key_committed ==> seq < s2.next_seq),
                            _ => true,
                        }
                    by {
                        lemma_write_op_dur_log_spec(s.disk.dur_log, m, op, op.len_blocks, slot as u64);
                        if exists|j: u64| j < op.len_blocks && ring_add(op.start_block, j, m) == slot as u64 {
                            let j = choose|j: u64| j < op.len_blocks && ring_add(op.start_block, j, m) == slot as u64;
                            assert(s2.disk.dur_log[slot] == op.block_at(j));
                            assert(op.seq < s2.next_seq);
                        } else {
                            assert(s2.disk.dur_log[slot] == s.disk.dur_log[slot]);
                        }
                    };
                    if s2.used_blocks < m {
                        let wh2 = s2.write_head_block;
                        lemma_write_op_dur_log_spec(s.disk.dur_log, m, op, op.len_blocks, wh2);
                        assert forall|k: u64| k < op.len_blocks
                            implies ring_add(op.start_block, k, m) != wh2
                        by {
                            if ring_add(op.start_block, k, m) == wh2 {
                                lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, op.len_blocks, m);
                                lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, k, m);
                                lemma_ring_add_inj(
                                    s.committed_ub.log_head_block,
                                    (s.used_blocks + k) as u64,
                                    (s.used_blocks + op.len_blocks) as u64,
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
                        assert(is_stopped(spec_decode_one_record(
                            s2.disk.dur_log, m, s2.committed_ub.log_key,
                            wh2, s2.next_seq, s2.used_blocks, op.txg,
                        )));
                    }
                    assert(s2.disk.dur_log.len() == m as nat) by {
                        lemma_write_op_dur_log_spec(s.disk.dur_log, m, op, op.len_blocks, 0);
                    };
                    lemma_ring_add_eval(s.write_head_block, op.len_blocks, m);
                    assert(s2.write_head_block < m);
                    assert(s2.used_blocks as nat == sum_len_blocks(s2.acked_ops, w0, new_n));
                    assert(s2.write_head_block == ring_add(s2.committed_ub.log_head_block, s2.used_blocks, m));
                    assert(s2.acked_ops[s2.next_seq as int - 1] == op);
                    assert(s2.next_seq < u64::MAX);
                    assert(s2.used_blocks <= m);
                    assert(ops_placed_contiguously(
                        s2.acked_ops, w0, new_n, m,
                        s2.committed_ub.log_head_block, s2.committed_ub.log_key, 1,
                    ));
                    assert(ops_durable_in_log(s2.disk.dur_log, s2.acked_ops, w0, new_n, m));
                    assert(ops_txg_mono(s2.acked_ops));
                    assert forall|i: int| 0 <= i && i < s2.acked_ops.len() implies {
                        let op2 = #[trigger] s2.acked_ops[i];
                        op2.seq as nat == i as nat
                            && op2.txg >= 1
                            && op2.txg <= s2.committed_txg + 1
                            && op2.half_ring_ok(m)
                            && op2.start_block < m
                    } by {
                        if i == old_n {
                            assert(s2.acked_ops[i] == op);
                        } else {
                            assert(s2.acked_ops[i] == s.acked_ops[i]);
                        }
                    };
                    assert(s2.used_blocks < m ==> is_stopped(
                        spec_decode_one_record(
                            s2.disk.dur_log,
                            m,
                            s2.committed_ub.log_key,
                            s2.write_head_block,
                            s2.next_seq,
                            s2.used_blocks,
                            if s2.next_seq > s2.committed_ub.log_replay_from {
                                s2.acked_ops[s2.next_seq as int - 1].txg
                            } else {
                                1u64
                            },
                        ),
                    ));
                    assert(s2.ring_zeroed == false);
                    assert(state_wf(s2));
                }
                _ => assert(false),
            }
        }
        Step::BeginZeroFreeRing => {
            assert(state_wf(s2));
        }
        Step::FlushZeroFreeRing => {
            let w0 = s.committed_ub.log_replay_from as int;
            assert(w0 == s.next_seq as int) by {
                if w0 < s.next_seq as int {
                    lemma_sum_len_blocks_split(s.acked_ops, w0, w0 + 1, s.next_seq as int);
                    lemma_sum_len_blocks_single(s.acked_ops, w0);
                    assert(s.acked_ops[w0].half_ring_ok(m));
                    assert(s.acked_ops[w0].len_blocks >= 1);
                    assert(s.used_blocks >= s.acked_ops[w0].len_blocks);
                    assert(false);
                }
            };
            assert(s.disk.dur_log.len() == m as nat);
            assert(s2.disk.dur_log[s2.write_head_block as int] == RawLogBlock::Zero);
            assert(is_stopped(spec_decode_one_record(
                s2.disk.dur_log, m, s2.committed_ub.log_key,
                s2.write_head_block, s2.next_seq, s2.used_blocks, 1,
            )));
            assert(state_wf(s2));
        }
        Step::HostileFreeSlotWrite { slot, bad_block } => {
            assert forall|i: int, j: u64|
                s.committed_ub.log_replay_from as int <= i
                    && i < s.next_seq as int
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
                let min_txg = if s2.next_seq > s2.committed_ub.log_replay_from {
                    s2.acked_ops[s2.next_seq as int - 1].txg
                } else {
                    1u64
                };
                if slot == s2.write_head_block {
                    assert(is_stopped(spec_decode_one_record(
                        s2.disk.dur_log, m, s2.committed_ub.log_key,
                        s2.write_head_block, s2.next_seq, s2.used_blocks, min_txg,
                    )));
                } else {
                    assert(s2.disk.dur_log[s2.write_head_block as int]
                        == s.disk.dur_log[s2.write_head_block as int]);
                    if s.key_committed {
                        match s.disk.dur_log[s.write_head_block as int] {
                            RawLogBlock::Record { key, seq, .. } => {
                                if key == s.committed_ub.log_key {
                                    assert(seq < s.next_seq);
                                }
                            }
                            _ => {}
                        }
                    }
                    assert(is_stopped(spec_decode_one_record(
                        s2.disk.dur_log, m, s2.committed_ub.log_key,
                        s2.write_head_block, s2.next_seq, s2.used_blocks, min_txg,
                    )));
                }
            }
            assert(state_wf(s2));
        }
        Step::IoFailLatch => {
            assert(state_wf(s2));
        }
        _ => {
            lemma_step_crash_and_recovery_wf(s, s2, step);
        }
    }
}

#[verifier::rlimit(80)]
#[verifier::spinoff_prover]
proof fn lemma_step_crash_and_recovery_wf(s: State, s2: State, step: Step)
    requires
        state_wf(s),
        next_step(s, s2, step),
        match step {
            Step::PowerLossCrash { .. }
            | Step::StartRecovery
            | Step::ReplayStep
            | Step::ReplayFinish
            | Step::FinishRecoveryRemount => true,
            _ => false,
        },
    ensures
        state_wf(s2),
{
    let m = s.layout.log_blocks;
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    let nslot = s.layout.primary_ub_slot((s.committed_txg + 1) as u64);
    lemma_next_txg_slot_ne(s.committed_txg);
    assert(cslot != nslot);

    match step {
        Step::PowerLossCrash {
            flush_data,
            flush_ub_p,
            tear_ub_p,
            flush_ub_m,
            tear_ub_m,
            log_persist_prefix,
            tear_log_at_prefix,
            flush_zero,
        } => {
            match s.phase {
                Phase::AppendingLog { op } => {
                    let prefix = if log_persist_prefix <= op.len_blocks {
                        log_persist_prefix
                    } else {
                        op.len_blocks
                    };
                    let w0 = s.committed_ub.log_replay_from as int;
                    let target_ops = expected_post_crash_ops(s2.pre_crash_acked, s2.crashed_pending_op);
                    // Active records `[w0, next_seq)` remain untouched.
                    assert forall|i: int, j: u64|
                        w0 <= i && i < s.next_seq as int && j < s.acked_ops[i].len_blocks
                        implies s2.disk.dur_log[ring_add(s.acked_ops[i].start_block, j, m) as int]
                            == #[trigger] s.acked_ops[i].block_at(j)
                    by {
                        let sl = ring_add(s.acked_ops[i].start_block, j, m);
                        lemma_apply_log_crash_spec(
                            s.disk.dur_log,
                            m,
                            op,
                            prefix,
                            tear_log_at_prefix,
                            op.len_blocks,
                            sl,
                        );
                        assert forall|k: u64| k < op.len_blocks
                            implies ring_add(op.start_block, k, m) != sl
                        by {
                            if ring_add(op.start_block, k, m) == sl {
                                lemma_append_slots_disjoint_from_active(
                                    s.acked_ops,
                                    w0,
                                    s.next_seq as int,
                                    m,
                                    s.committed_ub.log_head_block,
                                    s.write_head_block,
                                    op.len_blocks,
                                    k,
                                );
                                assert(s.acked_ops[i].occupies_slot(sl, m));
                                assert(false);
                            }
                        };
                    };
                    if prefix == op.len_blocks {
                        // All blocks of `op` persisted cleanly!
                        assert forall|j: u64| j < op.len_blocks
                            implies s2.disk.dur_log[ring_add(op.start_block, j, m) as int]
                                == #[trigger] op.block_at(j)
                        by {
                            let sl = ring_add(op.start_block, j, m);
                            lemma_apply_log_crash_spec(
                                s.disk.dur_log,
                                m,
                                op,
                                prefix,
                                tear_log_at_prefix,
                                op.len_blocks,
                                sl,
                            );
                        };
                    } else {
                        // Partial/torn prefix: `dur_log[write_head_block]` fails `spec_decode_one_record`.
                        let h = s.write_head_block;
                        lemma_ring_add_eval(h, 0, m);
                        lemma_apply_log_crash_spec(
                            s.disk.dur_log,
                            m,
                            op,
                            prefix,
                            tear_log_at_prefix,
                            op.len_blocks,
                            h,
                        );
                        if prefix > 0 {
                            assert(s2.disk.dur_log[h as int] == op.block_at(0));
                            let tail_slot = ring_add(h, prefix, m);
                            lemma_apply_log_crash_spec(
                                s.disk.dur_log,
                                m,
                                op,
                                prefix,
                                tear_log_at_prefix,
                                op.len_blocks,
                                tail_slot,
                            );
                            lemma_record_tail_matches_iff(s2.disk.dur_log, m, h, op, 1);
                            if tear_log_at_prefix {
                                assert(s2.disk.dur_log[tail_slot as int] == RawLogBlock::Torn);
                            } else {
                                assert(s2.disk.dur_log[tail_slot as int] == s.disk.dur_log[tail_slot as int]);
                                match s.disk.dur_log[tail_slot as int] {
                                    RawLogBlock::Record { key, seq, .. } => {
                                        if key == op.key {
                                            assert(seq < s.next_seq);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            assert(s2.disk.dur_log[tail_slot as int] != op.block_at(prefix));
                        }
                    }
                    // Key freshness preserved (`s2.key_committed == false`).
                    assert forall|slot: int| 0 <= slot && slot < m as int
                        implies match #[trigger] s2.disk.dur_log[slot] {
                            RawLogBlock::Record { key, .. } => s2.used_keys.contains(key),
                            _ => true,
                        }
                    by {
                        lemma_apply_log_crash_spec(
                            s.disk.dur_log, m, op, prefix, tear_log_at_prefix, op.len_blocks, slot as u64,
                        );
                    };
                    assert(s2.disk.dur_log.len() == m as nat) by {
                        lemma_apply_log_crash_spec(
                            s.disk.dur_log, m, op, prefix, tear_log_at_prefix, op.len_blocks, 0,
                        );
                    };
                    if prefix == op.len_blocks {
                        let used_t = sum_len_blocks(target_ops, w0, s.next_seq as int + 1);
                        if used_t < m as nat {
                            lemma_sum_len_blocks_split(target_ops, w0, s.next_seq as int, s.next_seq as int + 1);
                            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, w0, s.next_seq as int);
                            lemma_sum_len_blocks_single(target_ops, s.next_seq as int);
                            let wh2 = ring_add(s.committed_ub.log_head_block, used_t as u64, m);
                            lemma_apply_log_crash_spec(
                                s.disk.dur_log, m, op, prefix, tear_log_at_prefix, op.len_blocks, wh2,
                            );
                            assert forall|k: u64| k < op.len_blocks
                                implies ring_add(op.start_block, k, m) != wh2
                            by {
                                if ring_add(op.start_block, k, m) == wh2 {
                                    lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, op.len_blocks, m);
                                    lemma_ring_add_assoc(s.committed_ub.log_head_block, s.used_blocks, k, m);
                                    lemma_ring_add_inj(
                                        s.committed_ub.log_head_block,
                                        (s.used_blocks + k) as u64,
                                        (s.used_blocks + op.len_blocks) as u64,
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
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, s.committed_ub.log_key,
                                wh2, (s.next_seq + 1) as u64, used_t as u64, op.txg,
                            )));
                        }
                    }
                }
                _ => {}
            }
            // Prove `match spec_open_newest_uberblock(...) { Some(ub) => is_stopped(...) }` for `s2`.
            assert(s2.disk.dur_primary_ub[cslot as int].decode_valid_for(s2.layout, cslot)
                == Some(s2.committed_ub)
                || s2.disk.dur_mirror_ub[cslot as int].decode_valid_for(s2.layout, cslot)
                == Some(s2.committed_ub));
            lemma_open_newest_uberblock_sound(s2.disk.dur_primary_ub, s2.disk.dur_mirror_ub, s2.layout);
            if !is_crashed_or_replaying(s.phase) {
            match spec_open_newest_uberblock(s2.disk.dur_primary_ub, s2.disk.dur_mirror_ub, s2.layout) {
                None => assert(false),
                Some(ub_rec) => {
                    let target_ops = expected_post_crash_ops(s2.pre_crash_acked, s2.crashed_pending_op);
                    let target_len = target_ops.len() as int;
                    let lo = ub_rec.log_replay_from as int;
                    let w0 = s2.committed_ub.log_replay_from as int;
                    let used_t = sum_len_blocks(target_ops, lo, target_len);
                    assert(used_t <= m as nat) by {
                        if s2.crashed_pending_op.is_some() {
                            let pend = s2.crashed_pending_op.unwrap();
                            lemma_sum_len_blocks_split(target_ops, lo, s.next_seq as int, target_len);
                            lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, s.next_seq as int);
                            lemma_sum_len_blocks_single(target_ops, s.next_seq as int);
                            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
                        } else {
                            lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
                        }
                    };
                    let stop_h = ring_add(ub_rec.log_head_block, used_t as u64, m);
                    let stop_txg = if target_len > lo { target_ops[target_len - 1].txg } else { 1u64 };
                    assert(lo >= w0 && lo <= s2.pre_crash_acked.len());
                    if used_t < m as nat && ub_rec.txg == s2.committed_txg + 1 {
                        if s2.ring_zeroed {
                            assert(s2.disk.dur_log[stop_h as int] == RawLogBlock::Zero);
                        } else {
                            assert(s2.crashed_pending_op.is_none());
                            assert(target_ops =~= s.acked_ops);
                            assert(target_len == s.next_seq as int);
                            assert(stop_h == s2.write_head_block) by {
                                lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
                                assert(sum_len_blocks(s.acked_ops, w0, lo) + used_t == s.used_blocks as nat);
                                if lo < s.next_seq as int {
                                    assert(ub_rec.log_head_block == s.acked_ops[lo].start_block);
                                } else {
                                    assert(ub_rec.log_head_block == s.write_head_block);
                                }
                                lemma_ring_add_assoc(
                                    s.committed_ub.log_head_block,
                                    sum_len_blocks(s.acked_ops, w0, lo) as u64,
                                    used_t as u64,
                                    m,
                                );
                            };
                            if s.used_blocks == m {
                                lemma_ring_add_eval(s.committed_ub.log_head_block, m, m);
                                assert(s.write_head_block == s.committed_ub.log_head_block);
                                assert(s.next_seq > w0 as u64) by {
                                    if s.next_seq == w0 as u64 {
                                        lemma_sum_len_blocks_empty(s.acked_ops, w0, s.next_seq as int);
                                        assert(false);
                                    }
                                };
                                assert(s.acked_ops[w0].start_block == s.committed_ub.log_head_block) by {
                                    lemma_sum_len_blocks_empty(s.acked_ops, w0, w0);
                                    lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
                                };
                                assert(ring_add(s.acked_ops[w0].start_block, 0, m) == s.write_head_block) by {
                                    lemma_ring_add_eval(s.write_head_block, 0, m);
                                };
                                assert(s.disk.dur_log[ring_add(s.acked_ops[w0].start_block, 0, m) as int]
                                    == s.acked_ops[w0].block_at(0));
                                assert(s.acked_ops[w0].seq == w0 as u64 && (w0 as u64) < target_len as u64);
                            } else if s.key_committed {
                                match s.disk.dur_log[s.write_head_block as int] {
                                    RawLogBlock::Record { key, seq, .. } => {
                                        if key == s.committed_ub.log_key {
                                            assert(seq < s.next_seq);
                                        }
                                    }
                                    _ => {}
                                }
                            } else {
                                assert(lo == w0);
                                assert(used_t == s.used_blocks as nat);
                            }
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, ub_rec.log_key,
                                stop_h, target_len as u64, used_t as u64, stop_txg,
                            )));
                        }
                    } else if used_t < m as nat && ub_rec.txg == s2.committed_txg {
                        assert(ub_rec == s2.committed_ub);
                        assert(lo == w0);
                        if s2.crashed_pending_op.is_some() {
                            let pend = s2.crashed_pending_op.unwrap();
                            assert(target_ops =~= s.acked_ops.push(pend));
                            assert(target_len == s.next_seq as int + 1);
                            assert(stop_txg == pend.txg);
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, ub_rec.log_key,
                                stop_h, target_len as u64, used_t as u64, stop_txg,
                            )));
                        } else {
                            assert(used_t == s.used_blocks as nat);
                            assert(stop_h == s.write_head_block);
                            assert(is_stopped(spec_decode_one_record(
                                s2.disk.dur_log, m, ub_rec.log_key,
                                stop_h, target_len as u64, used_t as u64, stop_txg,
                            )));
                        }
                    } else {
                        assert(used_t == m as nat);
                        assert(is_stopped(spec_decode_one_record(
                            s2.disk.dur_log, m, ub_rec.log_key,
                            stop_h, target_len as u64, used_t as u64, stop_txg,
                        )));
                    }
                }
            }
            }
            if s.phase == Phase::ZeroingRing {
                let w0 = s.committed_ub.log_replay_from as int;
                assert(w0 == s.next_seq as int) by {
                    if w0 < s.next_seq as int {
                        lemma_sum_len_blocks_split(s.acked_ops, w0, w0 + 1, s.next_seq as int);
                        lemma_sum_len_blocks_single(s.acked_ops, w0);
                        assert(s.acked_ops[w0].half_ring_ok(m));
                        assert(s.acked_ops[w0].len_blocks >= 1);
                        assert(false);
                    }
                };
            }
            assert(ops_durable_in_log(
                s2.disk.dur_log, s2.acked_ops,
                s2.committed_ub.log_replay_from as int, s2.next_seq as int, m,
            ));
            assert(state_wf(s2));
        }
        Step::StartRecovery => {
            match spec_open_newest_uberblock(s.disk.dur_primary_ub, s.disk.dur_mirror_ub, s.layout) {
                Some(ub) => {
                    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot)
                        == Some(s.committed_ub)
                        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot)
                        == Some(s.committed_ub));
                    lemma_open_newest_uberblock_sound(
                        s.disk.dur_primary_ub,
                        s.disk.dur_mirror_ub,
                        s.layout,
                    );
                    lemma_replay_from_sound(
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        ub.log_head_block,
                        ub.log_replay_from,
                        0,
                        1,
                    );
                    lemma_crashed_replay_matches_target(s, ub);
                    let full = spec_replay_intent_log(s2.disk.dur_log, s2.layout, ub);
                    let target_ops = expected_post_crash_ops(s2.pre_crash_acked, s2.crashed_pending_op);
                    assert(s2.replay_applied + full.records =~= full.records);
                    assert(full.records =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int));
                    assert(s2.tree_blocks.contains_key(ub.txg)
                        && s2.tree_blocks[ub.txg].subset_of(s2.disk.dur_data_blocks));
                    assert(replay_phase_wf(s2));
                    assert(state_wf(s2));
                }
                None => assert(false),
            }
        }
        Step::ReplayStep => {
            match s.phase {
                Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, effective_min_txg } => {
                    let rem = spec_replay_from(
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        cursor_block,
                        expected_seq,
                        replayed_blocks,
                        effective_min_txg,
                    );
                    let step_res = spec_decode_one_record(
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        cursor_block,
                        expected_seq,
                        replayed_blocks,
                        effective_min_txg,
                    );
                    match step_res {
                        DecodeStepResult::Decoded(op) => {
                            let next_cursor = ring_add(cursor_block, op.len_blocks, m);
                            let tail = spec_replay_from(
                                s.disk.dur_log,
                                m,
                                ub.log_key,
                                next_cursor,
                                (expected_seq + 1) as u64,
                                (replayed_blocks + op.len_blocks) as u64,
                                op.txg,
                            );
                            lemma_ring_add_eval(cursor_block, op.len_blocks, m);
                            assert(next_cursor < m);
                            assert(replayed_blocks + op.len_blocks <= m);
                            assert(rem.records =~= seq![op] + tail.records);
                            assert(rem.records.len() >= 1);
                            let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
                            assert(s.replay_applied.len() + rem.records.len()
                                == target_ops.len() - ub.log_replay_from as int);
                            assert(expected_seq as nat + 1 <= target_ops.len());
                            assert(s.last_recovered_ub.is_none());
                            assert(tail.next_seq == rem.next_seq);
                            assert(tail.head_block == rem.head_block);
                            assert(tail.replayed_blocks == rem.replayed_blocks);
                            assert(tail.stop_reason == rem.stop_reason);
                            assert(s2.replay_applied + tail.records =~= s.replay_applied + rem.records);
                            assert(s2.replay_applied.len() == s.replay_applied.len() + 1);
                            assert(s2.replay_applied.len() == ((expected_seq + 1) as u64 - ub.log_replay_from) as nat);
                            assert(replay_phase_wf(s2));
                            assert(state_wf(s2));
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
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        cursor_block,
                        expected_seq,
                        replayed_blocks,
                        effective_min_txg,
                    );
                    assert(rem.records =~= Seq::<LogicalOp>::empty());
                    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
                    assert(s.replay_applied =~= target_ops.subrange(ub.log_replay_from as int, target_ops.len() as int));
                    assert(s.pre_crash_acked.subrange(0, ub.log_replay_from as int) + s.replay_applied =~= target_ops);
                    assert(state_wf(s2));
                }
                _ => assert(false),
            }
        }
        Step::FinishRecoveryRemount => {
            match (s.phase, s.last_recovered_ub, s.last_recovered_ops) {
                (
                    Phase::Replaying { ub, cursor_block, expected_seq, replayed_blocks, .. },
                    Some(rec_ub),
                    Some(rec_ops),
                ) => {
                    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
                    let lo = ub.log_replay_from as int;
                    let w0 = s.committed_ub.log_replay_from as int;
                    let target_len = target_ops.len() as int;
                    assert(rec_ops =~= target_ops);
                    lemma_open_newest_uberblock_sound(
                        s.disk.dur_primary_ub,
                        s.disk.dur_mirror_ub,
                        s.layout,
                    );
                    let ubslot = s.layout.primary_ub_slot(ub.txg);
                    assert(ub.is_valid_for(s.layout, ubslot));
                    assert(s.disk.dur_primary_ub[ubslot as int] == RawUbSlot::Valid(ub)
                        || s.disk.dur_mirror_ub[ubslot as int] == RawUbSlot::Valid(ub));
                    if s.crashed_pending_op.is_some() {
                        let pend = s.crashed_pending_op.unwrap();
                        assert(target_ops =~= s.acked_ops.push(pend));
                        if s.next_seq > 0 {
                            assert(s.acked_ops[s.next_seq as int - 1].txg <= s.committed_txg + 1);
                            assert(s.acked_ops[s.next_seq as int - 1].txg <= pend.txg);
                        }
                        lemma_ops_txg_mono_push(s.acked_ops, pend);
                        lemma_ops_txg_mono_to_range(rec_ops, lo, target_len);
                        lemma_sum_len_blocks_split(target_ops, lo, s.next_seq as int, target_len);
                        lemma_sum_len_blocks_ext(target_ops, s.acked_ops, lo, s.next_seq as int);
                        lemma_sum_len_blocks_single(target_ops, s.next_seq as int);
                    } else {
                        assert(target_ops =~= s.acked_ops);
                        lemma_ops_txg_mono_to_range(rec_ops, lo, target_len);
                    }
                    lemma_sum_len_blocks_split(s.acked_ops, w0, lo, s.next_seq as int);
                    if ub.txg == s.committed_txg {
                        assert(ub == s.committed_ub);
                        lemma_sum_len_blocks_empty(s.acked_ops, w0, lo);
                        lemma_ring_add_eval(s.committed_ub.log_head_block, 0, m);
                    } else if lo < s.next_seq as int {
                        assert(ub.log_head_block == s.acked_ops[lo].start_block);
                    } else {
                        assert(ub.log_head_block == s.write_head_block);
                    }
                    lemma_replay_from_blocks_eq_sum(
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        ub.log_head_block,
                        ub.log_replay_from,
                        0,
                        1,
                    );
                    lemma_sum_len_blocks_subrange(target_ops, lo, target_len);
                    assert(spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records
                        =~= target_ops.subrange(lo, target_len));
                    assert(s2.used_blocks as nat == sum_len_blocks(rec_ops, lo, target_len));
                    assert forall|i: int| lo <= i && i < target_len implies {
                        let rec = #[trigger] rec_ops[i];
                        let offset = sum_len_blocks(rec_ops, lo, i);
                        rec.seq as nat == i as nat
                            && rec.txg >= 1
                            && rec.key == ub.log_key
                            && rec.half_ring_ok(m)
                            && rec.start_block == ring_add(ub.log_head_block, offset as u64, m)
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
                            lemma_sum_len_blocks_ext(rec_ops, s.acked_ops, lo, s.next_seq as int);
                            lemma_ring_add_assoc(
                                s.committed_ub.log_head_block,
                                sum_len_blocks(s.acked_ops, w0, lo) as u64,
                                sum_len_blocks(s.acked_ops, lo, s.next_seq as int) as u64,
                                m,
                            );
                        }
                    };
                    assert forall|i: int, j: u64|
                        lo <= i && i < target_len && j < rec_ops[i].len_blocks
                        implies s2.disk.dur_log[ring_add(rec_ops[i].start_block, j, m) as int]
                            == #[trigger] rec_ops[i].block_at(j)
                    by {
                        if s.crashed_pending_op.is_none() {
                            assert(rec_ops[i] == s.acked_ops[i]);
                            assert(s.acked_ops[i].block_at(j) == rec_ops[i].block_at(j));
                        }
                    };
                    let used_t = sum_len_blocks(target_ops, ub.log_replay_from as int, target_len);
                    let stop_h = ring_add(ub.log_head_block, used_t as u64, m);
                    let stop_txg = if target_len > ub.log_replay_from as int {
                        target_ops[target_len - 1].txg
                    } else {
                        1u64
                    };
                    lemma_replay_from_sound(
                        s.disk.dur_log,
                        m,
                        ub.log_key,
                        ub.log_head_block,
                        ub.log_replay_from,
                        0,
                        1,
                    );
                    assert(used_t as u64 == s2.used_blocks);
                    assert(stop_h == s2.write_head_block);
                    assert(target_len as u64 == s2.next_seq);
                    assert(stop_txg == if s2.next_seq > s2.committed_ub.log_replay_from {
                        s2.acked_ops[s2.next_seq as int - 1].txg
                    } else {
                        1u64
                    });
                    assert(s2.used_blocks < m ==> is_stopped(
                        spec_decode_one_record(
                            s2.disk.dur_log,
                            m,
                            s2.committed_ub.log_key,
                            s2.write_head_block,
                            s2.next_seq,
                            s2.used_blocks,
                            if s2.next_seq > s2.committed_ub.log_replay_from {
                                s2.acked_ops[s2.next_seq as int - 1].txg
                            } else {
                                1u64
                            },
                        ),
                    ));
                    assert(s2.disk.dur_primary_ub[ubslot as int] == RawUbSlot::Valid(s2.committed_ub)
                        || s2.disk.dur_mirror_ub[ubslot as int] == RawUbSlot::Valid(s2.committed_ub));
                    assert(s2.used_keys.contains(s2.committed_ub.log_key));
                    assert(s2.committed_ub.is_valid_for(s2.layout, ubslot));
                    assert(s2.committed_ub.log_replay_from <= s2.next_seq);
                    assert(s2.disk.buf_primary_ub.dom().is_empty() && s2.disk.buf_mirror_ub.dom().is_empty());
                    assert(s2.committed_txg >= 1 && s2.committed_txg < u64::MAX);
                    assert(state_wf(s2));
                }
                _ => assert(false),
            }
        }
        _ => assert(false),
    }
}

/// Existential form of `lemma_next_step_preserves_wf`.
pub proof fn lemma_next_preserves_wf(s: State, s2: State)
    requires
        state_wf(s),
        next(s, s2),
    ensures
        state_wf(s2),
{
    let step = choose|step: Step| next_step(s, s2, step);
    lemma_next_step_preserves_wf(s, s2, step);
}

// ---------------------------------------------------------------------------
// Section 6: Trace-level safety theorems & reachable() non-vacuity witnesses
// ---------------------------------------------------------------------------

/// Inductive trace safety: every reachable state satisfies `state_wf`.
pub proof fn lemma_reachable_in_wf(s: State, steps: nat)
    requires
        reachable_in(s, steps),
    ensures
        state_wf(s),
    decreases steps,
{
    if steps == 0 {
        let (layout, init_key, init_tree) =
            choose|layout: PoolLayout, init_key: LogKey, init_tree: Set<BlockId>|
                layout.wf() && init_key != 0 && s == init(layout, init_key, init_tree);
        lemma_init_wf(layout, init_key, init_tree);
    } else {
        let prev = choose|prev: State| reachable_in(prev, (steps - 1) as nat) && next(prev, s);
        lemma_reachable_in_wf(prev, (steps - 1) as nat);
        lemma_next_preserves_wf(prev, s);
    }
}

/// Trace-level safety theorem for all `reachable(s)`.
pub proof fn theorem_trace_safety(s: State)
    requires
        reachable(s),
    ensures
        state_wf(s),
{
    let steps = choose|steps: nat| reachable_in(s, steps);
    lemma_reachable_in_wf(s, steps);
}

/// **Theorem 1 — Atomic Uberblock-Ring Recovery**:
/// For every reachable state `s`, scanning both 32-slot uberblock rings always
/// finds a valid uberblock `ub_rec` whose TXG is either the exact previously
/// committed TXG `T` or `T + 1` (never torn, never partial, never `< T`), and
/// every tree block referenced by `ub_rec` is durable in `dur_data_blocks`.
#[verifier::spinoff_prover]
pub proof fn theorem_atomic_uberblock_recovery(s: State)
    requires
        reachable(s),
    ensures
        ({
            let found = spec_open_newest_uberblock(
                s.disk.dur_primary_ub,
                s.disk.dur_mirror_ub,
                s.layout,
            );
            found.is_some()
                && ({
                    let ub = found.unwrap();
                    (ub.txg == s.committed_txg || ub.txg == s.committed_txg + 1)
                        && (ub.txg == s.committed_txg ==> ub == s.committed_ub)
                        && s.tree_blocks.contains_key(ub.txg)
                        && s.tree_blocks[ub.txg].subset_of(s.disk.dur_data_blocks)
                })
        }),
{
    theorem_trace_safety(s);
    lemma_open_newest_uberblock_sound(
        s.disk.dur_primary_ub,
        s.disk.dur_mirror_ub,
        s.layout,
    );
    let cslot = s.layout.primary_ub_slot(s.committed_txg);
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot)
        == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot)
        == Some(s.committed_ub));
}

/// **Theorem 2 — Exactly-Once Intent-Log Replay (Across Crashes & Log Wrap)**:
/// For every reachable crashed or recovering state `s`:
/// 1. Recovery opens a valid uberblock `ub` (either `T` or `T + 1`).
/// 2. Replaying the circular ring from `(ub.log_replay_from, ub.log_head_block)`
///    returns the exact contiguous suffix `target_ops[ub.log_replay_from..]`,
///    where `target_ops` is either `s.acked_ops` (if no in-flight append
///    persisted atomically) or `s.acked_ops.push(pending_op)`.
/// 3. Prepending the checkpointed prefix `target_ops[0..ub.log_replay_from]`
///    recovers **every acknowledged operation exactly once** in `log_seq`
///    order (never skipped, never double-applied), strictly ignoring any
///    unacknowledged, torn, wrong-key, gapped, or stale-TXG record after the
///    first invalid slot.
/// 4. Replay is pure and idempotent: a second crash mid-replay yields the
///    exact same `ub` and exact same recovered sequence.
#[verifier::spinoff_prover]
pub proof fn theorem_exactly_once_replay(s: State)
    requires
        reachable(s),
        is_crashed_or_replaying(s.phase),
    ensures
        ({
            let found = spec_open_newest_uberblock(
                s.disk.dur_primary_ub,
                s.disk.dur_mirror_ub,
                s.layout,
            );
            found.is_some()
                && ({
                    let ub = found.unwrap();
                    let replayed = spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records;
                    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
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
    assert(s.disk.dur_primary_ub[cslot as int].decode_valid_for(s.layout, cslot)
        == Some(s.committed_ub)
        || s.disk.dur_mirror_ub[cslot as int].decode_valid_for(s.layout, cslot)
        == Some(s.committed_ub));
    lemma_open_newest_uberblock_sound(
        s.disk.dur_primary_ub,
        s.disk.dur_mirror_ub,
        s.layout,
    );
    let ub = spec_open_newest_uberblock(
        s.disk.dur_primary_ub,
        s.disk.dur_mirror_ub,
        s.layout,
    ).unwrap();
    lemma_crashed_replay_matches_target(s, ub);
    let replayed = spec_replay_intent_log(s.disk.dur_log, s.layout, ub).records;
    let target_ops = expected_post_crash_ops(s.pre_crash_acked, s.crashed_pending_op);
    let recovered = target_ops.subrange(0, ub.log_replay_from as int) + replayed;
    assert(recovered =~= target_ops);
    assert forall|i: int, j: int|
        0 <= i && i < recovered.len() && 0 <= j && j < recovered.len() && i != j
        implies (#[trigger] recovered[i]).seq != (#[trigger] recovered[j]).seq
    by {
        if i < s.acked_ops.len() {
            assert(recovered[i] == s.acked_ops[i]);
        } else {
            assert(recovered[i] == s.crashed_pending_op.unwrap());
        }
        if j < s.acked_ops.len() {
            assert(recovered[j] == s.acked_ops[j]);
        } else {
            assert(recovered[j] == s.crashed_pending_op.unwrap());
        }
    };
}

// ---------------------------------------------------------------------------
// Concrete `reachable(s)` non-vacuity witnesses (tiny 4-block ring)
// ---------------------------------------------------------------------------

/// Helper layout: minimum 4-block intent-log ring (`32 + 4 + 64 + 32 = 132`).
pub open spec fn tiny_layout() -> PoolLayout {
    PoolLayout { total_blocks: 132, log_blocks: 4 }
}

proof fn lemma_step_reachable(prev: State, next_s: State, step: Step, k: nat)
    requires
        reachable_in(prev, k),
        next_step(prev, next_s, step),
    ensures
        reachable_in(next_s, k + 1),
{
    assert(next(prev, next_s));
}

/// **Witness (a)**: Mid-TXG crash before Barrier #2 (primary UB slot torn)
/// rolls back cleanly to exact committed TXG `1`.
pub proof fn lemma_witness_mid_txg_crash_rollback()
    ensures
        exists|s: State|
            #[trigger] reachable(s)
                && s.phase == Phase::Crashed
                && s.committed_txg == 1
                && spec_open_newest_uberblock(
                    s.disk.dur_primary_ub,
                    s.disk.dur_mirror_ub,
                    s.layout,
                ) == Some(s.committed_ub),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(36u64));
    assert(reachable_in(s0, 0));

    let s1 = State {
        disk: DiskState {
            buf_data_blocks: s0.disk.buf_data_blocks.union(Set::empty().insert(37u64)),
            ..s0.disk
        },
        phase: Phase::WritingData {
            next_txg: 2,
            ckpt_seq: 0,
            ckpt_head: 0,
            new_key: None,
        },
        staged_data_blocks: Set::empty().insert(37u64),
        ..s0
    };
    let step1 = Step::BeginTxgWriteData {
        new_blocks: Set::empty().insert(37u64),
        ckpt_seq: 0,
        new_key: None,
    };
    assert(next_step(s0, s1, step1));
    lemma_step_reachable(s0, s1, step1, 0);

    let ub2 = UbEntry {
        txg: 2,
        log_replay_from: 0,
        log_head_block: 0,
        log_key: 0xAA,
        total_blocks: 132,
        log_blocks: 4,
        checksum_valid: true,
        bps_valid: true,
    };
    let s2 = State {
        disk: DiskState {
            dur_data_blocks: s1.disk.dur_data_blocks.union(s1.disk.buf_data_blocks),
            buf_data_blocks: Set::empty(),
            ..s1.disk
        },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s1.tree_blocks.insert(2, s1.staged_data_blocks),
        staged_data_blocks: Set::empty(),
        used_keys: s1.used_keys.insert(0xAA),
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushBarrier1));
    lemma_step_reachable(s1, s2, Step::FlushBarrier1, 1);

    let s3 = State {
        disk: DiskState {
            buf_primary_ub: s2.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)),
            ..s2.disk
        },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None },
        ..s2
    };
    assert(next_step(s2, s3, Step::WriteUbPrimary));
    lemma_step_reachable(s2, s3, Step::WriteUbPrimary, 2);

    let step_crash = Step::PowerLossCrash {
        flush_data: false,
        flush_ub_p: false,
        tear_ub_p: true,
        flush_ub_m: false,
        tear_ub_m: false,
        log_persist_prefix: 0,
        tear_log_at_prefix: false,
        flush_zero: false,
    };
    let s4 = State {
        disk: DiskState {
            dur_primary_ub: s3.disk.dur_primary_ub.update(2, RawUbSlot::Torn),
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            buf_data_blocks: Set::empty(),
            buf_log: Map::empty(),
            buf_zero_ring: false,
            ..s3.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        replay_applied: Seq::empty(),
        crashed_pending_op: None,
        pre_crash_acked: s3.acked_ops,
        ..s3
    };
    assert(next_step(s3, s4, step_crash));
    lemma_step_reachable(s3, s4, step_crash, 3);
    assert(reachable(s4));
    theorem_atomic_uberblock_recovery(s4);
    assert(s4.disk.dur_primary_ub[2] == RawUbSlot::Torn);
    assert(s4.disk.dur_primary_ub[1].decode_valid_for(s4.layout, 1) == Some(s4.committed_ub));
    lemma_open_newest_uberblock_eq(
        s4.disk.dur_primary_ub,
        s4.disk.dur_mirror_ub,
        s4.layout,
        s4.committed_ub,
    );
    assert(spec_open_newest_uberblock(s4.disk.dur_primary_ub, s4.disk.dur_mirror_ub, s4.layout)
        == Some(s4.committed_ub));
}

/// **Witness (b)**: Crash after Barrier #2 recovers exact committed TXG `2`.
pub proof fn lemma_witness_post_barrier2_crash_commits()
    ensures
        exists|s: State|
            #[trigger] reachable(s)
                && s.phase == Phase::Crashed
                && s.committed_txg == 2
                && spec_open_newest_uberblock(
                    s.disk.dur_primary_ub,
                    s.disk.dur_mirror_ub,
                    s.layout,
                ) == Some(s.committed_ub),
{
    let layout = tiny_layout();
    assert(layout.wf());
    let s0 = init(layout, 0xAA, Set::empty().insert(36u64));
    assert(reachable_in(s0, 0));

    let s1 = State {
        disk: DiskState {
            buf_data_blocks: s0.disk.buf_data_blocks.union(Set::empty().insert(37u64)),
            ..s0.disk
        },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 0, ckpt_head: 0, new_key: None },
        staged_data_blocks: Set::empty().insert(37u64),
        ..s0
    };
    let step1 = Step::BeginTxgWriteData {
        new_blocks: Set::empty().insert(37u64),
        ckpt_seq: 0,
        new_key: None,
    };
    assert(next_step(s0, s1, step1));
    lemma_step_reachable(s0, s1, step1, 0);

    let ub2 = UbEntry {
        txg: 2,
        log_replay_from: 0,
        log_head_block: 0,
        log_key: 0xAA,
        total_blocks: 132,
        log_blocks: 4,
        checksum_valid: true,
        bps_valid: true,
    };
    let s2 = State {
        disk: DiskState {
            dur_data_blocks: s1.disk.dur_data_blocks.union(s1.disk.buf_data_blocks),
            buf_data_blocks: Set::empty(),
            ..s1.disk
        },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s1.tree_blocks.insert(2, s1.staged_data_blocks),
        staged_data_blocks: Set::empty(),
        used_keys: s1.used_keys.insert(0xAA),
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushBarrier1));
    lemma_step_reachable(s1, s2, Step::FlushBarrier1, 1);

    let s3 = State {
        disk: DiskState {
            buf_primary_ub: s2.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)),
            ..s2.disk
        },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None },
        ..s2
    };
    assert(next_step(s2, s3, Step::WriteUbPrimary));
    lemma_step_reachable(s2, s3, Step::WriteUbPrimary, 2);

    let s4 = State {
        disk: DiskState {
            buf_mirror_ub: s3.disk.buf_mirror_ub.insert(2, RawUbSlot::Valid(ub2)),
            ..s3.disk
        },
        phase: Phase::WritingUbMirror { ub: ub2, new_key: None },
        ..s3
    };
    assert(next_step(s3, s4, Step::WriteUbMirror));
    lemma_step_reachable(s3, s4, Step::WriteUbMirror, 3);

    let s5 = State {
        disk: DiskState {
            dur_primary_ub: s4.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s4.disk.dur_mirror_ub.update(2, RawUbSlot::Valid(ub2)),
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            ..s4.disk
        },
        phase: Phase::Idle,
        committed_txg: 2,
        committed_ub: ub2,
        used_blocks: 0,
        ..s4
    };
    lemma_sum_len_blocks_empty(s4.acked_ops, 0, 0);
    assert(next_step(s4, s5, Step::FlushBarrier2));
    lemma_step_reachable(s4, s5, Step::FlushBarrier2, 4);

    let step_crash = Step::PowerLossCrash {
        flush_data: false,
        flush_ub_p: false,
        tear_ub_p: false,
        flush_ub_m: false,
        tear_ub_m: false,
        log_persist_prefix: 0,
        tear_log_at_prefix: false,
        flush_zero: false,
    };
    let s6 = State {
        disk: DiskState {
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            buf_data_blocks: Set::empty(),
            buf_log: Map::empty(),
            buf_zero_ring: false,
            ..s5.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        replay_applied: Seq::empty(),
        crashed_pending_op: None,
        pre_crash_acked: s5.acked_ops,
        ..s5
    };
    assert(next_step(s5, s6, step_crash));
    lemma_step_reachable(s5, s6, step_crash, 5);
    assert(reachable(s6));
    theorem_atomic_uberblock_recovery(s6);
    assert(s6.disk.dur_primary_ub[2].decode_valid_for(s6.layout, 2) == Some(ub2));
    lemma_open_newest_uberblock_eq(
        s6.disk.dur_primary_ub,
        s6.disk.dur_mirror_ub,
        s6.layout,
        ub2,
    );
    assert(spec_open_newest_uberblock(s6.disk.dur_primary_ub, s6.disk.dur_mirror_ub, s6.layout)
        == Some(ub2));
}

/// **Witness (c)**: Acknowledged `fsync` + hostile wrong-key tail record +
/// crash + mid-replay second crash -> idempotent exactly-once recovery.
#[verifier::spinoff_prover]
pub proof fn lemma_witness_fsync_replay_and_idempotent_recrash()
    ensures
        exists|s: State|
            #[trigger] reachable(s)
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
    let s0 = init(layout, 0xBB, Set::empty().insert(36u64));
    assert(reachable_in(s0, 0));

    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xBB, op_id: 100 };
    let s1 = State {
        disk: DiskState {
            buf_log: insert_op_buf_log(s0.disk.buf_log, 4, op0, 1),
            ..s0.disk
        },
        phase: Phase::AppendingLog { op: op0 },
        ring_zeroed: false,
        ..s0
    };
    let st1 = Step::BeginLogAppend { op_id: 100, len_blocks: 1 };
    assert(next_step(s0, s1, st1));
    lemma_step_reachable(s0, s1, st1, 0);

    let s2 = State {
        disk: DiskState {
            dur_log: write_op_dur_log(s1.disk.dur_log, 4, op0, 1),
            buf_log: Map::empty(),
            ..s1.disk
        },
        phase: Phase::Idle,
        acked_ops: s1.acked_ops.push(op0),
        next_seq: 1,
        write_head_block: 1,
        used_blocks: 1,
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushLogAppend));
    lemma_step_reachable(s1, s2, Step::FlushLogAppend, 1);

    let op1 = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 1, key: 0xBB, op_id: 200 };
    let s3 = State {
        disk: DiskState {
            buf_log: insert_op_buf_log(s2.disk.buf_log, 4, op1, 1),
            ..s2.disk
        },
        phase: Phase::AppendingLog { op: op1 },
        ring_zeroed: false,
        ..s2
    };
    let st3 = Step::BeginLogAppend { op_id: 200, len_blocks: 1 };
    assert(next_step(s2, s3, st3));
    lemma_step_reachable(s2, s3, st3, 2);

    let s4 = State {
        disk: DiskState {
            dur_log: write_op_dur_log(s3.disk.dur_log, 4, op1, 1),
            buf_log: Map::empty(),
            ..s3.disk
        },
        phase: Phase::Idle,
        acked_ops: s3.acked_ops.push(op1),
        next_seq: 2,
        write_head_block: 2,
        used_blocks: 2,
        ..s3
    };
    assert(next_step(s3, s4, Step::FlushLogAppend));
    lemma_step_reachable(s3, s4, Step::FlushLogAppend, 3);
    lemma_write_op_dur_log_spec(s1.disk.dur_log, 4, op0, 1, 0);
    lemma_write_op_dur_log_spec(s3.disk.dur_log, 4, op1, 1, 0);
    lemma_write_op_dur_log_spec(s3.disk.dur_log, 4, op1, 1, 1);
    assert(s4.disk.dur_log.len() == 4);
    assert(s4.disk.dur_log[0] == op0.block_at(0));
    assert(s4.disk.dur_log[1] == op1.block_at(0));

    // Plant hostile forged/wrong-key record at free slot 2 (carrying wrong key 0x99).
    let forged = RawLogBlock::Record {
        key: 0x99,
        seq: 2,
        txg: 2,
        start_block: 2,
        len_blocks: 1,
        part_idx: 0,
        op_id: 999,
    };
    let s4_forged = State {
        disk: DiskState {
            dur_log: s4.disk.dur_log.update(2, forged),
            ..s4.disk
        },
        used_keys: insert_block_key(s4.used_keys, forged),
        ring_zeroed: false,
        ..s4
    };
    assert(s4_forged.disk.dur_log[0] == op0.block_at(0));
    assert(s4_forged.disk.dur_log[1] == op1.block_at(0));
    assert(s4_forged.disk.dur_log[2] == forged);
    let st_hostile = Step::HostileFreeSlotWrite { slot: 2, bad_block: forged };
    assert(next_step(s4, s4_forged, st_hostile));
    lemma_step_reachable(s4, s4_forged, st_hostile, 4);

    let crash1 = Step::PowerLossCrash {
        flush_data: false,
        flush_ub_p: false,
        tear_ub_p: false,
        flush_ub_m: false,
        tear_ub_m: false,
        log_persist_prefix: 0,
        tear_log_at_prefix: false,
        flush_zero: false,
    };
    let s5 = State {
        disk: DiskState {
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            buf_data_blocks: Set::empty(),
            buf_log: Map::empty(),
            buf_zero_ring: false,
            ..s4_forged.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        replay_applied: Seq::empty(),
        crashed_pending_op: None,
        pre_crash_acked: s4_forged.acked_ops,
        ..s4_forged
    };
    assert(next_step(s4_forged, s5, crash1));
    lemma_step_reachable(s4_forged, s5, crash1, 5);

    let ub1 = s5.committed_ub;
    assert(s5.disk.dur_primary_ub[1].decode_valid_for(s5.layout, 1) == Some(ub1));
    lemma_open_newest_uberblock_eq(
        s5.disk.dur_primary_ub,
        s5.disk.dur_mirror_ub,
        s5.layout,
        ub1,
    );
    let s6 = State {
        phase: Phase::Replaying {
            ub: ub1,
            cursor_block: 0,
            expected_seq: 0,
            replayed_blocks: 0,
            effective_min_txg: 1,
        },
        replay_applied: Seq::empty(),
        last_stop_reason: None,
        ..s5
    };
    assert(next_step(s5, s6, Step::StartRecovery));
    lemma_step_reachable(s5, s6, Step::StartRecovery, 6);

    // Replay op0, then crash MID-REPLAY!
    let s7 = State {
        phase: Phase::Replaying {
            ub: ub1,
            cursor_block: 1,
            expected_seq: 1,
            replayed_blocks: 1,
            effective_min_txg: 2,
        },
        replay_applied: s6.replay_applied.push(op0),
        ..s6
    };
    assert(next_step(s6, s7, Step::ReplayStep));
    lemma_step_reachable(s6, s7, Step::ReplayStep, 7);

    let s8 = State {
        phase: Phase::Crashed,
        replay_applied: Seq::empty(),
        key_committed: false,
        ..s7
    };
    assert(next_step(s7, s8, crash1));
    lemma_step_reachable(s7, s8, crash1, 8);

    // Restart recovery from scratch and replay op0, op1, stop at forged slot 2!
    let s9 = State {
        phase: Phase::Replaying {
            ub: ub1,
            cursor_block: 0,
            expected_seq: 0,
            replayed_blocks: 0,
            effective_min_txg: 1,
        },
        replay_applied: Seq::empty(),
        last_stop_reason: None,
        ..s8
    };
    assert(s8.disk.dur_primary_ub == s5.disk.dur_primary_ub);
    assert(s8.disk.dur_mirror_ub == s5.disk.dur_mirror_ub);
    assert(next_step(s8, s9, Step::StartRecovery));
    lemma_step_reachable(s8, s9, Step::StartRecovery, 9);

    let s10 = State {
        phase: Phase::Replaying {
            ub: ub1,
            cursor_block: 1,
            expected_seq: 1,
            replayed_blocks: 1,
            effective_min_txg: 2,
        },
        replay_applied: s9.replay_applied.push(op0),
        ..s9
    };
    assert(next_step(s9, s10, Step::ReplayStep));
    lemma_step_reachable(s9, s10, Step::ReplayStep, 10);

    let s11 = State {
        phase: Phase::Replaying {
            ub: ub1,
            cursor_block: 2,
            expected_seq: 2,
            replayed_blocks: 2,
            effective_min_txg: 2,
        },
        replay_applied: s10.replay_applied.push(op1),
        ..s10
    };
    assert(next_step(s10, s11, Step::ReplayStep));
    lemma_step_reachable(s10, s11, Step::ReplayStep, 11);

    let stop = ReplayStopReason::MacMismatch { block: 2, seq: 2 };
    let full_ops = s11.pre_crash_acked.subrange(0, 0) + s11.replay_applied;
    let s12 = State {
        last_recovered_ub: Some(ub1),
        last_recovered_ops: Some(full_ops),
        last_stop_reason: Some(stop),
        ..s11
    };
    assert(next_step(s11, s12, Step::ReplayFinish));
    lemma_step_reachable(s11, s12, Step::ReplayFinish, 12);
    assert(reachable(s12));
    theorem_exactly_once_replay(s12);
}

/// **Witness (d)**: Tiny 4-block log-ring wraparound:
/// - `op0` (1 block at slot 0), `op1` (2 blocks at slots 1..3)
/// - Checkpoint TXG 2 advancing `log_replay_from = 2`, `log_head_block = 3`
///   (reclaiming slots 0..3!)
/// - `op2` (2 blocks starting at slot 3 -> **physically wraps across slot 3 -> slot 0**!)
/// - Power-loss crash -> recovery replays `[op2]` on top of checkpointed `[op0, op1]`,
///   recovering exact sequence `[op0, op1, op2]` once and only once!
#[verifier::rlimit(20)]
#[verifier::spinoff_prover]
pub proof fn lemma_witness_log_ring_wrap_checkpoint_crash()
    ensures
        exists|s: State|
            #[trigger] reachable(s)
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
    let s0 = init(layout, 0xCC, Set::empty().insert(36u64));
    assert(reachable_in(s0, 0));

    // Append op0 (1 block at slot 0)
    let op0 = LogicalOp { seq: 0, txg: 2, start_block: 0, len_blocks: 1, key: 0xCC, op_id: 10 };
    let s1 = State {
        disk: DiskState { buf_log: insert_op_buf_log(s0.disk.buf_log, 4, op0, 1), ..s0.disk },
        phase: Phase::AppendingLog { op: op0 },
        ring_zeroed: false,
        ..s0
    };
    assert(next_step(s0, s1, Step::BeginLogAppend { op_id: 10, len_blocks: 1 }));
    lemma_step_reachable(s0, s1, Step::BeginLogAppend { op_id: 10, len_blocks: 1 }, 0);

    let s2 = State {
        disk: DiskState {
            dur_log: write_op_dur_log(s1.disk.dur_log, 4, op0, 1),
            buf_log: Map::empty(),
            ..s1.disk
        },
        phase: Phase::Idle,
        acked_ops: s1.acked_ops.push(op0),
        next_seq: 1,
        write_head_block: 1,
        used_blocks: 1,
        ..s1
    };
    assert(next_step(s1, s2, Step::FlushLogAppend));
    lemma_step_reachable(s1, s2, Step::FlushLogAppend, 1);

    // Append op1 (2 blocks at slots 1, 2)
    let op1 = LogicalOp { seq: 1, txg: 2, start_block: 1, len_blocks: 2, key: 0xCC, op_id: 20 };
    let s3 = State {
        disk: DiskState { buf_log: insert_op_buf_log(s2.disk.buf_log, 4, op1, 2), ..s2.disk },
        phase: Phase::AppendingLog { op: op1 },
        ring_zeroed: false,
        ..s2
    };
    assert(next_step(s2, s3, Step::BeginLogAppend { op_id: 20, len_blocks: 2 }));
    lemma_step_reachable(s2, s3, Step::BeginLogAppend { op_id: 20, len_blocks: 2 }, 2);

    let s4 = State {
        disk: DiskState {
            dur_log: write_op_dur_log(s3.disk.dur_log, 4, op1, 2),
            buf_log: Map::empty(),
            ..s3.disk
        },
        phase: Phase::Idle,
        acked_ops: s3.acked_ops.push(op1),
        next_seq: 2,
        write_head_block: 3,
        used_blocks: 3,
        ..s3
    };
    assert(next_step(s3, s4, Step::FlushLogAppend));
    lemma_step_reachable(s3, s4, Step::FlushLogAppend, 3);

    // Checkpoint TXG 2: advance watermark to seq 2, head block 3 (reclaiming slots 0, 1, 2!).
    let ub2 = UbEntry {
        txg: 2,
        log_replay_from: 2,
        log_head_block: 3,
        log_key: 0xCC,
        total_blocks: 132,
        log_blocks: 4,
        checksum_valid: true,
        bps_valid: true,
    };
    let s5 = State {
        disk: DiskState {
            buf_data_blocks: s4.disk.buf_data_blocks.union(Set::empty().insert(37u64)),
            ..s4.disk
        },
        phase: Phase::WritingData { next_txg: 2, ckpt_seq: 2, ckpt_head: 3, new_key: None },
        staged_data_blocks: Set::empty().insert(37u64),
        ..s4
    };
    let st5 = Step::BeginTxgWriteData {
        new_blocks: Set::empty().insert(37u64),
        ckpt_seq: 2,
        new_key: None,
    };
    assert(next_step(s4, s5, st5));
    lemma_step_reachable(s4, s5, st5, 4);

    let s6 = State {
        disk: DiskState {
            dur_data_blocks: s5.disk.dur_data_blocks.union(s5.disk.buf_data_blocks),
            buf_data_blocks: Set::empty(),
            ..s5.disk
        },
        phase: Phase::Barrier1Done { ub: ub2, new_key: None },
        tree_blocks: s5.tree_blocks.insert(2, s5.staged_data_blocks),
        staged_data_blocks: Set::empty(),
        used_keys: s5.used_keys.insert(0xCC),
        ..s5
    };
    assert(next_step(s5, s6, Step::FlushBarrier1));
    lemma_step_reachable(s5, s6, Step::FlushBarrier1, 5);

    let s7 = State {
        disk: DiskState {
            buf_primary_ub: s6.disk.buf_primary_ub.insert(2, RawUbSlot::Valid(ub2)),
            ..s6.disk
        },
        phase: Phase::WritingUbPrimary { ub: ub2, new_key: None },
        ..s6
    };
    assert(next_step(s6, s7, Step::WriteUbPrimary));
    lemma_step_reachable(s6, s7, Step::WriteUbPrimary, 6);

    let s8 = State {
        disk: DiskState {
            buf_mirror_ub: s7.disk.buf_mirror_ub.insert(2, RawUbSlot::Valid(ub2)),
            ..s7.disk
        },
        phase: Phase::WritingUbMirror { ub: ub2, new_key: None },
        ..s7
    };
    assert(next_step(s7, s8, Step::WriteUbMirror));
    lemma_step_reachable(s7, s8, Step::WriteUbMirror, 7);

    let s9 = State {
        disk: DiskState {
            dur_primary_ub: s8.disk.dur_primary_ub.update(2, RawUbSlot::Valid(ub2)),
            dur_mirror_ub: s8.disk.dur_mirror_ub.update(2, RawUbSlot::Valid(ub2)),
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            ..s8.disk
        },
        phase: Phase::Idle,
        committed_txg: 2,
        committed_ub: ub2,
        used_blocks: 0,
        ..s8
    };
    lemma_sum_len_blocks_empty(s8.acked_ops, 2, 2);
    assert(next_step(s8, s9, Step::FlushBarrier2));
    lemma_step_reachable(s8, s9, Step::FlushBarrier2, 8);

    // Append op2 (2 blocks at start_block 3 -> wraps physically across slot 3 -> slot 0!)
    let op2 = LogicalOp { seq: 2, txg: 3, start_block: 3, len_blocks: 2, key: 0xCC, op_id: 30 };
    let s10 = State {
        disk: DiskState { buf_log: insert_op_buf_log(s9.disk.buf_log, 4, op2, 2), ..s9.disk },
        phase: Phase::AppendingLog { op: op2 },
        ring_zeroed: false,
        ..s9
    };
    assert(next_step(s9, s10, Step::BeginLogAppend { op_id: 30, len_blocks: 2 }));
    lemma_step_reachable(s9, s10, Step::BeginLogAppend { op_id: 30, len_blocks: 2 }, 9);

    let s11 = State {
        disk: DiskState {
            dur_log: write_op_dur_log(s10.disk.dur_log, 4, op2, 2),
            buf_log: Map::empty(),
            ..s10.disk
        },
        phase: Phase::Idle,
        acked_ops: s10.acked_ops.push(op2),
        next_seq: 3,
        write_head_block: 1,
        used_blocks: 2,
        ..s10
    };
    assert(next_step(s10, s11, Step::FlushLogAppend));
    lemma_step_reachable(s10, s11, Step::FlushLogAppend, 10);
    lemma_write_op_dur_log_spec(s1.disk.dur_log, 4, op0, 1, 0);
    lemma_write_op_dur_log_spec(s3.disk.dur_log, 4, op1, 2, 1);
    lemma_write_op_dur_log_spec(s10.disk.dur_log, 4, op2, 2, 3);
    lemma_write_op_dur_log_spec(s10.disk.dur_log, 4, op2, 2, 0);
    lemma_write_op_dur_log_spec(s10.disk.dur_log, 4, op2, 2, 1);
    assert(s11.disk.dur_log.len() == 4);
    assert(s11.disk.dur_log[3] == op2.block_at(0));
    assert(s11.disk.dur_log[0] == op2.block_at(1));
    assert(s11.disk.dur_log[1] == op1.block_at(0));

    // Power-loss crash and full recovery replay across physical wrap slot 3 -> 0!
    let crash = Step::PowerLossCrash {
        flush_data: false,
        flush_ub_p: false,
        tear_ub_p: false,
        flush_ub_m: false,
        tear_ub_m: false,
        log_persist_prefix: 0,
        tear_log_at_prefix: false,
        flush_zero: false,
    };
    let s12 = State {
        disk: DiskState {
            buf_primary_ub: Map::empty(),
            buf_mirror_ub: Map::empty(),
            buf_data_blocks: Set::empty(),
            buf_log: Map::empty(),
            buf_zero_ring: false,
            ..s11.disk
        },
        phase: Phase::Crashed,
        staged_data_blocks: Set::empty(),
        key_committed: false,
        replay_applied: Seq::empty(),
        crashed_pending_op: None,
        pre_crash_acked: s11.acked_ops,
        ..s11
    };
    assert(next_step(s11, s12, crash));
    lemma_step_reachable(s11, s12, crash, 11);

    assert(s12.disk.dur_primary_ub[2].decode_valid_for(s12.layout, 2) == Some(ub2));
    lemma_open_newest_uberblock_eq(
        s12.disk.dur_primary_ub,
        s12.disk.dur_mirror_ub,
        s12.layout,
        ub2,
    );
    let s13 = State {
        phase: Phase::Replaying {
            ub: ub2,
            cursor_block: 3,
            expected_seq: 2,
            replayed_blocks: 0,
            effective_min_txg: 1,
        },
        replay_applied: Seq::empty(),
        last_stop_reason: None,
        ..s12
    };
    assert(next_step(s12, s13, Step::StartRecovery));
    lemma_step_reachable(s12, s13, Step::StartRecovery, 12);

    lemma_ring_add_eval(3, 1, 4);
    assert(ring_add(3, 1, 4) == 0);
    assert(s13.disk.dur_log[0] == op2.block_at(1));
    lemma_record_tail_matches_iff(s13.disk.dur_log, 4, 3, op2, 1);
    assert(spec_record_tail_matches(s13.disk.dur_log, 4, 3, op2, 1));
    let s14 = State {
        phase: Phase::Replaying {
            ub: ub2,
            cursor_block: 1,
            expected_seq: 3,
            replayed_blocks: 2,
            effective_min_txg: 3,
        },
        replay_applied: s13.replay_applied.push(op2),
        ..s13
    };
    assert(next_step(s13, s14, Step::ReplayStep));
    lemma_step_reachable(s13, s14, Step::ReplayStep, 13);

    lemma_write_op_dur_log_spec(s3.disk.dur_log, 4, op1, 2, 2);
    lemma_write_op_dur_log_spec(s10.disk.dur_log, 4, op2, 2, 2);
    assert(s14.disk.dur_log[1] == op1.block_at(0));
    assert(s14.disk.dur_log[2] == op1.block_at(1));
    lemma_ring_add_eval(1, 1, 4);
    assert(ring_add(1, 1, 4) == 2);
    lemma_record_tail_matches_iff(s14.disk.dur_log, 4, 1, op1, 1);
    assert(spec_record_tail_matches(s14.disk.dur_log, 4, 1, op1, 1));
    let full_ops = s14.pre_crash_acked.subrange(0, 2) + s14.replay_applied;
    let s15 = State {
        last_recovered_ub: Some(ub2),
        last_recovered_ops: Some(full_ops),
        last_stop_reason: Some(ReplayStopReason::SeqGap { block: 1, expected: 3, found: 1 }),
        ..s14
    };
    assert(next_step(s14, s15, Step::ReplayFinish));
    lemma_step_reachable(s14, s15, Step::ReplayFinish, 14);
    assert(reachable(s15));
    theorem_exactly_once_replay(s15);
}

} // verus!

fn main() {}
