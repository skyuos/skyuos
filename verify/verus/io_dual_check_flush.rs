//! Verus state-machine proofs for Partition 0 dual-check zeroize-and-halt
//! (`IO08` `p0-vaes`) and flush group-commit durability (`IO06`
//! `DeviceFlushGroup`) (`IO42-verus-dfa-flush`).
//!
//! Model-level specification (correspondence to Rust source is by inspection,
//! matching the `HV40`/`FS40`/`VG41` convention) of:
//! - `crates/p0-vaes/src/{lib.rs,vaes.rs,aes.rs}` (`IO08-vaes-dual-check`,
//!   mirrored at commit `2ee2ce7`; base branch `e6121f3`)
//! - `crates/partition0-io/src/flush_group.rs` (`IO06-flush-group-commit`,
//!   mirrored at commit `b0ef45d`; base branch `e6121f3`)
//! - `docs/skyuos-design.md` §4.3 & §7.1 (pipeline 4 flush ordering: wait for
//!   covered writes, issue one upstream `FLUSH`, complete guests only after it
//!   succeeds, isolate late flushes into the next epoch)
//!
//! Mirrored constants & tables (drift check note: kept standalone outside
//! production crates to avoid touching `Cargo.toml`/`Cargo.lock` or conflicting
//! with concurrent PRs; a `#[cfg(test)]` differential harness in
//! `flush_group.rs` is a recommended follow-up):
//! - `INTERLEAVE_BLOCKS = 8`, `XTS_BLOCK_LEN = 16`, `XTS_DATA_UNIT_SIZE = 4096`
//! - `merge_upstream_result`: `IoError > Unsupported > Ok`
//! - `DeviceFlushGroup::new` initial epochs: `active = 1`, `next = 2`,
//!   `next_epoch_id = Some(3)`
//!
//! What is proved (zero `assume` / `admit` / `external_body` / `axiom`, zero
//! trigger warnings):
//! 1. **Multi-phase dual-check zeroize-and-halt model (`IO08` `p0-vaes::XtsDualCheck`)**:
//!    - Models `XtsDualCheck`'s `Ready` vs `Halted` lifecycle across an explicit
//!      multi-batch per-unit pipeline:
//!      `Idle` -> `ForwardDone` -> (`ComparePassed` -> `WriteBackBatch`)* ->
//!      `ReturnUnitOk`, or `ForwardDone` -> `WipeAndHalt` on any mismatch.
//!    - Explicitly separates `pending_ct` (in registers/scratch) from
//!      `caller_buf: Seq<Option<nat>>` (one abstract slot per 8-block batch).
//!      `ForwardBatch` never writes `caller_buf`; `WriteBackBatch` requires
//!      `ComparePassed`; a mismatch on *any* batch (even after earlier batches
//!      passed and wrote to `caller_buf`) wipes **every** slot of `caller_buf`
//!      to `None`, wipes scratch, volatile-zeroes all four round-key schedules,
//!      latches `Halted`, and sets `released == false`.
//!    - Proves across all reachable states (`reachable_dual_check_in`):
//!      - `caller_buf[k] is Some ==> batch_verified[k]` (even mid-unit!).
//!      - On `ReturnUnitOk`, every batch `0..total_batches` has
//!        `caller_buf[k] is Some && batch_verified[k]`.
//!      - Any lane mismatch (`!ct_eq[lane] || !tweak_eq[lane]`, including
//!        padding lanes `>= active`, which safely report `block_offset_idx * 16`)
//!        transitions strictly to `Halted`, wipes `caller_buf`, scratch, and
//!        all four round-key schedules, and never releases ciphertext.
//!      - `Halted` is absorbing/irreversible across every subsequent transition
//!        (single-step and inductive multi-step closure).
//!    - Includes non-vacuous witness traces: valid 2-batch unit encrypt, 2-batch
//!      later-batch ciphertext mismatch (verifying batch 0's already-written
//!      ciphertext is wiped back to `None` + post-halt encrypt/decrypt rejected),
//!      tweak mismatch, and padding-lane fault.
//! 2. **Flush group-commit state machine (`IO06` `DeviceFlushGroup`)**:
//!    - Algebraic laws for `merge_upstream_result` (`IoError > Unsupported > Ok`).
//!    - Models `active` and `next` epochs (matching `flush_group.rs`, where
//!      `self.next.phase` stays `Idle` until promoted to `active`), `in_flight_tok`
//!      with monotonic ghost write tokens (`next_write_tok`, immune to ABA /
//!      `UpstreamReqId` reuse), ghost `cleared_toks` (making `fail_all`/`reset`
//!      forgetting explicit in the state), ghost ordering step counter
//!      (`step_seq`, proving `waiter_arrival_step[w] < flush_issue_step[epoch]`),
//!      duplicate-free FIFO waiters, late-arriving flushes, upstream `FLUSH`
//!      issue/completion, write/flush failure fan-out, `fail_all`/`reset`, and
//!      monotonic non-wrapping `u64` epoch guards (including sentinel
//!      `next.epoch == 0` under `next_exhausted == true` at `flush_group.rs:676`).
//!    - Composed trace-level safety theorem (`lemma_flush_group_trace_safety`):
//!      for every reachable state (`reachable_flush_in`) and every action, the
//!      invariant holds and every emitted completion is **either**
//!      `ok_completion_justified` (all arrival-time writes completed `Ok`, an
//!      upstream `FLUSH` was issued strictly after all covered writes completed
//!      **and** strictly after the waiter arrived, that `FLUSH` completed `Ok`,
//!      and the epoch is not in `failed_epochs`) **or** non-`Ok` with its epoch
//!      in `failed_epochs`.
//!    - Plus standalone theorems for late-flush isolation, write-error fan-out
//!      without issuing a spurious upstream `FLUSH`, `fail_all`/`reset` draining
//!      both epochs as non-`Ok`, and `EpochExhausted` non-wrapping.
//!    - Includes non-vacuous witnesses: multi-write + late-flush trace,
//!      write-failure fan-out trace (`1 -> (3, 4)`), flush-failure fan-out
//!      trace, and an **inv-satisfying** `u64::MAX` exhaustion scenario (starts
//!      from a hand-constructed `s_max` satisfying `flush_group_inv`).
//!
//! Explicit scope limits & unmodelled assumptions:
//! - **Does NOT cover `IO07` (`crates/partition0-io/src/volume_crypto.rs`).**
//!   `IO07`'s `XtsAes256::encrypt_data_unit_inner` writes ciphertext block by
//!   block in place *before* comparing, accumulates a per-unit `diff`, wipes only
//!   at the end of the unit, sits behind off-by-default
//!   `#[cfg(feature = "dual-check-crypto")]` (no compare, halt, or wipe when
//!   disabled), has no 8-lane batch / `first_bad_lane` / `block_offset`, and
//!   propagates halts through `VolumeKeyTable::halt_and_zeroize` and
//!   `schedule == None -> CryptoHalted`. `partition0-io` does not depend on
//!   `p0-vaes`. Part 1 models **only** `IO08` (`p0-vaes::XtsDualCheck`).
//! - **Unmodelled `IO08` cryptographic & hardware boundaries (prose only):**
//!   - `XtsDualCheck::build` derives both forward and verification round-key
//!     schedules from the same `k1`/`k2` stack copies via the same
//!     `expand_*_keys` routine, so a key-copy fault or systematic bug in key
//!     expansion is duplicated rather than detected.
//!   - `expand_*_keys` and `build` return schedules by value (possible
//!     transient stack copies).
//!   - ZMM register zero-assignment + `core::hint::black_box` is best-effort,
//!     not an ISA-level scrub.
//!   - On the tail/hook path (`encrypt_8_checked`), copying verified `ct_batch`
//!     into caller `data` occurs after the batch compare and is unchecked.
//!   - `ct_eq` and `tweak_eq` are abstract oracle inputs; algebraic correctness
//!     of AES-256 and `GF(2^128)` arithmetic is tested differentially against
//!     IEEE P1619 vectors in `p0-vaes` rather than proved in Verus.
//!   - Input length validation (`EmptyBuffer`, `UnalignedLength`, `LbaOverflow`)
//!     is assumed checked before entering the per-batch loop.
//! - **Unmodelled `IO06` environment assumptions:**
//!   - Durability is relative to the tracker, assuming: (a) every upstream
//!     write is registered via `track_write` before submission, and (b) after
//!     `fail_all`/`reset` (which moves `in_flight_tok` into ghost
//!     `cleared_toks`; in production only called on `DeviceState::Failed`), no
//!     un-revoked upstream write completes later on a live device.
//!   - Models one backing device's pure state transitions; omits
//!     `UpstreamBlkDriver`/`P0Frame` ring mechanics. Safety only, not liveness
//!     of underlying L0 storage hardware.
//! - **Model-level correspondence:** Correspondence to Rust source files is by
//!   inspection, not mechanized extraction/refinement against compiled MIR/ASM.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

// ============================================================================
// Part 1: Dual-Check Zeroize-and-Halt Model (`IO08` `p0-vaes::XtsDualCheck`)
// ============================================================================

pub spec const INTERLEAVE_BLOCKS: nat = 8;
pub spec const XTS_BLOCK_LEN: nat = 16;
pub spec const XTS_DATA_UNIT_SIZE: nat = 4096;
pub spec const MAX_UNIT_BATCHES: nat = 32;

pub proof fn lemma_max_unit_batches_matches_data_unit()
    ensures
        MAX_UNIT_BATCHES * INTERLEAVE_BLOCKS * XTS_BLOCK_LEN == XTS_DATA_UNIT_SIZE,
{
}

/// One 8-lane interleaved batch checked by `encrypt_8_checked` /
/// `encrypt_8_checked_in_place` in `crates/p0-vaes`.
pub ghost struct BatchCheckInput {
    /// Per-lane result of `ct_diff_block(pt[lane], rec[lane]) == 0`
    /// (or `vpxorq` + `vptestmq` over `diff0`/`diff1`).
    pub ct_eq: Seq<bool>,
    /// Per-lane result of `ct_diff_block(fwd_tw[lane], ver_tw[lane]) == 0`
    /// (or `vpxorq` + `vptestmq` over `tw_diff0`/`tw_diff1`).
    pub tweak_eq: Seq<bool>,
    /// Number of real data blocks in this batch (`1..=8`). Remaining lanes
    /// `active..8` are padding lanes that still participate in dual-check.
    pub active: nat,
    /// Block index of lane 0 relative to the start of the data unit.
    pub block_offset_idx: nat,
    /// Abstract ciphertext digest representing the forward-pass 8-block batch.
    pub ct_digest: nat,
}

pub open spec fn valid_batch(b: BatchCheckInput) -> bool {
    &&& b.ct_eq.len() == INTERLEAVE_BLOCKS
    &&& b.tweak_eq.len() == INTERLEAVE_BLOCKS
    &&& 1 <= b.active <= INTERLEAVE_BLOCKS
}

/// True iff every lane (including padding lanes) passed both ciphertext
/// round-trip comparison AND independent tweak comparison.
pub open spec fn all_lanes_ok(b: BatchCheckInput) -> bool {
    forall|i: int| #![trigger b.ct_eq[i]] #![trigger b.tweak_eq[i]]
        0 <= i < INTERLEAVE_BLOCKS as int ==> b.ct_eq[i] && b.tweak_eq[i]
}

/// Returns `true` iff lane `i` failed either ciphertext or tweak comparison.
pub open spec fn lane_failed(b: BatchCheckInput, i: int) -> bool {
    !b.ct_eq[i] || !b.tweak_eq[i]
}

/// Deterministic index of the first failing lane (`0..8`), mirroring both
/// `vaes::encrypt_8_checked_raw` and `scalar_encrypt_8_checked`.
pub open spec fn first_bad_lane_from(b: BatchCheckInput, i: nat) -> nat
    decreases INTERLEAVE_BLOCKS - i,
{
    if i >= INTERLEAVE_BLOCKS {
        0
    } else if lane_failed(b, i as int) {
        i
    } else {
        first_bad_lane_from(b, i + 1)
    }
}

pub open spec fn first_bad_lane(b: BatchCheckInput) -> nat {
    first_bad_lane_from(b, 0)
}

/// Matches `crates/p0-vaes/src/lib.rs:438-443`: a fault in a padding lane
/// (`bad_lane >= active`) still fails closed and reports `block_offset_idx * 16`
/// rather than misattributing the fault to the last real block.
pub open spec fn err_block_offset(b: BatchCheckInput) -> nat {
    let bad = first_bad_lane(b);
    let err_block = if bad < b.active {
        b.block_offset_idx + bad
    } else {
        b.block_offset_idx
    };
    err_block * XTS_BLOCK_LEN
}

/// Multi-phase progress of an in-flight `encrypt_data_unit` call inside `Ready`.
///
/// Crucially separates register/scratch forward encryption (`ForwardDone`),
/// dual-check compare (`ComparePassed`), and write-back to `caller_buf`
/// (`WriteBackBatch`) so that releasing ciphertext before compare is impossible
/// to express without violating `dual_check_inv`.
pub enum UnitPhase {
    Idle,
    BetweenBatches {
        total_batches: nat,
        next_batch: nat,
    },
    ForwardDone {
        total_batches: nat,
        batch_idx: nat,
        pending: BatchCheckInput,
    },
    ComparePassed {
        total_batches: nat,
        batch_idx: nat,
        pending: BatchCheckInput,
    },
}

/// Lifecycle phase of `p0_vaes::XtsDualCheck` (`IO08`).
#[derive(PartialEq, Eq)]
pub enum DualCheckMode {
    Ready {
        key_loaded: bool,
        schedules_loaded: bool,
        enc_tweak_ok: bool,
        dec_tweak_ok: bool,
    },
    Halted {
        keys_zeroed: bool,
        schedules_zeroed: bool,
        output_released: bool,
    },
}

/// Mirrors the batch/halt variants of `p0_vaes::DualCheckError`.
/// (`EmptyBuffer`, `UnalignedLength`, and `LbaOverflow` are pre-loop input
/// checks outside this batch model.)
#[derive(PartialEq, Eq)]
pub enum DualCheckError {
    Mismatch { block_offset: nat },
    Halted,
}

/// Observable outcome of the most recent API/step transition on `DualCheckState`.
pub enum DualCheckOutcome {
    None,
    InProgress,
    Emitted {
        batches_verified: nat,
    },
    Decrypted,
    Rejected {
        error: DualCheckError,
    },
    Zeroized,
}

/// Full abstract state of `p0_vaes::XtsDualCheck` (`IO08`) with explicit
/// per-batch caller buffer tracking.
pub ghost struct DualCheckState {
    pub mode: DualCheckMode,
    pub unit_phase: UnitPhase,
    /// Individual round-key schedule liveness bits (`true` = live, `false` = volatile-zeroed).
    pub enc_data_rk_live: bool,
    pub dec_data_rk_live: bool,
    pub enc_tweak_rk_live: bool,
    pub ver_tweak_rk_live: bool,
    /// `true` iff `pt_batch`, `ct_batch`, `fwd_tw_batch`, `ver_tw_batch`,
    /// `fwd_tweak`, and `ver_tweak` are all volatile-zeroized.
    pub scratch_zeroed: bool,
    /// Abstract caller buffer contents, one slot per 8-block batch (`None` = wiped/unwritten).
    pub caller_buf: Seq<Option<nat>>,
    /// Ghost record of which batches passed both ciphertext and tweak compare.
    pub batch_verified: Seq<bool>,
    /// `true` iff the completed unit was released to the caller.
    pub released: bool,
    pub last_outcome: DualCheckOutcome,
}

pub open spec fn buf_all_none(buf: Seq<Option<nat>>) -> bool {
    forall|k: int| 0 <= k < buf.len() ==> (#[trigger] buf[k]) is None
}

pub open spec fn buf_only_verified(buf: Seq<Option<nat>>, verified: Seq<bool>) -> bool {
    &&& buf.len() == verified.len()
    &&& (forall|k: int| 0 <= k < buf.len() && (#[trigger] buf[k]) is Some ==> verified[k])
}

pub open spec fn all_batches_written_and_verified(
    buf: Seq<Option<nat>>,
    verified: Seq<bool>,
) -> bool {
    &&& buf.len() == verified.len()
    &&& (forall|k: int| 0 <= k < buf.len() ==> (#[trigger] buf[k]) is Some && verified[k])
}

pub open spec fn unit_prefix_written_and_verified(
    buf: Seq<Option<nat>>,
    verified: Seq<bool>,
    written_count: nat,
) -> bool {
    &&& buf.len() == verified.len()
    &&& written_count <= buf.len()
    &&& (forall|k: int| 0 <= k < written_count as int ==> (#[trigger] buf[k]) is Some && verified[k])
    &&& (forall|k: int| written_count as int <= k < buf.len() ==> (#[trigger] buf[k]) is None && !verified[k])
}

/// Phase predicate for `UnitPhase::ComparePassed`: batch `batch_idx` has already
/// been marked verified by `spec_compare_batch`, while `caller_buf[batch_idx]`
/// remains `None` until `spec_write_back_batch` commits it.
pub open spec fn unit_prefix_compare_passed(
    buf: Seq<Option<nat>>,
    verified: Seq<bool>,
    batch_idx: nat,
) -> bool {
    &&& buf.len() == verified.len()
    &&& batch_idx < buf.len()
    &&& (forall|k: int| 0 <= k < batch_idx as int ==> (#[trigger] buf[k]) is Some && verified[k])
    &&& buf[batch_idx as int] is None
    &&& verified[batch_idx as int]
    &&& (forall|k: int| (batch_idx + 1) as int <= k < buf.len() ==> (#[trigger] buf[k]) is None && !verified[k])
}

pub open spec fn is_halted(s: DualCheckState) -> bool {
    s.mode is Halted
}

pub open spec fn is_ready(s: DualCheckState) -> bool {
    s.mode is Ready
}

/// Core state invariant for `p0_vaes::XtsDualCheck`.
pub open spec fn dual_check_inv(s: DualCheckState) -> bool {
    &&& buf_only_verified(s.caller_buf, s.batch_verified)
    &&& match s.mode {
        DualCheckMode::Ready {
            key_loaded,
            schedules_loaded,
            enc_tweak_ok,
            dec_tweak_ok,
        } => {
            &&& key_loaded
            &&& schedules_loaded
            &&& s.enc_data_rk_live
            &&& s.dec_data_rk_live
            &&& s.enc_tweak_rk_live
            &&& s.ver_tweak_rk_live
            &&& enc_tweak_ok == s.enc_tweak_rk_live
            &&& dec_tweak_ok == s.ver_tweak_rk_live
            &&& match s.unit_phase {
                UnitPhase::Idle => {
                    &&& s.scratch_zeroed
                    &&& match s.last_outcome {
                        DualCheckOutcome::Emitted { batches_verified } => {
                            &&& s.released
                            &&& batches_verified == s.caller_buf.len()
                            &&& 0 < batches_verified <= MAX_UNIT_BATCHES
                            &&& all_batches_written_and_verified(s.caller_buf, s.batch_verified)
                        }
                        DualCheckOutcome::Rejected { error } => {
                            !s.released && error != DualCheckError::Halted
                                && !(error is Mismatch)
                        }
                        _ => !s.released,
                    }
                }
                UnitPhase::BetweenBatches { total_batches, next_batch } => {
                    &&& !s.released
                    &&& 0 < total_batches <= MAX_UNIT_BATCHES
                    &&& next_batch <= total_batches
                    &&& s.caller_buf.len() == total_batches
                    &&& unit_prefix_written_and_verified(s.caller_buf, s.batch_verified, next_batch)
                }
                UnitPhase::ForwardDone { total_batches, batch_idx, pending } => {
                    &&& !s.released
                    &&& !s.scratch_zeroed
                    &&& 0 < total_batches <= MAX_UNIT_BATCHES
                    &&& batch_idx < total_batches
                    &&& valid_batch(pending)
                    &&& s.caller_buf.len() == total_batches
                    &&& unit_prefix_written_and_verified(s.caller_buf, s.batch_verified, batch_idx)
                }
                UnitPhase::ComparePassed { total_batches, batch_idx, pending } => {
                    &&& !s.released
                    &&& !s.scratch_zeroed
                    &&& 0 < total_batches <= MAX_UNIT_BATCHES
                    &&& batch_idx < total_batches
                    &&& valid_batch(pending)
                    &&& all_lanes_ok(pending)
                    &&& s.caller_buf.len() == total_batches
                    &&& unit_prefix_compare_passed(s.caller_buf, s.batch_verified, batch_idx)
                }
            }
        }
        DualCheckMode::Halted {
            keys_zeroed,
            schedules_zeroed,
            output_released,
        } => {
            &&& keys_zeroed
            &&& schedules_zeroed
            &&& !output_released
            &&& !s.released
            &&& s.unit_phase == UnitPhase::Idle
            &&& !s.enc_data_rk_live
            &&& !s.dec_data_rk_live
            &&& !s.enc_tweak_rk_live
            &&& !s.ver_tweak_rk_live
            &&& s.scratch_zeroed
            &&& match s.last_outcome {
                DualCheckOutcome::Emitted { .. } => false,
                DualCheckOutcome::Decrypted => false,
                DualCheckOutcome::InProgress => false,
                DualCheckOutcome::Rejected { error } => {
                    match error {
                        DualCheckError::Mismatch { .. } => buf_all_none(s.caller_buf),
                        DualCheckError::Halted => true,
                    }
                }
                DualCheckOutcome::Zeroized => true,
                DualCheckOutcome::None => false,
            }
        }
    }
}

/// Models `XtsDualCheck::new` / `XtsDualCheck::new_scalar`.
pub open spec fn spec_new() -> DualCheckState {
    DualCheckState {
        mode: DualCheckMode::Ready {
            key_loaded: true,
            schedules_loaded: true,
            enc_tweak_ok: true,
            dec_tweak_ok: true,
        },
        unit_phase: UnitPhase::Idle,
        enc_data_rk_live: true,
        dec_data_rk_live: true,
        enc_tweak_rk_live: true,
        ver_tweak_rk_live: true,
        scratch_zeroed: true,
        caller_buf: Seq::empty(),
        batch_verified: Seq::empty(),
        released: false,
        last_outcome: DualCheckOutcome::None,
    }
}

/// Volatile-wipes `caller_buf`, scratch, and all four round-key schedules and
/// latches `Halted` with `Mismatch { block_offset }`.
pub open spec fn halt_on_mismatch(s: DualCheckState, block_offset: nat) -> DualCheckState {
    DualCheckState {
        mode: DualCheckMode::Halted {
            keys_zeroed: true,
            schedules_zeroed: true,
            output_released: false,
        },
        unit_phase: UnitPhase::Idle,
        enc_data_rk_live: false,
        dec_data_rk_live: false,
        enc_tweak_rk_live: false,
        ver_tweak_rk_live: false,
        scratch_zeroed: true,
        caller_buf: Seq::new(s.caller_buf.len(), |_k: int| None),
        batch_verified: Seq::new(s.batch_verified.len(), |_k: int| false),
        released: false,
        last_outcome: DualCheckOutcome::Rejected {
            error: DualCheckError::Mismatch { block_offset },
        },
    }
}

/// Models `XtsDualCheck::halt_and_zeroize` and `Drop`.
/// Restricted to `UnitPhase::Idle`, matching Rust's `&mut self` exclusivity
/// (cannot interleave mid-unit between `ForwardBatch` and `WriteBackBatch`).
pub open spec fn spec_halt_and_zeroize(s: DualCheckState) -> DualCheckState {
    if s.unit_phase != UnitPhase::Idle {
        s
    } else {
        DualCheckState {
            mode: DualCheckMode::Halted {
                keys_zeroed: true,
                schedules_zeroed: true,
                output_released: false,
            },
            unit_phase: UnitPhase::Idle,
            enc_data_rk_live: false,
            dec_data_rk_live: false,
            enc_tweak_rk_live: false,
            ver_tweak_rk_live: false,
            scratch_zeroed: true,
            caller_buf: s.caller_buf,
            batch_verified: s.batch_verified,
            released: false,
            last_outcome: DualCheckOutcome::Zeroized,
        }
    }
}

/// Models rejection of any crypto call when already `Halted`.
pub open spec fn reject_halted(s: DualCheckState) -> DualCheckState {
    DualCheckState {
        unit_phase: UnitPhase::Idle,
        scratch_zeroed: true,
        released: false,
        last_outcome: DualCheckOutcome::Rejected { error: DualCheckError::Halted },
        ..s
    }
}

/// Begins a new `encrypt_data_unit` call over `1..=MAX_UNIT_BATCHES` 8-block batches.
pub open spec fn spec_start_unit(s: DualCheckState, total_batches: nat) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else if s.unit_phase != UnitPhase::Idle || total_batches == 0 || total_batches > MAX_UNIT_BATCHES {
        s
    } else {
        DualCheckState {
            unit_phase: UnitPhase::BetweenBatches { total_batches, next_batch: 0 },
            caller_buf: Seq::new(total_batches, |_k: int| None),
            batch_verified: Seq::new(total_batches, |_k: int| false),
            released: false,
            last_outcome: DualCheckOutcome::InProgress,
            ..s
        }
    }
}

/// Forward 8-block XTS-AES-256 pass into registers/scratch (`caller_buf` untouched).
pub open spec fn spec_forward_batch(s: DualCheckState, batch: BatchCheckInput) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else {
        match s.unit_phase {
            UnitPhase::BetweenBatches { total_batches, next_batch } => {
                if next_batch < total_batches && valid_batch(batch) {
                    DualCheckState {
                        unit_phase: UnitPhase::ForwardDone {
                            total_batches,
                            batch_idx: next_batch,
                            pending: batch,
                        },
                        scratch_zeroed: false,
                        released: false,
                        last_outcome: DualCheckOutcome::InProgress,
                        ..s
                    }
                } else {
                    s
                }
            }
            _ => s,
        }
    }
}

/// Inverse-decrypt + independent tweak comparison across all 8 lanes.
/// Records `batch_verified[batch_idx] = true` strictly when `all_lanes_ok(pending)`
/// holds (never in `spec_write_back_batch`). On any mismatch, immediately wipes
/// the ENTIRE `caller_buf`, scratch, and all four round-key schedules.
pub open spec fn spec_compare_batch(s: DualCheckState) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else {
        match s.unit_phase {
            UnitPhase::ForwardDone { total_batches, batch_idx, pending } => {
                if all_lanes_ok(pending) {
                    DualCheckState {
                        unit_phase: UnitPhase::ComparePassed {
                            total_batches,
                            batch_idx,
                            pending,
                        },
                        batch_verified: s.batch_verified.update(batch_idx as int, true),
                        released: false,
                        last_outcome: DualCheckOutcome::InProgress,
                        ..s
                    }
                } else {
                    halt_on_mismatch(s, err_block_offset(pending))
                }
            }
            _ => s,
        }
    }
}

/// Writes the verified batch ciphertext into `caller_buf[batch_idx]`.
/// Only enabled in `ComparePassed`; does NOT touch `batch_verified` (already
/// set by `spec_compare_batch`).
pub open spec fn spec_write_back_batch(s: DualCheckState) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else {
        match s.unit_phase {
            UnitPhase::ComparePassed { total_batches, batch_idx, pending } => {
                DualCheckState {
                    unit_phase: UnitPhase::BetweenBatches {
                        total_batches,
                        next_batch: batch_idx + 1,
                    },
                    caller_buf: s.caller_buf.update(batch_idx as int, Some(pending.ct_digest)),
                    released: false,
                    last_outcome: DualCheckOutcome::InProgress,
                    ..s
                }
            }
            _ => s,
        }
    }
}

/// Scrubs scratch and returns `Ok` with `released == true` once all batches
/// in the data unit have been compared equal and written back.
pub open spec fn spec_return_unit_ok(s: DualCheckState) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else {
        match s.unit_phase {
            UnitPhase::BetweenBatches { total_batches, next_batch } => {
                if next_batch == total_batches {
                    DualCheckState {
                        unit_phase: UnitPhase::Idle,
                        scratch_zeroed: true,
                        released: true,
                        last_outcome: DualCheckOutcome::Emitted {
                            batches_verified: total_batches,
                        },
                        ..s
                    }
                } else {
                    s
                }
            }
            _ => s,
        }
    }
}

/// Models `XtsDualCheck::decrypt_data_unit` / `decrypt_blocks` (valid aligned input).
pub open spec fn spec_decrypt_data_unit(s: DualCheckState) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else if s.unit_phase != UnitPhase::Idle {
        s
    } else {
        DualCheckState {
            scratch_zeroed: true,
            released: false,
            last_outcome: DualCheckOutcome::Decrypted,
            ..s
        }
    }
}

pub enum DualCheckAction {
    StartUnit { total_batches: nat },
    ForwardBatch { batch: BatchCheckInput },
    CompareBatch,
    WriteBackBatch,
    ReturnUnitOk,
    DecryptDataUnit,
    HaltAndZeroize,
    DropEngine,
}

pub open spec fn dual_check_step(s: DualCheckState, act: DualCheckAction) -> DualCheckState {
    match act {
        DualCheckAction::StartUnit { total_batches } => spec_start_unit(s, total_batches),
        DualCheckAction::ForwardBatch { batch } => spec_forward_batch(s, batch),
        DualCheckAction::CompareBatch => spec_compare_batch(s),
        DualCheckAction::WriteBackBatch => spec_write_back_batch(s),
        DualCheckAction::ReturnUnitOk => spec_return_unit_ok(s),
        DualCheckAction::DecryptDataUnit => spec_decrypt_data_unit(s),
        DualCheckAction::HaltAndZeroize => spec_halt_and_zeroize(s),
        DualCheckAction::DropEngine => spec_halt_and_zeroize(s),
    }
}

pub open spec fn reachable_dual_check_in(s: DualCheckState, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        s == spec_new()
    } else {
        exists|prev: DualCheckState, act: DualCheckAction| #![auto]
            reachable_dual_check_in(prev, (steps - 1) as nat)
                && s == dual_check_step(prev, act)
    }
}

pub open spec fn dual_check_run_trace(
    s: DualCheckState,
    acts: Seq<DualCheckAction>,
) -> DualCheckState
    decreases acts.len(),
{
    if acts.len() == 0 {
        s
    } else {
        dual_check_run_trace(dual_check_step(s, acts[0]), acts.subrange(1, acts.len() as int))
    }
}

// --- Dual-check proofs ---

proof fn lemma_first_bad_lane_from_spec(b: BatchCheckInput, start: nat)
    requires
        valid_batch(b),
        start <= INTERLEAVE_BLOCKS,
        exists|i: int| #![auto] start as int <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i),
    ensures
        start <= first_bad_lane_from(b, start) < INTERLEAVE_BLOCKS,
        lane_failed(b, first_bad_lane_from(b, start) as int),
        forall|j: int| #![auto] start as int <= j < first_bad_lane_from(b, start) as int
            ==> !lane_failed(b, j),
    decreases INTERLEAVE_BLOCKS - start,
{
    if start < INTERLEAVE_BLOCKS {
        if lane_failed(b, start as int) {
        } else {
            assert(exists|i: int| #![auto]
                (start + 1) as int <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i)) by {
                let i = choose|i: int| #![auto]
                    start as int <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i);
                assert(i != start as int);
            }
            lemma_first_bad_lane_from_spec(b, start + 1);
        }
    }
}

pub proof fn lemma_first_bad_lane_in_range(b: BatchCheckInput)
    requires
        valid_batch(b),
        !all_lanes_ok(b),
    ensures
        first_bad_lane(b) < INTERLEAVE_BLOCKS,
        lane_failed(b, first_bad_lane(b) as int),
        forall|j: int| #![auto] 0 <= j < first_bad_lane(b) as int
            ==> b.ct_eq[j] && b.tweak_eq[j],
{
    assert(exists|i: int| #![auto] 0 <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i)) by {
        let i = choose|i: int| #![auto]
            0 <= i < INTERLEAVE_BLOCKS as int && !(b.ct_eq[i] && b.tweak_eq[i]);
        assert(lane_failed(b, i));
    }
    lemma_first_bad_lane_from_spec(b, 0);
    assert forall|j: int| #![auto] 0 <= j < first_bad_lane(b) as int
        implies b.ct_eq[j] && b.tweak_eq[j] by {
        assert(!lane_failed(b, j));
    }
}

/// Padding-lane faults (`bad_lane >= active`) fail closed and report
/// `block_offset_idx * 16` instead of misattributing to a real data block.
pub proof fn lemma_err_block_offset_safe_padding(b: BatchCheckInput)
    requires
        valid_batch(b),
        !all_lanes_ok(b),
        first_bad_lane(b) >= b.active,
    ensures
        err_block_offset(b) == b.block_offset_idx * XTS_BLOCK_LEN,
{
}

pub proof fn lemma_new_satisfies_inv()
    ensures
        dual_check_inv(spec_new()),
        is_ready(spec_new()),
        !spec_new().released,
{
}

/// Any single-lane ciphertext OR tweak mismatch in `ForwardDone` transitions
/// strictly to `Halted`, wipes EVERY slot of `caller_buf` (including earlier
/// verified batches), wipes scratch and all four round-key schedules, and never
/// releases ciphertext.
pub proof fn lemma_lane_mismatch_halts_wipes_caller_buf(
    s: DualCheckState,
    total_batches: nat,
    batch_idx: nat,
    b: BatchCheckInput,
    lane: int,
)
    requires
        dual_check_inv(s),
        is_ready(s),
        s.unit_phase == (UnitPhase::ForwardDone { total_batches, batch_idx, pending: b }),
        0 <= lane < INTERLEAVE_BLOCKS as int,
        lane_failed(b, lane),
    ensures
        ({
            let s2 = spec_compare_batch(s);
            &&& dual_check_inv(s2)
            &&& is_halted(s2)
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.scratch_zeroed
            &&& buf_all_none(s2.caller_buf)
            &&& !s2.released
            &&& s2.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: err_block_offset(b) },
            })
        }),
{
    assert(!all_lanes_ok(b)) by {
        assert(!(b.ct_eq[lane] && b.tweak_eq[lane]));
    }
}

/// `Halted` is absorbing and irreversible across every transition.
pub proof fn lemma_halted_is_absorbing(s: DualCheckState, act: DualCheckAction)
    requires
        dual_check_inv(s),
        is_halted(s),
    ensures
        ({
            let s2 = dual_check_step(s, act);
            &&& dual_check_inv(s2)
            &&& is_halted(s2)
            &&& s2.mode == s.mode
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.scratch_zeroed
            &&& !s2.released
            &&& !(s2.last_outcome is Emitted)
            &&& !(s2.last_outcome is Decrypted)
        }),
{
}

pub proof fn lemma_halted_multi_step_absorbing(s: DualCheckState, acts: Seq<DualCheckAction>)
    requires
        dual_check_inv(s),
        is_halted(s),
    ensures
        ({
            let sf = dual_check_run_trace(s, acts);
            &&& dual_check_inv(sf)
            &&& is_halted(sf)
            &&& !sf.released
            &&& !sf.enc_data_rk_live
            &&& !sf.dec_data_rk_live
            &&& !sf.enc_tweak_rk_live
            &&& !sf.ver_tweak_rk_live
        }),
    decreases acts.len(),
{
    if acts.len() > 0 {
        let s1 = dual_check_step(s, acts[0]);
        lemma_halted_is_absorbing(s, acts[0]);
        lemma_halted_multi_step_absorbing(s1, acts.subrange(1, acts.len() as int));
    }
}

pub proof fn lemma_dual_check_step_preserves_inv(s: DualCheckState, act: DualCheckAction)
    requires
        dual_check_inv(s),
    ensures
        dual_check_inv(dual_check_step(s, act)),
{
    match act {
        DualCheckAction::StartUnit { total_batches } => {
            if is_ready(s) && s.unit_phase == UnitPhase::Idle
                && 0 < total_batches && total_batches <= MAX_UNIT_BATCHES
            {
                let s2 = spec_start_unit(s, total_batches);
                assert(buf_only_verified(s2.caller_buf, s2.batch_verified));
                assert(unit_prefix_written_and_verified(s2.caller_buf, s2.batch_verified, 0));
            }
        }
        DualCheckAction::CompareBatch => {
            if is_ready(s) {
                match s.unit_phase {
                    UnitPhase::ForwardDone { total_batches, batch_idx, pending } => {
                        let s2 = spec_compare_batch(s);
                        if all_lanes_ok(pending) {
                            assert(unit_prefix_compare_passed(s2.caller_buf, s2.batch_verified, batch_idx)) by {
                                assert forall|k: int| 0 <= k < batch_idx as int
                                    implies (#[trigger] s2.caller_buf[k]) is Some && s2.batch_verified[k] by {
                                    assert(s2.caller_buf[k] == s.caller_buf[k]);
                                    assert(s2.batch_verified[k] == s.batch_verified[k]);
                                }
                                assert forall|k: int| (batch_idx + 1) as int <= k < total_batches as int
                                    implies (#[trigger] s2.caller_buf[k]) is None && !s2.batch_verified[k] by {
                                    assert(s2.caller_buf[k] == s.caller_buf[k]);
                                    assert(s2.batch_verified[k] == s.batch_verified[k]);
                                }
                            }
                            assert(buf_only_verified(s2.caller_buf, s2.batch_verified)) by {
                                assert forall|k: int| 0 <= k < s2.caller_buf.len()
                                    && (#[trigger] s2.caller_buf[k]) is Some
                                    implies s2.batch_verified[k] by {
                                    assert(s2.caller_buf[k] == s.caller_buf[k]);
                                    assert(k != batch_idx as int);
                                }
                            }
                        } else {
                            assert(buf_only_verified(s2.caller_buf, s2.batch_verified));
                            assert(buf_all_none(s2.caller_buf));
                        }
                    }
                    _ => {}
                }
            }
        }
        DualCheckAction::WriteBackBatch => {
            if is_ready(s) {
                match s.unit_phase {
                    UnitPhase::ComparePassed { total_batches, batch_idx, pending } => {
                        let s2 = spec_write_back_batch(s);
                        assert(unit_prefix_compare_passed(s.caller_buf, s.batch_verified, batch_idx));
                        assert forall|k: int| #![auto] 0 <= k < (batch_idx + 1) as int
                            implies s2.caller_buf[k] is Some && s2.batch_verified[k] by {
                            if k < batch_idx as int {
                                assert(s2.caller_buf[k] == s.caller_buf[k]);
                                assert(s2.batch_verified[k] == s.batch_verified[k]);
                            } else {
                                assert(s2.batch_verified[k] == s.batch_verified[batch_idx as int]);
                            }
                        }
                        assert forall|k: int| #![auto] (batch_idx + 1) as int <= k < total_batches as int
                            implies s2.caller_buf[k] is None && !s2.batch_verified[k] by {
                            assert(s2.caller_buf[k] == s.caller_buf[k]);
                            assert(s2.batch_verified[k] == s.batch_verified[k]);
                        }
                    }
                    _ => {}
                }
            }
        }
        DualCheckAction::ReturnUnitOk => {
            if is_ready(s) {
                match s.unit_phase {
                    UnitPhase::BetweenBatches { total_batches, next_batch } => {
                        if next_batch == total_batches {
                            assert(unit_prefix_written_and_verified(s.caller_buf, s.batch_verified, next_batch));
                            assert forall|k: int| #![auto] 0 <= k < s.caller_buf.len()
                                implies s.caller_buf[k] is Some && s.batch_verified[k] by {
                                assert(0 <= k < next_batch as int);
                                let _ = s.caller_buf[k];
                                let _ = s.batch_verified[k];
                            }
                            assert(all_batches_written_and_verified(s.caller_buf, s.batch_verified));
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Fix B: Explicit step-level binding between `caller_buf` writes and
/// `ComparePassed`. Whenever `caller_buf[k]` transitions from `None` to `Some`
/// across any `dual_check_step(s, act)` with length unchanged, the pre-state
/// MUST be `Ready` in `UnitPhase::ComparePassed` at `batch_idx == k` with
/// `all_lanes_ok(pending)` (and `act` must be `WriteBackBatch`).
pub proof fn lemma_caller_buf_write_requires_compare_passed(
    s: DualCheckState,
    act: DualCheckAction,
    k: int,
)
    requires
        dual_check_inv(s),
        ({
            let s2 = dual_check_step(s, act);
            &&& s2.caller_buf.len() == s.caller_buf.len()
            &&& 0 <= k < s.caller_buf.len()
            &&& s.caller_buf[k] is None
            &&& s2.caller_buf[k] is Some
        }),
    ensures
        is_ready(s),
        act is WriteBackBatch,
        match s.unit_phase {
            UnitPhase::ComparePassed { batch_idx, pending, .. } => {
                batch_idx as int == k && all_lanes_ok(pending)
            }
            _ => false,
        },
{
    match act {
        DualCheckAction::WriteBackBatch => {
            if is_ready(s) {
                match s.unit_phase {
                    UnitPhase::ComparePassed { batch_idx, pending, .. } => {
                        let s2 = spec_write_back_batch(s);
                        if k != batch_idx as int {
                            assert(s2.caller_buf[k] == s.caller_buf[k]);
                        }
                    }
                    _ => {}
                }
            }
        }
        DualCheckAction::StartUnit { total_batches } => {
            let s2 = spec_start_unit(s, total_batches);
            if is_ready(s) && s.unit_phase == UnitPhase::Idle
                && 0 < total_batches && total_batches <= MAX_UNIT_BATCHES
            {
                assert(s2.caller_buf[k] is None);
            }
        }
        DualCheckAction::CompareBatch => {
            let s2 = spec_compare_batch(s);
            if is_ready(s) {
                match s.unit_phase {
                    UnitPhase::ForwardDone { pending, .. } => {
                        if !all_lanes_ok(pending) {
                            assert(s2.caller_buf[k] is None);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Composed trace-level safety theorem for `p0_vaes::XtsDualCheck`:
/// across every reachable state (including mid-unit between batches), no slot
/// of `caller_buf` contains ciphertext unless its batch passed dual-check, and
/// `released == true` implies every batch in the unit is written and verified.
pub proof fn lemma_reachable_dual_check_safety(s: DualCheckState, steps: nat)
    requires
        reachable_dual_check_in(s, steps),
    ensures
        dual_check_inv(s),
        buf_only_verified(s.caller_buf, s.batch_verified),
        s.released ==> is_ready(s) && s.unit_phase == UnitPhase::Idle
            && all_batches_written_and_verified(s.caller_buf, s.batch_verified),
    decreases steps,
{
    if steps == 0 {
        lemma_new_satisfies_inv();
    } else {
        let (prev, act) = choose|prev: DualCheckState, act: DualCheckAction| #![auto]
            reachable_dual_check_in(prev, (steps - 1) as nat)
                && s == dual_check_step(prev, act);
        lemma_reachable_dual_check_safety(prev, (steps - 1) as nat);
        lemma_dual_check_step_preserves_inv(prev, act);
    }
}

// --- Non-vacuous Dual-Check Witness Traces ---

/// Valid 2-batch unit trace: Start -> Forward(0) -> Compare(0) -> WriteBack(0)
/// -> Forward(1) -> Compare(1) -> WriteBack(1) -> ReturnUnitOk.
pub proof fn lemma_witness_valid_two_batch_unit_trace()
    ensures
        exists|sf: DualCheckState| #![auto] {
            &&& dual_check_inv(sf)
            &&& is_ready(sf)
            &&& sf.unit_phase == UnitPhase::Idle
            &&& sf.released
            &&& sf.scratch_zeroed
            &&& sf.caller_buf.len() == 2
            &&& sf.caller_buf[0] == Some(100nat)
            &&& sf.caller_buf[1] == Some(200nat)
            &&& all_batches_written_and_verified(sf.caller_buf, sf.batch_verified)
            &&& sf.last_outcome == (DualCheckOutcome::Emitted { batches_verified: 2 })
        },
{
    let b0 = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_digest: 100,
    };
    let b1 = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 4,
        block_offset_idx: 8,
        ct_digest: 200,
    };
    assert(MAX_UNIT_BATCHES == 32);
    let s0 = spec_new();
    let s1 = spec_start_unit(s0, 2);
    let s2 = spec_forward_batch(s1, b0);
    let s3 = spec_compare_batch(s2);
    let s4 = spec_write_back_batch(s3);
    let s5 = spec_forward_batch(s4, b1);
    let s6 = spec_compare_batch(s5);
    let s7 = spec_write_back_batch(s6);
    let sf = spec_return_unit_ok(s7);

    lemma_new_satisfies_inv();
    lemma_dual_check_step_preserves_inv(s0, DualCheckAction::StartUnit { total_batches: 2 });
    lemma_dual_check_step_preserves_inv(s1, DualCheckAction::ForwardBatch { batch: b0 });
    lemma_dual_check_step_preserves_inv(s2, DualCheckAction::CompareBatch);
    lemma_dual_check_step_preserves_inv(s3, DualCheckAction::WriteBackBatch);
    lemma_dual_check_step_preserves_inv(s4, DualCheckAction::ForwardBatch { batch: b1 });
    lemma_dual_check_step_preserves_inv(s5, DualCheckAction::CompareBatch);
    lemma_dual_check_step_preserves_inv(s6, DualCheckAction::WriteBackBatch);
    lemma_dual_check_step_preserves_inv(s7, DualCheckAction::ReturnUnitOk);

    assert(sf.released && sf.scratch_zeroed);
    assert(sf.caller_buf[0] == Some(100nat) && sf.caller_buf[1] == Some(200nat));
}

/// 2-batch later-mismatch trace: batch 0 passes and writes `caller_buf[0] = Some(100)`,
/// then batch 1 fails ciphertext compare on lane 5 -> wipes batch 0 back to `None`,
/// zeroizes all 4 schedules and scratch, latches `Halted`, and rejects subsequent
/// encrypt/decrypt calls.
pub proof fn lemma_witness_later_batch_ct_mismatch_wipes_trace()
    ensures
        exists|s_mid: DualCheckState, s_fail: DualCheckState, s_reenc: DualCheckState, s_dec: DualCheckState| #![auto] {
            &&& dual_check_inv(s_mid)
            &&& s_mid.caller_buf.len() == 2
            &&& s_mid.caller_buf[0] == Some(100nat)
            &&& is_halted(s_fail)
            &&& !s_fail.released
            &&& s_fail.scratch_zeroed
            &&& buf_all_none(s_fail.caller_buf)
            &&& s_fail.caller_buf.len() == 2
            &&& s_fail.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 208 },
            })
            &&& is_halted(s_reenc)
            &&& s_reenc.last_outcome == (DualCheckOutcome::Rejected { error: DualCheckError::Halted })
            &&& is_halted(s_dec)
            &&& s_dec.last_outcome == (DualCheckOutcome::Rejected { error: DualCheckError::Halted })
        },
{
    let b0 = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_digest: 100,
    };
    let b1_bad = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, false, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 8,
        ct_digest: 200,
    };
    assert(MAX_UNIT_BATCHES == 32);
    let s0 = spec_new();
    let s1 = spec_start_unit(s0, 2);
    let s2 = spec_forward_batch(s1, b0);
    let s3 = spec_compare_batch(s2);
    let s_mid = spec_write_back_batch(s3);
    let s5 = spec_forward_batch(s_mid, b1_bad);
    let s_fail = spec_compare_batch(s5);
    let s_reenc = spec_start_unit(s_fail, 1);
    let s_dec = spec_decrypt_data_unit(s_reenc);

    assert(first_bad_lane(b1_bad) == 5) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b1_bad)) by {
        assert(!b1_bad.ct_eq[5]);
    }
    assert(err_block_offset(b1_bad) == 208);

    lemma_new_satisfies_inv();
    lemma_dual_check_step_preserves_inv(s0, DualCheckAction::StartUnit { total_batches: 2 });
    lemma_dual_check_step_preserves_inv(s1, DualCheckAction::ForwardBatch { batch: b0 });
    lemma_dual_check_step_preserves_inv(s2, DualCheckAction::CompareBatch);
    lemma_dual_check_step_preserves_inv(s3, DualCheckAction::WriteBackBatch);
    lemma_dual_check_step_preserves_inv(s_mid, DualCheckAction::ForwardBatch { batch: b1_bad });
    lemma_dual_check_step_preserves_inv(s5, DualCheckAction::CompareBatch);
    assert(s_mid.caller_buf[0] == Some(100nat));
    assert(is_halted(s_fail) && !s_fail.released && buf_all_none(s_fail.caller_buf));
    assert(is_halted(s_reenc) && is_halted(s_dec));
}

pub proof fn lemma_witness_tweak_and_padding_fault_traces()
    ensures
        exists|s_tw: DualCheckState, s_pad: DualCheckState| #![auto] {
            &&& is_halted(s_tw)
            &&& buf_all_none(s_tw.caller_buf)
            &&& s_tw.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 32 },
            })
            &&& is_halted(s_pad)
            &&& buf_all_none(s_pad.caller_buf)
            &&& s_pad.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 128 },
            })
        },
{
    let b_tw = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, false, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_digest: 10,
    };
    let b_pad = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, false, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 3,
        block_offset_idx: 8,
        ct_digest: 20,
    };
    assert(MAX_UNIT_BATCHES == 32);
    let s0 = spec_start_unit(spec_new(), 1);
    let s_tw = spec_compare_batch(spec_forward_batch(s0, b_tw));
    let s_pad = spec_compare_batch(spec_forward_batch(s0, b_pad));
    assert(first_bad_lane(b_tw) == 2) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b_tw)) by {
        assert(!b_tw.tweak_eq[2]);
    }
    assert(err_block_offset(b_tw) == 32);
    assert(first_bad_lane(b_pad) == 6) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b_pad)) by {
        assert(!b_pad.ct_eq[6]);
    }
    assert(err_block_offset(b_pad) == 128);
    assert(is_halted(s_tw) && buf_all_none(s_tw.caller_buf));
    assert(is_halted(s_pad) && buf_all_none(s_pad.caller_buf));
}

// ============================================================================
// Part 2: Flush Group-Commit State Machine (`IO06` `DeviceFlushGroup`)
// ============================================================================

/// Mirrors `partition0_io::blk_backend::UpstreamResult`.
#[derive(PartialEq, Eq)]
pub enum UpstreamResult {
    Ok,
    Unsupported,
    IoError,
}

/// Mirrors `flush_group::merge_upstream_result` (`IoError > Unsupported > Ok`).
pub open spec fn merge_upstream_result(
    current: UpstreamResult,
    incoming: UpstreamResult,
) -> UpstreamResult {
    match (current, incoming) {
        (UpstreamResult::IoError, _) => UpstreamResult::IoError,
        (_, UpstreamResult::IoError) => UpstreamResult::IoError,
        (UpstreamResult::Unsupported, _) => UpstreamResult::Unsupported,
        (_, UpstreamResult::Unsupported) => UpstreamResult::Unsupported,
        (UpstreamResult::Ok, UpstreamResult::Ok) => UpstreamResult::Ok,
    }
}

pub proof fn lemma_merge_upstream_result_laws(
    a: UpstreamResult,
    b: UpstreamResult,
    c: UpstreamResult,
)
    ensures
        merge_upstream_result(merge_upstream_result(a, b), c)
            == merge_upstream_result(a, merge_upstream_result(b, c)),
        merge_upstream_result(a, b) == merge_upstream_result(b, a),
        merge_upstream_result(a, a) == a,
        merge_upstream_result(UpstreamResult::Ok, a) == a,
        merge_upstream_result(a, UpstreamResult::Ok) == a,
        merge_upstream_result(UpstreamResult::IoError, a) == UpstreamResult::IoError,
        merge_upstream_result(a, UpstreamResult::IoError) == UpstreamResult::IoError,
{
}

/// Mirrors `flush_group::FlushWaiter`.
#[derive(PartialEq, Eq)]
pub struct FlushWaiter {
    pub agent_id: nat,
    pub guest_handle: nat,
}

/// Mirrors `flush_group::FlushCompletion`.
#[derive(PartialEq, Eq)]
pub struct FlushCompletion {
    pub device_id: nat,
    pub epoch: nat,
    pub waiter: FlushWaiter,
    pub result: UpstreamResult,
}

/// Mirrors `flush_group::FlushEpochPhase`.
#[derive(PartialEq, Eq)]
pub enum FlushEpochPhase {
    Idle,
    Collecting,
    WaitingForWrites,
    Flushing { req_id: nat },
}

/// Mirrors `flush_group::FlushEpoch` plus ghost token tracking (`covered_toks`,
/// `ever_toks`) so durability proofs are immune to `UpstreamReqId` reuse.
pub ghost struct FlushEpoch {
    pub epoch: nat,
    pub phase: FlushEpochPhase,
    pub covered_writes: Set<nat>,
    pub waiters: Seq<FlushWaiter>,
    pub write_error: UpstreamResult,
    pub covered_toks: Set<nat>,
    pub ever_toks: Set<nat>,
}

pub open spec fn empty_epoch(epoch: nat) -> FlushEpoch {
    FlushEpoch {
        epoch,
        phase: FlushEpochPhase::Idle,
        covered_writes: Set::empty(),
        waiters: Seq::empty(),
        write_error: UpstreamResult::Ok,
        covered_toks: Set::empty(),
        ever_toks: Set::empty(),
    }
}

pub open spec fn epoch_is_flushing(ep: FlushEpoch) -> bool {
    ep.phase is Flushing
}

pub open spec fn epoch_is_empty(ep: FlushEpoch) -> bool {
    &&& ep.phase == FlushEpochPhase::Idle
    &&& ep.covered_writes == Set::<nat>::empty()
    &&& ep.waiters.len() == 0
    &&& ep.write_error == UpstreamResult::Ok
    &&& ep.covered_toks == Set::<nat>::empty()
    &&& ep.ever_toks == Set::<nat>::empty()
}

pub open spec fn waiter_in_seq(ws: Seq<FlushWaiter>, w: FlushWaiter) -> bool {
    ws.contains(w)
}

#[verifier::opaque]
pub open spec fn waiters_no_dups(ws: Seq<FlushWaiter>) -> bool {
    forall|i: int, j: int| 0 <= i < ws.len() && 0 <= j < ws.len() && i != j ==> ws[i] != ws[j]
}

pub open spec fn waiters_disjoint(a: Seq<FlushWaiter>, b: Seq<FlushWaiter>) -> bool {
    forall|w: FlushWaiter| !(a.contains(w) && b.contains(w))
}

pub open spec fn make_completions(
    device_id: nat,
    epoch: nat,
    waiters: Seq<FlushWaiter>,
    result: UpstreamResult,
) -> Seq<FlushCompletion> {
    Seq::new(
        waiters.len(),
        |i: int| FlushCompletion {
            device_id,
            epoch,
            waiter: waiters[i],
            result,
        },
    )
}

/// Errors returned by `DeviceFlushGroup` operations.
#[derive(PartialEq, Eq)]
pub enum FlushGroupError {
    InvalidAgentId,
    DuplicateWaiter,
    DuplicateWrite,
    NotCollecting,
    EpochExhausted,
}

/// Full abstract state of `DeviceFlushGroup` (`IO06`) with ghost audit state.
pub ghost struct FlushGroupState {
    pub device_id: nat,
    /// In-flight upstream `UpstreamReqId`s mapped to unique ghost write tokens.
    pub in_flight_tok: Map<nat, nat>,
    pub next_write_tok: nat,
    pub active: FlushEpoch,
    pub next: FlushEpoch,
    pub next_epoch_id: Option<u64>,
    pub epochs_exhausted: bool,
    pub next_exhausted: bool,
    // --- Ghost ordering clock ---
    pub step_seq: nat,
    pub waiter_arrival_step: Map<FlushWaiter, nat>,
    pub flush_issue_step: Map<nat, nat>,
    // --- Ghost conservation counters ---
    pub tracked_writes_total: nat,
    pub completed_writes_total: nat,
    /// Write tokens dropped from `in_flight_tok` by `fail_all`/`reset`.
    /// Soundness of forgetting these relies on the environment assumption that
    /// no un-revoked upstream write completes after `fail_all`/`reset`.
    pub cleared_toks: Set<nat>,
    pub enqueued_flushes_total: nat,
    pub late_queued_flushes_total: nat,
    pub issued_flushes_total: nat,
    pub completed_flushes_total: nat,
    // --- Ghost durability & audit history ---
    pub completed_ok_toks: Set<nat>,
    pub completed_err_toks: Map<nat, UpstreamResult>,
    pub waiter_arrival_toks: Map<FlushWaiter, Set<nat>>,
    pub waiter_epoch: Map<FlushWaiter, nat>,
    pub retired_epochs: Set<nat>,
    pub flush_issued_after_writes: Set<nat>,
    pub flush_completed_ok_epochs: Set<nat>,
    pub failed_epochs: Map<nat, UpstreamResult>,
}

/// §7.1 pipeline-4 durability predicate justifying a guest `FlushCompletion` with `Ok`:
/// 1. Every write token in flight when the waiter arrived completed upstream `Ok`.
/// 2. The upstream `FLUSH` for the waiter's epoch was issued strictly *after*
///    all covered writes completed AND strictly *after* the waiter arrived.
/// 3. That upstream `FLUSH` completed `Ok` and the epoch is not in `failed_epochs`.
pub open spec fn ok_completion_justified(
    s: FlushGroupState,
    c: FlushCompletion,
) -> bool {
    &&& c.result == UpstreamResult::Ok
    &&& s.waiter_arrival_toks.contains_key(c.waiter)
    &&& s.waiter_epoch.contains_key(c.waiter)
    &&& s.waiter_epoch[c.waiter] == c.epoch
    &&& s.waiter_arrival_step.contains_key(c.waiter)
    &&& s.flush_issue_step.contains_key(c.epoch)
    &&& s.waiter_arrival_step[c.waiter] < s.flush_issue_step[c.epoch]
    &&& (forall|tok: nat| #![auto]
        s.waiter_arrival_toks[c.waiter].contains(tok) ==> s.completed_ok_toks.contains(tok))
    &&& s.flush_issued_after_writes.contains(c.epoch)
    &&& s.flush_completed_ok_epochs.contains(c.epoch)
    &&& !s.failed_epochs.contains_key(c.epoch)
}

/// Helper: every `req_id` in `ep.covered_writes` is in flight with a token in
/// `ep.covered_toks`, and `ep.covered_toks` is the exact image of `ep.covered_writes`.
pub open spec fn epoch_toks_match(
    ep: FlushEpoch,
    in_flight_tok: Map<nat, nat>,
    next_write_tok: nat,
) -> bool {
    &&& ep.covered_writes.subset_of(in_flight_tok.dom())
    &&& (forall|r: nat| #![auto] ep.covered_writes.contains(r) ==> ep.covered_toks.contains(in_flight_tok[r]))
    &&& (forall|tok: nat| #![auto] ep.covered_toks.contains(tok)
        ==> exists|r: nat| #![auto] ep.covered_writes.contains(r) && in_flight_tok[r] == tok)
    &&& ep.covered_toks.subset_of(ep.ever_toks)
    &&& (forall|tok: nat| ep.ever_toks.contains(tok) ==> tok < next_write_tok)
}

/// Structural invariant of the `active` epoch matching `flush_group.rs:34-38`.
pub open spec fn epoch_phase_inv(ep: FlushEpoch) -> bool {
    &&& waiters_no_dups(ep.waiters)
    &&& (forall|i: int| #![auto] 0 <= i < ep.waiters.len() ==> ep.waiters[i].agent_id > 0)
    &&& match ep.phase {
        FlushEpochPhase::Idle => {
            &&& ep.waiters.len() == 0
            &&& ep.covered_writes == Set::<nat>::empty()
            &&& ep.covered_toks == Set::<nat>::empty()
            &&& ep.ever_toks == Set::<nat>::empty()
            &&& ep.write_error == UpstreamResult::Ok
        }
        FlushEpochPhase::Collecting => {
            &&& ep.waiters.len() > 0
            &&& ep.covered_writes == Set::<nat>::empty()
            &&& ep.covered_toks == Set::<nat>::empty()
            &&& ep.write_error == UpstreamResult::Ok
        }
        FlushEpochPhase::WaitingForWrites => {
            &&& ep.waiters.len() > 0
            &&& ep.covered_writes.len() > 0
            &&& ep.covered_toks.len() > 0
        }
        FlushEpochPhase::Flushing { .. } => {
            &&& ep.waiters.len() > 0
            &&& ep.covered_writes == Set::<nat>::empty()
            &&& ep.covered_toks == Set::<nat>::empty()
            &&& ep.write_error == UpstreamResult::Ok
        }
    }
}

/// Structural invariant for the queued `next` epoch.
/// Matches `flush_group.rs:433-438` and `683-700`: `self.next.phase` stays
/// `Idle` while accumulating late waiters and covered writes, and is assigned
/// `WaitingForWrites` / `Collecting` (or aborted) only upon promotion to `active`.
pub open spec fn next_epoch_inv(ep: FlushEpoch) -> bool {
    &&& ep.phase == FlushEpochPhase::Idle
    &&& waiters_no_dups(ep.waiters)
    &&& (forall|i: int| #![auto] 0 <= i < ep.waiters.len() ==> ep.waiters[i].agent_id > 0)
    &&& (ep.waiters.len() == 0 ==> {
        &&& ep.covered_writes == Set::<nat>::empty()
        &&& ep.covered_toks == Set::<nat>::empty()
        &&& ep.ever_toks == Set::<nat>::empty()
        &&& ep.write_error == UpstreamResult::Ok
    })
}

/// Full inductive invariant for `DeviceFlushGroup` (`IO06`).
pub open spec fn flush_group_inv(s: FlushGroupState) -> bool {
    let max_u64 = u64::MAX as nat;
    // Distinct live write tokens strictly below `next_write_tok`.
    &&& (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r) ==> s.in_flight_tok[r] < s.next_write_tok)
    &&& (forall|r1: nat, r2: nat| #![auto]
        s.in_flight_tok.contains_key(r1) && s.in_flight_tok.contains_key(r2) && r1 != r2
            ==> s.in_flight_tok[r1] != s.in_flight_tok[r2])
    // Completed OK, ERR, and cleared token sets are pairwise disjoint and disjoint from in-flight.
    &&& s.completed_ok_toks.disjoint(s.completed_err_toks.dom())
    &&& s.cleared_toks.disjoint(s.completed_ok_toks)
    &&& s.cleared_toks.disjoint(s.completed_err_toks.dom())
    &&& (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
        ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
            && !s.completed_err_toks.contains_key(s.in_flight_tok[r])
            && !s.cleared_toks.contains(s.in_flight_tok[r]))
    &&& (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok)
    &&& (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok)
    &&& (forall|tok: nat| s.cleared_toks.contains(tok) ==> tok < s.next_write_tok)
    // Epoch structural invariants.
    &&& epoch_phase_inv(s.active)
    &&& next_epoch_inv(s.next)
    &&& epoch_toks_match(s.active, s.in_flight_tok, s.next_write_tok)
    &&& epoch_toks_match(s.next, s.in_flight_tok, s.next_write_tok)
    &&& waiters_disjoint(s.active.waiters, s.next.waiters)
    &&& (!epoch_is_flushing(s.active) ==> epoch_is_empty(s.next))
    &&& s.active.covered_writes.disjoint(s.next.covered_writes)
    &&& s.active.covered_toks.disjoint(s.next.covered_toks)
    // Conservation laws (no lost writes, no leaked/stranded waiters).
    &&& s.tracked_writes_total
        == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_toks.len()
    &&& s.enqueued_flushes_total
        == s.active.waiters.len() + s.next.waiters.len() + s.completed_flushes_total
    // Monotonic non-wrapping epoch invariants (matching `flush_group.rs:658-732`).
    &&& s.active.epoch <= max_u64
    &&& s.next.epoch <= max_u64
    &&& (!s.epochs_exhausted ==> forall|e: nat| s.retired_epochs.contains(e) ==> e < s.active.epoch)
    &&& (!s.next_exhausted ==> s.active.epoch < s.next.epoch)
    &&& match s.next_epoch_id {
        Some(id) => !s.next_exhausted && s.next.epoch < id as nat && id as nat <= max_u64,
        None => s.next_exhausted || s.next.epoch == max_u64,
    }
    &&& (s.epochs_exhausted ==> s.next_exhausted
        && s.active.waiters.len() == 0
        && s.next.waiters.len() == 0
        && s.next_epoch_id.is_none())
    &&& (s.next_exhausted ==> s.next.waiters.len() == 0)
    // Historical audit links for durability and failure propagation.
    &&& (forall|tok: nat| #![auto] s.active.ever_toks.contains(tok) && !s.active.covered_toks.contains(tok)
        ==> s.completed_ok_toks.contains(tok) || s.completed_err_toks.contains_key(tok))
    &&& (forall|tok: nat| #![auto] s.next.ever_toks.contains(tok) && !s.next.covered_toks.contains(tok)
        ==> s.completed_ok_toks.contains(tok) || s.completed_err_toks.contains_key(tok))
    &&& (s.active.write_error == UpstreamResult::Ok ==> forall|tok: nat| #![auto]
        s.active.ever_toks.contains(tok) && !s.active.covered_toks.contains(tok)
            ==> s.completed_ok_toks.contains(tok))
    &&& (s.next.write_error == UpstreamResult::Ok ==> forall|tok: nat| #![auto]
        s.next.ever_toks.contains(tok) && !s.next.covered_toks.contains(tok)
            ==> s.completed_ok_toks.contains(tok))
    &&& (forall|i: int| 0 <= i < s.active.waiters.len() ==> {
        let w = #[trigger] s.active.waiters[i];
        &&& s.waiter_arrival_toks.contains_key(w)
        &&& s.waiter_arrival_toks[w].subset_of(s.active.ever_toks)
        &&& s.waiter_epoch.contains_key(w)
        &&& s.waiter_epoch[w] == s.active.epoch
        &&& s.waiter_arrival_step.contains_key(w)
        &&& s.waiter_arrival_step[w] < s.step_seq
        &&& (epoch_is_flushing(s.active) ==> {
            &&& s.flush_issue_step.contains_key(s.active.epoch)
            &&& s.waiter_arrival_step[w] < s.flush_issue_step[s.active.epoch]
        })
    })
    &&& (forall|i: int| 0 <= i < s.next.waiters.len() ==> {
        let w = #[trigger] s.next.waiters[i];
        &&& s.waiter_arrival_toks.contains_key(w)
        &&& s.waiter_arrival_toks[w].subset_of(s.next.ever_toks)
        &&& s.waiter_epoch.contains_key(w)
        &&& s.waiter_epoch[w] == s.next.epoch
        &&& s.waiter_arrival_step.contains_key(w)
        &&& s.waiter_arrival_step[w] < s.step_seq
    })
    &&& (epoch_is_flushing(s.active) ==> {
        &&& s.flush_issued_after_writes.contains(s.active.epoch)
        &&& s.flush_issue_step.contains_key(s.active.epoch)
        &&& s.flush_issue_step[s.active.epoch] < s.step_seq
        &&& !s.flush_completed_ok_epochs.contains(s.active.epoch)
        &&& !s.failed_epochs.contains_key(s.active.epoch)
    })
    &&& (s.active.waiters.len() > 0 ==> !s.retired_epochs.contains(s.active.epoch))
    &&& (s.next.waiters.len() > 0 ==> !s.retired_epochs.contains(s.next.epoch))
    &&& (!s.epochs_exhausted ==> !s.flush_issued_after_writes.contains(s.active.epoch)
        || epoch_is_flushing(s.active))
    &&& (!s.epochs_exhausted ==> forall|e: nat| s.flush_issued_after_writes.contains(e)
        ==> e < s.active.epoch || (e == s.active.epoch && epoch_is_flushing(s.active)))
    &&& (forall|e: nat| #![auto] s.retired_epochs.contains(e) ==> match s.next_epoch_id {
        Some(id) => e < id as nat,
        None => e <= max_u64,
    })
    &&& (forall|e: nat| #![auto] s.flush_issued_after_writes.contains(e) ==> match s.next_epoch_id {
        Some(id) => e < id as nat,
        None => e <= max_u64,
    })
    &&& (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e))
    &&& (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e))
    &&& s.flush_completed_ok_epochs.disjoint(s.failed_epochs.dom())
}

pub open spec fn spec_flush_new(device_id: nat) -> FlushGroupState {
    FlushGroupState {
        device_id,
        in_flight_tok: Map::empty(),
        next_write_tok: 0,
        active: empty_epoch(1),
        next: empty_epoch(2),
        next_epoch_id: Some(3u64),
        epochs_exhausted: false,
        next_exhausted: false,
        step_seq: 0,
        waiter_arrival_step: Map::empty(),
        flush_issue_step: Map::empty(),
        tracked_writes_total: 0,
        completed_writes_total: 0,
        cleared_toks: Set::empty(),
        enqueued_flushes_total: 0,
        late_queued_flushes_total: 0,
        issued_flushes_total: 0,
        completed_flushes_total: 0,
        completed_ok_toks: Set::empty(),
        completed_err_toks: Map::empty(),
        waiter_arrival_toks: Map::empty(),
        waiter_epoch: Map::empty(),
        retired_epochs: Set::empty(),
        flush_issued_after_writes: Set::empty(),
        flush_completed_ok_epochs: Set::empty(),
        failed_epochs: Map::empty(),
    }
}

pub open spec fn in_flight_tok_set(in_flight_tok: Map<nat, nat>) -> Set<nat> {
    in_flight_tok.values()
}

/// Mirrors `DeviceFlushGroup::track_write`.
pub open spec fn spec_track_write(
    s: FlushGroupState,
    req_id: nat,
) -> (FlushGroupState, Result<(), FlushGroupError>) {
    if s.in_flight_tok.contains_key(req_id) {
        (s, Err(FlushGroupError::DuplicateWrite))
    } else {
        let tok = s.next_write_tok;
        (
            FlushGroupState {
                in_flight_tok: s.in_flight_tok.insert(req_id, tok),
                next_write_tok: tok + 1,
                tracked_writes_total: s.tracked_writes_total + 1,
                ..s
            },
            Ok(()),
        )
    }
}

/// Mirrors `DeviceFlushGroup::enqueue_flush`.
pub open spec fn spec_enqueue_flush(
    s: FlushGroupState,
    w: FlushWaiter,
) -> (FlushGroupState, Result<nat, FlushGroupError>) {
    if w.agent_id == 0 {
        (s, Err(FlushGroupError::InvalidAgentId))
    } else if waiter_in_seq(s.active.waiters, w) || waiter_in_seq(s.next.waiters, w) {
        (s, Err(FlushGroupError::DuplicateWaiter))
    } else if epoch_is_flushing(s.active) {
        if s.next_exhausted {
            (s, Err(FlushGroupError::EpochExhausted))
        } else {
            let snap_reqs = s.in_flight_tok.dom();
            let snap_toks = in_flight_tok_set(s.in_flight_tok);
            let new_next = FlushEpoch {
                epoch: s.next.epoch,
                phase: s.next.phase,
                covered_writes: s.next.covered_writes.union(snap_reqs),
                waiters: s.next.waiters.push(w),
                write_error: s.next.write_error,
                covered_toks: s.next.covered_toks.union(snap_toks),
                ever_toks: s.next.ever_toks.union(snap_toks),
            };
            (
                FlushGroupState {
                    next: new_next,
                    step_seq: s.step_seq + 1,
                    waiter_arrival_step: s.waiter_arrival_step.insert(w, s.step_seq),
                    enqueued_flushes_total: s.enqueued_flushes_total + 1,
                    late_queued_flushes_total: s.late_queued_flushes_total + 1,
                    waiter_arrival_toks: s.waiter_arrival_toks.insert(w, snap_toks),
                    waiter_epoch: s.waiter_epoch.insert(w, s.next.epoch),
                    ..s
                },
                Ok(s.next.epoch),
            )
        }
    } else if s.epochs_exhausted {
        (s, Err(FlushGroupError::EpochExhausted))
    } else {
        let snap_reqs = s.in_flight_tok.dom();
        let snap_toks = in_flight_tok_set(s.in_flight_tok);
        let new_covered = s.active.covered_writes.union(snap_reqs);
        let new_phase = if new_covered.len() == 0 {
            FlushEpochPhase::Collecting
        } else {
            FlushEpochPhase::WaitingForWrites
        };
        let new_active = FlushEpoch {
            epoch: s.active.epoch,
            phase: new_phase,
            covered_writes: new_covered,
            waiters: s.active.waiters.push(w),
            write_error: s.active.write_error,
            covered_toks: s.active.covered_toks.union(snap_toks),
            ever_toks: s.active.ever_toks.union(snap_toks),
        };
        (
            FlushGroupState {
                active: new_active,
                step_seq: s.step_seq + 1,
                waiter_arrival_step: s.waiter_arrival_step.insert(w, s.step_seq),
                enqueued_flushes_total: s.enqueued_flushes_total + 1,
                waiter_arrival_toks: s.waiter_arrival_toks.insert(w, snap_toks),
                waiter_epoch: s.waiter_epoch.insert(w, s.active.epoch),
                ..s
            },
            Ok(s.active.epoch),
        )
    }
}

/// Mirrors `DeviceFlushGroup::mark_flush_issued`.
pub open spec fn spec_mark_flush_issued(
    s: FlushGroupState,
    req_id: nat,
) -> (FlushGroupState, Result<nat, FlushGroupError>) {
    if s.active.phase != FlushEpochPhase::Collecting {
        (s, Err(FlushGroupError::NotCollecting))
    } else {
        let new_active = FlushEpoch {
            phase: FlushEpochPhase::Flushing { req_id },
            ..s.active
        };
        (
            FlushGroupState {
                active: new_active,
                step_seq: s.step_seq + 1,
                flush_issue_step: s.flush_issue_step.insert(s.active.epoch, s.step_seq),
                issued_flushes_total: s.issued_flushes_total + 1,
                flush_issued_after_writes: s.flush_issued_after_writes.insert(s.active.epoch),
                ..s
            },
            Ok(s.active.epoch),
        )
    }
}

/// Mirrors `DeviceFlushGroup::advance_epoch_ids` (`flush_group.rs:711-732`).
pub open spec fn advance_epoch_ids(s: FlushGroupState) -> FlushGroupState {
    match s.next_epoch_id {
        None => FlushGroupState {
            epochs_exhausted: true,
            next_exhausted: true,
            ..s
        },
        Some(active_id) => {
            if active_id == u64::MAX {
                FlushGroupState {
                    next_epoch_id: None,
                    epochs_exhausted: true,
                    next_exhausted: true,
                    ..s
                }
            } else {
                let next_id = (active_id + 1) as u64;
                let new_next_epoch_id: Option<u64> = if next_id == u64::MAX {
                    None
                } else {
                    Some((next_id + 1) as u64)
                };
                FlushGroupState {
                    active: empty_epoch(active_id as nat),
                    next: empty_epoch(next_id as nat),
                    next_epoch_id: new_next_epoch_id,
                    epochs_exhausted: false,
                    next_exhausted: false,
                    ..s
                }
            }
        }
    }
}

/// Mirrors `DeviceFlushGroup::on_write_completion` (`flush_group.rs:609-642`).
pub open spec fn spec_on_write_completion(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
) -> (FlushGroupState, Seq<FlushCompletion>) {
    if !s.in_flight_tok.contains_key(req_id) {
        (s, Seq::empty())
    } else {
        let tok = s.in_flight_tok[req_id];
        let new_in_flight = s.in_flight_tok.remove(req_id);
        let new_ok = if result == UpstreamResult::Ok {
            s.completed_ok_toks.insert(tok)
        } else {
            s.completed_ok_toks
        };
        let new_err = if result == UpstreamResult::Ok {
            s.completed_err_toks
        } else {
            s.completed_err_toks.insert(tok, result)
        };
        let base = FlushGroupState {
            in_flight_tok: new_in_flight,
            completed_writes_total: s.completed_writes_total + 1,
            completed_ok_toks: new_ok,
            completed_err_toks: new_err,
            ..s
        };

        if s.active.covered_writes.contains(req_id) {
            let new_cov = s.active.covered_writes.remove(req_id);
            let new_cov_toks = s.active.covered_toks.remove(tok);
            let new_werr = merge_upstream_result(s.active.write_error, result);
            if new_cov.len() == 0 && !epoch_is_flushing(s.active) && s.active.waiters.len() > 0 {
                if new_werr != UpstreamResult::Ok {
                    let out = make_completions(s.device_id, s.active.epoch, s.active.waiters, new_werr);
                    let cleared = FlushGroupState {
                        active: empty_epoch(s.active.epoch),
                        completed_flushes_total: s.completed_flushes_total + s.active.waiters.len(),
                        retired_epochs: s.retired_epochs.insert(s.active.epoch),
                        failed_epochs: s.failed_epochs.insert(s.active.epoch, new_werr),
                        ..base
                    };
                    (advance_epoch_ids(cleared), out)
                } else {
                    let new_active = FlushEpoch {
                        covered_writes: new_cov,
                        covered_toks: new_cov_toks,
                        write_error: new_werr,
                        phase: FlushEpochPhase::Collecting,
                        ..s.active
                    };
                    (FlushGroupState { active: new_active, ..base }, Seq::empty())
                }
            } else {
                let new_active = FlushEpoch {
                    covered_writes: new_cov,
                    covered_toks: new_cov_toks,
                    write_error: new_werr,
                    ..s.active
                };
                (FlushGroupState { active: new_active, ..base }, Seq::empty())
            }
        } else if s.next.covered_writes.contains(req_id) {
            let new_next = FlushEpoch {
                covered_writes: s.next.covered_writes.remove(req_id),
                covered_toks: s.next.covered_toks.remove(tok),
                write_error: merge_upstream_result(s.next.write_error, result),
                ..s.next
            };
            (FlushGroupState { next: new_next, ..base }, Seq::empty())
        } else {
            (base, Seq::empty())
        }
    }
}

/// Mirrors `DeviceFlushGroup::on_flush_completion` (`flush_group.rs:644-703`).
pub open spec fn spec_on_flush_completion(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
) -> (FlushGroupState, Seq<FlushCompletion>) {
    if s.active.phase != (FlushEpochPhase::Flushing { req_id }) {
        (s, Seq::empty())
    } else {
        let out = make_completions(s.device_id, s.active.epoch, s.active.waiters, result);
        let base_ok_epochs = if result == UpstreamResult::Ok {
            s.flush_completed_ok_epochs.insert(s.active.epoch)
        } else {
            s.flush_completed_ok_epochs
        };
        let base_failed = if result == UpstreamResult::Ok {
            s.failed_epochs
        } else {
            s.failed_epochs.insert(s.active.epoch, result)
        };
        let retired1 = s.retired_epochs.insert(s.active.epoch);
        let completed1 = s.completed_flushes_total + s.active.waiters.len();

        match s.next_epoch_id {
            Some(fresh_epoch) => {
                let new_next_epoch_id: Option<u64> = if fresh_epoch == u64::MAX {
                    None
                } else {
                    Some((fresh_epoch + 1) as u64)
                };
                let s1 = FlushGroupState {
                    active: s.next,
                    next: empty_epoch(fresh_epoch as nat),
                    next_epoch_id: new_next_epoch_id,
                    next_exhausted: false,
                    completed_flushes_total: completed1,
                    retired_epochs: retired1,
                    flush_completed_ok_epochs: base_ok_epochs,
                    failed_epochs: base_failed,
                    ..s
                };
                finalize_promoted_active(s1, out)
            }
            None => {
                if s.next.waiters.len() == 0 {
                    let s1 = FlushGroupState {
                        active: empty_epoch(s.active.epoch),
                        epochs_exhausted: true,
                        next_exhausted: true,
                        completed_flushes_total: completed1,
                        retired_epochs: retired1,
                        flush_completed_ok_epochs: base_ok_epochs,
                        failed_epochs: base_failed,
                        ..s
                    };
                    (s1, out)
                } else {
                    // Matches `flush_group.rs:676-678`: sentinel `next.epoch == 0`
                    // with `next_exhausted == true` blocks any late arrivals.
                    let s1 = FlushGroupState {
                        active: s.next,
                        next: empty_epoch(0),
                        next_exhausted: true,
                        completed_flushes_total: completed1,
                        retired_epochs: retired1,
                        flush_completed_ok_epochs: base_ok_epochs,
                        failed_epochs: base_failed,
                        ..s
                    };
                    finalize_promoted_active(s1, out)
                }
            }
        }
    }
}

pub open spec fn finalize_promoted_active(
    s: FlushGroupState,
    out: Seq<FlushCompletion>,
) -> (FlushGroupState, Seq<FlushCompletion>) {
    if s.active.waiters.len() == 0 {
        (FlushGroupState { active: empty_epoch(s.active.epoch), ..s }, out)
    } else if s.active.covered_writes.len() > 0 {
        (
            FlushGroupState {
                active: FlushEpoch { phase: FlushEpochPhase::WaitingForWrites, ..s.active },
                ..s
            },
            out,
        )
    } else if s.active.write_error != UpstreamResult::Ok {
        let err = s.active.write_error;
        let aborted = make_completions(s.device_id, s.active.epoch, s.active.waiters, err);
        let cleared = FlushGroupState {
            active: empty_epoch(s.active.epoch),
            completed_flushes_total: s.completed_flushes_total + s.active.waiters.len(),
            retired_epochs: s.retired_epochs.insert(s.active.epoch),
            failed_epochs: s.failed_epochs.insert(s.active.epoch, err),
            ..s
        };
        (advance_epoch_ids(cleared), out.add(aborted))
    } else {
        (
            FlushGroupState {
                active: FlushEpoch { phase: FlushEpochPhase::Collecting, ..s.active },
                ..s
            },
            out,
        )
    }
}

/// Mirrors `DeviceFlushGroup::fail_all` (`flush_group.rs:583-596`).
/// Environment assumption: in production only invoked on `DeviceState::Failed`,
/// so tokens moved into ghost `cleared_toks` do not subsequently complete upstream.
pub open spec fn spec_fail_all(
    s: FlushGroupState,
    error: UpstreamResult,
) -> (FlushGroupState, Seq<FlushCompletion>) {
    let effective = match error {
        UpstreamResult::Ok => UpstreamResult::IoError,
        other => other,
    };
    let out_a = make_completions(s.device_id, s.active.epoch, s.active.waiters, effective);
    let out_n = make_completions(s.device_id, s.next.epoch, s.next.waiters, effective);
    let r1 = if s.active.waiters.len() > 0 {
        s.retired_epochs.insert(s.active.epoch)
    } else {
        s.retired_epochs
    };
    let r2 = if s.next.waiters.len() > 0 {
        r1.insert(s.next.epoch)
    } else {
        r1
    };
    let f1 = if s.active.waiters.len() > 0 {
        s.failed_epochs.insert(s.active.epoch, effective)
    } else {
        s.failed_epochs
    };
    let f2 = if s.next.waiters.len() > 0 {
        f1.insert(s.next.epoch, effective)
    } else {
        f1
    };
    let cleared = FlushGroupState {
        in_flight_tok: Map::empty(),
        cleared_toks: s.cleared_toks.union(in_flight_tok_set(s.in_flight_tok)),
        active: empty_epoch(s.active.epoch),
        next: empty_epoch(s.next.epoch),
        completed_flushes_total: s.completed_flushes_total + s.active.waiters.len() + s.next.waiters.len(),
        retired_epochs: r2,
        failed_epochs: f2,
        ..s
    };
    (advance_epoch_ids(cleared), out_a.add(out_n))
}

/// Mirrors `DeviceFlushGroup::reset` (`flush_group.rs:604-607`).
pub open spec fn spec_reset(s: FlushGroupState) -> (FlushGroupState, Seq<FlushCompletion>) {
    spec_fail_all(s, UpstreamResult::IoError)
}

// --- Flush group-commit proofs ---

proof fn lemma_in_flight_tok_set_len(m: Map<nat, nat>)
    requires
        forall|r1: nat, r2: nat| #![auto]
            m.contains_key(r1) && m.contains_key(r2) && r1 != r2 ==> m[r1] != m[r2],
    ensures
        in_flight_tok_set(m).len() == m.dom().len(),
    decreases m.dom().len(),
{
    if m.dom().len() == 0 {
        assert(in_flight_tok_set(m) =~= Set::<nat>::empty());
    } else {
        let r = m.dom().choose();
        let m2 = m.remove(r);
        assert(m2.dom() =~= m.dom().remove(r));
        assert(in_flight_tok_set(m) =~= in_flight_tok_set(m2).insert(m[r])) by {
            assert forall|tok: nat| #![auto]
                in_flight_tok_set(m).contains(tok)
                    == in_flight_tok_set(m2).insert(m[r]).contains(tok) by {
                if in_flight_tok_set(m).contains(tok) {
                    let k = choose|k: nat| #![auto] m.contains_key(k) && m[k] == tok;
                    if k != r {
                        assert(m2.contains_key(k) && m2[k] == tok);
                    }
                } else if in_flight_tok_set(m2).contains(tok) {
                    let k = choose|k: nat| #![auto] m2.contains_key(k) && m2[k] == tok;
                    assert(m.contains_key(k) && m[k] == tok);
                } else if tok == m[r] {
                    assert(m.contains_key(r) && m[r] == tok);
                }
            }
        }
        assert(!in_flight_tok_set(m2).contains(m[r])) by {
            if in_flight_tok_set(m2).contains(m[r]) {
                let k = choose|k: nat| #![auto] m2.contains_key(k) && m2[k] == m[r];
                assert(k != r && m[k] == m[r]);
            }
        }
        lemma_in_flight_tok_set_len(m2);
    }
}

proof fn lemma_waiters_no_dups_push(ws: Seq<FlushWaiter>, w: FlushWaiter)
    requires
        waiters_no_dups(ws),
        !ws.contains(w),
    ensures
        waiters_no_dups(ws.push(w)),
{
    reveal(waiters_no_dups);
    assert forall|i: int, j: int|
        0 <= i < ws.push(w).len() && 0 <= j < ws.push(w).len() && i != j
        implies ws.push(w)[i] != ws.push(w)[j] by {
        if i < ws.len() && j < ws.len() {
        } else if i < ws.len() && j == ws.len() {
            assert(ws.push(w)[j] == w);
            assert(ws.contains(ws[i]));
        } else if j < ws.len() && i == ws.len() {
            assert(ws.push(w)[i] == w);
            assert(ws.contains(ws[j]));
        }
    }
}

pub proof fn lemma_flush_new_inv(device_id: nat)
    ensures
        flush_group_inv(spec_flush_new(device_id)),
{
    reveal(waiters_no_dups);
}

pub proof fn lemma_track_write_preserves_inv(s: FlushGroupState, req_id: nat)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_track_write(s, req_id).0),
{
    let (s2, res) = spec_track_write(s, req_id);
    if res is Ok {
        assert(s2.in_flight_tok.dom() =~= s.in_flight_tok.dom().insert(req_id));
        assert(s2.in_flight_tok.dom().len() == s.in_flight_tok.dom().len() + 1);
        assert(!s.active.covered_writes.contains(req_id));
        assert(!s.next.covered_writes.contains(req_id));
        assert forall|r: nat| #![auto] s2.active.covered_writes.contains(r)
            implies s2.active.covered_toks.contains(s2.in_flight_tok[r]) by {
            assert(r != req_id);
            assert(s2.in_flight_tok[r] == s.in_flight_tok[r]);
        }
        assert forall|tok: nat| #![auto] s2.active.covered_toks.contains(tok)
            implies exists|r: nat| #![auto] s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok by {
            let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == tok;
            assert(r != req_id);
            assert(s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
        }
        assert forall|r: nat| #![auto] s2.next.covered_writes.contains(r)
            implies s2.next.covered_toks.contains(s2.in_flight_tok[r]) by {
            assert(r != req_id);
            assert(s2.in_flight_tok[r] == s.in_flight_tok[r]);
        }
        assert forall|tok: nat| #![auto] s2.next.covered_toks.contains(tok)
            implies exists|r: nat| #![auto] s2.next.covered_writes.contains(r) && s2.in_flight_tok[r] == tok by {
            let r = choose|r: nat| #![auto] s.next.covered_writes.contains(r) && s.in_flight_tok[r] == tok;
            assert(r != req_id);
            assert(s2.next.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
        }
    }
}

pub proof fn lemma_enqueue_flush_preserves_inv(s: FlushGroupState, w: FlushWaiter)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_enqueue_flush(s, w).0),
{
    let (s2, res) = spec_enqueue_flush(s, w);
    if res is Ok {
        let snap_toks = in_flight_tok_set(s.in_flight_tok);
        assert forall|tok: nat| #![auto] snap_toks.contains(tok)
            implies exists|r: nat| #![auto] s.in_flight_tok.dom().contains(r) && s.in_flight_tok[r] == tok by {
            let r = choose|r: nat| #![auto] s.in_flight_tok.contains_key(r) && s.in_flight_tok[r] == tok;
            assert(s.in_flight_tok.dom().contains(r) && s.in_flight_tok[r] == tok);
        }
        if epoch_is_flushing(s.active) {
            lemma_waiters_no_dups_push(s.next.waiters, w);
            assert(s2.next.covered_writes.disjoint(s2.active.covered_writes));
            assert(s2.next.covered_toks.disjoint(s2.active.covered_toks));
            assert forall|r: nat| #![auto] s2.next.covered_writes.contains(r)
                implies s2.next.covered_toks.contains(s2.in_flight_tok[r]) by {
                if s.in_flight_tok.dom().contains(r) {
                    assert(snap_toks.contains(s.in_flight_tok[r]));
                }
            }
            assert forall|tok: nat| #![auto] s2.next.covered_toks.contains(tok)
                implies exists|r: nat| #![auto] s2.next.covered_writes.contains(r) && s2.in_flight_tok[r] == tok by {
                if snap_toks.contains(tok) {
                    let r = choose|r: nat| #![auto] s.in_flight_tok.contains_key(r) && s.in_flight_tok[r] == tok;
                    assert(s2.next.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
                } else {
                    let r = choose|r: nat| #![auto] s.next.covered_writes.contains(r) && s.in_flight_tok[r] == tok;
                    assert(s2.next.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
                }
            }
            assert(s2.waiter_arrival_toks[w].subset_of(s2.next.ever_toks));
        } else {
            lemma_waiters_no_dups_push(s.active.waiters, w);
            assert forall|r: nat| #![auto] s2.active.covered_writes.contains(r)
                implies s2.active.covered_toks.contains(s2.in_flight_tok[r]) by {
                if s.in_flight_tok.dom().contains(r) {
                    assert(snap_toks.contains(s.in_flight_tok[r]));
                }
            }
            assert forall|tok: nat| #![auto] s2.active.covered_toks.contains(tok)
                implies exists|r: nat| #![auto] s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok by {
                if snap_toks.contains(tok) {
                    let r = choose|r: nat| #![auto] s.in_flight_tok.contains_key(r) && s.in_flight_tok[r] == tok;
                    assert(s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
                } else {
                    let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == tok;
                    assert(s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok);
                }
            }
            if s2.active.covered_writes.len() == 0 {
                assert(s.active.covered_writes.subset_of(s2.active.covered_writes));
                vstd::set_lib::lemma_len_subset(s.active.covered_writes, s2.active.covered_writes);
                assert(s.active.covered_writes.len() == 0);
                assert(s2.active.covered_writes =~= Set::<nat>::empty());
                assert(s2.active.covered_toks =~= Set::<nat>::empty()) by {
                    assert forall|tok: nat| !s2.active.covered_toks.contains(tok) by {
                        if s2.active.covered_toks.contains(tok) {
                            let r = choose|r: nat| #![auto] s2.active.covered_writes.contains(r) && s2.in_flight_tok[r] == tok;
                            assert(s2.active.covered_writes.len() > 0);
                        }
                    }
                }
            } else {
                assert(s2.active.covered_toks.len() > 0) by {
                    let r = s2.active.covered_writes.choose();
                    assert(s2.active.covered_writes.contains(r));
                    assert(s2.active.covered_toks.contains(s2.in_flight_tok[r]));
                }
            }
            assert(s2.waiter_arrival_toks[w].subset_of(s2.active.ever_toks));
        }
    }
}

/// Late-flush isolation theorem: a guest flush arriving while `active` is
/// `Flushing(req_id)` enters `next` strictly (`next.epoch > active.epoch`),
/// never completes `Ok` on the active flush, and does not complete at all
/// when `next.write_error == Ok`.
pub proof fn lemma_late_flush_isolated_in_next(
    s: FlushGroupState,
    w: FlushWaiter,
    in_flight_flush_req: nat,
)
    requires
        flush_group_inv(s),
        s.active.phase == (FlushEpochPhase::Flushing { req_id: in_flight_flush_req }),
        w.agent_id > 0,
        !waiter_in_seq(s.active.waiters, w),
        !waiter_in_seq(s.next.waiters, w),
        !s.next_exhausted,
    ensures
        ({
            let (s2, res) = spec_enqueue_flush(s, w);
            &&& res == Ok(s.next.epoch)
            &&& s.next.epoch > s.active.epoch
            &&& s2.active == s.active
            &&& !waiter_in_seq(s2.active.waiters, w)
            &&& waiter_in_seq(s2.next.waiters, w)
            &&& s2.late_queued_flushes_total == s.late_queued_flushes_total + 1
            &&& ({
                let (s3, comps) = spec_on_flush_completion(s2, in_flight_flush_req, UpstreamResult::Ok);
                &&& (forall|i: int| #![auto] 0 <= i < comps.len() && comps[i].waiter == w
                    ==> comps[i].result != UpstreamResult::Ok)
                &&& (s.next.write_error == UpstreamResult::Ok
                    ==> (forall|i: int| #![auto] 0 <= i < comps.len() ==> comps[i].waiter != w)
                        && s3.active.waiters.contains(w))
            })
        }),
{
    let (s2, res) = spec_enqueue_flush(s, w);
    assert(s2.next.waiters[s.next.waiters.len() as int] == w);
    assert(waiter_in_seq(s2.next.waiters, w));
    let (s3, comps) = spec_on_flush_completion(s2, in_flight_flush_req, UpstreamResult::Ok);
    assert forall|i: int| #![auto] 0 <= i < comps.len() && comps[i].waiter == w
        implies comps[i].result != UpstreamResult::Ok by {
        if i < s2.active.waiters.len() {
            assert(comps[i].waiter == s2.active.waiters[i]);
            assert(s2.active.waiters.contains(comps[i].waiter));
            assert(false);
        } else {
            assert(s2.next.covered_writes.len() == 0 && s2.next.write_error != UpstreamResult::Ok);
            assert(comps[i].result == s2.next.write_error);
        }
    }
    if s.next.write_error == UpstreamResult::Ok {
        assert forall|i: int| #![auto] 0 <= i < comps.len() implies comps[i].waiter != w by {
            if i < s2.active.waiters.len() {
                assert(comps[i].waiter == s2.active.waiters[i]);
                assert(s2.active.waiters.contains(comps[i].waiter));
            } else {
                assert(s2.next.write_error != UpstreamResult::Ok);
            }
        }
        assert(s3.active.waiters.contains(w));
    }
}

pub proof fn lemma_epoch_exhausted_no_wrap(s: FlushGroupState, w: FlushWaiter)
    requires
        flush_group_inv(s),
        w.agent_id > 0,
        !waiter_in_seq(s.active.waiters, w),
        !waiter_in_seq(s.next.waiters, w),
        epoch_is_flushing(s.active) ==> s.next_exhausted,
        !epoch_is_flushing(s.active) ==> s.epochs_exhausted,
    ensures
        spec_enqueue_flush(s, w) == (s, Err(FlushGroupError::EpochExhausted)),
{
}

pub proof fn lemma_mark_flush_issued_preserves_inv(s: FlushGroupState, req_id: nat)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_mark_flush_issued(s, req_id).0),
{
}

pub proof fn lemma_mark_flush_issued_requires_all_writes_ok(s: FlushGroupState, req_id: nat)
    requires
        flush_group_inv(s),
        spec_mark_flush_issued(s, req_id).1 is Ok,
    ensures
        s.active.phase == FlushEpochPhase::Collecting,
        s.active.covered_writes.len() == 0,
        s.active.write_error == UpstreamResult::Ok,
        forall|i: int, tok: nat|
            0 <= i < s.active.waiters.len()
                && s.waiter_arrival_toks[s.active.waiters[i]].contains(tok)
                ==> s.completed_ok_toks.contains(tok),
        spec_mark_flush_issued(s, req_id).0.flush_issued_after_writes.contains(s.active.epoch),
{
    assert forall|i: int, tok: nat|
        0 <= i < s.active.waiters.len()
            && s.waiter_arrival_toks[s.active.waiters[i]].contains(tok)
        implies s.completed_ok_toks.contains(tok) by {
        let w = s.active.waiters[i];
        assert(s.active.ever_toks.contains(tok));
        assert(!s.active.covered_toks.contains(tok));
    }
}

proof fn lemma_advance_epoch_ids_preserves_inv(s: FlushGroupState)
    requires
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r) ==> s.in_flight_tok[r] < s.next_write_tok),
        (forall|r1: nat, r2: nat| #![auto]
            s.in_flight_tok.contains_key(r1) && s.in_flight_tok.contains_key(r2) && r1 != r2
                ==> s.in_flight_tok[r1] != s.in_flight_tok[r2]),
        s.completed_ok_toks.disjoint(s.completed_err_toks.dom()),
        s.cleared_toks.disjoint(s.completed_ok_toks),
        s.cleared_toks.disjoint(s.completed_err_toks.dom()),
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
            ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
                && !s.completed_err_toks.contains_key(s.in_flight_tok[r])
                && !s.cleared_toks.contains(s.in_flight_tok[r])),
        (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.cleared_toks.contains(tok) ==> tok < s.next_write_tok),
        epoch_is_empty(s.active),
        epoch_is_empty(s.next),
        s.tracked_writes_total
            == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_toks.len(),
        s.enqueued_flushes_total == s.completed_flushes_total,
        s.active.epoch <= u64::MAX as nat,
        s.next.epoch <= u64::MAX as nat,
        (!s.next_exhausted ==> s.active.epoch < s.next.epoch),
        match s.next_epoch_id {
            Some(id) => !s.next_exhausted && s.next.epoch < id as nat && id as nat <= u64::MAX as nat,
            None => s.next_exhausted || s.next.epoch == u64::MAX as nat,
        },
        (forall|e: nat| #![auto] s.retired_epochs.contains(e) ==> match s.next_epoch_id {
            Some(id) => e < id as nat,
            None => e <= u64::MAX as nat,
        }),
        (forall|e: nat| #![auto] s.flush_issued_after_writes.contains(e) ==> match s.next_epoch_id {
            Some(id) => e < id as nat,
            None => e <= u64::MAX as nat,
        }),
        (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e)),
        (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e)),
        s.flush_completed_ok_epochs.disjoint(s.failed_epochs.dom()),
    ensures
        flush_group_inv(advance_epoch_ids(s)),
{
    reveal(waiters_no_dups);
}

proof fn lemma_finalize_promoted_preserves_inv(s: FlushGroupState, out: Seq<FlushCompletion>)
    requires
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r) ==> s.in_flight_tok[r] < s.next_write_tok),
        (forall|r1: nat, r2: nat| #![auto]
            s.in_flight_tok.contains_key(r1) && s.in_flight_tok.contains_key(r2) && r1 != r2
                ==> s.in_flight_tok[r1] != s.in_flight_tok[r2]),
        s.completed_ok_toks.disjoint(s.completed_err_toks.dom()),
        s.cleared_toks.disjoint(s.completed_ok_toks),
        s.cleared_toks.disjoint(s.completed_err_toks.dom()),
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
            ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
                && !s.completed_err_toks.contains_key(s.in_flight_tok[r])
                && !s.cleared_toks.contains(s.in_flight_tok[r])),
        (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.cleared_toks.contains(tok) ==> tok < s.next_write_tok),
        waiters_no_dups(s.active.waiters),
        (forall|i: int| #![auto] 0 <= i < s.active.waiters.len() ==> s.active.waiters[i].agent_id > 0),
        epoch_toks_match(s.active, s.in_flight_tok, s.next_write_tok),
        epoch_is_empty(s.next),
        !epoch_is_flushing(s.active),
        (s.active.waiters.len() == 0 ==> s.active.covered_writes == Set::<nat>::empty()),
        s.tracked_writes_total
            == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_toks.len(),
        s.enqueued_flushes_total == s.active.waiters.len() + s.completed_flushes_total,
        s.active.epoch <= u64::MAX as nat,
        s.next.epoch <= u64::MAX as nat,
        !s.epochs_exhausted,
        (forall|e: nat| s.retired_epochs.contains(e) ==> e < s.active.epoch),
        (!s.next_exhausted ==> s.active.epoch < s.next.epoch),
        match s.next_epoch_id {
            Some(id) => !s.next_exhausted && s.next.epoch < id as nat && id as nat <= u64::MAX as nat,
            None => s.next_exhausted || s.next.epoch == u64::MAX as nat,
        },
        (s.next_exhausted ==> s.next_epoch_id.is_none()),
        (forall|tok: nat| #![auto] s.active.ever_toks.contains(tok) && !s.active.covered_toks.contains(tok)
            ==> s.completed_ok_toks.contains(tok) || s.completed_err_toks.contains_key(tok)),
        (s.active.write_error == UpstreamResult::Ok ==> forall|tok: nat| #![auto]
            s.active.ever_toks.contains(tok) && !s.active.covered_toks.contains(tok)
                ==> s.completed_ok_toks.contains(tok)),
        (forall|i: int| 0 <= i < s.active.waiters.len() ==> {
            let w = #[trigger] s.active.waiters[i];
            &&& s.waiter_arrival_toks.contains_key(w)
            &&& s.waiter_arrival_toks[w].subset_of(s.active.ever_toks)
            &&& s.waiter_epoch.contains_key(w)
            &&& s.waiter_epoch[w] == s.active.epoch
            &&& s.waiter_arrival_step.contains_key(w)
            &&& s.waiter_arrival_step[w] < s.step_seq
        }),
        !s.retired_epochs.contains(s.active.epoch),
        !s.flush_issued_after_writes.contains(s.active.epoch),
        (forall|e: nat| s.flush_issued_after_writes.contains(e) ==> e < s.active.epoch),
        (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e)),
        (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e)),
        s.flush_completed_ok_epochs.disjoint(s.failed_epochs.dom()),
    ensures
        flush_group_inv(finalize_promoted_active(s, out).0),
{
    reveal(waiters_no_dups);
    if s.active.waiters.len() == 0 {
    } else if s.active.covered_writes.len() > 0 {
        assert(s.active.covered_toks.len() > 0) by {
            let r = s.active.covered_writes.choose();
            assert(s.active.covered_writes.contains(r));
            assert(s.active.covered_toks.contains(s.in_flight_tok[r]));
        }
    } else if s.active.write_error != UpstreamResult::Ok {
        let err = s.active.write_error;
        let cleared = FlushGroupState {
            active: empty_epoch(s.active.epoch),
            completed_flushes_total: s.completed_flushes_total + s.active.waiters.len(),
            retired_epochs: s.retired_epochs.insert(s.active.epoch),
            failed_epochs: s.failed_epochs.insert(s.active.epoch, err),
            ..s
        };
        lemma_advance_epoch_ids_preserves_inv(cleared);
    } else {
        assert(s.active.covered_writes =~= Set::<nat>::empty());
        assert(s.active.covered_toks =~= Set::<nat>::empty()) by {
            assert forall|tok: nat| !s.active.covered_toks.contains(tok) by {
                if s.active.covered_toks.contains(tok) {
                    let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == tok;
                    assert(s.active.covered_writes.len() > 0);
                }
            }
        }
    }
}

#[verifier::spinoff_prover]
pub proof fn lemma_on_write_completion_preserves_inv(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_on_write_completion(s, req_id, result).0),
{
    if s.in_flight_tok.contains_key(req_id) {
        let tok = s.in_flight_tok[req_id];
        let new_in_flight = s.in_flight_tok.remove(req_id);
        assert(new_in_flight.dom() =~= s.in_flight_tok.dom().remove(req_id));
        assert(new_in_flight.dom().len() + 1 == s.in_flight_tok.dom().len());
        if s.active.covered_writes.contains(req_id) {
            let new_cov = s.active.covered_writes.remove(req_id);
            let new_cov_toks = s.active.covered_toks.remove(tok);
            let new_werr = merge_upstream_result(s.active.write_error, result);
            assert(s.active.covered_toks.contains(tok));
            assert(forall|r: nat| #![auto] new_cov.contains(r) ==> s.in_flight_tok[r] != tok);
            assert forall|t: nat| #![auto] new_cov_toks.contains(t)
                implies exists|r: nat| #![auto] new_cov.contains(r) && new_in_flight[r] == t by {
                assert(s.active.covered_toks.contains(t) && t != tok);
                let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == t;
                assert(r != req_id);
                assert(new_cov.contains(r) && new_in_flight[r] == t);
            }
            if new_cov.len() == 0 && !epoch_is_flushing(s.active) && s.active.waiters.len() > 0 {
                if new_werr != UpstreamResult::Ok {
                    let cleared = FlushGroupState {
                        active: empty_epoch(s.active.epoch),
                        completed_flushes_total: s.completed_flushes_total + s.active.waiters.len(),
                        retired_epochs: s.retired_epochs.insert(s.active.epoch),
                        failed_epochs: s.failed_epochs.insert(s.active.epoch, new_werr),
                        in_flight_tok: new_in_flight,
                        completed_writes_total: s.completed_writes_total + 1,
                        completed_ok_toks: if result == UpstreamResult::Ok {
                            s.completed_ok_toks.insert(tok)
                        } else {
                            s.completed_ok_toks
                        },
                        completed_err_toks: if result == UpstreamResult::Ok {
                            s.completed_err_toks
                        } else {
                            s.completed_err_toks.insert(tok, result)
                        },
                        ..s
                    };
                    reveal(waiters_no_dups);
                    lemma_advance_epoch_ids_preserves_inv(cleared);
                } else {
                    assert(new_cov =~= Set::<nat>::empty());
                    assert(new_cov_toks =~= Set::<nat>::empty());
                }
            } else {
                assert(s.active.phase == FlushEpochPhase::WaitingForWrites);
                assert(new_cov.len() > 0);
                assert(new_cov_toks.len() > 0) by {
                    let r = new_cov.choose();
                    assert(new_cov.contains(r));
                    assert(new_cov_toks.contains(new_in_flight[r]));
                }
            }
        } else if s.next.covered_writes.contains(req_id) {
            let new_cov = s.next.covered_writes.remove(req_id);
            let new_cov_toks = s.next.covered_toks.remove(tok);
            assert(s.next.covered_toks.contains(tok));
            assert(forall|r: nat| #![auto] new_cov.contains(r) ==> s.in_flight_tok[r] != tok);
            assert forall|t: nat| #![auto] new_cov_toks.contains(t)
                implies exists|r: nat| #![auto] new_cov.contains(r) && new_in_flight[r] == t by {
                assert(s.next.covered_toks.contains(t) && t != tok);
                let r = choose|r: nat| #![auto] s.next.covered_writes.contains(r) && s.in_flight_tok[r] == t;
                assert(r != req_id);
                assert(new_cov.contains(r) && new_in_flight[r] == t);
            }
            if new_cov.len() > 0 {
                assert(new_cov_toks.len() > 0) by {
                    let r = new_cov.choose();
                    assert(new_cov.contains(r));
                    assert(new_cov_toks.contains(new_in_flight[r]));
                }
            }
        } else {
            assert forall|t: nat| #![auto] s.active.covered_toks.contains(t)
                implies exists|r: nat| #![auto] s.active.covered_writes.contains(r) && new_in_flight[r] == t by {
                let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == t;
                assert(r != req_id);
                assert(s.active.covered_writes.contains(r) && new_in_flight[r] == t);
            }
            assert forall|t: nat| #![auto] s.next.covered_toks.contains(t)
                implies exists|r: nat| #![auto] s.next.covered_writes.contains(r) && new_in_flight[r] == t by {
                let r = choose|r: nat| #![auto] s.next.covered_writes.contains(r) && s.in_flight_tok[r] == t;
                assert(r != req_id);
                assert(s.next.covered_writes.contains(r) && new_in_flight[r] == t);
            }
        }
    }
}

pub proof fn lemma_on_flush_completion_preserves_inv(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_on_flush_completion(s, req_id, result).0),
{
    let (s2, out) = spec_on_flush_completion(s, req_id, result);
    if s.active.phase == (FlushEpochPhase::Flushing { req_id }) {
        let base_ok_epochs = if result == UpstreamResult::Ok {
            s.flush_completed_ok_epochs.insert(s.active.epoch)
        } else {
            s.flush_completed_ok_epochs
        };
        let base_failed = if result == UpstreamResult::Ok {
            s.failed_epochs
        } else {
            s.failed_epochs.insert(s.active.epoch, result)
        };
        let retired1 = s.retired_epochs.insert(s.active.epoch);
        let completed1 = s.completed_flushes_total + s.active.waiters.len();
        match s.next_epoch_id {
            Some(fresh_epoch) => {
                let new_next_epoch_id: Option<u64> = if fresh_epoch == u64::MAX {
                    None
                } else {
                    Some((fresh_epoch + 1) as u64)
                };
                let s1 = FlushGroupState {
                    active: s.next,
                    next: empty_epoch(fresh_epoch as nat),
                    next_epoch_id: new_next_epoch_id,
                    next_exhausted: false,
                    completed_flushes_total: completed1,
                    retired_epochs: retired1,
                    flush_completed_ok_epochs: base_ok_epochs,
                    failed_epochs: base_failed,
                    ..s
                };
                reveal(waiters_no_dups);
                lemma_finalize_promoted_preserves_inv(
                    s1,
                    make_completions(s.device_id, s.active.epoch, s.active.waiters, result),
                );
            }
            None => {
                if s.next.waiters.len() == 0 {
                    reveal(waiters_no_dups);
                } else {
                    let s1 = FlushGroupState {
                        active: s.next,
                        next: empty_epoch(0),
                        next_exhausted: true,
                        completed_flushes_total: completed1,
                        retired_epochs: retired1,
                        flush_completed_ok_epochs: base_ok_epochs,
                        failed_epochs: base_failed,
                        ..s
                    };
                    reveal(waiters_no_dups);
                    lemma_finalize_promoted_preserves_inv(
                        s1,
                        make_completions(s.device_id, s.active.epoch, s.active.waiters, result),
                    );
                }
            }
        }
    }
}

pub proof fn lemma_fail_all_preserves_inv(s: FlushGroupState, err: UpstreamResult)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_fail_all(s, err).0),
        spec_fail_all(s, err).0.active.waiters.len() == 0,
        spec_fail_all(s, err).0.next.waiters.len() == 0,
        spec_fail_all(s, err).1.len() == s.active.waiters.len() + s.next.waiters.len(),
        forall|i: int| #![auto] 0 <= i < spec_fail_all(s, err).1.len()
            ==> spec_fail_all(s, err).1[i].result != UpstreamResult::Ok
                && spec_fail_all(s, err).0.failed_epochs.contains_key(spec_fail_all(s, err).1[i].epoch),
{
    let effective = match err {
        UpstreamResult::Ok => UpstreamResult::IoError,
        other => other,
    };
    let dropped = in_flight_tok_set(s.in_flight_tok);
    assert(dropped.disjoint(s.cleared_toks)) by {
        assert forall|tok: nat| #![auto] !(dropped.contains(tok) && s.cleared_toks.contains(tok)) by {
            if dropped.contains(tok) {
                let r = choose|r: nat| #![auto] s.in_flight_tok.contains_key(r) && s.in_flight_tok[r] == tok;
                assert(!s.cleared_toks.contains(s.in_flight_tok[r]));
            }
        }
    }
    lemma_in_flight_tok_set_len(s.in_flight_tok);
    assert(s.cleared_toks.union(dropped).len() == s.cleared_toks.len() + dropped.len()) by {
        vstd::set_lib::lemma_set_disjoint_lens(s.cleared_toks, dropped);
    }
    let r1 = if s.active.waiters.len() > 0 {
        s.retired_epochs.insert(s.active.epoch)
    } else {
        s.retired_epochs
    };
    let r2 = if s.next.waiters.len() > 0 {
        r1.insert(s.next.epoch)
    } else {
        r1
    };
    let f1 = if s.active.waiters.len() > 0 {
        s.failed_epochs.insert(s.active.epoch, effective)
    } else {
        s.failed_epochs
    };
    let f2 = if s.next.waiters.len() > 0 {
        f1.insert(s.next.epoch, effective)
    } else {
        f1
    };
    let cleared = FlushGroupState {
        in_flight_tok: Map::empty(),
        cleared_toks: s.cleared_toks.union(dropped),
        active: empty_epoch(s.active.epoch),
        next: empty_epoch(s.next.epoch),
        completed_flushes_total: s.completed_flushes_total + s.active.waiters.len() + s.next.waiters.len(),
        retired_epochs: r2,
        failed_epochs: f2,
        ..s
    };
    reveal(waiters_no_dups);
    lemma_advance_epoch_ids_preserves_inv(cleared);
    let (s2, comps) = spec_fail_all(s, err);
    assert forall|i: int| #![auto] 0 <= i < comps.len()
        implies comps[i].result != UpstreamResult::Ok
            && s2.failed_epochs.contains_key(comps[i].epoch) by {
        assert(effective != UpstreamResult::Ok);
        if i < s.active.waiters.len() {
            assert(comps[i].epoch == s.active.epoch);
            assert(s2.failed_epochs.contains_key(s.active.epoch));
        } else {
            assert(comps[i].epoch == s.next.epoch);
            assert(s2.failed_epochs.contains_key(s.next.epoch));
        }
    }
}

pub proof fn lemma_reset_preserves_inv(s: FlushGroupState)
    requires
        flush_group_inv(s),
    ensures
        flush_group_inv(spec_reset(s).0),
        spec_reset(s).0.active.waiters.len() == 0,
        spec_reset(s).0.next.waiters.len() == 0,
        forall|i: int| #![auto] 0 <= i < spec_reset(s).1.len()
            ==> spec_reset(s).1[i].result == UpstreamResult::IoError
                && spec_reset(s).0.failed_epochs.contains_key(spec_reset(s).1[i].epoch),
{
    lemma_fail_all_preserves_inv(s, UpstreamResult::IoError);
}

pub proof fn lemma_flush_completion_soundness(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
)
    requires
        flush_group_inv(s),
    ensures
        ({
            let (s2, comps) = spec_on_flush_completion(s, req_id, result);
            &&& (forall|i: int| #![auto] 0 <= i < comps.len()
                ==> ok_completion_justified(s2, comps[i])
                    || (comps[i].result != UpstreamResult::Ok
                        && s2.failed_epochs.contains_key(comps[i].epoch)))
            &&& (result != UpstreamResult::Ok
                && s.active.phase == (FlushEpochPhase::Flushing { req_id })
                ==> comps.len() >= s.active.waiters.len()
                    && (forall|i: int| #![auto] 0 <= i < comps.len()
                        ==> comps[i].result != UpstreamResult::Ok
                            && s2.failed_epochs.contains_key(comps[i].epoch)))
        }),
{
    let (s2, comps) = spec_on_flush_completion(s, req_id, result);
    if s.active.phase == (FlushEpochPhase::Flushing { req_id }) {
        if result == UpstreamResult::Ok {
            assert forall|i: int| #![auto] 0 <= i < comps.len()
                implies ok_completion_justified(s2, comps[i])
                    || (comps[i].result != UpstreamResult::Ok
                        && s2.failed_epochs.contains_key(comps[i].epoch)) by {
                if i < s.active.waiters.len() {
                    let w = s.active.waiters[i];
                    assert(comps[i].waiter == w && comps[i].epoch == s.active.epoch);
                    assert forall|tok: nat| #![auto] s2.waiter_arrival_toks[w].contains(tok)
                        implies s2.completed_ok_toks.contains(tok) by {
                        assert(s.active.ever_toks.contains(tok));
                        assert(!s.active.covered_toks.contains(tok));
                    }
                    assert(s2.waiter_arrival_step[w] < s2.flush_issue_step[s.active.epoch]);
                    assert(s2.flush_issued_after_writes.contains(s.active.epoch));
                    assert(s2.flush_completed_ok_epochs.contains(s.active.epoch));
                    assert(!s2.failed_epochs.contains_key(s.active.epoch));
                } else {
                    assert(s.next.write_error != UpstreamResult::Ok);
                    assert(comps[i].epoch == s.next.epoch);
                    assert(comps[i].result == s.next.write_error);
                    assert(s2.failed_epochs.contains_key(s.next.epoch));
                }
            }
        } else {
            assert forall|i: int| #![auto] 0 <= i < comps.len()
                implies comps[i].result != UpstreamResult::Ok
                    && s2.failed_epochs.contains_key(comps[i].epoch) by {
                if i < s.active.waiters.len() {
                    assert(comps[i].result == result);
                    assert(comps[i].epoch == s.active.epoch);
                    assert(s2.failed_epochs.contains_key(s.active.epoch));
                } else {
                    assert(s.next.write_error != UpstreamResult::Ok);
                    assert(comps[i].result == s.next.write_error);
                    assert(comps[i].epoch == s.next.epoch);
                    assert(s2.failed_epochs.contains_key(s.next.epoch));
                }
            }
        }
    }
}

pub proof fn lemma_write_error_fans_out_to_all_waiters(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
)
    requires
        flush_group_inv(s),
        s.in_flight_tok.contains_key(req_id),
        s.active.covered_writes.contains(req_id),
        s.active.covered_writes.remove(req_id).len() == 0,
        !epoch_is_flushing(s.active),
        s.active.waiters.len() > 0,
        merge_upstream_result(s.active.write_error, result) != UpstreamResult::Ok,
    ensures
        ({
            let (s2, comps) = spec_on_write_completion(s, req_id, result);
            let err = merge_upstream_result(s.active.write_error, result);
            &&& comps.len() == s.active.waiters.len()
            &&& (forall|i: int| #![auto] 0 <= i < comps.len()
                ==> comps[i].waiter == s.active.waiters[i]
                    && comps[i].epoch == s.active.epoch
                    && comps[i].result == err
                    && comps[i].result != UpstreamResult::Ok
                    && s2.failed_epochs.contains_key(comps[i].epoch))
            &&& s2.issued_flushes_total == s.issued_flushes_total
            &&& s2.active.waiters.len() == 0
            &&& s2.next.waiters.len() == 0
        }),
{
}

/// All transitions exposed by `DeviceFlushGroup`.
pub enum FlushGroupAction {
    TrackWrite { req_id: nat },
    EnqueueFlush { waiter: FlushWaiter },
    MarkFlushIssued { req_id: nat },
    OnWriteCompletion { req_id: nat, result: UpstreamResult },
    OnFlushCompletion { req_id: nat, result: UpstreamResult },
    FailAll { error: UpstreamResult },
    Reset,
}

pub open spec fn flush_group_step(
    s: FlushGroupState,
    act: FlushGroupAction,
) -> (FlushGroupState, Seq<FlushCompletion>) {
    match act {
        FlushGroupAction::TrackWrite { req_id } => (spec_track_write(s, req_id).0, Seq::empty()),
        FlushGroupAction::EnqueueFlush { waiter } => (spec_enqueue_flush(s, waiter).0, Seq::empty()),
        FlushGroupAction::MarkFlushIssued { req_id } => (spec_mark_flush_issued(s, req_id).0, Seq::empty()),
        FlushGroupAction::OnWriteCompletion { req_id, result } => spec_on_write_completion(s, req_id, result),
        FlushGroupAction::OnFlushCompletion { req_id, result } => spec_on_flush_completion(s, req_id, result),
        FlushGroupAction::FailAll { error } => spec_fail_all(s, error),
        FlushGroupAction::Reset => spec_reset(s),
    }
}

pub open spec fn completion_safe(s: FlushGroupState, c: FlushCompletion) -> bool {
    ok_completion_justified(s, c)
        || (c.result != UpstreamResult::Ok && s.failed_epochs.contains_key(c.epoch))
}

pub proof fn lemma_flush_group_step_preserves_inv(s: FlushGroupState, act: FlushGroupAction)
    requires
        flush_group_inv(s),
    ensures
        ({
            let (s2, comps) = flush_group_step(s, act);
            &&& flush_group_inv(s2)
            &&& (forall|i: int| #![auto] 0 <= i < comps.len() ==> completion_safe(s2, comps[i]))
        }),
{
    match act {
        FlushGroupAction::TrackWrite { req_id } => lemma_track_write_preserves_inv(s, req_id),
        FlushGroupAction::EnqueueFlush { waiter } => lemma_enqueue_flush_preserves_inv(s, waiter),
        FlushGroupAction::MarkFlushIssued { req_id } => lemma_mark_flush_issued_preserves_inv(s, req_id),
        FlushGroupAction::OnWriteCompletion { req_id, result } => {
            lemma_on_write_completion_preserves_inv(s, req_id, result);
        }
        FlushGroupAction::OnFlushCompletion { req_id, result } => {
            lemma_on_flush_completion_preserves_inv(s, req_id, result);
            lemma_flush_completion_soundness(s, req_id, result);
        }
        FlushGroupAction::FailAll { error } => lemma_fail_all_preserves_inv(s, error),
        FlushGroupAction::Reset => lemma_reset_preserves_inv(s),
    }
}

pub open spec fn reachable_flush_in(s: FlushGroupState, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        exists|dev: nat| #![auto] s == spec_flush_new(dev)
    } else {
        exists|prev: FlushGroupState, act: FlushGroupAction| #![auto]
            reachable_flush_in(prev, (steps - 1) as nat)
                && s == flush_group_step(prev, act).0
    }
}

pub proof fn lemma_reachable_flush_inv(s: FlushGroupState, steps: nat)
    requires
        reachable_flush_in(s, steps),
    ensures
        flush_group_inv(s),
    decreases steps,
{
    if steps == 0 {
        let dev = choose|dev: nat| #![auto] s == spec_flush_new(dev);
        lemma_flush_new_inv(dev);
    } else {
        let (prev, act) = choose|prev: FlushGroupState, act: FlushGroupAction| #![auto]
            reachable_flush_in(prev, (steps - 1) as nat)
                && s == flush_group_step(prev, act).0;
        lemma_reachable_flush_inv(prev, (steps - 1) as nat);
        lemma_flush_group_step_preserves_inv(prev, act);
    }
}

/// Composed trace-level safety theorem for `DeviceFlushGroup` (`IO06`):
/// for every state `s` reachable from `spec_flush_new` in any number of steps
/// and every action `act`, `flush_group_inv` is preserved and every emitted
/// completion is either `ok_completion_justified` or non-`Ok` with its epoch
/// recorded in `failed_epochs`.
pub proof fn lemma_flush_group_trace_safety(
    s: FlushGroupState,
    steps: nat,
    act: FlushGroupAction,
)
    requires
        reachable_flush_in(s, steps),
    ensures
        ({
            let (s2, comps) = flush_group_step(s, act);
            &&& flush_group_inv(s2)
            &&& (forall|i: int| #![auto] 0 <= i < comps.len() ==> completion_safe(s2, comps[i]))
        }),
{
    lemma_reachable_flush_inv(s, steps);
    lemma_flush_group_step_preserves_inv(s, act);
}

// --- Non-vacuous Flush Group-Commit Witness Traces ---

#[verifier::spinoff_prover]
pub proof fn lemma_witness_multi_write_late_flush_trace()
    ensures
        exists|sf: FlushGroupState, c1: Seq<FlushCompletion>, c2: Seq<FlushCompletion>| #![auto] {
            &&& flush_group_inv(sf)
            &&& sf.active.phase == FlushEpochPhase::Idle
            &&& sf.active.waiters.len() == 0
            &&& sf.next.waiters.len() == 0
            &&& sf.in_flight_tok.dom().len() == 0
            &&& sf.tracked_writes_total == 3
            &&& sf.completed_writes_total == 3
            &&& sf.enqueued_flushes_total == 2
            &&& sf.late_queued_flushes_total == 1
            &&& sf.issued_flushes_total == 2
            &&& sf.completed_flushes_total == 2
            &&& c1.len() == 1
            &&& c1[0].epoch == 1
            &&& c1[0].result == UpstreamResult::Ok
            &&& ok_completion_justified(sf, c1[0])
            &&& c2.len() == 1
            &&& c2[0].epoch == 2
            &&& c2[0].result == UpstreamResult::Ok
            &&& ok_completion_justified(sf, c2[0])
        },
{
    let f1 = FlushWaiter { agent_id: 1, guest_handle: 1001 };
    let f2 = FlushWaiter { agent_id: 2, guest_handle: 2002 };

    let s0 = spec_flush_new(7);
    let (s1, r1) = spec_track_write(s0, 10);
    let (s2, r2) = spec_track_write(s1, 11);
    assert(r1 is Ok && r2 is Ok);
    assert(s2.in_flight_tok.dom() =~= set![10nat, 11nat]);
    assert(s2.in_flight_tok.dom().len() == 2);

    let (s3, ef1) = spec_enqueue_flush(s2, f1);
    assert(ef1 == Ok(1nat));
    assert(s3.active.covered_writes =~= set![10nat, 11nat]);
    assert(s3.active.covered_writes.len() == 2);
    assert(s3.active.phase == FlushEpochPhase::WaitingForWrites);
    assert(in_flight_tok_set(s2.in_flight_tok) =~= set![0nat, 1nat]) by {
        assert forall|t: nat| #![auto] in_flight_tok_set(s2.in_flight_tok).contains(t)
            == (set![0nat, 1nat]).contains(t) by {
            if t == 0 {
                assert(s2.in_flight_tok.contains_key(10) && s2.in_flight_tok[10] == 0);
            } else if t == 1 {
                assert(s2.in_flight_tok.contains_key(11) && s2.in_flight_tok[11] == 1);
            }
        }
    }
    assert(s3.active.covered_toks =~= set![0nat, 1nat]);
    assert(s3.waiter_arrival_toks[f1] =~= set![0nat, 1nat]);

    let (s4, cw1) = spec_on_write_completion(s3, 10, UpstreamResult::Ok);
    assert(cw1.len() == 0);
    assert(s4.active.covered_writes =~= set![11nat]);
    assert(s4.active.covered_toks =~= set![1nat]);
    assert(s4.active.covered_writes.len() == 1);
    assert(s4.active.phase == FlushEpochPhase::WaitingForWrites);

    let (s5, r3) = spec_track_write(s4, 12);
    assert(r3 is Ok);
    assert(s5.in_flight_tok.dom() =~= set![11nat, 12nat]);

    let (s6, cw2) = spec_on_write_completion(s5, 11, UpstreamResult::Ok);
    assert(cw2.len() == 0);
    assert(s6.active.covered_writes =~= Set::<nat>::empty());
    assert(s6.active.covered_writes.len() == 0);
    assert(s6.active.covered_toks =~= Set::<nat>::empty());
    assert(s6.active.phase == FlushEpochPhase::Collecting);

    let (s7, mi1) = spec_mark_flush_issued(s6, 100);
    assert(mi1 == Ok(1nat));
    assert(s7.active.phase == (FlushEpochPhase::Flushing { req_id: 100 }));
    assert(s7.in_flight_tok.dom() =~= set![12nat]);

    let (s8, ef2) = spec_enqueue_flush(s7, f2);
    assert(ef2 == Ok(2nat));
    assert(s8.active.waiters =~= seq![f1]);
    assert(s8.next.waiters =~= seq![f2]);
    assert(s8.next.covered_writes =~= set![12nat]);
    assert(in_flight_tok_set(s7.in_flight_tok) =~= set![2nat]) by {
        assert forall|t: nat| #![auto] in_flight_tok_set(s7.in_flight_tok).contains(t)
            == (set![2nat]).contains(t) by {
            if t == 2 {
                assert(s7.in_flight_tok.contains_key(12) && s7.in_flight_tok[12] == 2);
            }
        }
    }
    assert(s8.next.covered_toks =~= set![2nat]);
    assert(s8.waiter_arrival_toks[f2] =~= set![2nat]);

    let (s9, c1) = spec_on_flush_completion(s8, 100, UpstreamResult::Ok);
    assert(c1.len() == 1);
    assert(c1[0].epoch == 1 && c1[0].waiter == f1 && c1[0].result == UpstreamResult::Ok);
    assert(s9.active.epoch == 2);
    assert(s9.active.waiters =~= seq![f2]);
    assert(s9.active.covered_writes.len() == 1);
    assert(s9.active.phase == FlushEpochPhase::WaitingForWrites);

    let (s10, cw3) = spec_on_write_completion(s9, 12, UpstreamResult::Ok);
    assert(cw3.len() == 0);
    assert(s10.active.covered_writes =~= Set::<nat>::empty());
    assert(s10.active.covered_writes.len() == 0);
    assert(s10.active.phase == FlushEpochPhase::Collecting);

    let (s11, mi2) = spec_mark_flush_issued(s10, 101);
    assert(mi2 == Ok(2nat));

    let (sf, c2) = spec_on_flush_completion(s11, 101, UpstreamResult::Ok);
    assert(c2.len() == 1);
    assert(c2[0].epoch == 2 && c2[0].waiter == f2 && c2[0].result == UpstreamResult::Ok);
    assert(sf.active.phase == FlushEpochPhase::Idle);
    assert(sf.active.waiters.len() == 0 && sf.next.waiters.len() == 0);
    assert(sf.in_flight_tok.dom() =~= Set::<nat>::empty());
    assert(sf.in_flight_tok.dom().len() == 0);

    lemma_flush_new_inv(7);
    lemma_track_write_preserves_inv(s0, 10);
    lemma_track_write_preserves_inv(s1, 11);
    lemma_enqueue_flush_preserves_inv(s2, f1);
    lemma_on_write_completion_preserves_inv(s3, 10, UpstreamResult::Ok);
    lemma_track_write_preserves_inv(s4, 12);
    lemma_on_write_completion_preserves_inv(s5, 11, UpstreamResult::Ok);
    lemma_mark_flush_issued_preserves_inv(s6, 100);
    lemma_enqueue_flush_preserves_inv(s7, f2);
    lemma_on_flush_completion_preserves_inv(s8, 100, UpstreamResult::Ok);
    lemma_on_write_completion_preserves_inv(s9, 12, UpstreamResult::Ok);
    lemma_mark_flush_issued_preserves_inv(s10, 101);
    lemma_on_flush_completion_preserves_inv(s11, 101, UpstreamResult::Ok);

    assert(ok_completion_justified(sf, c1[0]));
    assert(ok_completion_justified(sf, c2[0]));
}

pub proof fn lemma_witness_write_failure_fan_out_trace()
    ensures
        exists|sf: FlushGroupState, comps: Seq<FlushCompletion>| #![auto] {
            &&& flush_group_inv(sf)
            &&& sf.issued_flushes_total == 0
            &&& sf.active.waiters.len() == 0
            &&& sf.next.waiters.len() == 0
            &&& sf.completed_flushes_total == 2
            &&& comps.len() == 2
            &&& comps[0].epoch == 1
            &&& comps[0].result == UpstreamResult::IoError
            &&& comps[1].epoch == 1
            &&& comps[1].result == UpstreamResult::IoError
            &&& comps[0].waiter != comps[1].waiter
            &&& sf.active.epoch == 3
            &&& sf.next.epoch == 4
        },
{
    let f1 = FlushWaiter { agent_id: 1, guest_handle: 10 };
    let f2 = FlushWaiter { agent_id: 3, guest_handle: 20 };

    let s0 = spec_flush_new(9);
    let (s1, _) = spec_track_write(s0, 20);
    let (s2, _) = spec_track_write(s1, 21);
    assert(s2.in_flight_tok.dom() =~= set![20nat, 21nat]);
    assert(s2.in_flight_tok.dom().len() == 2);
    let (s3, _) = spec_enqueue_flush(s2, f1);
    assert(s3.active.waiters =~= seq![f1]);
    assert(s3.active.covered_writes =~= set![20nat, 21nat]);
    assert(s3.active.covered_writes.len() == 2);
    let (s4, _) = spec_enqueue_flush(s3, f2);
    assert(s4.active.waiters =~= seq![f1, f2]);
    assert(s4.active.covered_writes =~= set![20nat, 21nat]);
    assert(s4.active.covered_writes.len() == 2);
    assert(s4.active.phase == FlushEpochPhase::WaitingForWrites);
    let (s5, c_mid) = spec_on_write_completion(s4, 20, UpstreamResult::IoError);
    assert(s4.active.covered_writes.remove(20) =~= set![21nat]);
    assert(s4.active.covered_writes.remove(20).len() == 1);
    assert(c_mid.len() == 0);
    assert(s5.active.covered_writes =~= set![21nat]);
    assert(s5.active.covered_writes.len() == 1);
    assert(s5.active.write_error == UpstreamResult::IoError);

    let (sf, comps) = spec_on_write_completion(s5, 21, UpstreamResult::Ok);
    assert(s5.active.covered_writes.remove(21) =~= Set::<nat>::empty());
    assert(s5.active.covered_writes.remove(21).len() == 0);
    assert(comps.len() == 2);
    assert(comps[0].waiter == f1 && comps[0].result == UpstreamResult::IoError && comps[0].epoch == 1);
    assert(comps[1].waiter == f2 && comps[1].result == UpstreamResult::IoError && comps[1].epoch == 1);
    assert(sf.issued_flushes_total == 0);
    assert(sf.active.epoch == 3 && sf.next.epoch == 4);

    lemma_flush_new_inv(9);
    lemma_track_write_preserves_inv(s0, 20);
    lemma_track_write_preserves_inv(s1, 21);
    lemma_enqueue_flush_preserves_inv(s2, f1);
    lemma_enqueue_flush_preserves_inv(s3, f2);
    lemma_on_write_completion_preserves_inv(s4, 20, UpstreamResult::IoError);
    lemma_on_write_completion_preserves_inv(s5, 21, UpstreamResult::Ok);
}

pub proof fn lemma_witness_flush_failure_fan_out_trace()
    ensures
        exists|sf: FlushGroupState, comps: Seq<FlushCompletion>| #![auto] {
            &&& flush_group_inv(sf)
            &&& comps.len() == 2
            &&& comps[0].result == UpstreamResult::IoError
            &&& comps[1].result == UpstreamResult::IoError
            &&& comps[0].epoch == 1
            &&& comps[1].epoch == 1
            &&& sf.active.epoch == 2
            &&& sf.active.waiters.len() == 1
            &&& sf.active.phase == FlushEpochPhase::Collecting
        },
{
    let f1 = FlushWaiter { agent_id: 1, guest_handle: 1 };
    let f2 = FlushWaiter { agent_id: 2, guest_handle: 2 };
    let f3 = FlushWaiter { agent_id: 3, guest_handle: 3 };

    let s0 = spec_flush_new(4);
    assert(s0.in_flight_tok.dom() =~= Set::<nat>::empty());
    let (s1, _) = spec_enqueue_flush(s0, f1);
    assert(s1.active.waiters =~= seq![f1]);
    assert(s1.active.covered_writes =~= Set::<nat>::empty());
    assert(s1.active.covered_writes.len() == 0);
    assert(s1.active.phase == FlushEpochPhase::Collecting);
    let (s2, _) = spec_enqueue_flush(s1, f2);
    assert(s2.active.waiters =~= seq![f1, f2]);
    assert(s2.active.covered_writes =~= Set::<nat>::empty());
    assert(s2.active.covered_writes.len() == 0);
    assert(s2.active.phase == FlushEpochPhase::Collecting);
    let (s3, _) = spec_mark_flush_issued(s2, 50);
    assert(s3.active.phase == (FlushEpochPhase::Flushing { req_id: 50 }));
    let (s4, _) = spec_enqueue_flush(s3, f3);
    assert(s4.active.waiters =~= seq![f1, f2]);
    assert(s4.next.waiters =~= seq![f3]);
    assert(s4.next.covered_writes =~= Set::<nat>::empty());
    assert(s4.next.covered_writes.len() == 0);
    let (sf, comps) = spec_on_flush_completion(s4, 50, UpstreamResult::IoError);

    assert(comps.len() == 2);
    assert(comps[0].waiter == f1 && comps[0].result == UpstreamResult::IoError && comps[0].epoch == 1);
    assert(comps[1].waiter == f2 && comps[1].result == UpstreamResult::IoError && comps[1].epoch == 1);
    assert(sf.active.epoch == 2 && sf.active.waiters =~= seq![f3]);
    assert(sf.active.phase == FlushEpochPhase::Collecting);

    lemma_flush_new_inv(4);
    lemma_enqueue_flush_preserves_inv(s0, f1);
    lemma_enqueue_flush_preserves_inv(s1, f2);
    lemma_mark_flush_issued_preserves_inv(s2, 50);
    lemma_enqueue_flush_preserves_inv(s3, f3);
    lemma_on_flush_completion_preserves_inv(s4, 50, UpstreamResult::IoError);
}

/// Inv-satisfying `u64::MAX` epoch exhaustion scenario (starts from a
/// hand-built `s_max` satisfying `flush_group_inv`, matching `flush_group.rs:664-679`).
pub proof fn lemma_witness_epoch_exhaustion_from_inv_state()
    ensures
        exists|s_max: FlushGroupState, s_issued: FlushGroupState, s_exhausted: FlushGroupState,
               w_late: FlushWaiter, w_new: FlushWaiter| #![auto] {
            &&& flush_group_inv(s_max)
            &&& s_max.active.epoch == (u64::MAX - 1) as nat
            &&& s_max.next.epoch == u64::MAX as nat
            &&& s_max.next_epoch_id.is_none()
            &&& flush_group_inv(s_issued)
            &&& s_issued.active.epoch == u64::MAX as nat
            &&& s_issued.next.epoch == 0
            &&& s_issued.next_exhausted
            &&& spec_enqueue_flush(s_issued, w_late)
                == (s_issued, Err(FlushGroupError::EpochExhausted))
            &&& flush_group_inv(s_exhausted)
            &&& s_exhausted.epochs_exhausted
            &&& spec_enqueue_flush(s_exhausted, w_new)
                == (s_exhausted, Err(FlushGroupError::EpochExhausted))
        },
{
    let w1 = FlushWaiter { agent_id: 1, guest_handle: 1 };
    let w2 = FlushWaiter { agent_id: 2, guest_handle: 2 };
    let w_late = FlushWaiter { agent_id: 3, guest_handle: 3 };
    let w_new = FlushWaiter { agent_id: 4, guest_handle: 4 };

    let s_max = FlushGroupState {
        device_id: 1,
        in_flight_tok: Map::empty(),
        next_write_tok: 0,
        active: FlushEpoch {
            epoch: (u64::MAX - 1) as nat,
            phase: FlushEpochPhase::Flushing { req_id: 900 },
            covered_writes: Set::empty(),
            waiters: seq![w1],
            write_error: UpstreamResult::Ok,
            covered_toks: Set::empty(),
            ever_toks: Set::empty(),
        },
        next: FlushEpoch {
            epoch: u64::MAX as nat,
            phase: FlushEpochPhase::Idle,
            covered_writes: Set::empty(),
            waiters: seq![w2],
            write_error: UpstreamResult::Ok,
            covered_toks: Set::empty(),
            ever_toks: Set::empty(),
        },
        next_epoch_id: None,
        epochs_exhausted: false,
        next_exhausted: false,
        step_seq: 3,
        waiter_arrival_step: Map::empty().insert(w1, 0).insert(w2, 2),
        flush_issue_step: Map::empty().insert((u64::MAX - 1) as nat, 1),
        tracked_writes_total: 0,
        completed_writes_total: 0,
        cleared_toks: Set::empty(),
        enqueued_flushes_total: 2,
        late_queued_flushes_total: 1,
        issued_flushes_total: 1,
        completed_flushes_total: 0,
        completed_ok_toks: Set::empty(),
        completed_err_toks: Map::empty(),
        waiter_arrival_toks: Map::empty()
            .insert(w1, Set::empty())
            .insert(w2, Set::empty()),
        waiter_epoch: Map::empty()
            .insert(w1, (u64::MAX - 1) as nat)
            .insert(w2, u64::MAX as nat),
        retired_epochs: Set::empty(),
        flush_issued_after_writes: Set::empty().insert((u64::MAX - 1) as nat),
        flush_completed_ok_epochs: Set::empty(),
        failed_epochs: Map::empty(),
    };
    reveal(waiters_no_dups);
    assert(s_max.active.waiters.len() == 1);
    assert(s_max.next.waiters.len() == 1);
    assert(s_max.active.waiters[0] == w1 && s_max.next.waiters[0] == w2 && w1 != w2);
    assert(waiters_disjoint(s_max.active.waiters, s_max.next.waiters));
    assert(flush_group_inv(s_max));

    let (s_after_late, _) = spec_on_flush_completion(s_max, 900, UpstreamResult::Ok);
    lemma_on_flush_completion_preserves_inv(s_max, 900, UpstreamResult::Ok);
    assert(s_after_late.active.epoch == u64::MAX as nat);
    assert(s_after_late.next.epoch == 0);
    assert(s_after_late.next_exhausted);
    assert(s_after_late.active.covered_writes.len() == 0);
    assert(s_after_late.active.phase == FlushEpochPhase::Collecting);

    let (s_issued, mi) = spec_mark_flush_issued(s_after_late, 901);
    assert(mi == Ok(u64::MAX as nat));
    lemma_mark_flush_issued_preserves_inv(s_after_late, 901);
    assert(s_issued.active.epoch == u64::MAX as nat);
    assert(s_issued.next.epoch == 0);
    assert(s_issued.next_exhausted);
    assert(spec_enqueue_flush(s_issued, w_late)
        == (s_issued, Err(FlushGroupError::EpochExhausted)));

    let (s_exhausted, _) = spec_on_flush_completion(s_issued, 901, UpstreamResult::Ok);
    lemma_on_flush_completion_preserves_inv(s_issued, 901, UpstreamResult::Ok);
    assert(s_exhausted.epochs_exhausted);
    assert(spec_enqueue_flush(s_exhausted, w_new)
        == (s_exhausted, Err(FlushGroupError::EpochExhausted)));
}

fn main() {}

} // verus!
