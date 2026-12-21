//! Verus state-machine proofs for Partition 0 dual-check zeroize-and-halt
//! and flush group-commit durability (`IO42-verus-dfa-flush`).
//!
//! Model-level specification (correspondence to Rust source is by inspection,
//! matching the `HV40`/`FS40`/`VG41` convention) of:
//! - `crates/p0-vaes/src/{lib.rs,vaes.rs,aes.rs}` (`IO08-vaes-dual-check`)
//! - `crates/partition0-io/src/volume_crypto.rs` (`IO07-xts-volume-crypto`)
//! - `crates/partition0-io/src/flush_group.rs` (`IO06-flush-group-commit`)
//! - `docs/skyuos-design.md` §4.3 & §7.1 (pipeline 4)
//!
//! What is proved (zero `assume` / `admit` / `external_body` / `axiom`):
//! 1. **Dual-check zeroize-and-halt state machine (`IO08` + `IO07`)**:
//!    - Models `XtsDualCheck`'s `Ready` vs `Halted` lifecycle, all four
//!      expanded round-key schedules (`enc_data_rk`, `dec_data_rk`,
//!      `enc_tweak_rk`, `ver_tweak_rk`), stack scratch buffers, caller output
//!      buffer, and `released` bit.
//!    - Explicitly records `IO08` assumptions in [`Io08Assumptions`] (shared
//!      `k1`/`k2` stack copies, identical key-expansion routine, unchecked
//!      post-compare copy on the tail/hook path, and best-effort ZMM scrub).
//!    - Any ciphertext mismatch (`!ct_eq[i]`) OR tweak mismatch (`!tweak_eq[i]`)
//!      on any lane `0..8` (including padding lanes `>= active`) transitions
//!      strictly to `Halted`, zeroizes all keys, schedules, scratch, and caller
//!      output, and never releases unverified ciphertext (`!released`).
//!    - `Halted` is absorbing/irreversible across every subsequent transition
//!      (single-step and inductive multi-step closure).
//!    - `encrypt_8_checked` emits ciphertext **iff** the engine is `Ready` AND
//!      all 8 lanes match both ciphertext compare and tweak compare.
//!    - Multi-unit `encrypt_blocks` mismatch on a later unit wipes the entire
//!      caller buffer and latches `Halted`.
//!    - Non-vacuous witness traces for valid 8-lane encrypt, ciphertext
//!      mismatch + post-halt rejection, tweak mismatch, and padding-lane fault.
//! 2. **Flush group-commit state machine (`IO06` `DeviceFlushGroup`)**:
//!    - Algebraic laws for `merge_upstream_result` (`IoError > Unsupported > Ok`).
//!    - Models `active` and `next` epochs, `in_flight_writes`, `covered_writes`,
//!      guest waiters, late-arriving flushes, upstream `FLUSH` issue/completion,
//!      write/flush failure fan-out, `fail_all`/`reset`, and `EpochExhausted`
//!      monotonic non-wrapping `u64` epoch guards (including the sentinel
//!      `next.epoch == 0` under `next_exhausted == true` at `flush_group.rs:676`).
//!    - Uses a ghost monotonic write token (`next_write_tok`) per admitted write
//!      so proofs remain immune to ABA / `UpstreamReqId` reuse after completion.
//!    - No guest flush completes `Ok` until **every** write that arrived before
//!      it (and every write covered by its epoch) completed upstream `Ok`, AND
//!      an upstream `FLUSH` issued *after* all covered writes completed has
//!      itself completed `Ok`.
//!    - A late flush arriving while `active` is `Flushing` enters `next`
//!      strictly (`next.epoch > active.epoch`), never piggybacks on the
//!      in-flight `FLUSH`, and does not complete when `active`'s `FLUSH` ends.
//!    - Any upstream write error or `FLUSH` error affecting an epoch fans out
//!      to **every** waiter in that epoch (zero false `Ok` completions, zero
//!      leaked/stranded waiters); `fail_all`/`reset` fail every waiter across
//!      both epochs with non-`Ok` status.
//!    - Conservation of tracked writes and queued/completed flush waiters,
//!      disjointness of covered writes, and duplicate-free FIFO waiters.
//!    - Non-vacuous witness traces: multi-write + late-flush trace, write-error
//!      fan-out trace, flush-error fan-out trace, and `u64::MAX` exhaustion trace.
//!
//! Explicit scope limits:
//! - **Model-level correspondence:** Correspondence to Rust source files is by
//!   inspection, not mechanized extraction/refinement against compiled MIR/ASM.
//! - **Cryptographic & hardware assumptions (`IO08`):** `XtsDualCheck::build`
//!   derives both forward and verification schedules from the same `k1`/`k2`
//!   stack copies via the same `expand_*_keys` function, so a key-copy fault or
//!   systematic key-expansion bug is duplicated rather than detected. Expanded
//!   schedules are returned by value (possible transient stack copies); ZMM
//!   register zero-assignment + `black_box` is best-effort, not an ISA-level
//!   scrub; and on the tail/hook path (`encrypt_8_checked`), copying verified
//!   `ct_batch` into caller `data` happens after the batch compare and is
//!   unchecked. Algebraic correctness of AES-256 and `GF(2^128)` arithmetic is
//!   out of scope (tested differentially against IEEE P1619 vectors in `IO07`/`IO08`).
//! - **Flush group scope (`IO06`):** Models one backing device's pure state
//!   transitions; omits `UpstreamBlkDriver`/`P0Frame` ring mechanics (maps
//!   `DeviceState::Failed` to `fail_all(IoError)`). Assumes finite sets of
//!   in-flight writes and waiters (bounded by ring depth and memory in practice).
//!   Proves safety (ordering, isolation, failure fan-out, conservation, no
//!   wrap), not liveness of the underlying L0 storage hardware.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

// ============================================================================
// Part 1: Dual-Check Zeroize-and-Halt State Machine (`IO08` + `IO07`)
// ============================================================================

pub spec const INTERLEAVE_BLOCKS: nat = 8;
pub spec const XTS_BLOCK_LEN: nat = 16;
pub spec const XTS_DATA_UNIT_SIZE: nat = 4096;

/// Explicit model of the `IO08` implementation assumptions documented in
/// `crates/p0-vaes/src/lib.rs` and `docs/skyuos-m7-notes.md` (`## IO08`).
///
/// The dual-check invariant proves detection of single-pass encryption,
/// decryption, and tweak-register faults relative to these boundaries.
pub ghost struct Io08Assumptions {
    /// Both `enc_data_rk`/`dec_data_rk` derive from the same `k1` stack copy,
    /// and both `enc_tweak_rk`/`ver_tweak_rk` derive from the same `k2` stack
    /// copy. A fault in the key copy itself is duplicated and undetected.
    pub shared_k1_k2_input: bool,
    /// Forward and verification schedules call the same `expand_*_keys` code.
    /// A systematic bug in key expansion is duplicated and undetected.
    pub same_expansion_routine: bool,
    /// On the tail/hook path (`encrypt_8_checked`), copying verified `ct_batch`
    /// back into caller `data` happens after the batch compare and is unchecked.
    pub post_compare_copy_unchecked: bool,
    /// ZMM register zero-assignment + `core::hint::black_box` is best-effort
    /// (compiler register allocation may retain transient copies).
    pub best_effort_zmm_scrub: bool,
}

pub open spec fn default_io08_assumptions() -> Io08Assumptions {
    Io08Assumptions {
        shared_k1_k2_input: true,
        same_expansion_routine: true,
        post_compare_copy_unchecked: true,
        best_effort_zmm_scrub: true,
    }
}

/// Lifecycle phase of `XtsDualCheck` (`IO08`) / `XtsAes256` (`IO07`).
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

/// Mirrors `p0_vaes::DualCheckError` (mapped directly to `IO07`'s
/// `VolumeCryptoError::{DualCheckMismatch, CryptoHalted, ...}`).
#[derive(PartialEq, Eq)]
pub enum DualCheckError {
    EmptyBuffer,
    UnalignedLength,
    LbaOverflow,
    Mismatch { block_offset: nat },
    Halted,
}

/// Observable outcome of one operation on `DualCheckState`.
pub enum DualCheckOutcome {
    None,
    Emitted {
        blocks_verified: nat,
        ciphertext: Seq<nat>,
    },
    Decrypted,
    Rejected {
        error: DualCheckError,
    },
    Zeroized,
}

/// One 8-lane interleaved batch checked by `encrypt_8_checked` /
/// `encrypt_8_checked_in_place`.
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
    /// Abstract ciphertext blocks produced by the forward pass (length 8).
    pub ct_blocks: Seq<nat>,
}

pub open spec fn valid_batch(b: BatchCheckInput) -> bool {
    &&& b.ct_eq.len() == INTERLEAVE_BLOCKS
    &&& b.tweak_eq.len() == INTERLEAVE_BLOCKS
    &&& b.ct_blocks.len() == INTERLEAVE_BLOCKS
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

/// Full abstract state of `XtsDualCheck` (`IO08`).
pub ghost struct DualCheckState {
    pub mode: DualCheckMode,
    /// Individual round-key schedule liveness bits (`true` = live, `false` = volatile-zeroed).
    pub enc_data_rk_live: bool,
    pub dec_data_rk_live: bool,
    pub enc_tweak_rk_live: bool,
    pub ver_tweak_rk_live: bool,
    /// `true` iff `pt_batch`, `ct_batch`, `fwd_tw_batch`, `ver_tw_batch`,
    /// `fwd_tweak`, and `ver_tweak` are all volatile-zeroized.
    pub scratch_zeroed: bool,
    /// `true` iff the caller buffer from the last operation has been
    /// volatile-zeroized (always `true` after any `Mismatch`).
    pub output_buf_zeroed: bool,
    /// `true` iff the last operation released ciphertext to the caller.
    pub released: bool,
    pub last_outcome: DualCheckOutcome,
    pub assumptions: Io08Assumptions,
}

/// Core state invariant for `XtsDualCheck`.
pub open spec fn dual_check_inv(s: DualCheckState) -> bool {
    match s.mode {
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
            &&& s.scratch_zeroed
            &&& enc_tweak_ok == s.enc_tweak_rk_live
            &&& dec_tweak_ok == s.ver_tweak_rk_live
            &&& match s.last_outcome {
                DualCheckOutcome::Emitted { blocks_verified, ciphertext } => {
                    s.released && blocks_verified == ciphertext.len()
                }
                DualCheckOutcome::Rejected { error } => {
                    !s.released && error != DualCheckError::Halted
                        && !(error is Mismatch)
                }
                _ => !s.released,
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
            &&& !s.enc_data_rk_live
            &&& !s.dec_data_rk_live
            &&& !s.enc_tweak_rk_live
            &&& !s.ver_tweak_rk_live
            &&& s.scratch_zeroed
            &&& match s.last_outcome {
                DualCheckOutcome::Emitted { .. } => false,
                DualCheckOutcome::Decrypted => false,
                DualCheckOutcome::Rejected { error } => {
                    match error {
                        DualCheckError::Mismatch { .. } => s.output_buf_zeroed,
                        DualCheckError::Halted => true,
                        _ => false,
                    }
                }
                DualCheckOutcome::Zeroized => true,
                DualCheckOutcome::None => false,
            }
        }
    }
}

pub open spec fn is_halted(s: DualCheckState) -> bool {
    s.mode is Halted
}

pub open spec fn is_ready(s: DualCheckState) -> bool {
    s.mode is Ready
}

/// Models `XtsDualCheck::new` / `XtsDualCheck::new_scalar` (`build`).
/// Note: `k1`/`k2` stack copies are volatile-zeroed before returning; all four
/// round-key schedules are live.
pub open spec fn spec_new(assumptions: Io08Assumptions) -> DualCheckState {
    DualCheckState {
        mode: DualCheckMode::Ready {
            key_loaded: true,
            schedules_loaded: true,
            enc_tweak_ok: true,
            dec_tweak_ok: true,
        },
        enc_data_rk_live: true,
        dec_data_rk_live: true,
        enc_tweak_rk_live: true,
        ver_tweak_rk_live: true,
        scratch_zeroed: true,
        output_buf_zeroed: true,
        released: false,
        last_outcome: DualCheckOutcome::None,
        assumptions,
    }
}

/// Helper transitioning any state to zeroized `Halted` with a mismatch error.
pub open spec fn halt_on_mismatch(s: DualCheckState, block_offset: nat) -> DualCheckState {
    DualCheckState {
        mode: DualCheckMode::Halted {
            keys_zeroed: true,
            schedules_zeroed: true,
            output_released: false,
        },
        enc_data_rk_live: false,
        dec_data_rk_live: false,
        enc_tweak_rk_live: false,
        ver_tweak_rk_live: false,
        scratch_zeroed: true,
        output_buf_zeroed: true,
        released: false,
        last_outcome: DualCheckOutcome::Rejected {
            error: DualCheckError::Mismatch { block_offset },
        },
        assumptions: s.assumptions,
    }
}

/// Helper for `XtsDualCheck::halt_and_zeroize` and `Drop`.
pub open spec fn spec_halt_and_zeroize(s: DualCheckState) -> DualCheckState {
    DualCheckState {
        mode: DualCheckMode::Halted {
            keys_zeroed: true,
            schedules_zeroed: true,
            output_released: false,
        },
        enc_data_rk_live: false,
        dec_data_rk_live: false,
        enc_tweak_rk_live: false,
        ver_tweak_rk_live: false,
        scratch_zeroed: true,
        output_buf_zeroed: s.output_buf_zeroed,
        released: false,
        last_outcome: DualCheckOutcome::Zeroized,
        assumptions: s.assumptions,
    }
}

/// Models rejection of any crypto call when already `Halted`.
pub open spec fn reject_halted(s: DualCheckState) -> DualCheckState {
    DualCheckState {
        mode: s.mode,
        enc_data_rk_live: s.enc_data_rk_live,
        dec_data_rk_live: s.dec_data_rk_live,
        enc_tweak_rk_live: s.enc_tweak_rk_live,
        ver_tweak_rk_live: s.ver_tweak_rk_live,
        scratch_zeroed: true,
        output_buf_zeroed: s.output_buf_zeroed,
        released: false,
        last_outcome: DualCheckOutcome::Rejected { error: DualCheckError::Halted },
        assumptions: s.assumptions,
    }
}

/// Models one 8-lane interleaved `encrypt_8_checked` /
/// `encrypt_8_checked_in_place` call (with full scratch wipe on exit).
pub open spec fn spec_encrypt_8_checked(s: DualCheckState, batch: BatchCheckInput) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else if !valid_batch(batch) {
        DualCheckState {
            released: false,
            scratch_zeroed: true,
            last_outcome: DualCheckOutcome::Rejected { error: DualCheckError::UnalignedLength },
            ..s
        }
    } else if all_lanes_ok(batch) {
        // Note (`IO08` assumption): on the tail/hook path, copying verified
        // `ct_batch` into caller `data` happens after the batch compare and
        // is unchecked (`s.assumptions.post_compare_copy_unchecked`).
        DualCheckState {
            mode: s.mode,
            enc_data_rk_live: s.enc_data_rk_live,
            dec_data_rk_live: s.dec_data_rk_live,
            enc_tweak_rk_live: s.enc_tweak_rk_live,
            ver_tweak_rk_live: s.ver_tweak_rk_live,
            scratch_zeroed: true,
            output_buf_zeroed: false,
            released: true,
            last_outcome: DualCheckOutcome::Emitted {
                blocks_verified: batch.active,
                ciphertext: batch.ct_blocks.subrange(0, batch.active as int),
            },
            assumptions: s.assumptions,
        }
    } else {
        halt_on_mismatch(s, err_block_offset(batch))
    }
}

/// Models `encrypt_blocks` encountering a mismatch on unit `unit_idx` after
/// `0..unit_idx` succeeded: the entire multi-block caller buffer is
/// volatile-zeroized (`lib.rs:657-664`, `volume_crypto.rs:768-773`).
pub open spec fn spec_encrypt_blocks_later_unit_mismatch(
    s: DualCheckState,
    unit_idx: nat,
    batch: BatchCheckInput,
) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else if !valid_batch(batch) || all_lanes_ok(batch) {
        spec_encrypt_8_checked(s, batch)
    } else {
        let block_offset = unit_idx * XTS_DATA_UNIT_SIZE + err_block_offset(batch);
        halt_on_mismatch(s, block_offset)
    }
}

/// Models `decrypt_data_unit` / `decrypt_blocks`.
pub open spec fn spec_decrypt_data_unit(
    s: DualCheckState,
    valid_len: bool,
    empty: bool,
) -> DualCheckState {
    if is_halted(s) {
        reject_halted(s)
    } else if empty {
        DualCheckState {
            released: false,
            scratch_zeroed: true,
            last_outcome: DualCheckOutcome::Rejected { error: DualCheckError::EmptyBuffer },
            ..s
        }
    } else if !valid_len {
        DualCheckState {
            released: false,
            scratch_zeroed: true,
            last_outcome: DualCheckOutcome::Rejected { error: DualCheckError::UnalignedLength },
            ..s
        }
    } else {
        DualCheckState {
            released: false,
            scratch_zeroed: true,
            last_outcome: DualCheckOutcome::Decrypted,
            ..s
        }
    }
}

/// All transitions exposed by `XtsDualCheck`.
pub enum DualCheckAction {
    Encrypt8Checked { batch: BatchCheckInput },
    EncryptBlocksLaterMismatch { unit_idx: nat, batch: BatchCheckInput },
    DecryptDataUnit { valid_len: bool, empty: bool },
    HaltAndZeroize,
    DropEngine,
}

pub open spec fn dual_check_step(s: DualCheckState, act: DualCheckAction) -> DualCheckState {
    match act {
        DualCheckAction::Encrypt8Checked { batch } => spec_encrypt_8_checked(s, batch),
        DualCheckAction::EncryptBlocksLaterMismatch { unit_idx, batch } => {
            spec_encrypt_blocks_later_unit_mismatch(s, unit_idx, batch)
        }
        DualCheckAction::DecryptDataUnit { valid_len, empty } => {
            spec_decrypt_data_unit(s, valid_len, empty)
        }
        DualCheckAction::HaltAndZeroize => spec_halt_and_zeroize(s),
        DualCheckAction::DropEngine => spec_halt_and_zeroize(s),
    }
}

pub open spec fn reachable_dual_check_in(s: DualCheckState, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        exists|a: Io08Assumptions| s == spec_new(a)
    } else {
        exists|prev: DualCheckState, act: DualCheckAction|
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
        exists|i: int| start as int <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i),
    ensures
        start <= first_bad_lane_from(b, start) < INTERLEAVE_BLOCKS,
        lane_failed(b, first_bad_lane_from(b, start) as int),
        forall|j: int| start as int <= j < first_bad_lane_from(b, start) as int
            ==> !lane_failed(b, j),
    decreases INTERLEAVE_BLOCKS - start,
{
    if start < INTERLEAVE_BLOCKS {
        if lane_failed(b, start as int) {
        } else {
            assert(exists|i: int|
                (start + 1) as int <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i)) by {
                let i = choose|i: int|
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
        forall|j: int| 0 <= j < first_bad_lane(b) as int ==> b.ct_eq[j] && b.tweak_eq[j],
{
    assert(exists|i: int| 0 <= i < INTERLEAVE_BLOCKS as int && lane_failed(b, i)) by {
        let i = choose|i: int|
            0 <= i < INTERLEAVE_BLOCKS as int && !(b.ct_eq[i] && b.tweak_eq[i]);
        assert(lane_failed(b, i));
    }
    lemma_first_bad_lane_from_spec(b, 0);
    assert forall|j: int| 0 <= j < first_bad_lane(b) as int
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

pub proof fn lemma_new_satisfies_inv(a: Io08Assumptions)
    ensures
        dual_check_inv(spec_new(a)),
        is_ready(spec_new(a)),
        !spec_new(a).released,
{
}

/// Core `IO08` invariant: ANY ciphertext mismatch OR tweak mismatch on any
/// lane transitions strictly to `Halted`, zeroizes all keys/round-key
/// schedules/scratch/caller buffer, and never releases unverified ciphertext.
pub proof fn lemma_mismatch_zeroizes_halts_no_release(s: DualCheckState, b: BatchCheckInput)
    requires
        dual_check_inv(s),
        is_ready(s),
        valid_batch(b),
        !all_lanes_ok(b),
    ensures
        ({
            let s2 = spec_encrypt_8_checked(s, b);
            &&& dual_check_inv(s2)
            &&& s2.mode == (DualCheckMode::Halted {
                keys_zeroed: true,
                schedules_zeroed: true,
                output_released: false,
            })
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.scratch_zeroed
            &&& s2.output_buf_zeroed
            &&& !s2.released
            &&& s2.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: err_block_offset(b) },
            })
        }),
{
}

pub proof fn lemma_ct_mismatch_halts_and_zeroizes(s: DualCheckState, b: BatchCheckInput, lane: int)
    requires
        dual_check_inv(s),
        is_ready(s),
        valid_batch(b),
        0 <= lane < INTERLEAVE_BLOCKS as int,
        !b.ct_eq[lane],
    ensures
        ({
            let s2 = spec_encrypt_8_checked(s, b);
            &&& is_halted(s2)
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.scratch_zeroed
            &&& s2.output_buf_zeroed
            &&& !s2.released
        }),
{
    assert(!all_lanes_ok(b)) by {
        assert(!(b.ct_eq[lane] && b.tweak_eq[lane]));
    }
    lemma_mismatch_zeroizes_halts_no_release(s, b);
}

pub proof fn lemma_tweak_mismatch_halts_and_zeroizes(
    s: DualCheckState,
    b: BatchCheckInput,
    lane: int,
)
    requires
        dual_check_inv(s),
        is_ready(s),
        valid_batch(b),
        0 <= lane < INTERLEAVE_BLOCKS as int,
        !b.tweak_eq[lane],
    ensures
        ({
            let s2 = spec_encrypt_8_checked(s, b);
            &&& is_halted(s2)
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.scratch_zeroed
            &&& s2.output_buf_zeroed
            &&& !s2.released
        }),
{
    assert(!all_lanes_ok(b)) by {
        assert(!(b.ct_eq[lane] && b.tweak_eq[lane]));
    }
    lemma_mismatch_zeroizes_halts_no_release(s, b);
}

/// Exact biconditional: `encrypt_8_checked` emits ciphertext **iff** the
/// engine is `Ready` AND all 8 lanes match both ciphertext and tweak checks.
pub proof fn lemma_encrypt_8_checked_iff_all_lanes_match(s: DualCheckState, b: BatchCheckInput)
    requires
        dual_check_inv(s),
        valid_batch(b),
    ensures
        spec_encrypt_8_checked(s, b).released <==> (is_ready(s) && all_lanes_ok(b)),
        (spec_encrypt_8_checked(s, b).last_outcome is Emitted)
            <==> (is_ready(s) && all_lanes_ok(b)),
{
}

/// A mismatch in a later 4 KiB unit wipes the entire caller buffer so no
/// earlier unit's ciphertext escapes (`lib.rs:657-664`, `volume_crypto.rs:768-773`).
pub proof fn lemma_later_unit_mismatch_wipes_entire_buffer(
    s: DualCheckState,
    unit_idx: nat,
    b: BatchCheckInput,
)
    requires
        dual_check_inv(s),
        is_ready(s),
        valid_batch(b),
        !all_lanes_ok(b),
    ensures
        ({
            let s2 = spec_encrypt_blocks_later_unit_mismatch(s, unit_idx, b);
            &&& dual_check_inv(s2)
            &&& is_halted(s2)
            &&& s2.output_buf_zeroed
            &&& s2.scratch_zeroed
            &&& !s2.released
            &&& !s2.enc_data_rk_live
            &&& !s2.dec_data_rk_live
            &&& !s2.enc_tweak_rk_live
            &&& !s2.ver_tweak_rk_live
            &&& s2.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch {
                    block_offset: unit_idx * XTS_DATA_UNIT_SIZE + err_block_offset(b),
                },
            })
        }),
{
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
}

pub proof fn lemma_reachable_dual_check_inv(s: DualCheckState, steps: nat)
    requires
        reachable_dual_check_in(s, steps),
    ensures
        dual_check_inv(s),
    decreases steps,
{
    if steps == 0 {
        let a = choose|a: Io08Assumptions| s == spec_new(a);
        lemma_new_satisfies_inv(a);
    } else {
        let (prev, act) = choose|prev: DualCheckState, act: DualCheckAction|
            reachable_dual_check_in(prev, (steps - 1) as nat)
                && s == dual_check_step(prev, act);
        lemma_reachable_dual_check_inv(prev, (steps - 1) as nat);
        lemma_dual_check_step_preserves_inv(prev, act);
    }
}

// --- Non-vacuous Dual-Check Witness Traces ---

pub proof fn lemma_witness_valid_encrypt_8_checked()
    ensures
        exists|s0: DualCheckState, b: BatchCheckInput, s1: DualCheckState| #![auto] {
            &&& dual_check_inv(s0)
            &&& is_ready(s0)
            &&& valid_batch(b)
            &&& all_lanes_ok(b)
            &&& s1 == spec_encrypt_8_checked(s0, b)
            &&& dual_check_inv(s1)
            &&& is_ready(s1)
            &&& s1.released
            &&& s1.scratch_zeroed
            &&& s1.last_outcome == (DualCheckOutcome::Emitted {
                blocks_verified: 8,
                ciphertext: seq![100nat, 101, 102, 103, 104, 105, 106, 107],
            })
        },
{
    let s0 = spec_new(default_io08_assumptions());
    let b = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_blocks: seq![100nat, 101, 102, 103, 104, 105, 106, 107],
    };
    let s1 = spec_encrypt_8_checked(s0, b);
    assert(s1.last_outcome == (DualCheckOutcome::Emitted {
        blocks_verified: 8,
        ciphertext: seq![100nat, 101, 102, 103, 104, 105, 106, 107],
    })) by {
        assert(b.ct_blocks.subrange(0, 8) =~= seq![100nat, 101, 102, 103, 104, 105, 106, 107]);
    }
    assert(dual_check_inv(s0) && is_ready(s0) && valid_batch(b) && all_lanes_ok(b));
    assert(dual_check_inv(s1) && is_ready(s1) && s1.released && s1.scratch_zeroed);
}

pub proof fn lemma_witness_ct_mismatch_trace()
    ensures
        exists|s0: DualCheckState, b_bad: BatchCheckInput, b_good: BatchCheckInput,
               s1: DualCheckState, s2: DualCheckState, s3: DualCheckState| #![auto] {
            &&& dual_check_inv(s0)
            &&& valid_batch(b_bad)
            &&& !all_lanes_ok(b_bad)
            &&& s1 == spec_encrypt_8_checked(s0, b_bad)
            &&& is_halted(s1)
            &&& !s1.released
            &&& s1.output_buf_zeroed
            &&& s1.scratch_zeroed
            &&& s1.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 80 },
            })
            &&& valid_batch(b_good)
            &&& all_lanes_ok(b_good)
            &&& s2 == spec_encrypt_8_checked(s1, b_good)
            &&& is_halted(s2)
            &&& !s2.released
            &&& s2.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Halted,
            })
            &&& s3 == spec_decrypt_data_unit(s2, true, false)
            &&& is_halted(s3)
            &&& s3.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Halted,
            })
        },
{
    let s0 = spec_new(default_io08_assumptions());
    let b_bad = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, false, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_blocks: seq![1nat, 2, 3, 4, 5, 6, 7, 8],
    };
    let b_good = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_blocks: seq![1nat, 2, 3, 4, 5, 6, 7, 8],
    };
    let s1 = spec_encrypt_8_checked(s0, b_bad);
    let s2 = spec_encrypt_8_checked(s1, b_good);
    let s3 = spec_decrypt_data_unit(s2, true, false);
    assert(first_bad_lane(b_bad) == 5) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b_bad)) by {
        assert(!b_bad.ct_eq[5]);
    }
    assert(err_block_offset(b_bad) == 80);
    assert(is_halted(s1) && !s1.released && s1.output_buf_zeroed && s1.scratch_zeroed);
    assert(is_halted(s2) && !s2.released);
    assert(is_halted(s3));
}

pub proof fn lemma_witness_tweak_mismatch_trace()
    ensures
        exists|s0: DualCheckState, b: BatchCheckInput, s1: DualCheckState| #![auto] {
            &&& dual_check_inv(s0)
            &&& valid_batch(b)
            &&& !all_lanes_ok(b)
            &&& s1 == spec_encrypt_8_checked(s0, b)
            &&& is_halted(s1)
            &&& !s1.released
            &&& s1.output_buf_zeroed
            &&& s1.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 32 },
            })
        },
{
    let s0 = spec_new(default_io08_assumptions());
    let b = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, true, true],
        tweak_eq: seq![true, true, false, true, true, true, true, true],
        active: 8,
        block_offset_idx: 0,
        ct_blocks: seq![10nat, 11, 12, 13, 14, 15, 16, 17],
    };
    let s1 = spec_encrypt_8_checked(s0, b);
    assert(first_bad_lane(b) == 2) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b)) by {
        assert(!b.tweak_eq[2]);
    }
    assert(err_block_offset(b) == 32);
    assert(is_halted(s1) && !s1.released && s1.output_buf_zeroed);
}

pub proof fn lemma_witness_padding_lane_fault_trace()
    ensures
        exists|s0: DualCheckState, b: BatchCheckInput, s1: DualCheckState| #![auto] {
            &&& dual_check_inv(s0)
            &&& valid_batch(b)
            &&& b.active == 3
            &&& !all_lanes_ok(b)
            &&& s1 == spec_encrypt_8_checked(s0, b)
            &&& is_halted(s1)
            &&& !s1.released
            &&& s1.last_outcome == (DualCheckOutcome::Rejected {
                error: DualCheckError::Mismatch { block_offset: 128 },
            })
        },
{
    let s0 = spec_new(default_io08_assumptions());
    let b = BatchCheckInput {
        ct_eq: seq![true, true, true, true, true, true, false, true],
        tweak_eq: seq![true, true, true, true, true, true, true, true],
        active: 3,
        block_offset_idx: 8,
        ct_blocks: seq![1nat, 2, 3, 0, 0, 0, 0, 0],
    };
    let s1 = spec_encrypt_8_checked(s0, b);
    assert(first_bad_lane(b) == 6) by {
        reveal_with_fuel(first_bad_lane_from, 9);
    }
    assert(!all_lanes_ok(b)) by {
        assert(!b.ct_eq[6]);
    }
    assert(err_block_offset(b) == 128);
    assert(is_halted(s1) && !s1.released);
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
    /// Ghost: unique write tokens corresponding to `covered_writes`.
    pub covered_toks: Set<nat>,
    /// Ghost: union of all write tokens ever covered by this epoch.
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
    // --- Ghost conservation counters ---
    pub tracked_writes_total: nat,
    pub completed_writes_total: nat,
    pub cleared_writes_total: nat,
    pub enqueued_flushes_total: nat,
    pub late_queued_flushes_total: nat,
    pub issued_flushes_total: nat,
    pub completed_flushes_total: nat,
    // --- Ghost durability & audit history ---
    pub completed_ok_toks: Set<nat>,
    pub completed_err_toks: Map<nat, UpstreamResult>,
    /// Tokens that were in flight when waiter `w` arrived via `enqueue_flush`.
    pub waiter_arrival_toks: Map<FlushWaiter, Set<nat>>,
    /// Epoch number assigned to waiter `w` when it arrived.
    pub waiter_epoch: Map<FlushWaiter, nat>,
    /// Epochs that have already been retired (completed or aborted/reset).
    pub retired_epochs: Set<nat>,
    /// Epochs for which an upstream `FLUSH` was issued strictly after all
    /// covered writes completed `Ok`.
    pub flush_issued_after_writes: Set<nat>,
    /// Epochs whose upstream `FLUSH` completed `Ok`.
    pub flush_completed_ok_epochs: Set<nat>,
    /// Epochs that suffered a covered-write error or upstream `FLUSH` error.
    pub failed_epochs: Map<nat, UpstreamResult>,
}

/// Durability predicate justifying a guest `FlushCompletion` with `Ok`.
pub open spec fn ok_completion_justified(
    s: FlushGroupState,
    c: FlushCompletion,
) -> bool {
    &&& c.result == UpstreamResult::Ok
    &&& s.waiter_arrival_toks.contains_key(c.waiter)
    &&& s.waiter_epoch.contains_key(c.waiter)
    &&& s.waiter_epoch[c.waiter] == c.epoch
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
    &&& (forall|tok: nat| ep.covered_toks.contains(tok)
        ==> exists|r: nat| #![auto] ep.covered_writes.contains(r) && in_flight_tok[r] == tok)
    &&& ep.covered_toks.subset_of(ep.ever_toks)
    &&& (forall|tok: nat| ep.ever_toks.contains(tok) ==> tok < next_write_tok)
}

/// Structural invariant of a single `FlushEpoch` matching `flush_group.rs:34-38`.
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

/// Full invariant for `DeviceFlushGroup` (`IO06`).
pub open spec fn flush_group_inv(s: FlushGroupState) -> bool {
    let max_u64 = u64::MAX as nat;
    // Distinct live write tokens strictly below `next_write_tok`.
    &&& (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r) ==> s.in_flight_tok[r] < s.next_write_tok)
    &&& (forall|r1: nat, r2: nat| #![auto]
        s.in_flight_tok.contains_key(r1) && s.in_flight_tok.contains_key(r2) && r1 != r2
            ==> s.in_flight_tok[r1] != s.in_flight_tok[r2])
    // Completed OK and ERR token sets are disjoint from each other and from in-flight.
    &&& s.completed_ok_toks.disjoint(s.completed_err_toks.dom())
    &&& (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
        ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
            && !s.completed_err_toks.contains_key(s.in_flight_tok[r]))
    &&& (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok)
    &&& (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok)
    // Epoch structural invariants.
    &&& epoch_phase_inv(s.active)
    &&& next_epoch_inv(s.next)
    &&& epoch_toks_match(s.active, s.in_flight_tok, s.next_write_tok)
    &&& epoch_toks_match(s.next, s.in_flight_tok, s.next_write_tok)
    &&& waiters_disjoint(s.active.waiters, s.next.waiters)
    // Whenever `active` is not `Flushing`, `next` is strictly empty.
    &&& (!epoch_is_flushing(s.active) ==> epoch_is_empty(s.next))
    // `active.covered_writes` and `next.covered_writes` are always disjoint.
    &&& s.active.covered_writes.disjoint(s.next.covered_writes)
    &&& s.active.covered_toks.disjoint(s.next.covered_toks)
    // Conservation laws (no lost writes, no leaked/stranded waiters).
    &&& s.tracked_writes_total
        == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_writes_total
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
    })
    &&& (forall|i: int| 0 <= i < s.next.waiters.len() ==> {
        let w = #[trigger] s.next.waiters[i];
        &&& s.waiter_arrival_toks.contains_key(w)
        &&& s.waiter_arrival_toks[w].subset_of(s.next.ever_toks)
        &&& s.waiter_epoch.contains_key(w)
        &&& s.waiter_epoch[w] == s.next.epoch
    })
    &&& (epoch_is_flushing(s.active) ==> {
        &&& s.flush_issued_after_writes.contains(s.active.epoch)
        &&& !s.flush_completed_ok_epochs.contains(s.active.epoch)
        &&& !s.failed_epochs.contains_key(s.active.epoch)
    })
    &&& (s.active.waiters.len() > 0 ==> !s.retired_epochs.contains(s.active.epoch))
    &&& (s.next.waiters.len() > 0 ==> !s.retired_epochs.contains(s.next.epoch))
    &&& (!s.epochs_exhausted ==> !s.flush_issued_after_writes.contains(s.active.epoch)
        || epoch_is_flushing(s.active))
    &&& (!s.epochs_exhausted ==> forall|e: nat| s.flush_issued_after_writes.contains(e)
        ==> e < s.active.epoch || (e == s.active.epoch && epoch_is_flushing(s.active)))
    &&& (forall|e: nat| s.retired_epochs.contains(e) ==> match s.next_epoch_id {
        Some(id) => e < id as nat,
        None => e <= max_u64,
    })
    &&& (forall|e: nat| s.flush_issued_after_writes.contains(e) ==> match s.next_epoch_id {
        Some(id) => e < id as nat,
        None => e <= max_u64,
    })
    &&& (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e))
    &&& (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e))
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
        tracked_writes_total: 0,
        completed_writes_total: 0,
        cleared_writes_total: 0,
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

/// Set of ghost tokens currently in flight.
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
                let promoted = s.next;
                let s1 = FlushGroupState {
                    active: promoted,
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
                    let promoted = s.next;
                    let s1 = FlushGroupState {
                        active: promoted,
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
        cleared_writes_total: s.cleared_writes_total + s.in_flight_tok.dom().len(),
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
        assert forall|tok: nat| s2.active.covered_toks.contains(tok)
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
        assert forall|tok: nat| s2.next.covered_toks.contains(tok)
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
        assert forall|tok: nat| snap_toks.contains(tok)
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
            assert forall|tok: nat| s2.next.covered_toks.contains(tok)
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
            assert forall|tok: nat| s2.active.covered_toks.contains(tok)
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
/// `Flushing(req_id)` is placed strictly in `next` (with `next.epoch > active.epoch`),
/// never added to `active.waiters`, and never piggybacks on `active`'s flush.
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
            // When the in-flight flush completes immediately afterward, `w`
            // NEVER completes `Ok` (and does not complete at all unless `s.next`
            // already accumulated a settled write error).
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
    assert(res == Ok(s.next.epoch));
    assert(s.next.epoch > s.active.epoch);
    assert(s2.active == s.active);
    assert(!waiter_in_seq(s2.active.waiters, w));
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

/// Exhaustion guard theorem: when `epochs_exhausted` (or `next_exhausted` while
/// flushing), `enqueue_flush` returns `Err(EpochExhausted)` without mutating
/// state or wrapping/aliasing epoch IDs.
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

/// Proves that `mark_flush_issued` can only fire once EVERY covered write of
/// `active` (and every write in flight when any waiter arrived) has completed
/// upstream with `Ok`.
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
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
            ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
                && !s.completed_err_toks.contains_key(s.in_flight_tok[r])),
        (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok),
        epoch_is_empty(s.active),
        epoch_is_empty(s.next),
        s.tracked_writes_total
            == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_writes_total,
        s.enqueued_flushes_total == s.completed_flushes_total,
        s.active.epoch <= u64::MAX as nat,
        s.next.epoch <= u64::MAX as nat,
        (!s.next_exhausted ==> s.active.epoch < s.next.epoch),
        match s.next_epoch_id {
            Some(id) => !s.next_exhausted && s.next.epoch < id as nat && id as nat <= u64::MAX as nat,
            None => s.next_exhausted || s.next.epoch == u64::MAX as nat,
        },
        (forall|e: nat| s.retired_epochs.contains(e) ==> match s.next_epoch_id {
            Some(id) => e < id as nat,
            None => e <= u64::MAX as nat,
        }),
        (forall|e: nat| s.flush_issued_after_writes.contains(e) ==> match s.next_epoch_id {
            Some(id) => e < id as nat,
            None => e <= u64::MAX as nat,
        }),
        (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e)),
        (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e)),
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
        (forall|r: nat| #![auto] s.in_flight_tok.contains_key(r)
            ==> !s.completed_ok_toks.contains(s.in_flight_tok[r])
                && !s.completed_err_toks.contains_key(s.in_flight_tok[r])),
        (forall|tok: nat| s.completed_ok_toks.contains(tok) ==> tok < s.next_write_tok),
        (forall|tok: nat| s.completed_err_toks.contains_key(tok) ==> tok < s.next_write_tok),
        waiters_no_dups(s.active.waiters),
        (forall|i: int| #![auto] 0 <= i < s.active.waiters.len() ==> s.active.waiters[i].agent_id > 0),
        epoch_toks_match(s.active, s.in_flight_tok, s.next_write_tok),
        epoch_is_empty(s.next),
        !epoch_is_flushing(s.active),
        (s.active.waiters.len() == 0 ==> s.active.covered_writes == Set::<nat>::empty()),
        s.tracked_writes_total
            == s.in_flight_tok.dom().len() + s.completed_writes_total + s.cleared_writes_total,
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
        }),
        !s.retired_epochs.contains(s.active.epoch),
        !s.flush_issued_after_writes.contains(s.active.epoch),
        (forall|e: nat| s.flush_issued_after_writes.contains(e) ==> e < s.active.epoch),
        (forall|e: nat| s.flush_completed_ok_epochs.contains(e) ==> s.retired_epochs.contains(e)),
        (forall|e: nat| #![auto] s.failed_epochs.contains_key(e) ==> s.retired_epochs.contains(e)),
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
            assert(forall|r: nat| new_cov.contains(r) ==> s.in_flight_tok[r] != tok);
            assert forall|t: nat| new_cov_toks.contains(t)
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
            assert(forall|r: nat| new_cov.contains(r) ==> s.in_flight_tok[r] != tok);
            assert forall|t: nat| new_cov_toks.contains(t)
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
            assert forall|t: nat| s.active.covered_toks.contains(t)
                implies exists|r: nat| #![auto] s.active.covered_writes.contains(r) && new_in_flight[r] == t by {
                let r = choose|r: nat| #![auto] s.active.covered_writes.contains(r) && s.in_flight_tok[r] == t;
                assert(r != req_id);
                assert(s.active.covered_writes.contains(r) && new_in_flight[r] == t);
            }
            assert forall|t: nat| s.next.covered_toks.contains(t)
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
                lemma_finalize_promoted_preserves_inv(s1, make_completions(s.device_id, s.active.epoch, s.active.waiters, result));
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
                    lemma_finalize_promoted_preserves_inv(s1, make_completions(s.device_id, s.active.epoch, s.active.waiters, result));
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
            ==> spec_fail_all(s, err).1[i].result != UpstreamResult::Ok,
{
    let effective = match err {
        UpstreamResult::Ok => UpstreamResult::IoError,
        other => other,
    };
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
        cleared_writes_total: s.cleared_writes_total + s.in_flight_tok.dom().len(),
        active: empty_epoch(s.active.epoch),
        next: empty_epoch(s.next.epoch),
        completed_flushes_total: s.completed_flushes_total + s.active.waiters.len() + s.next.waiters.len(),
        retired_epochs: r2,
        failed_epochs: f2,
        ..s
    };
    reveal(waiters_no_dups);
    lemma_advance_epoch_ids_preserves_inv(cleared);
    assert forall|i: int| #![auto] 0 <= i < spec_fail_all(s, err).1.len()
        implies spec_fail_all(s, err).1[i].result != UpstreamResult::Ok by {
        assert(effective != UpstreamResult::Ok);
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
            ==> spec_reset(s).1[i].result == UpstreamResult::IoError,
{
    lemma_fail_all_preserves_inv(s, UpstreamResult::IoError);
}

/// Central durability theorem for `on_flush_completion`:
/// Every `FlushCompletion` emitted with `Ok` satisfies `ok_completion_justified`
/// (every write in flight when the waiter arrived completed upstream `Ok`, and
/// an upstream `FLUSH` issued strictly *after* all covered writes completed
/// itself completed `Ok`).
pub proof fn lemma_flush_completion_ok_only_when_durable(
    s: FlushGroupState,
    req_id: nat,
    result: UpstreamResult,
)
    requires
        flush_group_inv(s),
    ensures
        ({
            let (s2, comps) = spec_on_flush_completion(s, req_id, result);
            &&& (forall|i: int| #![auto] 0 <= i < comps.len() && comps[i].result == UpstreamResult::Ok
                ==> ok_completion_justified(s2, comps[i]))
            &&& (result != UpstreamResult::Ok
                && s.active.phase == (FlushEpochPhase::Flushing { req_id })
                ==> comps.len() >= s.active.waiters.len()
                    && (forall|i: int| #![auto] 0 <= i < comps.len() ==> comps[i].result != UpstreamResult::Ok))
        }),
{
    let (s2, comps) = spec_on_flush_completion(s, req_id, result);
    if s.active.phase == (FlushEpochPhase::Flushing { req_id }) {
        if result == UpstreamResult::Ok {
            assert forall|i: int| #![auto] 0 <= i < comps.len() && comps[i].result == UpstreamResult::Ok
                implies ok_completion_justified(s2, comps[i]) by {
                if i < s.active.waiters.len() {
                    let w = s.active.waiters[i];
                    assert(comps[i].waiter == w && comps[i].epoch == s.active.epoch);
                    assert forall|tok: nat| #![auto] s2.waiter_arrival_toks[w].contains(tok)
                        implies s2.completed_ok_toks.contains(tok) by {
                        assert(s.active.ever_toks.contains(tok));
                        assert(!s.active.covered_toks.contains(tok));
                    }
                    assert(s2.flush_issued_after_writes.contains(s.active.epoch));
                    assert(s2.flush_completed_ok_epochs.contains(s.active.epoch));
                    assert(!s2.failed_epochs.contains_key(s.active.epoch));
                } else {
                    // Aborted promoted epoch never produces `Ok`.
                    assert(s.next.write_error != UpstreamResult::Ok);
                    assert(false);
                }
            }
        } else {
            assert forall|i: int| #![auto] 0 <= i < comps.len()
                implies comps[i].result != UpstreamResult::Ok by {
                if i < s.active.waiters.len() {
                    assert(comps[i].result == result);
                } else {
                    assert(s.next.write_error != UpstreamResult::Ok);
                    assert(comps[i].result == s.next.write_error);
                }
            }
        }
    }
}

/// Failure fan-out theorem for covered write errors:
/// When the last covered write of `active` completes and `active.write_error`
/// is non-`Ok` (e.g. `IoError`), EVERY waiter in `active` receives that error
/// immediately, zero get `Ok`, and NO upstream `FLUSH` is issued.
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
                    && comps[i].result != UpstreamResult::Ok)
            &&& s2.issued_flushes_total == s.issued_flushes_total
            &&& s2.active.waiters.len() == 0
            &&& s2.next.waiters.len() == 0
            &&& s2.failed_epochs.contains_key(s.active.epoch)
            &&& s2.failed_epochs[s.active.epoch] == err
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

pub open spec fn flush_group_step(s: FlushGroupState, act: FlushGroupAction) -> (FlushGroupState, Seq<FlushCompletion>) {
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

pub proof fn lemma_flush_group_step_preserves_inv(s: FlushGroupState, act: FlushGroupAction)
    requires
        flush_group_inv(s),
    ensures
        ({
            let (s2, comps) = flush_group_step(s, act);
            &&& flush_group_inv(s2)
            &&& (forall|i: int| #![auto] 0 <= i < comps.len() && comps[i].result == UpstreamResult::Ok
                ==> ok_completion_justified(s2, comps[i]))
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
            lemma_flush_completion_ok_only_when_durable(s, req_id, result);
        }
        FlushGroupAction::FailAll { error } => lemma_fail_all_preserves_inv(s, error),
        FlushGroupAction::Reset => lemma_reset_preserves_inv(s),
    }
}

// --- Non-vacuous Flush Group-Commit Witness Traces ---

/// Concrete multi-write + late-flush trace:
/// writes 10, 11 -> flush f1 (epoch 1) -> write 10 Ok -> write 12 arrives ->
/// write 11 Ok -> issue FLUSH 100 -> late flush f2 (epoch 2, covers {12}) ->
/// FLUSH 100 Ok (f1 completes Ok, f2 stays pending in active epoch 2!) ->
/// write 12 Ok -> issue FLUSH 101 -> FLUSH 101 Ok (f2 completes Ok).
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

    // Late flush f2 arrives strictly after upstream FLUSH 100 was issued.
    let (s8, ef2) = spec_enqueue_flush(s7, f2);
    assert(ef2 == Ok(2nat));
    assert(s8.active.waiters =~= seq![f1]);
    assert(s8.next.waiters =~= seq![f2]);
    assert(s8.next.covered_writes =~= set![12nat]);
    assert(in_flight_tok_set(s7.in_flight_tok) =~= set![2nat]) by {
        assert forall|t: nat| in_flight_tok_set(s7.in_flight_tok).contains(t)
            == (set![2nat]).contains(t) by {
            if t == 2 {
                assert(s7.in_flight_tok.contains_key(12) && s7.in_flight_tok[12] == 2);
            }
        }
    }
    assert(s8.next.covered_toks =~= set![2nat]);
    assert(s8.waiter_arrival_toks[f2] =~= set![2nat]);

    // FLUSH 100 completes Ok -> f1 completes Ok, f2 promoted to active (epoch 2).
    let (s9, c1) = spec_on_flush_completion(s8, 100, UpstreamResult::Ok);
    assert(c1.len() == 1);
    assert(c1[0].epoch == 1 && c1[0].waiter == f1 && c1[0].result == UpstreamResult::Ok);
    assert(s9.active.epoch == 2);
    assert(s9.active.waiters =~= seq![f2]);
    assert(s9.active.covered_writes.len() == 1);
    assert(s9.active.phase == FlushEpochPhase::WaitingForWrites);

    // Write 12 completes Ok -> epoch 2 moves to Collecting.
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

    // Verify full invariant & justification through every step.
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

/// Concrete write-failure fan-out witness trace:
/// writes 20, 21 -> coalesced flushes f1, f2 (epoch 1) -> write 20 IoError ->
/// write 21 Ok -> epoch 1 aborts immediately with NO upstream flush issued,
/// delivering IoError to BOTH f1 and f2.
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

/// Concrete upstream `FLUSH` failure fan-out witness trace across two waiters
/// plus a clean promoted late waiter.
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

/// Concrete `u64::MAX` epoch exhaustion trace matching `flush_group.rs:664-679`.
pub proof fn lemma_witness_epoch_exhaustion_trace()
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
        tracked_writes_total: 0,
        completed_writes_total: 0,
        cleared_writes_total: 0,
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

    // Active (u64::MAX - 1) completes -> u64::MAX promoted, next sentinel 0 is blocked.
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

    // Final epoch (u64::MAX) completes -> fully exhausted, no wrap to 0.
    let (s_exhausted, _) = spec_on_flush_completion(s_issued, 901, UpstreamResult::Ok);
    lemma_on_flush_completion_preserves_inv(s_issued, 901, UpstreamResult::Ok);
    assert(s_exhausted.epochs_exhausted);
    assert(spec_enqueue_flush(s_exhausted, w_new)
        == (s_exhausted, Err(FlushGroupError::EpochExhausted)));
}

fn main() {}

} // verus!
