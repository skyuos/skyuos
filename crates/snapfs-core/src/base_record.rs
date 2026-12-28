//! Per-agent fast-path base record for incremental SnapFS `send`/`recv`
//! (`docs/skyuos-design.md` §6.3).
//!
//! Birth-TXG pruning in [`send_incremental`] is sound only when the base is a
//! verified ancestor of the target *in the sending pool's own local history*.
//! Partition 0 therefore records, per agent, the single checkpoint manifest
//! whose logical tree the pool matched at a **pool-local** TXG:
//!
//! - Set on a remote pin ([`AgentBaseState::set_from_pin`], taking an explicit
//!   local TXG) or on a successful `recv` ([`AgentBaseState::set_from_recv`],
//!   taking [`RecvSummary`], whose only TXG is
//!   [`RecvSummary::local_commit_txg`]).
//! - Never populated from [`SendSummary::sender_txg`](crate::SendSummary::sender_txg)
//!   or any remote manifest's `sender_txg`.
//! - Cleared on rollback ([`AgentBaseState::clear_on_rollback`]) or branch
//!   switch ([`AgentBaseState::clear_on_branch_switch`]), forcing the next send
//!   to fall back to [`send_full`](crate::send_full) or a verified common
//!   ancestor.
//! - Updated **only** after `recv` commits cleanly; a failed or rolled-back
//!   `recv` leaves the previous record untouched.

use alloc::collections::BTreeMap;
use core::fmt;

use ckpt_types::{ManifestId, DIGEST_128_LEN, LINEAGE_ID_LEN};

use crate::blkptr::BlkPtr;
use crate::block_io::BlockIo;
use crate::cache::BlockCache;
use crate::objset::{ObjSetError, ObjSetRoot};
use crate::recv::{
    recv_bytes, recv_bytes_with_tracker, recv_stream, recv_stream_with_tracker, RecvError,
    RecvOptions, RecvSummary,
};
use crate::release::ReleaseTracker;
use crate::send::{SendError, SendSummary, StreamSink};
use crate::send_inc::send_incremental;
use crate::stream::{StreamBase, StreamHeader, StreamRecord};
use crate::txg::Pool;
use crate::types::{ObjectId, Txg};
use crate::uberblock::PoolLayout;

/// Single-writer lineage identifier (16 bytes).
///
/// Matches `ckpt_types::LINEAGE_ID_LEN` and `partition0_io::LineageId`.
pub type LineageId = [u8; LINEAGE_ID_LEN];

/// Per-agent fast-path base record anchoring incremental `send`/`recv`
/// (`docs/skyuos-design.md` §6.3).
///
/// Captures the single checkpoint manifest that the local pool's live dataset
/// matched at `local_txg` by CoW alone, with no intervening restore, `recv`,
/// rollback, or branch switch.
///
/// # Local TXG discipline
///
/// `local_txg` is **always** a pool-local transaction group number — never a
/// remote manifest's `sender_txg`. A pool restored at local TXG `1` from a
/// manifest whose `sender_txg` is `500` records `local_txg = Txg(1)`, so writes
/// at local TXG `2` are never skipped by incremental pruning.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseRecord {
    /// Content-addressed identifier of the base checkpoint manifest.
    pub manifest_id: ManifestId,
    /// Placement-independent logical digest (`BLAKE3-128`) of the base tree.
    pub base_logical_digest: [u8; DIGEST_128_LEN],
    /// Pool-local TXG at which the live dataset tree matched this manifest.
    pub local_txg: Txg,
    /// Single-writer lineage identifier for this agent's active chain.
    pub lineage_id: LineageId,
    /// Sender `ObjSetRoot::next_generation` corresponding to `local_txg`, when
    /// known (enables target-only incremental sends with zero base reads).
    pub next_generation: Option<u64>,
}

impl BaseRecord {
    /// Constructs a [`BaseRecord`] after a checkpoint pin using the sending
    /// pool's explicit **local** TXG (never a remote `sender_txg`).
    #[inline]
    pub const fn from_pin(
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        lineage_id: LineageId,
    ) -> Self {
        Self {
            manifest_id,
            base_logical_digest,
            local_txg,
            lineage_id,
            next_generation: None,
        }
    }

    /// Constructs a [`BaseRecord`] after a checkpoint pin including the base
    /// root's exact `ObjSetRoot::next_generation` counter.
    #[inline]
    pub const fn from_pin_with_next_gen(
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        lineage_id: LineageId,
        next_generation: u64,
    ) -> Self {
        Self {
            manifest_id,
            base_logical_digest,
            local_txg,
            lineage_id,
            next_generation: Some(next_generation),
        }
    }

    /// Constructs a [`BaseRecord`] strictly from a committed [`RecvSummary`].
    ///
    /// Type-safe separation from `sender_txg`: [`RecvSummary`] carries only
    /// [`RecvSummary::local_commit_txg`] and never exposes `sender_txg`.
    #[inline]
    pub const fn from_recv(manifest_id: ManifestId, summary: &RecvSummary) -> Self {
        Self {
            manifest_id,
            base_logical_digest: summary.root_logical_blake3,
            local_txg: summary.local_commit_txg,
            lineage_id: summary.header.lineage_id,
            next_generation: Some(summary.local_next_generation),
        }
    }

    /// Returns the wire-level [`StreamBase`] corresponding to this record.
    #[inline]
    pub const fn stream_base(&self) -> StreamBase {
        StreamBase {
            manifest_id: self.manifest_id,
            root_logical: self.base_logical_digest,
        }
    }

    /// Verifies that this record permits a fast-path incremental send from
    /// `base_root_bp` to `target_root_bp` on `target_lineage`.
    ///
    /// Checks lineage equality, canonical hole form, logical digest match, and
    /// local TXG monotonicity (`base_root_bp.birth_txg <= self.local_txg <=
    /// target_root_bp.birth_txg`) with zero block I/O.
    pub fn check_for_incremental(
        &self,
        target_lineage: LineageId,
        base_root_bp: &BlkPtr,
        target_root_bp: &BlkPtr,
    ) -> Result<(), BaseRecordError> {
        if self.lineage_id != target_lineage {
            return Err(BaseRecordError::LineageMismatch {
                expected: self.lineage_id,
                actual: target_lineage,
            });
        }
        let base_logical = if base_root_bp.is_hole() {
            if *base_root_bp != BlkPtr::hole() {
                return Err(BaseRecordError::NonCanonicalHole);
            }
            ObjSetRoot::empty().logical_blake3()?
        } else {
            base_root_bp.logical_blake3
        };
        if base_logical != self.base_logical_digest {
            return Err(BaseRecordError::BaseDigestMismatch {
                expected: self.base_logical_digest,
                actual: base_logical,
            });
        }
        if base_root_bp.birth_txg > self.local_txg {
            return Err(BaseRecordError::BaseTxgRegression {
                base_birth_txg: base_root_bp.birth_txg,
                local_txg: self.local_txg,
            });
        }
        if self.local_txg > target_root_bp.birth_txg {
            return Err(BaseRecordError::TargetTxgRegression {
                local_txg: self.local_txg,
                target_birth_txg: target_root_bp.birth_txg,
            });
        }
        Ok(())
    }
}

/// Per-agent base-record state tracking the active lineage and optional
/// fast-path [`BaseRecord`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AgentBaseState {
    active_lineage: Option<LineageId>,
    base: Option<BaseRecord>,
}

impl AgentBaseState {
    /// Creates an empty state with no active lineage and no base record.
    #[inline]
    pub const fn new() -> Self {
        Self {
            active_lineage: None,
            base: None,
        }
    }

    /// Creates a state pinned to `lineage_id` with no base record yet.
    #[inline]
    pub const fn with_lineage(lineage_id: LineageId) -> Self {
        Self {
            active_lineage: Some(lineage_id),
            base: None,
        }
    }

    /// Returns the recorded fast-path [`BaseRecord`], if any.
    #[inline]
    pub const fn current(&self) -> Option<&BaseRecord> {
        self.base.as_ref()
    }

    /// Returns the agent's active lineage identifier, if established.
    #[inline]
    pub const fn active_lineage(&self) -> Option<LineageId> {
        self.active_lineage
    }

    /// Returns the recorded base [`ManifestId`] for [`RecvOptions::current_base`].
    #[inline]
    pub const fn manifest_id(&self) -> Option<ManifestId> {
        match &self.base {
            Some(rec) => Some(rec.manifest_id),
            None => None,
        }
    }

    /// Sets the fast-path base record after a checkpoint pin using the pool's
    /// explicit **local** TXG (never `sender_txg`).
    ///
    /// Rejects cross-lineage updates unless [`Self::clear_on_branch_switch`]
    /// was called first, and rejects local TXG regressions on the same lineage
    /// unless [`Self::clear_on_rollback`] was called first.
    pub fn set_from_pin(
        &mut self,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        lineage_id: LineageId,
    ) -> Result<(), BaseRecordError> {
        if let Some(active) = self.active_lineage {
            if active != lineage_id {
                return Err(BaseRecordError::LineageMismatch {
                    expected: active,
                    actual: lineage_id,
                });
            }
        }
        if let Some(existing) = &self.base {
            if local_txg < existing.local_txg {
                return Err(BaseRecordError::LocalTxgRegression {
                    recorded_txg: existing.local_txg,
                    provided_txg: local_txg,
                });
            }
        }
        self.active_lineage = Some(lineage_id);
        self.base = Some(BaseRecord::from_pin(
            manifest_id,
            base_logical_digest,
            local_txg,
            lineage_id,
        ));
        Ok(())
    }

    /// Sets the fast-path base after a remote pin including the base root's
    /// exact `ObjSetRoot::next_generation` counter.
    pub fn set_from_pin_with_next_gen(
        &mut self,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        lineage_id: LineageId,
        next_generation: u64,
    ) -> Result<(), BaseRecordError> {
        self.set_from_pin(manifest_id, base_logical_digest, local_txg, lineage_id)?;
        if let Some(rec) = self.base.as_mut() {
            rec.next_generation = Some(next_generation);
        }
        Ok(())
    }

    /// Returns the base root's recorded `next_generation`, if available.
    #[inline]
    pub fn next_generation(&self) -> Option<u64> {
        self.base.and_then(|r| r.next_generation)
    }

    /// Sets the fast-path base record strictly from a committed [`RecvSummary`].
    ///
    /// Always binds `local_txg` to [`RecvSummary::local_commit_txg`] (never
    /// `sender_txg`). For incremental streams (`summary.header.base.is_some()`),
    /// verifies that the incoming lineage, base manifest ID, base logical
    /// digest, and TXG monotonicity match the currently recorded base. For full
    /// streams (`summary.header.base.is_none()`), atomically establishes the
    /// target lineage and base record.
    pub fn set_from_recv(
        &mut self,
        received_manifest_id: ManifestId,
        summary: &RecvSummary,
    ) -> Result<(), BaseRecordError> {
        if summary.header.base.is_some() {
            self.check_recv_header(&summary.header)?;
            if let Some(existing) = &self.base {
                if summary.local_commit_txg < existing.local_txg {
                    return Err(BaseRecordError::LocalTxgRegression {
                        recorded_txg: existing.local_txg,
                        provided_txg: summary.local_commit_txg,
                    });
                }
            }
        }
        self.active_lineage = Some(summary.header.lineage_id);
        self.base = Some(BaseRecord::from_recv(received_manifest_id, summary));
        Ok(())
    }

    /// Clears the fast-path base record after a pool rollback while keeping the
    /// active lineage intact, forcing the next send to be a full send (or
    /// fallback from a verified common ancestor).
    #[inline]
    pub fn clear_on_rollback(&mut self) {
        self.base = None;
    }

    /// Clears the fast-path base record and records `new_lineage` after a
    /// branch switch, forcing the next send to be a full send (or fallback from
    /// a verified common ancestor).
    #[inline]
    pub fn clear_on_branch_switch(&mut self, new_lineage: LineageId) {
        self.active_lineage = Some(new_lineage);
        self.base = None;
    }

    /// Verifies that a recorded fast-path base exists and satisfies
    /// [`BaseRecord::check_for_incremental`] for the target lineage and roots.
    pub fn check_for_incremental(
        &self,
        target_lineage: LineageId,
        base_root_bp: &BlkPtr,
        target_root_bp: &BlkPtr,
    ) -> Result<&BaseRecord, BaseRecordError> {
        let Some(record) = self.base.as_ref() else {
            return Err(BaseRecordError::NoBase);
        };
        record.check_for_incremental(target_lineage, base_root_bp, target_root_bp)?;
        Ok(record)
    }

    /// Verifies an incoming [`StreamHeader`] against this base record before
    /// running `recv`.
    ///
    /// Full streams (`header.base == None`) are always allowed (full-replace
    /// semantics may initialize or switch lineage upon commit). Incremental
    /// streams must have a recorded base whose `lineage_id`, `manifest_id`, and
    /// `base_logical_digest` all match the header.
    pub fn check_recv_header(&self, header: &StreamHeader) -> Result<(), BaseRecordError> {
        let Some(stream_base) = header.base else {
            return Ok(());
        };
        let Some(record) = self.base.as_ref() else {
            return Err(BaseRecordError::NoBase);
        };
        if record.lineage_id != header.lineage_id {
            return Err(BaseRecordError::LineageMismatch {
                expected: record.lineage_id,
                actual: header.lineage_id,
            });
        }
        if record.manifest_id != stream_base.manifest_id {
            return Err(BaseRecordError::BaseManifestMismatch {
                expected: stream_base.manifest_id,
                actual: Some(record.manifest_id),
            });
        }
        if record.base_logical_digest != stream_base.root_logical {
            return Err(BaseRecordError::BaseDigestMismatch {
                expected: record.base_logical_digest,
                actual: stream_base.root_logical,
            });
        }
        Ok(())
    }
}

/// Multi-agent table of [`AgentBaseState`] records keyed by agent/partition ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseRecordTable {
    entries: BTreeMap<u64, AgentBaseState>,
}

impl BaseRecordTable {
    /// Creates an empty per-agent base-record table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of tracked agent entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no agent entries are present.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the state for `agent_id`, if present.
    #[inline]
    pub fn get(&self, agent_id: u64) -> Option<&AgentBaseState> {
        self.entries.get(&agent_id)
    }

    /// Returns mutable state for `agent_id`, if present.
    #[inline]
    pub fn get_mut(&mut self, agent_id: u64) -> Option<&mut AgentBaseState> {
        self.entries.get_mut(&agent_id)
    }

    /// Returns mutable state for `agent_id`, inserting a fresh entry if absent.
    #[inline]
    pub fn entry_or_insert(&mut self, agent_id: u64) -> &mut AgentBaseState {
        self.entries.entry(agent_id).or_default()
    }

    /// Returns the current [`BaseRecord`] for `agent_id`, if set.
    #[inline]
    pub fn base(&self, agent_id: u64) -> Option<&BaseRecord> {
        self.entries
            .get(&agent_id)
            .and_then(AgentBaseState::current)
    }

    /// Sets `agent_id`'s base record from a checkpoint pin with explicit local TXG.
    pub fn set_from_pin(
        &mut self,
        agent_id: u64,
        manifest_id: ManifestId,
        base_logical_digest: [u8; DIGEST_128_LEN],
        local_txg: Txg,
        lineage_id: LineageId,
    ) -> Result<(), BaseRecordError> {
        self.entry_or_insert(agent_id).set_from_pin(
            manifest_id,
            base_logical_digest,
            local_txg,
            lineage_id,
        )
    }

    /// Sets `agent_id`'s base record from a committed [`RecvSummary`].
    pub fn set_from_recv(
        &mut self,
        agent_id: u64,
        received_manifest_id: ManifestId,
        summary: &RecvSummary,
    ) -> Result<(), BaseRecordError> {
        self.entry_or_insert(agent_id)
            .set_from_recv(received_manifest_id, summary)
    }

    /// Clears `agent_id`'s fast-path base record after a rollback.
    #[inline]
    pub fn clear_on_rollback(&mut self, agent_id: u64) {
        if let Some(state) = self.entries.get_mut(&agent_id) {
            state.clear_on_rollback();
        }
    }

    /// Clears `agent_id`'s fast-path base record and switches its active lineage.
    #[inline]
    pub fn clear_on_branch_switch(&mut self, agent_id: u64, new_lineage: LineageId) {
        self.entry_or_insert(agent_id)
            .clear_on_branch_switch(new_lineage);
    }

    /// Removes and returns the state for `agent_id`, if present.
    #[inline]
    pub fn remove(&mut self, agent_id: u64) -> Option<AgentBaseState> {
        self.entries.remove(&agent_id)
    }
}

/// Errors returned when checking or updating a fast-path [`BaseRecord`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BaseRecordError {
    /// No fast-path base record is present (never set, or cleared on rollback
    /// or branch switch).
    NoBase,
    /// Incoming or target lineage did not match the recorded/active lineage.
    LineageMismatch {
        /// Lineage currently recorded in the base state.
        expected: LineageId,
        /// Lineage presented by the caller or incoming stream.
        actual: LineageId,
    },
    /// Base root pointer's `birth_txg` exceeded the recorded local TXG.
    BaseTxgRegression {
        /// `birth_txg` stored in `base_root_bp`.
        base_birth_txg: Txg,
        /// Local TXG recorded in [`BaseRecord`].
        local_txg: Txg,
    },
    /// Recorded local TXG exceeded the target root pointer's `birth_txg`.
    TargetTxgRegression {
        /// Local TXG recorded in [`BaseRecord`].
        local_txg: Txg,
        /// `birth_txg` stored in `target_root_bp`.
        target_birth_txg: Txg,
    },
    /// Attempted to overwrite a base record on the same lineage with an earlier
    /// local TXG without calling [`AgentBaseState::clear_on_rollback`] first.
    LocalTxgRegression {
        /// Local TXG currently recorded.
        recorded_txg: Txg,
        /// Earlier local TXG supplied by the caller.
        provided_txg: Txg,
    },
    /// Incremental stream header's base [`ManifestId`] did not match the
    /// recorded base record.
    BaseManifestMismatch {
        /// Base manifest ID named in the stream header.
        expected: ManifestId,
        /// Base manifest ID currently recorded.
        actual: Option<ManifestId>,
    },
    /// Logical digest of the base root or stream header did not match the
    /// recorded [`BaseRecord::base_logical_digest`].
    BaseDigestMismatch {
        /// Digest recorded in [`BaseRecord`].
        expected: [u8; DIGEST_128_LEN],
        /// Digest found on the root pointer or stream header.
        actual: [u8; DIGEST_128_LEN],
    },
    /// Hole `base_root_bp` contained nonzero fields.
    NonCanonicalHole,
    /// Failed to compute the empty `ObjSetRoot` logical digest.
    ObjSet(ObjSetError),
}

impl BaseRecordError {
    /// Returns `true` when this error means the caller should fall back to a
    /// full send (or a verified common ancestor send) rather than aborting.
    #[inline]
    pub const fn should_fallback_to_full(&self) -> bool {
        matches!(
            self,
            Self::NoBase
                | Self::LineageMismatch { .. }
                | Self::BaseTxgRegression { .. }
                | Self::TargetTxgRegression { .. }
                | Self::BaseDigestMismatch { .. }
        )
    }
}

impl fmt::Display for BaseRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBase => f.write_str("no fast-path base record set; full send required"),
            Self::LineageMismatch { expected, actual } => write!(
                f,
                "base record lineage mismatch: expected {expected:02x?}, got {actual:02x?}"
            ),
            Self::BaseTxgRegression {
                base_birth_txg,
                local_txg,
            } => write!(
                f,
                "base root birth_txg {} exceeds recorded local_txg {}",
                base_birth_txg.get(),
                local_txg.get()
            ),
            Self::TargetTxgRegression {
                local_txg,
                target_birth_txg,
            } => write!(
                f,
                "recorded local_txg {} exceeds target root birth_txg {}",
                local_txg.get(),
                target_birth_txg.get()
            ),
            Self::LocalTxgRegression {
                recorded_txg,
                provided_txg,
            } => write!(
                f,
                "local TXG regression without rollback clear: recorded {}, provided {}",
                recorded_txg.get(),
                provided_txg.get()
            ),
            Self::BaseManifestMismatch { expected, actual } => match actual {
                Some(got) => write!(
                    f,
                    "base record manifest mismatch: stream expects {expected:?}, recorded {got:?}"
                ),
                None => write!(
                    f,
                    "base record manifest mismatch: stream expects {expected:?}, none recorded"
                ),
            },
            Self::BaseDigestMismatch { expected, actual } => write!(
                f,
                "base record logical digest mismatch: expected {expected:02x?}, got {actual:02x?}"
            ),
            Self::NonCanonicalHole => f.write_str("non-canonical hole base root BlkPtr"),
            Self::ObjSet(err) => write!(f, "base record ObjSet error: {err}"),
        }
    }
}

impl core::error::Error for BaseRecordError {}

impl From<ObjSetError> for BaseRecordError {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

/// Error returned by [`send_incremental_with_base`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BaseSendError<E> {
    /// Fast-path base record check rejected the incremental send before I/O.
    Base(BaseRecordError),
    /// Underlying [`send_incremental`] failed.
    Send(SendError<E>),
}

impl<E> BaseSendError<E> {
    /// Returns `true` when the fast-path check failed in a way that permits
    /// falling back to [`send_full`](crate::send_full).
    #[inline]
    pub const fn should_fallback_to_full(&self) -> bool {
        match self {
            Self::Base(err) => err.should_fallback_to_full(),
            Self::Send(_) => false,
        }
    }
}

impl<E: fmt::Display> fmt::Display for BaseSendError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base(err) => write!(f, "incremental base check failed: {err}"),
            Self::Send(err) => write!(f, "incremental send failed: {err}"),
        }
    }
}

impl<E: core::error::Error> core::error::Error for BaseSendError<E> {}

impl<E> From<BaseRecordError> for BaseSendError<E> {
    #[inline]
    fn from(err: BaseRecordError) -> Self {
        Self::Base(err)
    }
}

impl<E> From<SendError<E>> for BaseSendError<E> {
    #[inline]
    fn from(err: SendError<E>) -> Self {
        Self::Send(err)
    }
}

/// Error returned by `recv_*_with_base` helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BaseRecvError {
    /// Base-record validation rejected the stream before modifying pool state.
    Base(BaseRecordError),
    /// Underlying `recv` failed; `base_state` was left untouched.
    Recv(RecvError),
}

impl BaseRecvError {
    /// Returns `true` if this error wraps a storage [`BlockIoError`](crate::BlockIoError).
    #[inline]
    pub const fn is_io_error(&self) -> bool {
        match self {
            Self::Base(_) => false,
            Self::Recv(err) => err.is_io_error(),
        }
    }
}

impl fmt::Display for BaseRecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base(err) => write!(f, "recv base check failed: {err}"),
            Self::Recv(err) => write!(f, "recv failed: {err}"),
        }
    }
}

impl core::error::Error for BaseRecvError {}

impl From<BaseRecordError> for BaseRecvError {
    #[inline]
    fn from(err: BaseRecordError) -> Self {
        Self::Base(err)
    }
}

impl From<RecvError> for BaseRecvError {
    #[inline]
    fn from(err: RecvError) -> Self {
        Self::Recv(err)
    }
}

/// Validates `base_state` against `target_lineage`, `base_root_bp`, and
/// `target_root_bp`, then delegates to [`send_incremental`] using the recorded
/// `manifest_id` and pool-local `local_txg`.
///
/// Missing bases (including those cleared by rollback or branch switch),
/// cross-lineage targets, base digest mismatches, and local TXG regressions are
/// rejected **before** touching `io`, `cache`, or `sink`.
#[allow(clippy::too_many_arguments)]
pub fn send_incremental_with_base<D: BlockIo, S: StreamSink>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    base_state: &AgentBaseState,
    base_root_bp: &BlkPtr,
    target_root_bp: &BlkPtr,
    target_lineage: LineageId,
    sink: &mut S,
) -> Result<SendSummary, BaseSendError<S::Error>> {
    let record = base_state.check_for_incremental(target_lineage, base_root_bp, target_root_bp)?;
    send_incremental(
        io,
        cache,
        layout,
        base_root_bp,
        record.manifest_id,
        record.local_txg,
        target_root_bp,
        target_lineage,
        sink,
    )
    .map_err(BaseSendError::Send)
}

/// Applies a decoded stream to `pool` using `base_state` for incremental base
/// and lineage checks, updating `base_state` from
/// [`RecvSummary::local_commit_txg`] **only** if `recv` succeeds.
///
/// On any failure or rollback (including digest mismatch), `base_state` is left
/// completely unchanged.
#[allow(clippy::too_many_arguments)]
pub fn recv_stream_with_base(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    header: &StreamHeader,
    records: &[StreamRecord],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    recv_stream_with_base_inner(
        pool,
        io,
        None,
        base_state,
        received_manifest_id,
        header,
        records,
        root_dir_id,
        try_lz4,
        timestamp_ns,
    )
}

/// Like [`recv_stream_with_base`], additionally enqueuing prior-TXG freed
/// blocks into `tracker` on commit.
#[allow(clippy::too_many_arguments)]
pub fn recv_stream_with_base_and_tracker(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: &mut ReleaseTracker,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    header: &StreamHeader,
    records: &[StreamRecord],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    recv_stream_with_base_inner(
        pool,
        io,
        Some(tracker),
        base_state,
        received_manifest_id,
        header,
        records,
        root_dir_id,
        try_lz4,
        timestamp_ns,
    )
}

/// Strictly decodes canonical stream `bytes`, checks the header prefix against
/// `base_state` before decoding the record body, applies the stream in one
/// local TXG, and updates `base_state` from [`RecvSummary::local_commit_txg`]
/// **only** on success.
#[allow(clippy::too_many_arguments)]
pub fn recv_bytes_with_base(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    bytes: &[u8],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    recv_bytes_with_base_inner(
        pool,
        io,
        None,
        base_state,
        received_manifest_id,
        bytes,
        root_dir_id,
        try_lz4,
        timestamp_ns,
    )
}

/// Like [`recv_bytes_with_base`], additionally enqueuing prior-TXG freed blocks
/// into `tracker` on commit.
#[allow(clippy::too_many_arguments)]
pub fn recv_bytes_with_base_and_tracker(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: &mut ReleaseTracker,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    bytes: &[u8],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    recv_bytes_with_base_inner(
        pool,
        io,
        Some(tracker),
        base_state,
        received_manifest_id,
        bytes,
        root_dir_id,
        try_lz4,
        timestamp_ns,
    )
}

fn check_recv_preflight(
    base_state: &AgentBaseState,
    header: &StreamHeader,
    pool_committed_txg: Txg,
) -> Result<(), BaseRecordError> {
    base_state.check_recv_header(header)?;
    if header.base.is_some() {
        if let Some(existing) = base_state.current() {
            if pool_committed_txg < existing.local_txg {
                return Err(BaseRecordError::LocalTxgRegression {
                    recorded_txg: existing.local_txg,
                    provided_txg: pool_committed_txg,
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn recv_stream_with_base_inner(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: Option<&mut ReleaseTracker>,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    header: &StreamHeader,
    records: &[StreamRecord],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    check_recv_preflight(base_state, header, pool.committed_txg())?;
    let opts = RecvOptions {
        current_base: base_state.manifest_id(),
        root_dir_id,
        try_lz4,
        timestamp_ns,
    };
    let summary = match tracker {
        Some(t) => recv_stream_with_tracker(pool, io, t, header, records, opts)?,
        None => recv_stream(pool, io, header, records, opts)?,
    };
    base_state.set_from_recv(received_manifest_id, &summary)?;
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn recv_bytes_with_base_inner(
    pool: &mut Pool,
    io: &mut impl BlockIo,
    tracker: Option<&mut ReleaseTracker>,
    base_state: &mut AgentBaseState,
    received_manifest_id: ManifestId,
    bytes: &[u8],
    root_dir_id: Option<ObjectId>,
    try_lz4: bool,
    timestamp_ns: u64,
) -> Result<RecvSummary, BaseRecvError> {
    let (header, _) = StreamHeader::decode_prefix(bytes)
        .map_err(|err| BaseRecvError::Recv(RecvError::Stream(err)))?;
    check_recv_preflight(base_state, &header, pool.committed_txg())?;
    let opts = RecvOptions {
        current_base: base_state.manifest_id(),
        root_dir_id,
        try_lz4,
        timestamp_ns,
    };
    let summary = match tracker {
        Some(t) => recv_bytes_with_tracker(pool, io, t, bytes, opts)?,
        None => recv_bytes(pool, io, bytes, opts)?,
    };
    base_state.set_from_recv(received_manifest_id, &summary)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::cow::{cow_write_block, BlockAllocError, BlockAllocator, CowCtx};
    use crate::objset::ObjSet;
    use crate::send::{send_full, EncodedStreamSink};
    use crate::stream::{decode_stream, StreamRecord};
    use crate::types::{BlockId, BlockIoError, BLOCK_SIZE};
    use crate::uberblock::{ObjectType, PoolLayout, DEFAULT_LOG_BLOCKS};

    struct MemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        reads: usize,
        writes: usize,
        flushes: usize,
    }

    impl MemIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                reads: 0,
                writes: 0,
                flushes: 0,
            }
        }
    }

    impl BlockIo for MemIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            self.reads += count;
            for i in 0..count {
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                    .copy_from_slice(&self.blocks[start.get() as usize + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            self.writes += count;
            for i in 0..count {
                self.blocks[start.get() as usize + i]
                    .copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct BumpAlloc {
        next: u64,
        end: u64,
    }

    impl BumpAlloc {
        fn new(layout: &PoolLayout) -> Self {
            Self {
                next: layout.data_start().get(),
                end: layout.data_end().get(),
            }
        }
    }

    impl BlockAllocator for BumpAlloc {
        fn alloc_block(&mut self) -> Result<BlockId, BlockAllocError> {
            if self.next >= self.end {
                return Err(BlockAllocError::NoSpace);
            }
            let id = BlockId::new(self.next);
            self.next += 1;
            Ok(id)
        }
    }

    struct CollectSink {
        header: Option<StreamHeader>,
        records: Vec<StreamRecord>,
    }

    impl CollectSink {
        fn new() -> Self {
            Self {
                header: None,
                records: Vec::new(),
            }
        }
    }

    impl StreamSink for CollectSink {
        type Error = ();

        fn on_header(&mut self, header: &StreamHeader) -> Result<(), ()> {
            self.header = Some(*header);
            Ok(())
        }

        fn on_record(&mut self, record: &StreamRecord) -> Result<(), ()> {
            self.records.push(record.clone());
            Ok(())
        }
    }

    fn test_layout(data_blocks: u64) -> PoolLayout {
        let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
        PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid layout")
    }

    fn pattern_block(seed: u8) -> Box<[u8; BLOCK_SIZE]> {
        let mut buf = Box::new([0u8; BLOCK_SIZE]);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i / 32) as u8).max(1);
        }
        buf
    }

    fn manifest_id(tag: u8) -> ManifestId {
        ManifestId::from_bytes([tag; 32])
    }

    fn lineage(tag: u8) -> LineageId {
        [tag; LINEAGE_ID_LEN]
    }

    #[test]
    fn set_from_pin_accepts_matching_incremental_fast_path() {
        let layout = test_layout(256);
        let mut io = MemIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();
        let lin = lineage(0xA1);
        let m1 = manifest_id(0x01);

        let f = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 100)
            .unwrap();
        let blk0 = pattern_block(0x31);
        pool.write_object_block(&mut io, f, 0, &blk0, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();

        let mut sink_full = EncodedStreamSink::new(|_bytes: &[u8]| Ok::<(), ()>(()));
        let mut send_cache = BlockCache::new(64).unwrap();
        let full_sum = send_full(
            &mut io,
            &mut send_cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink_full,
        )
        .unwrap();

        let mut state = AgentBaseState::new();
        state
            .set_from_pin(
                m1,
                full_sum.header.target_root_logical,
                c1.committed_txg,
                lin,
            )
            .unwrap();
        assert_eq!(state.active_lineage(), Some(lin));
        assert_eq!(state.manifest_id(), Some(m1));
        assert_eq!(state.current().unwrap().local_txg, c1.committed_txg);

        // Local write at next TXG.
        let blk1 = pattern_block(0x52);
        pool.write_object_block(&mut io, f, 1, &blk1, Some(2 * BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();

        let mut sink_inc = CollectSink::new();
        let inc_sum = send_incremental_with_base(
            &mut io,
            &mut send_cache,
            &layout,
            &state,
            &c1.uberblock.as_ref().unwrap().root_bp,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink_inc,
        )
        .unwrap();

        assert_eq!(
            inc_sum.header.base,
            Some(StreamBase {
                manifest_id: m1,
                root_logical: full_sum.header.target_root_logical,
            })
        );
        // Only block 1 was written; block 0 born at TXG 1 was pruned.
        assert_eq!(inc_sum.write_count, 1);
        let write_blocks: Vec<u64> = sink_inc
            .records
            .iter()
            .filter_map(|r| match r {
                StreamRecord::Write { block_idx, .. } => Some(*block_idx),
                _ => None,
            })
            .collect();
        assert_eq!(write_blocks, vec![1]);
    }

    #[test]
    fn large_sender_txg_binds_local_commit_txg_and_does_not_prune_txg_2() {
        let layout = test_layout(256);
        let mut sender_io = MemIo::new(layout.total_blocks());
        let mut sender_cache = BlockCache::new(64).unwrap();
        let mut sender_alloc = BumpAlloc::new(&layout);
        let sender_txg = Txg::new(500);
        let lin = lineage(0xB2);
        let m_remote = manifest_id(0x50);

        // Construct a sender root genuinely stamped at sender_txg = 500.
        let mut os = ObjSet::empty();
        let dir = os
            .alloc_object(
                ObjectType::Directory,
                0o040_755,
                0,
                0,
                500,
                &mut sender_io,
                &mut sender_cache,
                &layout,
            )
            .unwrap();
        os.set_root_dir(dir, &mut sender_io, &mut sender_cache, &layout)
            .unwrap();
        let file = os
            .alloc_object(
                ObjectType::FileData,
                0o100_644,
                0,
                0,
                500,
                &mut sender_io,
                &mut sender_cache,
                &layout,
            )
            .unwrap();
        let dnode = os
            .get_dnode_checked(file, &mut sender_io, &mut sender_cache, &layout)
            .unwrap();
        let data_v1 = pattern_block(0x11);
        let cow = {
            let mut ctx = CowCtx {
                layout: &layout,
                curr_txg: sender_txg,
                try_lz4: false,
                io: &mut sender_io,
                cache: &mut sender_cache,
                alloc: &mut sender_alloc,
            };
            cow_write_block(&dnode, 0, &data_v1, Some(BLOCK_SIZE as u64), &mut ctx).unwrap()
        };
        os.update_dnode(file, cow.dnode, &mut sender_io, &mut sender_cache, &layout)
            .unwrap();
        let sender_commit = {
            let mut ctx = CowCtx {
                layout: &layout,
                curr_txg: sender_txg,
                try_lz4: false,
                io: &mut sender_io,
                cache: &mut sender_cache,
                alloc: &mut sender_alloc,
            };
            os.flush(&mut ctx).unwrap()
        };
        assert_eq!(sender_commit.root_bp.birth_txg, sender_txg);

        let mut stream_bytes = Vec::new();
        let mut enc_sink = EncodedStreamSink::new(|chunk: &[u8]| {
            stream_bytes.extend_from_slice(chunk);
            Ok::<(), ()>(())
        });
        let send_sum = send_full(
            &mut sender_io,
            &mut sender_cache,
            &layout,
            &sender_commit.root_bp,
            lin,
            &mut enc_sink,
        )
        .unwrap();
        assert_eq!(send_sum.sender_txg, Txg::new(500));
        assert!(!send_sum.root_dir_id.is_meta_dnode());

        // Restore into a fresh receiver pool at local TXG 1.
        // Pass send_sum.root_dir_id because FS23 StreamHeader omits it while
        // ObjSetRoot::logical_blake3 hashes it.
        let mut recv_io = MemIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x22; 32], 64).unwrap();
        let mut base_state = AgentBaseState::new();
        let recv_sum = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m_remote,
            &stream_bytes,
            Some(send_sum.root_dir_id),
            false,
            1_000,
        )
        .unwrap();

        assert_eq!(recv_sum.local_commit_txg, Txg::new(1));
        assert_eq!(
            recv_sum.root_logical_blake3,
            send_sum.header.target_root_logical
        );
        let rec = *base_state.current().expect("base record set on recv");
        assert_eq!(rec.local_txg, Txg::new(1));
        assert_ne!(rec.local_txg, send_sum.sender_txg);
        assert_eq!(rec.manifest_id, m_remote);
        assert_eq!(rec.lineage_id, lin);
        assert_eq!(BaseRecord::from_recv(m_remote, &recv_sum), rec);

        // Write a new block locally at TXG 2 on the restored pool.
        let dnode_recv = recv_pool
            .objset()
            .get_dnode(
                file.id,
                &mut recv_io,
                &mut BlockCache::new(32).unwrap(),
                &layout,
            )
            .unwrap();
        let file_handle = crate::objset::ObjHandle::new(file.id, dnode_recv.generation);
        let data_v2 = pattern_block(0x22);
        recv_pool
            .write_object_block(
                &mut recv_io,
                file_handle,
                1,
                &data_v2,
                Some(2 * BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        let c2 = recv_pool
            .commit_txg(&mut recv_io, 2_000, false, false)
            .unwrap();
        assert_eq!(c2.committed_txg, Txg::new(2));

        // Incremental send anchored at BaseRecord (local_txg = 1) must NOT skip
        // the local write at TXG 2.
        let mut recv_send_cache = BlockCache::new(64).unwrap();
        let mut inc_sink = CollectSink::new();
        let inc_sum = send_incremental_with_base(
            &mut recv_io,
            &mut recv_send_cache,
            &layout,
            &base_state,
            &recv_sum.commit.uberblock.as_ref().unwrap().root_bp,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut inc_sink,
        )
        .unwrap();
        assert_eq!(inc_sum.write_count, 1);
        let written: Vec<(u64, u8)> = inc_sink
            .records
            .iter()
            .filter_map(|r| match r {
                StreamRecord::Write {
                    block_idx, data, ..
                } => Some((*block_idx, data[0])),
                _ => None,
            })
            .collect();
        assert_eq!(written, vec![(1, data_v2[0])]);

        // Contrast: passing sender_txg (500) directly to send_incremental is
        // rejected with BirthTxgRegression (showing why BaseRecord never stores it).
        let mut bad_sink = CollectSink::new();
        let err = send_incremental(
            &mut recv_io,
            &mut recv_send_cache,
            &layout,
            &recv_sum.commit.uberblock.as_ref().unwrap().root_bp,
            m_remote,
            send_sum.sender_txg,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut bad_sink,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SendError::BirthTxgRegression {
                earlier,
                later,
            } if earlier == Txg::new(500) && later == Txg::new(2)
        ));
    }

    #[test]
    fn clear_on_rollback_and_branch_switch_force_full_send() {
        let layout = test_layout(128);
        let mut io = MemIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x33; 32], 64).unwrap();
        let lin_a = lineage(0x0A);
        let lin_b = lineage(0x0B);
        let m1 = manifest_id(0x11);
        let m2 = manifest_id(0x22);

        let f = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            f,
            0,
            &pattern_block(0x41),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c1 = pool.commit_txg(&mut io, 1, false, false).unwrap();

        let mut state = AgentBaseState::new();
        state
            .set_from_pin(
                m1,
                c1.uberblock.as_ref().unwrap().root_bp.logical_blake3,
                c1.committed_txg,
                lin_a,
            )
            .unwrap();

        // Rollback clears base while preserving active lineage.
        state.clear_on_rollback();
        assert_eq!(state.current(), None);
        assert_eq!(state.active_lineage(), Some(lin_a));

        let reads_before = io.reads;
        let mut cache = BlockCache::new(32).unwrap();
        let mut sink = CollectSink::new();
        let err = send_incremental_with_base(
            &mut io,
            &mut cache,
            &layout,
            &state,
            &c1.uberblock.as_ref().unwrap().root_bp,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin_a,
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err, BaseSendError::Base(BaseRecordError::NoBase));
        assert!(err.should_fallback_to_full());
        assert_eq!(io.reads, reads_before);
        assert!(sink.header.is_none());

        // Re-pin on same lineage after full send.
        state
            .set_from_pin(
                m1,
                c1.uberblock.as_ref().unwrap().root_bp.logical_blake3,
                c1.committed_txg,
                lin_a,
            )
            .unwrap();
        assert!(state.current().is_some());

        // Branch switch clears base and updates active lineage.
        state.clear_on_branch_switch(lin_b);
        assert_eq!(state.current(), None);
        assert_eq!(state.active_lineage(), Some(lin_b));

        for target_lin in [lin_a, lin_b] {
            let err = send_incremental_with_base(
                &mut io,
                &mut cache,
                &layout,
                &state,
                &c1.uberblock.as_ref().unwrap().root_bp,
                &c1.uberblock.as_ref().unwrap().root_bp,
                target_lin,
                &mut sink,
            )
            .unwrap_err();
            assert_eq!(err, BaseSendError::Base(BaseRecordError::NoBase));
            assert!(err.should_fallback_to_full());
        }

        // Pinning on old lineage lin_a after switching to lin_b is rejected.
        let err = state
            .set_from_pin(
                m2,
                c1.uberblock.as_ref().unwrap().root_bp.logical_blake3,
                c1.committed_txg,
                lin_a,
            )
            .unwrap_err();
        assert_eq!(
            err,
            BaseRecordError::LineageMismatch {
                expected: lin_b,
                actual: lin_a,
            }
        );

        // Pinning on the new lineage lin_b succeeds.
        state
            .set_from_pin(
                m2,
                c1.uberblock.as_ref().unwrap().root_bp.logical_blake3,
                c1.committed_txg,
                lin_b,
            )
            .unwrap();
        assert_eq!(state.current().unwrap().lineage_id, lin_b);
        assert_eq!(state.current().unwrap().manifest_id, m2);

        // Branch switch with the same lineage still conservatively clears base.
        state.clear_on_branch_switch(lin_b);
        assert_eq!(state.current(), None);
        assert_eq!(state.active_lineage(), Some(lin_b));
    }

    #[test]
    fn failed_recv_leaves_existing_base_record_unchanged() {
        let layout = test_layout(256);
        let mut sender_io = MemIo::new(layout.total_blocks());
        let mut sender_pool = Pool::new_empty(layout, [0x44; 32], 64).unwrap();
        let lin_1 = lineage(0xC1);
        let lin_2 = lineage(0xC2);
        let m1 = manifest_id(0x01);
        let m2 = manifest_id(0x02);
        let m3 = manifest_id(0x03);

        let f = sender_pool
            .alloc_object(&mut sender_io, ObjectType::FileData, 0o100_644, 0, 0, 10)
            .unwrap();
        let v1 = pattern_block(0x61);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = sender_pool
            .commit_txg(&mut sender_io, 10, false, false)
            .unwrap();

        let mut full_bytes = Vec::new();
        let mut send_cache = BlockCache::new(64).unwrap();
        let mut sink1 = EncodedStreamSink::new(|b: &[u8]| {
            full_bytes.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        let full_sum = send_full(
            &mut sender_io,
            &mut send_cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin_1,
            &mut sink1,
        )
        .unwrap();

        let mut recv_io = MemIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x55; 32], 64).unwrap();
        let mut base_state = AgentBaseState::new();
        let recv1 = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m1,
            &full_bytes,
            None,
            false,
            100,
        )
        .unwrap();
        let saved_state = base_state;
        assert_eq!(recv1.local_commit_txg, Txg::new(1));

        // Build a valid incremental stream, then corrupt target_root_logical so
        // recv applies replace/write and then rolls back on digest mismatch.
        let v2 = pattern_block(0x72);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = sender_pool
            .commit_txg(&mut sender_io, 20, false, false)
            .unwrap();

        let mut inc_bytes = Vec::new();
        let mut sink2 = EncodedStreamSink::new(|b: &[u8]| {
            inc_bytes.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        send_incremental(
            &mut sender_io,
            &mut send_cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            m1,
            c1.committed_txg,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin_1,
            &mut sink2,
        )
        .unwrap();

        let (mut bad_header, records) = decode_stream(&inc_bytes).unwrap();
        bad_header.target_root_logical[0] ^= 0xFF;

        let err = recv_stream_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m2,
            &bad_header,
            &records,
            None,
            false,
            200,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
        ));
        assert_eq!(base_state, saved_state);

        // Pool still has original v1 data intact.
        let mut out = [0u8; BLOCK_SIZE];
        recv_pool
            .read_object_block(&mut recv_io, f, 0, &mut out)
            .unwrap();
        assert_eq!(out, *v1);

        // Corrupt a full stream targeting another lineage (lin_2): fails and
        // leaves base_state pinned to m1 / lin_1.
        let (mut bad_full_header, full_records) = decode_stream(&full_bytes).unwrap();
        bad_full_header.lineage_id = lin_2;
        bad_full_header.target_root_logical[1] ^= 0xAA;
        let err = recv_stream_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m3,
            &bad_full_header,
            &full_records,
            None,
            false,
            300,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
        ));
        assert_eq!(base_state, saved_state);

        // Truncated incremental bytes with wrong manifest ID are rejected at
        // header prefix before decoding the record body.
        let mut bad_prefix = inc_bytes[..STREAM_FULL_HEADER_LEN_FOR_TEST].to_vec();
        bad_prefix.extend_from_slice(manifest_id(0x99).as_bytes());
        bad_prefix.extend_from_slice(&full_sum.header.target_root_logical);
        bad_prefix[STREAM_FULL_HEADER_LEN_FOR_TEST - 1] = 1;
        let err = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m2,
            &bad_prefix,
            None,
            false,
            400,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            BaseRecvError::Base(BaseRecordError::BaseManifestMismatch { .. })
        ));
        assert_eq!(base_state, saved_state);
    }

    const STREAM_FULL_HEADER_LEN_FOR_TEST: usize = crate::stream::STREAM_FULL_HEADER_LEN;

    #[test]
    fn sibling_and_cross_lineage_rejection_and_regressions() {
        let layout = test_layout(256);
        let mut io = MemIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x66; 32], 64).unwrap();
        let lin_a = lineage(0xD1);
        let lin_b = lineage(0xD2);
        let m1 = manifest_id(0x01);
        let m2 = manifest_id(0x02);

        let f = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            f,
            0,
            &pattern_block(0x19),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c1 = pool.commit_txg(&mut io, 10, false, false).unwrap();

        let mut cache = BlockCache::new(32).unwrap();
        let mut full_bytes = Vec::new();
        let mut sink = EncodedStreamSink::new(|b: &[u8]| {
            full_bytes.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        let full_sum = send_full(
            &mut io,
            &mut cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin_a,
            &mut sink,
        )
        .unwrap();

        let mut recv_io = MemIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x77; 32], 64).unwrap();
        let mut state = AgentBaseState::new();
        let recv_sum = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut state,
            m1,
            &full_bytes,
            None,
            false,
            100,
        )
        .unwrap();

        // Cross-lineage send_incremental_with_base rejected before I/O.
        let reads_before = io.reads;
        let mut inc_sink = CollectSink::new();
        let err = send_incremental_with_base(
            &mut io,
            &mut cache,
            &layout,
            &state,
            &c1.uberblock.as_ref().unwrap().root_bp,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin_b,
            &mut inc_sink,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BaseSendError::Base(BaseRecordError::LineageMismatch {
                expected: lin_a,
                actual: lin_b,
            })
        );
        assert!(err.should_fallback_to_full());
        assert_eq!(io.reads, reads_before);

        // Cross-lineage incremental recv rejected even if manifest_id and digest match.
        let sibling_header = StreamHeader {
            lineage_id: lin_b,
            target_root_phys: [0; 16],
            target_root_logical: recv_sum.root_logical_blake3,
            base: Some(StreamBase {
                manifest_id: m1,
                root_logical: recv_sum.root_logical_blake3,
            }),
        };
        let err = recv_stream_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut state,
            m2,
            &sibling_header,
            &[],
            None,
            false,
            200,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BaseRecvError::Base(BaseRecordError::LineageMismatch {
                expected: lin_a,
                actual: lin_b,
            })
        );
        assert_eq!(state.current().unwrap().manifest_id, m1);

        // Digest mismatch on base_root_bp rejected before I/O.
        let mut wrong_bp = c1.uberblock.as_ref().unwrap().root_bp;
        wrong_bp.logical_blake3[0] ^= 1;
        let err = state
            .check_for_incremental(lin_a, &wrong_bp, &c1.uberblock.as_ref().unwrap().root_bp)
            .unwrap_err();
        assert!(matches!(err, BaseRecordError::BaseDigestMismatch { .. }));
        assert!(err.should_fallback_to_full());

        // Non-canonical hole base_root_bp rejected.
        let mut bad_hole = BlkPtr::hole();
        bad_hole.logical_blake3[0] = 1;
        let err = state
            .check_for_incremental(lin_a, &bad_hole, &c1.uberblock.as_ref().unwrap().root_bp)
            .unwrap_err();
        assert_eq!(err, BaseRecordError::NonCanonicalHole);
        assert!(!err.should_fallback_to_full());

        // Base TXG regression (base_root_bp.birth_txg > recorded local_txg).
        let mut future_base = c1.uberblock.as_ref().unwrap().root_bp;
        future_base.birth_txg = Txg::new(50);
        let err = state
            .check_for_incremental(lin_a, &future_base, &future_base)
            .unwrap_err();
        assert_eq!(
            err,
            BaseRecordError::BaseTxgRegression {
                base_birth_txg: Txg::new(50),
                local_txg: Txg::new(1),
            }
        );

        // Target TXG regression (recorded local_txg > target_root_bp.birth_txg).
        let mut old_target = c1.uberblock.as_ref().unwrap().root_bp;
        old_target.birth_txg = Txg::new(0);
        let err = state
            .check_for_incremental(
                lin_a,
                &recv_sum.commit.uberblock.as_ref().unwrap().root_bp,
                &old_target,
            )
            .unwrap_err();
        assert_eq!(
            err,
            BaseRecordError::TargetTxgRegression {
                local_txg: Txg::new(1),
                target_birth_txg: Txg::new(0),
            }
        );

        // set_from_pin local TXG regression without clear_on_rollback rejected.
        state
            .set_from_pin(m1, full_sum.header.target_root_logical, Txg::new(5), lin_a)
            .unwrap();
        let err = state
            .set_from_pin(m2, full_sum.header.target_root_logical, Txg::new(4), lin_a)
            .unwrap_err();
        assert_eq!(
            err,
            BaseRecordError::LocalTxgRegression {
                recorded_txg: Txg::new(5),
                provided_txg: Txg::new(4),
            }
        );

        // set_from_recv rejects incremental summary when base was cleared.
        let inc_sum = RecvSummary {
            header: StreamHeader {
                lineage_id: lin_a,
                target_root_phys: [0; 16],
                target_root_logical: recv_sum.root_logical_blake3,
                base: Some(StreamBase {
                    manifest_id: m1,
                    root_logical: recv_sum.root_logical_blake3,
                }),
            },
            ..recv_sum.clone()
        };
        state.clear_on_rollback();
        assert_eq!(
            state.set_from_recv(m2, &inc_sum),
            Err(BaseRecordError::NoBase)
        );
    }

    #[test]
    fn incremental_send_recv_round_trip_with_tracker_and_empty_hole_base() {
        let layout = test_layout(256);
        let mut sender_io = MemIo::new(layout.total_blocks());
        let mut sender_pool = Pool::new_empty(layout, [0x88; 32], 64).unwrap();
        let mut sender_cache = BlockCache::new(64).unwrap();
        let lin = lineage(0xE1);
        let m0 = manifest_id(0x00);
        let m1 = manifest_id(0x01);
        let m2 = manifest_id(0x02);

        // Empty hole base works with send_incremental_with_base.
        let empty_logical = ObjSetRoot::empty().logical_blake3().unwrap();
        let mut sender_base = AgentBaseState::with_lineage(lin);
        sender_base
            .set_from_pin(m0, empty_logical, Txg::ZERO, lin)
            .unwrap();

        let dir = sender_pool
            .alloc_object(&mut sender_io, ObjectType::Directory, 0o040_755, 0, 0, 1)
            .unwrap();
        sender_pool.set_root_dir(&mut sender_io, dir).unwrap();
        let f = sender_pool
            .alloc_object(&mut sender_io, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let v1 = pattern_block(0x21);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = sender_pool
            .commit_txg(&mut sender_io, 1, false, false)
            .unwrap();

        let mut bytes1 = Vec::new();
        let mut sink1 = EncodedStreamSink::new(|b: &[u8]| {
            bytes1.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        let send1 = send_incremental_with_base(
            &mut sender_io,
            &mut sender_cache,
            &layout,
            &sender_base,
            &BlkPtr::hole(),
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink1,
        )
        .unwrap();
        sender_base
            .set_from_pin(m1, send1.header.target_root_logical, c1.committed_txg, lin)
            .unwrap();

        // Receiver starts empty with m0 pinned at local TXG 0 and receives m1.
        let mut recv_io = MemIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x99; 32], 64).unwrap();
        let mut tracker = ReleaseTracker::new();
        let mut recv_base = AgentBaseState::new();
        recv_base
            .set_from_pin(m0, empty_logical, Txg::ZERO, lin)
            .unwrap();
        let recv1 = recv_bytes_with_base_and_tracker(
            &mut recv_pool,
            &mut recv_io,
            &mut tracker,
            &mut recv_base,
            m1,
            &bytes1,
            Some(send1.root_dir_id),
            false,
            10,
        )
        .unwrap();
        assert_eq!(recv1.local_commit_txg, Txg::new(1));
        assert_eq!(recv_base.current().unwrap().manifest_id, m1);

        // Overwrite block 0 on sender and stream incremental m1 -> m2.
        let v2 = pattern_block(0x42);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = sender_pool
            .commit_txg(&mut sender_io, 2, false, false)
            .unwrap();
        let mut bytes2 = Vec::new();
        let mut sink2 = EncodedStreamSink::new(|b: &[u8]| {
            bytes2.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        let send2 = send_incremental_with_base(
            &mut sender_io,
            &mut sender_cache,
            &layout,
            &sender_base,
            &c1.uberblock.as_ref().unwrap().root_bp,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink2,
        )
        .unwrap();

        let (hdr2, recs2) = decode_stream(&bytes2).unwrap();
        let recv2 = recv_stream_with_base_and_tracker(
            &mut recv_pool,
            &mut recv_io,
            &mut tracker,
            &mut recv_base,
            m2,
            &hdr2,
            &recs2,
            Some(send2.root_dir_id),
            false,
            20,
        )
        .unwrap();
        assert_eq!(recv2.local_commit_txg, Txg::new(2));
        assert!(recv2.enqueued_frees > 0);
        assert_eq!(recv_base.current().unwrap().manifest_id, m2);
        assert_eq!(recv_base.current().unwrap().local_txg, Txg::new(2));
        assert_eq!(
            recv_base.current().unwrap().base_logical_digest,
            send2.header.target_root_logical
        );
    }

    #[test]
    fn base_record_table_isolates_agents_and_error_display() {
        let mut table = BaseRecordTable::new();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);

        let lin1 = lineage(1);
        let lin2 = lineage(2);
        let lin3 = lineage(3);
        let m1 = manifest_id(1);
        let m2 = manifest_id(2);

        table
            .set_from_pin(1, m1, [0x11; 16], Txg::new(3), lin1)
            .unwrap();
        table
            .set_from_pin(2, m2, [0x22; 16], Txg::new(7), lin2)
            .unwrap();
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());

        table.clear_on_rollback(1);
        assert!(table.base(1).is_none());
        assert_eq!(table.get(1).unwrap().active_lineage(), Some(lin1));
        assert_eq!(table.base(2).unwrap().local_txg, Txg::new(7));

        table.clear_on_branch_switch(3, lin3);
        assert!(table.base(3).is_none());
        assert_eq!(table.get(3).unwrap().active_lineage(), Some(lin3));

        // Clearing an absent agent on rollback is a no-op.
        table.clear_on_rollback(999);
        assert!(table.get(999).is_none());

        assert!(table.remove(2).is_some());
        assert_eq!(table.len(), 2);

        fn assert_err<E: core::error::Error>(e: E) {
            assert!(!e.to_string().is_empty());
        }

        let errs = [
            BaseRecordError::NoBase,
            BaseRecordError::LineageMismatch {
                expected: lin1,
                actual: lin2,
            },
            BaseRecordError::BaseTxgRegression {
                base_birth_txg: Txg::new(5),
                local_txg: Txg::new(2),
            },
            BaseRecordError::TargetTxgRegression {
                local_txg: Txg::new(5),
                target_birth_txg: Txg::new(2),
            },
            BaseRecordError::LocalTxgRegression {
                recorded_txg: Txg::new(5),
                provided_txg: Txg::new(2),
            },
            BaseRecordError::BaseManifestMismatch {
                expected: m1,
                actual: Some(m2),
            },
            BaseRecordError::BaseManifestMismatch {
                expected: m1,
                actual: None,
            },
            BaseRecordError::BaseDigestMismatch {
                expected: [1; 16],
                actual: [2; 16],
            },
            BaseRecordError::NonCanonicalHole,
            BaseRecordError::ObjSet(ObjSetError::ObjectNotFound(ObjectId::new(1))),
        ];
        for e in errs {
            assert_err(e);
        }
        assert_err(BaseSendError::<core::convert::Infallible>::Base(
            BaseRecordError::NoBase,
        ));
        assert_err(BaseSendError::<core::convert::Infallible>::Send(
            SendError::NonCanonicalHole,
        ));
        let recv_err = BaseRecvError::Base(BaseRecordError::NoBase);
        assert!(!recv_err.is_io_error());
        assert_err(recv_err);
        let recv_err2 = BaseRecvError::Recv(RecvError::DirtyPool);
        assert!(!recv_err2.is_io_error());
        assert_err(recv_err2);
    }

    #[test]
    fn stale_base_local_txg_rejects_incremental_recv_before_mutation() {
        let layout = test_layout(256);
        let mut sender_io = MemIo::new(layout.total_blocks());
        let mut sender_pool = Pool::new_empty(layout, [0x44; 32], 64).unwrap();
        let lin = lineage(0xF1);
        let m1 = manifest_id(0x01);
        let m2 = manifest_id(0x02);

        let f = sender_pool
            .alloc_object(&mut sender_io, ObjectType::FileData, 0o100_644, 0, 0, 10)
            .unwrap();
        let v1 = pattern_block(0x51);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = sender_pool
            .commit_txg(&mut sender_io, 10, false, false)
            .unwrap();

        let mut send_cache = BlockCache::new(64).unwrap();
        let mut full_bytes = Vec::new();
        let mut sink1 = EncodedStreamSink::new(|b: &[u8]| {
            full_bytes.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        let full_sum = send_full(
            &mut sender_io,
            &mut send_cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink1,
        )
        .unwrap();

        // Build a valid incremental stream m1 -> m2.
        let v2 = pattern_block(0x62);
        sender_pool
            .write_object_block(&mut sender_io, f, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = sender_pool
            .commit_txg(&mut sender_io, 20, false, false)
            .unwrap();
        let mut inc_bytes = Vec::new();
        let mut sink2 = EncodedStreamSink::new(|b: &[u8]| {
            inc_bytes.extend_from_slice(b);
            Ok::<(), ()>(())
        });
        send_incremental(
            &mut sender_io,
            &mut send_cache,
            &layout,
            &c1.uberblock.as_ref().unwrap().root_bp,
            m1,
            c1.committed_txg,
            &c2.uberblock.as_ref().unwrap().root_bp,
            lin,
            &mut sink2,
        )
        .unwrap();
        let (inc_header, inc_records) = decode_stream(&inc_bytes).unwrap();

        // Receive full stream m1 onto a fresh pool (committed_txg == 1).
        let mut recv_io = MemIo::new(layout.total_blocks());
        let mut recv_pool = Pool::new_empty(layout, [0x55; 32], 64).unwrap();
        let mut base_state = AgentBaseState::new();
        let r1 = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m1,
            &full_bytes,
            None,
            false,
            100,
        )
        .unwrap();
        assert_eq!(r1.local_commit_txg, Txg::new(1));
        assert_eq!(recv_pool.committed_txg(), Txg::new(1));

        // Simulate a stale base_state whose local_txg (5) is ahead of the
        // pool's committed_txg (1) — e.g. pool rolled back without clearing.
        base_state
            .set_from_pin(m1, full_sum.header.target_root_logical, Txg::new(5), lin)
            .unwrap();
        let stale_snapshot = base_state;
        let reads_before = recv_io.reads;
        let writes_before = recv_io.writes;
        let flushes_before = recv_io.flushes;

        // Both recv_stream_with_base and recv_bytes_with_base must reject
        // BEFORE mutating pool or performing any I/O.
        let err_stream = recv_stream_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m2,
            &inc_header,
            &inc_records,
            None,
            false,
            200,
        )
        .unwrap_err();
        assert_eq!(
            err_stream,
            BaseRecvError::Base(BaseRecordError::LocalTxgRegression {
                recorded_txg: Txg::new(5),
                provided_txg: Txg::new(1),
            })
        );

        let err_bytes = recv_bytes_with_base(
            &mut recv_pool,
            &mut recv_io,
            &mut base_state,
            m2,
            &inc_bytes,
            None,
            false,
            200,
        )
        .unwrap_err();
        assert_eq!(
            err_bytes,
            BaseRecvError::Base(BaseRecordError::LocalTxgRegression {
                recorded_txg: Txg::new(5),
                provided_txg: Txg::new(1),
            })
        );

        assert_eq!(recv_io.reads, reads_before);
        assert_eq!(recv_io.writes, writes_before);
        assert_eq!(recv_io.flushes, flushes_before);
        assert_eq!(recv_pool.committed_txg(), Txg::new(1));
        assert_eq!(base_state, stale_snapshot);

        // Original v1 data remains completely intact on the pool.
        let mut out = [0u8; BLOCK_SIZE];
        recv_pool
            .read_object_block(&mut recv_io, f, 0, &mut out)
            .unwrap();
        assert_eq!(out, *v1);
    }
}
