//! Coordinator trait and deterministic key-bound CAS mock coordinator.
//!
//! Matches the remote pin and writer-epoch contract in `docs/skyuos-design.md`
//! §6.5 and §8.1:
//! - every mutating RPC runs over a [`CoordinatorSession`] carrying the
//!   authenticated [`InstanceKey`] proven when the session was opened
//!   (in production, `CK12` verifies hardware attestation bound to the
//!   `"skyuos/p0-coord/v1"` domain tag plus proof of possession);
//! - `pin_roots` applies each entry independently as a compare-and-set on
//!   `(lineage_id, writer_epoch, expected_head, new_head)` and also enforces
//!   that the session's key matches the lineage epoch's bound key;
//! - exact retries of the last committed pin on a lineage return
//!   [`PinRootOutcome::IdempotentRetry`] without mutating state, so dropped
//!   replies after server-side commit are harmless;
//! - `acquire_writer` initializes a brand-new lineage at epoch `1` when
//!   `expected_head` is `None`, or atomically advances an existing lineage's
//!   epoch (fencing the previous writer) when `expected_head` matches its
//!   current head;
//! - `fork` initializes a new lineage whose head is a manifest in the parent
//!   lineage's pinned history, at epoch `1` bound to the caller's key.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use ckpt_types::{ManifestId, LINEAGE_ID_LEN};

/// Single-writer checkpoint lineage identifier (`ckpt_types::LINEAGE_ID_LEN` bytes).
pub type LineageId = [u8; LINEAGE_ID_LEN];

/// Maximum byte length of an [`InstanceKey`].
///
/// Matches `hv_abi::p0::ATTESTATION_MAX_PUBKEY_LEN`: sized for uncompressed
/// SEC1 P-256 public keys (65 bytes) and smaller formats such as Ed25519 or
/// X25519 (32 bytes). Defined locally so `partition0-io` does not take a
/// dependency on `hv-abi`.
pub const MAX_INSTANCE_KEY_LEN: usize = 65;

/// Errors returned by [`Coordinator`] operations and [`InstanceKey`] validation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorError {
    /// An instance public key was empty or longer than [`MAX_INSTANCE_KEY_LEN`] bytes.
    InvalidInstanceKey,
    /// The referenced lineage does not exist.
    UnknownLineage,
    /// `expected_head` did not match the lineage's current head.
    HeadMismatch {
        /// The lineage's actual current head at the time of the check.
        current_head: Option<ManifestId>,
    },
    /// Incrementing `writer_epoch` would overflow `u64`.
    EpochOverflow,
    /// Writer epoch must be nonzero (epochs start at `1`).
    InvalidEpoch,
    /// The requested manifest is not present in the parent lineage's pinned history.
    ManifestNotInHistory,
    /// A lineage with the requested `new_lineage_id` already exists.
    DuplicateLineage,
    /// Simulated lost reply after the coordinator committed the operation.
    ReplyDropped,
    /// Generic coordinator transport or backend failure.
    TransportError,
}

impl fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInstanceKey => {
                write!(
                    f,
                    "invalid instance key (expected 1..={MAX_INSTANCE_KEY_LEN} bytes)"
                )
            }
            Self::UnknownLineage => f.write_str("unknown lineage"),
            Self::HeadMismatch { .. } => f.write_str("lineage head mismatch"),
            Self::EpochOverflow => f.write_str("writer epoch overflow"),
            Self::InvalidEpoch => f.write_str("writer epoch must be nonzero"),
            Self::ManifestNotInHistory => f.write_str("manifest not in parent lineage history"),
            Self::DuplicateLineage => f.write_str("lineage already exists"),
            Self::ReplyDropped => f.write_str("coordinator reply dropped after commit"),
            Self::TransportError => f.write_str("coordinator transport error"),
        }
    }
}

impl core::error::Error for CoordinatorError {}

/// Validated Partition 0 instance signing public key (`1..=MAX_INSTANCE_KEY_LEN` bytes).
///
/// Unused trailing storage bytes are always zeroed, and equality, ordering, and
/// hashing operate strictly on [`as_bytes`](Self::as_bytes).
#[derive(Copy, Clone)]
pub struct InstanceKey {
    len: u8,
    bytes: [u8; MAX_INSTANCE_KEY_LEN],
}

impl InstanceKey {
    /// Validates and wraps a raw public key byte slice (`1..=MAX_INSTANCE_KEY_LEN` bytes).
    ///
    /// Returns [`CoordinatorError::InvalidInstanceKey`] if `raw` is empty or
    /// exceeds [`MAX_INSTANCE_KEY_LEN`].
    pub fn new(raw: &[u8]) -> Result<Self, CoordinatorError> {
        if raw.is_empty() || raw.len() > MAX_INSTANCE_KEY_LEN {
            return Err(CoordinatorError::InvalidInstanceKey);
        }
        let mut bytes = [0u8; MAX_INSTANCE_KEY_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        let len = u8::try_from(raw.len()).map_err(|_| CoordinatorError::InvalidInstanceKey)?;
        Ok(Self { len, bytes })
    }

    /// Returns the active public key bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the active public key length in bytes (`1..=MAX_INSTANCE_KEY_LEN`).
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always returns `false` because empty keys are rejected by [`Self::new`].
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl TryFrom<&[u8]> for InstanceKey {
    type Error = CoordinatorError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl AsRef<[u8]> for InstanceKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for InstanceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InstanceKey")
            .field(&self.as_bytes())
            .finish()
    }
}

impl PartialEq for InstanceKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for InstanceKey {}

impl PartialOrd for InstanceKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InstanceKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Hash for InstanceKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

/// Authenticated coordinator session carrying the caller's proven [`InstanceKey`].
///
/// Production clients (`CK12`) construct a session only after verifying
/// hardware attestation under `"skyuos/p0-coord/v1"` and proof of possession
/// of `instance_key` (§6.5, §8.1). [`MockCoordinator`] treats the key carried
/// in `session` as already proven at session open.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorSession {
    instance_key: InstanceKey,
}

impl CoordinatorSession {
    /// Creates a session bound to `instance_key`.
    #[must_use]
    pub const fn new(instance_key: InstanceKey) -> Self {
        Self { instance_key }
    }

    /// Returns the authenticated instance public key for this session.
    #[must_use]
    pub const fn instance_key(&self) -> &InstanceKey {
        &self.instance_key
    }
}

/// One per-agent compare-and-set pin request inside a [`Coordinator::pin_roots`] batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinRootEntry {
    /// Target single-writer lineage identifier.
    pub lineage_id: LineageId,
    /// Writer epoch held by the caller (must match the lineage's current epoch).
    pub writer_epoch: u64,
    /// Expected current pinned head (`None` for the lineage's very first pin).
    pub expected_head: Option<ManifestId>,
    /// New manifest identifier to pin as the lineage head.
    pub new_head: ManifestId,
}

/// Independent outcome for a single [`PinRootEntry`] inside a `pin_roots` batch.
#[must_use]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinRootOutcome {
    /// The lineage head advanced to `head` under `writer_epoch`.
    Pinned {
        /// Newly committed lineage head.
        head: ManifestId,
        /// Epoch under which the pin committed.
        writer_epoch: u64,
    },
    /// Exact retry of the already-committed pin (`new_head`, `expected_head`,
    /// `writer_epoch`, and bound key all matched); no state was mutated.
    IdempotentRetry {
        /// Existing committed lineage head.
        head: ManifestId,
        /// Epoch under which the head was originally committed.
        writer_epoch: u64,
    },
    /// `entry.new_head` was already present in this lineage's pinned history
    /// (or equaled `entry.expected_head`) and did not match the exact
    /// idempotent-retry record; rejects rollbacks, delayed duplicates, and
    /// self-pins.
    AlreadyPinned {
        /// Current head observed on the coordinator.
        current_head: ManifestId,
    },
    /// The lineage's current head did not equal `entry.expected_head`.
    HeadMismatch {
        /// Current head observed on the coordinator.
        current_head: Option<ManifestId>,
    },
    /// `entry.writer_epoch` did not match the lineage's current epoch.
    FencedEpoch {
        /// Current epoch observed on the coordinator.
        current_epoch: u64,
    },
    /// The session's [`InstanceKey`] did not match the key bound to the lineage's current epoch.
    UnauthorizedKey,
    /// No lineage exists with `entry.lineage_id`.
    UnknownLineage,
}

/// Read-only snapshot of a lineage's coordinator state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageSnapshot {
    /// Lineage identifier.
    pub lineage_id: LineageId,
    /// Current pinned head manifest, or `None` if no manifest has been pinned yet.
    pub head: Option<ManifestId>,
    /// Current fencing writer epoch (starts at `1`).
    pub writer_epoch: u64,
    /// Instance public key bound to `writer_epoch`.
    pub bound_key: InstanceKey,
    /// Manifests pinned (or seeded by `fork`) on this lineage in commit order.
    pub pinned_history: Vec<ManifestId>,
}

/// Synchronous remote-coordinator abstraction for checkpoint pinning, writer
/// epochs, and lineage forks (§6.5).
///
/// This trait is object-safe (`&mut dyn Coordinator`) and takes `&mut self`
/// (matching [`crate::ObjectStore`]) so network transports and deterministic
/// mocks need no interior mutability.
pub trait Coordinator {
    /// Applies a batch of independent per-agent compare-and-set pin operations.
    ///
    /// One entry's failure ([`PinRootOutcome::AlreadyPinned`],
    /// [`PinRootOutcome::HeadMismatch`], [`PinRootOutcome::FencedEpoch`],
    /// [`PinRootOutcome::UnauthorizedKey`], or
    /// [`PinRootOutcome::UnknownLineage`]) never prevents other entries in the
    /// same batch from committing. The returned vector has the same length and
    /// order as `entries`.
    ///
    /// Returns `Err` only for RPC-level failures (such as a transport error or a
    /// simulated dropped reply after commit).
    fn pin_roots(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
    ) -> Result<Vec<PinRootOutcome>, CoordinatorError>;

    /// Acquires the fencing writer epoch for `lineage_id`, bound to `session`'s key.
    ///
    /// # Initial lineage creation (`expected_head == None`)
    /// - If `lineage_id` does not exist and `expected_head` is `None`, creates
    ///   the lineage with `head = None`, `writer_epoch = 1`, bound to
    ///   `session.instance_key()`, and returns `Ok(1)`.
    /// - If `lineage_id` does not exist and `expected_head` is `Some(_)`,
    ///   returns [`CoordinatorError::UnknownLineage`].
    ///
    /// # Existing lineage
    /// - Atomically checks that the lineage's current head equals
    ///   `expected_head`, returning [`CoordinatorError::HeadMismatch`] if not.
    /// - Increments `writer_epoch` with `checked_add(1)` (returning
    ///   [`CoordinatorError::EpochOverflow`] on overflow), binds the new epoch
    ///   to `session.instance_key()` (fencing out the previous writer), clears
    ///   the previous epoch's idempotent-retry record, and returns the new epoch.
    fn acquire_writer(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordinatorError>;

    /// Forks a new lineage starting from `forked_manifest` in `parent_lineage`'s history.
    ///
    /// Checks that:
    /// - `parent_lineage` exists ([`CoordinatorError::UnknownLineage`]),
    /// - `forked_manifest` is in `parent_lineage`'s pinned history
    ///   ([`CoordinatorError::ManifestNotInHistory`]), and
    /// - if `new_lineage_id` already exists as the result of a previous `fork`
    ///   from the same `(parent_lineage, forked_manifest)` with
    ///   `head == Some(forked_manifest)`, `writer_epoch == 1`,
    ///   `bound_key == *session.instance_key()`, and
    ///   `pinned_history == [forked_manifest]`, returns `Ok(1)` idempotently;
    ///   otherwise returns [`CoordinatorError::DuplicateLineage`].
    ///
    /// Initializes `new_lineage_id` with `head = Some(forked_manifest)`,
    /// `writer_epoch = 1`, `bound_key = *session.instance_key()`, and
    /// `pinned_history = vec![forked_manifest]`, leaving `parent_lineage`
    /// unchanged. Returns `Ok(1)`.
    fn fork(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordinatorError>;

    /// Returns a snapshot of `lineage_id`'s current state, if it exists.
    fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot>;

    /// Live, fallible read of `lineage_id`'s current state (may perform network I/O).
    ///
    /// Networked implementations distinguish confirmed absence (`Ok(None)`) from
    /// transport failures (`Err(CoordinatorError::...)`) and may reconnect/re-attest
    /// on demand when disconnected.
    fn fetch_lineage(
        &mut self,
        lineage_id: LineageId,
    ) -> Result<Option<LineageSnapshot>, CoordinatorError> {
        Ok(self.get_lineage(lineage_id))
    }

    /// Checks whether `manifest_id` is in `lineage_id`'s full pinned history,
    /// returning `Ok(Some((snapshot, is_member)))` if the lineage exists or
    /// `Ok(None)` if it does not.
    ///
    /// Networked implementations with bounded `QueryHead` windows override this
    /// with a server-side membership check so old manifests (>512 pins) never
    /// suffer silent truncation.
    fn query_manifest_membership(
        &mut self,
        lineage_id: LineageId,
        manifest_id: ManifestId,
    ) -> Result<Option<(LineageSnapshot, bool)>, CoordinatorError> {
        Ok(self.fetch_lineage(lineage_id)?.map(|snap| {
            let member = snap.pinned_history.contains(&manifest_id);
            (snap, member)
        }))
    }
}

/// Deterministic one-shot fault injectable into [`MockCoordinator`].
///
/// # Fault priority
/// For every RPC, pre-commit `FailNext*` faults have strict priority over
/// post-commit `Drop*` faults, regardless of enqueue order:
/// - `pin_roots`: checks the first queued [`Self::FailNextPin`] before
///   evaluating any entry (leaving all lineages untouched and all `Drop*`
///   faults armed). Only after the batch is evaluated does it consume the first
///   queued [`Self::DropNextPinReply`] or matching
///   [`Self::DropReplyAfterCommit`] and return
///   [`CoordinatorError::ReplyDropped`].
/// - `acquire_writer`: checks [`Self::FailNextAcquireWriter`] before mutating
///   state, and consumes [`Self::DropNextAcquireWriterReply`] only after a
///   valid call commits.
/// - `fork`: checks [`Self::FailNextFork`] before mutating state, and
///   consumes [`Self::DropNextForkReply`] only after a valid call succeeds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorFault {
    /// Commits all valid entries in a `pin_roots` batch, then returns
    /// [`CoordinatorError::ReplyDropped`] if `lineage_id` committed
    /// ([`PinRootOutcome::Pinned`]) in that batch.
    DropReplyAfterCommit {
        /// Lineage whose commit triggers the dropped reply.
        lineage_id: LineageId,
    },
    /// Commits all valid entries in the next `pin_roots` call, then returns
    /// [`CoordinatorError::ReplyDropped`].
    DropNextPinReply,
    /// Commits the next valid `acquire_writer` call, then returns
    /// [`CoordinatorError::ReplyDropped`].
    DropNextAcquireWriterReply,
    /// Commits the next valid `fork` call, then returns
    /// [`CoordinatorError::ReplyDropped`].
    DropNextForkReply,
    /// Fails the next `pin_roots` call before evaluating or committing any entry.
    FailNextPin(CoordinatorError),
    /// Fails the next `acquire_writer` call before mutating state.
    FailNextAcquireWriter(CoordinatorError),
    /// Fails the next `fork` call before mutating state.
    FailNextFork(CoordinatorError),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct LastPinRecord {
    expected_head: Option<ManifestId>,
    writer_epoch: u64,
    new_head: ManifestId,
}

#[derive(Clone, Debug)]
struct LineageState {
    head: Option<ManifestId>,
    writer_epoch: u64,
    bound_key: InstanceKey,
    pinned_history: Vec<ManifestId>,
    last_pin: Option<LastPinRecord>,
    fork_origin: Option<(LineageId, ManifestId)>,
}

/// Deterministic in-memory [`Coordinator`] with key-bound sessions and one-shot fault injection.
///
/// Uses plain owned collections (`BTreeMap`, `VecDeque`, `Vec`) with no interior
/// mutability or `unsafe`, so `MockCoordinator` is `Send + Sync`.
#[derive(Debug, Default)]
pub struct MockCoordinator {
    lineages: BTreeMap<LineageId, LineageState>,
    faults: VecDeque<CoordinatorFault>,
}

impl MockCoordinator {
    /// Creates an empty `MockCoordinator` with no lineages or injected faults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a one-shot deterministic fault.
    pub fn inject_fault(&mut self, fault: CoordinatorFault) {
        self.faults.push_back(fault);
    }

    /// Clears all pending injected faults without modifying lineage state.
    pub fn clear_faults(&mut self) {
        self.faults.clear();
    }

    /// Returns the number of registered lineages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lineages.len()
    }

    /// Returns `true` if no lineages are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lineages.is_empty()
    }

    /// Directly seeds a lineage for test setup without running an RPC.
    ///
    /// Rejects `writer_epoch == 0` ([`CoordinatorError::InvalidEpoch`]) and
    /// duplicate `lineage_id` ([`CoordinatorError::DuplicateLineage`]). If
    /// `head` is `Some(id)`, initializes `pinned_history` with `[id]`.
    pub fn seed_lineage(
        &mut self,
        lineage_id: LineageId,
        head: Option<ManifestId>,
        writer_epoch: u64,
        bound_key: InstanceKey,
    ) -> Result<(), CoordinatorError> {
        if writer_epoch == 0 {
            return Err(CoordinatorError::InvalidEpoch);
        }
        if self.lineages.contains_key(&lineage_id) {
            return Err(CoordinatorError::DuplicateLineage);
        }
        let pinned_history = match head {
            Some(id) => vec![id],
            None => Vec::new(),
        };
        self.lineages.insert(
            lineage_id,
            LineageState {
                head,
                writer_epoch,
                bound_key,
                pinned_history,
                last_pin: None,
                fork_origin: None,
            },
        );
        Ok(())
    }

    fn take_first_fault(
        &mut self,
        predicate: impl Fn(&CoordinatorFault) -> bool,
    ) -> Option<CoordinatorFault> {
        let idx = self.faults.iter().position(predicate)?;
        self.faults.remove(idx)
    }

    fn apply_pin_entry(
        &mut self,
        session_key: &InstanceKey,
        entry: &PinRootEntry,
    ) -> PinRootOutcome {
        let Some(state) = self.lineages.get_mut(&entry.lineage_id) else {
            return PinRootOutcome::UnknownLineage;
        };

        // Check epoch fencing before key binding so a fenced previous writer
        // receives `FencedEpoch` rather than `UnauthorizedKey`, while a caller
        // presenting the current epoch with the wrong key receives `UnauthorizedKey`.
        if entry.writer_epoch != state.writer_epoch {
            return PinRootOutcome::FencedEpoch {
                current_epoch: state.writer_epoch,
            };
        }

        if session_key != &state.bound_key {
            return PinRootOutcome::UnauthorizedKey;
        }

        let record = LastPinRecord {
            expected_head: entry.expected_head,
            writer_epoch: entry.writer_epoch,
            new_head: entry.new_head,
        };
        if state.head == Some(entry.new_head) && state.last_pin == Some(record) {
            return PinRootOutcome::IdempotentRetry {
                head: entry.new_head,
                writer_epoch: state.writer_epoch,
            };
        }

        if let Some(current_head) = state.head {
            if state.pinned_history.contains(&entry.new_head)
                || Some(entry.new_head) == entry.expected_head
            {
                return PinRootOutcome::AlreadyPinned { current_head };
            }
        }

        if state.head != entry.expected_head {
            return PinRootOutcome::HeadMismatch {
                current_head: state.head,
            };
        }

        state.head = Some(entry.new_head);
        state.last_pin = Some(record);
        state.pinned_history.push(entry.new_head);

        PinRootOutcome::Pinned {
            head: entry.new_head,
            writer_epoch: state.writer_epoch,
        }
    }
}

impl Coordinator for MockCoordinator {
    fn pin_roots(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
    ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
        if let Some(CoordinatorFault::FailNextPin(err)) =
            self.take_first_fault(|f| matches!(f, CoordinatorFault::FailNextPin(_)))
        {
            return Err(err);
        }

        let session_key = *session.instance_key();
        let mut outcomes = Vec::with_capacity(entries.len());
        let mut committed_lineages = Vec::new();
        for entry in entries {
            let outcome = self.apply_pin_entry(&session_key, entry);
            if matches!(outcome, PinRootOutcome::Pinned { .. }) {
                committed_lineages.push(entry.lineage_id);
            }
            outcomes.push(outcome);
        }

        let dropped = self.take_first_fault(|f| match f {
            CoordinatorFault::DropNextPinReply => true,
            CoordinatorFault::DropReplyAfterCommit { lineage_id } => {
                committed_lineages.contains(lineage_id)
            }
            CoordinatorFault::DropNextAcquireWriterReply
            | CoordinatorFault::DropNextForkReply
            | CoordinatorFault::FailNextPin(_)
            | CoordinatorFault::FailNextAcquireWriter(_)
            | CoordinatorFault::FailNextFork(_) => false,
        });
        if dropped.is_some() {
            return Err(CoordinatorError::ReplyDropped);
        }

        Ok(outcomes)
    }

    fn acquire_writer(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordinatorError> {
        if let Some(CoordinatorFault::FailNextAcquireWriter(err)) =
            self.take_first_fault(|f| matches!(f, CoordinatorFault::FailNextAcquireWriter(_)))
        {
            return Err(err);
        }

        let new_epoch = match self.lineages.get_mut(&lineage_id) {
            None => {
                if expected_head.is_some() {
                    return Err(CoordinatorError::UnknownLineage);
                }
                self.lineages.insert(
                    lineage_id,
                    LineageState {
                        head: None,
                        writer_epoch: 1,
                        bound_key: *session.instance_key(),
                        pinned_history: Vec::new(),
                        last_pin: None,
                        fork_origin: None,
                    },
                );
                1
            }
            Some(state) => {
                if state.head != expected_head {
                    return Err(CoordinatorError::HeadMismatch {
                        current_head: state.head,
                    });
                }

                let next = state
                    .writer_epoch
                    .checked_add(1)
                    .ok_or(CoordinatorError::EpochOverflow)?;
                state.writer_epoch = next;
                state.bound_key = *session.instance_key();
                state.last_pin = None;
                next
            }
        };

        if self
            .take_first_fault(|f| matches!(f, CoordinatorFault::DropNextAcquireWriterReply))
            .is_some()
        {
            return Err(CoordinatorError::ReplyDropped);
        }

        Ok(new_epoch)
    }

    fn fork(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordinatorError> {
        if let Some(CoordinatorFault::FailNextFork(err)) =
            self.take_first_fault(|f| matches!(f, CoordinatorFault::FailNextFork(_)))
        {
            return Err(err);
        }

        let parent = self
            .lineages
            .get(&parent_lineage)
            .ok_or(CoordinatorError::UnknownLineage)?;
        if !parent.pinned_history.contains(&forked_manifest) {
            return Err(CoordinatorError::ManifestNotInHistory);
        }
        if let Some(existing) = self.lineages.get(&new_lineage_id) {
            if existing.fork_origin == Some((parent_lineage, forked_manifest))
                && existing.head == Some(forked_manifest)
                && existing.writer_epoch == 1
                && &existing.bound_key == session.instance_key()
                && existing.pinned_history.as_slice() == [forked_manifest]
            {
                if self
                    .take_first_fault(|f| matches!(f, CoordinatorFault::DropNextForkReply))
                    .is_some()
                {
                    return Err(CoordinatorError::ReplyDropped);
                }
                return Ok(1);
            }
            return Err(CoordinatorError::DuplicateLineage);
        }

        self.lineages.insert(
            new_lineage_id,
            LineageState {
                head: Some(forked_manifest),
                writer_epoch: 1,
                bound_key: *session.instance_key(),
                pinned_history: vec![forked_manifest],
                last_pin: None,
                fork_origin: Some((parent_lineage, forked_manifest)),
            },
        );

        if self
            .take_first_fault(|f| matches!(f, CoordinatorFault::DropNextForkReply))
            .is_some()
        {
            return Err(CoordinatorError::ReplyDropped);
        }

        Ok(1)
    }

    fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
        self.lineages.get(&lineage_id).map(|state| LineageSnapshot {
            lineage_id,
            head: state.head,
            writer_epoch: state.writer_epoch,
            bound_key: state.bound_key,
            pinned_history: state.pinned_history.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;
    use alloc::vec;

    use ckpt_types::DIGEST_256_LEN;

    use super::*;

    fn key(raw: &[u8]) -> InstanceKey {
        InstanceKey::new(raw).expect("valid instance key")
    }

    fn session(raw: &[u8]) -> CoordinatorSession {
        CoordinatorSession::new(key(raw))
    }

    fn lid(byte: u8) -> LineageId {
        [byte; LINEAGE_ID_LEN]
    }

    fn mid(byte: u8) -> ManifestId {
        ManifestId::from_bytes([byte; DIGEST_256_LEN])
    }

    #[test]
    fn instance_key_validation_and_traits() {
        assert_eq!(
            InstanceKey::new(&[]),
            Err(CoordinatorError::InvalidInstanceKey)
        );
        assert_eq!(
            InstanceKey::try_from([0u8; MAX_INSTANCE_KEY_LEN + 1].as_slice()),
            Err(CoordinatorError::InvalidInstanceKey)
        );

        let k1 = InstanceKey::new(&[0x01]).expect("1-byte key valid");
        assert_eq!(k1.as_bytes(), &[0x01]);
        assert_eq!(k1.len(), 1);
        assert!(!k1.is_empty());

        let max_raw = [0x04; MAX_INSTANCE_KEY_LEN];
        let kmax = InstanceKey::new(&max_raw).expect("65-byte key valid");
        assert_eq!(kmax.as_bytes(), &max_raw);
        assert_eq!(kmax.as_ref(), &max_raw);
        assert_eq!(kmax.len(), MAX_INSTANCE_KEY_LEN);

        // Ordering, equality, and hashing follow active bytes only.
        let mut set = BTreeSet::new();
        set.insert(kmax);
        set.insert(k1);
        assert_eq!(set.into_iter().collect::<Vec<_>>(), vec![k1, kmax]);
        assert!(k1 < kmax);
        assert_ne!(k1, kmax);
    }

    #[test]
    fn send_sync_and_object_safe() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MockCoordinator>();
        assert_send_sync::<CoordinatorSession>();
        assert_send_sync::<InstanceKey>();

        let mut coord = MockCoordinator::new();
        let dyn_coord: &mut dyn Coordinator = &mut coord;
        let s = session(b"instance-a-ed25519-key");
        assert_eq!(dyn_coord.acquire_writer(&s, lid(1), None), Ok(1));
        let outcomes = dyn_coord
            .pin_roots(
                &s,
                &[PinRootEntry {
                    lineage_id: lid(1),
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x10),
                }],
            )
            .expect("pin succeeds");
        assert_eq!(
            outcomes,
            vec![PinRootOutcome::Pinned {
                head: mid(0x10),
                writer_epoch: 1
            }]
        );
        let snap = dyn_coord.get_lineage(lid(1)).expect("lineage exists");
        assert_eq!(snap.head, Some(mid(0x10)));
        assert_eq!(snap.writer_epoch, 1);
        assert_eq!(snap.bound_key, *s.instance_key());
        assert_eq!(snap.pinned_history, vec![mid(0x10)]);
    }

    #[test]
    fn multi_agent_batch_failures_are_independent() {
        let mut coord = MockCoordinator::new();
        let sess_a = session(b"key-a");
        let sess_b = session(b"key-b");

        // All lineages start owned by sess_a.
        let l_ok1 = lid(1);
        let l_mismatch = lid(2);
        let l_fenced = lid(3);
        let l_unauth = lid(4);
        let l_unknown = lid(5);
        let l_ok2 = lid(6);

        assert_eq!(coord.acquire_writer(&sess_a, l_ok1, None), Ok(1));
        assert_eq!(coord.acquire_writer(&sess_a, l_mismatch, None), Ok(1));
        assert_eq!(coord.acquire_writer(&sess_a, l_fenced, None), Ok(1));
        assert_eq!(coord.acquire_writer(&sess_a, l_unauth, None), Ok(1));
        assert_eq!(coord.acquire_writer(&sess_a, l_ok2, None), Ok(1));

        // Seed l_mismatch with head M20 so expected_head=None fails.
        let _ = coord
            .pin_roots(
                &sess_a,
                &[PinRootEntry {
                    lineage_id: l_mismatch,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x20),
                }],
            )
            .expect("seed mismatch lineage");

        // Advance l_fenced to epoch 2 (still bound to sess_a) so epoch 1 is fenced.
        assert_eq!(coord.acquire_writer(&sess_a, l_fenced, None), Ok(2));

        // Rebind l_unauth to sess_b at epoch 2 so sess_a has the RIGHT epoch (2) but WRONG key.
        assert_eq!(coord.acquire_writer(&sess_b, l_unauth, None), Ok(2));

        let batch = [
            PinRootEntry {
                lineage_id: l_ok1,
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(0x11),
            },
            PinRootEntry {
                lineage_id: l_mismatch,
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(0x22),
            },
            PinRootEntry {
                lineage_id: l_fenced,
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(0x33),
            },
            PinRootEntry {
                lineage_id: l_unauth,
                writer_epoch: 2,
                expected_head: None,
                new_head: mid(0x44),
            },
            PinRootEntry {
                lineage_id: l_unknown,
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(0x55),
            },
            PinRootEntry {
                lineage_id: l_ok2,
                writer_epoch: 1,
                expected_head: None,
                new_head: mid(0x66),
            },
        ];

        let outcomes = coord.pin_roots(&sess_a, &batch).expect("batch returns Ok");
        assert_eq!(
            outcomes,
            vec![
                PinRootOutcome::Pinned {
                    head: mid(0x11),
                    writer_epoch: 1,
                },
                PinRootOutcome::HeadMismatch {
                    current_head: Some(mid(0x20)),
                },
                PinRootOutcome::FencedEpoch { current_epoch: 2 },
                PinRootOutcome::UnauthorizedKey,
                PinRootOutcome::UnknownLineage,
                PinRootOutcome::Pinned {
                    head: mid(0x66),
                    writer_epoch: 1,
                },
            ]
        );

        // Sibling successes committed; failed lineages were untouched.
        assert_eq!(coord.get_lineage(l_ok1).unwrap().head, Some(mid(0x11)));
        assert_eq!(coord.get_lineage(l_mismatch).unwrap().head, Some(mid(0x20)));
        assert_eq!(coord.get_lineage(l_fenced).unwrap().head, None);
        assert_eq!(coord.get_lineage(l_unauth).unwrap().head, None);
        assert!(coord.get_lineage(l_unknown).is_none());
        assert_eq!(coord.get_lineage(l_ok2).unwrap().head, Some(mid(0x66)));
    }

    #[test]
    fn lost_reply_after_commit_and_idempotent_retry() {
        let mut coord = MockCoordinator::new();
        let sess_a = session(b"key-a");
        let sess_other = session(b"key-other");
        let l1 = lid(10);
        let l2 = lid(11);

        assert_eq!(coord.acquire_writer(&sess_a, l1, None), Ok(1));
        assert_eq!(coord.acquire_writer(&sess_a, l2, None), Ok(1));

        // Fault armed for l1 does NOT fire when only l2 commits.
        coord.inject_fault(CoordinatorFault::DropReplyAfterCommit { lineage_id: l1 });
        let out_l2 = coord
            .pin_roots(
                &sess_a,
                &[PinRootEntry {
                    lineage_id: l2,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x21),
                }],
            )
            .expect("l2 commit does not consume l1 drop fault");
        assert_eq!(
            out_l2,
            vec![PinRootOutcome::Pinned {
                head: mid(0x21),
                writer_epoch: 1,
            }]
        );

        // Now l1 commits server-side, but the reply is dropped.
        let pin_m1 = PinRootEntry {
            lineage_id: l1,
            writer_epoch: 1,
            expected_head: None,
            new_head: mid(0x01),
        };
        assert_eq!(
            coord.pin_roots(&sess_a, &[pin_m1]),
            Err(CoordinatorError::ReplyDropped)
        );
        let snap_after_drop = coord.get_lineage(l1).unwrap();
        assert_eq!(snap_after_drop.head, Some(mid(0x01)));
        assert_eq!(snap_after_drop.pinned_history, vec![mid(0x01)]);

        // Exact retry returns IdempotentRetry and does not duplicate history.
        assert_eq!(
            coord.pin_roots(&sess_a, &[pin_m1]),
            Ok(vec![PinRootOutcome::IdempotentRetry {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );
        let snap_after_retry = coord.get_lineage(l1).unwrap();
        assert_eq!(snap_after_retry, snap_after_drop);

        // Same manifest/epoch/expected_head from a different key is still rejected!
        assert_eq!(
            coord.pin_roots(&sess_other, &[pin_m1]),
            Ok(vec![PinRootOutcome::UnauthorizedKey])
        );

        // Retry with different expected_head is NOT treated as idempotent.
        let wrong_expected = PinRootEntry {
            lineage_id: l1,
            writer_epoch: 1,
            expected_head: Some(mid(0xFF)),
            new_head: mid(0x01),
        };
        assert_eq!(
            coord.pin_roots(&sess_a, &[wrong_expected]),
            Ok(vec![PinRootOutcome::AlreadyPinned {
                current_head: mid(0x01),
            }])
        );

        // Retry with different writer_epoch is NOT treated as idempotent.
        let wrong_epoch = PinRootEntry {
            lineage_id: l1,
            writer_epoch: 2,
            expected_head: None,
            new_head: mid(0x01),
        };
        assert_eq!(
            coord.pin_roots(&sess_a, &[wrong_epoch]),
            Ok(vec![PinRootOutcome::FencedEpoch { current_epoch: 1 }])
        );

        // Test DropNextPinReply across a subsequent pin.
        let pin_m2 = PinRootEntry {
            lineage_id: l1,
            writer_epoch: 1,
            expected_head: Some(mid(0x01)),
            new_head: mid(0x02),
        };
        coord.inject_fault(CoordinatorFault::DropNextPinReply);
        assert_eq!(
            coord.pin_roots(&sess_a, &[pin_m2]),
            Err(CoordinatorError::ReplyDropped)
        );
        assert_eq!(
            coord.pin_roots(&sess_a, &[pin_m2]),
            Ok(vec![PinRootOutcome::IdempotentRetry {
                head: mid(0x02),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.get_lineage(l1).unwrap().pinned_history,
            vec![mid(0x01), mid(0x02)]
        );
    }

    #[test]
    fn acquire_writer_fences_old_writer_and_checks_head_and_overflow() {
        let mut coord = MockCoordinator::new();
        let sess_a = session(b"writer-a");
        let sess_b = session(b"writer-b");
        let l = lid(20);

        // Unknown lineage with Some(expected_head) is rejected.
        assert_eq!(
            coord.acquire_writer(&sess_a, l, Some(mid(0x01))),
            Err(CoordinatorError::UnknownLineage)
        );
        assert!(coord.is_empty());

        // Creating new lineage with expected_head == None starts at epoch 1.
        assert_eq!(coord.acquire_writer(&sess_a, l, None), Ok(1));
        assert_eq!(coord.len(), 1);

        // Writer A pins M1.
        assert_eq!(
            coord.pin_roots(
                &sess_a,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );

        // Writer B with stale expected_head cannot steal the writer epoch.
        assert_eq!(
            coord.acquire_writer(&sess_b, l, None),
            Err(CoordinatorError::HeadMismatch {
                current_head: Some(mid(0x01)),
            })
        );
        assert_eq!(
            coord.acquire_writer(&sess_b, l, Some(mid(0x99))),
            Err(CoordinatorError::HeadMismatch {
                current_head: Some(mid(0x01)),
            })
        );

        // Writer B acquires epoch 2 at the current head M1.
        assert_eq!(coord.acquire_writer(&sess_b, l, Some(mid(0x01))), Ok(2));

        // Writer A is now fenced out even with matching expected_head.
        assert_eq!(
            coord.pin_roots(
                &sess_a,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::FencedEpoch { current_epoch: 2 }])
        );
        // Even if writer A guesses epoch 2, its key is rejected.
        assert_eq!(
            coord.pin_roots(
                &sess_a,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 2,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::UnauthorizedKey])
        );

        // Retry of writer A's epoch-1 pin under epoch 2 is NOT idempotent.
        assert_eq!(
            coord.pin_roots(
                &sess_b,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 2,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::AlreadyPinned {
                current_head: mid(0x01),
            }])
        );

        // Writer B pins M2 under epoch 2.
        assert_eq!(
            coord.pin_roots(
                &sess_b,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 2,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x02),
                writer_epoch: 2,
            }])
        );

        // Epoch overflow is rejected cleanly without mutating state.
        let l_max = lid(21);
        assert_eq!(
            coord.seed_lineage(l_max, Some(mid(0xAA)), 0, *sess_a.instance_key()),
            Err(CoordinatorError::InvalidEpoch)
        );
        coord
            .seed_lineage(l_max, Some(mid(0xAA)), u64::MAX, *sess_a.instance_key())
            .expect("seed max epoch");
        assert_eq!(
            coord.acquire_writer(&sess_b, l_max, Some(mid(0xAA))),
            Err(CoordinatorError::EpochOverflow)
        );
        let snap = coord.get_lineage(l_max).unwrap();
        assert_eq!(snap.writer_epoch, u64::MAX);
        assert_eq!(snap.bound_key, *sess_a.instance_key());
    }

    #[test]
    fn fork_initializes_epoch_one_bound_to_forker_and_validates_inputs() {
        let mut coord = MockCoordinator::new();
        let parent_sess = session(b"parent-key");
        let fork_sess = session(b"fork-key");
        let parent = lid(30);
        let child = lid(31);

        assert_eq!(coord.acquire_writer(&parent_sess, parent, None), Ok(1));
        assert_eq!(
            coord.pin_roots(
                &parent_sess,
                &[PinRootEntry {
                    lineage_id: parent,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.pin_roots(
                &parent_sess,
                &[PinRootEntry {
                    lineage_id: parent,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x02),
                writer_epoch: 1,
            }])
        );

        // Unknown parent lineage rejected.
        assert_eq!(
            coord.fork(&fork_sess, lid(99), mid(0x01), child),
            Err(CoordinatorError::UnknownLineage)
        );

        // Manifest not in parent history rejected.
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0xFE), child),
            Err(CoordinatorError::ManifestNotInHistory)
        );

        // Duplicate new_lineage_id (existing parent) rejected.
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0x01), parent),
            Err(CoordinatorError::DuplicateLineage)
        );

        // Fork from historical manifest M1 (not just current head M2).
        assert_eq!(coord.fork(&fork_sess, parent, mid(0x01), child), Ok(1));
        let child_snap = coord.get_lineage(child).unwrap();
        assert_eq!(child_snap.head, Some(mid(0x01)));
        assert_eq!(child_snap.writer_epoch, 1);
        assert_eq!(child_snap.bound_key, *fork_sess.instance_key());
        assert_eq!(child_snap.pinned_history, vec![mid(0x01)]);

        // Duplicate child fork rejected.
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0x02), child),
            Err(CoordinatorError::DuplicateLineage)
        );

        // Parent's key is rejected on the forked lineage even with writer_epoch = 1.
        assert_eq!(
            coord.pin_roots(
                &parent_sess,
                &[PinRootEntry {
                    lineage_id: child,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0xC1),
                }]
            ),
            Ok(vec![PinRootOutcome::UnauthorizedKey])
        );

        // Forker's first child pin uses expected_head = Some(forked_manifest) and epoch 1.
        assert_eq!(
            coord.pin_roots(
                &fork_sess,
                &[PinRootEntry {
                    lineage_id: child,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0xC1),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0xC1),
                writer_epoch: 1,
            }])
        );

        // Parent lineage remains completely unaffected.
        let parent_snap = coord.get_lineage(parent).unwrap();
        assert_eq!(parent_snap.head, Some(mid(0x02)));
        assert_eq!(parent_snap.writer_epoch, 1);
        assert_eq!(parent_snap.bound_key, *parent_sess.instance_key());
        assert_eq!(parent_snap.pinned_history, vec![mid(0x01), mid(0x02)]);
    }

    #[test]
    fn rpc_fault_injection_and_clear_faults() {
        let mut coord = MockCoordinator::new();
        let sess = session(b"key-a");
        let l = lid(40);

        coord.inject_fault(CoordinatorFault::FailNextAcquireWriter(
            CoordinatorError::TransportError,
        ));
        assert_eq!(
            coord.acquire_writer(&sess, l, None),
            Err(CoordinatorError::TransportError)
        );
        assert!(coord.is_empty());
        assert_eq!(coord.acquire_writer(&sess, l, None), Ok(1));

        coord.inject_fault(CoordinatorFault::FailNextPin(
            CoordinatorError::TransportError,
        ));
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Err(CoordinatorError::TransportError)
        );
        assert_eq!(coord.get_lineage(l).unwrap().head, None);

        // Retry succeeds after one-shot fault fired.
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );

        coord.inject_fault(CoordinatorFault::FailNextFork(
            CoordinatorError::TransportError,
        ));
        assert_eq!(
            coord.fork(&sess, l, mid(0x01), lid(41)),
            Err(CoordinatorError::TransportError)
        );
        assert!(coord.get_lineage(lid(41)).is_none());

        coord.inject_fault(CoordinatorFault::DropNextPinReply);
        coord.inject_fault(CoordinatorFault::FailNextFork(
            CoordinatorError::TransportError,
        ));
        coord.clear_faults();
        assert_eq!(coord.fork(&sess, l, mid(0x01), lid(41)), Ok(1));
    }

    #[test]
    fn error_display_and_core_error_impl() {
        fn assert_error<E: core::error::Error>(err: E) {
            assert!(!err.to_string().is_empty());
        }

        assert_error(CoordinatorError::InvalidInstanceKey);
        assert_error(CoordinatorError::UnknownLineage);
        assert_error(CoordinatorError::HeadMismatch { current_head: None });
        assert_error(CoordinatorError::EpochOverflow);
        assert_error(CoordinatorError::InvalidEpoch);
        assert_error(CoordinatorError::ManifestNotInHistory);
        assert_error(CoordinatorError::DuplicateLineage);
        assert_error(CoordinatorError::ReplyDropped);
        assert_error(CoordinatorError::TransportError);
    }

    #[test]
    fn rollback_delayed_duplicate_and_self_pin_are_rejected_as_already_pinned() {
        let mut coord = MockCoordinator::new();
        let sess = session(b"writer-a");
        let l = lid(50);

        assert_eq!(coord.acquire_writer(&sess, l, None), Ok(1));
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x02),
                writer_epoch: 1,
            }])
        );

        // Rollback M2 -> M1 rejected.
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x02)),
                    new_head: mid(0x01),
                }]
            ),
            Ok(vec![PinRootOutcome::AlreadyPinned {
                current_head: mid(0x02),
            }])
        );

        // Self-pin M2 -> M2 rejected.
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x02)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::AlreadyPinned {
                current_head: mid(0x02),
            }])
        );

        // Advance to M3, then delayed duplicate M1 -> M2 is rejected.
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x02)),
                    new_head: mid(0x03),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0x03),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.pin_roots(
                &sess,
                &[PinRootEntry {
                    lineage_id: l,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0x02),
                }]
            ),
            Ok(vec![PinRootOutcome::AlreadyPinned {
                current_head: mid(0x03),
            }])
        );

        // Head and history stayed clean with no duplicates or rollbacks.
        let snap = coord.get_lineage(l).unwrap();
        assert_eq!(snap.head, Some(mid(0x03)));
        assert_eq!(snap.pinned_history, vec![mid(0x01), mid(0x02), mid(0x03)]);
    }

    #[test]
    fn fork_is_idempotent_after_drop_next_fork_reply_and_rejects_divergent_duplicates() {
        let mut coord = MockCoordinator::new();
        let parent_sess = session(b"parent-key");
        let fork_sess = session(b"fork-key");
        let other_sess = session(b"other-key");
        let parent = lid(60);
        let child = lid(61);

        assert_eq!(coord.acquire_writer(&parent_sess, parent, None), Ok(1));
        let _ = coord
            .pin_roots(
                &parent_sess,
                &[PinRootEntry {
                    lineage_id: parent,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }],
            )
            .expect("pin M1");

        // (a) Self-fork on a 1-manifest epoch-1 parent is rejected as DuplicateLineage.
        assert_eq!(
            coord.fork(&parent_sess, parent, mid(0x01), parent),
            Err(CoordinatorError::DuplicateLineage)
        );

        // (b) Forking onto an existing acquire_writer + pin_roots(m1) lineage is rejected.
        let other_parent = lid(62);
        assert_eq!(coord.acquire_writer(&fork_sess, other_parent, None), Ok(1));
        let _ = coord
            .pin_roots(
                &fork_sess,
                &[PinRootEntry {
                    lineage_id: other_parent,
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(0x01),
                }],
            )
            .expect("pin M1 on other_parent");
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0x01), other_parent),
            Err(CoordinatorError::DuplicateLineage)
        );

        // DropNextForkReply commits child creation before returning ReplyDropped.
        coord.inject_fault(CoordinatorFault::DropNextForkReply);
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0x01), child),
            Err(CoordinatorError::ReplyDropped)
        );
        let snap = coord.get_lineage(child).unwrap();
        assert_eq!(snap.head, Some(mid(0x01)));
        assert_eq!(snap.writer_epoch, 1);
        assert_eq!(snap.bound_key, *fork_sess.instance_key());
        assert_eq!(snap.pinned_history, vec![mid(0x01)]);

        // Exact retry succeeds idempotently with Ok(1).
        assert_eq!(coord.fork(&fork_sess, parent, mid(0x01), child), Ok(1));

        // (c) Retrying with a different parent_lineage containing M1 is rejected.
        assert_eq!(
            coord.fork(&fork_sess, other_parent, mid(0x01), child),
            Err(CoordinatorError::DuplicateLineage)
        );

        // Different caller key is still rejected with DuplicateLineage.
        assert_eq!(
            coord.fork(&other_sess, parent, mid(0x01), child),
            Err(CoordinatorError::DuplicateLineage)
        );

        // Once child advances (pinned_history.len() > 1), retry is no longer idempotent.
        assert_eq!(
            coord.pin_roots(
                &fork_sess,
                &[PinRootEntry {
                    lineage_id: child,
                    writer_epoch: 1,
                    expected_head: Some(mid(0x01)),
                    new_head: mid(0xC1),
                }]
            ),
            Ok(vec![PinRootOutcome::Pinned {
                head: mid(0xC1),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.fork(&fork_sess, parent, mid(0x01), child),
            Err(CoordinatorError::DuplicateLineage)
        );
    }

    #[test]
    fn drop_next_acquire_writer_reply_commits_before_error() {
        let mut coord = MockCoordinator::new();
        let sess_a = session(b"writer-a");
        let sess_b = session(b"writer-b");
        let l = lid(70);

        // Invalid acquire_writer does not consume the armed drop fault.
        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        assert_eq!(
            coord.acquire_writer(&sess_a, l, Some(mid(0x01))),
            Err(CoordinatorError::UnknownLineage)
        );

        // Valid creation commits at epoch 1, then drops the reply.
        assert_eq!(
            coord.acquire_writer(&sess_a, l, None),
            Err(CoordinatorError::ReplyDropped)
        );
        let snap = coord.get_lineage(l).unwrap();
        assert_eq!(snap.head, None);
        assert_eq!(snap.writer_epoch, 1);
        assert_eq!(snap.bound_key, *sess_a.instance_key());

        // Subsequent valid acquire_writer also commits before dropping reply.
        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        assert_eq!(
            coord.acquire_writer(&sess_b, l, None),
            Err(CoordinatorError::ReplyDropped)
        );
        let snap2 = coord.get_lineage(l).unwrap();
        assert_eq!(snap2.writer_epoch, 2);
        assert_eq!(snap2.bound_key, *sess_b.instance_key());
    }

    #[test]
    fn fail_next_pin_has_priority_over_drop_next_pin_reply() {
        let mut coord = MockCoordinator::new();
        let sess = session(b"writer-a");
        let l = lid(80);
        let pin = PinRootEntry {
            lineage_id: l,
            writer_epoch: 1,
            expected_head: None,
            new_head: mid(0x01),
        };

        assert_eq!(coord.acquire_writer(&sess, l, None), Ok(1));

        // Enqueue DropNextPinReply BEFORE FailNextPin to confirm priority is not FIFO.
        coord.inject_fault(CoordinatorFault::DropNextPinReply);
        coord.inject_fault(CoordinatorFault::FailNextPin(
            CoordinatorError::TransportError,
        ));

        // 1st call: FailNextPin fires before evaluation; head remains None.
        assert_eq!(
            coord.pin_roots(&sess, &[pin]),
            Err(CoordinatorError::TransportError)
        );
        assert_eq!(coord.get_lineage(l).unwrap().head, None);

        // 2nd call: DropNextPinReply is still armed; commits M1, then drops reply.
        assert_eq!(
            coord.pin_roots(&sess, &[pin]),
            Err(CoordinatorError::ReplyDropped)
        );
        assert_eq!(coord.get_lineage(l).unwrap().head, Some(mid(0x01)));

        // 3rd call: both faults consumed; exact retry reports IdempotentRetry.
        assert_eq!(
            coord.pin_roots(&sess, &[pin]),
            Ok(vec![PinRootOutcome::IdempotentRetry {
                head: mid(0x01),
                writer_epoch: 1,
            }])
        );
        assert_eq!(
            coord.get_lineage(l).unwrap().pinned_history,
            vec![mid(0x01)]
        );
    }
}
