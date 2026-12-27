//! Partition 0 KMS client session and zeroizing [`TenantDekTable`].
//!
//! Implements `KM03-kms-client-dek-table` per `docs/skyuos-design.md` §7.1 and
//! §8.1:
//! - [`KmsClient`] / [`KmsSession`] bind a live TLS 1.3 exporter value
//!   (`"EXPORTER-skyuos-kms-v1"`) and fresh KMS challenge nonce to Partition 0's
//!   [`BootIdentity`] under [`AttestationProtocolTag::P0KmsV1`].
//! - [`KmsSession::build_release_request`] validates `requested_tenant_ids`
//!   (non-empty, unique, non-empty strings) and checks `evidence.report_data`
//!   matches this session before signing the canonical proof-of-possession
//!   transcript ([`build_pop_transcript`]) and recording a single-use pending
//!   release on the session.
//! - [`KmsSession::unwrap_into_table`] and [`KmsSession::rotate_into_table`]
//!   consume that single-use pending release and atomically unwrap RFC 9180
//!   HPKE Base mode [`HpkeDekEnvelope`]s into [`TenantDekTable`], enforcing
//!   exact tenant-set equality, duplicate rejection, `(tenant_id, key_id)` AAD
//!   binding, anti-rollback (`retired_key_ids`), and explicit rotation before
//!   mutating the table.
//! - [`TenantDekTable`] implements `IO07`'s [`VolumeKeyTable`] trait with
//!   `ZeroizeOnDrop`, fail-closed halt latching (`halt_and_zeroize`), explicit
//!   volume unbind before cross-tenant rebinding, and redacted `Debug` output.
//!
//! Note: Wire transport over [`P0NetEndpoint`] belongs to `KM04`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity, IdentityError,
    ED25519_PUBKEY_LEN, NONCE_LEN, REPORT_DATA_LEN, TLS_EXPORTER_LEN,
};
use crate::mock_kms::{
    build_pop_transcript, unwrap_dek_hpke_with_handle, HpkeDekEnvelope, KmsError, PlacementGrant,
    ReleaseDeksRequest,
};
use crate::p0_net_tls::{P0NetEndpoint, P0NetError, P0NetTransport, P0SessionId};
use crate::volume_crypto::{VolumeCryptoError, VolumeDek, VolumeKeyTable, XTS_DEK_LEN};

/// RFC 8446 §7.5 exporter label binding KMS attestation reports to TLS 1.3.
pub const KMS_TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-skyuos-kms-v1";

/// RFC 8446 §7.5 exporter context binding KMS attestation reports to §8.1.
pub const KMS_TLS_EXPORTER_CONTEXT: &[u8] = b"skyuos/p0-kms/v1";

/// Errors produced by [`KmsClient`], [`KmsSession`], and [`TenantDekTable`].
///
/// No variant carries raw DEK material, private keys, or TLS exporter bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsClientError {
    /// Underlying [`BootIdentity`] or signing/verification error.
    Identity(IdentityError),
    /// Underlying KMS or HPKE envelope error.
    Kms(KmsError),
    /// Underlying Partition 0 TLS endpoint error (e.g. handshake incomplete).
    Tls(P0NetError),
    /// Operation refused because [`TenantDekTable::halt_and_zeroize`] latched.
    TableHalted,
    /// A tenant identifier or key identifier was empty.
    InvalidIdentifier,
    /// Release request listed no tenant IDs.
    EmptyTenantRequest,
    /// Supplied evidence `REPORT_DATA` did not match this session's binding.
    ReportDataMismatch,
    /// A release request is already pending on this session.
    ReleaseAlreadyPending,
    /// This session's challenge nonce was already used for a built release request.
    NonceAlreadyUsed,
    /// No unconsumed pending release exists on this session.
    NoPendingRelease,
    /// A DEK was all-zero (degenerate key material).
    DegenerateKey,
    /// Number of returned envelopes did not match the requested tenant count.
    EnvelopeCountMismatch {
        /// Number of requested tenants.
        expected: usize,
        /// Number of returned envelopes.
        actual: usize,
    },
    /// Envelope list or expected tenant list contained a duplicate tenant ID.
    DuplicateTenant,
    /// Returned envelopes did not match the requested tenant set exactly.
    UnexpectedTenant,
    /// Same `(tenant_id, key_id)` presented different DEK bytes than installed.
    DekKeyConflict,
    /// A different `key_id` was supplied to [`KmsSession::unwrap_into_table`]
    /// without calling [`KmsSession::rotate_into_table`] or
    /// [`TenantDekTable::remove_tenant_dek`].
    DekRotationRequired,
    /// Attempted to install or rotate back to a `key_id` retired in memory
    /// (previously rotated out or destroyed via
    /// [`TenantDekTable::remove_tenant_dek`]).
    DekRollbackRejected,
    /// `volume_id` is already bound to a different tenant; call
    /// [`TenantDekTable::unbind_volume`] first.
    VolumeAlreadyBound {
        /// Conflicting volume identifier.
        volume_id: u64,
    },
    /// No DEK is currently installed for the requested tenant.
    UnknownTenant,
}

impl fmt::Display for KmsClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(err) => write!(f, "KMS client identity error: {err}"),
            Self::Kms(err) => write!(f, "KMS envelope error: {err}"),
            Self::Tls(err) => write!(f, "KMS TLS exporter error: {err}"),
            Self::TableHalted => f.write_str("tenant DEK table halted and zeroized"),
            Self::InvalidIdentifier => f.write_str("tenant ID and key ID must be non-empty"),
            Self::EmptyTenantRequest => f.write_str("DEK release request contained no tenant IDs"),
            Self::ReportDataMismatch => {
                f.write_str("evidence REPORT_DATA does not match KMS session binding")
            }
            Self::ReleaseAlreadyPending => {
                f.write_str("KMS session already has an unconsumed pending release")
            }
            Self::NonceAlreadyUsed => {
                f.write_str("KMS session nonce was already used for a release request")
            }
            Self::NoPendingRelease => f.write_str("KMS session has no pending release to unwrap"),
            Self::DegenerateKey => f.write_str("degenerate all-zero DEK rejected"),
            Self::EnvelopeCountMismatch { expected, actual } => write!(
                f,
                "DEK envelope count mismatch (expected {expected}, got {actual})"
            ),
            Self::DuplicateTenant => f.write_str("duplicate tenant ID in DEK response"),
            Self::UnexpectedTenant => {
                f.write_str("DEK envelope tenant ID did not match requested tenants")
            }
            Self::DekKeyConflict => {
                f.write_str("conflicting DEK bytes supplied for already-installed key ID")
            }
            Self::DekRotationRequired => {
                f.write_str("replacing an active tenant DEK key ID requires explicit rotation")
            }
            Self::DekRollbackRejected => {
                f.write_str("rejected rollback to a retired tenant DEK key ID")
            }
            Self::VolumeAlreadyBound { volume_id } => write!(
                f,
                "volume {volume_id} is already bound to a different tenant; unbind first"
            ),
            Self::UnknownTenant => f.write_str("no DEK installed for tenant"),
        }
    }
}

impl core::error::Error for KmsClientError {}

impl From<IdentityError> for KmsClientError {
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl From<KmsError> for KmsClientError {
    fn from(err: KmsError) -> Self {
        Self::Kms(err)
    }
}

impl From<P0NetError> for KmsClientError {
    fn from(err: P0NetError) -> Self {
        Self::Tls(err)
    }
}

struct StoredTenantDek {
    key_id: String,
    dek: VolumeDek,
}

impl Zeroize for StoredTenantDek {
    fn zeroize(&mut self) {
        self.dek.zeroize();
    }
}

impl ZeroizeOnDrop for StoredTenantDek {}

impl fmt::Debug for StoredTenantDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTenantDek")
            .field("key_id", &self.key_id)
            .field("dek", &"[REDACTED]")
            .finish()
    }
}

/// Domain-separation prefix for the non-secret digest stored for evicted DEKs.
const EVICTED_DEK_DIGEST_DOMAIN: &[u8] = b"skyuos/kms-evicted-dek-digest/v1";

struct EvictedDekRecord {
    key_id: String,
    dek_digest: [u8; 32],
}

fn evicted_dek_digest(tenant_id: &str, key_id: &str, dek: &[u8; XTS_DEK_LEN]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(EVICTED_DEK_DIGEST_DOMAIN);
    hasher.update(&(tenant_id.len() as u32).to_le_bytes());
    hasher.update(tenant_id.as_bytes());
    hasher.update(&(key_id.len() as u32).to_le_bytes());
    hasher.update(key_id.as_bytes());
    hasher.update(dek);
    let digest = *hasher.finalize().as_bytes();
    hasher.zeroize();
    digest
}

/// Zeroizing, `Debug`-redacted tenant DEK table implementing `IO07`'s
/// [`VolumeKeyTable`] trait.
///
/// Stores unwrapped per-tenant DEKs alongside explicit `volume_id -> tenant_id`
/// bindings, non-secret evicted-key digests (retaining zero plaintext DEK
/// material on eviction), and an in-memory per-tenant retired `key_id` set.
/// Rollback rejection covers only previously-held `key_id`s tracked or retired
/// in memory and is lost on restart (a never-installed old envelope would still
/// be accepted by [`KmsSession::rotate_into_table`]). Calling
/// [`Self::halt_and_zeroize`] (or dropping the table) wipes every stored DEK
/// and latches a permanent halted state refusing all future lookups and
/// mutations.
pub struct TenantDekTable {
    tenant_deks: BTreeMap<String, StoredTenantDek>,
    evicted_records: BTreeMap<String, EvictedDekRecord>,
    retired_key_ids: BTreeMap<String, BTreeSet<String>>,
    volume_tenants: BTreeMap<u64, String>,
    halted: bool,
}

impl TenantDekTable {
    /// Creates an empty, unhalted tenant DEK table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tenant_deks: BTreeMap::new(),
            evicted_records: BTreeMap::new(),
            retired_key_ids: BTreeMap::new(),
            volume_tenants: BTreeMap::new(),
            halted: false,
        }
    }

    /// Returns the number of installed tenant DEKs.
    #[must_use]
    pub fn tenant_count(&self) -> usize {
        self.tenant_deks.len()
    }

    /// Returns the number of active `volume_id -> tenant_id` bindings.
    #[must_use]
    pub fn volume_binding_count(&self) -> usize {
        self.volume_tenants.len()
    }

    /// Returns `true` if any live DEK material is currently held.
    #[must_use]
    pub fn has_live_keys(&self) -> bool {
        !self.tenant_deks.is_empty()
    }

    /// Returns the active key identifier for `tenant_id` without exposing key material.
    #[must_use]
    pub fn key_id(&self, tenant_id: &str) -> Option<&str> {
        if self.halted {
            return None;
        }
        self.tenant_deks.get(tenant_id).map(|s| s.key_id.as_str())
    }

    /// Returns the live or evicted (non-retired) key identifier for `tenant_id`
    /// without exposing key material.
    ///
    /// Used by `CK11` to detect a key rotation even if the previous key was
    /// evicted via [`Self::evict_tenant_dek`] before the new key was installed.
    #[must_use]
    pub fn last_key_id(&self, tenant_id: &str) -> Option<&str> {
        if self.halted {
            return None;
        }
        self.tenant_deks
            .get(tenant_id)
            .map(|s| s.key_id.as_str())
            .or_else(|| {
                self.evicted_records
                    .get(tenant_id)
                    .map(|e| e.key_id.as_str())
            })
    }

    /// Binds `volume_id` to `tenant_id` for `IO07` [`VolumeKeyTable`] lookups.
    ///
    /// Re-binding to the **same** tenant is idempotent (`Ok(())`). Re-binding
    /// to a **different** tenant returns [`KmsClientError::VolumeAlreadyBound`]
    /// until [`Self::unbind_volume`] is called explicitly.
    pub fn bind_volume(
        &mut self,
        volume_id: u64,
        tenant_id: impl Into<String>,
    ) -> Result<(), KmsClientError> {
        if self.halted {
            return Err(KmsClientError::TableHalted);
        }
        let tenant_id = tenant_id.into();
        if tenant_id.is_empty() {
            return Err(KmsClientError::InvalidIdentifier);
        }
        if let Some(existing) = self.volume_tenants.get(&volume_id) {
            if existing == &tenant_id {
                return Ok(());
            }
            return Err(KmsClientError::VolumeAlreadyBound { volume_id });
        }
        self.volume_tenants.insert(volume_id, tenant_id);
        Ok(())
    }

    /// Removes the binding for `volume_id`, returning `true` if one existed.
    pub fn unbind_volume(&mut self, volume_id: u64) -> bool {
        self.volume_tenants.remove(&volume_id).is_some()
    }

    /// Zeroizes and evicts the cached DEK for `tenant_id` **without** retiring
    /// its `key_id`, retaining only a non-secret domain-separated BLAKE3 digest
    /// (`EvictedDekRecord`) so a fresh valid KMS release with the tenant's
    /// current `(key_id, bytes)` can re-populate the cache while conflicts or
    /// unrotated `key_id` changes are still rejected.
    ///
    /// Use this for `CK11` cache eviction / idle tenant unload. For permanent
    /// key destruction / crypto-shredding, use [`Self::remove_tenant_dek`].
    ///
    /// Returns `true` if a live DEK was present and zeroized.
    pub fn evict_tenant_dek(&mut self, tenant_id: &str) -> bool {
        if let Some(mut entry) = self.tenant_deks.remove(tenant_id) {
            let key_id = entry.key_id.clone();
            let dek_digest = evicted_dek_digest(tenant_id, &key_id, entry.dek.as_bytes());
            entry.zeroize();
            self.evicted_records.insert(
                tenant_id.to_string(),
                EvictedDekRecord { key_id, dek_digest },
            );
            true
        } else {
            false
        }
    }

    /// Zeroizes and destroys the DEK for `tenant_id` (checking both live and
    /// evicted entries), retiring its `key_id` in memory so this process
    /// rejects reinstalling that `key_id` until restart.
    ///
    /// Use this for `CK11` key destruction / crypto-shredding. For cache
    /// eviction where the tenant may return with its current key, use
    /// [`Self::evict_tenant_dek`] instead.
    ///
    /// Returns `true` if a live or evicted record was present and retired.
    pub fn remove_tenant_dek(&mut self, tenant_id: &str) -> bool {
        if let Some(mut entry) = self.tenant_deks.remove(tenant_id) {
            let retired_key = entry.key_id.clone();
            entry.zeroize();
            self.evicted_records.remove(tenant_id);
            self.retired_key_ids
                .entry(tenant_id.to_string())
                .or_default()
                .insert(retired_key);
            true
        } else if let Some(evicted) = self.evicted_records.remove(tenant_id) {
            self.retired_key_ids
                .entry(tenant_id.to_string())
                .or_default()
                .insert(evicted.key_id);
            true
        } else {
            false
        }
    }

    /// Returns a zeroizing copy of the active DEK for `tenant_id` (e.g., for
    /// `CK06`/`CK09` packfile encryption).
    pub fn get_tenant_dek(&self, tenant_id: &str) -> Result<VolumeDek, KmsClientError> {
        if self.halted {
            return Err(KmsClientError::TableHalted);
        }
        let entry = self
            .tenant_deks
            .get(tenant_id)
            .ok_or(KmsClientError::UnknownTenant)?;
        if is_all_zero(entry.dek.as_bytes()) {
            return Err(KmsClientError::DegenerateKey);
        }
        Ok(VolumeDek::new(*entry.dek.as_bytes()))
    }

    fn validate_entry(
        &self,
        tenant_id: &str,
        key_id: &str,
        dek: &VolumeDek,
        allow_rotation: bool,
    ) -> Result<(), KmsClientError> {
        if self.halted {
            return Err(KmsClientError::TableHalted);
        }
        if tenant_id.is_empty() || key_id.is_empty() {
            return Err(KmsClientError::InvalidIdentifier);
        }
        if is_all_zero(dek.as_bytes()) {
            return Err(KmsClientError::DegenerateKey);
        }
        if self
            .retired_key_ids
            .get(tenant_id)
            .is_some_and(|retired| retired.contains(key_id))
        {
            return Err(KmsClientError::DekRollbackRejected);
        }
        if let Some(existing) = self.tenant_deks.get(tenant_id) {
            if existing.key_id == key_id {
                if ct_eq(existing.dek.as_bytes(), dek.as_bytes()) {
                    return Ok(());
                }
                return Err(KmsClientError::DekKeyConflict);
            }
            if !allow_rotation {
                return Err(KmsClientError::DekRotationRequired);
            }
        } else if let Some(evicted) = self.evicted_records.get(tenant_id) {
            if evicted.key_id == key_id {
                let candidate_digest = evicted_dek_digest(tenant_id, key_id, dek.as_bytes());
                if ct_eq(&evicted.dek_digest, &candidate_digest) {
                    return Ok(());
                }
                return Err(KmsClientError::DekKeyConflict);
            }
            if !allow_rotation {
                return Err(KmsClientError::DekRotationRequired);
            }
        }
        Ok(())
    }

    fn apply_validated_entry(
        &mut self,
        tenant_id: &str,
        key_id: &str,
        dek: VolumeDek,
        allow_rotation: bool,
    ) -> Result<(), KmsClientError> {
        self.validate_entry(tenant_id, key_id, &dek, allow_rotation)?;
        if let Some(existing) = self.tenant_deks.get(tenant_id) {
            if existing.key_id == key_id {
                // Identical (key_id, bytes) already validated: idempotent no-op.
                return Ok(());
            }
        }
        if let Some(evicted) = self.evicted_records.remove(tenant_id) {
            if evicted.key_id != key_id {
                self.retired_key_ids
                    .entry(tenant_id.to_string())
                    .or_default()
                    .insert(evicted.key_id);
            }
        }
        if let Some(mut old) = self.tenant_deks.insert(
            tenant_id.to_string(),
            StoredTenantDek {
                key_id: key_id.to_string(),
                dek,
            },
        ) {
            let retired_key = old.key_id.clone();
            old.zeroize();
            self.retired_key_ids
                .entry(tenant_id.to_string())
                .or_default()
                .insert(retired_key);
        }
        Ok(())
    }
}

impl Default for TenantDekTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeKeyTable for TenantDekTable {
    fn get_volume_dek(&self, volume_id: u64) -> Result<VolumeDek, VolumeCryptoError> {
        if self.halted {
            return Err(VolumeCryptoError::CryptoHalted);
        }
        let tenant_id = self
            .volume_tenants
            .get(&volume_id)
            .ok_or(VolumeCryptoError::UnknownVolume { volume_id })?;
        let entry = self
            .tenant_deks
            .get(tenant_id)
            .ok_or(VolumeCryptoError::KeyUnavailable { volume_id })?;
        if is_all_zero(entry.dek.as_bytes()) {
            return Err(VolumeCryptoError::DegenerateKey);
        }
        Ok(VolumeDek::new(*entry.dek.as_bytes()))
    }

    fn halt_and_zeroize(&mut self) {
        self.halted = true;
        for entry in self.tenant_deks.values_mut() {
            entry.zeroize();
        }
        self.tenant_deks.clear();
        self.evicted_records.clear();
        self.retired_key_ids.clear();
        self.volume_tenants.clear();
    }

    fn is_halted(&self) -> bool {
        self.halted
    }
}

impl ZeroizeOnDrop for TenantDekTable {}

impl Drop for TenantDekTable {
    fn drop(&mut self) {
        self.halt_and_zeroize();
    }
}

impl fmt::Debug for TenantDekTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantDekTable")
            .field("tenant_count", &self.tenant_deks.len())
            .field("evicted_count", &self.evicted_records.len())
            .field("retired_tenant_count", &self.retired_key_ids.len())
            .field("volume_binding_count", &self.volume_tenants.len())
            .field("halted", &self.halted)
            .finish()
    }
}

/// Partition 0 KMS client anchored to the single boot-time [`BootIdentity`].
pub struct KmsClient<'id> {
    identity: &'id BootIdentity,
}

impl<'id> KmsClient<'id> {
    /// Creates a KMS client using Partition 0's boot identity.
    #[inline]
    #[must_use]
    pub const fn new(identity: &'id BootIdentity) -> Self {
        Self { identity }
    }

    /// Returns a reference to the underlying [`BootIdentity`].
    #[inline]
    #[must_use]
    pub const fn identity(&self) -> &'id BootIdentity {
        self.identity
    }

    /// Starts a KMS attestation/release session bound to `nonce` and a TLS 1.3
    /// exporter value already extracted from the active session.
    #[must_use]
    pub fn start_session(
        &self,
        nonce: [u8; NONCE_LEN],
        tls_exporter: [u8; TLS_EXPORTER_LEN],
    ) -> KmsSession<'id> {
        KmsSession {
            identity: self.identity,
            nonce,
            tls_exporter: Zeroizing::new(tls_exporter),
            pending_release: None,
            nonce_used: false,
        }
    }

    /// Starts a KMS session by extracting the RFC 8446 §7.5 TLS exporter value
    /// directly from a live, handshake-complete [`P0NetEndpoint`] TLS 1.3 session.
    pub fn start_session_from_endpoint<T: P0NetTransport>(
        &self,
        endpoint: &P0NetEndpoint<T>,
        session_id: P0SessionId,
        nonce: [u8; NONCE_LEN],
    ) -> Result<KmsSession<'id>, KmsClientError> {
        let mut tls_exporter = Zeroizing::new([0u8; TLS_EXPORTER_LEN]);
        endpoint.export_keying_material(
            session_id,
            KMS_TLS_EXPORTER_LABEL,
            Some(KMS_TLS_EXPORTER_CONTEXT),
            &mut *tls_exporter,
        )?;
        Ok(KmsSession {
            identity: self.identity,
            nonce,
            tls_exporter,
            pending_release: None,
            nonce_used: false,
        })
    }
}

impl fmt::Debug for KmsClient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsClient")
            .field("identity", self.identity)
            .finish()
    }
}

/// `(hpke_pubkey, signing_pubkey, pop_signature)` produced by
/// [`KmsSession::sign_release_for_report_data`].
pub type ReleasePopMaterial = (
    [u8; crate::identity::X25519_KEY_LEN],
    [u8; crate::identity::ED25519_PUBKEY_LEN],
    [u8; crate::identity::ED25519_SIGNATURE_LEN],
);

/// Session-scoped KMS attestation and DEK unwrap context bound to
/// `(P0KmsV1, hpke_pubkey, signing_pubkey, nonce, tls_exporter)`.
pub struct KmsSession<'id> {
    identity: &'id BootIdentity,
    nonce: [u8; NONCE_LEN],
    tls_exporter: Zeroizing<[u8; TLS_EXPORTER_LEN]>,
    pending_release: Option<Vec<String>>,
    nonce_used: bool,
}

impl KmsSession<'_> {
    /// Returns the challenge nonce bound to this session.
    #[inline]
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Returns the Ed25519 signing public key bound to this session's
    /// [`BootIdentity`] (public key only; zero secret material).
    #[inline]
    #[must_use]
    pub fn signing_pubkey(&self) -> &[u8; ED25519_PUBKEY_LEN] {
        self.identity.signing_key().public_key()
    }

    /// Returns `true` if a single-use pending release is currently recorded on
    /// this session waiting to be consumed by [`Self::unwrap_into_table`] or
    /// [`Self::rotate_into_table`].
    #[inline]
    #[must_use]
    pub const fn has_pending_release(&self) -> bool {
        self.pending_release.is_some()
    }

    /// Returns `true` if this session's nonce has already been used to build a
    /// [`ReleaseDeksRequest`].
    #[inline]
    #[must_use]
    pub const fn is_nonce_used(&self) -> bool {
        self.nonce_used
    }

    /// Computes §8.1 `REPORT_DATA` under [`AttestationProtocolTag::P0KmsV1`].
    pub fn report_data(&self) -> Result<[u8; REPORT_DATA_LEN], KmsClientError> {
        Ok(self.identity.report_data(
            AttestationProtocolTag::P0KmsV1,
            &self.nonce,
            &self.tls_exporter,
        )?)
    }

    /// Builds a validated `hv-abi` [`AttestationReq`] under
    /// [`AttestationProtocolTag::P0KmsV1`].
    pub fn build_attestation_req(&self) -> Result<AttestationReq, KmsClientError> {
        Ok(self.identity.build_attestation_req(
            AttestationProtocolTag::P0KmsV1,
            self.nonce,
            *self.tls_exporter,
        )?)
    }

    /// Validates `evidence_report_data` and `requested_tenant_ids`, signs the
    /// §8.1 proof-of-possession transcript with verify-after-sign, marks the
    /// nonce used, and records a single-use pending release on this session.
    ///
    /// Returns `(hpke_pubkey, signing_pubkey, pop_signature)`.
    pub fn sign_release_for_report_data(
        &mut self,
        evidence_report_data: &[u8; REPORT_DATA_LEN],
        requested_tenant_ids: Vec<String>,
    ) -> Result<ReleasePopMaterial, KmsClientError> {
        if self.pending_release.is_some() {
            return Err(KmsClientError::ReleaseAlreadyPending);
        }
        if self.nonce_used {
            return Err(KmsClientError::NonceAlreadyUsed);
        }
        if requested_tenant_ids.is_empty() {
            return Err(KmsClientError::EmptyTenantRequest);
        }
        let mut seen = BTreeSet::new();
        for tenant in &requested_tenant_ids {
            if tenant.is_empty() {
                return Err(KmsClientError::InvalidIdentifier);
            }
            if !seen.insert(tenant.as_str()) {
                return Err(KmsClientError::DuplicateTenant);
            }
        }
        let expected_report_data = self.report_data()?;
        if !ct_eq(evidence_report_data, &expected_report_data) {
            return Err(KmsClientError::ReportDataMismatch);
        }

        let hpke_pubkey = *self.identity.hpke_recipient().public_key();
        let signing_pubkey = *self.identity.signing_key().public_key();
        let transcript = build_pop_transcript(
            AttestationProtocolTag::P0KmsV1,
            &self.nonce,
            &self.tls_exporter,
            &hpke_pubkey,
            &signing_pubkey,
            &requested_tenant_ids,
        );
        let pop_signature = self.identity.signing_key().sign(&transcript)?;
        self.nonce_used = true;
        self.pending_release = Some(requested_tenant_ids);
        Ok((hpke_pubkey, signing_pubkey, pop_signature))
    }

    /// Validates inputs, signs the §8.1 proof-of-possession transcript with
    /// verify-after-sign, records a single-use pending release on this session,
    /// and returns a [`ReleaseDeksRequest`].
    ///
    /// Rejects empty/duplicate tenant lists and mismatched `evidence.report_data`
    /// locally **before** returning a request (so a bad request never spends
    /// the KMS challenge nonce). Once a request is built, this session's nonce
    /// is marked used and cannot be reused even after the pending release is
    /// consumed.
    pub fn build_release_request(
        &mut self,
        evidence: AttestationEvidence,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
    ) -> Result<ReleaseDeksRequest, KmsClientError> {
        let (hpke_pubkey, signing_pubkey, pop_signature) =
            self.sign_release_for_report_data(&evidence.report_data, requested_tenant_ids.clone())?;
        Ok(ReleaseDeksRequest {
            evidence,
            hpke_pubkey,
            signing_pubkey,
            nonce: self.nonce,
            requested_tenant_ids,
            pop_signature,
            placement_grant,
        })
    }

    /// Consumes this session's single-use pending release, atomically unwraps
    /// the returned RFC 9180 HPKE [`HpkeDekEnvelope`]s, and installs them into
    /// `table`.
    ///
    /// - Reinstalling the exact same `(tenant_id, key_id, bytes)` is idempotent;
    ///   if that key was evicted via [`TenantDekTable::evict_tenant_dek`],
    ///   matching `(key_id, bytes)` against its non-secret digest re-populates
    ///   the live cache and clears the evicted record.
    /// - Same `key_id` with different bytes (live or evicted) fails with
    ///   [`KmsClientError::DekKeyConflict`].
    /// - A different `key_id` (against a live or evicted entry) fails with
    ///   [`KmsClientError::DekRotationRequired`] (use
    ///   [`Self::rotate_into_table`] to rotate and retire the old `key_id`, or
    ///   [`TenantDekTable::remove_tenant_dek`] to destroy it).
    /// - A `key_id` retired in memory fails with
    ///   [`KmsClientError::DekRollbackRejected`].
    pub fn unwrap_into_table(
        &mut self,
        envelopes: &[HpkeDekEnvelope],
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsClientError> {
        self.consume_into_table(envelopes, table, false)
    }

    /// Consumes this session's single-use pending release, atomically unwraps
    /// the returned RFC 9180 HPKE [`HpkeDekEnvelope`]s, and explicitly rotates
    /// active tenant DEKs in `table`, retiring superseded `key_id`s and
    /// zeroizing old key material.
    ///
    /// Still rejects retired `key_id`s ([`KmsClientError::DekRollbackRejected`])
    /// and same `key_id` with conflicting bytes ([`KmsClientError::DekKeyConflict`]).
    pub fn rotate_into_table(
        &mut self,
        envelopes: &[HpkeDekEnvelope],
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsClientError> {
        self.consume_into_table(envelopes, table, true)
    }

    fn consume_into_table(
        &mut self,
        envelopes: &[HpkeDekEnvelope],
        table: &mut TenantDekTable,
        allow_rotation: bool,
    ) -> Result<usize, KmsClientError> {
        let expected_tenants = self
            .pending_release
            .take()
            .ok_or(KmsClientError::NoPendingRelease)?;
        if table.is_halted() {
            return Err(KmsClientError::TableHalted);
        }
        if expected_tenants.is_empty() {
            return Err(KmsClientError::EmptyTenantRequest);
        }
        if envelopes.len() != expected_tenants.len() {
            return Err(KmsClientError::EnvelopeCountMismatch {
                expected: expected_tenants.len(),
                actual: envelopes.len(),
            });
        }

        let mut expected_set = BTreeSet::new();
        for tenant in &expected_tenants {
            if tenant.is_empty() {
                return Err(KmsClientError::InvalidIdentifier);
            }
            if !expected_set.insert(tenant.as_str()) {
                return Err(KmsClientError::DuplicateTenant);
            }
        }

        let mut seen = BTreeSet::new();
        let mut staged: Vec<(&str, &str, VolumeDek)> = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            if env.tenant_id.is_empty() || env.key_id.is_empty() {
                return Err(KmsClientError::InvalidIdentifier);
            }
            if !expected_set.contains(env.tenant_id.as_str()) {
                return Err(KmsClientError::UnexpectedTenant);
            }
            if !seen.insert(env.tenant_id.as_str()) {
                return Err(KmsClientError::DuplicateTenant);
            }
            let plain = unwrap_dek_hpke_with_handle(self.identity.hpke_recipient(), env)?;
            let dek = VolumeDek::from_plaintext_dek(&plain);
            table.validate_entry(
                env.tenant_id.as_str(),
                env.key_id.as_str(),
                &dek,
                allow_rotation,
            )?;
            staged.push((env.tenant_id.as_str(), env.key_id.as_str(), dek));
        }

        let count = staged.len();
        for (tenant_id, key_id, dek) in staged {
            table.apply_validated_entry(tenant_id, key_id, dek, allow_rotation)?;
        }
        Ok(count)
    }
}

impl fmt::Debug for KmsSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsSession")
            .field("hpke_pubkey", self.identity.hpke_recipient().public_key())
            .field("signing_pubkey", self.identity.signing_key().public_key())
            .field("nonce", &"[REDACTED]")
            .field("tls_exporter", &"[REDACTED]")
            .field("has_pending_release", &self.pending_release.is_some())
            .finish()
    }
}

fn is_all_zero(bytes: &[u8; XTS_DEK_LEN]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn assert_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<KmsClientError>();
        check::<TenantDekTable>();
        check::<KmsClient<'_>>();
        check::<KmsSession<'_>>();
    }

    #[test]
    fn table_redacts_debug_enforces_halt_and_strict_binding() {
        let mut table = TenantDekTable::new();
        let secret = [0xABu8; XTS_DEK_LEN];
        let alt_secret = [0xCDu8; XTS_DEK_LEN];
        table
            .apply_validated_entry("tenant-a", "dek-v1", VolumeDek::new(secret), false)
            .unwrap();
        // Idempotent reinstall with same key_id and bytes.
        table
            .apply_validated_entry("tenant-a", "dek-v1", VolumeDek::new(secret), false)
            .unwrap();
        // Same key_id with different bytes rejected.
        assert_eq!(
            table.apply_validated_entry("tenant-a", "dek-v1", VolumeDek::new(alt_secret), false),
            Err(KmsClientError::DekKeyConflict)
        );
        // Different key_id rejected without explicit rotation.
        assert_eq!(
            table.apply_validated_entry("tenant-a", "dek-v2", VolumeDek::new(alt_secret), false),
            Err(KmsClientError::DekRotationRequired)
        );
        // Explicit rotation succeeds and retires dek-v1.
        table
            .apply_validated_entry("tenant-a", "dek-v2", VolumeDek::new(alt_secret), true)
            .unwrap();
        assert_eq!(table.key_id("tenant-a"), Some("dek-v2"));
        assert_eq!(
            table.get_tenant_dek("tenant-a").unwrap().as_bytes(),
            &alt_secret
        );
        // Rollback to retired dek-v1 rejected even with allow_rotation = true.
        assert_eq!(
            table.apply_validated_entry("tenant-a", "dek-v1", VolumeDek::new(secret), true),
            Err(KmsClientError::DekRollbackRejected)
        );

        table.bind_volume(7, "tenant-a").unwrap();
        // Idempotent same-tenant rebind.
        table.bind_volume(7, "tenant-a").unwrap();
        // Cross-tenant rebind rejected until explicitly unbound.
        assert_eq!(
            table.bind_volume(7, "tenant-b"),
            Err(KmsClientError::VolumeAlreadyBound { volume_id: 7 })
        );
        assert!(table.unbind_volume(7));
        table.bind_volume(7, "tenant-b").unwrap();

        let dbg = format!("{table:?}");
        assert!(!dbg.contains("171, 171"));
        assert!(!dbg.contains("abab"));
        assert!(!dbg.contains("ABAB"));
        let entry_dbg = format!(
            "{:?}",
            StoredTenantDek {
                key_id: "dek-v2".to_string(),
                dek: VolumeDek::new(alt_secret),
            }
        );
        assert!(entry_dbg.contains("[REDACTED]"));
        assert!(!entry_dbg.contains("205"));

        assert_eq!(
            table.get_volume_dek(999).unwrap_err(),
            VolumeCryptoError::UnknownVolume { volume_id: 999 }
        );
        assert_eq!(
            table.get_volume_dek(7).unwrap_err(),
            VolumeCryptoError::KeyUnavailable { volume_id: 7 }
        );

        assert_ne!(
            evicted_dek_digest("tenant-a", "dek-v1", &secret),
            evicted_dek_digest("tenant-b", "dek-v1", &secret)
        );
        assert!(table.evict_tenant_dek("tenant-a"));
        assert!(!table.evicted_records.is_empty());

        table.halt_and_zeroize();
        assert!(table.is_halted());
        assert!(!table.has_live_keys());
        assert!(table.evicted_records.is_empty());
        assert_eq!(table.key_id("tenant-a"), None);
        assert_eq!(
            table.get_volume_dek(7).unwrap_err(),
            VolumeCryptoError::CryptoHalted
        );
        assert_eq!(
            table.get_tenant_dek("tenant-a").unwrap_err(),
            KmsClientError::TableHalted
        );
        assert_eq!(
            table.apply_validated_entry(
                "tenant-b",
                "dek-v3",
                VolumeDek::new([0x22; XTS_DEK_LEN]),
                false
            ),
            Err(KmsClientError::TableHalted)
        );
    }
}
