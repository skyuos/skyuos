//! Partition 0 KMS client session and zeroizing [`TenantDekTable`].
//!
//! Implements `KM03-kms-client-dek-table` per `docs/skyuos-design.md` §7.1 and
//! §8.1:
//! - [`KmsClient`] / [`KmsSession`] bind a live TLS 1.3 exporter value
//!   (`"EXPORTER-skyuos-kms-v1"`) and fresh KMS challenge nonce to Partition 0's
//!   [`BootIdentity`] under [`AttestationProtocolTag::P0KmsV1`].
//! - [`KmsSession::build_release_request`] signs the canonical
//!   proof-of-possession transcript ([`build_pop_transcript`]) using the boot
//!   identity's verify-after-sign [`crate::identity::SigningKeyHandle`].
//! - [`KmsSession::unwrap_into_table`] atomically unwraps RFC 9180 HPKE Base
//!   mode [`HpkeDekEnvelope`]s into [`TenantDekTable`] (validating tenant set
//!   equality, duplicate rejection, and `(tenant_id, key_id)` AAD binding
//!   before committing any DEK).
//! - [`TenantDekTable`] implements `IO07`'s [`VolumeKeyTable`] trait with
//!   `ZeroizeOnDrop`, fail-closed halt latching (`halt_and_zeroize`), and
//!   redacted `Debug` output.
//!
//! Note: Wire transport over [`P0NetEndpoint`] belongs to `KM04`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity, HpkeRecipientHandle,
    IdentityError, NONCE_LEN, REPORT_DATA_LEN, TLS_EXPORTER_LEN,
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
            Self::DegenerateKey => f.write_str("degenerate all-zero DEK rejected"),
            Self::EnvelopeCountMismatch { expected, actual } => write!(
                f,
                "DEK envelope count mismatch (expected {expected}, got {actual})"
            ),
            Self::DuplicateTenant => f.write_str("duplicate tenant ID in DEK response"),
            Self::UnexpectedTenant => {
                f.write_str("DEK envelope tenant ID did not match requested tenants")
            }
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

/// Zeroizing, `Debug`-redacted tenant DEK table implementing `IO07`'s
/// [`VolumeKeyTable`] trait.
///
/// Stores unwrapped per-tenant DEKs alongside explicit `volume_id -> tenant_id`
/// bindings. Calling [`Self::halt_and_zeroize`] (or dropping the table) wipes
/// every stored DEK and latches a permanent halted state refusing all future
/// lookups and mutations.
pub struct TenantDekTable {
    tenant_deks: BTreeMap<String, StoredTenantDek>,
    volume_tenants: BTreeMap<u64, String>,
    halted: bool,
}

impl TenantDekTable {
    /// Creates an empty, unhalted tenant DEK table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tenant_deks: BTreeMap::new(),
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

    /// Unwraps a single RFC 9180 HPKE [`HpkeDekEnvelope`] using `recipient` and
    /// installs the resulting DEK into this table.
    pub fn install_envelope(
        &mut self,
        recipient: &HpkeRecipientHandle,
        envelope: &HpkeDekEnvelope,
    ) -> Result<(), KmsClientError> {
        if self.halted {
            return Err(KmsClientError::TableHalted);
        }
        if envelope.tenant_id.is_empty() || envelope.key_id.is_empty() {
            return Err(KmsClientError::InvalidIdentifier);
        }
        let plain = unwrap_dek_hpke_with_handle(recipient, envelope)?;
        let dek = VolumeDek::from_plaintext_dek(&plain);
        self.insert_checked(&envelope.tenant_id, &envelope.key_id, dek)
    }

    /// Binds `volume_id` to `tenant_id` for `IO07` [`VolumeKeyTable`] lookups.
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
        self.volume_tenants.insert(volume_id, tenant_id);
        Ok(())
    }

    /// Removes the binding for `volume_id`, returning `true` if one existed.
    pub fn unbind_volume(&mut self, volume_id: u64) -> bool {
        self.volume_tenants.remove(&volume_id).is_some()
    }

    /// Zeroizes and removes the DEK for `tenant_id`, leaving all other tenants intact.
    ///
    /// Returns `true` if a DEK was present and zeroized.
    pub fn remove_tenant_dek(&mut self, tenant_id: &str) -> bool {
        if let Some(mut entry) = self.tenant_deks.remove(tenant_id) {
            entry.zeroize();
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

    fn insert_checked(
        &mut self,
        tenant_id: &str,
        key_id: &str,
        dek: VolumeDek,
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
        if let Some(mut old) = self.tenant_deks.insert(
            tenant_id.to_string(),
            StoredTenantDek {
                key_id: key_id.to_string(),
                dek,
            },
        ) {
            old.zeroize();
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

/// Session-scoped KMS attestation and DEK unwrap context bound to
/// `(P0KmsV1, hpke_pubkey, signing_pubkey, nonce, tls_exporter)`.
pub struct KmsSession<'id> {
    identity: &'id BootIdentity,
    nonce: [u8; NONCE_LEN],
    tls_exporter: Zeroizing<[u8; TLS_EXPORTER_LEN]>,
}

impl KmsSession<'_> {
    /// Returns the challenge nonce bound to this session.
    #[inline]
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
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

    /// Signs the §8.1 proof-of-possession transcript with verify-after-sign and
    /// assembles a [`ReleaseDeksRequest`].
    pub fn build_release_request(
        &self,
        evidence: AttestationEvidence,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
    ) -> Result<ReleaseDeksRequest, KmsClientError> {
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

    /// Atomically unwraps RFC 9180 HPKE [`HpkeDekEnvelope`]s returned by the KMS
    /// and installs them into `table`.
    ///
    /// Fails closed without modifying `table` if `table` is halted, if any
    /// tenant is missing, unexpected, or duplicated, or if any envelope fails
    /// HPKE / `(tenant_id, key_id)` AAD authentication.
    pub fn unwrap_into_table(
        &self,
        envelopes: &[HpkeDekEnvelope],
        expected_tenants: &[String],
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsClientError> {
        if table.is_halted() {
            return Err(KmsClientError::TableHalted);
        }
        if envelopes.len() != expected_tenants.len() {
            return Err(KmsClientError::EnvelopeCountMismatch {
                expected: expected_tenants.len(),
                actual: envelopes.len(),
            });
        }

        let mut expected_set = BTreeSet::new();
        for tenant in expected_tenants {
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
            if is_all_zero(dek.as_bytes()) {
                return Err(KmsClientError::DegenerateKey);
            }
            staged.push((env.tenant_id.as_str(), env.key_id.as_str(), dek));
        }

        let count = staged.len();
        for (tenant_id, key_id, dek) in staged {
            table.insert_checked(tenant_id, key_id, dek)?;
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
    fn table_redacts_debug_and_enforces_halt() {
        let mut table = TenantDekTable::new();
        let secret = [0xABu8; XTS_DEK_LEN];
        table
            .insert_checked("tenant-a", "dek-v1", VolumeDek::new(secret))
            .unwrap();
        table.bind_volume(7, "tenant-a").unwrap();
        assert_eq!(table.tenant_count(), 1);
        assert_eq!(table.volume_binding_count(), 1);
        assert_eq!(table.key_id("tenant-a"), Some("dek-v1"));
        assert!(!table.is_halted());

        let dbg = format!("{table:?}");
        assert!(!dbg.contains("171, 171"));
        assert!(!dbg.contains("abab"));
        assert!(!dbg.contains("ABAB"));
        let entry_dbg = format!(
            "{:?}",
            StoredTenantDek {
                key_id: "dek-v1".to_string(),
                dek: VolumeDek::new(secret),
            }
        );
        assert!(entry_dbg.contains("[REDACTED]"));
        assert!(!entry_dbg.contains("171"));

        assert_eq!(
            table.get_volume_dek(999).unwrap_err(),
            VolumeCryptoError::UnknownVolume { volume_id: 999 }
        );
        assert_eq!(table.get_volume_dek(7).unwrap().as_bytes(), &secret);

        table.halt_and_zeroize();
        assert!(table.is_halted());
        assert!(!table.has_live_keys());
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
            table.insert_checked("tenant-b", "dek-v2", VolumeDek::new([0x22; XTS_DEK_LEN])),
            Err(KmsClientError::TableHalted)
        );
    }
}
