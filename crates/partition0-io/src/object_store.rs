//! Object store trait and deterministic in-memory fault-injecting mock.
//!
//! Matches the publication contract in `docs/skyuos-design.md` §6.5:
//! - read-after-write consistency for committed objects;
//! - immutable content-addressed checksums (`BLAKE3-256` of stored bytes)
//!   returned as [`ObjectRef`];
//! - injectable deterministic faults so publishers and restore pipelines can
//!   be tested against partial uploads, corrupted confirmation checksums, and
//!   transient I/O errors.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ObjectRef, MAX_OBJECT_KEY_LEN};

/// Errors returned by [`ObjectStore`] operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ObjectStoreError {
    /// No object exists for the requested key.
    NotFound,
    /// The key violated `ckpt-types` rules (empty, longer than
    /// [`MAX_OBJECT_KEY_LEN`], or containing a NUL byte).
    InvalidKey,
    /// An upload did not complete; the object was not committed.
    PartialUpload,
    /// A reported or observed object checksum did not match the expected digest.
    ChecksumMismatch,
    /// Generic underlying I/O or transport failure.
    IoError,
}

impl fmt::Display for ObjectStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("object not found"),
            Self::InvalidKey => f.write_str("invalid object key"),
            Self::PartialUpload => f.write_str("partial object upload"),
            Self::ChecksumMismatch => f.write_str("object checksum mismatch"),
            Self::IoError => f.write_str("object store I/O error"),
        }
    }
}

impl core::error::Error for ObjectStoreError {}

/// Synchronous object-store abstraction for checkpoint publication and restore.
///
/// Implementations must provide read-after-write consistency: once
/// [`put_object`](Self::put_object) returns `Ok`, subsequent
/// [`get_object`](Self::get_object) and [`head_object`](Self::head_object)
/// calls must observe the newly committed object.
///
/// This trait is intentionally object-safe so callers (`CK06`, `CK09`, `CK10`,
/// `FS34`) can erase concrete backends via `&mut dyn ObjectStore`.
///
/// Read operations take `&mut self` (matching `snapfs_core::BlockIo`) so
/// network backends (e.g., `CK10` over `rustls` streams) and deterministic
/// one-shot fault injection require no interior mutability.
pub trait ObjectStore {
    /// Uploads `data` under `key` and returns its [`ObjectRef`].
    ///
    /// Returns [`ObjectStoreError::InvalidKey`] if `key` fails `ckpt-types`
    /// validation. On error, implementations must not expose a half-written
    /// object.
    fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError>;

    /// Reads the complete stored byte payload for `key`.
    ///
    /// Returns [`ObjectStoreError::InvalidKey`] for invalid keys and
    /// [`ObjectStoreError::NotFound`] if the object does not exist.
    fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError>;

    /// Returns metadata ([`ObjectRef`]) for `key` without returning the payload.
    ///
    /// Returns [`ObjectStoreError::InvalidKey`] for invalid keys and
    /// [`ObjectStoreError::NotFound`] if the object does not exist.
    fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError>;

    /// Deletes `key` from the store.
    ///
    /// Returns [`ObjectStoreError::InvalidKey`] for invalid keys and
    /// [`ObjectStoreError::NotFound`] if no object exists at `key`.
    fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError>;
}

/// Validates an object key using the same rules as [`ObjectRef::validate`]:
/// non-empty, at most [`MAX_OBJECT_KEY_LEN`] UTF-8 bytes, and free of NUL bytes.
fn validate_key(key: &str) -> Result<(), ObjectStoreError> {
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_LEN || key.as_bytes().contains(&0) {
        return Err(ObjectStoreError::InvalidKey);
    }
    Ok(())
}

/// Builds an accurate [`ObjectRef`] for `key` and stored `data`.
fn build_object_ref(key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
    let len = u64::try_from(data.len()).map_err(|_| ObjectStoreError::IoError)?;
    let blake3_256 = *blake3::hash(data).as_bytes();
    let obj_ref = ObjectRef {
        key: String::from(key),
        len,
        blake3_256,
    };
    obj_ref
        .validate()
        .map_err(|_| ObjectStoreError::InvalidKey)?;
    Ok(obj_ref)
}

/// Deterministic in-memory [`ObjectStore`] with configurable one-shot fault injection.
///
/// Objects are stored in a [`BTreeMap`] for deterministic iteration order and
/// strict read-after-write visibility. All injected fault state lives in plain
/// collections with no interior mutability, so `MockObjectStore` is `Send + Sync`.
///
/// [`BTreeMap`]: alloc::collections::BTreeMap
#[derive(Debug, Default)]
pub struct MockObjectStore {
    objects: BTreeMap<String, Vec<u8>>,
    /// Set by [`MockObjectStore::with_limit`].
    limit: Option<SizeLimit>,
    next_put_error: Option<ObjectStoreError>,
    partial_uploads: BTreeSet<String>,
    corrupt_reported_checksums: BTreeSet<String>,
    get_errors: BTreeMap<String, ObjectStoreError>,
}

/// The size limit of a [`MockObjectStore`].
#[derive(Debug)]
struct SizeLimit {
    max_bytes: usize,
    /// What the stored objects take, as [`object_cost`] counts it.
    used: usize,
    /// The keys in the order in which they were last written, oldest first.
    written: VecDeque<String>,
}

/// What an object counts toward the limit of a [`MockObjectStore`]: its data, its key, which is
/// stored twice, and about what the entries for it take. Most checkpoints of an idle agent
/// are so small that the data alone is less than half of it.
fn object_cost(key: &str, data_len: usize) -> usize {
    const ENTRIES: usize = 192;
    data_len.saturating_add(2 * key.len() + ENTRIES)
}

impl MockObjectStore {
    /// Creates an empty `MockObjectStore` with no injected faults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty `MockObjectStore` that takes about `max_bytes` of memory at most.
    ///
    /// A write that would exceed the limit first drops the objects that were
    /// written the longest ago. An object larger than the limit drops all
    /// others and is still stored, so that a write can always be read back.
    ///
    /// For a store that lives in a small heap and must not fill it, when
    /// nobody restores its older checkpoints.
    #[must_use]
    pub fn with_limit(max_bytes: usize) -> Self {
        Self {
            limit: Some(SizeLimit {
                max_bytes,
                used: 0,
                written: VecDeque::new(),
            }),
            ..Self::default()
        }
    }

    /// Removes the object at `key` and returns whether there was one.
    fn remove(&mut self, key: &str) -> bool {
        let Some(data) = self.objects.remove(key) else {
            return false;
        };
        if let Some(limit) = &mut self.limit {
            limit.used -= object_cost(key, data.len());
            limit.written.retain(|other| other != key);
        }
        true
    }

    /// Drops the oldest objects until one of `len` bytes at `key` fits into the limit, and notes
    /// that it is the newest.
    fn make_room(&mut self, key: &str, len: usize) {
        // The new data replaces what the key held.
        self.remove(key);
        let Some(limit) = &mut self.limit else {
            return;
        };
        let cost = object_cost(key, len);
        while limit.used.saturating_add(cost) > limit.max_bytes {
            let Some(oldest) = limit.written.pop_front() else {
                break;
            };
            if let Some(data) = self.objects.remove(&oldest) {
                limit.used -= object_cost(&oldest, data.len());
            }
        }
        limit.used = limit.used.saturating_add(cost);
        limit.written.push_back(String::from(key));
    }

    /// Fails the next valid `put_object` call with `err` (one-shot).
    ///
    /// Invalid keys return [`ObjectStoreError::InvalidKey`] without consuming
    /// this fault. Replaces any previously armed `fail_next_put` error.
    pub fn fail_next_put(&mut self, err: ObjectStoreError) {
        self.next_put_error = Some(err);
    }

    /// Arms a one-shot partial upload failure for `key`.
    ///
    /// The next `put_object` call for `key` returns
    /// [`ObjectStoreError::PartialUpload`] and does not commit the object or
    /// overwrite any previously committed value at `key`.
    pub fn inject_partial_upload(&mut self, key: &str) {
        self.partial_uploads.insert(String::from(key));
    }

    /// Arms a one-shot corrupted confirmation checksum for `key`.
    ///
    /// The next committed `put_object` call for `key` stores the real bytes in
    /// the backing map, but flips a byte in the returned
    /// [`ObjectRef::blake3_256`] so publishers detect the mismatch on
    /// confirmation. Subsequent [`ObjectStore::head_object`] calls report the
    /// true digest of the stored bytes.
    pub fn inject_corrupt_reported_checksum(&mut self, key: &str) {
        self.corrupt_reported_checksums.insert(String::from(key));
    }

    /// Arms a one-shot error returned by the next `get_object` call for `key`.
    ///
    /// Invalid keys return [`ObjectStoreError::InvalidKey`] without consuming
    /// this fault. Replaces any previously armed get error for `key`.
    pub fn inject_get_error(&mut self, key: &str, err: ObjectStoreError) {
        self.get_errors.insert(String::from(key), err);
    }

    /// Clears all pending injected faults without modifying stored objects.
    pub fn clear_faults(&mut self) {
        self.next_put_error = None;
        self.partial_uploads.clear();
        self.corrupt_reported_checksums.clear();
        self.get_errors.clear();
    }

    /// Returns all currently stored object keys in sorted lexicographical order.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.objects.keys().cloned().collect()
    }

    /// Returns the number of committed objects currently in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` if no committed objects are present in the store.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns `true` if a committed object exists for `key`.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.objects.contains_key(key)
    }
}

impl ObjectStore for MockObjectStore {
    fn put_object(&mut self, key: &str, data: &[u8]) -> Result<ObjectRef, ObjectStoreError> {
        validate_key(key)?;

        if let Some(err) = self.next_put_error.take() {
            return Err(err);
        }

        if self.partial_uploads.remove(key) {
            return Err(ObjectStoreError::PartialUpload);
        }

        let mut obj_ref = build_object_ref(key, data)?;
        self.make_room(key, data.len());
        self.objects.insert(String::from(key), data.to_vec());

        if self.corrupt_reported_checksums.remove(key) {
            obj_ref.blake3_256[0] ^= 0xFF;
        }

        Ok(obj_ref)
    }

    fn get_object(&mut self, key: &str) -> Result<Vec<u8>, ObjectStoreError> {
        validate_key(key)?;

        if let Some(err) = self.get_errors.remove(key) {
            return Err(err);
        }

        self.objects
            .get(key)
            .cloned()
            .ok_or(ObjectStoreError::NotFound)
    }

    fn head_object(&mut self, key: &str) -> Result<ObjectRef, ObjectStoreError> {
        validate_key(key)?;

        let data = self.objects.get(key).ok_or(ObjectStoreError::NotFound)?;
        build_object_ref(key, data)
    }

    fn delete_object(&mut self, key: &str) -> Result<(), ObjectStoreError> {
        validate_key(key)?;

        if self.remove(key) {
            Ok(())
        } else {
            Err(ObjectStoreError::NotFound)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use ckpt_types::DIGEST_256_LEN;

    use super::*;

    fn expected_hash(data: &[u8]) -> [u8; DIGEST_256_LEN] {
        *blake3::hash(data).as_bytes()
    }

    #[test]
    fn a_limited_store_drops_the_oldest_objects() {
        // Room for four objects with 25 bytes each.
        let limit = 4 * object_cost("a", 25);
        let mut store = MockObjectStore::with_limit(limit);
        for key in ["a", "b", "c", "d"] {
            store.put_object(key, &[1; 25]).unwrap();
        }
        assert_eq!(store.keys(), ["a", "b", "c", "d"], "exactly full");

        // Writing "a" again makes it the newest object and needs no more room.
        store.put_object("a", &[2; 25]).unwrap();
        assert_eq!(store.keys(), ["a", "b", "c", "d"]);
        store.put_object("e", &[1; 26]).unwrap();
        assert_eq!(store.keys(), ["a", "d", "e"]);
        assert_eq!(store.get_object("b"), Err(ObjectStoreError::NotFound));
        assert_eq!(store.get_object("a"), Ok(vec![2; 25]));

        // A deleted object no longer counts.
        store.delete_object("d").unwrap();
        store.put_object("f", &[1; 25]).unwrap();
        store.put_object("g", &[1; 24]).unwrap();
        assert_eq!(store.keys(), ["a", "e", "f", "g"]);

        // A write can always be read back, even if it is larger than the limit.
        let big = vec![3; limit];
        store.put_object("big", &big).unwrap();
        assert_eq!(store.keys(), ["big"]);
        assert_eq!(store.get_object("big"), Ok(big));
        store.put_object("h", b"1").unwrap();
        assert_eq!(store.keys(), ["h"]);

        // A failed write drops nothing.
        store.fail_next_put(ObjectStoreError::IoError);
        assert!(store.put_object("i", &vec![1; limit]).is_err());
        assert_eq!(store.keys(), ["h"]);

        // Empty objects count too.
        for i in 0..1000 {
            store.put_object(&i.to_string(), b"").unwrap();
        }
        assert!(store.len() <= 5, "{} objects", store.len());
        assert!(store.contains_key("999"));
    }

    #[test]
    fn put_get_head_delete_round_trip_and_read_after_write() {
        let mut store = MockObjectStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.keys().is_empty());
        assert!(!store.contains_key("tenant-a/pack/0001"));
        assert_eq!(
            store.get_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );
        assert_eq!(
            store.head_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );
        assert_eq!(
            store.delete_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );

        let payload = b"encrypted packfile bytes";
        let put_ref = store
            .put_object("tenant-a/pack/0001", payload)
            .expect("put succeeds");
        assert_eq!(put_ref.key, "tenant-a/pack/0001");
        assert_eq!(put_ref.len, payload.len() as u64);
        assert_eq!(put_ref.blake3_256, expected_hash(payload));

        // Read-after-write visibility.
        assert!(!store.is_empty());
        assert_eq!(store.len(), 1);
        assert!(store.contains_key("tenant-a/pack/0001"));
        assert_eq!(store.get_object("tenant-a/pack/0001"), Ok(payload.to_vec()));
        assert_eq!(store.head_object("tenant-a/pack/0001"), Ok(put_ref));

        // Empty payload round-trip.
        let empty_ref = store
            .put_object("tenant-a/idx/0000", b"")
            .expect("put empty succeeds");
        assert_eq!(empty_ref.len, 0);
        assert_eq!(empty_ref.blake3_256, expected_hash(b""));
        assert_eq!(store.get_object("tenant-a/idx/0000"), Ok(Vec::new()));
        assert_eq!(store.head_object("tenant-a/idx/0000"), Ok(empty_ref));
        assert_eq!(
            store.keys(),
            vec![
                String::from("tenant-a/idx/0000"),
                String::from("tenant-a/pack/0001"),
            ]
        );

        // Overwrite is immediately visible.
        let updated = b"replacement";
        let updated_ref = store
            .put_object("tenant-a/pack/0001", updated)
            .expect("overwrite succeeds");
        assert_eq!(updated_ref.len, updated.len() as u64);
        assert_eq!(updated_ref.blake3_256, expected_hash(updated));
        assert_eq!(store.get_object("tenant-a/pack/0001"), Ok(updated.to_vec()));
        assert_eq!(store.head_object("tenant-a/pack/0001"), Ok(updated_ref));

        // Delete removes object and subsequent reads/deletes report NotFound.
        assert_eq!(store.delete_object("tenant-a/pack/0001"), Ok(()));
        assert_eq!(store.len(), 1);
        assert!(!store.contains_key("tenant-a/pack/0001"));
        assert_eq!(
            store.get_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );
        assert_eq!(
            store.head_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );
        assert_eq!(
            store.delete_object("tenant-a/pack/0001"),
            Err(ObjectStoreError::NotFound)
        );
    }

    #[test]
    fn invalid_key_rejection_matches_ckpt_types_rules() {
        let mut store = MockObjectStore::new();
        let max_key = "a".repeat(MAX_OBJECT_KEY_LEN);
        let too_long = "a".repeat(MAX_OBJECT_KEY_LEN + 1);
        let invalid_keys = ["", too_long.as_str(), "bad\0key", "\0"];

        for key in invalid_keys {
            let ref_check = ObjectRef {
                key: String::from(key),
                len: 0,
                blake3_256: [0u8; DIGEST_256_LEN],
            };
            assert!(ref_check.validate().is_err());
            assert_eq!(
                store.put_object(key, b"data"),
                Err(ObjectStoreError::InvalidKey)
            );
            assert_eq!(store.get_object(key), Err(ObjectStoreError::InvalidKey));
            assert_eq!(store.head_object(key), Err(ObjectStoreError::InvalidKey));
            assert_eq!(store.delete_object(key), Err(ObjectStoreError::InvalidKey));
        }

        // Exact MAX_OBJECT_KEY_LEN is valid.
        let ok_ref = store
            .put_object(&max_key, b"edge")
            .expect("max-length key succeeds");
        assert_eq!(ok_ref.key, max_key);
        assert_eq!(store.get_object(&max_key), Ok(b"edge".to_vec()));
        assert_eq!(store.head_object(&max_key), Ok(ok_ref));
        assert_eq!(store.delete_object(&max_key), Ok(()));
    }

    #[test]
    fn fail_next_put_is_one_shot_and_leaves_store_unchanged() {
        let mut store = MockObjectStore::new();
        store
            .put_object("k1", b"original")
            .expect("initial put succeeds");

        store.fail_next_put(ObjectStoreError::IoError);

        // Invalid key must not consume the armed fault.
        assert_eq!(
            store.put_object("", b"ignored"),
            Err(ObjectStoreError::InvalidKey)
        );

        // Next valid put fails and does not mutate existing or new keys.
        assert_eq!(
            store.put_object("k1", b"should-not-commit"),
            Err(ObjectStoreError::IoError)
        );
        assert_eq!(store.get_object("k1"), Ok(b"original".to_vec()));

        // Fault fired only once; retry succeeds.
        let committed = store
            .put_object("k1", b"updated")
            .expect("retry put succeeds");
        assert_eq!(committed.blake3_256, expected_hash(b"updated"));
        assert_eq!(store.get_object("k1"), Ok(b"updated".to_vec()));
    }

    #[test]
    fn inject_partial_upload_never_commits_or_overwrites() {
        let mut store = MockObjectStore::new();

        // Absent key stays absent.
        store.inject_partial_upload("new/pack");
        assert_eq!(
            store.put_object("new/pack", b"half-written"),
            Err(ObjectStoreError::PartialUpload)
        );
        assert!(store.is_empty());
        assert!(!store.contains_key("new/pack"));
        assert_eq!(
            store.get_object("new/pack"),
            Err(ObjectStoreError::NotFound)
        );
        assert_eq!(
            store.head_object("new/pack"),
            Err(ObjectStoreError::NotFound)
        );

        // Retry after one-shot partial upload commits normally.
        let new_ref = store
            .put_object("new/pack", b"complete")
            .expect("retry succeeds");
        assert_eq!(new_ref.blake3_256, expected_hash(b"complete"));
        assert_eq!(store.get_object("new/pack"), Ok(b"complete".to_vec()));

        // Existing object is untouched on a partial overwrite attempt.
        store.inject_partial_upload("new/pack");
        assert_eq!(
            store.put_object("new/pack", b"truncated-overwrite"),
            Err(ObjectStoreError::PartialUpload)
        );
        assert_eq!(store.get_object("new/pack"), Ok(b"complete".to_vec()));
        assert_eq!(store.head_object("new/pack"), Ok(new_ref));

        // Unrelated keys are unaffected by per-key fault.
        store
            .put_object("other/pack", b"ok")
            .expect("unrelated key succeeds");
        assert_eq!(store.get_object("other/pack"), Ok(b"ok".to_vec()));
    }

    #[test]
    fn inject_corrupt_reported_checksum_returns_mismatched_digest() {
        let mut store = MockObjectStore::new();
        let data = b"manifest-payload";
        let real_digest = expected_hash(data);

        store.inject_corrupt_reported_checksum("manifest/0001");
        let reported = store
            .put_object("manifest/0001", data)
            .expect("put commits with corrupted reported checksum");

        assert_eq!(reported.key, "manifest/0001");
        assert_eq!(reported.len, data.len() as u64);
        assert_ne!(reported.blake3_256, real_digest);
        assert_eq!(reported.blake3_256[0], real_digest[0] ^ 0xFF);
        assert_eq!(&reported.blake3_256[1..], &real_digest[1..]);

        // Underlying stored bytes and head metadata reflect the true content.
        assert_eq!(store.get_object("manifest/0001"), Ok(data.to_vec()));
        let head = store.head_object("manifest/0001").expect("head succeeds");
        assert_eq!(head.blake3_256, real_digest);

        // One-shot: next put reports the real checksum.
        let data2 = b"manifest-payload-v2";
        let reported2 = store
            .put_object("manifest/0001", data2)
            .expect("second put succeeds");
        assert_eq!(reported2.blake3_256, expected_hash(data2));
    }

    #[test]
    fn fault_ordering_preserves_untriggered_faults() {
        let mut store = MockObjectStore::new();
        store.fail_next_put(ObjectStoreError::IoError);
        store.inject_partial_upload("k");
        store.inject_corrupt_reported_checksum("k");

        assert_eq!(store.put_object("k", b"v1"), Err(ObjectStoreError::IoError));
        assert!(store.is_empty());

        assert_eq!(
            store.put_object("k", b"v2"),
            Err(ObjectStoreError::PartialUpload)
        );
        assert!(store.is_empty());

        let reported = store.put_object("k", b"v3").expect("third put commits");
        assert_ne!(reported.blake3_256, expected_hash(b"v3"));
        assert_eq!(store.get_object("k"), Ok(b"v3".to_vec()));
    }

    #[test]
    fn inject_get_error_is_one_shot() {
        let mut store = MockObjectStore::new();
        store.put_object("obj", b"hello").expect("put succeeds");

        store.inject_get_error("obj", ObjectStoreError::ChecksumMismatch);
        assert_eq!(store.get_object(""), Err(ObjectStoreError::InvalidKey));
        assert_eq!(
            store.get_object("obj"),
            Err(ObjectStoreError::ChecksumMismatch)
        );
        assert_eq!(store.get_object("obj"), Ok(b"hello".to_vec()));

        // Also works when the key does not exist.
        store.inject_get_error("missing", ObjectStoreError::IoError);
        assert_eq!(store.get_object("missing"), Err(ObjectStoreError::IoError));
        assert_eq!(store.get_object("missing"), Err(ObjectStoreError::NotFound));
    }

    #[test]
    fn clear_faults_resets_all_faults_without_deleting_objects() {
        let mut store = MockObjectStore::new();
        store.put_object("keep", b"value").expect("put succeeds");

        store.fail_next_put(ObjectStoreError::IoError);
        store.inject_partial_upload("keep");
        store.inject_corrupt_reported_checksum("keep");
        store.inject_get_error("keep", ObjectStoreError::IoError);

        store.clear_faults();

        assert_eq!(store.get_object("keep"), Ok(b"value".to_vec()));
        let updated = store.put_object("keep", b"value2").expect("put succeeds");
        assert_eq!(updated.blake3_256, expected_hash(b"value2"));
    }

    #[test]
    fn error_display_and_core_error_impl() {
        fn assert_error<E: core::error::Error>(err: E) {
            assert!(!err.to_string().is_empty());
        }

        assert_error(ObjectStoreError::NotFound);
        assert_error(ObjectStoreError::InvalidKey);
        assert_error(ObjectStoreError::PartialUpload);
        assert_error(ObjectStoreError::ChecksumMismatch);
        assert_error(ObjectStoreError::IoError);
    }

    #[test]
    fn object_store_trait_is_object_safe() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MockObjectStore>();

        let mut store = MockObjectStore::new();
        let dyn_store: &mut dyn ObjectStore = &mut store;
        let obj_ref = dyn_store.put_object("dyn/key", b"abc").expect("put");
        assert_eq!(dyn_store.head_object("dyn/key"), Ok(obj_ref));
        assert_eq!(dyn_store.get_object("dyn/key"), Ok(b"abc".to_vec()));
        assert_eq!(dyn_store.delete_object("dyn/key"), Ok(()));
    }
}
