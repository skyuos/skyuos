//! Checkpoint manifest, lineage, and publication protocol types.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod manifest;

pub use manifest::{
    CheckpointManifest, ManifestError, ManifestId, ObjectRef, DIGEST_128_LEN, DIGEST_256_LEN,
    LINEAGE_ID_LEN, MANIFEST_MAGIC, MANIFEST_VERSION, MAX_OBJECT_KEY_LEN, MAX_PACKS,
};

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt;

    use super::*;

    fn sample_obj(key: &str, len: u64, fill: u8) -> ObjectRef {
        ObjectRef {
            key: String::from(key),
            len,
            blake3_256: [fill; DIGEST_256_LEN],
        }
    }

    fn sample_full_manifest(packs: Vec<ObjectRef>) -> CheckpointManifest {
        CheckpointManifest {
            lineage_id: [0x11; LINEAGE_ID_LEN],
            seq: 0,
            writer_epoch: 1,
            sender_txg: 42,
            root_phys_blake3: [0x22; DIGEST_128_LEN],
            root_logical_blake3: [0x33; DIGEST_128_LEN],
            base: None,
            index: sample_obj("tenant-a/idx/0000", 1234, 0x44),
            packs,
        }
    }

    fn sample_incremental_manifest(seq: u64, packs: Vec<ObjectRef>) -> CheckpointManifest {
        CheckpointManifest {
            lineage_id: [0xAA; LINEAGE_ID_LEN],
            seq,
            writer_epoch: 7,
            sender_txg: 999,
            root_phys_blake3: [0xBB; DIGEST_128_LEN],
            root_logical_blake3: [0xCC; DIGEST_128_LEN],
            base: Some(ManifestId::from_bytes([0xDD; DIGEST_256_LEN])),
            index: sample_obj("tenant-a/idx/0001", 4096, 0xEE),
            packs,
        }
    }

    #[test]
    fn manifest_id_conversions() {
        let raw = [0x5A; DIGEST_256_LEN];
        let id1 = ManifestId::from_bytes(raw);
        let id2 = ManifestId::from(raw);
        assert_eq!(id1, id2);
        assert_eq!(id1.as_bytes(), &raw);
        assert_eq!(id1.0, raw);
    }

    #[test]
    fn round_trip_full_empty_and_multi_packs() {
        let empty = sample_full_manifest(Vec::new());
        let encoded = empty.encode().expect("encode empty full");
        assert_eq!(CheckpointManifest::decode(&encoded), Ok(empty));

        let multi = sample_full_manifest(vec![
            sample_obj("tenant-a/pack/0001", 1024, 0x01),
            sample_obj("tenant-a/pack/0002", 16 * 1024 * 1024, 0x02),
            sample_obj("tenant-a/pack/0003", 0, 0x03),
        ]);
        let encoded = multi.encode().expect("encode multi full");
        assert_eq!(CheckpointManifest::decode(&encoded), Ok(multi));
    }

    #[test]
    fn round_trip_incremental_empty_and_multi_packs() {
        let empty = sample_incremental_manifest(1, Vec::new());
        let encoded = empty.encode().expect("encode empty inc");
        assert_eq!(CheckpointManifest::decode(&encoded), Ok(empty));

        let multi = sample_incremental_manifest(
            42,
            vec![
                sample_obj("tenant-a/pack/p1", 65536, 0x10),
                sample_obj("tenant-a/pack/p2", 131072, 0x20),
            ],
        );
        let encoded = multi.encode().expect("encode multi inc");
        assert_eq!(CheckpointManifest::decode(&encoded), Ok(multi));
    }

    #[test]
    fn wire_layout_is_canonical_little_endian() {
        let m = CheckpointManifest {
            lineage_id: [0x01; LINEAGE_ID_LEN],
            seq: 0x0102_0304_0506_0708,
            writer_epoch: 0x1112_1314_1516_1718,
            sender_txg: 0x2122_2324_2526_2728,
            root_phys_blake3: [0x02; DIGEST_128_LEN],
            root_logical_blake3: [0x03; DIGEST_128_LEN],
            base: Some(ManifestId::from_bytes([0x04; DIGEST_256_LEN])),
            index: sample_obj("idx", 0x3132_3334_3536_3738, 0x05),
            packs: Vec::new(),
        };
        let bytes = m.encode().expect("encode");
        assert_eq!(&bytes[0..8], &MANIFEST_MAGIC);
        assert_eq!(&bytes[8..12], &MANIFEST_VERSION.to_le_bytes());
        assert_eq!(&bytes[12..28], &[0x01; 16]);
        assert_eq!(&bytes[28..36], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[36..44], &0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(&bytes[44..52], &0x2122_2324_2526_2728u64.to_le_bytes());
        assert_eq!(&bytes[52..68], &[0x02; 16]);
        assert_eq!(&bytes[68..84], &[0x03; 16]);
        assert_eq!(bytes[84], 1);
        assert_eq!(&bytes[85..117], &[0x04; 32]);
        assert_eq!(&bytes[117..121], &3u32.to_le_bytes());
        assert_eq!(&bytes[121..124], b"idx");
        assert_eq!(&bytes[124..132], &0x3132_3334_3536_3738u64.to_le_bytes());
        assert_eq!(&bytes[132..164], &[0x05; 32]);
        assert_eq!(&bytes[164..168], &0u32.to_le_bytes());
        assert_eq!(bytes.len(), 168);
    }

    #[test]
    fn manifest_id_is_deterministic_and_sensitive_to_every_field() {
        let base_m = sample_incremental_manifest(5, vec![sample_obj("pack/0", 512, 0x77)]);
        let enc1 = base_m.encode().expect("enc1");
        let enc2 = base_m.encode().expect("enc2");
        assert_eq!(enc1, enc2);

        let id1 = base_m.manifest_id().expect("id1");
        let id2 = base_m.manifest_id().expect("id2");
        assert_eq!(id1, id2);
        assert_eq!(id1.as_bytes(), blake3::hash(&enc1).as_bytes());

        let multi = sample_incremental_manifest(
            9,
            vec![
                sample_obj("pack/a", 1024, 0x11),
                sample_obj("pack/b", 2048, 0x22),
                sample_obj("pack/c", 4096, 0x33),
            ],
        );
        let (encoded, id) = multi.encode_with_id().expect("encode_with_id");
        assert_eq!(encoded, multi.encode().expect("encode"));
        assert_eq!(id, multi.manifest_id().expect("manifest_id"));
        assert_eq!(id.as_bytes(), blake3::hash(&encoded).as_bytes());

        let mut mutated = base_m.clone();
        mutated.lineage_id[0] ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.seq ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.writer_epoch ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.sender_txg ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.root_phys_blake3[15] ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.root_logical_blake3[7] ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.base = Some(ManifestId::from_bytes({
            let mut b = [0xDD; DIGEST_256_LEN];
            b[31] ^= 1;
            b
        }));
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.index.key = String::from("pack/idx-other");
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.index.len ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.index.blake3_256[0] ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.packs[0].key = String::from("pack/1");
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.packs[0].len ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.packs[0].blake3_256[31] ^= 1;
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.packs.push(sample_obj("pack/extra", 1, 0x99));
        assert_ne!(mutated.manifest_id().unwrap(), id1);

        let mut mutated = base_m.clone();
        mutated.seq = 0;
        mutated.base = None;
        assert_ne!(mutated.manifest_id().unwrap(), id1);
    }

    #[test]
    fn reject_bad_magic_and_version() {
        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[0] = b'X';
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidMagic)
        );

        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::UnsupportedVersion(0))
        );

        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn reject_truncated_at_every_boundary() {
        let full = sample_full_manifest(vec![sample_obj("p0", 12, 0x09)])
            .encode()
            .unwrap();
        for len in 0..full.len() {
            assert_eq!(
                CheckpointManifest::decode(&full[..len]),
                Err(ManifestError::Truncated),
                "full manifest truncated at {len}/{}",
                full.len()
            );
        }

        let inc = sample_incremental_manifest(3, vec![sample_obj("p0", 12, 0x09)])
            .encode()
            .unwrap();
        for len in 0..inc.len() {
            assert_eq!(
                CheckpointManifest::decode(&inc[..len]),
                Err(ManifestError::Truncated),
                "incremental manifest truncated at {len}/{}",
                inc.len()
            );
        }
    }

    #[test]
    fn reject_trailing_bytes() {
        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes.push(0);
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::TrailingBytes)
        );
    }

    #[test]
    fn reject_invalid_base_tag() {
        for tag in [2u8, 255u8] {
            let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
            bytes[84] = tag;
            assert_eq!(
                CheckpointManifest::decode(&bytes),
                Err(ManifestError::InvalidTag(tag))
            );
        }
    }

    #[test]
    fn reject_invalid_utf8_in_keys() {
        let mut bytes = sample_full_manifest(vec![sample_obj("pack", 10, 0x11)])
            .encode()
            .unwrap();
        // index key starts at 85 (base=None tag at 84) + 4 (key_len) = 89
        bytes[89] = 0xFF;
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidUtf8)
        );

        let mut bytes = sample_full_manifest(vec![sample_obj("pack", 10, 0x11)])
            .encode()
            .unwrap();
        let pack_key_offset = bytes.len() - (4 + 8 + DIGEST_256_LEN);
        bytes[pack_key_offset] = 0xFF;
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidUtf8)
        );
    }

    #[test]
    fn reject_invalid_keys() {
        let max_valid = sample_obj(&"a".repeat(MAX_OBJECT_KEY_LEN), 1, 0);
        assert_eq!(max_valid.validate(), Ok(()));
        let m = CheckpointManifest {
            index: max_valid,
            ..sample_full_manifest(Vec::new())
        };
        let encoded = m.encode().expect("encode max key len");
        assert_eq!(CheckpointManifest::decode(&encoded), Ok(m));

        for bad_key in [
            String::new(),
            "a".repeat(MAX_OBJECT_KEY_LEN + 1),
            String::from("bad\0key"),
        ] {
            let bad = ObjectRef {
                key: bad_key,
                len: 1,
                blake3_256: [0; DIGEST_256_LEN],
            };
            assert_eq!(bad.validate(), Err(ManifestError::InvalidKey));

            let m = CheckpointManifest {
                index: bad.clone(),
                ..sample_full_manifest(Vec::new())
            };
            assert_eq!(m.encode(), Err(ManifestError::InvalidKey));

            let m = sample_full_manifest(vec![bad]);
            assert_eq!(m.encode(), Err(ManifestError::InvalidKey));
        }

        // Decode with key_len = 0
        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[85..89].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidKey)
        );

        // Decode with key_len = MAX_OBJECT_KEY_LEN + 1
        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        let too_long = (MAX_OBJECT_KEY_LEN as u32) + 1;
        bytes[85..89].copy_from_slice(&too_long.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidKey)
        );

        // Decode with NUL byte inside valid-UTF-8 key
        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[89] = 0;
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidKey)
        );
    }

    #[test]
    fn reject_seq_base_mismatch() {
        let mut no_base_nonzero_seq = sample_full_manifest(Vec::new());
        no_base_nonzero_seq.seq = 1;
        assert_eq!(no_base_nonzero_seq.encode(), Err(ManifestError::InvalidSeq));

        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        bytes[28..36].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidSeq)
        );

        let mut with_base_zero_seq = sample_incremental_manifest(1, Vec::new());
        with_base_zero_seq.seq = 0;
        assert_eq!(with_base_zero_seq.encode(), Err(ManifestError::InvalidSeq));

        let mut bytes = sample_incremental_manifest(1, Vec::new()).encode().unwrap();
        bytes[28..36].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::InvalidSeq)
        );
    }

    #[test]
    fn reject_too_many_packs() {
        let packs = (0..=MAX_PACKS)
            .map(|_| sample_obj("p", 1, 0))
            .collect::<Vec<_>>();
        let m = sample_full_manifest(packs);
        assert_eq!(m.encode(), Err(ManifestError::TooManyPacks(MAX_PACKS + 1)));

        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        let pack_count_offset = bytes.len() - 4;
        bytes[pack_count_offset..].copy_from_slice(&((MAX_PACKS as u32) + 1).to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::TooManyPacks(MAX_PACKS + 1))
        );

        let mut bytes = sample_full_manifest(Vec::new()).encode().unwrap();
        let pack_count_offset = bytes.len() - 4;
        bytes[pack_count_offset..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            CheckpointManifest::decode(&bytes),
            Err(ManifestError::TooManyPacks(u32::MAX as usize))
        );
    }

    #[test]
    fn manifest_error_display_and_error_trait() {
        fn assert_error<E: core::error::Error>(_: E) {}

        let errs = [
            ManifestError::InvalidMagic,
            ManifestError::UnsupportedVersion(9),
            ManifestError::Truncated,
            ManifestError::TrailingBytes,
            ManifestError::InvalidTag(7),
            ManifestError::InvalidUtf8,
            ManifestError::InvalidKey,
            ManifestError::InvalidSeq,
            ManifestError::TooManyPacks(MAX_PACKS + 1),
            ManifestError::IntegerOverflow,
        ];
        for err in errs {
            assert_error(err);
            let mut s = String::new();
            fmt::write(&mut s, format_args!("{err}")).unwrap();
            assert!(!s.is_empty());
        }
    }
}
