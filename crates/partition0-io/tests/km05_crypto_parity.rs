//! Integration tests for `KM05-bare-metal-crypto-parity`.
//!
//! Verifies:
//! - Host `hpke_backend_name()` and `hpke_handle_backend_name()` both report
//!   `"aws-lc-rs"`.
//! - Host `BootIdentity` (`aws-lc-rs` `HpkeRecipientHandle`) and bare-metal
//!   `BlindedHpkeRecipientHandle` constructed from the exact same boot master
//!   seed produce identical public keys and identical `diffie_hellman` /
//!   `diffie_hellman_blinded` outputs on standard curve points, quadratic twist
//!   points, high-bit (`255`) encodings, and non-canonical `u >= p` inputs,
//!   while rejecting all-zero / low-order points and propagating entropy errors
//!   identically.
//! - End-to-end interoperability: host `hpke_seal_base` and `MockKms` HPKE DEK
//!   envelopes unwrap directly through `hpke_open_base_with_blinded_handle`
//!   (exercising `BlindedHpkeRecipientHandle` + `BareCrypto` end-to-end).
//! - `IdentityError::FaultDetected` maps cleanly to `HpkeError::CryptoError`
//!   and `Display` output.

use partition0_io::x25519_blinded::{
    x25519_basepoint_blinded_dual_check, x25519_blinded_dual_check, X25519BlindedError,
    X25519_BASEPOINT, X25519_BLINDING_MASK_LEN,
};
use partition0_io::{
    build_hpke_dek_aad, hpke_backend_name, hpke_handle_backend_name,
    hpke_open_base_with_blinded_handle, hpke_open_base_with_handle, hpke_seal_base,
    AttestationProtocolTag, BlindedHpkeRecipientHandle, BootIdentity, CoordinatorGrantSigner,
    EntropySource, EvidencePolicy, HpkeError, IdentityError, KmsClient, MockKms, TenantDekTable,
    TestEvidenceSigner, TestEvidenceVerifier, DEK_LEN, KMS_HPKE_INFO, LAUNCH_DIGEST_LEN,
    TLS_EXPORTER_LEN, X25519_KEY_LEN,
};

struct SplitMixEntropy(u64);

impl EntropySource for SplitMixEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for byte in dest.iter_mut() {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            *byte = (z & 0xff) as u8;
        }
        Ok(())
    }
}

struct FailingEntropy;

impl EntropySource for FailingEntropy {
    fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), IdentityError> {
        Err(IdentityError::EntropyFailed)
    }
}

struct FixedSeedEntropy([u8; 32]);

impl EntropySource for FixedSeedEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0[i % 32];
        }
        Ok(())
    }
}

#[test]
fn host_hpke_and_handle_backends_are_aws_lc_rs() {
    assert_eq!(hpke_backend_name(), "aws-lc-rs");
    assert_eq!(hpke_handle_backend_name(), "aws-lc-rs");
}

#[test]
fn fault_detected_error_mapping_and_display() {
    assert_eq!(
        HpkeError::from(IdentityError::FaultDetected),
        HpkeError::CryptoError
    );
    assert!(IdentityError::FaultDetected
        .to_string()
        .contains("fault detected"));
    assert!(X25519BlindedError::FaultDetected
        .to_string()
        .contains("fault detected"));
}

#[test]
fn host_and_blinded_handles_match_across_curve_twist_non_canonical_and_errors() {
    let mut rng = SplitMixEntropy(0xCAFE_BABE_0005_2551);
    let fixed_seed = [0x42u8; 32];

    // Construct both host `aws-lc-rs` BootIdentity and bare-metal
    // `BlindedHpkeRecipientHandle` from the exact same boot master seed.
    let p0 = BootIdentity::generate(&mut FixedSeedEntropy(fixed_seed)).unwrap();
    let p0_repeat = BootIdentity::generate(&mut FixedSeedEntropy(fixed_seed)).unwrap();
    let blinded = BlindedHpkeRecipientHandle::from_boot_master_seed(&fixed_seed).unwrap();

    assert_eq!(
        p0.hpke_recipient().public_key(),
        p0_repeat.hpke_recipient().public_key()
    );
    assert_eq!(
        p0.signing_key().public_key(),
        p0_repeat.signing_key().public_key()
    );
    assert_eq!(p0.hpke_recipient().public_key(), blinded.public_key());

    // Debug output redacts both scalar and blinding key.
    let blinded_dbg = format!("{blinded:?}");
    assert!(blinded_dbg.contains("secret: \"[REDACTED]\""));
    assert!(blinded_dbg.contains("blinding_key: \"[REDACTED]\""));

    // All-zero master seed rejected identically.
    assert_eq!(
        BlindedHpkeRecipientHandle::from_boot_master_seed(&[0u8; 32]).unwrap_err(),
        IdentityError::DegenerateKey
    );

    // Known quadratic twist point u = 2, bit-255 set twist point, and non-canonical u = 9 + p.
    let mut twist_u2 = [0u8; X25519_KEY_LEN];
    twist_u2[0] = 2;

    let mut twist_high_bit = twist_u2;
    twist_high_bit[31] |= 0x80;

    let mut non_canon_base = [0xffu8; X25519_KEY_LEN];
    non_canon_base[0] = 0xf6; // p + 9 = (2^255 - 19) + 9
    non_canon_base[31] = 0x7f;

    let mask_a = [0x13u8; X25519_BLINDING_MASK_LEN];
    let mask_b = [0x37u8; X25519_BLINDING_MASK_LEN];

    for peer_u in [X25519_BASEPOINT, twist_u2, twist_high_bit, non_canon_base] {
        let host_dh = p0.hpke_recipient().diffie_hellman(&peer_u).unwrap();
        let host_dh_blinded = p0
            .hpke_recipient()
            .diffie_hellman_blinded(&peer_u, &mut rng)
            .unwrap();
        let bare_dh = blinded.diffie_hellman(&peer_u).unwrap();
        let bare_dh_blinded = blinded.diffie_hellman_blinded(&peer_u, &mut rng).unwrap();

        assert_eq!(host_dh.as_bytes(), host_dh_blinded.as_bytes());
        assert_eq!(host_dh.as_bytes(), bare_dh.as_bytes());
        assert_eq!(host_dh.as_bytes(), bare_dh_blinded.as_bytes());
    }

    // Random ephemeral scalar produces identical shared secret across sender, host handle, and blinded handle.
    let mut eph_sk = [0u8; X25519_KEY_LEN];
    rng.fill_bytes(&mut eph_sk).unwrap();
    let eph_pk = x25519_basepoint_blinded_dual_check(&eph_sk, &mask_a, &mask_b).unwrap();
    let sender_ss =
        x25519_blinded_dual_check(&eph_sk, p0.hpke_recipient().public_key(), &mask_a, &mask_b)
            .unwrap();
    let host_recv_ss = p0.hpke_recipient().diffie_hellman(&eph_pk).unwrap();
    let bare_recv_ss = blinded.diffie_hellman(&eph_pk).unwrap();
    assert_eq!(sender_ss.as_slice(), host_recv_ss.as_bytes());
    assert_eq!(sender_ss.as_slice(), bare_recv_ss.as_bytes());

    // Low-order / all-zero points and failing entropy rejected identically by both handles.
    let order8: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for low_order in [[0u8; 32], order8] {
        assert_eq!(
            p0.hpke_recipient().diffie_hellman(&low_order).unwrap_err(),
            IdentityError::DegenerateKey
        );
        assert_eq!(
            blinded.diffie_hellman(&low_order).unwrap_err(),
            IdentityError::DegenerateKey
        );
    }
    assert_eq!(
        p0.hpke_recipient()
            .diffie_hellman_blinded(&eph_pk, &mut FailingEntropy)
            .unwrap_err(),
        IdentityError::EntropyFailed
    );
    assert_eq!(
        blinded
            .diffie_hellman_blinded(&eph_pk, &mut FailingEntropy)
            .unwrap_err(),
        IdentityError::EntropyFailed
    );
}

#[test]
fn hpke_seal_open_and_kms_release_interop_with_blinded_handle() {
    let mut rng = SplitMixEntropy(0x0005_9180_D3EA_F00D);
    let mut master_seed = [0u8; 32];
    rng.fill_bytes(&mut master_seed).unwrap();

    let p0 = BootIdentity::generate(&mut FixedSeedEntropy(master_seed)).unwrap();
    let blinded = BlindedHpkeRecipientHandle::from_boot_master_seed(&master_seed).unwrap();
    assert_eq!(p0.hpke_recipient().public_key(), blinded.public_key());

    let info = b"skyuos/km05-parity/v1";
    let aad = b"tenant-km05|dek-v1";
    let dek = [0x7Eu8; DEK_LEN];

    // Host `aws-lc-rs` seal -> host handle open AND bare-metal blinded handle open.
    let sealed =
        hpke_seal_base(&mut rng, p0.hpke_recipient().public_key(), info, aad, &dek).unwrap();
    let opened_host = hpke_open_base_with_handle(
        p0.hpke_recipient(),
        &sealed.enc,
        info,
        aad,
        &sealed.ciphertext,
    )
    .unwrap();
    let opened_blinded =
        hpke_open_base_with_blinded_handle(&blinded, &sealed.enc, info, aad, &sealed.ciphertext)
            .unwrap();
    assert_eq!(opened_host.as_slice(), &dek);
    assert_eq!(opened_blinded.as_slice(), &dek);

    // Full MockKms + KmsClient HPKE DEK release unwrapped on BOTH host and blinded handle.
    let launch_digest = [0xABu8; LAUNCH_DIGEST_LEN];
    let min_tcb = 1;
    let evidence_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
    let verifier = TestEvidenceVerifier::new(
        *evidence_signer.public_key(),
        EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: launch_digest,
            min_tcb_version: min_tcb,
        },
    )
    .unwrap();
    let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
    let mut kms = MockKms::new(verifier, *grant_signer.public_key()).unwrap();
    kms.seed_dek("tenant-km05", "dek-km05-v1", dek).unwrap();

    let now_ns = 1_000_000u64;
    let server_exporter = [0x5Au8; TLS_EXPORTER_LEN];
    let issued = kms.issue_nonce(&mut rng, now_ns, 60_000).unwrap();
    let client = KmsClient::new(&p0);
    let mut session = client.start_session(issued.nonce, server_exporter);
    let rd = session.report_data().unwrap();
    let evidence = evidence_signer
        .sign_evidence(
            AttestationProtocolTag::P0KmsV1,
            launch_digest,
            min_tcb,
            false,
            false,
            rd,
        )
        .unwrap();
    let tenants = vec!["tenant-km05".to_string()];
    let grant = grant_signer
        .sign_grant(
            [0x11u8; 16],
            tenants.clone(),
            vec!["agent-km05".to_string()],
            *p0.hpke_recipient().public_key(),
            *p0.signing_key().public_key(),
            now_ns,
            now_ns + 60_000,
        )
        .unwrap();
    let req = session
        .build_release_request(evidence, tenants, Some(grant))
        .unwrap();
    let envelopes = kms
        .release_deks_hpke(&req, &server_exporter, now_ns, &mut rng)
        .unwrap();
    assert_eq!(envelopes.len(), 1);

    // Unwrap the KMS-sealed HPKE envelope directly via the bare-metal blinded handle + BareCrypto.
    let env = &envelopes[0];
    let env_aad = build_hpke_dek_aad(&env.tenant_id, &env.key_id);
    let blinded_dek = hpke_open_base_with_blinded_handle(
        &blinded,
        &env.enc,
        KMS_HPKE_INFO,
        &env_aad,
        &env.ciphertext,
    )
    .unwrap();
    assert_eq!(blinded_dek.as_slice(), &dek);

    let mut table = TenantDekTable::new();
    let count = session.unwrap_into_table(&envelopes, &mut table).unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        table.get_tenant_dek("tenant-km05").unwrap().as_bytes(),
        &dek
    );
}
