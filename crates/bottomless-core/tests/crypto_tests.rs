use bottomless_core::crypto::{
    CIPHER_SUITE_XCHACHA20_POLY1305, FORMAT_VERSION, MasterKey, VolumeId, VolumeKeys, decrypt_aead,
    encrypt_aead,
};
use bottomless_core::manifest::{LeaseRecord, VolumeManifest, lease_path};
use bottomless_core::vfs::CasePolicy;
use uuid::Uuid;

#[test]
fn master_key_debug_is_redacted_and_random() {
    let k1 = MasterKey::generate();
    let k2 = MasterKey::generate();
    assert_ne!(k1.as_bytes(), k2.as_bytes());
    let dbg = format!("{k1:?}");
    assert!(
        dbg.contains("REDACTED"),
        "Debug output must redact key: {dbg}"
    );
}

#[test]
fn recovery_key_bech32m_round_trip_and_error_detection() {
    let key = MasterKey::generate();
    let encoded = key.to_recovery_key();
    assert!(
        encoded.starts_with("bkey1"),
        "expected bkey1 prefix, got: {encoded}"
    );

    let decoded = MasterKey::from_recovery_key(&encoded).expect("valid recovery key must decode");
    assert_eq!(decoded.as_bytes(), key.as_bytes());

    // Valid uppercase BIP-350 BKEY1... recovery key must also decode
    let upper = encoded.to_ascii_uppercase();
    assert!(upper.starts_with("BKEY1"));
    let decoded_upper =
        MasterKey::from_recovery_key(&upper).expect("uppercase BKEY1... key must decode");
    assert_eq!(decoded_upper.as_bytes(), key.as_bytes());

    // Flip one character in the data/checksum portion -> checksum error
    let mut corrupted = encoded.clone().into_bytes();
    let last_idx = corrupted.len() - 1;
    corrupted[last_idx] = if corrupted[last_idx] == b'q' {
        b'p'
    } else {
        b'q'
    };
    let corrupted_str = String::from_utf8(corrupted).unwrap();
    assert!(
        MasterKey::from_recovery_key(&corrupted_str).is_err(),
        "corrupted recovery key must be rejected"
    );

    // Wrong HRP must be rejected
    let mut payload = Vec::with_capacity(33);
    payload.push(0x01);
    payload.extend_from_slice(key.as_bytes());
    let wrong_hrp =
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("other").unwrap(), &payload).unwrap();
    assert!(MasterKey::from_recovery_key(&wrong_hrp).is_err());

    // Legacy Bech32 (not Bech32m) must be rejected
    let legacy =
        bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("bkey").unwrap(), &payload).unwrap();
    assert!(MasterKey::from_recovery_key(&legacy).is_err());

    // Wrong version byte must be rejected
    let mut bad_ver = payload.clone();
    bad_ver[0] = 0x02;
    let bad_ver_encoded =
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("bkey").unwrap(), &bad_ver).unwrap();
    assert!(MasterKey::from_recovery_key(&bad_ver_encoded).is_err());
}

#[test]
fn blake3_kdf_hierarchy_is_deterministic_and_domain_separated() {
    let master = MasterKey::from_bytes([0x42; 32]);
    let vol1 = VolumeId::from_uuid(Uuid::from_u128(1));
    let vol2 = VolumeId::from_uuid(Uuid::from_u128(2));

    let k1a = VolumeKeys::derive(&master, &vol1);
    let k1b = VolumeKeys::derive(&master, &vol1);
    let k2 = VolumeKeys::derive(&master, &vol2);

    assert_eq!(k1a.volume_root_key(), k1b.volume_root_key());
    assert_eq!(k1a.chunk_id_key(), k1b.chunk_id_key());
    assert_eq!(k1a.pack_enc_key(), k1b.pack_enc_key());
    assert_eq!(k1a.meta_enc_key(), k1b.meta_enc_key());
    assert_eq!(k1a.manifest_mac_key(), k1b.manifest_mac_key());

    // All subkeys within a volume are distinct
    let all = [
        k1a.volume_root_key(),
        k1a.chunk_id_key(),
        k1a.pack_enc_key(),
        k1a.meta_enc_key(),
        k1a.manifest_mac_key(),
    ];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "subkeys {i} and {j} must be distinct");
        }
    }

    // Different volume_id yields distinct keys
    assert_ne!(k1a.volume_root_key(), k2.volume_root_key());
    assert_ne!(k1a.chunk_id_key(), k2.chunk_id_key());
    assert_ne!(k1a.pack_enc_key(), k2.pack_enc_key());
    assert_ne!(k1a.meta_enc_key(), k2.meta_enc_key());
    assert_ne!(k1a.manifest_mac_key(), k2.manifest_mac_key());

    // Keyed chunk IDs differ across volumes for identical plaintext
    assert_ne!(k1a.chunk_id(b"hello"), k2.chunk_id(b"hello"));
    assert_eq!(k1a.chunk_id(b"hello"), k1b.chunk_id(b"hello"));
}

#[test]
fn manifest_key_check_tag_authenticates_canonical_fields() {
    let master = MasterKey::generate();
    let other_master = MasterKey::generate();
    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&master, &volume_id);
    let wrong_keys = VolumeKeys::derive(&other_master, &volume_id);

    let manifest = VolumeManifest::new(
        volume_id,
        CasePolicy::Sensitive,
        1_700_000_000_000_000_000,
        &keys,
    );
    assert_eq!(manifest.format_version, FORMAT_VERSION);
    assert_eq!(manifest.cipher_suite, CIPHER_SUITE_XCHACHA20_POLY1305);
    manifest.verify(&keys).expect("valid manifest must verify");

    // Wrong key fails
    assert!(manifest.verify(&wrong_keys).is_err());

    // Tampered case_policy fails
    let mut tampered_policy = manifest.clone();
    tampered_policy.case_policy = CasePolicy::Insensitive;
    assert!(tampered_policy.verify(&keys).is_err());

    // Tampered format_version fails
    let mut tampered_ver = manifest.clone();
    tampered_ver.format_version = 2;
    assert!(tampered_ver.verify(&keys).is_err());

    // Tampered cipher_suite fails
    let mut tampered_cipher = manifest.clone();
    tampered_cipher.cipher_suite = 99;
    assert!(tampered_cipher.verify(&keys).is_err());

    // Tampered volume_id fails
    let mut tampered_vid = manifest.clone();
    tampered_vid.volume_id = VolumeId::new_v4();
    assert!(tampered_vid.verify(&keys).is_err());

    // Tampered key_check_tag fails
    let mut tampered_tag = manifest.clone();
    tampered_tag.key_check_tag = "00".repeat(32);
    assert!(tampered_tag.verify(&keys).is_err());
}

#[test]
fn aead_and_lease_encryption_bind_aad() {
    let master = MasterKey::generate();
    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&master, &volume_id);

    let ct1 = encrypt_aead(keys.meta_enc_key(), b"aad-1", b"secret payload").unwrap();
    let ct2 = encrypt_aead(keys.meta_enc_key(), b"aad-1", b"secret payload").unwrap();
    // Fresh 192-bit random nonces each call
    assert_ne!(ct1, ct2);
    assert_eq!(
        decrypt_aead(keys.meta_enc_key(), b"aad-1", &ct1).unwrap(),
        b"secret payload"
    );
    assert!(decrypt_aead(keys.meta_enc_key(), b"aad-2", &ct1).is_err());

    let holder_id = Uuid::new_v4();
    let lease = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id,
        acquired_at_ns: 1_700_000_000_000_000_000,
    };
    let (path, encrypted) = lease.encrypt(&keys).unwrap();
    assert_eq!(path, lease_path(1, holder_id));
    assert!(path.starts_with("meta/leases/000001_"));
    assert!(path.ends_with(".json.enc"));

    let decrypted = LeaseRecord::decrypt(&path, &encrypted, &keys).unwrap();
    assert_eq!(decrypted, lease);

    // Wrong AAD path must fail authentication
    let wrong_path = lease_path(2, holder_id);
    assert!(LeaseRecord::decrypt(&wrong_path, &encrypted, &keys).is_err());
}
