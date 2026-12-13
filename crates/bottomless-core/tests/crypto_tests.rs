use bottomless_core::crypto::{
    CIPHER_SUITE_XCHACHA20_POLY1305, FORMAT_VERSION, MasterKey, VolumeId, VolumeKeys, decrypt_aead,
    encrypt_aead,
};
use bottomless_core::manifest::{LeaseRecord, VolumeManifest, lease_path};
use bottomless_core::vfs::CasePolicy;
use uuid::Uuid;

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
