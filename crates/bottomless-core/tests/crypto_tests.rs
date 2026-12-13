use bottomless_core::crypto::{
    CIPHER_SUITE_XCHACHA20_POLY1305, FORMAT_VERSION, MasterKey, VolumeId, VolumeKeys,
};
use bottomless_core::manifest::VolumeManifest;
use bottomless_core::vfs::CasePolicy;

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
