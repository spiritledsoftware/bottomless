use bottomless_core::crypto::{MasterKey, VolumeId};
use bottomless_core::keystore::{EnvKeyStore, InMemoryKeyStore, KeyStore, KeyfileKeyStore};
use tempfile::tempdir;

#[test]
fn in_memory_keystore_round_trip() {
    let store = InMemoryKeyStore::new();
    let vid = VolumeId::new_v4();
    let key = MasterKey::generate();

    assert!(store.load_master_key(&vid).is_err());
    store.store_master_key(&vid, &key).unwrap();
    let loaded = store.load_master_key(&vid).unwrap();
    assert_eq!(loaded.as_bytes(), key.as_bytes());

    store.delete_master_key(&vid).unwrap();
    assert!(store.load_master_key(&vid).is_err());
}

#[test]
fn keyfile_keystore_argon2id_round_trip_and_permissions() {
    let dir = tempdir().unwrap();
    let keyfile_path = dir.path().join("volume.key.json");
    let vid = VolumeId::new_v4();
    let other_vid = VolumeId::new_v4();
    let key = MasterKey::generate();

    let store = KeyfileKeyStore::new(keyfile_path.clone(), "correct horse battery staple");
    store.store_master_key(&vid, &key).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&keyfile_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "keyfile must have 0600 permissions");
    }

    // Raw file must not contain plaintext recovery key or raw hex
    let raw_contents = std::fs::read_to_string(&keyfile_path).unwrap();
    assert!(!raw_contents.contains(&key.to_recovery_key()));
    assert!(!raw_contents.contains(&hex::encode(key.as_bytes())));

    // Valid passphrase + volume_id succeeds
    let loaded = store.load_master_key(&vid).unwrap();
    assert_eq!(loaded.as_bytes(), key.as_bytes());

    // Wrong passphrase fails
    let wrong_pw = KeyfileKeyStore::new(keyfile_path.clone(), "wrong passphrase");
    assert!(wrong_pw.load_master_key(&vid).is_err());

    // Wrong volume_id (AAD mismatch) fails
    assert!(store.load_master_key(&other_vid).is_err());

    // Tampering with KDF metadata in JSON fails AEAD verification
    let mut parsed: serde_json::Value = serde_json::from_str(&raw_contents).unwrap();
    parsed["kdf"]["t_cost"] = serde_json::json!(1);
    let tampered_path = dir.path().join("tampered.key.json");
    std::fs::write(&tampered_path, serde_json::to_vec_pretty(&parsed).unwrap()).unwrap();
    let tampered_store = KeyfileKeyStore::new(tampered_path, "correct horse battery staple");
    assert!(
        tampered_store.load_master_key(&vid).is_err(),
        "tampering with keyfile KDF params must fail AEAD authentication"
    );

    // Delete removes keyfile
    store.delete_master_key(&vid).unwrap();
    assert!(!keyfile_path.exists());
}

#[test]
fn env_keystore_loads_recovery_key_and_rejects_invalid() {
    let vid = VolumeId::new_v4();
    let key = MasterKey::generate();
    let recovery = key.to_recovery_key();

    let store = EnvKeyStore::from_value(Some(recovery));
    let loaded = store.load_master_key(&vid).unwrap();
    assert_eq!(loaded.as_bytes(), key.as_bytes());

    let missing = EnvKeyStore::from_value(None);
    assert!(missing.load_master_key(&vid).is_err());

    let invalid = EnvKeyStore::from_value(Some("not-a-valid-key".to_string()));
    assert!(invalid.load_master_key(&vid).is_err());
}
