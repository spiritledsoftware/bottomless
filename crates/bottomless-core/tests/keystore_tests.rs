use bottomless_core::crypto::{MasterKey, VolumeId};
use bottomless_core::keystore::{KeyStore, KeyfileKeyStore};
use tempfile::tempdir;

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
fn keyfile_keystore_kek_cache_fresh_salts_rotation_tampering_and_eviction() {
    let dir = tempdir().unwrap();
    let keyfile_path = dir.path().join("volume.key.json");
    let secrets_path = dir.path().join("volume.key.json.secrets");
    let vid = VolumeId::new_v4();
    let passphrase = "correct horse battery staple";

    let reader = KeyfileKeyStore::new(keyfile_path.clone(), passphrase);
    let writer = KeyfileKeyStore::new(keyfile_path.clone(), passphrase);

    // 1. Fresh salt_hex + ciphertext_hex on every store_master_key and store_secret overwrite,
    //    with warm-cache round-trips.
    let key1 = MasterKey::generate();
    reader.store_master_key(&vid, &key1).unwrap();
    let kf1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keyfile_path).unwrap()).unwrap();
    assert_eq!(
        reader.load_master_key(&vid).unwrap().as_bytes(),
        key1.as_bytes()
    );

    let key2 = MasterKey::generate();
    reader.store_master_key(&vid, &key2).unwrap();
    let kf2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keyfile_path).unwrap()).unwrap();
    assert_ne!(
        kf1["salt_hex"], kf2["salt_hex"],
        "every store_master_key write must generate a fresh random salt"
    );
    assert_ne!(kf1["ciphertext_hex"], kf2["ciphertext_hex"]);
    assert_eq!(
        reader.load_master_key(&vid).unwrap().as_bytes(),
        key2.as_bytes()
    );

    reader.store_secret("gdrive", "token-1").unwrap();
    let sec1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&secrets_path).unwrap()).unwrap();
    assert_eq!(reader.load_secret("gdrive").unwrap(), "token-1");

    reader.store_secret("gdrive", "token-2").unwrap();
    let sec2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&secrets_path).unwrap()).unwrap();
    assert_ne!(
        sec1["salt_hex"], sec2["salt_hex"],
        "every store_secret write must generate a fresh random salt"
    );
    assert_ne!(sec1["ciphertext_hex"], sec2["ciphertext_hex"]);
    assert_eq!(reader.load_secret("gdrive").unwrap(), "token-2");

    // 2. Out-of-band rotation by a second KeyfileKeyStore writer on the same path must be
    //    observed accurately by the already-warm reader.
    let rotated_key = MasterKey::generate();
    writer.store_master_key(&vid, &rotated_key).unwrap();
    writer.store_secret("gdrive", "token-rotated").unwrap();
    assert_eq!(
        reader.load_master_key(&vid).unwrap().as_bytes(),
        rotated_key.as_bytes()
    );
    assert_eq!(reader.load_secret("gdrive").unwrap(), "token-rotated");

    // 3. Post-warm tampering with KDF params or salt_hex on disk must fail AEAD auth.
    let good_keyfile_bytes = std::fs::read(&keyfile_path).unwrap();

    let mut tampered_kdf: serde_json::Value = serde_json::from_slice(&good_keyfile_bytes).unwrap();
    tampered_kdf["kdf"]["t_cost"] = serde_json::json!(1);
    std::fs::write(
        &keyfile_path,
        serde_json::to_vec_pretty(&tampered_kdf).unwrap(),
    )
    .unwrap();
    assert!(
        reader.load_master_key(&vid).is_err(),
        "post-warm KDF parameter tampering must fail AEAD authentication"
    );

    let mut tampered_salt: serde_json::Value = serde_json::from_slice(&good_keyfile_bytes).unwrap();
    tampered_salt["salt_hex"] = serde_json::json!("00".repeat(16));
    std::fs::write(
        &keyfile_path,
        serde_json::to_vec_pretty(&tampered_salt).unwrap(),
    )
    .unwrap();
    assert!(
        reader.load_master_key(&vid).is_err(),
        "post-warm salt tampering must fail AEAD authentication"
    );

    std::fs::write(&keyfile_path, &good_keyfile_bytes).unwrap();
    assert_eq!(
        reader.load_master_key(&vid).unwrap().as_bytes(),
        rotated_key.as_bytes()
    );

    // 4. > 8 rotations across keyfile and `.secrets` continue to round-trip cleanly
    //    (exercising bounded KEK cache eviction).
    let mut prev_kf_salt = String::new();
    let mut prev_sec_salt = String::new();
    for i in 0..10 {
        let k = MasterKey::generate();
        reader.store_master_key(&vid, &k).unwrap();
        let kf: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&keyfile_path).unwrap()).unwrap();
        let kf_salt = kf["salt_hex"].as_str().unwrap().to_owned();
        assert_ne!(kf_salt, prev_kf_salt);
        prev_kf_salt = kf_salt;

        let secret = format!("rotated-secret-{i}");
        reader.store_secret("gdrive", &secret).unwrap();
        let sec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&secrets_path).unwrap()).unwrap();
        let sec_salt = sec["salt_hex"].as_str().unwrap().to_owned();
        assert_ne!(sec_salt, prev_sec_salt);
        prev_sec_salt = sec_salt;

        assert_eq!(
            reader.load_master_key(&vid).unwrap().as_bytes(),
            k.as_bytes()
        );
        assert_eq!(reader.load_secret("gdrive").unwrap(), secret);
    }
}
