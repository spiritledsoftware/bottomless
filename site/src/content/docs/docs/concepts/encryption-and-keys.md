---
title: Encryption & Keys
description: Client-side XChaCha20-Poly1305 encryption, BLAKE3 key hierarchy, Bech32m recovery keys, and KeyStore backends.
---

Bottomless encrypts all file bytes, directory trees, filenames, xattrs, and SQLite metadata client-side before any byte leaves your workstation.

## Cryptographic primitives

- **AEAD cipher**: `XChaCha20-Poly1305` (`cipher_suite = 1`) with fresh 192-bit CSPRNG nonces per **Chunk** record, **Pack** footer, `.bwal` batch, and 1 MiB `.bsnap` frame. Upload retries reuse the exact immutable encrypted buffer so retries never diverge or reuse nonces across different plaintexts.
- **Key derivation & content addressing**: BLAKE3 KDF derives domain-separated subkeys from your 32-byte `master_key` and immutable `volume_id`:
  - `volume_root_key`
  - `chunk_id_key` (`ChunkId = keyed_blake3(chunk_id_key, plaintext)` — prevents cross-Volume confirmation attacks)
  - `pack_enc_key` (encrypts `.bpack` **Chunks** and footers)
  - `meta_enc_key` (encrypts `.bwal`, `.bsnap`, `.manifest.json.enc`, and `Lease` records)
  - `manifest_mac_key` (authenticates `meta/volume.json` via `key_check_tag` over canonical `(volume_id, format_version, cipher_suite, case_policy)`)

## Contextual AAD bindings

Every encrypted record binds its structural context into Additional Authenticated Data (AAD):

- **`.bpack` Chunk record (71 B AAD)**: magic, `pack_id`, `chunk_id`, `pack_offset`, `raw_len`, and `compression`. On **Hydrate**, Bottomless verifies the Poly1305 tag, enforces `raw_len <= 2 MiB` before decompression, and checks `keyed_blake3 == chunk_id`.
- **`.bpack` Footer (42 B AAD)**: magic, `pack_id`, `footer_offset`, `footer_enc_len`, and `chunk_count`.
- **`.bwal` & `.bsnap` frames (66 B AAD)**: magic, `volume_id`, `epoch`, `holder_id`, `snap_gen`, `bwal_seq`, `frame_idx`, and `is_eof` (preventing truncation or cross-epoch splicing).
- **`Lease` records**: AAD binds the full remote object path.

## Recovery key format (`bkey1...`)

At `bottomless init`, your 32-byte master key is encoded as a checksummed Bech32m string with human-readable prefix `bkey`:

```text
bkey1...
```

Keep this recovery key in a password manager or offline secret vault. It is required when running `bottomless restore` on a new workstation.

## `KeyStore` backends

`config.toml` never stores keys, passphrases, or OAuth tokens. Select a `KeyStore` backend at `init` or `restore` with `--key-store`:

| Backend | Flag | How it works |
| --- | --- | --- |
| **OS Keychain** (default) | `--key-store keychain` | macOS Keychain (`apple-native-keyring-store`) or Linux Secret Service (`zbus-secret-service-keyring-store`, pure Rust via `zbus`/`secret-service` with zero `libdbus-1-dev` dependency). |
| **Encrypted Keyfile** | `--key-store keyfile --keyfile <path>` | Headless-friendly `0600` JSON file encrypted with Argon2id (`m=64 MiB, t=3, p=4`) + `XChaCha20-Poly1305`. Passphrase is read from `BOTTOMLESS_KEYFILE_PASSPHRASE` (or `--passphrase-env`). |
| **Environment Variable** | `--key-store env` | Reads the `bkey1...` recovery key directly from `BOTTOMLESS_RECOVERY_KEY` (useful for CI and ephemeral headless runs). |
