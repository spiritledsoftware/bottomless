---
title: Design & ADRs
description: Workspace crate architecture, system design document, Architecture Decision Records, and primary-source OS research.
---

Bottomless is structured around four explicit seams (`Vfs`, `RemoteStore`, `KeyStore`, `Clock`) across four workspace crates:

- **`crates/bottomless-core`**: Volume lifecycle, split SQLite metadata (`meta.db` + `local.db`), 64-shard hot cache, cryptography & `.bpack` codec, FastCDC chunking & coalescing Packer, **Local Cache** & dual-guard LRU eviction, `singleflight` **Hydrate**, WAL/snapshot replication & `restore`, 6-step **Pack** GC, and `verify`.
- **`crates/bottomless-fuse`**: In-house zero-external-FUSE-dependency mount adapter (Linux FUSE3 `/dev/fuse` + `fusermount3`/direct `mount(2)` and macOS macFUSE `5.5+` FSKit via `MFMount.framework`; ADR-0012) mapping onto `bottomless-core`'s `Vfs` seam.
- **`crates/bottomless-fskit-ffi`** & **`macos/`**: C99 FFI bridge and native Swift macOS 27.0+ FSKit V3 `.appex` (`BottomlessFS.appex`) with `FSVolumeDataCacheHandler` `WriteBack` caching.
- **`crates/bottomless-cli`**: The `bottomless` CLI binary, detached `--daemon` runner, `launchd`/`systemd --user` service template generator, `doctor`, and Unix stream socket IPC client.

## Primary architecture documents in the repository

- **System design**: [`docs/DESIGN.md`](https://github.com/spiritledsoftware/bottomless/blob/main/docs/DESIGN.md)
- **Canonical glossary**: [`GLOSSARY.md`](https://github.com/spiritledsoftware/bottomless/blob/main/GLOSSARY.md)

## Architecture Decision Records (`docs/adr/`)

- **ADR-0001**: [Single-host local-first fencing Lease](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0001-single-host-local-first-fencing-lease.md)
- **ADR-0002**: [Day-one client-side AEAD and keyed BLAKE3](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0002-day-one-client-side-aead-and-keyed-blake3.md)
- **ADR-0004**: [SQLite WAL metadata with in-memory hot cache](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0004-sqlite-wal-metadata-with-memory-cache.md)
- **ADR-0005**: [Hybrid Inline Payload, FastCDC, and Pack storage](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0005-hybrid-inline-fastcdc-pack-storage.md)
- **ADR-0006**: [Case-sensitive UTF-8 default Volume policy](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0006-case-sensitive-utf8-default-volume-policy.md)
- **ADR-0007**: [Offline-first Lease and local durable fsync](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0007-offline-first-lease-and-local-durable-fsync.md)
- **ADR-0008**: [Content-addressed Local Cache and unprivileged FUSE caching](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0008-content-addressed-local-cache-and-unprivileged-fuse-caching.md)
- **ADR-0009**: [OpenDAL RemoteStore for S3 and Google Drive](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0009-opendal-remote-store-s3-and-gdrive.md)
- **ADR-0010**: [Native macOS FSKit V3 `.appex` adapter](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0010-native-macos-fskit-appex-adapter.md)
- **ADR-0011**: [macOS FSKit sandbox, KeyStore, and IPC](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0011-macos-fskit-sandbox-keystore-and-ipc.md)
- **ADR-0012**: [In-house Linux FUSE3 and macOS MFMount adapter](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0012-in-house-fuse3-and-mfmount-adapter.md)
- **ADR-0013**: [Post-quantum TLS hardening and aws-lc-rs pinning](https://github.com/spiritledsoftware/bottomless/blob/main/docs/adr/0013-post-quantum-tls-hardening-and-aws-lc-rs-pinning.md)

## Primary-source research (`docs/research/`)

- [`0001-storage-and-chunking-apis.md`](https://github.com/spiritledsoftware/bottomless/blob/main/docs/research/0001-storage-and-chunking-apis.md)
- [`0002-fuse-passthrough-and-macfuse5.md`](https://github.com/spiritledsoftware/bottomless/blob/main/docs/research/0002-fuse-passthrough-and-macfuse5.md)
- [`0003-macos-fskit-and-fileprovider-appex.md`](https://github.com/spiritledsoftware/bottomless/blob/main/docs/research/0003-macos-fskit-and-fileprovider-appex.md)
- [`0004-in-house-fuse3-and-mfmount-abi.md`](https://github.com/spiritledsoftware/bottomless/blob/main/docs/research/0004-in-house-fuse3-and-mfmount-abi.md)
