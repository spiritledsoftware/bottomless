# Use a RemoteStore seam backed by Apache OpenDAL for S3 and Google Drive

Remote storage sits behind a small `RemoteStore` seam in `bottomless-core` implemented with Apache OpenDAL (`opendal`), supporting S3-compatible stores (Cloudflare R2, Backblaze B2, AWS S3, MinIO), Google Drive (`gdrive`), local filesystem (`file://`), and in-memory backends in v1. Using `opendal` instead of S3-only `object_store` unlocks consumer high-capacity storage like 20 TB Google One/Ultra Drive alongside S3/R2—made practical by our 16–24 MiB encrypted Packs (avoiding Drive's per-request rate limits) and native HTTP range reads—while keeping per-backend tuning profiles (Pack size, concurrency, retry/backoff, and Lease acquisition) encapsulated at the seam.

> **Superseded in part:** Google Drive now uses the direct API v3 client in `crates/bottomless-core/src/gdrive_direct.rs` with its own persistent `local.db` path/token caches and OAuth2 refresh (`120s` safety margin), and `file://` uses the direct POSIX `pread` backend; OpenDAL `0.60.0` remains for S3-compatible/B2 and in-memory backends plus HTTP transport.

## Considered Options

- **Apache Arrow `object_store` (S3/GCS/Azure/Local only):** Narrower dependency footprint, but lacks Google Drive, OneDrive, Dropbox, SFTP, and WebDAV, forcing either S3-only lock-in or a hand-rolled Google Drive OAuth2/range-GET client.

## Consequences

- Because primary-source verification (`docs/research/0001-storage-and-chunking-apis.md`) confirmed neither OpenDAL `services-gdrive` (`0.59.5`) nor Backblaze B2 S3 supports `If-Match`/`If-None-Match` conditional PUTs, Lease fencing uses a universal immutable epoch-numbered protocol (`meta/leases/<epoch:06>_<holder_id>.json.enc`) with epoch-isolated WAL/snapshot prefixes (`meta/epochs/<epoch:06>_<holder_id>/`) and an optional `if_not_exists` `.claim` fast-fail gate only where supported (R2/AWS S3/MinIO/`file://`).
- `bottomless-core` relies directly on OpenDAL's built-in `GdrivePathIndex` and `GdriveSigner` (120s pre-expiry OAuth2 refresh) rather than duplicating Drive file-ID caching or token refresh.
- Additional OpenDAL backends (SFTP, OneDrive, WebDAV, Dropbox) can be enabled incrementally and tracked as GitHub issues.
