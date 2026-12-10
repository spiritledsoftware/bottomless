# Client-side AEAD encryption and keyed BLAKE3 chunk addressing from day one

Every Pack and replicated metadata snapshot is encrypted client-side with an AEAD cipher before leaving the host, and Chunk IDs are derived using a keyed BLAKE3 hash under a Volume-scoped key held behind a cross-platform KeyStore seam. Using keyed hashing instead of plain content digests preserves cross-repo deduplication within a Volume without leaking plaintext chunk hashes to object storage, and building it into the initial wire format avoids a destructive remote migration later.

## Considered Options

- **Plain BLAKE3 + provider SSE-S3 (defer client encryption):** Simpler initial inspection, but leaks content hashes across buckets/providers and forces full Pack rewriting to enable zero-knowledge encryption later.

## Consequences

- Cross-Volume deduplication is intentionally sacrificed in favor of per-Volume hash privacy.
- Key management must support macOS Keychain, Linux Secret Service, Windows Credential Manager, and a headless keyfile/env fallback, plus an exportable recovery key for fresh-host restore.
