# Hybrid Inline Payload, FastCDC Chunks, and 8-16 MB immutable Packs

Files up to 4 KB are stored as Inline Payloads directly in SQLite metadata; larger files are split with FastCDC content-defined chunking (128 KB–2 MB bounds, ~512 KB target) and batched into immutable 8–16 MB compressed, encrypted Packs before upload to object storage. This optimizes for developer trees (thousands of tiny git/config/source files plus medium-to-large build outputs and datasets) while cutting S3 PUT volume by orders of magnitude and deduplicating across shifted edits.

> **Addendum:** Pack targets are backend-profile-dependent: `8 MiB` for `file://`/`memory://`, `16 MiB` for S3-compatible/B2, and `24 MiB` for Google Drive (see `docs/DESIGN.md` §7 and ADR-0009).

## Considered Options

- **Fixed-size Chunks (256 KB–1 MB):** Simpler offset math and better suited for random mid-file overwrites in VM/Docker disk images, but weaker cross-version deduplication on shifted binaries, tarballs, and git packfiles. Live VM/Docker disk image support is deferred to a tracked issue.
- **Whole-file Chunks:** Minimal chunk metadata, but poor deduplication whenever large files are modified.

## Consequences

- Tiny files (`≤ 4 KB`) require zero Chunk or Pack I/O and remain readable offline alongside metadata.
- Deleting or overwriting files leaves dead bytes inside immutable Packs until reclaimed by background Pack GC/compaction.
