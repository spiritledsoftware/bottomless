---
title: Storage Providers
description: Compare S3-compatible object stores, Backblaze B2, Google Drive, and local file:// targets in Bottomless.
---

Bottomless talks to remote storage through a single `RemoteStore` seam, using tuned transport profiles per provider so small-object API limits and egress patterns stay optimal automatically.

## Provider comparison

| Provider | URI Scheme | Pack Target | Max Concurrent Hydrates / Uploads | Conditional `if_not_exists` | Best for |
| --- | --- | --- | --- | --- | --- |
| **AWS S3 / Cloudflare R2 / MinIO** | `s3://name/prefix` | `16 MiB` | `16` / `4` | Enabled (auto-latches off on HTTP `501`) | Best all-around throughput, low latency, zero-egress on R2 |
| **Backblaze B2** | `b2://name/prefix` | `16 MiB` | `16` / `4` | Disabled (uses `2s` settle-window Lease) | Cost-effective bulk cold storage |
| **Google Drive** | `gdrive://folder-name` | `24 MiB` | `4` / `2` | Disabled (uses `2s` settle-window Lease) | Personal or Workspace Google storage via OAuth2 PKCE |
| **Local / NAS** | `file:///abs/path` | `8 MiB` | `32` / `8` | Atomic local rename | Local testing, external disks, NAS mounts, CI |

## Common traits across all providers

- **Zero plaintext remotely**: every provider stores the exact same encrypted `meta/` and `packs/` layout.
- **Tuned HTTP/2 transport**: S3/B2 requests run over an HTTP/2 `reqwest` (`rustls`) pool (`4 MiB` stream / `32 MiB` connection windows, `tcp_nodelay`).
- **Two-lane priority AIMD limiter**: foreground **Hydrate** and `verify_lease()` calls always preempt background **Pack** and `.bwal` uploads, with adaptive rate limiting on HTTP `429` or Drive `rateLimitExceeded`.
- **Zero credentials in `config.toml`**: S3/B2 keys come from environment variables or `~/.aws/credentials`, and Google Drive OAuth tokens live exclusively in your `KeyStore`.
