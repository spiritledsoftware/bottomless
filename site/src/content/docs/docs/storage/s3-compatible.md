---
title: S3, R2, B2 & MinIO
description: Configure AWS S3, Cloudflare R2, Backblaze B2, and MinIO as Bottomless storage providers.
---

Any S3-compatible object store works with Bottomless via `s3://` (or `b2://` for Backblaze B2's S3-compatible endpoint).

## Credentials

Bottomless reads credentials from standard AWS environment variables or `~/.aws/credentials` (respecting `AWS_PROFILE` and `AWS_SHARED_CREDENTIALS_FILE`), never saving secrets into `config.toml`:

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
# Optional for temporary credentials:
export AWS_SESSION_TOKEN="..."
```

Non-secret endpoint and region overrides are stored in `config.toml` when passed to `bottomless init` or `bottomless restore`. Precedence order is:

1. `config.toml` (`s3_endpoint` / `s3_region`)
2. URI query parameters (`?endpoint=...&region=...`)
3. Environment variables (`AWS_ENDPOINT_URL`, `AWS_REGION`, `AWS_DEFAULT_REGION`)

---

## Cloudflare R2

Cloudflare R2 offers zero egress fees, making it well suited for active developer **Volumes** with frequent **Hydrate** operations:

```sh
export AWS_ACCESS_KEY_ID="<r2-access-key-id>"
export AWS_SECRET_ACCESS_KEY="<r2-secret-access-key>"

bottomless init \
  --name work \
  --remote s3://my-r2-storage/work \
  --s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --s3-region auto
```

## AWS S3

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."

bottomless init \
  --name work \
  --remote s3://my-s3-storage/work \
  --s3-region us-east-1
```

## Backblaze B2

Use the `b2://` scheme with your B2 S3-compatible region (or explicit `--s3-endpoint`). Bottomless automatically synthesizes `https://s3.<region>.backblazeb2.com` and disables conditional `if_not_exists` PUTs:

```sh
export AWS_ACCESS_KEY_ID="<b2-application-key-id>"
export AWS_SECRET_ACCESS_KEY="<b2-application-key>"

bottomless init \
  --name archive-vol \
  --remote b2://my-b2-storage/work \
  --s3-region us-west-004
```

## MinIO / self-hosted S3

```sh
export AWS_ACCESS_KEY_ID="minioadmin"
export AWS_SECRET_ACCESS_KEY="minioadmin"

bottomless init \
  --name lab \
  --remote s3://bottomless/lab \
  --s3-endpoint http://127.0.0.1:9000 \
  --s3-region us-east-1
```

If an S3-compatible server returns HTTP `501 Not Implemented` on conditional `If-None-Match` headers, Bottomless automatically latches `if_not_exists` off for that session and falls back to the settle-window **Lease** protocol.
