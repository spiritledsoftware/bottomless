---
title: Google Drive
description: Authenticate Google Drive via OAuth2 PKCE and mount an encrypted Volume using the direct Drive v3 client.
---

Bottomless ships a direct Google Drive v3 client (`gdrive://`) with persistent file-ID caching, 1-RTT multipart uploads (`<= 5 MiB`), 2-RTT single-PUT resumable uploads (`> 5 MiB`), and a two-lane AIMD rate limiter (`40 req/s` ceiling, halving immediately on HTTP `429` or `rateLimitExceeded` while letting foreground **Hydrate** and `verify_lease()` calls preempt background **Pack** uploads).

## 1. Create a Google OAuth2 Desktop client

Because Bottomless uses the least-privilege `https://www.googleapis.com/auth/drive.file` scope (accessing only objects created by your OAuth client, never your other Google Drive files):

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API**.
3. Under **Google Auth Platform → Clients**, create an OAuth client ID of type **Desktop app**.
4. Copy the **Client ID** and **Client Secret**.

:::caution[`drive.file` client ID affinity]
Under Google's `drive.file` scope, files created by one OAuth `client_id` are only visible to that **same** `client_id`. Keep the OAuth `client_id` and `client_secret` alongside your `bkey1...` recovery key so future `bottomless restore` runs on new machines can see your encrypted objects.
:::

## 2. Authenticate with PKCE (`bottomless auth gdrive`)

```sh
bottomless auth gdrive \
  --client-id "<your-client-id>.apps.googleusercontent.com" \
  --client-secret "<your-client-secret>" \
  --volume personal
```

You can also pass `BOTTOMLESS_GDRIVE_CLIENT_ID` and `BOTTOMLESS_GDRIVE_CLIENT_SECRET` via environment variables, or add `--no-browser` on headless machines to print the authorization URL manually.

Credentials (including the OAuth refresh token) are saved strictly inside your configured `KeyStore` (OS keychain by default, or `--key-store keyfile`). They are never written to `config.toml`.

## 3. Initialize and mount the Volume

```sh
bottomless init \
  --name personal \
  --remote gdrive://bottomless-personal \
  --gdrive-account personal

mkdir -p ~/personal
bottomless mount personal ~/personal --daemon
```

## Refresh token expiry & testing-mode apps

If your Google Cloud OAuth consent screen is left in **Testing** mode, Google expires refresh tokens after 7 days. If `bottomless` reports an `invalid_grant` error, re-run `bottomless auth gdrive --volume personal` (or publish your personal OAuth app / configure Workspace internal access in Google Cloud Console).
