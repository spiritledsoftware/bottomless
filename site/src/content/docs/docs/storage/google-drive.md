---
title: Google Drive
description: Authenticate Google Drive via OAuth2 PKCE and mount an encrypted Volume using the direct Drive v3 client.
---

Bottomless ships a direct Google Drive v3 client (`gdrive://`) with persistent file-ID caching, 1-RTT multipart uploads (`<= 5 MiB`), 2-RTT single-PUT resumable uploads (`> 5 MiB`), and a two-lane AIMD quota-unit rate limiter (`4,800` units/s ceiling, `3,200`-unit burst, `+4%/s` recovery, halving on HTTP `429`/`403` rate-limit reasons or `backendError`, while letting foreground **Hydrate** and `verify_lease()` calls preempt background **Pack** uploads).

## 1. Authenticate with PKCE (`bottomless auth gdrive`)

Official Bottomless release and Homebrew binaries embed Bottomless's verified Google Drive Desktop OAuth2 client (`https://www.googleapis.com/auth/drive.file` scope), so you can authenticate directly without creating a Google Cloud project:

```sh
bottomless auth gdrive --volume personal
```

Or run `bottomless setup` (or `bottomless init --remote gdrive://bottomless-personal`) interactively to launch OAuth inline automatically.

On headless or SSH sessions, pass `--no-browser` to print the authorization URL, complete consent on another device, and paste the redirected `http://127.0.0.1:<port>/callback?...` URL (or query string) directly into stdin.

Credentials (including the OAuth refresh token) are saved strictly inside your configured `KeyStore` (OS keychain by default, or `--key-store keyfile`). They are never written to `config.toml`. See the [Bottomless Privacy Policy](/privacy/) for details on `drive.file` scope and local-only token storage.

## 2. Optional: Bring-your-own (BYO) Google Cloud OAuth2 client

Self-hosted users and source builds (`cargo install`) must supply their own Google Cloud Desktop OAuth2 credentials (the built-in client is compiled only into official release binaries):

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API**.
3. Under **Google Auth Platform → Clients**, create an OAuth client ID of type **Desktop app** (with scope `https://www.googleapis.com/auth/drive.file`).
4. Pass both `--client-id` and `--client-secret` (or set `BOTTOMLESS_GDRIVE_CLIENT_ID` and `BOTTOMLESS_GDRIVE_CLIENT_SECRET`):

```sh
bottomless auth gdrive \
  --client-id "<your-client-id>.apps.googleusercontent.com" \
  --client-secret "<your-client-secret>" \
  --volume personal
```

:::caution[`drive.file` client ID affinity]
Under Google's `drive.file` scope, files created by one OAuth `client_id` are only visible to that **same** `client_id`.

- If you use Bottomless's official built-in OAuth client, re-running `bottomless auth gdrive --volume <name>` on a new machine uses the same built-in `client_id` before `bottomless restore`.
- If you use a BYO `--client-id` / `--client-secret`, save them alongside your `bkey1...` recovery key and run `bottomless auth gdrive --volume <name> --client-id ... --client-secret ...` on the new machine before `bottomless restore` so the stored credentials use the same `client_id`.
:::

## 3. Initialize and mount the Volume

```sh
bottomless init \
  --name personal \
  --remote gdrive://bottomless-personal \
  --gdrive-account personal

bottomless mount personal ~/personal --daemon
# Or install auto-mount at login:
bottomless service install personal ~/personal
```

## Refresh token expiry & BYO Testing-mode apps

If you use a BYO Google Cloud OAuth app whose consent screen is left in **Testing** mode, Google expires refresh tokens after 7 days. If `bottomless` reports an `invalid_grant` error, re-run `bottomless auth gdrive --volume personal` and publish your OAuth consent screen to **Production** (or configure Workspace internal access) in Google Cloud Console.
