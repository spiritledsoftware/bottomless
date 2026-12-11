---
title: Installation
description: Install bottomless on macOS and Linux via install.sh, Homebrew, or Cargo, and configure FUSE prerequisites.
---

## Install with your coding agent

Paste this prompt into Claude Code, Codex, or any coding agent:

```text
Follow the instructions at https://bottomless.spiritledsoftware.com/install-bottomless/SKILL.md to install and set up bottomless.
```

Your agent installs `bottomless`, checks FUSE prerequisites with `bottomless doctor`, guides you through selecting a storage provider and storing your `bkey1...` recovery key safely, verifies a live mount, and optionally configures `launchd` or `systemd --user`.

---

## Install the CLI manually

### Shell installer (macOS & Linux)

Downloads the release tarball for your OS and architecture, verifies its SHA-256 checksum, and installs atomically into `~/.local/bin/bottomless`:

```sh
curl -fsSL https://bottomless.spiritledsoftware.com/install.sh | bash
```

Optional environment variables:

- `BOTTOMLESS_VERSION`: pin a specific tag (for example `v0.1.0`; default `latest`).
- `BOTTOMLESS_PREFIX`: install prefix (default `~/.local`; binary goes to `$BOTTOMLESS_PREFIX/bin/bottomless`).

### Homebrew (macOS & Linux)

```sh
brew install spiritledsoftware/tap/bottomless
```

### Build from source

Requires Rust (edition 2024):

```sh
cargo install --git https://github.com/spiritledsoftware/bottomless bottomless-cli
```

---

## Platform prerequisites

### macOS (`26.4+` / `27+`)

Prebuilt `bottomless` releases mount through **macFUSE `5.5+`** using its FSKit backend (`MFMount.framework`).

1. Install macFUSE:

   ```sh
   brew install --cask macfuse
   ```

2. Enable the macFUSE File System Extension in **System Settings → General → Login Items & Extensions → File System Extensions**.
3. Verify your host setup:

   ```sh
   bottomless doctor
   ```

:::note[Native macOS 27+ FSKit `.appex`]
Bottomless also includes a native macOS 27.0+ FSKit V3 `.appex` (`BottomlessFS.appex`) with kernel `WriteBack` page caching under `macos/`. Because Apple AMFI requires Apple-signed provisioning profiles for `com.apple.developer.fskit.fsmodule`, prebuilt CLI releases use macFUSE `5.5+` by default (`--backend auto`). When a signed `/Applications/Bottomless.app` is installed and enabled, `--backend auto` switches to native FSKit automatically.
:::

### Linux (`x86_64` & `aarch64`)

Prebuilt Linux releases are statically linked musl binaries with zero `libfuse` C library dependency. They only require the `fuse3` user-space helper (`fusermount3`) and `/dev/fuse` access for unprivileged mounts:

```sh
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y fuse3

# Fedora
sudo dnf install -y fuse3

# Arch Linux
sudo pacman -S fuse3
```

Verify your setup:

```sh
bottomless --version
bottomless doctor
```
