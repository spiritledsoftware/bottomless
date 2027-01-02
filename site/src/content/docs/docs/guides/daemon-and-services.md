---
title: Daemon & Service Templates
description: Run Volumes in the background with --daemon or auto-mount at login with launchd (macOS) and systemd --user (Linux).
---

## Detached daemon mode (`--daemon`)

Run any **Volume** in the background without holding open a terminal:

```sh
bottomless mount work ~/work --daemon
```

What `--daemon` does:

1. Re-executes `bottomless` in a new session (`setsid`) with stdin redirected to `/dev/null`.
2. Creates the daemon log file with `0700` directory / `0600` file permissions (default `<volume_data_dir>/daemon.log`, override with `--log-file <path>`).
3. Polls the Volume's IPC socket for up to 15 seconds until `status` responds, or exits non-zero with the daemon log tail if startup fails.

Stop the daemon cleanly at any time:

```sh
bottomless unmount work
```

---

## Auto-mount at login (`bottomless service install`)

Install, inspect, or remove a login service directly on macOS (**launchd**) or Linux (**systemd --user**):

```sh
# Install and load/reload the service (auto-prepares the leaf mountpoint and embeds --config-dir when needed)
bottomless service install work ~/work

# Inspect installed/enabled/active status, PID, exit code, and live IPC socket
bottomless service status
bottomless service status work --json

# Idempotently stop, disable, and remove the service (never touches config.toml or Local Cache)
bottomless service uninstall work
```

`bottomless service install` writes the service definition atomically (`0644`) to `~/Library/LaunchAgents/com.bottomless.mount.<volume>.plist` on macOS or `${XDG_CONFIG_HOME:-~/.config}/systemd/user/bottomless-<volume>.service` on Linux and reloads it cleanly.

### Manual template rendering (`bottomless service template`)

If you prefer to inspect or manage the unit/plist yourself, render it with `bottomless service template`:

### macOS (`launchd`)

```sh
bottomless service template \
  --platform macos \
  --volume work \
  --mountpoint "$HOME/work" \
  --output "$HOME/Library/LaunchAgents/com.bottomless.mount.work.plist"

launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.bottomless.mount.work.plist"
```

Check or unload the LaunchAgent:

```sh
launchctl print "gui/$(id -u)/com.bottomless.mount.work"
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.bottomless.mount.work.plist"
```

### Linux (`systemd --user`)

```sh
mkdir -p "$HOME/.config/systemd/user"

bottomless service template \
  --platform linux \
  --volume work \
  --mountpoint "$HOME/work" \
  --output "$HOME/.config/systemd/user/bottomless-work.service"

systemctl --user daemon-reload
systemctl --user enable --now bottomless-work.service
```

Check logs with `journalctl`:

```sh
journalctl --user -u bottomless-work.service -f
```

### Service template options

- `--backend auto|fskit|fuse`: pin a specific mount backend inside the generated service.
- `--readonly`: mount read-only.
- `--binary <path>`: override the `bottomless` executable path embedded in the unit/plist.
- `--config-dir <path>` (or `BOTTOMLESS_CONFIG_DIR`): embed an absolutized `--config-dir` in the generated service. Also emitted automatically whenever `XDG_CONFIG_HOME` or `BOTTOMLESS_CONFIG_DIR` resolves `config.toml` outside the target platform's bare default directory.
- `--log-file <path>`: customize the daemon log path (macOS `launchd` `StandardOutPath`/`StandardErrorPath`; Linux systemd `StandardOutput=append:`/`StandardError=append:`; defaults to `journald` on Linux when omitted).

Static reference templates are also checked into the repository under `contrib/launchd/com.bottomless.mount.plist` and `contrib/systemd/bottomless@.service`.
