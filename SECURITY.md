# Security policy

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting:
[report a vulnerability](https://github.com/spiritledsoftware/bottomless/security/advisories/new) (the repository's **Security**
tab, then **Report a vulnerability**). Please do not open a public issue, pull request, or discussion for it.

Include what you can of:

- what the problem is, and what an attacker gains;
- the `bottomless` version (`bottomless --version`) or commit, the OS/architecture, and the storage provider (`s3`, `b2`, `gdrive`, `file`);
- steps to reproduce, or a proof of concept;
- any logs or `bottomless doctor` output that help, with private details, keys, and credentials removed.

## What happens next

We read every report, reply on the advisory, and keep you posted while we confirm and fix it. Once a fix is released,
we publish the advisory and credit you if you wish. This is a small project: there is no bounty and no fixed response
time.

## Supported versions

Only the latest release gets fixes, and `main`. There are no release branches.

## Scope

`bottomless` encrypts file data and metadata client-side before writing to remote object storage and exposes a local
POSIX filesystem over FUSE (and macOS FSKit). These are in scope, among others:

- cryptographic or integrity flaws in `.bpack`, `.bwal`, or `.bsnap` AEAD framing, AAD bindings, or keyed BLAKE3 derivation, or in `meta/volume.json` keyed BLAKE3 `key_check_tag` manifest authentication ([ADR-0002](docs/adr/0002-day-one-client-side-aead-and-keyed-blake3.md));
- key material or OAuth/S3 credential leakage into `config.toml`, CLI output, logs, command-line arguments, or remote objects;
- `Lease` fencing bypasses that allow a fenced writer to overwrite or delete newer-epoch remote `Packs` or snapshots ([ADR-0001](docs/adr/0001-single-host-local-first-fencing-lease.md));
- another local user accessing a Volume's IPC Unix socket, `Local Cache` files, or keyfile;
- `install.sh` or release tarball checksum verification installing or executing an unverified binary.

Your own OS user account and local files you explicitly write into a mounted **Volume** run with your local permissions by design.
