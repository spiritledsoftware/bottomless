# Case-sensitive UTF-8 filenames by default with a Volume-level case policy

Volumes use case-sensitive UTF-8 filenames by default across both Linux and macOS, while recording a Volume-level case-policy field in metadata so case-insensitive Volumes can be opted into when Windows support lands. Defaulting to case-sensitive matches Linux and prevents `git` case-collision bugs on macOS, while keeping Vfs identity types decoupled from POSIX-only `uid`/`gid` structs preserves Windows portability.

## Considered Options

- **Case-insensitive by default (matching APFS/NTFS):** Matches stock macOS and Windows behavior, but breaks Linux-native repositories containing case-differing paths.

## Consequences

- On macOS, a mounted Volume behaves as case-sensitive even when the underlying APFS disk is case-insensitive.
- Future Windows adapters can enforce or opt into case-insensitive Volume policy without a breaking schema migration.
