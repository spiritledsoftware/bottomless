# macOS 27.2 `FSKit` V3 vs. `FileProvider` `.appex` Primary-Source Research

Verified directly on macOS `27.2.1` (Build `26B131`, `arm64-apple-macosx27.2.0`), Command Line Tools SDK `MacOSX27.2.sdk` (`/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`), live macOS Seatbelt sandbox profiles (`/System/Library/Sandbox/Profiles/`), Apple Swift `6.4.2`, built-in Apple FSKit extensions (`/System/Library/ExtensionKit/Extensions/com.apple.fskit.*.appex`), and macFUSE `5.5.0` (`/Library/Filesystems/macfuse.fs/`).

---

## 1. `FSKit.framework` (macOS 27.2 SDK)

Headers path: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/System/Library/Frameworks/FSKit.framework/Headers/`.

### 1.1 Availability Tiers & Base Classes
- `FSKitDefines.h:37-58`: `V1` (`macos(15.4)`), `V2` (`macos(26.0)`), `V2_4` (`macos(26.4)`), and `V3` (`macos(27.0)`). V1 `*Operations` protocols are deprecated in `27.0` in favor of V3 `*Handler` protocols.
- `FSFileSystem` (`FSFileSystem.h:21-24`): Marked `FSKIT_API_UNAVAILABLE_V1`. Only `FSUnaryFileSystem` + `FSUnaryFileSystemOperations` (`FSUnaryFileSystem.h:22-76`: `probeResource:replyHandler:`, `loadResource:options:replyHandler:`, `unloadResource:options:replyHandler:`, `@optional didFinishLoading`) is supported.
- Hosting & memory: `FSUnaryFileSystem` enforces a 1:1 `FSResource` ↔ `FSVolume` lifecycle per instance, while public headers do not guarantee process-per-mount vs. shared extension hosting across concurrent mounts. macOS documents no hard fixed MB jetsam ceiling for mounted `com.apple.fskit.fsmodule` processes, though extensions remain subject to `memorystatus` pressure termination.

### 1.2 `FSResource` Subclasses & `FSTaskOptions`
- `FSBlockDeviceResource` (`FSResource.h:151-373`, V1 `15.4`): `IOMedia` block device; required for `FSVolumeKernelOffloadedIOHandler` (`FSVolumeExtent.h:9-15, 104, 283`), so KOIO is unavailable to non-block virtual filesystems.
- `FSGenericURLResource` (`FSResource.h:392-403`, V2 `26.0`): Abstract URL (`FSSupportsGenericURLResources`, `FSSupportedSchemes`). Carries **no** security-scoped host file access.
- `FSPathURLResource` (`FSResource.h:405-428`, V2 `26.0`): `file:` URL with `BOOL writable`, configured via `FSSupportsPathURLs = true` and `FSRequiresSecurityScopedPathURLResources = true`. `fskitd` (`com.apple.fskitd.sb:86-92`) transports security-scoped URLs intact from `mount -F -t <FSShortName> <dir_path> <mountpoint>` into `loadResource:` with **zero `NSOpenPanel`**. Calling `url.startAccessingSecurityScopedResource()` grants recursive sandbox read/write access to `<dir_path>` and its children (`meta.db`, `meta.db-wal`, `chunks/`), balanced by `stopAccessingSecurityScopedResource()` on unload.
- `FSTaskOptions` (`FSTaskOptions.h:15-36`): Delivers `taskOptions` (`argv`-style strings) and `urlForOption:` (option name without dashes). `FSActivateOptionSyntax` in `Info.plist` declares `shortOptions` (`getopt`), optional `longOptions`, and `pathOptions` (mapping option names to `"file"` or `"directory"` so `fskitd` transports additional security-scoped URLs).

### 1.3 V3 `*Handler` Protocols & `FSVolumeDataCacheHandler` (`WriteBack`)
- V3 (`macos(27.0)`) replaces V1 `*Operations` with `*Handler` protocols (`FSVolumeHandler`, `FSVolumeReadWriteHandler`, `FSVolumeXattrHandler`, `FSVolumeAccessCheckHandler`, `FSVolumeRenameHandler`, `FSVolumePreallocateHandler`, `FSVolumeItemDeactivationHandler`, `FSVolumeSeekRegionHandler`) passing `FSContext *` (`FSContext.h:18-31`: real/effective UID/GID) and returning `FSVolumeHandlerResult` objects carrying updated `FSItemAttributes` and `FSFreeSpace` (`FSFreeSpace.h:15-29`). Reply blocks are annotated `FSKIT_CALLED_ONCE`.
- **`FSVolumeDataCacheHandler` (`FSVolumeDataCacheHandler.h:131`, `macos(27.0)`):**
  - Permitted on **all** `FSVolume` types including `FSPathURLResource` and `FSGenericURLResource` (layers on `FSVolumeReadWriteHandler` and replaces `FSVolumeOpenCloseHandler`, lines `76-79`). No special `FSVolumeSupportedCapabilities` flag is required.
  - Methods (`FSVolumeDataCacheHandler.h:140-205`):
    - `@optional dataCacheInhibited`
    - `openItem:modes:cacheMode:context:replyHandler:` → `FSOpenItemResult(grantedCoherency:)`
    - `closeItem:context:replyHandler:` (**no `keepingModes:` and no `NSError *`** — called **once per item** after all references release and deferred kernel caching finalizes, lines `94-97, 184-188`)
    - `upgradeItem:cacheMode:context:replyHandler:` → `FSUpgradeItemResult(grantedCoherency:)`
  - `FSDataCacheModeReadWriteWithCache` grants `NoCache`, `ReadCache`, `WriteThrough`, or **`WriteBack`** (`FSVolumeDataCacheHandler.h:105`).
  - **Module-initiated coherency control (`FSVolume.h:1807-1837`):** `-[FSVolume setCacheStateForItem:cacheMode:coherencyType:coherencyAction:]` supports `Push`, `PushInvalidate`, `Invalidate`, `Update`, and `Revoke`. Permissiveness order is `noCache < readCache < writeBack < writeThrough`; downgrades must use `Push`, `PushInvalidate`, or `Invalidate` (`FSVolumeDataCacheHandler.h:112-125`). **Thread-safe from any background thread, but MUST be called without holding any module-internal locks** because the kernel may issue re-entrant callbacks into the module (`FSVolume.h:1820-1822`).
  - **Writeback `mtime` & flushing:** Dirty page flushes arrive via `writeContents:toFile:atOffset:replyHandler:` with no page-alignment guarantee and **no documented ordering guarantee preventing deferred flushes from arriving after explicit `setAttributes(modifyTime)`** (`FSVolume.h:977-1001, 1396-1411`). `synchronizeWithFlags:replyHandler:` (`FSSyncFlagsWait`/`NoWait`/`DWait`) must flush pending I/O and metadata.
- **Reclaim, Open-Unlink & POSIX Semantics:**
  - `reclaimItem:` MUST call `-[FSItem tryReclaimWithBlock:]` (`FSItem.h:121, 187`) under a lookup-exclusion lock so `lookupItemNamed:` cannot race with reclamation.
  - `FSVolumeItemDeactivationHandler` (`FSVolume.h:1680-1755`) supports `itemDeactivationPolicy = ForRemovedItems` (zero hot-path overhead; clean native open-unlink when `enableOpenUnlinkEmulation = false`).
  - Full hardlinks, symlinks, xattrs, `uid`/`gid`, full mode bits, and `FSVolumeCaseFormatSensitive` / `InsensitiveCasePreserving` (`FSVolume.h:122-144, 219`).
  - Known FSKit boundaries: `renamex_np(2)` (`RENAME_SWAP`, `RENAME_EXCL`) returns `ENOTSUP` in FSKit before reaching the module (`FSVolume.h:894`); `flock(2)` / `fcntl(F_SETLK)` are handled locally in macOS VFS (aligned with single-host ADR-0001).
- **Zero-copy read buffer (`FSMutableFileDataBuffer.h` & Swift 6 interface):** `arm64e-apple-macos.swiftinterface:23-35` exposes synchronous closure-scoped `withUnsafeMutableBytes<R, E>(_ body: (UnsafeMutableRawBufferPointer) throws(E) -> R)` (`macOS 15.4+`) and `createMutableRawSpan()` (`macOS 27.0+`).

---

## 2. `FileProvider.framework` Comparison (macOS 27.2 SDK)

Headers path: `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/System/Library/Frameworks/FileProvider.framework/Headers/`.

- **Mount location:** Cannot mount at arbitrary host paths. `fileproviderd` enforces storage under `~/Library/CloudStorage/` or `/.CloudStorage/` on encrypted APFS external volumes (`NSFileProviderDomain.h:139,152-154`; `com.apple.fileproviderd.sb:199,218`).
- **Partial hydration:** Supported since macOS 12.3 via `NSFileProviderPartialContentFetching` (`NSFileProviderReplicatedExtension.h:1218-1339`, aligned sparse temp files), though materialized files are stored as per-inode APFS copies (defeating cross-repo content-addressed `Chunk` deduplication in ADR-0008).
- **POSIX gaps:** No hardlinks (`EMLINK` blocks eviction, `NSFileProviderManager.h:484`); mode bits reduced to `u+r`/`u+w`/`u+x` + `UF_HIDDEN` with no `g`/`o`/`uid`/`gid` (`NSFileProviderItem.h:220-239`); syncable xattrs capped at ~32 KiB per item (`NSFileProviderItem.h:431-466`); case-sensitive filename collisions on case-insensitive APFS trigger local renaming ("bouncing") with `com.apple.fileprovider.before-bounce#PX` (`NSFileProviderManager.h:112-118`, incompatible with ADR-0006).

---

## 3. Sandbox (`application.sb`), Keychain, IPC, Provisioning & CLT Toolchain

### 3.1 Seatbelt Sandbox (`com.apple.fskit.fsmodule`)
- Third-party FSKit `.appex` extensions run under `/System/Library/Sandbox/Profiles/application.sb` (`application.sb:281-282` gates `AppleLIFSUserClient` on `(entitlement "com.apple.developer.fskit.fsmodule")`), importing `appsandbox-common.sb`.
- **Allowed:** Outbound HTTPS via `com.apple.security.network.client` (`application.sb:110`, `appsandbox-common.sb:414-427`); security-scoped `FSPathURLResource` R/W (`appsandbox-common.sb:476-481`); full R/W, `file-mknod`, `network-bind`, and `network-outbound` (`AF_UNIX` `SOCK_STREAM` + `getpeereid(3)`) inside the App Group container (`application.sb:314-327`, `appsandbox-common.sb:335-342`).
- **Denied:** Direct access to `~/Library/Application Support/bottomless/` or `~/.aws/credentials`; `AF_UNIX` `network-bind`/`network-outbound` in `/tmp` and `${TMPDIR}`; dynamic ad-hoc Mach service registration without static `launchd` `MachServices` predeclaration (`man 3 xpc_connection_create_mach_service`, `man 5 launchd.plist`).

### 3.2 Keychain, TCC & TN3125 `CFBundleExecutable` Binding
- Legacy file-based Keychain (`SecKeychainFindGenericPassword` via `keyring` `apple-native`) uses `SecAccessRef` ACLs that fail or prompt across sandboxed `.app`/`.appex` boundaries. **Data Protection Keychain** (`SecItem*` with `kSecUseDataProtectionKeychain = true` + `keychain-access-groups`) shares credentials cleanly without prompts.
- Per Apple **TN3125** (*Inside Code Signing: Provisioning Profiles*) and **TN3137** (*On Mac keychain APIs and implementations*), AMFI binds `Contents/embedded.provisionprofile` **strictly to the bundle's `CFBundleExecutable`**.
  - A signed (non-sandboxed, Hardened Runtime) Mach-O binary running as `Bottomless.app/Contents/MacOS/bottomless` (`CFBundleExecutable = bottomless`) inherits `Contents/embedded.provisionprofile` even when invoked from Terminal, granting prompt-free `kSecUseDataProtectionKeychain` and prompt-free `~/Library/Group Containers/<TeamID>.<group>/` access (zero `SystemPolicyAppData` TCC modals).
  - A secondary Mach-O inside `Contents/MacOS/` that is not `CFBundleExecutable` fails AMFI validation (`AppleMobileFileIntegrityError Code=-413`). An unbundled binary (e.g., `~/.cargo/bin/bottomless`) cannot carry `embedded.provisionprofile`, fails Data Protection Keychain with `errSecMissingEntitlement` (`-34018`), and triggers TCC prompts on `~/Library/Group Containers/`.

### 3.3 Apple Developer Portal Provisioning & CLT-Only Build Verification
- Inspected via `security cms -D -i .../io.macfuse.app.fsmodule.macfuse.appex/Contents/embedded.provisionprofile`: `com.apple.developer.fskit.fsmodule`, `com.apple.security.network.client`, `com.apple.security.application-groups`, and `keychain-access-groups` are **self-service** capabilities for paid Apple Developer Program accounts (Apple Development and Developer ID Application; unavailable on free Personal Teams). `com.apple.developer.fskit.mount` is only required if calling `FSClient.mountSingleVolume` directly (unnecessary when mounting via `mount -F`).
- **CLT-only Swift 6 verification (no `Xcode.app`):** Verified directly on macOS `27.2.1` with Swift `6.4.2`:
  - `swiftc -swift-version 6 -parse-as-library -framework FSKit` (and `swift build` automatically) compiles `@main struct ...: UnaryFileSystemExtension` cleanly, synthesizing `LC_MAIN` calling `ExtensionFoundation.AppExtension.main()` (`_$s19ExtensionFoundation03AppA0PAAE4mainyyKFZ`) and auto-linking `FSKit.framework` + `ExtensionFoundation.framework` with zero `-Xlinker -e` flags (matching `macfuse.appex` symbol-for-symbol).
  - Linking `crates/bottomless-core`'s Rust `staticlib` into Swift on `arm64-apple-macosx27.0` requires `-framework Security -framework CoreFoundation` (plus default `-lSystem`).

> **Note (2026 update):** The in-repo Rust staticlib linked into Swift is `crates/bottomless-fskit-ffi` (`libbottomless_fskit_ffi.a`, which wraps `bottomless-core`); `bottomless-core` itself has no `staticlib` crate type.
