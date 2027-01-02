# Product Marketing Context

**Document version:** v2
**Last updated:** 2026-12-13

## Product Overview
**One-liner:** Local-first, encrypted, object-storage-backed virtual filesystem for developer workstations.
**What it does:** Bottomless mounts an encrypted POSIX **Volume** backed by S3, Cloudflare R2, Backblaze B2, MinIO, Google Drive, or a local NAS while keeping metadata and `<= 4 KiB` files on local NVMe in SQLite. Larger files are split with FastCDC, compressed with Zstd, encrypted client-side with XChaCha20-Poly1305, and batched into immutable `.bpack` **Packs** under a bounded **Local Cache** with LRU **Evict** and inode-anchored **Pins**.
**Product category:** Local-first virtual filesystem / encrypted cloud-backed POSIX filesystem for developers.
**Product type:** Open-source CLI, filesystem daemon, and native macOS FSKit extension (Rust, dual-licensed MIT / Apache-2.0).
**Business model:** Free and open source (MIT / Apache-2.0) with GitHub Sponsors (`https://github.com/sponsors/spiritledsoftware`).

## Target Audience
**Target users:** Individual developers, systems/Rust/TypeScript engineers, indie builders, and coding-agent power users working across many repos, datasets, and cold archives on macOS (`26.4+` / `27+`) or Linux workstations with finite SSD capacity.
**Decision-makers:** The individual developer (bottom-up adoption; zero procurement or vendor account required).
**Primary use case:** Keep a large, active developer workspace (`git`, `cargo`, `node_modules`, IDE indexers, datasets, and cold repos) mounted on one encrypted POSIX **Volume** with local NVMe metadata speed and a hard cap on local SSD usage.
**Jobs to be done:**
- Run `git status`, builds, and IDE indexing at local NVMe speed without paying for a 4 TB laptop SSD or manually pruning old repos.
- Turn cheap, zero-knowledge object storage you already control (Cloudflare R2, Backblaze B2, AWS S3, MinIO, or a multi-TB Google One Drive plan) into an encrypted workstation filesystem with zero vendor control plane.
- Keep editing, committing, and calling `fsync` offline on a flight, then recover or move the entire **Volume** onto another machine with one `bkey1...` recovery key.
**Use cases:**
- MacBook developers running out of internal SSD across dozens of active and archived codebases, `node_modules`, and `target/` trees.
- Multi-worktree / coding-agent setups where many checkouts share identical dependencies (deduplicated once on local SSD and once in remote **Packs** via content-addressed FastCDC **Chunks**).
- ML/data engineers and researchers keeping large cold datasets (`.parquet`, weights, archives) alongside active code while **Pinning** active directories and letting cold **Chunks** **Evict** automatically.
- Self-hosters and privacy-minded developers who want encrypted cloud-backed storage on R2, B2, MinIO, or Google Drive without trusting a sync provider with plaintext filenames or file contents.

## Personas
| Persona | Cares about | Challenge | Value we promise |
|---|---|---|---|
| **MacBook / Linux Solo Developer** | Fast `git`/IDE response, not hitting "disk full", zero maintenance | Apple SSD upgrade pricing and accumulating repos/datasets force constant manual cleanup | Local SQLite NVMe metadata speed with a bounded **Local Cache** that **Evicts** cold **Chunks** automatically and **Pins** active repos |
| **Systems / Storage / Rust Engineer** | Honest failure modes, cryptographic hygiene, zero magic, clean internals | Cloud FUSE mounts lie about offline durability, stall on `stat` storms, or require root/kexts | Split SQLite WAL + 64-shard hot cache, day-one XChaCha20-Poly1305 + keyed BLAKE3, monotonic fencing **Lease**, unprivileged Linux FUSE3, and in-tree macOS 27 FSKit V3 `.appex` |
| **Multi-Agent / Multi-Repo Builder** | Low build-churn overhead, quick setup, disk dedup across many worktrees | Running multiple agents creates build temp storms and duplicate dependency trees that blow up cloud PUT counts and SSD space | Debounced sealing + 10s quiet window produces 0 remote **Pack** PUTs for transient builds, content-addressed cache deduplicates across repos, and an install `SKILL.md` lets your coding agent set it up |

## Problems & Pain Points
**Core problem:** Active developer workspaces outgrow laptop SSDs, while existing cloud mounts and sync tools break down under developer I/O patterns (tens of thousands of `stat`/`readdir` calls, tiny source files, and transient `cargo`/`npm` build storms).
**Why alternatives fall short:**
- **Cloud FUSE mounts (`rclone mount`, `s3fs`, `Mountpoint for S3`):** Forward metadata over the network, stall on `git status` and IDE indexing, issue thousands of small remote PUTs during builds, and degrade poorly offline.
- **Distributed cloud filesystems (`JuiceFS`):** Require operating a shared remote metadata engine (Redis, Postgres, TiKV), breaking offline workstation use and adding server infrastructure for a single laptop.
- **Desktop sync clients (Dropbox, Google Drive Desktop, iCloud Drive):** Trigger sync storms on `target/` and `node_modules/`, create conflict copies offline, hold provider-side encryption keys, and offer poor POSIX/symlink fidelity.
- **Encrypted backup tools (`restic`, `borg`, `kopia`):** Great for point-in-time backups, not a live read/write POSIX filesystem for active repos and on-demand **Hydration**.
- **Local SSD only:** Hard storage ceiling, expensive MacBook storage tiers, and manual cold-archive shuffling.
**What it costs them:** Hundreds to thousands of dollars in laptop SSD upgrades, stalled builds/IDE freezes on network mounts, S3 Class A request bills from transient build files, and unencrypted source trees sitting on third-party providers.
**Emotional tension:** Constant "startup disk almost full" friction on one side, and distrust of putting live source code on a network filesystem that might hang offline, leak filenames, or eat uncommitted edits on the other.

## Competitive Landscape
**Direct:**
- **`rclone mount` (VFS cache)** — falls short because metadata still leans on remote listings/polling, has no client-side SQLite WAL + FastCDC deduplicated **Pack** layer, and struggles with heavy `git`/compiler churn and offline durability semantics.
- **`s3fs-fuse` / `goofys` / `Mountpoint for S3`** — falls short because they map files 1:1 to remote objects, lack local NVMe metadata, break POSIX expectations (renames, hardlinks, random writes), and fire massive small-PUT counts on builds.
- **`JuiceFS`** — falls short for single-developer laptops because it requires a remote metadata service (Redis/Postgres/TiKV), sacrificing offline operation and zero-infra local simplicity for multi-host concurrency.
**Secondary:**
- **Desktop sync daemons (Dropbox, Google Drive for Desktop, iCloud Drive, Syncthing)** — fall short because they sync whole files per-path, trigger storms on build artifacts, generate conflict duplicates, and (for cloud sync apps) see plaintext filenames and bytes.
- **Backup tools (`restic`, `borg`, `kopia`)** — fall short as a live workspace because their FUSE mounts are read-only snapshots rather than mutable local-first working trees.
**Indirect:**
- **Upgrading internal SSD / carrying external NVMe drives** — falls short on cost, portability, single-device loss risk, and friction when moving between machines.

## Differentiation
**Key differentiators:**
- **Local NVMe metadata + 64-shard hot cache:** Split SQLite WAL (`meta.db` replicated, `local.db` host-local) keeps `stat`, `readdir`, symlinks, xattrs, and `<= 4 KiB` **Inline Payloads** strictly local.
- **Build-storm immunity:** Writes stage locally in `work/<inode>.dat` with a 2–5s post-close debounce and a 10s **Packer** quiet window. Short-lived `cargo build && rm -rf target` trees issue 0 remote **Pack** PUTs.
- **Zero-knowledge wire format from day one:** Every **Pack**, `.bwal`, and `.bsnap` uses `XChaCha20-Poly1305` with contextual AAD, and **Chunk** IDs use keyed BLAKE3 so remote storage never sees plaintext bytes, filenames, directory trees, or plain content hashes.
- **Content-addressed FastCDC Packs (`16–24 MiB`):** Deduplicates identical `node_modules` and Cargo **Chunks** both on the local SSD and in remote **Packs**, and makes high-capacity consumer Google Drive (`gdrive://`) viable via a direct Drive v3 client with two-lane AIMD rate limiting.
- **Bounded Local Cache + inode-anchored Pins:** Dual-guard budget (cache ceiling + host free-space floor) **Evicts** cold **Chunks** via LRU while **Pins** track inodes across renames and hardlinks.
- **Offline-first with monotonic fencing Lease:** Local `fsync` stays fast offline, a transport-only circuit breaker fails cold **Hydrate** misses in `< 1 ms` with `EIO`, and restoring on a second machine advances the **Lease** epoch and fences the old host to local read-only (`EROFS`) without deleting unpushed edits.
- **Zero vendor control plane & modern OS backends:** Bring your own S3, R2, B2, MinIO, Google Drive, or NAS; runs unprivileged on Linux FUSE3 and supports macFUSE 5.5+ FSKit plus an in-tree native macOS 27.0+ FSKit V3 `.appex` with kernel `WriteBack` caching.
**How we do it differently:** Instead of pretending object storage is a low-latency POSIX disk or running a remote metadata database, Bottomless treats the workstation's NVMe as the authoritative single-writer metadata engine and turns remote object storage into an encrypted, append-only **Pack** and SQLite WAL log store.
**Why that's better:** Developers get local-NVMe responsiveness for `git` and builds, predictable local disk usage, true offline work, and zero-knowledge storage on cheap providers they already own.
**Why customers choose us:** They want unlimited encrypted storage that actually survives `git`, `cargo`, `npm`, and airplane mode without running server infrastructure.

## Objections
| Objection | Response |
|---|---|
| "Doesn't macOS FUSE need kernel extensions or run slowly?" | Prebuilt releases use macFUSE 5.5+ on Apple's FSKit backend (no kext on macOS 26.4+/27+), and an in-tree native macOS 27.0+ FSKit V3 `.appex` (`BottomlessFS.appex`) with kernel `WriteBack` caching is included for signed Apple Developer builds (`--backend auto`). |
| "Can I mount the same Volume on two machines at the same time?" | No. Bottomless is single-writer by design (ADR-0001) so metadata never waits on distributed consensus and works offline. Restoring on a second host advances the monotonic **Lease** epoch and fences the old host into local read-only mode (`EROFS`) so local edits stay readable without split-brain overwrites. |
| "What if my laptop dies mid-write or I lose it?" | Committed extents stay separate from staged writes, and `meta.db` replicates as encrypted `.bwal` and `.bsnap` generations. On a new machine, `bottomless restore` with your `bkey1...` recovery key replays the latest complete snapshot + contiguous WAL, verifies integrity with `PRAGMA quick_check`, and rolls back uncommitted writes cleanly. |
| "Is v0.1 safe for irreplaceable data?" | Be direct: v0.1.1 is an early release. It ships with crash-recovery reconciliation, single-writer **Lease** fencing, and `bottomless verify --full` (checking MACs, Leases, AEAD tags, and BLAKE3 digests), but like any young filesystem you should keep normal git remotes or backups while it earns production mileage. |
| "Does it work on Windows?" | Not yet in v0.1. The `Vfs`, `KeyStore`, and `RemoteStore` seams were designed with Windows (`WinFsp`/`CfApi`, Credential Manager, named-pipe IPC) in mind and tracked on the roadmap. |

**Anti-persona:**
- Teams needing concurrent multi-host read/write mounts to the same directory tree (use JuiceFS, NFS, or SMB).
- Workloads running live random-write VM or Docker disk images (`.qcow2`/`.img`, deferred).
- Windows-only developers today.
- Non-technical consumers looking for a GUI cloud photo/file sync app.

## Switching Dynamics
**Push:** Running out of MacBook/laptop SSD space across active + cold repos and datasets; paying Apple's internal SSD upgrade tax; watching `rclone mount` or desktop sync daemons stall `git status` or spam cloud PUTs during `cargo`/`npm` builds.
**Pull:** Keep one bounded local cache (say 50 GiB) backed by terabytes of cheap R2, B2, S3, or Google Drive, with client-side encryption, offline commits, and instant `git`/`find` metadata speed.
**Habit:** Manually `rm -rf target node_modules`, archiving old repos to zip/external drives, or paying for larger SSDs / Dropbox and living with the limits.
**Anxiety:** Trusting a new v0.1 Rust filesystem with live code trees, setting up macFUSE/FUSE3 or OAuth/S3 credentials, losing the `bkey1...` recovery key, or hitting subtle POSIX/IDE edge cases.

## Customer Language
**How they describe the problem:**
- `[NEED: collect verbatim quotes from HN/Reddit/Discord launch threads]`
- *Working hypotheses from developer discourse (replace with verbatim quotes once gathered):* "My MacBook SSD is constantly full of `target/` and `node_modules/`", "rclone mount crawls on git repos", "I have 20 TB on Google One / cheap R2 sitting unused because I don't trust it unencrypted or over FUSE."
**How they describe us:**
- `[NEED: collect verbatim reactions from early users]`
**Words to use:** **Volume**, **Chunk**, **Pack**, **Inline Payload**, **Local Cache**, **Dirty Chunk**, **Pin**, **Hydrate**, **Evict**, **Lease**; plain builder verbs (`mount`, `stage`, `seal`, `flush`, `restore`, `fence`, `verify`).
**Words to avoid:**
- Canonical glossary bans (`GLOSSARY.md`): `mount` (as a noun for Volume), `drive`, `bucket`, `repo` (for Volume); `block`, `blob`, `segment` (for Chunk); `packfile`, `bundle`, `archive` (for Pack); `tiny file`, `embedded blob` (for Inline Payload); `disk cache`, `buffer` (for Local Cache); `staging file`, `pending block` (for Dirty Chunk); `lock`, `keep-local`, `star` (for Pin); `fetch`, `pull`, `warm` (for Hydrate); `purge`, `drop`, `gc` (for Evict); `lock`, `ownership token` (for Lease).
- AI/marketing slop: `seamless`, `robust`, `powerful`, `unlock`, `reimagined`, `next-level`, `effortless`, `game-changer`, contrast reveals (`It's not X, it's Y`), negation triads (`No X, no Y, no Z`).
**Glossary:**
| Term | Meaning |
|---|---|
| **Volume** | A single virtual filesystem backed by one remote storage prefix and one local metadata store. |
| **Chunk** | An immutable, content-addressed slice of file bytes identified by its keyed digest. |
| **Pack** | An immutable remote object bundling one or more compressed, encrypted **Chunks**. |
| **Inline Payload** | Small file bytes (`<= 4 KiB`) stored directly inside metadata rather than as a **Chunk**. |
| **Local Cache** | The bounded local disk store on the host holding hydrated **Chunks** and uncommitted **Dirty Chunks** for a **Volume**. |
| **Dirty Chunk** | A locally written **Chunk** not yet durably committed to a remote **Pack**. |
| **Pin** | A user-declared rule anchored to an inode (file or directory subtree) requiring its **Chunks** to remain in the **Local Cache** and exempting them from automatic eviction. |
| **Hydrate** | Materializing a remote **Chunk** into the **Local Cache**. |
| **Evict** | Removing a clean, remotely backed **Chunk** from the **Local Cache** while preserving its metadata in the **Volume**. |
| **Lease** | A monotonic fencing generation asserting that one host is the sole active writer for a **Volume**. |

## Brand Values
*Confirmed 2026-12-13. Derived from documented ADRs and architectural refusals.*

**1. Metadata stays on your NVMe.**
Your filesystem should never cross the network to answer `stat`, `readdir`, or a small-file read.
*Costs us:* We refuse concurrent multi-host writes in v1 (no shared Redis/Postgres metadata server), which rules out multi-machine shared-folder use cases.

**2. Your storage provider never sees plaintext.**
Every byte, filename, directory tree, and chunk hash is encrypted or keyed on your machine before anything leaves disk.
*Costs us:* We sacrifice cross-Volume deduplication and easy plaintext object inspection, and force upfront key management (`KeyStore` + `bkey1...` recovery key) from day one.

**3. No vendor control plane.**
You bring your own S3, R2, B2, MinIO, Google Drive, or NAS, and your mount never phones home to a Bottomless server.
*Costs us:* No hosted SaaS control plane or one-click multi-device sync coordination; users supply their own bucket or OAuth client and manage their own recovery key.

**4. Unprivileged and honest about failure modes.**
Mounts run without root on Linux, stay durable locally when offline, and fail cold reads fast instead of hanging your editor or silently corrupting state.
*Costs us:* We skipped Linux `FUSE_PASSTHROUGH` in v1 (it still requires `CAP_SYS_ADMIN` and conflicts with `FUSE_WRITEBACK_CACHE`), and fenced hosts switch to strict `EROFS` rather than attempting risky auto-merges.

**Where each one is enforced:**
1. `docs/adr/0001-single-host-local-first-fencing-lease.md` and `docs/adr/0004-sqlite-wal-metadata-with-memory-cache.md` (local `meta.db` + `local.db`, 64-shard `HotCache`, single-writer **Lease**).
2. `docs/adr/0002-day-one-client-side-aead-and-keyed-blake3.md` and `crates/bottomless-core/src/bpack.rs` (`XChaCha20-Poly1305`, 71 B Chunk AAD, 42 B Footer AAD, keyed BLAKE3 `ChunkId`).
3. `docs/adr/0009-opendal-remote-store-s3-and-gdrive.md` and `crates/bottomless-core/src/lease.rs` (storage-native epoch fencing under `meta/leases/`, zero secrets in `config.toml`).
4. `docs/adr/0007-offline-first-lease-and-local-durable-fsync.md` and `docs/adr/0008-content-addressed-local-cache-and-unprivileged-fuse-caching.md` (transport-only `< 1 ms` circuit breaker, unprivileged FUSE3, `lease_fenced = 1` -> `EROFS`).

## Brand Voice
*Derived from Ian's voice profile (`ian-voice`) and existing repo/site technical prose.*

| Attribute | Means | Doesn't mean | Example line |
|---|---|---|---|
| **Builder-direct** | State what the system does, how it works, and why that choice was made in plain English. | Marketing hype, slogans, or dramatic reveals. | "Bottomless keeps your entire namespace in local SQLite WAL on NVMe and moves immutable encrypted Packs in the background." |
| **Mechanism-first** | Ground claims in real timings, bounds, protocols, commands, and failure modes. | Vague praise adjectives (`seamless`, `blazing-fast`, `robust`). | "Short-lived build files stage in `work/<inode>.dat` behind a 2-5s debounce and a 10s Packer quiet window, so `cargo build && rm -rf target` issues 0 remote Pack PUTs." |
| **Epistemically honest** | Name tradeoffs, OS prerequisites, and v0.1 limits plainly up front. | Hiding limitations in footnotes or sounding omniscient. | "Bottomless is single-writer by design so metadata never waits on distributed consensus." |
| **Clean punctuation** | Periods, commas, and parentheses for side notes; zero em-dashes, en-dashes, spaced hyphens, or semicolons in prose. | Clipped AI fragments, broetry, emojis, or exclamation points in product copy. | "Keys stay in your OS keychain or Argon2id keyfile (never in `config.toml`), and remote storage sees only encrypted objects." |

**Tone by context:**
- Support: Direct, diagnostic, action + plain-English "why", ask for exact logs or `bottomless doctor` / `bottomless status` output.
- Launch: Point-first builder story (concrete problem -> mechanism -> honest current limits), calm confidence, peer-to-peer.
- Errors: State exact failure mode, what stayed safe (e.g., local edits preserved under `EROFS`), and the concrete recovery command.
- Sales / Sponsorship: Low-pressure, factual, link to open-source MIT/Apache-2.0 value and GitHub Sponsors without guilt or pitchy framing.
- Social: Plain text on X (1–2 short paragraphs, bare tool names, zero backticks/bullets/emojis, link in reply); builder narrative with inline backticks and honest tradeoffs on Show HN, Reddit, and Discord.
**Terms we own:** Bottomless **Volume**, `.bpack` **Packs**, **Inline Payloads**, **Local Cache**, inode-anchored **Pins**, monotonic fencing **Lease**, **Hydrate** / **Evict**.
**Never use (and why):** Em-dashes (`—`), en-dashes (`–`), spaced hyphens (` - `), semicolons (`;`) in prose (breaks Ian's natural cadence and reads like AI copy); hype adjectives (`blazing-fast`, `seamless`, `revolutionary`, `game-changer`); contrast reveals (`not X, it's Y`) and negation triads (`no X, no Y, no Z`); glossary `_Avoid_` synonyms (drifts from the codebase's exact domain model).

## Proof Points
**Metrics:**
- **0 remote Pack PUTs** for an ephemeral `cargo build && rm -rf target` completing inside the 10s quiet window (asserted automatically in `scripts/bench_fuse.sh`).
- **`< 1 ms` offline fail-fast (`EIO`)** on uncached remote **Hydrate** misses once the transport-only circuit breaker trips after 3 consecutive network/availability errors.
- **64-shard `HotCache` + 8-shard `128 MiB` RAM `ChunkDataCache`**, `<= 4 KiB` **Inline Payloads**, `128 KiB` to `2 MiB` FastCDC **Chunks**, `16 MiB` (S3/R2/B2) / `24 MiB` (Google Drive) `.bpack` **Packs**.
- **Release status:** `v0.5.0` shipped 2026-12-30, dual-licensed MIT / Apache-2.0, 4 storage URI schemes (`s3://`, `b2://`, `gdrive://`, `file://`), 12 published ADRs (`0001`–`0002`, `0004`–`0013`), 4 primary-source OS/API research docs.
- **Measured macOS `macFUSE 5.5.0` baseline (`v0.1.1`, Apple M1, macOS `27.2.1`, `scripts/bench_fuse.sh --quick`, `file://` remote):**
  - 32 MiB sequential read: **214.41 MiB/s** cached (~90% of native SSD's `237.23 MiB/s`), **162.96 MiB/s** cold `Hydrate`.
  - Random 4 KiB read (32 reads avg): **0.091 ms** (91 µs) cached, **2.994 ms** cold (vs `0.003 ms` native SSD).
  - 500-file `git status`: **285.43 ms** cached (vs `87.31 ms` native SSD — reflects macFUSE's double userspace XPC hop of ~400-600 µs/op).
  - Ephemeral `cargo build && rm -rf target`: **1380.83 ms** with **0 packs uploaded** and **0 remote Pack PUTs**.
- `[NEED: full 50,000-file scripts/bench_fuse.sh run on Linux FUSE3 and/or signed native macOS 27 BottomlessFS.appex (macFUSE 5.5.0's macfuse-local.appex wedged at 519% CPU around ~80K inodes during full 50K git add -A)]`
**Customers:** `[NEED: early adopters / beta users once recruited]`
**Testimonials:** `[NEED: permissioned developer quotes from early users or launch threads]`
**Value themes:**
| Theme | Proof |
|---|---|
| Local NVMe metadata speed | Split `meta.db` + `local.db` SQLite WAL + 64-shard in-memory `HotCache` + `<= 4 KiB` **Inline Payloads** (0 network calls on `stat`/`readdir`/tiny files) |
| Build-storm immunity | Per-inode `work/<inode>.dat` staging + 2–5s debounce + 10s quiet window; `scripts/bench_fuse.sh` asserts `packs_uploaded == 0` on transient `cargo build && rm -rf target` |
| Day-one zero-knowledge encryption | `XChaCha20-Poly1305` with 71 B Chunk AAD + 42 B Footer AAD + 66 B `.bwal`/`.bsnap` AAD + keyed BLAKE3 `ChunkId`; `bottomless verify --full` audits every MAC, Lease, and digest |
| Safe offline work & machine handoff | Local-durable `fsync`, transport-only `< 1 ms` circuit breaker, monotonic fencing **Lease** (`meta/leases/`), and `PRAGMA quick_check` restore |
| Works with storage you already own | S3, R2, B2, MinIO, direct Google Drive v3 (OAuth2 PKCE + two-lane AIMD limiter), and `file://` NAS; zero vendor control plane |

## Goals
**Business goal:** Open-source adoption and launch momentum for v0.1 (GitHub stars, real developer installs and mounted **Volumes**, technical feedback/bug reports, and early community contributors).
**Conversion action:** Install `bottomless` (`install.sh`, Homebrew, or coding-agent `SKILL.md` prompt) and mount a first **Volume**, or star `spiritledsoftware/bottomless` on GitHub to follow releases.
**Current metrics:** `[NEED: current GitHub stars, weekly site visitors, homebrew/install counts, owned audience size on X / newsletter / Discord]`

## Learnings
*Decisions and tested lessons. Newest first. Keep it to about 20 active entries.*
| Date | Learning | Evidence | Applies to | Status |
|---|---|---|---|---|
| | | | | |

## Changelog
*Newest first. One line per revision: what changed and why.*
- v2 (2026-12-13) — Confirmed Brand Values with Ian; added measured `v0.1.1` Apple M1 macFUSE `--quick` benchmark results to Proof Points and noted macFUSE 5.5.0 50K-file ceiling.
- v1 (2026-12-13) — Initial context auto-drafted from repository (`README.md`, `GLOSSARY.md`, `docs/DESIGN.md`, `docs/adr/0001`–`0011`, and `site/`).
