# Changelog

## [0.5.1](https://github.com/spiritledsoftware/bottomless/compare/v0.5.0...v0.5.1) (2027-01-02)


### Bug Fixes

* **core,cli:** fix confirmed core and CLI bugs from audit ([#171](https://github.com/spiritledsoftware/bottomless/issues/171)) ([#176](https://github.com/spiritledsoftware/bottomless/issues/176)) ([25c20a5](https://github.com/spiritledsoftware/bottomless/commit/25c20a57d32b31b0863e450ae9fbdef2f22d0d8c))
* **fuse,fskit:** resolve FUSE transport, FFI close, and Swift Volume audit bugs ([#177](https://github.com/spiritledsoftware/bottomless/issues/177)) ([1787887](https://github.com/spiritledsoftware/bottomless/commit/1787887d3aa1443925cb88238d877ae9e4717c74))


### Documentation

* fix verified documentation drift across repo and site docs ([#168](https://github.com/spiritledsoftware/bottomless/issues/168)) ([2f8445b](https://github.com/spiritledsoftware/bottomless/commit/2f8445b8ac9ac70f382694c5ac4e0fb2b9baee16))
* tighten AGENTS.md and extract internals to docs/agents/internals.md ([#180](https://github.com/spiritledsoftware/bottomless/issues/180)) ([2d2380e](https://github.com/spiritledsoftware/bottomless/commit/2d2380ece4a199fc3034abd3ff6ec82afe036bc9))

## [0.5.0](https://github.com/spiritledsoftware/bottomless/compare/v0.4.1...v0.5.0) (2026-12-30)


### Features

* **cli,config,ipc:** bottomless redirect CLI and hydration/redirection config & status surface ([#167](https://github.com/spiritledsoftware/bottomless/issues/167)) ([20bf9f7](https://github.com/spiritledsoftware/bottomless/commit/20bf9f72fcc8b97b4e02ded0590de484e0493287))
* **core,bench:** add lock-free VolumeMetrics, tracing spans, single-driver FUSE bench, and Criterion expansion ([#92](https://github.com/spiritledsoftware/bottomless/issues/92)) ([#119](https://github.com/spiritledsoftware/bottomless/issues/119)) ([8c9d57f](https://github.com/spiritledsoftware/bottomless/commit/8c9d57f80ea2e55ef3268350e9a6948a7348b2b4))
* **core:** parallelize .bsnap frame encoding, fix ReadPool lock order, and add PASSIVE pre-checkpoint ([#103](https://github.com/spiritledsoftware/bottomless/issues/103)) ([#122](https://github.com/spiritledsoftware/bottomless/issues/122)) ([8518b84](https://github.com/spiritledsoftware/bottomless/commit/8518b84b53436c287e2be1ce8713ade9ee4c6ba7))
* **core:** quota-weighted Drive AIMD limiter, transient retries, and structured error handling ([#86](https://github.com/spiritledsoftware/bottomless/issues/86)) ([#111](https://github.com/spiritledsoftware/bottomless/issues/111)) ([8dd0cb7](https://github.com/spiritledsoftware/bottomless/commit/8dd0cb78fd59be0d22c433c4a632e8020ee17771))
* **core:** single-layer Drive resumable recovery, pre-generated IDs, and singleflight Lease verification ([#93](https://github.com/spiritledsoftware/bottomless/issues/93)) ([#117](https://github.com/spiritledsoftware/bottomless/issues/117)) ([743ab0e](https://github.com/spiritledsoftware/bottomless/commit/743ab0ed076fd5fb26ca041e597800c709325da2))
* **fsmonitor,ipc,fskit:** MetaStore-backed bottomless fsmonitor Git Hook v2 and deterministic FSKit Volume UUID ([#164](https://github.com/spiritledsoftware/bottomless/issues/164)) ([97b8d2a](https://github.com/spiritledsoftware/bottomless/commit/97b8d2ad7c771fca4c88c81e9cd43b3bc040fb4a))


### Bug Fixes

* **vfs,packer,fskit,sqlite:** skip nlink==0 ephemeral Pack uploads, sweep deactivateItem, and add partial indexes ([#154](https://github.com/spiritledsoftware/bottomless/issues/154)) ([b7e611e](https://github.com/spiritledsoftware/bottomless/commit/b7e611e10a800e7322610bf0ee8bb48d965ddafc))


### Performance

* **cache,hydrate,pin:** reuse staged clean Chunks across pin_sync_gen retries and eliminate redundant stat(2) passes ([#130](https://github.com/spiritledsoftware/bottomless/issues/130)) ([f05517b](https://github.com/spiritledsoftware/bottomless/commit/f05517b8e0c806bc9e72a98c6085dd1969e24e4c))
* **cache,packer,replicator:** zero-copy Bytes buffers and Notify-driven idle wakeups ([#166](https://github.com/spiritledsoftware/bottomless/issues/166)) ([05bb68e](https://github.com/spiritledsoftware/bottomless/commit/05bb68ea98d7a54781529261890941afc3a45cc2))
* **cache,sealer,vfs,metrics:** Arc HotCache, bounded Sealer deadline heap, inline write coalescing, and streaming reconcile ([#160](https://github.com/spiritledsoftware/bottomless/issues/160)) ([2830455](https://github.com/spiritledsoftware/bottomless/commit/2830455a2403b624b7c2580df691b53860e55eca))
* **cli,core:** enable mimalloc in CLI, reuse local.db in IPC Status, and cache KeyfileKeyStore KEK ([#125](https://github.com/spiritledsoftware/bottomless/issues/125)) ([db2c221](https://github.com/spiritledsoftware/bottomless/commit/db2c2218abc057ffc06d07c3835991630c22d83e))
* **core,fuse:** persistent bounded codec pool and shared Tokio runtime handle ([#87](https://github.com/spiritledsoftware/bottomless/issues/87)) ([#115](https://github.com/spiritledsoftware/bottomless/issues/115)) ([fda0c2d](https://github.com/spiritledsoftware/bottomless/commit/fda0c2d86611b6af96504353fe0e67d88498cff5))
* **core:** atomic submit_batch, 128-slot stmt cache, coalesced state syncs, and canonical-name HotCache ([#98](https://github.com/spiritledsoftware/bottomless/issues/98)) ([#116](https://github.com/spiritledsoftware/bottomless/issues/116)) ([2f345ba](https://github.com/spiritledsoftware/bottomless/commit/2f345baf6ebb6b326de13d1b362aa188f218550d))
* **core:** batch Evictor with keyset paging, SpaceManager fast-paths, and isolated local_state_db ([#96](https://github.com/spiritledsoftware/bottomless/issues/96)) ([#120](https://github.com/spiritledsoftware/bottomless/issues/120)) ([c55c861](https://github.com/spiritledsoftware/bottomless/commit/c55c8612c14eaf6ca6403285a6055e0960308e49))
* **core:** batch N+1 SQLite queries and remove writer hot-path allocations ([#162](https://github.com/spiritledsoftware/bottomless/issues/162)) ([d7aeb46](https://github.com/spiritledsoftware/bottomless/commit/d7aeb46ff18770c6778ab84724e03d1fcd969aad))
* **core:** phase-split seal_inodes_batched and add optimistic seqlock attr overlay ([#97](https://github.com/spiritledsoftware/bottomless/issues/97)) ([#118](https://github.com/spiritledsoftware/bottomless/issues/118)) ([7d4b72f](https://github.com/spiritledsoftware/bottomless/commit/7d4b72fb6ad9f4f94c42f8db3a588a82acd458c6))
* **core:** single-tx staged fsync and Local Cache/Pin hot-path cleanup ([#159](https://github.com/spiritledsoftware/bottomless/issues/159)) ([e8ea9c1](https://github.com/spiritledsoftware/bottomless/commit/e8ea9c10ec8c4ada877113adae0e823fa003ac13))
* **fskit,core:** enable accessCheckInhibited, HAS_XATTRS ABI, HotCache readdirplus, and warm lookup skip ([#163](https://github.com/spiritledsoftware/bottomless/issues/163)) ([beeb24e](https://github.com/spiritledsoftware/bottomless/commit/beeb24e2d00e60d4e86215f2b4909d74faf8a2f5))
* **fskit,fuse:** parallel WriteBack flush, idle wakeup skip, SeekRegionHandler, and stack-encoded FUSE replies ([#165](https://github.com/spiritledsoftware/bottomless/issues/165)) ([44d5f5e](https://github.com/spiritledsoftware/bottomless/commit/44d5f5e536551ce7f038fe4f8bce69702529783c))
* **fuse,core:** atomic write_with_options and Linux-gated security.capability + has_xattrs fast-path ([#90](https://github.com/spiritledsoftware/bottomless/issues/90)) ([#109](https://github.com/spiritledsoftware/bottomless/issues/109)) ([4d92af0](https://github.com/spiritledsoftware/bottomless/commit/4d92af0501c584991c4f8e96210d7d639734c44e))
* **fuse,fskit:** handle-less FSKit reads, Linux negative dentries, same-dir rename, and sharded writeback ([#126](https://github.com/spiritledsoftware/bottomless/issues/126)) ([d208f0e](https://github.com/spiritledsoftware/bottomless/commit/d208f0e05a075f4c3901a0eec9024e9803540498))
* **fuse:** Darwin flush ENOSYS latch, Linux NO_OPENDIR/NO_OPEN/KEEP_CACHE, and single-writer TTLs ([#155](https://github.com/spiritledsoftware/bottomless/issues/155)) ([7ab4719](https://github.com/spiritledsoftware/bottomless/commit/7ab4719c1ca0f92fd51593cbb85371003ee82bc3))
* **gc,replicator:** authenticate referenced_pack_ids in SnapshotManifest and .bwal v2 for zero-replay GC ([#132](https://github.com/spiritledsoftware/bottomless/issues/132)) ([861a73d](https://github.com/spiritledsoftware/bottomless/commit/861a73d7e8e4951cb897b855e4b9ce5f3f731288))
* **gdrive,lease,auth:** cache Drive Lease ancestor folders, coalesce flush Lease checks, and persist OAuth2 tokens ([#156](https://github.com/spiritledsoftware/bottomless/issues/156)) ([d29af87](https://github.com/spiritledsoftware/bottomless/commit/d29af876fec08aad2e48d3305688bdd517848715))
* **gdrive:** cached Drive deletes, batched delete_batch_checked, and unlocked snapshot pruning ([#123](https://github.com/spiritledsoftware/bottomless/issues/123)) ([7417c1c](https://github.com/spiritledsoftware/bottomless/commit/7417c1c353a129174b40f8ec826e61774ffc2760))
* **gdrive:** persistent local.db Drive path cache with bounded RAM LRU and changes.list delta sync ([#131](https://github.com/spiritledsoftware/bottomless/issues/131)) ([df8c75d](https://github.com/spiritledsoftware/bottomless/commit/df8c75d0dcc7312698e1a4309a252238f3ed375e))
* **hydrate,gc:** isolate prefetch and Pack GC on background lane, coalesce repack Range-GETs, and bypass RAM cache ([#128](https://github.com/spiritledsoftware/bottomless/issues/128)) ([21d1181](https://github.com/spiritledsoftware/bottomless/commit/21d11815e2f318e4e06208eea37745f6df1a2e3a))
* **hydrate:** whole-Pack adaptive streaming cold Hydrate, prefetch window fix, and OPT-45 ([#140](https://github.com/spiritledsoftware/bottomless/issues/140)) ([#158](https://github.com/spiritledsoftware/bottomless/issues/158)) ([980c04a](https://github.com/spiritledsoftware/bottomless/commit/980c04a4e6abbefa08bc00d34009c80de6f9d3a7))
* **local-cache:** stripe Chunk read guards, re-shard RAM cache, and use d_type reconcile ([#88](https://github.com/spiritledsoftware/bottomless/issues/88)) ([#114](https://github.com/spiritledsoftware/bottomless/issues/114)) ([680066b](https://github.com/spiritledsoftware/bottomless/commit/680066b91b01b1c6e42ebd4e4395a66086bcd91c))
* **packer,hydrate,gc:** directory-clustered Packer locality, cold-miss sibling prefetch, and HAR GC ([#161](https://github.com/spiritledsoftware/bottomless/issues/161)) ([495236f](https://github.com/spiritledsoftware/bottomless/commit/495236f8d7a086d627220a3aa73064525520facc))
* **packer:** bound Pack encode concurrency and lower peak Pack-assembly memory ([#124](https://github.com/spiritledsoftware/bottomless/issues/124)) ([a823014](https://github.com/spiritledsoftware/bottomless/commit/a823014278a9d4b281c7dcc51e215b666e1958a7))
* **staging:** O(1) dirty-range tracking and batched seal base-Chunk hydration ([#89](https://github.com/spiritledsoftware/bottomless/issues/89)) ([#113](https://github.com/spiritledsoftware/bottomless/issues/113)) ([b01ed47](https://github.com/spiritledsoftware/bottomless/commit/b01ed476b4d20243801e9e17ce62a2c0f8f9ec77))
* **startup,lease:** parallelize Volume cold-start waterfall and remove throwaway local.db opens ([#129](https://github.com/spiritledsoftware/bottomless/issues/129)) ([9ff4077](https://github.com/spiritledsoftware/bottomless/commit/9ff4077b5f8a5b669886bd70cf306a9d9aada5f1))
* **tls,cli,ipc:** add HTTP/2 PING keepalive, current-thread CLI startup, and prune unused features ([#157](https://github.com/spiritledsoftware/bottomless/issues/157)) ([b749127](https://github.com/spiritledsoftware/bottomless/commit/b749127e21144db0504e2fa441f06061dfc206b4))
* **verify,restore:** single-list verify_volume with concurrent --full checks and pipelined WAL restore_volume ([#127](https://github.com/spiritledsoftware/bottomless/issues/127)) ([29f4322](https://github.com/spiritledsoftware/bottomless/commit/29f4322d4117c32e780f59c6ad45768f6231770b))
* **vfs,fuse,fskit:** raise statfs preferred I/O size to 1 MiB and blksize to 256 KiB ([#153](https://github.com/spiritledsoftware/bottomless/issues/153)) ([7f8ff28](https://github.com/spiritledsoftware/bottomless/commit/7f8ff2871a05cff509d0fdadde056d2cdcc9e6a6))
* **vfs:** bounded readdir, streaming FSKit readdirplus, HotCache population, and directory-only parentMap ([#121](https://github.com/spiritledsoftware/bottomless/issues/121)) ([703f6b9](https://github.com/spiritledsoftware/bottomless/commit/703f6b9edcbf15a60c19287f12aa24d54ae36441))

## [0.4.1](https://github.com/spiritledsoftware/bottomless/compare/v0.4.0...v0.4.1) (2026-12-25)


### Performance

* **ci:** adopt cargo-nextest, overlap apt installs, and parallelize site checks ([#75](https://github.com/spiritledsoftware/bottomless/issues/75)) ([27e1aee](https://github.com/spiritledsoftware/bottomless/commit/27e1aeeca4643013208b1be6e57ddf5d1e7069d7))
* **core,fuse:** paginate readdirplus with SQLite LIMIT and FUSE buffer bound ([#83](https://github.com/spiritledsoftware/bottomless/issues/83)) ([d07e7d6](https://github.com/spiritledsoftware/bottomless/commit/d07e7d62d0064b7e7f650b71defc699849658039))
* **core:** replace packer list_dirty_chunks scan with PK lookup ([#82](https://github.com/spiritledsoftware/bottomless/issues/82)) ([20db379](https://github.com/spiritledsoftware/bottomless/commit/20db379afd3afd45a1171e56e1424a52ec596aaa))
* **dev:** optimize crypto/compression deps in dev profile and add nextest config ([#76](https://github.com/spiritledsoftware/bottomless/issues/76)) ([ac96926](https://github.com/spiritledsoftware/bottomless/commit/ac96926f1e0c8cc4af9a418b7fc726e272c0618a))
* **packer:** skip idle background ticks using atomic dirty and commit counters ([#79](https://github.com/spiritledsoftware/bottomless/issues/79)) ([09ac50e](https://github.com/spiritledsoftware/bottomless/commit/09ac50e14deaba8047c65b6b26a3e96cd4085841))
* **replicator:** skip idle WAL fsync and full parse with 32-byte header check ([#80](https://github.com/spiritledsoftware/bottomless/issues/80)) ([28e13e5](https://github.com/spiritledsoftware/bottomless/commit/28e13e5c5317c8e1939bbcef5c3e712c9a04ee46))

## [0.4.0](https://github.com/spiritledsoftware/bottomless/compare/v0.3.0...v0.4.0) (2026-12-14)


### Features

* **cli:** streamline onboarding UX, service lifecycle, and official Google Drive OAuth client ([#70](https://github.com/spiritledsoftware/bottomless/issues/70)) ([6d5c636](https://github.com/spiritledsoftware/bottomless/commit/6d5c6366fb22fc588018dc3ca07529d1d9f8b83c))
* enforce post-quantum TLS 1.3 and opt-in strict-pq mode ([#72](https://github.com/spiritledsoftware/bottomless/issues/72)) ([3e933c7](https://github.com/spiritledsoftware/bottomless/commit/3e933c777a679fc28696b0eaad524eb0c4eb4f16))


### Documentation

* add testing discipline rule to AGENTS.md ([#68](https://github.com/spiritledsoftware/bottomless/issues/68)) ([8391ab6](https://github.com/spiritledsoftware/bottomless/commit/8391ab6f9d5c3645d81b51f52d84dc99281c5834))

## [0.3.0](https://github.com/spiritledsoftware/bottomless/compare/v0.2.0...v0.3.0) (2026-12-13)


### Features

* **cli:** add bottomless upgrade command ([#65](https://github.com/spiritledsoftware/bottomless/issues/65)) ([7999bdc](https://github.com/spiritledsoftware/bottomless/commit/7999bdc2ea6382eb3264367af02c6001a86e0a83))

## [0.2.0](https://github.com/spiritledsoftware/bottomless/compare/v0.1.1...v0.2.0) (2026-12-13)


### Features

* **fuse:** replace fuser with in-house FUSE3 and MFMount.framework adapter ([#63](https://github.com/spiritledsoftware/bottomless/issues/63)) ([c108503](https://github.com/spiritledsoftware/bottomless/commit/c10850326882fb7e70e93a27fc1a4d933a17bf7c))


### Performance

* **vfs:** eliminate pre-zeroing on inline reads via ReadBuf/MaybeUninit ([#64](https://github.com/spiritledsoftware/bottomless/issues/64)) ([ff6a967](https://github.com/spiritledsoftware/bottomless/commit/ff6a96791e4d5677c4da36c904f6f5398239306c))


### Documentation

* add product marketing context and sharpen site/README copy ([ddccae0](https://github.com/spiritledsoftware/bottomless/commit/ddccae07211ebbb47401df4b32380ba7f1d42c65))

## [0.1.1](https://github.com/spiritledsoftware/bottomless/compare/v0.1.0...v0.1.1) (2026-12-12)


### Bug Fixes

* **cli:** embed resolved --config-dir in service templates ([#49](https://github.com/spiritledsoftware/bottomless/issues/49)) ([#53](https://github.com/spiritledsoftware/bottomless/issues/53)) ([8ccb842](https://github.com/spiritledsoftware/bottomless/commit/8ccb8429d0dbf9f50e5a0f0eb872eb752b00a64c))
* **core:** avoid leaving untracked clean chunk files on pin_sync_gen mismatch ([#48](https://github.com/spiritledsoftware/bottomless/issues/48)) ([#60](https://github.com/spiritledsoftware/bottomless/issues/60)) ([bd7e392](https://github.com/spiritledsoftware/bottomless/commit/bd7e3926b4262a2104519b67a6527edcd8f3d11f))
* **core:** guard base chunks against concurrent eviction during sealing ([#45](https://github.com/spiritledsoftware/bottomless/issues/45)) ([#57](https://github.com/spiritledsoftware/bottomless/issues/57)) ([4575a55](https://github.com/spiritledsoftware/bottomless/commit/4575a55a5bdf42dc241f53c8cab0d4453d370be2))
* **core:** keep crash recovery offline-safe for staged files with evicted chunks ([#44](https://github.com/spiritledsoftware/bottomless/issues/44)) ([#58](https://github.com/spiritledsoftware/bottomless/issues/58)) ([7680f9a](https://github.com/spiritledsoftware/bottomless/commit/7680f9a9593e3356be1dc0e5d6c5c17718b8e717))
* **core:** prevent tight-budget seal ENOSPC livelock and preserve FastCDC VfsError ([#46](https://github.com/spiritledsoftware/bottomless/issues/46)) ([#59](https://github.com/spiritledsoftware/bottomless/issues/59)) ([5b2ae96](https://github.com/spiritledsoftware/bottomless/commit/5b2ae96e629c2feab7e897ebb67c83729f2d9e50))
* **core:** reconcile StageMeta with working file on crash recovery ([#43](https://github.com/spiritledsoftware/bottomless/issues/43)) ([#54](https://github.com/spiritledsoftware/bottomless/issues/54)) ([10728a6](https://github.com/spiritledsoftware/bottomless/commit/10728a6a305b6396ed2eb84053f0eda557c91737))
* **core:** use IMMEDIATE local.db transactions and handle hook errors ([#47](https://github.com/spiritledsoftware/bottomless/issues/47)) ([#56](https://github.com/spiritledsoftware/bottomless/issues/56)) ([040371a](https://github.com/spiritledsoftware/bottomless/commit/040371a4ffa2f11f363ada98269f031fae851d33))

## 0.1.0 (2026-12-11)


### Features

* add release-please pipeline, OSS docs, and Astro/Alchemy site ([#39](https://github.com/spiritledsoftware/bottomless/issues/39)) ([dfbd9e4](https://github.com/spiritledsoftware/bottomless/commit/dfbd9e48c883c19cdbc96f07b8278cf428415faf))
* **macos:** add native FSKit V3 .appex adapter, C-ABI FFI, CLI integration, and ADRs 0010-0011 ([#38](https://github.com/spiritledsoftware/bottomless/issues/38)) ([6e93c30](https://github.com/spiritledsoftware/bottomless/commit/6e93c30b590ce66f6547dcacea94a732b282a49a))


### Bug Fixes

* **macos:** instant Time Machine xattr, RENAME_EXCL/NOREPLACE, and safe runtime drop ([#35](https://github.com/spiritledsoftware/bottomless/issues/35)) ([119e961](https://github.com/spiritledsoftware/bottomless/commit/119e961548a1f73757686cb14ecfb7f756c2fb99))


### Performance

* near-native FUSE, parallel bpack/sealing, RAM chunk cache, direct GDrive v3 & coalesced hydration ([#37](https://github.com/spiritledsoftware/bottomless/issues/37)) ([4c452c1](https://github.com/spiritledsoftware/bottomless/commit/4c452c160226ae006323c58629d5cce7a97996d4))


### Documentation

* add agent workflow docs, glossary, and architecture decisions ([add95e7](https://github.com/spiritledsoftware/bottomless/commit/add95e762b8984b5d640f0b05fa4725de7af7771))
* add v1 system design, research notes, and adrs ([cf67222](https://github.com/spiritledsoftware/bottomless/commit/cf6722270a9c72ee17176beccaf14ae64cacbf28))
