# Changelog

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
