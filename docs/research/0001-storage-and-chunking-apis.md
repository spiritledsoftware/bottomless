# Storage & Chunking APIs Research

## 1. `fastcdc` Crate (Latest v3.x)

- **Latest v3.x version:** `3.2.1` (released `2025-04-20`; newer major versions `4.0.0`, `4.0.1`, and `5.0.0` also exist on crates.io).
  - Source: [crates.io API `fastcdc`](https://crates.io/api/v1/crates/fastcdc), [GitHub tag `3.2.1`](https://github.com/nlfiedler/fastcdc-rs/tree/3.2.1)
- **`v2020::StreamCDC` API signature:**
  - Struct: `pub struct StreamCDC<R: Read>`
  - Constructors:
    - `pub fn new(source: R, min_size: u32, avg_size: u32, max_size: u32) -> Self` (defaults to `Normalization::Level1`, seed `0`)
    - `pub fn with_level(source: R, min_size: u32, avg_size: u32, max_size: u32, level: Normalization) -> Self` (seed `0`)
    - `pub fn with_level_and_seed(source: R, min_size: u32, avg_size: u32, max_size: u32, level: Normalization, seed: u64) -> Self`
  - Iteration: `impl<R: Read> Iterator for StreamCDC<R>` with `type Item = Result<ChunkData, Error>`
  - Source: [`src/v2020/mod.rs` (`3.2.1`)](https://raw.githubusercontent.com/nlfiedler/fastcdc-rs/3.2.1/src/v2020/mod.rs)
- **`Normalization` enum variants:**
  - `Normalization::Level0` (`bits() -> 0`): No chunk size normalization; widest range of chunk sizes.
  - `Normalization::Level1` (`bits() -> 1`): Default for `StreamCDC::new` / `FastCDC::new`; fewer chunks outside the desired range.
  - `Normalization::Level2` (`bits() -> 2`): Most chunks are of the desired size.
  - `Normalization::Level3` (`bits() -> 3`): Nearly all chunks are the desired size.
  - Source: [`src/v2020/mod.rs` (`3.2.1`)](https://raw.githubusercontent.com/nlfiedler/fastcdc-rs/3.2.1/src/v2020/mod.rs)
- **Size bounds / constants enforced by `v2020`:**
  - `pub const MINIMUM_MIN: u32 = 64;`
  - `pub const MINIMUM_MAX: u32 = 1_048_576;` (1 MiB)
  - `pub const AVERAGE_MIN: u32 = 256;`
  - `pub const AVERAGE_MAX: u32 = 4_194_304;` (4 MiB)
  - `pub const MAXIMUM_MIN: u32 = 1024;` (1 KiB)
  - `pub const MAXIMUM_MAX: u32 = 16_777_216;` (16 MiB)
  - `StreamCDC::with_level_and_seed` (and `FastCDC::with_level_and_seed`) enforces all six bounds via `assert!` at construction time.
  - Source: [`src/v2020/mod.rs` (`3.2.1`)](https://raw.githubusercontent.com/nlfiedler/fastcdc-rs/3.2.1/src/v2020/mod.rs)

---

## 2. Apache OpenDAL `services-gdrive` (`opendal` Latest `0.5x`)

- **Latest `0.5x` version:** `0.59.5` (released `2026-10-18`; `0.60.0` was released `2026-12-08`).
  - Source: [crates.io API `opendal`](https://crates.io/api/v1/crates/opendal)
- **Conditional writes (`Capability`):**
  - `opendal::services::Gdrive` does **not** support conditional writes (`write_with(...).if_match(...)` / `if_not_exists(true)`).
  - In `GdriveBuilder::build`, `Capability` sets `write: true` and uses `..Default::default()`, leaving both `write_with_if_match` and `write_with_if_not_exists` as `false`.
  - Source: [`core/services/gdrive/src/backend.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/backend.rs)
- **Internal `path -> file_id` cache:**
  - **Yes.** `GdriveCore` maintains `path_index: GdrivePathIndex<GdrivePathQuery>`, an in-memory `Mutex<GdrivePathIndexState>` (`HashMap<String, String>`) mapping canonical paths (`dir/` for directories) to Google Drive file IDs, with `upsert_file`, `upsert_dir`, `invalidate_file`, `invalidate_dir`, `refresh_path` (invalidates path + ancestor chain), and `ensure_dir` (deduplicated via `asyncband::singleflight::Group`).
  - `GdriveCore` also maintains `recent_entries: Mutex<GdriveRecentState>` with a 15-second TTL (`Duration::from_secs(15)`) and tombstones for read-after-write consistency across `list` and `stat`.
  - Source: [`core/services/gdrive/src/core.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/core.rs), [`core/services/gdrive/src/path_index.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/path_index.rs)
- **OAuth2 `refresh_token` renewal:**
  - `GdriveConfig` fields: `root`, `access_token`, `refresh_token`, `client_id`, `client_secret`.
  - Validation in `GdriveBuilder::build`: `access_token` and `refresh_token` are mutually exclusive (`ConfigInvalid` if both or neither are set); setting `refresh_token` requires both `client_id` and `client_secret`.
  - Renewal in `GdriveSigner::sign`: caches `access_token` and `expires_in: Timestamp`. If `!self.access_token.is_empty() && self.expires_in > Timestamp::now()`, it reuses the cached `Bearer` token; otherwise it `POST`s to `https://oauth2.googleapis.com/token?refresh_token={}&client_id={}&client_secret={}&grant_type=refresh_token` (`Content-Length: 0`), parses `GdriveTokenResponse { access_token, expires_in }`, and sets `self.expires_in = Timestamp::now() + Duration::from_secs(token.expires_in) - Duration::from_secs(120)` (refreshes **120 seconds before expiry**).
  - Source: [`core/services/gdrive/src/config.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/config.rs), [`core/services/gdrive/src/backend.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/backend.rs), [`core/services/gdrive/src/core.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/core.rs)
- **Handling Google Drive duplicate filenames in a folder:**
  - Path resolution (`GdrivePathQuery::query`): queries `https://www.googleapis.com/drive/v3/files` with `q = "name = '<escaped>' and '<parent_id>' in parents and trashed = false"` (plus `mimeType = 'application/vnd.google-apps.folder'` for trailing `/`), `orderBy=modifiedTime desc,createdTime desc`, and `pageSize=1`, then picks `meta.files.first()` — i.e., **the most recently modified (then created) non-trashed match wins**.
  - Writes (`GdriveWriter::write_once`): resolves `path` to a `file_id` first and overwrites that `file_id` in-place via `PATCH` (`gdrive_upload_overwrite_simple_request`) if found, rather than creating a second file with the same name (though concurrent creates before resolution can still produce duplicates in Drive).
  - Listing (`GdriveLister`): tracks `emitted_paths: Mutex<HashSet<String>>` and only emits the first entry seen per path.
  - Source: [`core/services/gdrive/src/core.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/core.rs), [`core/services/gdrive/src/writer.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/writer.rs), [`core/services/gdrive/src/lister.rs` (`v0.59.5`)](https://raw.githubusercontent.com/apache/opendal/v0.59.5/core/services/gdrive/src/lister.rs)

---

## 3. Backblaze B2 S3-Compatible API (`If-Match` / `If-None-Match`)

- **Support status:** **Not supported.** Backblaze B2's S3-compatible API does not support `If-Match` or `If-None-Match` conditional `PUT` headers.
- **Documented `PutObject` headers & runtime behavior:**
  - Backblaze's official `S3 Put Object` (`PUT https://s3.<your-region>.backblazeb2.com/<your-bucket-name>/<your-key>`) API reference lists supported request headers (`Cache-Control`, `Content-*`, `Expires`, `x-amz-acl`, `x-amz-expected-bucket-owner`, `x-amz-object-lock-*`, `x-amz-server-side-encryption*`) and does **not** include `If-Match` or `If-None-Match`.
  - Sending `If-None-Match` (e.g., `If-None-Match: *`) to Backblaze B2's S3-compatible endpoint returns HTTP `501 Not Implemented` (`NotImplemented`: *"A header you provided implies functionality that is not implemented"*).
  - Sources: [Backblaze B2 S3 Put Object API Docs](https://www.backblaze.com/apidocs/s3-put-object), [Backblaze B2 S3-Compatible API Docs](https://www.backblaze.com/docs/cloud-storage-s3-compatible-api), [ClickHouse `If-None-Match` on Backblaze B2 issue](https://github.com/ClickHouse/ClickHouse/issues)
