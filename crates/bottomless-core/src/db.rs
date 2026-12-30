//! SQLite initialization and schemas for `meta.db` and `local.db` (DESIGN.md §3).

use std::ffi::{c_int, c_void};
use std::path::Path;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, ffi, params};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::{FORMAT_VERSION, VolumeId};
use crate::vfs::{CasePolicy, InodeFlags, NodeKind, ROOT_INODE, fold_filename};

/// Filename of the normal, deletable Spotlight opt-out marker seeded at root by default.
pub const SPOTLIGHT_MARKER_NAME: &str = ".metadata_never_index";

/// Storage kind stored in `inodes.committed_storage_kind`.
pub const STORAGE_KIND_INLINE: i64 = 0;

/// Storage kind for chunked (`> 4 KiB`) files in `inodes.committed_storage_kind`.
pub const STORAGE_KIND_CHUNKS: i64 = 1;

/// Errors initializing or opening SQLite metadata databases.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("SQLITE_FCNTL_PERSIST_WAL failed with sqlite error code {0}")]
    PersistWalFailed(c_int),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

const META_DB_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS volume_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    volume_id TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    case_policy TEXT NOT NULL CHECK (case_policy IN ('sensitive', 'insensitive')),
    next_inode INTEGER NOT NULL,
    next_dentry_cookie INTEGER NOT NULL,
    created_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inodes (
    inode INTEGER PRIMARY KEY,
    kind INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    nlink INTEGER NOT NULL,
    size INTEGER NOT NULL,
    committed_size INTEGER NOT NULL,
    committed_mtime_ns INTEGER NOT NULL,
    committed_storage_kind INTEGER NOT NULL,
    ever_committed INTEGER NOT NULL,
    has_pending INTEGER NOT NULL,
    pending_size INTEGER NOT NULL,
    pending_mtime_ns INTEGER NOT NULL,
    pending_generation INTEGER NOT NULL,
    write_generation INTEGER NOT NULL,
    atime_ns INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    crtime_ns INTEGER NOT NULL,
    flags INTEGER NOT NULL,
    pin_count INTEGER NOT NULL,
    generation INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dentries (
    cookie INTEGER PRIMARY KEY,
    parent_inode INTEGER NOT NULL,
    name TEXT NOT NULL,
    name_folded TEXT NOT NULL,
    child_inode INTEGER NOT NULL,
    child_kind INTEGER NOT NULL,
    UNIQUE (parent_inode, name_folded)
);

CREATE INDEX IF NOT EXISTS idx_dentries_parent_cookie
    ON dentries (parent_inode, cookie);
CREATE INDEX IF NOT EXISTS idx_dentries_child
    ON dentries (child_inode);

CREATE TABLE IF NOT EXISTS inline_payloads (
    inode INTEGER PRIMARY KEY,
    data BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS symlinks (
    inode INTEGER PRIMARY KEY,
    target BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS xattrs (
    inode INTEGER NOT NULL,
    name TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (inode, name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS file_extents (
    inode INTEGER NOT NULL,
    logical_offset INTEGER NOT NULL,
    length INTEGER NOT NULL,
    chunk_id BLOB,
    chunk_offset INTEGER NOT NULL,
    PRIMARY KEY (inode, logical_offset)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_file_extents_chunk
    ON file_extents (chunk_id);

CREATE TABLE IF NOT EXISTS pending_file_extents (
    inode INTEGER NOT NULL,
    pending_generation INTEGER NOT NULL,
    logical_offset INTEGER NOT NULL,
    length INTEGER NOT NULL,
    chunk_id BLOB,
    chunk_offset INTEGER NOT NULL,
    PRIMARY KEY (inode, pending_generation, logical_offset)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_pending_extents_chunk
    ON pending_file_extents (chunk_id);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id BLOB PRIMARY KEY,
    raw_len INTEGER NOT NULL,
    refcount INTEGER NOT NULL,
    pinned_refcount INTEGER NOT NULL,
    pack_id BLOB,
    pack_offset INTEGER,
    pack_enc_len INTEGER,
    compression INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_chunks_dirty
    ON chunks (chunk_id) WHERE pack_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_chunks_packed
    ON chunks (pack_id) WHERE pack_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_chunks_pack_offset
    ON chunks (pack_id, pack_offset) WHERE pack_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS packs (
    pack_id BLOB PRIMARY KEY,
    created_epoch INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    payload_raw_bytes INTEGER NOT NULL,
    live_raw_bytes INTEGER NOT NULL,
    live_chunks INTEGER NOT NULL,
    state INTEGER NOT NULL,
    created_at_ns INTEGER NOT NULL,
    cutover_commit_ns INTEGER,
    grace_until_ns INTEGER
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_packs_state_grace
    ON packs (state, grace_until_ns);
CREATE INDEX IF NOT EXISTS idx_packs_state_created
    ON packs (state, created_at_ns);

CREATE TABLE IF NOT EXISTS pins (
    inode INTEGER PRIMARY KEY,
    created_at_ns INTEGER NOT NULL,
    original_path TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_pin_propagations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root_inode INTEGER NOT NULL,
    delta INTEGER NOT NULL,
    last_cookie INTEGER NOT NULL DEFAULT 0,
    max_cookie INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_pending_pin_propagations_root
    ON pending_pin_propagations (root_inode);
CREATE INDEX IF NOT EXISTS idx_inodes_unlinked
    ON inodes (inode) WHERE nlink = 0;
"#;

/// Additive indexes applied to existing `meta.db` files on open (OPT-50).
const META_DB_ADDITIVE_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS idx_file_extents_chunk
    ON file_extents (chunk_id);
CREATE INDEX IF NOT EXISTS idx_pending_pin_propagations_root
    ON pending_pin_propagations (root_inode);
CREATE INDEX IF NOT EXISTS idx_chunks_pack_offset
    ON chunks (pack_id, pack_offset) WHERE pack_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_packs_state_created
    ON packs (state, created_at_ns);
CREATE INDEX IF NOT EXISTS idx_inodes_unlinked
    ON inodes (inode) WHERE nlink = 0;
"#;

const LOCAL_DB_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS local_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    lease_epoch INTEGER NOT NULL,
    lease_holder_id TEXT NOT NULL,
    lease_verified_at_ns INTEGER NOT NULL,
    lease_fenced INTEGER NOT NULL,
    needs_full_snapshot INTEGER NOT NULL,
    active_snap_gen INTEGER NOT NULL,
    last_shipped_bwal_seq INTEGER NOT NULL,
    last_shipped_frame INTEGER NOT NULL,
    last_shipped_wal_salt1 INTEGER NOT NULL,
    last_shipped_wal_salt2 INTEGER NOT NULL,
    pin_sync_gen INTEGER NOT NULL,
    last_checkpoint_ts_ns INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS local_chunks (
    chunk_id BLOB PRIMARY KEY,
    disk_bytes INTEGER NOT NULL,
    state INTEGER NOT NULL,
    is_pinned INTEGER NOT NULL,
    last_access_ns INTEGER NOT NULL,
    dirty_since_ns INTEGER,
    hint_parent_inode INTEGER NOT NULL DEFAULT 0,
    hint_inode INTEGER NOT NULL DEFAULT 0,
    hint_logical_offset INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_local_chunks_evict
    ON local_chunks (last_access_ns, chunk_id) WHERE state = 0 AND is_pinned = 0;

CREATE TABLE IF NOT EXISTS active_write_files (
    inode INTEGER PRIMARY KEY,
    rel_path TEXT NOT NULL,
    dirty_since_ns INTEGER NOT NULL,
    stage_meta TEXT
);
"#;

const RETAINED_SNAPSHOT_PACKS_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS retained_snapshot_packs (
    epoch INTEGER NOT NULL,
    holder_id TEXT NOT NULL,
    snap_gen INTEGER NOT NULL,
    bwal_seq INTEGER NOT NULL,
    bsnap_blake3_hex TEXT NOT NULL,
    page_size INTEGER NOT NULL DEFAULT 0,
    first_frame INTEGER NOT NULL DEFAULT 0,
    last_frame INTEGER NOT NULL DEFAULT 0,
    wal_salt1 INTEGER NOT NULL DEFAULT 0,
    wal_salt2 INTEGER NOT NULL DEFAULT 0,
    pack_ids BLOB NOT NULL,
    PRIMARY KEY (epoch, holder_id, snap_gen, bwal_seq)
) WITHOUT ROWID;
"#;

const GDRIVE_CACHE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS gdrive_path_cache (
    scope TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    file_id TEXT NOT NULL,
    is_folder INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL,
    PRIMARY KEY (scope, rel_path, file_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_gdrive_path_cache_file_id
    ON gdrive_path_cache (scope, file_id);

CREATE INDEX IF NOT EXISTS idx_gdrive_path_cache_lru
    ON gdrive_path_cache (scope, is_folder, updated_at_ns DESC);

CREATE TABLE IF NOT EXISTS gdrive_change_state (
    scope TEXT NOT NULL PRIMARY KEY,
    page_token TEXT NOT NULL,
    mydrive_root_id TEXT NOT NULL DEFAULT '',
    root_ancestors_json TEXT NOT NULL DEFAULT '[]',
    updated_at_ns INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS gdrive_token_cache (
    scope TEXT NOT NULL PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    updated_at_ns INTEGER NOT NULL
) WITHOUT ROWID;
"#;

/// Enable `SQLITE_FCNTL_PERSIST_WAL = 1` on `main` so closing SQLite never
/// silently checkpoints and unlinks `meta.db-wal` on offline unmount.
pub fn enable_persist_wal(conn: &Connection) -> Result<(), DbError> {
    let mut persist: c_int = 1;
    // SAFETY: `conn.handle()` returns a valid `sqlite3*` for the lifetime of `conn`,
    // `c"main"` is a NUL-terminated static C string, and `persist` is a valid `c_int`.
    let rc = unsafe {
        ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&raw mut persist).cast::<c_void>(),
        )
    };
    if rc != ffi::SQLITE_OK {
        return Err(DbError::PersistWalFailed(rc));
    }
    Ok(())
}

/// Query the current `SQLITE_FCNTL_PERSIST_WAL` setting on `main`.
pub fn query_persist_wal(conn: &Connection) -> Result<bool, DbError> {
    let mut value: c_int = -1;
    // SAFETY: passing a negative value to `SQLITE_FCNTL_PERSIST_WAL` queries
    // the current flag and writes it back into `value`.
    let rc = unsafe {
        ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&raw mut value).cast::<c_void>(),
        )
    };
    if rc != ffi::SQLITE_OK {
        return Err(DbError::PersistWalFailed(rc));
    }
    Ok(value == 1)
}

/// Open `meta.db` with the required WAL, autocheckpoint, cache/mmap, foreign-key,
/// and `SQLITE_FCNTL_PERSIST_WAL` settings per DESIGN.md §3.3.
pub fn open_meta_db(path: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -65536;
         PRAGMA mmap_size = 268435456;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = OFF;",
    )?;
    enable_persist_wal(&conn)?;
    migrate_meta_db(&conn)?;
    Ok(conn)
}

/// Apply additive schema migrations to an existing `meta.db` if needed.
fn migrate_meta_db(conn: &Connection) -> Result<(), DbError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pending_pin_propagations')",
        [],
        |r| r.get(0),
    )?;
    if !table_exists {
        return Ok(());
    }
    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(pending_pin_propagations)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    if !cols.iter().any(|c| c == "last_cookie") {
        conn.execute(
            "ALTER TABLE pending_pin_propagations ADD COLUMN last_cookie INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "max_cookie") {
        conn.execute(
            "ALTER TABLE pending_pin_propagations ADD COLUMN max_cookie INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    conn.execute_batch(META_DB_ADDITIVE_INDEXES)?;
    Ok(())
}

/// Open `local.db` with WAL mode and `PRAGMA synchronous = FULL`.
pub fn open_local_db(path: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA page_size = 4096;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA cache_size = -16384;
         PRAGMA mmap_size = 67108864;
         PRAGMA temp_store = MEMORY;",
    )?;
    migrate_local_db(&conn)?;
    Ok(conn)
}

fn ensure_gdrive_cache_schema(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(GDRIVE_CACHE_SCHEMA)?;
    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(gdrive_change_state)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    if !cols.iter().any(|c| c == "mydrive_root_id") {
        conn.execute(
            "ALTER TABLE gdrive_change_state ADD COLUMN mydrive_root_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "root_ancestors_json") {
        conn.execute(
            "ALTER TABLE gdrive_change_state ADD COLUMN root_ancestors_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    Ok(())
}

/// Open an existing initialized `local.db` with WAL mode and `PRAGMA synchronous = NORMAL` for
/// rebuildable caches (such as the Google Drive path-to-ID cache), ensuring the cache tables exist
/// without creating a partial `local.db` and without contending with crash-durable `local_state`
/// (`PRAGMA synchronous = FULL`) transactions.
pub(crate) fn open_local_db_normal(path: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -4096;
         PRAGMA temp_store = MEMORY;",
    )?;
    let has_local_state: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_state')",
        [],
        |r| r.get(0),
    )?;
    if !has_local_state {
        return Err(DbError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "local.db is not initialized (missing local_state table)",
        )));
    }
    ensure_gdrive_cache_schema(&conn)?;
    Ok(conn)
}

/// Apply additive schema migrations to an existing `local.db` if needed.
fn migrate_local_db(conn: &Connection) -> Result<(), DbError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_state')",
        [],
        |r| r.get(0),
    )?;
    if table_exists {
        let has_last_checkpoint: bool = conn
            .prepare("PRAGMA table_info(local_state)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|col| col == "last_checkpoint_ts_ns");
        if !has_last_checkpoint {
            conn.execute(
                "ALTER TABLE local_state ADD COLUMN last_checkpoint_ts_ns INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        ensure_gdrive_cache_schema(conn)?;
        conn.execute_batch(RETAINED_SNAPSHOT_PACKS_SCHEMA)?;
        let has_first_frame: bool = conn
            .prepare("PRAGMA table_info(retained_snapshot_packs)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|col| col == "first_frame");
        if !has_first_frame {
            conn.execute(
                "ALTER TABLE retained_snapshot_packs ADD COLUMN first_frame INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
    }

    let local_chunks_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_chunks')",
        [],
        |r| r.get(0),
    )?;
    if local_chunks_exists {
        let local_chunk_cols: Vec<String> = conn
            .prepare("PRAGMA table_info(local_chunks)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        for col in ["hint_parent_inode", "hint_inode", "hint_logical_offset"] {
            if !local_chunk_cols.iter().any(|c| c == col) {
                conn.execute(
                    &format!(
                        "ALTER TABLE local_chunks ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0"
                    ),
                    [],
                )?;
            }
        }

        let evict_idx_cols: Vec<String> = conn
            .prepare("PRAGMA index_info(idx_local_chunks_evict)")?
            .query_map([], |r| r.get::<_, String>(2))?
            .filter_map(Result::ok)
            .collect();
        if evict_idx_cols.as_slice() != ["last_access_ns", "chunk_id"] {
            conn.execute_batch(
                "DROP INDEX IF EXISTS idx_local_chunks_evict;
                 CREATE INDEX IF NOT EXISTS idx_local_chunks_evict
                     ON local_chunks (last_access_ns, chunk_id) WHERE state = 0 AND is_pinned = 0;",
            )?;
        }
    }
    Ok(())
}

/// Initialize a fresh `meta.db` with schema, root inode `1`, and optional
/// normal deletable `.metadata_never_index` file.
pub fn init_meta_db(
    path: &Path,
    volume_id: VolumeId,
    case_policy: CasePolicy,
    now_ns: i64,
    allow_spotlight: bool,
) -> Result<Connection, DbError> {
    let mut conn = open_meta_db(path)?;
    conn.execute_batch(META_DB_SCHEMA)?;

    let tx = conn.transaction()?;
    let (next_inode, next_dentry_cookie) = if allow_spotlight {
        (2i64, 1i64)
    } else {
        (3i64, 2i64)
    };

    tx.execute(
        "INSERT INTO volume_meta (id, volume_id, format_version, case_policy, next_inode, next_dentry_cookie, created_at_ns)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            volume_id.to_string(),
            i64::from(FORMAT_VERSION),
            case_policy.as_str(),
            next_inode,
            next_dentry_cookie,
            now_ns,
        ],
    )?;

    // Root directory inode 1
    tx.execute(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, 0, 0, 2, 0,
            0, ?4, ?5, 1,
            0, 0, 0, 0, 0,
            ?4, ?4, ?4, ?4, ?6, 0, 1
        )",
        params![
            ROOT_INODE.0 as i64,
            NodeKind::Directory.as_db_i64(),
            0o755i64,
            now_ns,
            STORAGE_KIND_INLINE,
            i64::from(InodeFlags::NONE.bits()),
        ],
    )?;

    if !allow_spotlight {
        let marker_inode = 2i64;
        let marker_cookie = 1i64;
        let folded = fold_filename(SPOTLIGHT_MARKER_NAME, case_policy);

        tx.execute(
            "INSERT INTO inodes (
                inode, kind, mode, uid, gid, nlink, size,
                committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
                has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
                atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
            ) VALUES (
                ?1, ?2, ?3, 0, 0, 1, 0,
                0, ?4, ?5, 1,
                0, 0, 0, 0, 0,
                ?4, ?4, ?4, ?4, ?6, 0, 1
            )",
            params![
                marker_inode,
                NodeKind::RegularFile.as_db_i64(),
                0o644i64,
                now_ns,
                STORAGE_KIND_INLINE,
                i64::from(InodeFlags::NONE.bits()),
            ],
        )?;

        tx.execute(
            "INSERT INTO inline_payloads (inode, data) VALUES (?1, ?2)",
            params![marker_inode, &[] as &[u8]],
        )?;

        tx.execute(
            "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                marker_cookie,
                ROOT_INODE.0 as i64,
                SPOTLIGHT_MARKER_NAME,
                folded,
                marker_inode,
                NodeKind::RegularFile.as_db_i64(),
            ],
        )?;
    }

    tx.commit()?;
    Ok(conn)
}

/// Initialize a fresh `local.db` with schema and epoch-1 Lease metadata.
pub fn init_local_db(path: &Path, holder_id: Uuid, now_ns: i64) -> Result<Connection, DbError> {
    let mut conn = open_local_db(path)?;
    conn.execute_batch(LOCAL_DB_SCHEMA)?;
    ensure_gdrive_cache_schema(&conn)?;
    conn.execute_batch(RETAINED_SNAPSHOT_PACKS_SCHEMA)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO local_state (
            id, lease_epoch, lease_holder_id, lease_verified_at_ns, lease_fenced,
            needs_full_snapshot, active_snap_gen, last_shipped_bwal_seq,
            last_shipped_frame, last_shipped_wal_salt1, last_shipped_wal_salt2, pin_sync_gen,
            last_checkpoint_ts_ns
        ) VALUES (1, 1, ?1, ?2, 0, 1, 0, 0, 0, 0, 0, 0, 0)",
        params![holder_id.to_string(), now_ns],
    )?;
    tx.commit()?;
    Ok(conn)
}

/// Open `local.db`, creating its schema and default `local_state` row if missing.
pub fn ensure_local_db(path: &Path, now_ns: i64) -> Result<Connection, DbError> {
    let mut conn = open_local_db(path)?;
    conn.execute_batch(LOCAL_DB_SCHEMA)?;
    ensure_gdrive_cache_schema(&conn)?;
    conn.execute_batch(RETAINED_SNAPSHOT_PACKS_SCHEMA)?;
    // Migrate pre-existing local.db tables that predate `active_write_files.stage_meta`.
    let has_stage_meta: bool = conn
        .prepare("PRAGMA table_info(active_write_files)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|col| col == "stage_meta");
    if !has_stage_meta {
        conn.execute(
            "ALTER TABLE active_write_files ADD COLUMN stage_meta TEXT",
            [],
        )?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT OR IGNORE INTO local_state (
            id, lease_epoch, lease_holder_id, lease_verified_at_ns, lease_fenced,
            needs_full_snapshot, active_snap_gen, last_shipped_bwal_seq,
            last_shipped_frame, last_shipped_wal_salt1, last_shipped_wal_salt2, pin_sync_gen,
            last_checkpoint_ts_ns
        ) VALUES (1, 1, ?1, ?2, 0, 1, 0, 0, 0, 0, 0, 0, 0)",
        params![Uuid::new_v4().to_string(), now_ns],
    )?;
    tx.commit()?;
    Ok(conn)
}

/// Strictly read-only lookup of `volume_meta.volume_id` from `<data_dir>/meta.db`.
///
/// Attempts SQLite `mode=ro&immutable=1` first so probing never creates `-wal`/`-shm`
/// sidecars or acquires write locks (ADR-0011), falling back to a plain `SQLITE_OPEN_READ_ONLY`
/// connection only when `volume_meta` has not yet been checkpointed out of `meta.db-wal`.
pub fn read_volume_id_readonly(data_dir: &Path) -> Result<VolumeId, DbError> {
    let meta_path = data_dir.join("meta.db");
    let query_volume_id = |conn: &Connection| -> Result<VolumeId, DbError> {
        let raw: String =
            conn.query_row("SELECT volume_id FROM volume_meta WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        raw.parse::<VolumeId>()
            .map_err(|e| DbError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
    };

    if let Some(path_str) = meta_path.to_str() {
        let mut encoded = String::with_capacity(path_str.len() + 32);
        encoded.push_str("file:");
        for ch in path_str.chars() {
            match ch {
                '?' => encoded.push_str("%3F"),
                '#' => encoded.push_str("%23"),
                '%' => encoded.push_str("%25"),
                _ => encoded.push(ch),
            }
        }
        encoded.push_str("?mode=ro&immutable=1");
        if let Ok(conn) = Connection::open_with_flags(
            &encoded,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) && let Ok(vol_id) = query_volume_id(&conn)
        {
            return Ok(vol_id);
        }
    }

    let conn = Connection::open_with_flags(
        &meta_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 1000;");
    query_volume_id(&conn)
}
