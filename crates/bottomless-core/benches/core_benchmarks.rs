use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bottomless_core::bpack::{
    PackId, decode_chunk_record, decode_chunk_records_parallel, encode_pack,
};
use bottomless_core::chunker::chunk_bytes;
use bottomless_core::clock::SystemClock;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::evictor::Evictor;
use bottomless_core::ipc::{IpcClient, IpcRequest, IpcServer, StatusReport, VolumeIpcHandler};
use bottomless_core::local_cache::{ChunkSyncMode, LocalCache};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::metrics::VolumeMetrics;
use bottomless_core::remote::{
    PriorityHttpTransport, PriorityLimiterConfig, QuotaCostModel, RemoteLane, with_remote_lane,
};
use bottomless_core::replicator::{encode_bsnap_from_file, encode_bwal, parse_sqlite_wal};
use bottomless_core::space_manager::{SpaceManager, SpaceManagerConfig};
use bottomless_core::staging::StagedFile;
use bottomless_core::vfs::{CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use bytes::Bytes;
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use http::{Method, Request, Response, StatusCode};
use opendal::{Buffer, HttpBody, HttpTransport, HttpTransporter};
use tempfile::tempdir;
use uuid::Uuid;

/// Deterministic compressible developer-like payload (structured source lines mixed with
/// pseudo-random identifiers so FastCDC cut points and Zstd level-3 compression behave
/// realistically).
fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    let mut line_no: u64 = 0;
    while out.len() < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let token = (state >> 32) as u32;
        let line = format!(
            "pub fn handler_{line_no:06}(ctx: &Context) -> Result<u64, Error> {{ Ok(ctx.hash({token:#010x})) }}\n"
        );
        let remaining = len - out.len();
        let bytes = line.as_bytes();
        out.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        line_no += 1;
    }
    out
}

fn open_temp_vfs() -> (tempfile::TempDir, Arc<LocalVfs>, VolumeId, VolumeKeys) {
    let tmp = tempdir().expect("create tempdir");
    let data_dir = tmp.path();
    let volume_id = VolumeId::new_v4();
    let master_key = MasterKey::from_bytes([0x24u8; 32]);
    let keys = VolumeKeys::derive(&master_key, &volume_id);
    let clock = Arc::new(SystemClock::new());
    let now_ns = 1_700_000_000_000_000_000i64;

    init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        now_ns,
        true,
    )
    .expect("init_meta_db");
    init_local_db(&data_dir.join("local.db"), Uuid::new_v4(), now_ns).expect("init_local_db");

    let vfs =
        Arc::new(LocalVfs::open_with_keys(data_dir, keys.clone(), clock).expect("open LocalVfs"));
    (tmp, vfs, volume_id, keys)
}

fn bench_fastcdc_chunking(c: &mut Criterion) {
    let mut group = c.benchmark_group("fastcdc_chunking");
    for &size_mib in &[1usize, 4usize] {
        let len = size_mib * 1024 * 1024;
        let payload = deterministic_payload(len);
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{size_mib}MiB")),
            &payload,
            |b, data| {
                b.iter(|| {
                    let cuts = chunk_bytes(black_box(data)).expect("FastCDC chunking must succeed");
                    black_box(cuts.len())
                });
            },
        );
    }
    group.finish();
}

fn bench_bpack_encode_and_range_decode(c: &mut Criterion) {
    let volume_id = VolumeId::from_uuid(Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0001));
    let master_key = MasterKey::from_bytes([0x42u8; 32]);
    let keys = VolumeKeys::derive(&master_key, &volume_id);

    // Build a 4 MiB payload sliced into canonical FastCDC Chunks.
    let payload = deterministic_payload(4 * 1024 * 1024);
    let cuts = chunk_bytes(&payload).expect("FastCDC chunking must succeed");
    let chunk_slices: Vec<_> = cuts
        .iter()
        .map(|cut| {
            let start = cut.offset as usize;
            let slice = &payload[start..start + cut.length];
            let chunk_id = keys.chunk_id(slice);
            (chunk_id, slice)
        })
        .collect();
    let total_raw_bytes: u64 = chunk_slices.iter().map(|(_, s)| s.len() as u64).sum();

    let mut group = c.benchmark_group("bpack_encode_and_range_decode");

    group.throughput(Throughput::Bytes(total_raw_bytes));
    group.bench_function("encode_pack_4MiB", |b| {
        b.iter(|| {
            let pack_id = PackId::new_v7();
            let encoded =
                encode_pack(&keys, pack_id, black_box(&chunk_slices)).expect("encode_pack");
            black_box(encoded.bytes.len())
        });
    });

    // Pre-encode one Pack and benchmark single-Chunk Range-GET decoding.
    let pack_id = PackId::new_v7();
    let encoded = encode_pack(&keys, pack_id, &chunk_slices).expect("encode_pack");
    let target_entry = encoded.entries[0];
    let rec_start = target_entry.pack_offset as usize;
    let rec_end = rec_start + target_entry.pack_enc_len as usize;
    let record_slice = encoded.bytes[rec_start..rec_end].to_vec();

    group.throughput(Throughput::Bytes(u64::from(target_entry.raw_len)));
    group.bench_function("decode_chunk_record_range_get", |b| {
        b.iter(|| {
            let decoded = decode_chunk_record(
                &keys,
                pack_id,
                target_entry.chunk_id,
                target_entry.pack_offset,
                black_box(&record_slice),
            )
            .expect("decode_chunk_record");
            black_box(decoded.len())
        });
    });

    group.finish();
}

fn bench_codec_pool_parallel_decode(c: &mut Criterion) {
    let volume_id = VolumeId::from_uuid(Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0002));
    let master_key = MasterKey::from_bytes([0x55u8; 32]);
    let keys = VolumeKeys::derive(&master_key, &volume_id);

    let payload = deterministic_payload(4 * 1024 * 1024);
    let cuts = chunk_bytes(&payload).expect("FastCDC chunking must succeed");
    let chunk_slices: Vec<_> = cuts
        .iter()
        .map(|cut| {
            let start = cut.offset as usize;
            let slice = &payload[start..start + cut.length];
            (keys.chunk_id(slice), slice)
        })
        .collect();
    let total_raw_bytes: u64 = chunk_slices.iter().map(|(_, s)| s.len() as u64).sum();

    let pack_id = PackId::new_v7();
    let encoded = encode_pack(&keys, pack_id, &chunk_slices).expect("encode_pack");
    let records: Vec<_> = encoded
        .entries
        .iter()
        .map(|e| {
            let start = e.pack_offset as usize;
            let end = start + e.pack_enc_len as usize;
            (e.chunk_id, e.pack_offset, &encoded.bytes[start..end])
        })
        .collect();

    let mut group = c.benchmark_group("codec_pool_parallel_decode");
    group.throughput(Throughput::Bytes(total_raw_bytes));
    group.bench_function("decode_pack_4MiB_parallel", |b| {
        b.iter(|| {
            let decoded =
                decode_chunk_records_parallel(&keys, pack_id, black_box(&records)).expect("decode");
            black_box(decoded.len())
        });
    });
    group.finish();
}

fn bench_hot_cache_lookup_and_getattr(c: &mut Criterion) {
    let (_tmp, vfs, _, _) = open_temp_vfs();
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let dir_attr = vfs
        .mkdir(ROOT_INODE, b"src", 0o755, owner)
        .expect("mkdir src");
    let (file_attr, open_res) = vfs
        .create(
            dir_attr.inode,
            b"lib.rs",
            0o644,
            OpenFlags(OpenFlags::READ.bits() | OpenFlags::WRITE.bits() | OpenFlags::CREATE.bits()),
            owner,
        )
        .expect("create lib.rs");
    vfs.release(open_res.fh).expect("release lib.rs");

    // Populate HotCache (positive + negative dentry) before measuring steady-state hits.
    let _ = vfs.lookup(dir_attr.inode, b"lib.rs").expect("prime lookup");
    let _ = vfs.getattr(file_attr.inode).expect("prime getattr");
    let _ = vfs.lookup(dir_attr.inode, b"missing.rs");

    let mut group = c.benchmark_group("hot_cache_lookup_and_getattr");
    group.throughput(Throughput::Elements(1));

    group.bench_function("lookup_hit", |b| {
        b.iter(|| {
            let attr = vfs
                .lookup(black_box(dir_attr.inode), black_box(b"lib.rs"))
                .expect("lookup");
            black_box(attr.inode)
        });
    });

    group.bench_function("lookup_negative_hit", |b| {
        b.iter(|| {
            let res = vfs.lookup(black_box(dir_attr.inode), black_box(b"missing.rs"));
            black_box(res.is_err())
        });
    });

    group.bench_function("getattr_hit", |b| {
        b.iter(|| {
            let attr = vfs.getattr(black_box(file_attr.inode)).expect("getattr");
            black_box(attr.size)
        });
    });

    group.finish();
}

fn bench_sqlite_wal_commits(c: &mut Criterion) {
    let (_tmp, vfs, _, _) = open_temp_vfs();
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let dir_attr = vfs
        .mkdir(ROOT_INODE, b"wal_bench", 0o755, owner)
        .expect("mkdir wal_bench");
    let seq = AtomicUsize::new(0);

    let mut group = c.benchmark_group("sqlite_wal_commits");
    group.throughput(Throughput::Elements(1));
    group.bench_function("create_and_unlink_inline_file", |b| {
        b.iter(|| {
            let id = seq.fetch_add(1, Ordering::Relaxed);
            let name = format!("f{id:08}.txt");
            let (_, open_res) = vfs
                .create(
                    dir_attr.inode,
                    name.as_bytes(),
                    0o644,
                    OpenFlags(
                        OpenFlags::READ.bits() | OpenFlags::WRITE.bits() | OpenFlags::CREATE.bits(),
                    ),
                    owner,
                )
                .expect("create");
            vfs.write(open_res.fh, 0, b"inline payload for wal commit bench")
                .expect("write");
            vfs.release(open_res.fh).expect("release");
            vfs.unlink(dir_attr.inode, name.as_bytes()).expect("unlink");
        });
    });
    group.finish();
}

fn bench_staging_dirty_ranges(c: &mut Criterion) {
    struct CleanupStaged(StagedFile);
    impl Drop for CleanupStaged {
        fn drop(&mut self) {
            self.0.remove_work_file();
        }
    }

    let tmp = tempdir().expect("tempdir");
    let now_ns = 1_700_000_000_000_000_000i64;
    let local_cache = LocalCache::open(tmp.path(), now_ns).expect("open LocalCache");
    let write_buf = vec![0xABu8; 4096];

    let mut group = c.benchmark_group("staging_dirty_ranges");
    group.throughput(Throughput::Bytes((64 * 4096) as u64));
    group.bench_function("coalesce_64_scattered_4KiB_writes", |b| {
        b.iter_batched(
            || {
                CleanupStaged(
                    StagedFile::create(&local_cache, InodeId(42), 0, Vec::new(), None, now_ns)
                        .expect("create staged file"),
                )
            },
            |mut staged| {
                for i in 0..64u64 {
                    let off = ((i * 17) % 64) * 4096;
                    staged
                        .0
                        .write_at(off, black_box(&write_buf), now_ns)
                        .expect("write_at");
                }
                let dirty = staged.0.dirty_bytes_total();
                (black_box(dirty), staged)
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn bench_local_cache_and_evictor(c: &mut Criterion) {
    let (_tmp, vfs, _, keys) = open_temp_vfs();
    let local_cache = vfs.local_cache().clone();
    let meta = vfs.meta_store().clone();
    let clock = Arc::new(SystemClock::new());
    let now_ns = 1_700_000_000_000_000_000i64;

    let chunk_payload = deterministic_payload(16 * 1024);
    let chunk_id = keys.chunk_id(&chunk_payload);
    local_cache
        .write_dirty_chunks_batch(
            &[(chunk_id, chunk_payload.as_slice())],
            ChunkSyncMode::Barrier,
            now_ns,
        )
        .expect("seed chunk");
    // Prime RAM cache via read_chunk_all.
    let _ = local_cache.read_chunk_all(&chunk_id).expect("prime read");

    let mut group = c.benchmark_group("local_cache_and_evictor");
    group.throughput(Throughput::Bytes(chunk_payload.len() as u64));
    group.bench_function("read_chunk_ram_hit_16KiB", |b| {
        let mut buf = vec![0u8; chunk_payload.len()];
        b.iter(|| {
            local_cache
                .read_chunk_exact(black_box(&chunk_id), 0, black_box(&mut buf))
                .expect("read_chunk_exact");
            black_box(buf[0])
        });
    });

    let space_manager = Arc::new(
        SpaceManager::from_local_cache(
            &local_cache,
            clock.clone(),
            SpaceManagerConfig::for_data_dir(local_cache.data_dir()),
        )
        .expect("SpaceManager"),
    );
    let evictor = Evictor::new(local_cache.clone(), meta, space_manager, clock);
    group.throughput(Throughput::Elements(1));
    group.bench_function("evictor_noop_pass", |b| {
        b.iter(|| {
            let summary = evictor.evict_to_target(u64::MAX).expect("evict_to_target");
            black_box(summary.chunks_evicted)
        });
    });
    group.finish();
}

fn bench_replicator_wal_and_snapshot(c: &mut Criterion) {
    let (tmp, vfs, volume_id, keys) = open_temp_vfs();
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let dir_attr = vfs
        .mkdir(ROOT_INODE, b"rep", 0o755, owner)
        .expect("mkdir rep");
    for i in 0..64u32 {
        let name = format!("item_{i:03}.txt");
        let (_, open_res) = vfs
            .create(
                dir_attr.inode,
                name.as_bytes(),
                0o644,
                OpenFlags(
                    OpenFlags::READ.bits() | OpenFlags::WRITE.bits() | OpenFlags::CREATE.bits(),
                ),
                owner,
            )
            .expect("create");
        vfs.write(open_res.fh, 0, b"replicator benchmark payload")
            .expect("write");
        vfs.release(open_res.fh).expect("release");
    }

    let wal_path = tmp.path().join("meta.db-wal");
    let wal_bytes = std::fs::read(&wal_path).expect("read meta.db-wal");
    let meta_db_path = tmp.path().join("meta.db");
    let holder_id = Uuid::new_v4();

    let mut group = c.benchmark_group("replicator_wal_and_snapshot");
    group.throughput(Throughput::Bytes(wal_bytes.len() as u64));
    group.bench_function("parse_sqlite_wal_and_encode_bwal", |b| {
        b.iter(|| {
            let parsed = parse_sqlite_wal(black_box(&wal_bytes))
                .expect("parse_sqlite_wal")
                .expect("non-empty wal");
            let (encoded, _) = encode_bwal(
                &keys,
                &volume_id,
                1,
                &holder_id,
                1,
                1,
                &parsed.header,
                &parsed.committed_frames,
                parsed.last_commit_db_size,
            )
            .expect("encode_bwal");
            black_box(encoded.len())
        });
    });

    let db_len = std::fs::metadata(&meta_db_path).expect("meta.db len").len();
    group.throughput(Throughput::Bytes(db_len));
    group.bench_function("encode_bsnap_from_file", |b| {
        b.iter(|| {
            let snap = encode_bsnap_from_file(
                black_box(&meta_db_path),
                &keys,
                volume_id,
                1,
                holder_id,
                1,
                1_700_000_000_000_000_000,
            )
            .expect("encode_bsnap_from_file");
            black_box(snap.bsnap_bytes.len())
        });
    });
    group.finish();
}

#[derive(Clone)]
struct BenchDriveTransport {
    calls: Arc<AtomicUsize>,
    fail_every: usize,
}

impl HttpTransport for BenchDriveTransport {
    async fn fetch(&self, _req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let status = if self.fail_every > 0 && n.is_multiple_of(self.fail_every) {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::OK
        };
        let body = HttpBody::new(
            futures::stream::iter(std::iter::once(Ok(Buffer::from(Bytes::from_static(b"{}"))))),
            Some(2),
        );
        let resp = Response::builder()
            .status(status)
            .body(body)
            .expect("build response");
        Ok(resp)
    }
}

fn bench_drive_limiter_recovery(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let metrics = Arc::new(VolumeMetrics::new());
    let inner = HttpTransporter::new(BenchDriveTransport {
        calls: Arc::new(AtomicUsize::new(1)),
        fail_every: 16,
    });
    let cfg = PriorityLimiterConfig {
        requests_per_sec: 1_000_000.0,
        burst_capacity: 1_000_000.0,
        max_retries: 2,
        base_backoff: Duration::ZERO,
        max_backoff: Duration::ZERO,
        cost_model: QuotaCostModel::GdriveQuotaUnits,
        recovery_rate_per_sec: 0.04,
    };
    let transport = HttpTransporter::new(PriorityHttpTransport::with_metrics(
        inner,
        cfg,
        metrics.clone(),
    ));

    let mut group = c.benchmark_group("drive_limiter_recovery");
    group.throughput(Throughput::Elements(1));
    group.bench_function("gdrive_quota_acquire_and_429_retry", |b| {
        b.iter(|| {
            rt.block_on(with_remote_lane(RemoteLane::Foreground, async {
                let req = Request::builder()
                    .method(Method::GET)
                    .uri("https://www.googleapis.com/drive/v3/files/abc?alt=media")
                    .body(Buffer::new())
                    .expect("build req");
                let resp = transport.send(req).await.expect("send");
                black_box(resp.status())
            }))
        });
    });
    group.finish();
}

fn bench_ipc_status_roundtrip(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let (_tmp, vfs, _, _) = open_temp_vfs();
    let sock_dir = tempdir().expect("sock tempdir");
    let sock_path = sock_dir.path().join("bench.sock");
    let pin_prop = vfs.pin_propagator();
    let handler = Arc::new(VolumeIpcHandler::new(
        "bench-vol",
        None,
        false,
        vfs.clone(),
        pin_prop,
        None,
        None,
        None,
    ));

    let server = rt.block_on(async { IpcServer::bind(&sock_path, handler).expect("bind IPC") });
    let client = IpcClient::new(&sock_path);

    let mut group = c.benchmark_group("ipc_status_roundtrip");
    group.throughput(Throughput::Elements(1));
    group.bench_function("status_json_roundtrip", |b| {
        b.iter(|| {
            let val = rt
                .block_on(client.request(&IpcRequest::Status, |_| {}))
                .expect("ipc status");
            let report: StatusReport = serde_json::from_value(val).expect("parse StatusReport");
            black_box(report.metrics.is_some())
        });
    });
    group.finish();

    rt.block_on(server.shutdown());
}

criterion_group!(
    benches,
    bench_fastcdc_chunking,
    bench_bpack_encode_and_range_decode,
    bench_codec_pool_parallel_decode,
    bench_hot_cache_lookup_and_getattr,
    bench_sqlite_wal_commits,
    bench_staging_dirty_ranges,
    bench_local_cache_and_evictor,
    bench_replicator_wal_and_snapshot,
    bench_drive_limiter_recovery,
    bench_ipc_status_roundtrip
);
criterion_main!(benches);
