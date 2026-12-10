use std::hint::black_box;
use std::sync::Arc;

use bottomless_core::bpack::{PackId, decode_chunk_record, encode_pack};
use bottomless_core::chunker::chunk_bytes;
use bottomless_core::clock::SystemClock;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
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

fn bench_hot_cache_lookup_and_getattr(c: &mut Criterion) {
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

    let vfs = LocalVfs::open_with_keys(data_dir, keys, clock).expect("open LocalVfs");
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

    // Populate HotCache before measuring steady-state hits.
    let _ = vfs.lookup(dir_attr.inode, b"lib.rs").expect("prime lookup");
    let _ = vfs.getattr(file_attr.inode).expect("prime getattr");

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

    group.bench_function("getattr_hit", |b| {
        b.iter(|| {
            let attr = vfs.getattr(black_box(file_attr.inode)).expect("getattr");
            black_box(attr.size)
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_fastcdc_chunking,
    bench_bpack_encode_and_range_decode,
    bench_hot_cache_lookup_and_getattr
);
criterion_main!(benches);
