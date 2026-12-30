#!/usr/bin/env bash
# Repeatable macOS / Linux FUSE macrobenchmark suite for Bottomless (`OPT-18`).
#
# Compares:
#   1. Native local SSD
#   2. Bottomless hydrated Local Cache
#   3. Bottomless cold remote storage (after `flush` + `evict --target-bytes 0`)
#
# Workloads:
#   (a) 50,000-file git tree: `git status` + `find`           (--quick: 500 files)
#   (b) `cargo build` + `rm -rf target` within the 10s quiet window asserting 0 remote Pack PUTs
#   (c) Cached read of 10,000 single-Chunk (16 KiB) files     (--quick: 200 files)
#   (d) Cold 1 GiB sequential Hydrate (compressible + random) (--quick: 32 MiB)
#       + random 4 KiB reads                                  (--quick: 32 reads)
#
# All benchmark timing runs inside a single Python driver using `time.perf_counter_ns()`
# (zero per-iteration Python process-spawn overhead) and reports `iters`, `min`, `p50`,
# `p95`, `p99`, `max` alongside delta `VolumeMetrics` from `bottomless status --json`.

set -euo pipefail

REMOTE_URI=""
BOTTOMLESS_BIN=""
WORKDIR=""
QUICK=0
JSON_OUT=""
SKIP_NATIVE=0
DROP_CACHES=0
ITERS=""

usage() {
  cat <<'EOF'
Usage: scripts/bench_fuse.sh [OPTIONS]

Options:
  --remote <uri>        Remote storage URI (default: local file:// tempdir)
  --bottomless <bin>    Path to bottomless binary (default: PATH or target/release/bottomless)
  --workdir <dir>       Scratch directory (default: temporary directory in /tmp)
  --quick               Run scaled-down counts for fast smoke benchmarking
  --iters <n>           Measured iterations per workload (default: 3 quick, 7 full)
  --drop-caches         Attempt OS page-cache drop (purge / drop_caches) before cold reads
  --json <path>         Write machine-readable JSON results to <path>
  --skip-native         Skip native SSD baseline measurements
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --remote)
      REMOTE_URI="${2:?--remote requires a URI}"
      shift 2
      ;;
    --bottomless)
      BOTTOMLESS_BIN="${2:?--bottomless requires a path}"
      shift 2
      ;;
    --workdir)
      WORKDIR="${2:?--workdir requires a directory}"
      shift 2
      ;;
    --quick)
      QUICK=1
      shift
      ;;
    --iters)
      ITERS="${2:?--iters requires a positive integer}"
      shift 2
      ;;
    --drop-caches)
      DROP_CACHES=1
      shift
      ;;
    --json)
      JSON_OUT="${2:?--json requires a path}"
      shift 2
      ;;
    --skip-native)
      SKIP_NATIVE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for portable monotonic timing and file generation" >&2
  exit 1
fi
if ! command -v git >/dev/null 2>&1; then
  echo "error: git is required" >&2
  exit 1
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo is required" >&2
  exit 1
fi

if [[ -z "${BOTTOMLESS_BIN}" ]]; then
  if command -v bottomless >/dev/null 2>&1; then
    BOTTOMLESS_BIN="$(command -v bottomless)"
  elif [[ -x "target/release/bottomless" ]]; then
    BOTTOMLESS_BIN="$(pwd)/target/release/bottomless"
  elif [[ -x "target/debug/bottomless" ]]; then
    BOTTOMLESS_BIN="$(pwd)/target/debug/bottomless"
  else
    echo "error: bottomless binary not found; pass --bottomless <path> or build with cargo build --release" >&2
    exit 1
  fi
fi

if [[ -z "${ITERS}" ]]; then
  if [[ "${QUICK}" -eq 1 ]]; then
    ITERS=3
  else
    ITERS=7
  fi
elif ! [[ "${ITERS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --iters must be a positive integer, got '${ITERS}'" >&2
  exit 2
fi

CREATED_WORKDIR=0
if [[ -z "${WORKDIR}" ]]; then
  WORKDIR="$(mktemp -d /tmp/bl-bench.XXXXXX)"
  CREATED_WORKDIR=1
else
  mkdir -p "${WORKDIR}"
fi

CONFIG_DIR="${WORKDIR}/cfg"
DATA_DIR="${WORKDIR}/data"
MOUNTPOINT="${WORKDIR}/mnt"
LOG_FILE="${WORKDIR}/daemon.log"
NATIVE_DIR="${WORKDIR}/native"
RUNTIME_DIR="${WORKDIR}/rt"
VOLUME_NAME="bench"

mkdir -p "${RUNTIME_DIR}"
chmod 0700 "${RUNTIME_DIR}"
export TMPDIR="${RUNTIME_DIR}"
export XDG_RUNTIME_DIR="${RUNTIME_DIR}"
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1

LOCAL_REMOTE_DIR=""
if [[ -z "${REMOTE_URI}" ]]; then
  LOCAL_REMOTE_DIR="${WORKDIR}/remote"
  mkdir -p "${LOCAL_REMOTE_DIR}"
  REMOTE_URI="file://${LOCAL_REMOTE_DIR}"
elif [[ "${REMOTE_URI}" == file://* ]]; then
  LOCAL_REMOTE_DIR="${REMOTE_URI#file://}"
fi

cleanup() {
  local exit_code=$?
  "${BOTTOMLESS_BIN}" unmount "${VOLUME_NAME}" --config-dir "${CONFIG_DIR}" >/dev/null 2>&1 || true
  if command -v fusermount3 >/dev/null 2>&1; then
    fusermount3 -u "${MOUNTPOINT}" >/dev/null 2>&1 || true
  fi
  if command -v fusermount >/dev/null 2>&1; then
    fusermount -u "${MOUNTPOINT}" >/dev/null 2>&1 || true
  fi
  if command -v umount >/dev/null 2>&1; then
    umount "${MOUNTPOINT}" >/dev/null 2>&1 || true
  fi
  if [[ "${CREATED_WORKDIR}" -eq 1 && -d "${WORKDIR}" ]]; then
    rm -rf "${WORKDIR}" || true
  fi
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

python3 - \
  "${BOTTOMLESS_BIN}" \
  "${REMOTE_URI}" \
  "${LOCAL_REMOTE_DIR}" \
  "${WORKDIR}" \
  "${CONFIG_DIR}" \
  "${DATA_DIR}" \
  "${MOUNTPOINT}" \
  "${LOG_FILE}" \
  "${NATIVE_DIR}" \
  "${RUNTIME_DIR}" \
  "${VOLUME_NAME}" \
  "${QUICK}" \
  "${SKIP_NATIVE}" \
  "${DROP_CACHES}" \
  "${ITERS}" \
  "${JSON_OUT}" <<'PY'
import glob
import json
import math
import os
import platform
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import time

(
    BOTTOMLESS_BIN,
    REMOTE_URI,
    LOCAL_REMOTE_DIR,
    WORKDIR,
    CONFIG_DIR,
    DATA_DIR,
    MOUNTPOINT,
    LOG_FILE,
    NATIVE_DIR,
    RUNTIME_DIR,
    VOLUME_NAME,
    QUICK_STR,
    SKIP_NATIVE_STR,
    DROP_CACHES_STR,
    ITERS_STR,
    JSON_OUT,
) = sys.argv[1:17]

QUICK = QUICK_STR == "1"
SKIP_NATIVE = SKIP_NATIVE_STR == "1"
DROP_CACHES = DROP_CACHES_STR == "1"
ITERS = max(1, int(ITERS_STR))

if QUICK:
    TREE_FILES = 500
    SINGLE_CHUNK_FILES = 200
    SEQ_MIB = 32
    RAND_READS = 32
else:
    TREE_FILES = 50000
    SINGLE_CHUNK_FILES = 10000
    SEQ_MIB = 1024
    RAND_READS = 256

RESULTS = []


def run_cmd(cmd, *, env=None, capture=True, check=True):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        env=merged_env,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
        text=True,
        check=check,
    )


def maybe_drop_caches():
    if not DROP_CACHES:
        return
    system = platform.system().lower()
    if system == "darwin":
        if shutil.which("purge"):
            res = subprocess.run(["purge"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode != 0:
                print("warning: --drop-caches: `purge` failed (may require sudo)", file=sys.stderr)
        else:
            print("warning: --drop-caches: `purge` not found on macOS", file=sys.stderr)
    elif system == "linux":
        os.sync()
        try:
            with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as f:
                f.write("3\n")
        except OSError as exc:
            print(f"warning: --drop-caches: unable to write /proc/sys/vm/drop_caches: {exc}", file=sys.stderr)


def fetch_volume_metrics():
    res = subprocess.run(
        [BOTTOMLESS_BIN, "status", VOLUME_NAME, "--config-dir", CONFIG_DIR, "--json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if res.returncode != 0:
        return None
    try:
        doc = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    metrics = doc.get("metrics")
    return metrics if isinstance(metrics, dict) else None


def diff_metrics(before, after):
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None
    delta = {}
    for k, after_v in after.items():
        if k == "max_ms":
            # Non-additive high-water gauge: never subtract `after - before`.
            continue
        before_v = before.get(k)
        if type(after_v) is int and type(before_v) is int:
            delta[k] = after_v - before_v
        elif isinstance(after_v, dict) and isinstance(before_v, dict):
            sub = diff_metrics(before_v, after_v)
            if sub is not None:
                delta[k] = sub
        elif isinstance(after_v, list) and isinstance(before_v, list) and len(after_v) == len(before_v):
            if all(type(a) is int and type(b) is int for a, b in zip(after_v, before_v)):
                delta[k] = [a - b for a, b in zip(after_v, before_v)]
    return delta


def summarize_samples(samples):
    ordered = sorted(samples)
    n = len(ordered)

    def pct(p):
        if n == 1:
            return ordered[0]
        rank = (p / 100.0) * (n - 1)
        lo = int(math.floor(rank))
        hi = min(n - 1, int(math.ceil(rank)))
        frac = rank - lo
        return ordered[lo] + (ordered[hi] - ordered[lo]) * frac

    return {
        "iters": n,
        "min": round(ordered[0], 3),
        "p50": round(pct(50.0), 3),
        "p95": round(pct(95.0), 3),
        "p99": round(pct(99.0), 3),
        "max": round(ordered[-1], 3),
    }


def record_distribution(workload, tier, metric, samples, unit, metrics_delta=None):
    stats = summarize_samples(samples)
    row = {
        "workload": workload,
        "tier": tier,
        "metric": metric,
        "unit": unit,
        **stats,
    }
    if metrics_delta is not None:
        row["volume_metrics_delta"] = metrics_delta
    RESULTS.append(row)

    delta_note = ""
    if metrics_delta:
        parts = []
        for key, label in (
            ("remote_put_count", "put"),
            ("remote_get_count", "get"),
            ("remote_range_get_count", "rget"),
            ("hot_cache_hits", "hot_hit"),
            ("ram_cache_hits", "ram_hit"),
            ("rate_limit_429_count", "429"),
        ):
            val = metrics_delta.get(key)
            if isinstance(val, int) and val != 0:
                parts.append(f"{label}={val}")
        if parts:
            delta_note = "  [" + ", ".join(parts) + "]"

    print(
        f"{workload:<38} {tier:<20} {stats['iters']:>5} "
        f"{stats['min']:>9.2f} {stats['p50']:>9.2f} {stats['p95']:>9.2f} "
        f"{stats['p99']:>9.2f} {stats['max']:>9.2f} {unit}{delta_note}",
        flush=True,
    )


def time_iterations(fn, iters, *, collect_metrics=False):
    before = fetch_volume_metrics() if collect_metrics else None
    samples_ms = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_ms.append((t1 - t0) / 1_000_000.0)
    after = fetch_volume_metrics() if collect_metrics else None
    return samples_ms, diff_metrics(before, after)


def wait_for_daemon_socket_gone():
    sock_dir = os.path.join(RUNTIME_DIR, "bottomless")
    for _ in range(200):
        if not os.path.isdir(sock_dir) or not glob.glob(os.path.join(sock_dir, "*.sock")):
            return
        time.sleep(0.025)


def remount_cold():
    run_cmd([BOTTOMLESS_BIN, "evict", VOLUME_NAME, "--target-bytes", "0", "--config-dir", CONFIG_DIR, "--json"])
    run_cmd([BOTTOMLESS_BIN, "unmount", VOLUME_NAME, "--config-dir", CONFIG_DIR])
    wait_for_daemon_socket_gone()
    maybe_drop_caches()
    run_cmd(
        [
            BOTTOMLESS_BIN,
            "mount",
            VOLUME_NAME,
            "--mountpoint",
            MOUNTPOINT,
            "--daemon",
            "--config-dir",
            CONFIG_DIR,
            "--log-file",
            LOG_FILE,
        ]
    )


def count_remote_packs():
    if not LOCAL_REMOTE_DIR:
        return -1
    packs_dir = os.path.join(LOCAL_REMOTE_DIR, "packs")
    if not os.path.isdir(packs_dir):
        return 0
    total = 0
    for _, _, filenames in os.walk(packs_dir):
        for name in filenames:
            if name.endswith(".bpack"):
                total += 1
    return total


def generate_tree_workload(target_dir, count):
    os.makedirs(target_dir, exist_ok=True)
    buckets = 100
    for b in range(buckets):
        os.makedirs(os.path.join(target_dir, f"d{b:03d}"), exist_ok=True)
    for i in range(count):
        p = os.path.join(target_dir, f"d{i % buckets:03d}", f"f{i:06d}.txt")
        with open(p, "wb") as f:
            f.write(f"file {i}\n".encode("ascii"))
    run_cmd(["git", "-C", target_dir, "init", "-q", "-b", "main"])
    run_cmd(["git", "-C", target_dir, "config", "user.name", "Bottomless Bench"])
    run_cmd(["git", "-C", target_dir, "config", "user.email", "bench@bottomless.local"])
    run_cmd(["git", "-C", target_dir, "add", "-A"])
    run_cmd(["git", "-C", target_dir, "commit", "-q", "-m", f"seed {count} files"])


def generate_single_chunk_files(target_dir, count):
    os.makedirs(target_dir, exist_ok=True)
    payload = (b"bottomless-chunk-bench-" * 750)[:16384]
    for b in range(64):
        os.makedirs(os.path.join(target_dir, f"c{b:02d}"), exist_ok=True)
    for i in range(count):
        p = os.path.join(target_dir, f"c{i % 64:02d}", f"k{i:05d}.bin")
        with open(p, "wb") as f:
            f.write(i.to_bytes(4, "little"))
            f.write(payload[4:])


def read_all_single_chunk_files(target_dir):
    total = 0
    for dirpath, _, filenames in os.walk(target_dir):
        for name in filenames:
            with open(os.path.join(dirpath, name), "rb") as f:
                total += len(f.read())
    if total <= 0:
        raise RuntimeError(f"expected non-empty single-Chunk reads under {target_dir}")


def generate_seq_random_file(file_path, size_mib):
    with open(file_path, "wb") as f:
        for _ in range(size_mib):
            f.write(os.urandom(1024 * 1024))


def generate_seq_compressible_file(file_path, size_mib):
    # Structured developer-like source lines with a unique tag every 64 KiB (< 128 KiB
    # FastCDC minimum Chunk size) so FastCDC cannot deduplicate Chunks while Zstd still
    # achieves realistic compression ratios.
    slice_bytes = 64 * 1024
    tag_bytes = 24
    line_payload = (
        b"pub fn process_record(id: u64, payload: &[u8]) -> Result<u64, Error> { Ok(id ^ payload.len() as u64) }\n"
        * 700
    )[: slice_bytes - tag_bytes]
    total_slices = size_mib * (1024 * 1024 // slice_bytes)
    with open(file_path, "wb") as f:
        for i in range(total_slices):
            tag = f"// slice-{i:010d}\n".encode("ascii")[:tag_bytes].ljust(tag_bytes, b" ")
            f.write(tag)
            f.write(line_payload)


def seq_read_mib_s(file_path, size_mib):
    total_bytes = size_mib * 1024 * 1024
    t0 = time.perf_counter_ns()
    with open(file_path, "rb") as f:
        while f.read(1024 * 1024):
            pass
    t1 = time.perf_counter_ns()
    dt = max((t1 - t0) / 1e9, 1e-9)
    return (total_bytes / (1024 * 1024)) / dt


def run_random_4k_reads_samples_ms(file_path, reads):
    size = os.path.getsize(file_path)
    max_off = max(0, (size - 4096) // 4096)
    rng = random.Random(21)
    samples = []
    with open(file_path, "rb", buffering=0) as f:
        for _ in range(reads):
            off = rng.randint(0, max_off) * 4096
            t0 = time.perf_counter_ns()
            f.seek(off)
            data = f.read(4096)
            t1 = time.perf_counter_ns()
            if len(data) != 4096:
                raise RuntimeError(f"short random 4 KiB read at offset {off}: got {len(data)} bytes")
            samples.append((t1 - t0) / 1_000_000.0)
    return samples


def seed_cargo_crate(crate_dir):
    os.makedirs(os.path.join(crate_dir, "src"), exist_ok=True)
    with open(os.path.join(crate_dir, "Cargo.toml"), "w", encoding="utf-8") as f:
        f.write('[package]\nname = "bench_ephemeral"\nversion = "0.1.0"\nedition = "2024"\n')
    with open(os.path.join(crate_dir, "src", "lib.rs"), "w", encoding="utf-8") as f:
        f.write(
            "pub fn compute(n: u64) -> u64 {\n"
            "    (0..n).fold(0u64, |acc, x| acc.wrapping_add(x.wrapping_mul(3)))\n"
            "}\n"
        )


def run_tier_tree_and_single_chunk(base_dir, tier, iters, collect_metrics):
    samples, delta = time_iterations(
        lambda: run_cmd(["git", "-C", os.path.join(base_dir, "tree"), "status", "--porcelain"], capture=False),
        iters,
        collect_metrics=collect_metrics,
    )
    record_distribution(f"a_tree_{TREE_FILES}_git_status", tier, "latency_ms", samples, "ms", delta)

    samples, delta = time_iterations(
        lambda: run_cmd(["find", os.path.join(base_dir, "tree"), "-type", "f"], capture=False),
        iters,
        collect_metrics=collect_metrics,
    )
    record_distribution(f"a_tree_{TREE_FILES}_find", tier, "latency_ms", samples, "ms", delta)

    samples, delta = time_iterations(
        lambda: read_all_single_chunk_files(os.path.join(base_dir, "chunks")),
        iters,
        collect_metrics=collect_metrics,
    )
    record_distribution(f"c_single_chunk_{SINGLE_CHUNK_FILES}_read", tier, "latency_ms", samples, "ms", delta)


def run_tier_seq_reads(base_dir, tier, iters, collect_metrics, cold_remount_each=False):
    for label, filename in (
        ("compressible", "seq_compressible.bin"),
        ("random", "seq_random.bin"),
    ):
        seq_path = os.path.join(base_dir, filename)
        if cold_remount_each:
            remount_cold()
        before = fetch_volume_metrics() if collect_metrics else None
        samples = [seq_read_mib_s(seq_path, SEQ_MIB) for _ in range(iters)]
        after = fetch_volume_metrics() if collect_metrics else None
        record_distribution(
            f"d_seq_{label}_{SEQ_MIB}MiB_read",
            tier,
            "throughput_mib_s",
            samples,
            "MiB/s",
            diff_metrics(before, after),
        )


def run_tier_rand_read(seq_file, tier, collect_metrics):
    before = fetch_volume_metrics() if collect_metrics else None
    samples = run_random_4k_reads_samples_ms(seq_file, RAND_READS)
    after = fetch_volume_metrics() if collect_metrics else None
    record_distribution(
        f"d_rand_4KiB_{RAND_READS}_latency",
        tier,
        "latency_ms",
        samples,
        "ms",
        diff_metrics(before, after),
    )


print("Bottomless FUSE Macrobenchmark Suite")
print(f"  Binary:      {BOTTOMLESS_BIN}")
print(f"  Remote:      {REMOTE_URI}")
print(f"  Workdir:     {WORKDIR}")
print(f"  Mode:        {'quick' if QUICK else 'full'} (iters={ITERS}, drop_caches={DROP_CACHES})")
print()
print(
    f"{'WORKLOAD':<38} {'TIER':<20} {'ITERS':>5} "
    f"{'MIN':>9} {'P50':>9} {'P95':>9} {'P99':>9} {'MAX':>9} UNIT"
)
print(
    f"{'-' * 38} {'-' * 20} {'-' * 5} "
    f"{'-' * 9} {'-' * 9} {'-' * 9} {'-' * 9} {'-' * 9} {'-' * 6}"
)

# 1. Native SSD baseline
if not SKIP_NATIVE:
    os.makedirs(NATIVE_DIR, exist_ok=True)
    generate_tree_workload(os.path.join(NATIVE_DIR, "tree"), TREE_FILES)
    generate_single_chunk_files(os.path.join(NATIVE_DIR, "chunks"), SINGLE_CHUNK_FILES)
    generate_seq_compressible_file(os.path.join(NATIVE_DIR, "seq_compressible.bin"), SEQ_MIB)
    generate_seq_random_file(os.path.join(NATIVE_DIR, "seq_random.bin"), SEQ_MIB)

    maybe_drop_caches()
    run_tier_tree_and_single_chunk(NATIVE_DIR, "native_ssd", ITERS, collect_metrics=False)
    maybe_drop_caches()
    run_tier_seq_reads(NATIVE_DIR, "native_ssd", ITERS, collect_metrics=False)
    maybe_drop_caches()
    run_tier_rand_read(os.path.join(NATIVE_DIR, "seq_random.bin"), "native_ssd", collect_metrics=False)

# 2. Initialize & mount Bottomless Volume via --daemon
init_res = run_cmd(
    [
        BOTTOMLESS_BIN,
        "init",
        "--name",
        VOLUME_NAME,
        "--remote",
        REMOTE_URI,
        "--config-dir",
        CONFIG_DIR,
        "--data-dir",
        DATA_DIR,
        "--key-store",
        "env",
    ]
)
match = re.search(r"bkey1[0-9a-z]+", init_res.stdout)
if not match:
    print("error: failed to parse recovery key from bottomless init output", file=sys.stderr)
    sys.exit(1)
os.environ["BOTTOMLESS_RECOVERY_KEY"] = match.group(0)

run_cmd(
    [
        BOTTOMLESS_BIN,
        "mount",
        VOLUME_NAME,
        "--mountpoint",
        MOUNTPOINT,
        "--daemon",
        "--config-dir",
        CONFIG_DIR,
        "--log-file",
        LOG_FILE,
    ]
)

# Populate datasets inside Bottomless Volume and flush so `bottomless_cached` measures
# flushed, hydrated Local Cache rather than uncommitted Dirty Chunks.
generate_tree_workload(os.path.join(MOUNTPOINT, "tree"), TREE_FILES)
generate_single_chunk_files(os.path.join(MOUNTPOINT, "chunks"), SINGLE_CHUNK_FILES)
generate_seq_compressible_file(os.path.join(MOUNTPOINT, "seq_compressible.bin"), SEQ_MIB)
generate_seq_random_file(os.path.join(MOUNTPOINT, "seq_random.bin"), SEQ_MIB)
run_cmd([BOTTOMLESS_BIN, "flush", VOLUME_NAME, "--config-dir", CONFIG_DIR, "--json"])

# (a), (c), (d) on hydrated Local Cache
run_tier_tree_and_single_chunk(MOUNTPOINT, "bottomless_cached", ITERS, collect_metrics=True)
run_tier_seq_reads(MOUNTPOINT, "bottomless_cached", ITERS, collect_metrics=True)
run_tier_rand_read(os.path.join(MOUNTPOINT, "seq_random.bin"), "bottomless_cached", collect_metrics=True)

# (b) Ephemeral cargo build + rm -rf target within the 10s quiet window asserting 0 remote Pack PUTs
crate_dir = os.path.join(MOUNTPOINT, "crate")
seed_cargo_crate(crate_dir)
run_cmd([BOTTOMLESS_BIN, "flush", VOLUME_NAME, "--config-dir", CONFIG_DIR, "--json"])

packs_before = count_remote_packs()
metrics_before = fetch_volume_metrics()
t_build_start = time.perf_counter_ns()
run_cmd(
    ["cargo", "build", "--offline", "--manifest-path", os.path.join(crate_dir, "Cargo.toml")],
    env={"CARGO_TARGET_DIR": os.path.join(crate_dir, "target")},
    capture=False,
)
shutil.rmtree(os.path.join(crate_dir, "target"))
t_build_end = time.perf_counter_ns()
build_ns = t_build_end - t_build_start
build_ms = build_ns / 1_000_000.0
metrics_after = fetch_volume_metrics()
record_distribution(
    "b_ephemeral_cargo_build_rm",
    "bottomless_quiet_10s",
    "latency_ms",
    [build_ms],
    "ms",
    diff_metrics(metrics_before, metrics_after),
)

if build_ns >= 10_000_000_000:
    print(
        f"error: ephemeral cargo build + rm -rf target took {build_ms:.2f} ms (must complete in < 10000 ms quiet window)",
        file=sys.stderr,
    )
    sys.exit(1)

def log_ephemeral_anomaly_diagnostics(reason, flush_doc=None):
    print(f"--- Anomaly-1 diagnostics ({reason}) ---", file=sys.stderr)
    if flush_doc is not None:
        print(f"  flush_json: {json.dumps(flush_doc, sort_keys=True)}", file=sys.stderr)

    try:
        st = os.statvfs(DATA_DIR)
        block_size = st.f_frsize or st.f_bsize
        total_b = st.f_blocks * block_size
        avail_b = st.f_bavail * block_size
        pct_free = (100.0 * avail_b / total_b) if total_b > 0 else 0.0
        print(
            f"  host_fs: avail={avail_b / (1024**3):.2f} GiB / total={total_b / (1024**3):.2f} GiB ({pct_free:.1f}% free)",
            file=sys.stderr,
        )
    except OSError as exc:
        print(f"  host_fs: statvfs failed ({exc})", file=sys.stderr)

    try:
        res = subprocess.run(
            [BOTTOMLESS_BIN, "status", VOLUME_NAME, "--config-dir", CONFIG_DIR, "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if res.returncode == 0:
            status_doc = json.loads(res.stdout)
            cache = status_doc.get("cache")
            if isinstance(cache, dict):
                print(f"  status.cache: {json.dumps(cache, sort_keys=True)}", file=sys.stderr)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"  status: unavailable ({exc})", file=sys.stderr)

    for candidate_root in (DATA_DIR, os.path.join(DATA_DIR, "volumes", VOLUME_NAME)):
        meta_db = os.path.join(candidate_root, "meta.db")
        local_db = os.path.join(candidate_root, "local.db")
        work_dir = os.path.join(candidate_root, "work")
        if os.path.exists(meta_db):
            try:
                conn = sqlite3.connect(f"file:{meta_db}?mode=ro", uri=True, timeout=1.0)
                unlinked_inodes = conn.execute("SELECT COUNT(*) FROM inodes WHERE nlink = 0").fetchone()[0]
                dirty_chunks = conn.execute("SELECT COUNT(*) FROM chunks WHERE pack_id IS NULL").fetchone()[0]
                packs_count = conn.execute("SELECT COUNT(*) FROM packs").fetchone()[0]
                conn.close()
                print(
                    f"  meta.db: unlinked_inodes={unlinked_inodes} dirty_chunks={dirty_chunks} packs={packs_count}",
                    file=sys.stderr,
                )
            except sqlite3.Error as exc:
                print(f"  meta.db: query failed ({exc})", file=sys.stderr)
        if os.path.exists(local_db):
            try:
                conn = sqlite3.connect(f"file:{local_db}?mode=ro", uri=True, timeout=1.0)
                active_work = conn.execute("SELECT COUNT(*) FROM active_write_files").fetchone()[0]
                conn.close()
                print(f"  local.db: active_write_files={active_work}", file=sys.stderr)
            except sqlite3.Error as exc:
                print(f"  local.db: query failed ({exc})", file=sys.stderr)
        if os.path.isdir(work_dir):
            try:
                work_entries = os.listdir(work_dir)
                print(f"  work_dir: count={len(work_entries)} sample={work_entries[:10]}", file=sys.stderr)
            except OSError as exc:
                print(f"  work_dir: list failed ({exc})", file=sys.stderr)

    if os.path.isfile(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as lf:
                tail = lf.readlines()[-20:]
            if tail:
                print("  daemon.log (tail):", file=sys.stderr)
                for line in tail:
                    print(f"    {line.rstrip()}", file=sys.stderr)
        except OSError as exc:
            print(f"  daemon.log: read failed ({exc})", file=sys.stderr)
    print("--- end Anomaly-1 diagnostics ---", file=sys.stderr)


flush_res = run_cmd([BOTTOMLESS_BIN, "flush", VOLUME_NAME, "--config-dir", CONFIG_DIR, "--json"])
flush_doc = json.loads(flush_res.stdout)
packs_uploaded = flush_doc["packs_uploaded"]
record_distribution("b_ephemeral_flush_packs_uploaded", "bottomless_quiet_10s", "pack_puts", [float(packs_uploaded)], "packs")
if packs_uploaded != 0:
    log_ephemeral_anomaly_diagnostics("b_ephemeral_flush_packs_uploaded > 0", flush_doc)
    print(
        f"error: expected flush packs_uploaded == 0 after ephemeral cargo build + rm -rf target, observed {packs_uploaded}",
        file=sys.stderr,
    )
    sys.exit(1)

packs_after = count_remote_packs()
if packs_before != -1 and packs_after != -1:
    pack_delta = packs_after - packs_before
    record_distribution("b_ephemeral_remote_pack_puts", "bottomless_quiet_10s", "pack_puts", [float(pack_delta)], "packs")
    if pack_delta != 0:
        log_ephemeral_anomaly_diagnostics("b_ephemeral_remote_pack_puts > 0", flush_doc)
        print(
            f"error: expected 0 remote Pack PUTs during ephemeral cargo build + rm -rf target, observed {pack_delta}",
            file=sys.stderr,
        )
        sys.exit(1)

# Evict + unmount/remount before each cold remote Hydrate benchmark so kernel FUSE
# `FOPEN_KEEP_CACHE` cannot bypass remote Hydrate.
remount_cold()
run_tier_tree_and_single_chunk(MOUNTPOINT, "bottomless_cold", 1, collect_metrics=True)

run_tier_seq_reads(MOUNTPOINT, "bottomless_cold", 1, collect_metrics=True, cold_remount_each=True)

remount_cold()
run_tier_rand_read(os.path.join(MOUNTPOINT, "seq_random.bin"), "bottomless_cold", collect_metrics=True)

if JSON_OUT:
    doc = {
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "quick": QUICK,
        "iters": ITERS,
        "drop_caches": DROP_CACHES,
        "remote": REMOTE_URI,
        "results": RESULTS,
    }
    with open(JSON_OUT, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2)
        out.write("\n")
    print(f"\nWrote JSON benchmark report to {JSON_OUT}")
PY
