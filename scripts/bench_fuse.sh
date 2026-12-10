#!/usr/bin/env bash
# Repeatable macOS / Linux FUSE macrobenchmark suite for Bottomless.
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
#   (d) Cold 1 GiB sequential Hydrate + random 4 KiB reads    (--quick: 32 MiB / 32 reads)

set -euo pipefail

REMOTE_URI=""
BOTTOMLESS_BIN=""
WORKDIR=""
QUICK=0
JSON_OUT=""
SKIP_NATIVE=0

usage() {
  cat <<'EOF'
Usage: scripts/bench_fuse.sh [OPTIONS]

Options:
  --remote <uri>        Remote storage URI (default: local file:// tempdir)
  --bottomless <bin>    Path to bottomless binary (default: PATH or target/release/bottomless)
  --workdir <dir>       Scratch directory (default: temporary directory in /tmp)
  --quick               Run scaled-down counts for fast smoke benchmarking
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

# Workload scaling
if [[ "${QUICK}" -eq 1 ]]; then
  TREE_FILES=500
  SINGLE_CHUNK_FILES=200
  SEQ_MIB=32
  RAND_READS=32
else
  TREE_FILES=50000
  SINGLE_CHUNK_FILES=10000
  SEQ_MIB=1024
  RAND_READS=256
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
MOUNTED=0
RESULTS_FILE="${WORKDIR}/results.ndjson"
: > "${RESULTS_FILE}"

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
  if [[ "${MOUNTED}" -eq 1 ]]; then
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
    MOUNTED=0
  fi
  if [[ "${CREATED_WORKDIR}" -eq 1 && -d "${WORKDIR}" ]]; then
    rm -rf "${WORKDIR}" || true
  fi
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

wait_for_daemon_socket_gone() {
  local sock_dir="${RUNTIME_DIR}/bottomless"
  local attempts=0
  while [[ ${attempts} -lt 200 ]]; do
    if [[ ! -d "${sock_dir}" ]] || ! ls "${sock_dir}"/*.sock >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.025
    attempts=$((attempts + 1))
  done
}

remount_cold() {
  "${BOTTOMLESS_BIN}" evict "${VOLUME_NAME}" --target-bytes 0 --config-dir "${CONFIG_DIR}" --json >/dev/null
  "${BOTTOMLESS_BIN}" unmount "${VOLUME_NAME}" --config-dir "${CONFIG_DIR}" >/dev/null
  MOUNTED=0
  wait_for_daemon_socket_gone
  "${BOTTOMLESS_BIN}" mount "${VOLUME_NAME}" \
    --mountpoint "${MOUNTPOINT}" \
    --daemon \
    --config-dir "${CONFIG_DIR}" \
    --log-file "${LOG_FILE}" >/dev/null
  MOUNTED=1
}

now_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

elapsed_ms() {
  local start_ns="$1"
  local end_ns="$2"
  python3 -c "print(f'{(${end_ns} - ${start_ns}) / 1_000_000.0:.2f}')"
}

mib_per_sec() {
  local bytes="$1"
  local start_ns="$2"
  local end_ns="$3"
  python3 -c "dt = max((${end_ns} - ${start_ns}) / 1e9, 1e-9); print(f'{(${bytes} / (1024*1024)) / dt:.2f}')"
}

record_metric() {
  local workload="$1"
  local tier="$2"
  local metric="$3"
  local value="$4"
  local unit="$5"
  printf '%-36s %-22s %12s %s\n' "${workload}" "${tier}" "${value}" "${unit}"
  python3 -c '
import json, sys
row = {
    "workload": sys.argv[1],
    "tier": sys.argv[2],
    "metric": sys.argv[3],
    "value": float(sys.argv[4]),
    "unit": sys.argv[5],
}
print(json.dumps(row))
' "${workload}" "${tier}" "${metric}" "${value}" "${unit}" >> "${RESULTS_FILE}"
}

count_remote_packs() {
  if [[ -n "${LOCAL_REMOTE_DIR}" && -d "${LOCAL_REMOTE_DIR}/packs" ]]; then
    find "${LOCAL_REMOTE_DIR}/packs" -type f -name '*.bpack' | wc -l | tr -d '[:space:]'
  else
    echo "-1"
  fi
}

generate_tree_workload() {
  local target_dir="$1"
  local count="$2"
  mkdir -p "${target_dir}"
  python3 - "${target_dir}" "${count}" <<'PY'
import os, sys
root = sys.argv[1]
count = int(sys.argv[2])
buckets = 100
for b in range(buckets):
    os.makedirs(os.path.join(root, f"d{b:03d}"), exist_ok=True)
for i in range(count):
    d = os.path.join(root, f"d{i % buckets:03d}")
    p = os.path.join(d, f"f{i:06d}.txt")
    with open(p, "wb") as f:
        f.write(f"file {i}\n".encode("ascii"))
PY
  git -C "${target_dir}" init -q -b main
  git -C "${target_dir}" config user.name "Bottomless Bench"
  git -C "${target_dir}" config user.email "bench@bottomless.local"
  git -C "${target_dir}" add -A
  git -C "${target_dir}" commit -q -m "seed ${count} files"
}

generate_single_chunk_files() {
  local target_dir="$1"
  local count="$2"
  mkdir -p "${target_dir}"
  python3 - "${target_dir}" "${count}" <<'PY'
import os, sys
root = sys.argv[1]
count = int(sys.argv[2])
# 16 KiB per file (> 4 KiB Inline Payload threshold, single Chunk each)
payload = (b"bottomless-chunk-bench-" * 750)[:16384]
for b in range(64):
    os.makedirs(os.path.join(root, f"c{b:02d}"), exist_ok=True)
for i in range(count):
    p = os.path.join(root, f"c{i % 64:02d}", f"k{i:05d}.bin")
    with open(p, "wb") as f:
        f.write(i.to_bytes(4, "little"))
        f.write(payload[4:])
PY
}

read_all_single_chunk_files() {
  local target_dir="$1"
  python3 - "${target_dir}" <<'PY'
import os, sys
root = sys.argv[1]
total = 0
for dirpath, _, filenames in os.walk(root):
    for name in filenames:
        with open(os.path.join(dirpath, name), "rb") as f:
            total += len(f.read())
assert total > 0
PY
}

generate_seq_file() {
  local file_path="$1"
  local size_mib="$2"
  python3 - "${file_path}" "${size_mib}" <<'PY'
import os, sys
path = sys.argv[1]
mib = int(sys.argv[2])
with open(path, "wb") as f:
    for _ in range(mib):
        # Generate unique random bytes per MiB so FastCDC cannot deduplicate Chunks.
        f.write(os.urandom(1024 * 1024))
PY
}

run_random_4k_reads() {
  local file_path="$1"
  local reads="$2"
  python3 - "${file_path}" "${reads}" <<'PY'
import os, random, sys, time
path = sys.argv[1]
reads = int(sys.argv[2])
size = os.path.getsize(path)
max_off = max(0, (size - 4096) // 4096)
rng = random.Random(21)
t0 = time.monotonic_ns()
with open(path, "rb", buffering=0) as f:
    for _ in range(reads):
        off = rng.randint(0, max_off) * 4096
        f.seek(off)
        data = f.read(4096)
        assert len(data) == 4096
t1 = time.monotonic_ns()
avg_ms = ((t1 - t0) / 1_000_000.0) / max(reads, 1)
print(f"{avg_ms:.3f}")
PY
}

seed_cargo_crate() {
  local crate_dir="$1"
  mkdir -p "${crate_dir}/src"
  cat > "${crate_dir}/Cargo.toml" <<'EOF'
[package]
name = "bench_ephemeral"
version = "0.1.0"
edition = "2024"
EOF
  cat > "${crate_dir}/src/lib.rs" <<'EOF'
pub fn compute(n: u64) -> u64 {
    (0..n).fold(0u64, |acc, x| acc.wrapping_add(x.wrapping_mul(3)))
}
EOF
}

run_tier_tree_and_single_chunk() {
  local base_dir="$1"
  local tier="$2"
  local t0 t1 ms

  t0="$(now_ns)"
  git -C "${base_dir}/tree" status --porcelain >/dev/null
  t1="$(now_ns)"
  ms="$(elapsed_ms "${t0}" "${t1}")"
  record_metric "a_tree_${TREE_FILES}_git_status" "${tier}" "latency_ms" "${ms}" "ms"

  t0="$(now_ns)"
  find "${base_dir}/tree" -type f >/dev/null
  t1="$(now_ns)"
  ms="$(elapsed_ms "${t0}" "${t1}")"
  record_metric "a_tree_${TREE_FILES}_find" "${tier}" "latency_ms" "${ms}" "ms"

  t0="$(now_ns)"
  read_all_single_chunk_files "${base_dir}/chunks"
  t1="$(now_ns)"
  ms="$(elapsed_ms "${t0}" "${t1}")"
  record_metric "c_single_chunk_${SINGLE_CHUNK_FILES}_read" "${tier}" "latency_ms" "${ms}" "ms"
}

run_tier_seq_read() {
  local seq_file="$1"
  local tier="$2"
  local total_bytes=$((SEQ_MIB * 1024 * 1024))
  local t0 t1 mibs

  t0="$(now_ns)"
  python3 - "${seq_file}" <<'PY'
import sys
with open(sys.argv[1], "rb") as f:
    while f.read(1024 * 1024):
        pass
PY
  t1="$(now_ns)"
  mibs="$(mib_per_sec "${total_bytes}" "${t0}" "${t1}")"
  record_metric "d_seq_${SEQ_MIB}MiB_read" "${tier}" "throughput_mib_s" "${mibs}" "MiB/s"
}

run_tier_rand_read() {
  local seq_file="$1"
  local tier="$2"
  local rand_ms

  rand_ms="$(run_random_4k_reads "${seq_file}" "${RAND_READS}")"
  record_metric "d_rand_4KiB_${RAND_READS}_avg" "${tier}" "avg_latency_ms" "${rand_ms}" "ms"
}

echo "Bottomless FUSE Macrobenchmark Suite"
echo "  Binary:   ${BOTTOMLESS_BIN}"
echo "  Remote:   ${REMOTE_URI}"
echo "  Workdir:  ${WORKDIR}"
echo "  Mode:     $([[ "${QUICK}" -eq 1 ]] && echo "quick" || echo "full")"
echo ""
printf '%-36s %-22s %12s %s\n' "WORKLOAD" "TIER" "VALUE" "UNIT"
printf '%-36s %-22s %12s %s\n' "------------------------------------" "----------------------" "------------" "------"

# 1. Native SSD baseline
if [[ "${SKIP_NATIVE}" -eq 0 ]]; then
  mkdir -p "${NATIVE_DIR}"
  generate_tree_workload "${NATIVE_DIR}/tree" "${TREE_FILES}"
  generate_single_chunk_files "${NATIVE_DIR}/chunks" "${SINGLE_CHUNK_FILES}"
  generate_seq_file "${NATIVE_DIR}/seq.bin" "${SEQ_MIB}"

  run_tier_tree_and_single_chunk "${NATIVE_DIR}" "native_ssd"
  run_tier_seq_read "${NATIVE_DIR}/seq.bin" "native_ssd"
  run_tier_rand_read "${NATIVE_DIR}/seq.bin" "native_ssd"
fi

# 2. Initialize & mount Bottomless Volume via --daemon
INIT_OUT="$("${BOTTOMLESS_BIN}" init \
  --name "${VOLUME_NAME}" \
  --remote "${REMOTE_URI}" \
  --config-dir "${CONFIG_DIR}" \
  --data-dir "${DATA_DIR}" \
  --key-store env)"

RECOVERY_KEY="$(printf '%s\n' "${INIT_OUT}" | grep -oE 'bkey1[0-9a-z]+' | head -n 1)"
if [[ -z "${RECOVERY_KEY}" ]]; then
  echo "error: failed to parse recovery key from bottomless init output" >&2
  exit 1
fi
export BOTTOMLESS_RECOVERY_KEY="${RECOVERY_KEY}"

"${BOTTOMLESS_BIN}" mount "${VOLUME_NAME}" \
  --mountpoint "${MOUNTPOINT}" \
  --daemon \
  --config-dir "${CONFIG_DIR}" \
  --log-file "${LOG_FILE}" >/dev/null
MOUNTED=1

# Populate datasets inside Bottomless Volume and flush so `bottomless_cached` measures
# flushed, hydrated Local Cache rather than uncommitted Dirty Chunks.
generate_tree_workload "${MOUNTPOINT}/tree" "${TREE_FILES}"
generate_single_chunk_files "${MOUNTPOINT}/chunks" "${SINGLE_CHUNK_FILES}"
generate_seq_file "${MOUNTPOINT}/seq.bin" "${SEQ_MIB}"
"${BOTTOMLESS_BIN}" flush "${VOLUME_NAME}" --config-dir "${CONFIG_DIR}" --json >/dev/null

# (a), (c), (d) on hydrated Local Cache
run_tier_tree_and_single_chunk "${MOUNTPOINT}" "bottomless_cached"
run_tier_seq_read "${MOUNTPOINT}/seq.bin" "bottomless_cached"
run_tier_rand_read "${MOUNTPOINT}/seq.bin" "bottomless_cached"

# (b) Ephemeral cargo build + rm -rf target within the 10s quiet window asserting 0 remote Pack PUTs
seed_cargo_crate "${MOUNTPOINT}/crate"
"${BOTTOMLESS_BIN}" flush "${VOLUME_NAME}" --config-dir "${CONFIG_DIR}" --json >/dev/null

PACKS_BEFORE="$(count_remote_packs)"
T_BUILD_START="$(now_ns)"
CARGO_TARGET_DIR="${MOUNTPOINT}/crate/target" cargo build --offline --manifest-path "${MOUNTPOINT}/crate/Cargo.toml" >/dev/null 2>&1
rm -rf "${MOUNTPOINT}/crate/target"
T_BUILD_END="$(now_ns)"
BUILD_NS=$((T_BUILD_END - T_BUILD_START))
BUILD_MS="$(elapsed_ms "${T_BUILD_START}" "${T_BUILD_END}")"
record_metric "b_ephemeral_cargo_build_rm" "bottomless_quiet_10s" "latency_ms" "${BUILD_MS}" "ms"

if [[ "${BUILD_NS}" -ge 10000000000 ]]; then
  echo "error: ephemeral cargo build + rm -rf target took ${BUILD_MS} ms (must complete in < 10000 ms quiet window)" >&2
  exit 1
fi

FLUSH_JSON="$("${BOTTOMLESS_BIN}" flush "${VOLUME_NAME}" --config-dir "${CONFIG_DIR}" --json)"
PACKS_UPLOADED="$(python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["packs_uploaded"])' <<< "${FLUSH_JSON}")"
record_metric "b_ephemeral_flush_packs_uploaded" "bottomless_quiet_10s" "pack_puts" "${PACKS_UPLOADED}" "packs"
if [[ "${PACKS_UPLOADED}" -ne 0 ]]; then
  echo "error: expected flush packs_uploaded == 0 after ephemeral cargo build + rm -rf target, observed ${PACKS_UPLOADED}" >&2
  exit 1
fi

PACKS_AFTER="$(count_remote_packs)"
if [[ "${PACKS_BEFORE}" != "-1" && "${PACKS_AFTER}" != "-1" ]]; then
  PACK_DELTA=$((PACKS_AFTER - PACKS_BEFORE))
  record_metric "b_ephemeral_remote_pack_puts" "bottomless_quiet_10s" "pack_puts" "${PACK_DELTA}" "packs"
  if [[ "${PACK_DELTA}" -ne 0 ]]; then
    echo "error: expected 0 remote Pack PUTs during ephemeral cargo build + rm -rf target, observed ${PACK_DELTA}" >&2
    exit 1
  fi
fi

# Evict + unmount/remount before each cold remote Hydrate benchmark so kernel FUSE
# `FOPEN_KEEP_CACHE` cannot bypass remote Hydrate.
remount_cold
run_tier_tree_and_single_chunk "${MOUNTPOINT}" "bottomless_cold"

remount_cold
run_tier_seq_read "${MOUNTPOINT}/seq.bin" "bottomless_cold"

remount_cold
run_tier_rand_read "${MOUNTPOINT}/seq.bin" "bottomless_cold"

if [[ -n "${JSON_OUT}" ]]; then
  python3 - "${RESULTS_FILE}" "${JSON_OUT}" "${QUICK}" "${REMOTE_URI}" <<'PY'
import json, platform, sys
rows = []
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line:
            rows.append(json.loads(line))
doc = {
    "os": platform.system().lower(),
    "arch": platform.machine(),
    "quick": sys.argv[3] == "1",
    "remote": sys.argv[4],
    "results": rows,
}
with open(sys.argv[2], "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
PY
  echo ""
  echo "Wrote JSON benchmark report to ${JSON_OUT}"
fi
