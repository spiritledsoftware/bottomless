#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PACKAGING_DIR="${REPO_ROOT}/macos/Packaging"

SIGN_MODE="unsigned"
SIGN_IDENTITY=""
TEAM_ID=""
APP_PROFILE=""
EXT_PROFILE=""
APP_BUNDLE_ID="io.bottomless.app"
EXT_BUNDLE_ID=""
APP_GROUP_ID=""
KEYCHAIN_GROUP="bottomless"
APP_VERSION="0.1.0"
APP_BUILD_VERSION="1"
BUILD_PROFILE="debug"
OUT_DIR="${REPO_ROOT}/target/macos-app"

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --unsigned                 Build and ad-hoc sign without restricted entitlements (default)
  --sign <identity>          Sign with Apple Development / Developer ID identity
  --team-id <TEAM_ID>        Apple Developer Team ID (required with --sign)
  --app-profile <path>       Provisioning profile for Bottomless.app (required with --sign)
  --ext-profile <path>       Provisioning profile for BottomlessFS.appex (required with --sign)
  --app-bundle-id <id>       App bundle identifier (default: io.bottomless.app)
  --ext-bundle-id <id>       Extension bundle identifier (default: <app-bundle-id>.BottomlessFS)
  --app-group-id <id>        App Group identifier (default: <TEAM_ID>.bottomless)
  --keychain-group <name>    Keychain access group suffix (default: bottomless)
  --version <ver>            CFBundleShortVersionString (default: 0.1.0)
  --build-version <num>      CFBundleVersion (default: 1)
  --debug                    Build debug configuration (default)
  --release                  Build release configuration
  --out-dir <dir>            Output directory (default: target/macos-app)
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --unsigned)
            SIGN_MODE="unsigned"
            shift
            ;;
        --sign)
            SIGN_MODE="signed"
            SIGN_IDENTITY="${2:?--sign requires an identity argument}"
            shift 2
            ;;
        --team-id)
            TEAM_ID="${2:?--team-id requires a value}"
            shift 2
            ;;
        --app-profile)
            APP_PROFILE="${2:?--app-profile requires a path}"
            shift 2
            ;;
        --ext-profile)
            EXT_PROFILE="${2:?--ext-profile requires a path}"
            shift 2
            ;;
        --app-bundle-id)
            APP_BUNDLE_ID="${2:?--app-bundle-id requires a value}"
            shift 2
            ;;
        --ext-bundle-id)
            EXT_BUNDLE_ID="${2:?--ext-bundle-id requires a value}"
            shift 2
            ;;
        --app-group-id)
            APP_GROUP_ID="${2:?--app-group-id requires a value}"
            shift 2
            ;;
        --keychain-group)
            KEYCHAIN_GROUP="${2:?--keychain-group requires a value}"
            shift 2
            ;;
        --version)
            APP_VERSION="${2:?--version requires a value}"
            shift 2
            ;;
        --build-version)
            APP_BUILD_VERSION="${2:?--build-version requires a value}"
            shift 2
            ;;
        --debug)
            BUILD_PROFILE="debug"
            shift
            ;;
        --release)
            BUILD_PROFILE="release"
            shift
            ;;
        --out-dir)
            OUT_DIR="${2:?--out-dir requires a directory}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ -z "${EXT_BUNDLE_ID}" ]]; then
    EXT_BUNDLE_ID="${APP_BUNDLE_ID}.BottomlessFS"
fi

if [[ "${SIGN_MODE}" == "signed" ]]; then
    if [[ -z "${TEAM_ID}" || -z "${APP_PROFILE}" || -z "${EXT_PROFILE}" ]]; then
        echo "error: --sign requires --team-id, --app-profile, and --ext-profile" >&2
        exit 1
    fi
    if [[ ! -f "${APP_PROFILE}" ]]; then
        echo "error: app provisioning profile not found: ${APP_PROFILE}" >&2
        exit 1
    fi
    if [[ ! -f "${EXT_PROFILE}" ]]; then
        echo "error: extension provisioning profile not found: ${EXT_PROFILE}" >&2
        exit 1
    fi
else
    if [[ -z "${TEAM_ID}" ]]; then
        TEAM_ID="UNSIGNED"
    fi
fi

if [[ -z "${APP_GROUP_ID}" ]]; then
    APP_GROUP_ID="${TEAM_ID}.bottomless"
fi

render_template() {
    local src="$1"
    local dst="$2"
    sed \
        -e "s|\${APP_BUNDLE_ID}|${APP_BUNDLE_ID}|g" \
        -e "s|\${EXT_BUNDLE_ID}|${EXT_BUNDLE_ID}|g" \
        -e "s|\${APP_GROUP_ID}|${APP_GROUP_ID}|g" \
        -e "s|\${TEAM_ID}|${TEAM_ID}|g" \
        -e "s|\${KEYCHAIN_GROUP}|${KEYCHAIN_GROUP}|g" \
        -e "s|\${APP_VERSION}|${APP_VERSION}|g" \
        -e "s|\${APP_BUILD_VERSION}|${APP_BUILD_VERSION}|g" \
        "${src}" > "${dst}"
    plutil -lint "${dst}" >/dev/null
}

echo "==> Building Rust crates (bottomless-fskit-ffi, bottomless-cli) [${BUILD_PROFILE}]"
CARGO_ARGS=(-p bottomless-fskit-ffi -p bottomless-cli)
if [[ "${BUILD_PROFILE}" == "release" ]]; then
    CARGO_ARGS+=(--release)
fi
(cd "${REPO_ROOT}" && cargo build "${CARGO_ARGS[@]}")

CARGO_OUT_DIR="${REPO_ROOT}/target/${BUILD_PROFILE}"
FFI_LIB="${CARGO_OUT_DIR}/libbottomless_fskit_ffi.a"
CLI_BIN="${CARGO_OUT_DIR}/bottomless"

if [[ ! -f "${FFI_LIB}" ]]; then
    echo "error: expected static library not found: ${FFI_LIB}" >&2
    exit 1
fi
if [[ ! -f "${CLI_BIN}" ]]; then
    echo "error: expected CLI binary not found: ${CLI_BIN}" >&2
    exit 1
fi

echo "==> Building BottomlessFS Swift extension [${BUILD_PROFILE}]"
SWIFT_SCRATCH_DIR="${REPO_ROOT}/target/swift-build"
BOTTOMLESS_FFI_LIB_DIR="${CARGO_OUT_DIR}" \
BOTTOMLESS_BUILD_APPEX=1 \
    swift build --package-path "${REPO_ROOT}/macos" --scratch-path "${SWIFT_SCRATCH_DIR}" -c "${BUILD_PROFILE}" --product BottomlessFS

SWIFT_BIN_DIR="$(
    BOTTOMLESS_FFI_LIB_DIR="${CARGO_OUT_DIR}" \
    BOTTOMLESS_BUILD_APPEX=1 \
        swift build --package-path "${REPO_ROOT}/macos" --scratch-path "${SWIFT_SCRATCH_DIR}" -c "${BUILD_PROFILE}" --show-bin-path
)"
EXT_BIN="${SWIFT_BIN_DIR}/BottomlessFS"
if [[ ! -f "${EXT_BIN}" ]]; then
    echo "error: expected BottomlessFS binary not found: ${EXT_BIN}" >&2
    exit 1
fi

echo "==> Assembling Bottomless.app + BottomlessFS.appex in ${OUT_DIR}"
APP_DIR="${OUT_DIR}/Bottomless.app"
APP_CONTENTS="${APP_DIR}/Contents"
EXT_DIR="${APP_CONTENTS}/Extensions/BottomlessFS.appex"
EXT_CONTENTS="${EXT_DIR}/Contents"

rm -rf "${APP_DIR}"
mkdir -p "${APP_CONTENTS}/MacOS" "${EXT_CONTENTS}/MacOS"

cp "${CLI_BIN}" "${APP_CONTENTS}/MacOS/bottomless"
chmod +x "${APP_CONTENTS}/MacOS/bottomless"

cp "${EXT_BIN}" "${EXT_CONTENTS}/MacOS/BottomlessFS"
chmod +x "${EXT_CONTENTS}/MacOS/BottomlessFS"

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

render_template "${PACKAGING_DIR}/BottomlessApp-Info.plist.in" "${APP_CONTENTS}/Info.plist"
render_template "${PACKAGING_DIR}/BottomlessFS-Info.plist.in" "${EXT_CONTENTS}/Info.plist"
render_template "${PACKAGING_DIR}/BottomlessApp.entitlements.in" "${WORK_TMP}/BottomlessApp.entitlements"
render_template "${PACKAGING_DIR}/BottomlessFS.entitlements.in" "${WORK_TMP}/BottomlessFS.entitlements"

if [[ "${SIGN_MODE}" == "signed" ]]; then
    echo "==> Embedding provisioning profiles and signing inner-to-outer"
    cp "${EXT_PROFILE}" "${EXT_CONTENTS}/embedded.provisionprofile"
    cp "${APP_PROFILE}" "${APP_CONTENTS}/embedded.provisionprofile"

    codesign --force --options runtime --timestamp \
        --sign "${SIGN_IDENTITY}" \
        --entitlements "${WORK_TMP}/BottomlessFS.entitlements" \
        "${EXT_DIR}"

    codesign --force --options runtime --timestamp \
        --sign "${SIGN_IDENTITY}" \
        --entitlements "${WORK_TMP}/BottomlessApp.entitlements" \
        "${APP_DIR}"

    codesign --verify --deep --strict --verbose=2 "${APP_DIR}"
else
    echo "==> Applying ad-hoc signature (--unsigned)"
    codesign --force --sign - "${EXT_DIR}"
    codesign --force --sign - "${APP_DIR}"
    codesign --verify --deep --strict "${APP_DIR}"
fi

echo "==> Built ${APP_DIR}"
