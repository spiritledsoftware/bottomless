#!/usr/bin/env bash
# Installs bottomless from a GitHub release on macOS or Linux:
#
#   curl -fsSL https://bottomless.spiritledsoftware.com/install.sh | bash
#
# BOTTOMLESS_VERSION   a release tag, such as v0.1.0 (default: the latest)
# BOTTOMLESS_PREFIX    prefix where bin/bottomless goes (default: ~/.local)
# BOTTOMLESS_BASE_URL  where the tarballs live (default: the release's download URL;
#                      CI points it at its own builds alongside BOTTOMLESS_VERSION)
set -euo pipefail

repo="spiritledsoftware/bottomless"
version="${BOTTOMLESS_VERSION:-latest}"
prefix="${BOTTOMLESS_PREFIX:-$HOME/.local}"
bin_dir="$prefix/bin"

say() { printf 'bottomless install: %s\n' "$*" >&2; }
die() {
  say "$*"
  exit 1
}

host_os="$(uname -s)"
case "$host_os" in
Darwin) os=apple-darwin ;;
Linux) os=unknown-linux-musl ;;
*) die "no prebuilt release for $host_os; build from source with cargo install --git https://github.com/$repo bottomless-cli" ;;
esac
case "$(uname -m)" in
arm64 | aarch64) arch=aarch64 ;;
x86_64 | amd64) arch=x86_64 ;;
*) die "no prebuilt release for $(uname -m); build from source with cargo install --git https://github.com/$repo bottomless-cli" ;;
esac
target="$arch-$os"

command -v curl >/dev/null || die "needs curl"
command -v tar >/dev/null || die "needs tar"
if command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "needs sha256sum or shasum to verify the download"
fi

if [ "$version" = latest ]; then
  [ -z "${BOTTOMLESS_BASE_URL:-}" ] || die "BOTTOMLESS_VERSION must be set when BOTTOMLESS_BASE_URL is set"
  latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")" ||
    die "couldn't resolve latest release tag for $repo"
  version="${latest_url##*/}"
  case "$version" in
  v*) ;;
  *) die "couldn't resolve a release tag from $latest_url" ;;
  esac
fi

pkg="bottomless-$version-$target"
tarball="$pkg.tar.gz"

if [ -n "${BOTTOMLESS_BASE_URL:-}" ]; then
  base="${BOTTOMLESS_BASE_URL%/}"
else
  base="https://github.com/$repo/releases/download/$version"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

say "downloading $base/$tarball"
curl -fsSL --retry 3 -o "$tmp/$tarball" "$base/$tarball" ||
  die "couldn't download $base/$tarball"

want=""
if curl -fsSL --retry 3 -o "$tmp/$tarball.sha256" "$base/$tarball.sha256" 2>/dev/null; then
  want="$(awk '{ print $1 }' "$tmp/$tarball.sha256" | head -n1)"
elif curl -fsSL --retry 3 -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" 2>/dev/null; then
  want="$(awk -v f="$tarball" '$2 == f || $2 == ("*" f) || $2 == ("./" f) { print $1 }' "$tmp/SHA256SUMS" | head -n1)"
else
  die "couldn't download checksum ($tarball.sha256 or SHA256SUMS) from $base"
fi
[ -n "$want" ] || die "no sha256 entry for $tarball"
got="$(sha256 "$tmp/$tarball")"
[ "$want" = "$got" ] || die "$tarball's checksum is $got, not $want"

tar -xzf "$tmp/$tarball" -C "$tmp"
unpacked="$tmp/$pkg"
[ -f "$unpacked/bin/bottomless" ] || die "$tarball has no bin/bottomless in it"

mkdir -p "$bin_dir"

# Copy to a fresh temp path beside the destination and rename over it: on macOS,
# overwriting a signed binary in place makes the kernel kill it at launch.
install_file() {
  local src="$1" dst="$2" mode="$3"
  local stage="$dst.new.$$"
  cp "$src" "$stage"
  chmod "$mode" "$stage"
  mv -f "$stage" "$dst"
}

install_file "$unpacked/bin/bottomless" "$bin_dir/bottomless" 0755

installed="$("$bin_dir/bottomless" --version)" || die "$bin_dir/bottomless doesn't run"
say "installed ${installed%%$'\n'*} into $bin_dir/bottomless"
case ":$PATH:" in
*":$bin_dir:"*) ;;
*) say "$bin_dir isn't on your PATH; add it to use bottomless" ;;
esac

if [ "$host_os" = "Darwin" ]; then
  say "macOS prerequisite: install macFUSE 5.5+ (e.g. 'brew install --cask macfuse') and enable its File System Extension in System Settings"
else
  say "Linux prerequisite: ensure FUSE3 ('fuse3' package / fusermount3) is installed for unprivileged mounts"
fi
say "run 'bottomless doctor' to verify your host setup, then 'bottomless init --name default --remote s3://...'"
