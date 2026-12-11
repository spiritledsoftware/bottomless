#!/bin/sh
# Renders Formula/bottomless.rb for spiritledsoftware/homebrew-tap from a release's
# SHA256SUMS file. .github/workflows/homebrew.yml invokes this on every stable
# release and opens + squash-merges a PR in the tap.
#
#   scripts/homebrew-formula.sh VERSION SUMS
set -eu

if [ $# -ne 2 ]; then
  echo "usage: $0 VERSION SUMS" >&2
  exit 2
fi

version=$1
sums=$2

case $version in
v*)
  echo "$0: VERSION must be bare (e.g. 0.1.0), not $version" >&2
  exit 2
  ;;
esac

base="https://github.com/spiritledsoftware/bottomless/releases/download/v$version"

sum() {
  file="bottomless-v$version-$1.tar.gz"
  s=$(awk -v f="$file" '$2 == f || $2 == ("*" f) || $2 == ("./" f) { print $1 }' "$sums" | head -n1)
  case $s in
  *[!0-9a-fA-F]* | "")
    echo "$0: no sha256 for $file in $sums" >&2
    exit 1
    ;;
  esac
  if [ ${#s} -ne 64 ]; then
    echo "$0: invalid sha256 length for $file in $sums: $s" >&2
    exit 1
  fi
  printf '%s\n' "$s" | tr 'A-F' 'a-f'
}

mac_arm=$(sum aarch64-apple-darwin)
mac_intel=$(sum x86_64-apple-darwin)
linux_arm=$(sum aarch64-unknown-linux-musl)
linux_intel=$(sum x86_64-unknown-linux-musl)

cat <<EOF
class Bottomless < Formula
  desc "Local-first, object-storage-backed virtual filesystem for developer workstations"
  homepage "https://bottomless.spiritledsoftware.com"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "$base/bottomless-v$version-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    else
      url "$base/bottomless-v$version-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "$base/bottomless-v$version-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    else
      url "$base/bottomless-v$version-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "bin/bottomless"
  end
EOF

cat <<'EOF'

  def caveats
    <<~EOS
      On macOS, install macFUSE 5.5+ (FSKit backend) and enable its File System Extension:
        brew install --cask macfuse

      On Linux, ensure FUSE3 (fusermount3) is installed for unprivileged mounts:
        sudo apt-get install fuse3

      Run `bottomless doctor` to verify your host setup, then initialize a Volume:
        bottomless init --name default --remote s3://your-bucket/prefix
    EOS
  end

  test do
    assert_match "bottomless #{version}", shell_output("#{bin}/bottomless --version")
    assert_match "Bottomless Doctor", shell_output("#{bin}/bottomless doctor")
  end
end
EOF
