#!/bin/sh
# Install a2a from a release asset, or build it from source when no asset exists.
# Usage: install.sh [--prefix DIR] [--version TAG] [--from-source [DIR]]
set -eu

PREFIX="${A2A_PREFIX:-/usr/local/bin}"
VERSION="${A2A_VERSION:-latest}"
FROM_SOURCE=""
SOURCE_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --from-source)
      FROM_SOURCE=1
      if [ "$#" -gt 1 ] && [ "${2#-}" = "$2" ]; then SOURCE_DIR="$2"; shift 2; else shift; fi
      ;;
    -h|--help)
      sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  MINGW*|MSYS*|CYGWIN*) OS=windows ;;
  *) echo "install.sh: unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "install.sh: unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

EXT=""
[ "$OS" = windows ] && EXT=".exe"
TARGET="$PREFIX/a2a$EXT"
TMPDIR_INSTALL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_INSTALL"' EXIT INT TERM

install_file() {
  src="$1"
  mkdir -p "$PREFIX"
  if [ -w "$PREFIX" ]; then
    cp "$src" "$TARGET"
    chmod 755 "$TARGET"
  else
    sudo mkdir -p "$PREFIX"
    sudo cp "$src" "$TARGET"
    sudo chmod 755 "$TARGET"
  fi
  echo "installed $TARGET"
}

download_release() {
  asset="a2a-${OS}-${ARCH}${EXT}"
  if [ -n "${A2A_RELEASE_BASE:-}" ]; then
    base="${A2A_RELEASE_BASE%/}"
  elif [ "$VERSION" = latest ]; then
    base="https://github.com/mmini-bot/a2a/releases/latest/download"
  else
    base="https://github.com/mmini-bot/a2a/releases/download/${VERSION}"
  fi
  url="$base/$asset"
  echo "downloading $url"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --connect-timeout 15 -o "$TMPDIR_INSTALL/$asset" "$url" || return 1
    curl -fsSL --max-time 15 -o "$TMPDIR_INSTALL/$asset.sha256" "$url.sha256" || {
      echo "install.sh: checksum file missing for $asset; refusing unverified install" >&2
      CHECKSUM_FATAL=1
      return 1
    }
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$TMPDIR_INSTALL/$asset" "$url" || return 1
    wget -q -O "$TMPDIR_INSTALL/$asset.sha256" "$url.sha256" || {
      echo "install.sh: checksum file missing for $asset; refusing unverified install" >&2
      CHECKSUM_FATAL=1
      return 1
    }
  else
    echo "install.sh: curl or wget is required for a release download" >&2
    return 1
  fi
  expected="$(awk '{print $1}' "$TMPDIR_INSTALL/$asset.sha256")"
  if [ -z "$expected" ]; then
    echo "install.sh: empty checksum for $asset; refusing unverified install" >&2
    CHECKSUM_FATAL=1
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$TMPDIR_INSTALL/$asset" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$TMPDIR_INSTALL/$asset" | awk '{print $1}')"
  fi
  if [ "$expected" != "$actual" ]; then
    echo "install.sh: sha256 mismatch for $asset" >&2
    CHECKSUM_FATAL=1
    return 1
  fi
  install_file "$TMPDIR_INSTALL/$asset"
}

build_source() {
  dir="$SOURCE_DIR"
  if [ -z "$dir" ]; then
    dir="$TMPDIR_INSTALL/src"
    if [ "$VERSION" = latest ]; then
      echo "no source directory given; cloning main from GitHub"
      git clone --depth 1 https://github.com/mmini-bot/a2a.git "$dir"
    else
      echo "no source directory given; cloning tag $VERSION from GitHub"
      git clone --depth 1 --branch "$VERSION" https://github.com/mmini-bot/a2a.git "$dir"
    fi
  fi
  if ! command -v go >/dev/null 2>&1; then
    echo "install.sh: release asset unavailable and Go is not installed" >&2
    exit 1
  fi
  echo "building a2a from $dir"
  commit="$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)"
  ldflags="-s -w"
  if [ -n "$commit" ]; then
    ldflags="$ldflags -X github.com/mmini-bot/a2a/internal/cli.Commit=$commit"
  fi
  if [ "$VERSION" != latest ]; then
    ldflags="$ldflags -X github.com/mmini-bot/a2a/internal/cli.Version=${VERSION#v}"
  fi
  (cd "$dir" && CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "$ldflags" -o "$TMPDIR_INSTALL/a2a$EXT" ./cmd/a2a)
  install_file "$TMPDIR_INSTALL/a2a$EXT"
}

if [ -n "$FROM_SOURCE" ]; then
  build_source
  exit 0
fi

CHECKSUM_FATAL=0
if ! download_release; then
  if [ "$CHECKSUM_FATAL" = 1 ]; then
    exit 1
  fi
  if command -v go >/dev/null 2>&1; then
    echo "install.sh: release asset not found; falling back to a source build" >&2
    build_source
  else
    echo "install.sh: no release asset for ${OS}-${ARCH} and Go is not installed" >&2
    exit 1
  fi
fi
