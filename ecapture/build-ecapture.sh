#!/bin/sh
# Build ecapture (gotls probe, in-kernel --dst/--dst-host filter with periodic
# re-resolve, --write-only, variable-size perf events) from an existing source
# directory. Does NOT clone or patch anything -- the caller (build.sh) decides
# whether <srcdir> is a working tree built as-is or a freshly pinned clone.
#
# Usage: build-ecapture.sh <amd64|arm64> <workdir> <srcdir>
# Needs network on the host (Go modules, unless the module cache is already
# warm) to download dependencies; compiles in the builder container.
set -eu

usage() {
  echo "usage: $0 <amd64|arm64> <workdir> <srcdir>" >&2
  exit 2
}

[ $# -eq 3 ] || usage
ARCH=$1; WORK=$2; SRC=$3
HERE=$(cd "$(dirname "$0")" && pwd)

case "$ARCH" in
  amd64|arm64) ;;
  *) echo "unsupported arch: $ARCH (expected amd64 or arm64)" >&2; exit 2 ;;
esac

[ -d "$SRC" ] || { echo "srcdir not found: $SRC" >&2; exit 2; }
mkdir -p "$WORK"

# Initialise the lib/libpcap submodule only if it's missing (a fresh clone, or
# a working tree that never ran `git submodule update --init`).
if [ ! -s "$SRC/lib/libpcap/pcap.h" ]; then
  if git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1; then
    echo "lib/libpcap submodule missing; initializing" >&2
    git -C "$SRC" submodule update -q --init --depth 1 lib/libpcap
  else
    echo "lib/libpcap is missing and $SRC is not a git repo; cannot initialize the submodule" >&2
    exit 1
  fi
fi

docker build -q --platform "linux/$ARCH" -t "ecapture-builder:$ARCH" -f "$HERE/Dockerfile.builder" "$HERE" >/dev/null

BUILD_CMD='git config --global --add safe.directory "*" && make build_core >/tmp/build.log 2>&1 || { tail -40 /tmp/build.log; exit 1; }; go test ./internal/probe/gotls/ ./cli/cmd/ -count=1'

# GOPROXY: whatever the environment already has (e.g. from build.env), falling
# back to the public Go module proxy. Used for both the host download attempt
# below and the in-container fallback.
GOPROXY="${GOPROXY:-https://proxy.golang.org}"

# Proven approach: download modules on the host, mount the host module cache
# read-only into the container, and build fully offline (GOPROXY=off). GOSUMDB
# stays at its default (sum.golang.org); never set it to off or pass -insecure.
MODDL_LOG=$(mktemp)
if (cd "$SRC" && GOPROXY="$GOPROXY" GOTOOLCHAIN=auto go mod download) >"$MODDL_LOG" 2>&1; then
  MC=$(cd "$SRC" && GOTOOLCHAIN=auto go env GOMODCACHE)
  rm -f "$MODDL_LOG"
  docker run --rm --platform "linux/$ARCH" -v "$SRC":/src -v "$MC":/go/pkg/mod:ro \
    -e GOFLAGS=-mod=mod -e GOPROXY=off -e GOTOOLCHAIN=local -e GOCACHE=/tmp/gocache -w /src \
    "ecapture-builder:$ARCH" sh -c "$BUILD_CMD"
else
  echo "host 'go mod download' failed, falling back to GOPROXY=$GOPROXY inside the container:" >&2
  cat "$MODDL_LOG" >&2
  rm -f "$MODDL_LOG"
  docker run --rm --platform "linux/$ARCH" -v "$SRC":/src \
    -e GOFLAGS=-mod=mod -e GOPROXY="$GOPROXY" -e GOTOOLCHAIN=local -e GOCACHE=/tmp/gocache -w /src \
    "ecapture-builder:$ARCH" sh -c "$BUILD_CMD"
fi

cp "$SRC/bin/ecapture" "$WORK/ecapture-$ARCH"
file "$WORK/ecapture-$ARCH"
