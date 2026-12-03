#!/bin/sh
# Build the traffic-capture debug image: ecapture, the tcap supervisor CLI, and the
# offline gRPC decoder tcap-decode with its bundled well-known protos. No gor: replay runs
# on upstream goreplay outside the image.
# Usage: build.sh [amd64|arm64]
# Never pushes.
#
# ecapture source, in precedence order (the first one that applies wins; see deps.env for
# the pinned release, repo, ref and sha):
#   1. ECAPTURE_BIN=<file>         copy this existing ecapture binary for $ARCH; nothing
#                                  is built or downloaded. VERSIONS records it as prebuilt.
#   2. ECAPTURE_SRC=<dir>          "dev mode": build that local source dir exactly as it
#                                  sits on disk (uncommitted changes included) and record
#                                  "<dir> <git rev-parse HEAD> dirty-diff-sha256=<sha256 of
#                                  git diff HEAD>" in VERSIONS.
#   3. ECAPTURE_BUILD_FROM_SOURCE=1  "pinned mode": clone deps.env's ECAPTURE_REPO at
#                                  ECAPTURE_REF, refuse unless its HEAD == ECAPTURE_SHA,
#                                  and build that clone.
#   4. (none of the above)         "release mode", the default: download
#                                  ${ECAPTURE_RELEASE_BASE}/${ECAPTURE_RELEASE}/ecapture-
#                                  ${ECAPTURE_RELEASE}-linux-$ARCH.tar.gz (cached in
#                                  dist/$ARCH/release/), refuse unless its sha256 equals
#                                  deps.env's ECAPTURE_RELEASE_SHA256_<AMD64|ARM64> (an
#                                  empty pin is refused too), and extract only its
#                                  ecapture binary. Nothing is cloned or compiled.
#
# Env overrides (or set BUILD_ENV=<file> to source them from a file, e.g. an internal
# build.env with real registry/proxy values -- see build.env.example):
#   TAG           image tag (default: $(date +%Y%m%d)-v1, +-arm64-local for arm64)
#   REGISTRY      container registry host (default: empty -> image is "traffic-capture:<tag>";
#                 when set, image is "$REGISTRY/$IMAGE_REPO:<tag>")
#   IMAGE_REPO    repo/path within the registry (default: traffic-capture)
#   GOPROXY       Go module proxy for the ecapture/tcap/tcap-decode builds (default:
#                 the public Go module proxy, https://proxy.golang.org)
#   ECAPTURE_RELEASE_BASE
#                 where release mode downloads from (default: ECAPTURE_REPO without
#                 ".git", plus "/releases/download"; may point at a mirror of the
#                 release assets laid out the same way: <base>/<release>/<tarball>)
#   ECAPTURE_RELEASE, ECAPTURE_RELEASE_SHA256_AMD64, ECAPTURE_RELEASE_SHA256_ARM64
#                 the release pin; set in deps.env, a value in the environment wins
#                 (set but empty counts as empty, and is refused)
#   SKIP_DOCKER=1 stop after writing dist/$ARCH/VERSIONS: no image build (CI builds the
#                 multi-arch image itself with buildx from dist/). The "ecapture -v"
#                 capture still runs ecapture in a throwaway linux/$ARCH container.
#
# The image is built from the context dist/ (not dist/$ARCH) with
# --platform linux/$ARCH --build-arg TARGETARCH=$ARCH, so the single Dockerfile serves
# both this script and a multi-arch buildx build. build.sh writes dist/.dockerignore, an
# allowlist of the files the Dockerfile copies, so the src/ and release/ caches are never
# sent as build context.
set -eu

ARCH=${1:-amd64}
case "$ARCH" in
  amd64|arm64) ;;
  *) echo "unsupported arch: $ARCH (expected amd64 or arm64)" >&2; exit 2 ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
DIST=$HERE/dist
CTX=$DIST/$ARCH
SRC_CACHE=$CTX/src
REL_CACHE=$CTX/release
mkdir -p "$CTX"

[ -n "${BUILD_ENV:-}" ] && [ -f "$BUILD_ENV" ] && . "$BUILD_ENV"
# deps.env assigns the release pin unconditionally; keep any value the environment (or
# BUILD_ENV) already set, including an empty one, so a pin can be tested without editing
# the file.
ENV_RELEASE=${ECAPTURE_RELEASE-__unset__}
ENV_SHA_AMD64=${ECAPTURE_RELEASE_SHA256_AMD64-__unset__}
ENV_SHA_ARM64=${ECAPTURE_RELEASE_SHA256_ARM64-__unset__}
[ -f "$HERE/deps.env" ] && . "$HERE/deps.env"
[ "$ENV_RELEASE" = __unset__ ] || ECAPTURE_RELEASE=$ENV_RELEASE
[ "$ENV_SHA_AMD64" = __unset__ ] || ECAPTURE_RELEASE_SHA256_AMD64=$ENV_SHA_AMD64
[ "$ENV_SHA_ARM64" = __unset__ ] || ECAPTURE_RELEASE_SHA256_ARM64=$ENV_SHA_ARM64

TAG=${TAG:-$(date +%Y%m%d)-v1}
[ "$ARCH" = arm64 ] && TAG=$TAG-arm64-local
REGISTRY=${REGISTRY:-}
IMAGE_REPO=${IMAGE_REPO:-traffic-capture}
GOPROXY=${GOPROXY:-https://proxy.golang.org}
if [ -n "$REGISTRY" ]; then
  IMG="$REGISTRY/$IMAGE_REPO:$TAG"
else
  IMG="traffic-capture:$TAG"
fi

: "${ECAPTURE_REPO:?deps.env must set ECAPTURE_REPO}"
: "${GO_TOOLCHAIN:?deps.env must set GO_TOOLCHAIN}"
ECAPTURE_RELEASE_BASE=${ECAPTURE_RELEASE_BASE:-${ECAPTURE_REPO%.git}/releases/download}
ECAPTURE_RELEASE_BASE=${ECAPTURE_RELEASE_BASE%/}

if [ -n "${ECAPTURE_BIN:-}" ]; then
  ECAPTURE_MODE=prebuilt
elif [ -n "${ECAPTURE_SRC:-}" ]; then
  ECAPTURE_MODE=dev
elif [ "${ECAPTURE_BUILD_FROM_SOURCE:-}" = 1 ]; then
  ECAPTURE_MODE=pinned
else
  ECAPTURE_MODE=release
fi

# sha256_of file: the hex sha256 of file ("-" reads stdin). shasum where present, else
# sha256sum; used for every sha256 this script computes.
sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    sha256sum "$1" | cut -d' ' -f1
  fi
}

# download url dest: fetch url to dest with curl (or wget), failing on HTTP errors.
download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --tries=3 -O "$2" "$1"
  else
    echo "release mode needs curl or wget on the host; found neither" >&2
    exit 1
  fi
}

# resolve_src kind repo ref sha srcdir_val: echoes the source dir to build from, and
# appends a VERSIONS line to $CTX/VERSIONS.sources (dev mode: "<dir> <rev>
# dirty-diff-sha256=..."; pinned mode: clones repo@ref into the cache and fails unless
# its HEAD == sha). Called only for a source build (dev or pinned mode).
resolve_src() {
  kind=$1; repo=$2; ref=$3; sha=$4; srcdir_val=$5
  if [ -n "$srcdir_val" ]; then
    rev=$(git -C "$srcdir_val" rev-parse HEAD)
    dirty=$(git -C "$srcdir_val" diff HEAD -- . | sha256_of -)
    echo "$kind: $srcdir_val $rev dirty-diff-sha256=$dirty (dev mode)" >>"$CTX/VERSIONS.sources"
    echo "$srcdir_val"
    return
  fi
  mkdir -p "$SRC_CACHE"
  dest="$SRC_CACHE/$kind"
  rm -rf "$dest"
  git -c advice.detachedHead=false clone -q --branch "$ref" "$repo" "$dest" >&2
  got=$(git -C "$dest" rev-parse HEAD)
  if [ "$got" != "$sha" ]; then
    echo "$kind: pinned clone of $repo@$ref is $got, deps.env expects $sha -- refusing" >&2
    exit 1
  fi
  echo "$kind: repo=$repo ref=$ref sha=$sha (pinned mode)" >>"$CTX/VERSIONS.sources"
  echo "$dest"
}

# fetch_release: release mode. Downloads (or reuses the cached) release tarball for $ARCH,
# refuses unless its sha256 equals the deps.env pin, extracts only the ecapture binary to
# $CTX/ecapture, and appends the VERSIONS line.
fetch_release() {
  : "${ECAPTURE_RELEASE:?deps.env must set ECAPTURE_RELEASE (or use ECAPTURE_BUILD_FROM_SOURCE=1)}"
  case "$ARCH" in
    amd64) pin_var=ECAPTURE_RELEASE_SHA256_AMD64; want=${ECAPTURE_RELEASE_SHA256_AMD64:-} ;;
    arm64) pin_var=ECAPTURE_RELEASE_SHA256_ARM64; want=${ECAPTURE_RELEASE_SHA256_ARM64:-} ;;
  esac
  if [ -z "$want" ]; then
    echo "ecapture: $pin_var is empty -- refusing to use an unverified release (set it in deps.env from the release's checksum-$ECAPTURE_RELEASE.txt)" >&2
    exit 1
  fi
  tarball=ecapture-$ECAPTURE_RELEASE-linux-$ARCH.tar.gz
  url=$ECAPTURE_RELEASE_BASE/$ECAPTURE_RELEASE/$tarball
  cached=$REL_CACHE/$tarball
  mkdir -p "$REL_CACHE"
  if [ -f "$cached" ] && [ "$(sha256_of "$cached")" = "$want" ]; then
    echo ">> ecapture ($ARCH): release $ECAPTURE_RELEASE, cached $tarball matches the pin"
  else
    echo ">> ecapture ($ARCH): downloading $url"
    rm -f "$cached.part"
    download "$url" "$cached.part"
    mv "$cached.part" "$cached"
  fi
  got=$(sha256_of "$cached")
  if [ "$got" != "$want" ]; then
    echo "ecapture: $tarball sha256 is $got, $pin_var expects $want -- refusing" >&2
    exit 1
  fi
  member=$(tar -tzf "$cached" | grep -E '(^|/)ecapture$' || true)
  if [ -z "$member" ] || [ "$(printf '%s\n' "$member" | wc -l | tr -d ' ')" != 1 ]; then
    echo "ecapture: $tarball must hold exactly one ecapture binary; found: ${member:-none}" >&2
    exit 1
  fi
  rm -f "$CTX/ecapture"
  tar -xzOf "$cached" "$member" >"$CTX/ecapture.part"
  chmod 0755 "$CTX/ecapture.part"
  if [ ! -s "$CTX/ecapture.part" ] || [ ! -x "$CTX/ecapture.part" ]; then
    echo "ecapture: $member extracted from $tarball is empty or not executable -- refusing" >&2
    exit 1
  fi
  mv "$CTX/ecapture.part" "$CTX/ecapture"
  echo "ecapture: release=$ECAPTURE_RELEASE tarball=$tarball sha256=$got from=$ECAPTURE_RELEASE_BASE (release mode)" >>"$CTX/VERSIONS.sources"
}

: >"$CTX/VERSIONS.sources"
case "$ECAPTURE_MODE" in
  prebuilt)
    if [ ! -f "$ECAPTURE_BIN" ]; then
      echo "ECAPTURE_BIN=$ECAPTURE_BIN is not a file" >&2
      exit 1
    fi
    echo ">> ecapture ($ARCH): prebuilt, copying $ECAPTURE_BIN"
    cp "$ECAPTURE_BIN" "$CTX/ecapture"
    echo "ecapture: prebuilt from $ECAPTURE_BIN" >>"$CTX/VERSIONS.sources"
    ;;
  dev|pinned)
    : "${ECAPTURE_REF:?deps.env must set ECAPTURE_REF}"
    : "${ECAPTURE_SHA:?deps.env must set ECAPTURE_SHA}"
    ECAPTURE_SRCDIR=$(resolve_src ecapture "$ECAPTURE_REPO" "$ECAPTURE_REF" "$ECAPTURE_SHA" "${ECAPTURE_SRC:-}")
    echo ">> ecapture ($ARCH, $ECAPTURE_MODE mode, built from $ECAPTURE_SRCDIR)"
    GOPROXY="$GOPROXY" "$HERE/ecapture/build-ecapture.sh" "$ARCH" "$CTX" "$ECAPTURE_SRCDIR"
    mv "$CTX/ecapture-$ARCH" "$CTX/ecapture"
    ;;
  release)
    fetch_release
    ;;
esac

echo ">> tcap ($ARCH, GOTOOLCHAIN=$GO_TOOLCHAIN, host build)"
(cd "$HERE" && GOPROXY="$GOPROXY" GOTOOLCHAIN="$GO_TOOLCHAIN" CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -o "dist/$ARCH/tcap" ./cmd/tcap)

echo ">> tcap-decode ($ARCH, GOTOOLCHAIN=$GO_TOOLCHAIN, host build)"
(cd "$HERE" && GOPROXY="$GOPROXY" GOTOOLCHAIN="$GO_TOOLCHAIN" CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -o "dist/$ARCH/tcap-decode" ./cmd/tcap-decode)

# The well-known protos tcap-decode imports, bundled so decoding works with no egress.
# The file list lives only in internal/grpcdecode; tcap-decode's hidden
# --fetch-well-known flag downloads it (host build, so it runs here) and exits non-zero
# unless every file arrived non-empty.
echo ">> well-known protos (into $CTX/well-known, via tcap-decode --fetch-well-known)"
rm -rf "$CTX/well-known"
(cd "$HERE" && GOPROXY="$GOPROXY" GOTOOLCHAIN="$GO_TOOLCHAIN" go run ./cmd/tcap-decode --fetch-well-known "$CTX/well-known")
# The protos come from upstream branches, so record what was bundled: the sha256 of the
# per-file "sha256  ./<path>" list, in byte-sorted path order (deterministic).
WELL_KNOWN_SHA=$(cd "$CTX/well-known" && find . -type f | LC_ALL=C sort |
  while IFS= read -r f; do echo "$(sha256_of "$f")  $f"; done | sha256_of -)

# ecapture is the only binary with a version flag; tcap and tcap-decode are identified by
# this repo's commit and their sha256 below. ecapture is static, so the throwaway
# container needs no packages.
echo ">> capturing ecapture -v output ($ARCH, via a throwaway container)"
VEROUT=$(docker run --rm --platform linux/$ARCH -v "$CTX":/b:ro debian:bookworm-slim sh -c '
  echo "--- ecapture -v ---"; /b/ecapture -v 2>&1 || true
')

TCAP_COMMIT=$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo "no-commits")
if git -C "$HERE" rev-parse HEAD >/dev/null 2>&1; then
  git -C "$HERE" diff --quiet HEAD -- . && git -C "$HERE" diff --cached --quiet HEAD -- . || TCAP_COMMIT="$TCAP_COMMIT+dirty"
fi

echo ">> writing $CTX/VERSIONS"
{
  echo "built: $(date -u +%FT%TZ) arch=$ARCH traffic-capture-commit=$TCAP_COMMIT"
  cat "$CTX/VERSIONS.sources"
  echo "tcap module: go $(sed -n 's/^go //p' "$HERE/go.mod" | head -1), GOTOOLCHAIN=$GO_TOOLCHAIN"
  echo "binaries:"
  for f in ecapture tcap tcap-decode; do
    echo "  $f sha256=$(sha256_of "$CTX/$f")"
  done
  echo "well-known sha256=$WELL_KNOWN_SHA"
  echo "$VEROUT"
} > "$CTX/VERSIONS"
cat "$CTX/VERSIONS"

# The image build context is dist/ (the Dockerfile copies ${TARGETARCH}/...), here or in
# CI's buildx build. This allowlist keeps everything else there -- the src/ and release/
# caches, other arches' stale files, packaged archives -- out of the context.
# Literal per-arch paths (not */ globs), so both BuildKit's and the legacy builder's
# context walkers agree on what is sent.
{
  echo '# written by build.sh: send only what the Dockerfile copies'
  echo '*'
  for a in amd64 arm64; do
    [ -d "$DIST/$a" ] || continue
    for f in ecapture tcap tcap-decode VERSIONS well-known; do
      echo "!$a/$f"
    done
  done
} >"$DIST/.dockerignore"

if [ "${SKIP_DOCKER:-}" = 1 ]; then
  echo ">> SKIP_DOCKER=1: no image build; dist/$ARCH/ is ready for a buildx build from dist/"
  exit 0
fi

echo ">> docker build $IMG"
docker build --platform "linux/$ARCH" --build-arg "TARGETARCH=$ARCH" -t "$IMG" -f "$HERE/Dockerfile" "$DIST"
echo ">> built $IMG (not pushed)"
