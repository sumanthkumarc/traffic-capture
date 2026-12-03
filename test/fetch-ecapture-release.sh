#!/usr/bin/env bash
# Fetch and verify the stock ecapture v2.12.0 release for a given Linux arch, used to record
# the gotls-capture bench fixtures. Requires an authenticated `gh` CLI.
#
# Usage: fetch-ecapture-release.sh <arch> <outdir>
#   <arch>   amd64 or arm64 (matches ecapture's published Linux tarball naming)
#   <outdir> directory to download into and extract the tarball into (created if missing)
#
# Exits non-zero if the checksum does not match the published checksum file.
set -euo pipefail

REPO="gojue/ecapture"
TAG="v2.12.0"

usage() {
  echo "usage: $0 <arch> <outdir>" >&2
  exit 2
}

[ $# -eq 2 ] || usage
arch="$1"
outdir="$2"

case "$arch" in
  amd64|arm64) ;;
  *) echo "unsupported arch: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
esac

tarball="ecapture-${TAG}-linux-${arch}.tar.gz"
checksum_file="checksum-${TAG}.txt"

mkdir -p "$outdir"
outdir="$(cd "$outdir" && pwd)"

echo "fetching ${tarball} and ${checksum_file} from ${REPO}@${TAG} into ${outdir}" >&2
gh release download "$TAG" -R "$REPO" \
  -p "$tarball" \
  -p "$checksum_file" \
  -D "$outdir" \
  --clobber 1>&2

cd "$outdir"

# The published checksum file covers every platform's asset; narrow it to the one we fetched
# so `shasum -c` doesn't fail on assets we didn't download.
want_line="$(grep -E "[[:space:]]${tarball}\$" "$checksum_file" || true)"
if [ -z "$want_line" ]; then
  echo "no checksum entry for ${tarball} in ${checksum_file}" >&2
  exit 1
fi
scoped_checksum_file="checksum-${arch}.txt"
printf '%s\n' "$want_line" > "$scoped_checksum_file"

if ! shasum -a 256 -c "$scoped_checksum_file" 1>&2; then
  echo "checksum mismatch for ${tarball}; refusing to use it" >&2
  exit 1
fi

tar -xzf "$tarball" -C "$outdir"

extracted_dir="${outdir}/ecapture-${TAG}-linux-${arch}"
if [ ! -x "${extracted_dir}/ecapture" ]; then
  echo "extraction did not produce ${extracted_dir}/ecapture" >&2
  exit 1
fi

echo "verified and extracted: ${extracted_dir}/ecapture" >&2
echo "${extracted_dir}/ecapture"
