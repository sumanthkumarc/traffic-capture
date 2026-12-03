#!/bin/sh
# Package the release archives from what build.sh left in dist/: for each arch dir
# dist/<arch>/ that holds a full build, write
#   dist/traffic-capture-<tag>-linux-<arch>.tar.gz
# with one top-level dir traffic-capture-<tag>-linux-<arch>/ holding tcap, tcap-decode,
# VERSIONS, well-known/, LICENSE, NOTICE and README.md, then
#   dist/checksum-<tag>.txt
# with the sha256 of each archive written (file names only, `shasum -a 256 -c` format).
# The ecapture binary is NOT included: it is the ecapture fork release's own asset (see
# deps.env), and the image carries it.
#
# Usage: test/package-release.sh <tag>
# Run build.sh first (SKIP_DOCKER=1 is enough) for each arch to package.
set -eu

[ $# -eq 1 ] || { echo "usage: $0 <tag>" >&2; exit 2; }
TAG=$1
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIST=$HERE/dist

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    sha256sum "$1" | cut -d' ' -f1
  fi
}

# Every member is stored as owned by root (0:0), so the archives never carry the build
# user's name or uid. bsdtar (macOS) also stores extended attributes and resource forks
# unless told not to; GNU tar has no --no-mac-metadata. COPYFILE_DISABLE stops macOS "._"
# files either way. GNU tar also pins every member's mtime to SOURCE_DATE_EPOCH when that
# is set (reproducible builds convention); bsdtar has no such flag, so it keeps file mtimes.
if tar --version 2>/dev/null | grep -q GNU; then
  TAR_FLAGS="--owner=0 --group=0 --numeric-owner"
  if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    TAR_FLAGS="$TAR_FLAGS --mtime=@$SOURCE_DATE_EPOCH"
  fi
else
  TAR_FLAGS="--uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata"
fi
export COPYFILE_DISABLE=1

# Remove this tag's archives and checksum file from any earlier run first, so an arch
# skipped below cannot leave an archive behind with no checksum line.
rm -f "$DIST/traffic-capture-$TAG-linux-"*.tar.gz "$DIST/checksum-$TAG.txt"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT INT TERM

archives=
for arch in amd64 arm64; do
  src=$DIST/$arch
  [ -d "$src" ] || continue
  missing=
  for f in tcap tcap-decode VERSIONS well-known; do
    [ -e "$src/$f" ] || missing="$missing $f"
  done
  if [ -n "$missing" ]; then
    echo "skipping $arch: dist/$arch lacks:$missing (run build.sh $arch first)" >&2
    continue
  fi
  name=traffic-capture-$TAG-linux-$arch
  dir=$STAGE/$name
  mkdir -p "$dir"
  cp "$src/tcap" "$src/tcap-decode" "$src/VERSIONS" "$dir/"
  cp -R "$src/well-known" "$dir/well-known"
  cp "$HERE/LICENSE" "$HERE/NOTICE" "$HERE/README.md" "$dir/"
  chmod 0755 "$dir/tcap" "$dir/tcap-decode"
  out=$DIST/$name.tar.gz
  # shellcheck disable=SC2086 # TAR_FLAGS is a word list on purpose
  tar $TAR_FLAGS -czf "$out" -C "$STAGE" "$name"
  echo ">> wrote dist/$name.tar.gz"
  archives="$archives $name.tar.gz"
done

if [ -z "$archives" ]; then
  echo "no arch under dist/ has a full build; nothing packaged" >&2
  exit 1
fi

sums=$DIST/checksum-$TAG.txt
: >"$sums"
for a in $archives; do
  echo "$(sha256_of "$DIST/$a")  $a" >>"$sums"
done
echo ">> wrote dist/checksum-$TAG.txt"
cat "$sums"
