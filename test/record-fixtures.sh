#!/usr/bin/env bash
# Records the gotls-capture bench fixtures with stock ecapture v2.12.0 inside one
# privileged container, and drops the gzipped jsonl + meta.json pairs into
# internal/adapter/testdata/.
#
# Usage: record-fixtures.sh [arch]   (default arch: arm64, matching the host/OrbStack VM)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TESTDATA_DIR="$MODULE_DIR/internal/adapter/testdata"
BIN_DIR="$SCRIPT_DIR/bin"
ECAPTURE_DIR="$SCRIPT_DIR/.ecapture"
ARCH="${1:-arm64}"
IMAGE="gotls-capture-e2e:latest"
CONTAINER="gotls-capture-fixtures"
MAX_BYTES=$((2 * 1024 * 1024))
# ONLY: space-separated fixture names to (re-)record, e.g. ONLY="h2_large h1_start".
# Default "all" records every fixture, as before. Fixtures not in ONLY are left untouched
# (their existing testdata/meta pair is neither re-recorded nor removed).
ONLY="${ONLY:-all}"

OUT_HOST_DIR="${OUT_HOST_DIR:-$(mktemp -d)}"
echo "OUT_HOST_DIR=$OUT_HOST_DIR" >&2

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p "$BIN_DIR" "$TESTDATA_DIR"

echo "== building bench binaries (linux/$ARCH) ==" >&2
( cd "$MODULE_DIR" && GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/server" ./test/bench/server )
( cd "$MODULE_DIR" && GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/client" ./test/bench/client )

echo "== fetching + verifying ecapture (linux/$ARCH) ==" >&2
ECAPTURE_BIN="$("$SCRIPT_DIR/fetch-ecapture-release.sh" "$ARCH" "$ECAPTURE_DIR")"
ECAPTURE_BIN_DIR="$(dirname "$ECAPTURE_BIN")"

echo "== building e2e image ==" >&2
docker build --platform "linux/$ARCH" -f "$SCRIPT_DIR/Dockerfile.e2e" -t "$IMAGE" "$SCRIPT_DIR" >&2

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" --privileged --platform "linux/$ARCH" \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v "$BIN_DIR:/b:ro" \
  -v "$ECAPTURE_BIN_DIR:/ecapture:ro" \
  -v "$OUT_HOST_DIR:/out" \
  --add-host bench.local:127.0.0.1 --add-host bench-other.local:127.0.0.1 \
  "$IMAGE" sleep infinity >/dev/null

echo "== starting bench servers (:9443 target, :9444 other) ==" >&2
docker exec -d "$CONTAINER" sh -c "/b/server -addr 127.0.0.1:9443 -cert-out /tmp/ca-target.pem > /out/server-target.log 2>&1"
docker exec -d "$CONTAINER" sh -c "/b/server -addr 127.0.0.1:9444 -cert-out /tmp/ca-other.pem > /out/server-other.log 2>&1"
sleep 1
docker exec "$CONTAINER" sh -c "test -s /tmp/ca-target.pem && test -s /tmp/ca-other.pem"

CA="/tmp/ca-target.pem,/tmp/ca-other.pem"

# finish_fixture name proto attach sent: gzip the raw jsonl, enforce the 2MB cap, copy the
# pair into testdata/, and write meta.json per the fixed schema.
finish_fixture() {
  local name="$1" proto="$2" attach="$3" sent="$4"
  if [ -z "$sent" ] || [ "$sent" -le 0 ] 2>/dev/null; then
    echo "FIXTURE $name: client reported sent<=0 (RESULT n=$sent); aborting" >&2
    exit 1
  fi
  gzip -f "$OUT_HOST_DIR/$name.jsonl"
  local size
  size=$(wc -c < "$OUT_HOST_DIR/$name.jsonl.gz" | tr -d ' ')
  if [ "$size" -gt "$MAX_BYTES" ]; then
    echo "FIXTURE $name: $size bytes exceeds the 2MB cap" >&2
    exit 1
  fi
  cp "$OUT_HOST_DIR/$name.jsonl.gz" "$TESTDATA_DIR/$name.jsonl.gz"
  cat > "$TESTDATA_DIR/$name.meta.json" <<EOF
{"sent": $sent, "target_port": 9443, "other_port": 9444, "attach": "$attach", "proto": "$proto"}
EOF
  echo "fixture $name: sent=$sent attach=$attach proto=$proto size=${size}B -> $TESTDATA_DIR/$name.jsonl.gz" >&2
}

# record_start name proto client-args...: attach ecapture to the client ELF *before* the
# client process starts (attach=start), then run the client to completion.
record_start() {
  local name="$1" proto="$2"; shift 2
  docker exec "$CONTAINER" sh -c "pkill -INT ecapture 2>/dev/null; sleep 1; rm -f /out/$name.jsonl /out/$name.ecap.log; true"
  docker exec -d "$CONTAINER" sh -c "/ecapture/ecapture gotls --elfpath /b/client --text-source hook --perf-reorder --output /out/$name.jsonl > /out/$name.ecap.log 2>&1"
  sleep 4
  local out
  out="$(docker exec "$CONTAINER" sh -c "/b/client -host https://bench.local:9443 -ca $CA $* 2>&1")"
  echo "$out" >&2
  sleep 2
  docker exec "$CONTAINER" sh -c "pkill -INT ecapture; sleep 2" || true
  local sent
  sent="$(printf '%s' "$out" | grep -oE 'n=[0-9]+' | head -1 | cut -d= -f2 || true)"
  finish_fixture "$name" "$proto" start "$sent"
}

# record_mid name proto attach_at_secs client-args...: start the client first, let it run
# unobserved, then attach ecapture mid-connection at t=attach_at_secs (attach=mid) and wait
# for the client to finish before detaching.
record_mid() {
  local name="$1" proto="$2" attach_at="$3"; shift 3
  # Note: pkill/pgrep use -x (exact comm-name match) rather than -f, because -f matches
  # against the full cmdline and would self-match this very "sh -c ...client..." wrapper.
  docker exec "$CONTAINER" sh -c "pkill -INT ecapture 2>/dev/null; pkill -x client 2>/dev/null; sleep 1; rm -f /out/$name.jsonl /out/$name.ecap.log /out/$name.client.log; true"
  docker exec -d "$CONTAINER" sh -c "/b/client -host https://bench.local:9443 -ca $CA $* > /out/$name.client.log 2>&1"
  sleep "$attach_at"
  docker exec -d "$CONTAINER" sh -c "/ecapture/ecapture gotls --elfpath /b/client --text-source hook --perf-reorder --output /out/$name.jsonl > /out/$name.ecap.log 2>&1"
  while docker exec "$CONTAINER" sh -c "pgrep -x client >/dev/null 2>&1"; do sleep 1; done
  sleep 2
  docker exec "$CONTAINER" sh -c "pkill -INT ecapture; sleep 2" || true
  local sent
  sent="$(docker exec "$CONTAINER" sh -c "cat /out/$name.client.log" | grep -oE 'n=[0-9]+' | head -1 | cut -d= -f2 || true)"
  finish_fixture "$name" "$proto" mid "$sent"
}

# wanted name: true (0) if ONLY is "all" or lists name, false (1) otherwise.
wanted() {
  local name="$1"
  [ "$ONLY" = "all" ] && return 0
  case " $ONLY " in
    *" $name "*) return 0 ;;
    *) return 1 ;;
  esac
}

echo "== recording fixtures (ONLY=$ONLY) ==" >&2
# h2_start and h1_start: bodies pinned small on 2026-12-03: the fixtures predate the
# random-hex default; large bodies are covered by h2_large. Final parameters:
#   h2_start h2 -rate 20 -duration 10s -auth -other https://bench-other.local:9444 -body-kb 1
#   h1_start h1 -rate 20 -duration 10s -auth -http1 -body-kb 1
if wanted h2_start; then
  record_start h2_start h2 -rate 20 -duration 10s -auth -other https://bench-other.local:9444 -body-kb 1
else
  echo "skip h2_start (not in ONLY)" >&2
fi
if wanted h2_mid_varying; then
  record_mid h2_mid_varying h2 20 -rate 20 -duration 40s -auth
else
  echo "skip h2_mid_varying (not in ONLY)" >&2
fi
if wanted h2_mid_const; then
  record_mid h2_mid_const h2 20 -rate 20 -duration 40s -auth -const
else
  echo "skip h2_mid_const (not in ONLY)" >&2
fi
if wanted h2_large; then
  # Lower rate/duration than before (sent~20, not 50): with non-repetitive (hex) bodies the
  # captured jsonl no longer gzips anywhere near as well as the old single-repeated-byte
  # filler, so the same sent count would blow the 2MB fixture cap. body-kb is unchanged at
  # 100 (the 102400 +/- 1024 size assertion depends on it); only the request count shrinks.
  record_start h2_large h2 -rate 4 -duration 5s -body-kb 100 -auth
else
  echo "skip h2_large (not in ONLY)" >&2
fi
if wanted h1_start; then
  # The h1_start fixture in the tree was not re-recorded on 2026-12-03 because fresh
  # HTTP/1.1 recordings over-count requests (docs/issues/0005); re-record it once that is fixed.
  record_start h1_start h1 -rate 20 -duration 10s -auth -http1 -body-kb 1
else
  echo "skip h1_start (not in ONLY)" >&2
fi

echo "== secret scan (both counts below must be 0) ==" >&2
# gzip -dc (not zcat): macOS's zcat only handles .Z files, not .gz.
gzip -dc "$TESTDATA_DIR"/*.jsonl.gz | grep -c es.amazonaws.com || true
gzip -dc "$TESTDATA_DIR"/*.jsonl.gz | grep -c 'vpc-' || true

echo "== authorization header check (fails the script on any non-dummy value) ==" >&2
python3 "$SCRIPT_DIR/check-auth-header.py" "$TESTDATA_DIR"/*.jsonl.gz

echo "== done: $(ls "$TESTDATA_DIR"/*.jsonl.gz | wc -l | tr -d ' ') fixture pairs in $TESTDATA_DIR ==" >&2
