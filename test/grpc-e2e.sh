#!/usr/bin/env bash
# End-to-end test of tcap's gRPC capture path against a real (if hand-wired, see
# test/bench/grpc) grpc-go client/server pair, inside one --privileged container (same
# cgroup-bootstrap approach as test/local-e2e.sh): runs tcap (grpcs: --source tls
# against the client binary; h2c: --source plain --port <p>) -> a file output, then
# the image's own tcap-decode --from records against echo.proto (with the image's bundled
# well-known protos, so nothing is downloaded), and checks:
#   - decoded JSON count == sent (the client's own successfully-completed-call count);
#     grpcs: decoded == emitted instead, plus a bounded loss, sent - decoded <= 2% of sent
#     (see GRPCS_MAX_LOSS_PCT below)
#   - each decoded JSON request equals what the client sent (expected.jsonl); grpcs:
#     every decoded row matches a sent request, no unexpected rows, and the missing rows
#     stay within the same bound
#   - 0 authorization headers in the decoded output
#   - the accounting identity holds (emitted+partial[+authMismatch]+lost+outOfOrder == n)
#   - foreignConns=0
#   - grpcs: a second, jsonl-format output holds one line per record of the gor output
# h2c additionally runs a second, shorter session: SIGTERM tcap mid-traffic, then checks
# emitted == the records actually in the output file (the shutdown check).
#
# h2c runs on the plain source (ecapture tcp): inbound by
# port, so --target-pid is the SERVER (in its own cgroup, pod/b; ecapture filters on the
# capturing side's cgroup), after the same BTF preflight and startup-line check as
# h2c-out below. Its stats line must say "source=plain direction=read",
# with uncountableTails=0 and the identity including authMismatch. The SIGTERM run also
# checks that the SIGTERM landed mid-traffic and that the requests in flight at the stop
# are accounted: every request below the highest one captured that is not in the file
# is counted in lost/partial/outOfOrder/authMismatch, and nothing is counted twice
# (emitted+partial+authMismatch+lost+outOfOrder <= sent).
#
# h2c-sndbuf pins the plain source's "a call emits its return value, not its requested
# size" rule: the client sets a tiny socket send buffer (-sndbuf 4096; Linux doubles it,
# the effective value is logged and checked) and batches up to 256 KiB per write
# (-wbuf; a write is only cut short when it is larger than one loopback segment, ~64
# KiB, which grpc-go's default 32 KiB batch never is), so the kernel accepts only part
# of a large write and the rest goes out as a new write; bodies of 64/128/256 KiB make
# requests span many writes. The client counts its write(2) calls and the short ones,
# and some must be short. Two captures of the one flow (server in pod/b, client in
# pod/a): IN (--port, --target-pid <server>, the server's reads) and OUT (--dst-ip
# 127.0.0.1:<port>, --target-pid <client>, the client's short writes themselves). Each
# must decode exactly what was sent (count and bodies), with the identity exact and
# truncated=0, and the two must agree (CROSS); dupFrames is reported. A raw ecapture tcp
# on the client's sends (header lines only counted) reports each write call's return
# value (the sum of its events' Len) against the smallest body size.
#
# h2c-out tests the plain source (ecapture tcp) from both ends of one h2c
# flow: the server runs in its own cgroup (pod/b), the client in pod/a dials
# bench.local:19400, and two tcap sessions run at once -- OUT (pod/capture,
# --dst-host bench.local:19400 --target-pid <client>: outbound by destination, the
# client's writes) and IN (pod/capture2, --port 19400 --target-pid <server>
# --ecapture-port 9901: inbound, the server's reads). It first asserts the kernel exposes
# BTF (/sys/kernel/btf/vmlinux; ecapture tcp needs it), then that each capture started
# with the expected direction, and checks:
#   - OUT: decoded == sent, content equal to the client's expected.jsonl, 0 authorization
#     headers, the accounting identity, uncountableTails=0, foreignConns=0, the stats line
#     says "source=plain direction=write", and the jsonl output has one line
#     per record of the gor output
#   - IN: decoded == sent, the accounting identity, the stats line says "direction=read"
#   - CROSS: IN and OUT saw the same requests: the multiset of (method, sha256 of the
#     decoded request) from IN is contained in OUT's, and both have the same size
#
# Earlier versions lost requests here, for three reasons, all fixed: grpc-go
# flushes its 32KiB write buffer mid-frame, and the adapter could not tell such a write
# from one cut short (fixed by ecapture's Last/Prev event fields); the plain source's
# former packet-capture engine (gor) dropped its last buffered traffic on shutdown (the
# engine is gone); ecapture dropped unread perf records on shutdown. Expected now: h2c
# captures every request; grpcs captures nearly all of them, and any it doesn't are
# counted (outOfOrder: a write overtaken by a later one under CPU throttling; lost: a
# write ecapture reported twice, see README "Data integrity under CPU pressure"), so
# the accounting identity holds even when grpcs_decoded_count does not.
#
# Hook route (every plain-source mode): each capture's final stats line must carry
# hooks=$EXPECT_HOOKS (default fexit: the local OrbStack VM kernel, 7.2 arm64, has BPF
# trampolines and bpf_get_func_arg/ret, so --plain-hook auto picks the fexit route; set
# EXPECT_HOOKS=kprobe on a kernel without them), the log one "tcap: plain source:
# hooks=<mode>" line, and the kretprobe WARNING only on kprobe. The value seen per
# capture is printed on a "HOOKS:" line before the RESULT line.
#
# h2c-kprobe is h2c (both runs) with --plain-hook kprobe: hooks=kprobe, tcap's
# kretprobe WARNING exactly once per capture, and every h2c criterion otherwise.
#
# blocked-readers runs test/blocked-readers.sh (ecapture tcp alone, 200 threads blocked
# in read(2)) on both routes: fexit must report 200/200 READ events; the kprobe count
# (bounded by the max(10, 2*CPUs) kretprobe return-slot pool) is printed, not asserted.
#
# Usage: grpc-e2e.sh <grpcs|h2c|h2c-out|h2c-sndbuf|h2c-kprobe|blocked-readers>
# Env: TCAP_CPU_LIMIT=<cores> passes --cpu-limit to the grpcs capture (default: tcap's
# own, 0.5), for a throttled run; the h2c modes ignore it. EXPECT_HOOKS (fexit), see
# above.
set -u

MODE_ARG="${1:-}"
case "$MODE_ARG" in
  grpcs|h2c|h2c-out|h2c-sndbuf|h2c-kprobe|blocked-readers) ;;
  *)
    echo "usage: $0 <grpcs|h2c|h2c-out|h2c-sndbuf|h2c-kprobe|blocked-readers>" >&2
    exit 2
    ;;
esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GRPC_MODULE_DIR="$HERE/bench/grpc"

IMAGE="${IMAGE:-traffic-capture:$(date +%Y%m%d)-v1-arm64-local}"
EXPECT_HOOKS="${EXPECT_HOOKS:-fexit}"
[ "$MODE_ARG" = "h2c-kprobe" ] && EXPECT_HOOKS=kprobe

if [ "$MODE_ARG" = "blocked-readers" ]; then
  # Its own container and harness; it prints the per-route counts and RESULT itself.
  IMAGE="$IMAGE" ARCH=arm64 HOOKS="kprobe fexit" exec bash "$HERE/blocked-readers.sh"
fi
# The TLS source loses a small, counted share of requests (a write ecapture reports
# twice, or one overtaken under throttling; see README "Data integrity under CPU
# pressure"): typically 0-3 of 200 here. grpcs therefore checks loss against this bound
# instead of requiring decoded == sent; every loss must still be counted (the accounting
# identity and decoded == emitted stay exact). h2c stays strict.
GRPCS_MAX_LOSS_PCT=2
CONTAINER="tcap-grpc-e2e"
ARCH="arm64"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tcap-grpc-e2e.XXXXXX")"
BIN_DIR="$WORK_DIR/bin"
OUT_DIR="$WORK_DIR/out"
mkdir -p "$BIN_DIR" "$OUT_DIR"
echo "WORK_DIR=$WORK_DIR"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== building grpc bench binaries (linux/$ARCH, test/bench/grpc's own module) ==" >&2
if ! ( cd "$GRPC_MODULE_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/grpc-server" ./server ) >"$WORK_DIR/build-server.log" 2>&1; then
  echo "FAIL build: grpc bench server build failed, see $WORK_DIR/build-server.log"
  cat "$WORK_DIR/build-server.log"
  exit 1
fi
if ! ( cd "$GRPC_MODULE_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/grpc-client" ./client ) >"$WORK_DIR/build-client.log" 2>&1; then
  echo "FAIL build: grpc bench client build failed, see $WORK_DIR/build-client.log"
  cat "$WORK_DIR/build-client.log"
  exit 1
fi

# echo.proto is mounted read-only into the container. tcap-decode is the image's own
# (/opt/tcap/tcap-decode); with --well-known-path unset it uses the image's bundled
# /opt/tcap/well-known, so it never downloads anything.

# ---- write the in-container runner ----
cat > "$WORK_DIR/inner.sh" <<'INNER_SCRIPT_EOF'
#!/bin/bash
# Runs entirely inside the privileged tcap image container. MODE is "grpcs", "h2c",
# "h2c-out", "h2c-sndbuf" or "h2c-kprobe", EXPECT_HOOKS the plain source's expected
# hook route (both exported by the caller via `docker exec -e`).
set -u

# The capture engine MODE runs on: tls (grpcs: ecapture gotls) or ebpf (the plain
# source, ecapture tcp; every h2c mode).
case "$MODE" in
  grpcs) ENGINE=tls ;;
  *) ENGINE=ebpf ;;
esac
# h2c-kprobe: the h2c runs with the kprobe route forced.
PLAIN_HOOK_ARGS=""
[ "$MODE" = "h2c-kprobe" ] && PLAIN_HOOK_ARGS="--plain-hook kprobe"
HOOKS_SEEN=""

TCAP=/opt/tcap
B=/b
PROTO_PATH=/proto
RESULT=0

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1: $2"; RESULT=1; }
info() { echo "info: $*"; }

mkdir -p /tmp/logs

# ---- cgroup layout: mirrors a k8s pod slice (same bootstrap as local-e2e.sh) ----
mkdir -p /sys/fs/cgroup/init
echo $$ > /sys/fs/cgroup/init/cgroup.procs
echo 1 > /sys/fs/cgroup/init/cgroup.procs
echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/pod
echo 2147483648 > /sys/fs/cgroup/pod/memory.max
echo "+cpu +memory" > /sys/fs/cgroup/pod/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/pod/capture /sys/fs/cgroup/pod/a

# run_session: one full client-run + capture + decode + check cycle.
#   $1 label, $2 server_port, $3 capture_out_file, $4 client_n, $5 client_c,
#   $6 client_rate (calls/sec), $7 expected_out_file, $8 the plain source's
#   --ecapture-port (h2c only; default 9900)
run_session() {
  label=$1; port=$2; outfile=$3; n=$4; c=$5; rate=$6; expected=$7; ecap_port=${8:-9900}

  rm -f "$outfile"* "${outfile%.*}"_[0-9]* "$expected"
  CERT=/tmp/${label}-ca.pem

  if [ "$MODE" = "grpcs" ]; then
    "$B/grpc-server" -addr 127.0.0.1:$port -mode tls -cert-out "$CERT" > /tmp/logs/${label}_server.log 2>&1 &
    SRV=$!
  elif [ "$ENGINE" = "ebpf" ]; then
    # Inbound capture on the plain source filters on the server's own cgroup
    # (--target-pid $SRV), so the server gets one (pod/b) that the client is not in.
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/b/cgroup.procs; exec $B/grpc-server -addr 127.0.0.1:$port -mode h2c" > "/tmp/logs/${label}_server.log" 2>&1 &
    SRV=$!
  else
    fail "${label}_setup" "unknown ENGINE=$ENGINE"
    return 1
  fi
  sleep 1
  if [ "$MODE" = "grpcs" ] && [ ! -s "$CERT" ]; then
    fail "${label}_setup" "server did not produce a cert file"
    cat /tmp/logs/${label}_server.log
    return 1
  fi

  # Client: backgrounded into pod/a so it has its own cgroup, distinct from tcap's
  # (pod/capture) -- required by tcap's isolation safety check regardless of source.
  # grpc.NewClient's connections are lazy: each of the C connections' TCP/TLS
  # handshake happens on its first RPC, not when the client process starts -- so
  # all C handshakes land in a tight burst right as -delay elapses. A capture (TLS
  # uprobes, or a packet capture) that isn't FULLY attached before that burst can
  # never reconstruct whichever connections it missed the handshake of (passive TCP
  # reassembly can't join a stream mid-way), losing 100% of THAT connection's
  # traffic, not a few packets -- this produced the large, connection-shaped losses
  # seen while tuning this script's timing. -delay 15s, with the capture started
  # only 2s into it (13s margin), matches test/local-e2e.sh's own already-proven
  # timing for the same race (client A's --delay 15s, capture started at its own
  # "sleep 2").
  CLIENT_ARGS="-addr 127.0.0.1:$port -n $n -c $c -rate $rate -out $expected -delay 15s"
  if [ "$MODE" = "grpcs" ]; then
    CLIENT_ARGS="-mode tls -ca $CERT $CLIENT_ARGS"
  else
    CLIENT_ARGS="-mode h2c $CLIENT_ARGS"
  fi
  sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; exec $B/grpc-client $CLIENT_ARGS" > /tmp/logs/${label}_client.log 2>&1 &
  CLIENT=$!
  sleep 0.2
  info "$label: client pid=$CLIENT cgroup=$(cat /proc/$CLIENT/cgroup 2>/dev/null)"

  # Start the capture well inside the client's -delay window (see above).
  sleep 2
  if [ "$MODE" = "grpcs" ]; then
    # Two outputs: the gor records the checks below decode, and the same records as
    # jsonl (one line each), compared by count.
    CAPTURE_CMD="$TCAP/tcap --target-pid $CLIENT --dst-host bench.local:$port --duration 120s ${TCAP_CPU_LIMIT:+--cpu-limit $TCAP_CPU_LIMIT} --output file://$outfile --output 'file://${outfile%.*}.jsonl?format=jsonl'"
  elif [ "$ENGINE" = "ebpf" ]; then
    # Inbound by port: the server's reads (direction=read).
    CAPTURE_CMD="$TCAP/tcap --source plain --port $port --target-pid $SRV --ecapture-port $ecap_port --duration 120s $PLAIN_HOOK_ARGS --output file://$outfile"
  else
    fail "${label}_setup" "unknown ENGINE=$ENGINE"
    return 1
  fi
  sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE_CMD" > /tmp/logs/${label}_capture.log 2>&1 &
  CAP=$!
  info "$label: capture pid=$CAP"

  echo "$CLIENT" > /tmp/${label}.client.pid
  echo "$CAP" > /tmp/${label}.cap.pid
  echo "$SRV" > /tmp/${label}.srv.pid
}

# check_session: decode + the shared criteria for one capture.
#   $1 label (names the capture log, /tmp/logs/<label>_capture.log, and the decoded
#   output), $2 capture_out_file, $3 expected_out_file, $4 "jsonl" to also check the
#   capture's jsonl output against the gor records (default: grpcs only), $5 the label
#   whose client log gives SENT (default: $1; h2c-out's IN capture uses the client's).
check_session() {
  label=$1; outfile=$2; expected=$3
  want_jsonl=${4:-}; [ "$MODE" = "grpcs" ] && want_jsonl=jsonl
  client_label=${5:-$label}

  SENT=$(grep -oE 'sent=[0-9]+' /tmp/logs/${client_label}_client.log | tail -1 | cut -d= -f2); SENT=${SENT:-0}
  FINAL_STATS=$(grep 'tcap: stats ' /tmp/logs/${label}_capture.log | tail -1)
  stat_of() { v=$(printf '%s\n' "$FINAL_STATS" | grep -oE " $1=[0-9]+" | cut -d= -f2); echo "${v:-0}"; }
  EMITTED=$(stat_of emitted); PARTIAL=$(stat_of partial); LOST=$(stat_of lost)
  OOO=$(stat_of outOfOrder); AUTHMM=$(stat_of authMismatch); FOREIGN=$(stat_of foreignConns)

  info "$label: SENT=$SENT stats=[$FINAL_STATS]"

  # The file output names its chunks "<stem>_<N><ext>" (e.g. grpcs.gor -> grpcs_0.gor), not
  # "<stem><ext>_<N>" -- tcap-decode's --in has no stem-based chunk discovery (unlike
  # `tcap validate`), so glob for both the base name and any numbered siblings.
  ext="${outfile##*.}"
  stem="${outfile%.*}"
  GLOB="${stem}*.${ext}"
  DECODE_OUT=$("$TCAP/tcap-decode" --in "$GLOB" --from records --proto-path "$PROTO_PATH" --out /tmp/${label}_decoded.jsonl 2>&1)
  DECODE_EXIT=$?
  echo "---- tcap-decode ($label) ----"
  echo "$DECODE_OUT"
  DECODED=$(wc -l < /tmp/${label}_decoded.jsonl 2>/dev/null | tr -d ' '); DECODED=${DECODED:-0}

  if [ "$MODE" = "grpcs" ]; then
    # criterion (hard): decoded count == emitted -- every record tcap emitted decodes.
    if [ "$DECODE_EXIT" = "0" ] && [ "$DECODED" = "$EMITTED" ] && [ "$EMITTED" -gt 0 ]; then
      pass "${label}_decoded_equals_emitted"
    else
      fail "${label}_decoded_equals_emitted" "decoded=$DECODED emitted=$EMITTED decode_exit=$DECODE_EXIT"
    fi
    # criterion (bounded): sent - decoded <= GRPCS_MAX_LOSS_PCT% of sent.
    LOSS=$((SENT - DECODED))
    BOUND=$((SENT * GRPCS_MAX_LOSS_PCT / 100))
    LOSS_PCT=$(awk -v l="$LOSS" -v s="$SENT" 'BEGIN { if (s > 0) printf "%.1f", 100 * l / s; else print "n/a" }')
    DETAIL="sent=$SENT decoded=$DECODED loss=$LOSS (${LOSS_PCT}%) bound=$BOUND (${GRPCS_MAX_LOSS_PCT}% of sent)"
    if [ "$SENT" -gt 0 ] && [ "$LOSS" -ge 0 ] && [ "$LOSS" -le "$BOUND" ]; then
      pass "${label}_decoded_within_loss_bound: $DETAIL"
    else
      fail "${label}_decoded_within_loss_bound" "$DETAIL"
    fi
  else
    # criterion: decoded count == sent
    if [ "$DECODE_EXIT" = "0" ] && [ "$DECODED" = "$SENT" ] && [ "$SENT" -gt 0 ]; then
      pass "${label}_decoded_count"
    else
      fail "${label}_decoded_count" "decoded=$DECODED sent=$SENT decode_exit=$DECODE_EXIT"
    fi
  fi

  # criterion: 0 authorization headers
  AUTH_HDRS=$(grep -ic '"authorization"' /tmp/${label}_decoded.jsonl 2>/dev/null); AUTH_HDRS=${AUTH_HDRS:-0}
  if [ "$AUTH_HDRS" = "0" ]; then
    pass "${label}_no_authorization_headers"
  else
    fail "${label}_no_authorization_headers" "found $AUTH_HDRS lines with an authorization header"
  fi

  # criterion: accounting identity (emitted+partial+authMismatch+lost+outOfOrder
  # == requests, on both sources; the plain source's authMismatch is always 0, the
  # guard is off).
  ACCOUNTED=$((EMITTED + PARTIAL + AUTHMM + LOST + OOO))
  if [ "$SENT" -gt 0 ] && [ "$ACCOUNTED" = "$SENT" ]; then
    pass "${label}_accounting_identity"
  else
    fail "${label}_accounting_identity" "accounted=$ACCOUNTED (emitted=$EMITTED partial=$PARTIAL authMismatch=$AUTHMM lost=$LOST outOfOrder=$OOO) want sent=$SENT"
  fi

  # criterion: foreignConns=0
  if [ "$FOREIGN" = "0" ]; then
    pass "${label}_foreign_conns"
  else
    fail "${label}_foreign_conns" "foreignConns=$FOREIGN (want 0)"
  fi

  # criterion (grpcs, h2c-out's OUT): the jsonl output has one line per record of the
  # gor output.
  if [ "$want_jsonl" = "jsonl" ]; then
    VALIDATE_OUT=$("$TCAP/tcap" validate --bodies none "$outfile" 2>&1)
    VALIDATE_RECORDS=$(echo "$VALIDATE_OUT" | grep -oE 'Records: [0-9]+' | awk '{print $2}'); VALIDATE_RECORDS=${VALIDATE_RECORDS:-0}
    JSONL_LINES=$(cat "${stem}"_[0-9]*.jsonl 2>/dev/null | wc -l | tr -d ' '); JSONL_LINES=${JSONL_LINES:-0}
    if [ "$VALIDATE_RECORDS" -gt 0 ] && [ "$JSONL_LINES" = "$VALIDATE_RECORDS" ]; then
      pass "${label}_jsonl_matches_gor: lines=$JSONL_LINES records=$VALIDATE_RECORDS"
    else
      fail "${label}_jsonl_matches_gor" "jsonl lines=$JSONL_LINES gor records=$VALIDATE_RECORDS (want equal and >0)"
    fi
  fi

  # criterion: each decoded request equals what was sent (compared on the host, via jq,
  # against /out/${label}_decoded.jsonl and the expected file -- both under the shared
  # /out mount).
  cp /tmp/${label}_decoded.jsonl /out/${label}_decoded.jsonl 2>/dev/null
}

# stats_has label pattern: the capture's final stats line contains pattern (a literal
# substring, e.g. a label or an exact "field=value").
stats_has() {
  line=$(grep 'tcap: stats ' "/tmp/logs/$1_capture.log" | tail -1)
  case "$line" in *"$2"*) return 0 ;; esac
  return 1
}

# stats_field_is label field value: the capture's final stats line has " field=value"
# as a whole field (followed by a space or the end of the line), wherever it sits; a
# missing field fails rather than reading as 0.
stats_field_is() {
  grep 'tcap: stats ' "/tmp/logs/$1_capture.log" | tail -1 | grep -qE " $2=$3( |\$)"
}

# wait_started label pid want: pass once the capture's log shows its startup line
# (want), fail as soon as the capture exits or after 15s.
wait_started() {
  ws_label=$1; ws_pid=$2; ws_want=$3
  for _ in $(seq 1 15); do
    if grep -qF "$ws_want" "/tmp/logs/${ws_label}_capture.log" 2>/dev/null; then
      pass "${ws_label}_capture_started: $ws_want"
      return 0
    fi
    if ! kill -0 "$ws_pid" 2>/dev/null; then
      wait "$ws_pid" 2>/dev/null; ws_exit=$?
      fail "${ws_label}_capture_started" "capture exited ($ws_exit) before its startup line; last log line: $(tail -1 "/tmp/logs/${ws_label}_capture.log")"
      return 1
    fi
    sleep 1
  done
  fail "${ws_label}_capture_started" "no startup line \"$ws_want\" after 15s"
  return 1
}

# check_hooks label: the plain source's hook route. The capture's final stats line has
# hooks=$EXPECT_HOOKS (after direction=), its log one "tcap: plain source: hooks=" line
# naming it, and tcap's kretprobe WARNING exactly once on kprobe, never on fexit. The
# value seen is recorded in HOOKS_SEEN for the summary.
KPROBE_WARNING="tcap: WARNING: plain source is running on kretprobes;"
check_hooks() {
  ch_log="/tmp/logs/$1_capture.log"
  ch_seen=$(grep 'tcap: stats ' "$ch_log" | tail -1 | grep -oE ' hooks=[a-z]+ ' | tr -d ' ' | cut -d= -f2)
  HOOKS_SEEN="$HOOKS_SEEN $1=${ch_seen:-none}"
  ch_lines=$(grep -cF "tcap: plain source: hooks=$EXPECT_HOOKS" "$ch_log")
  ch_warn=$(grep -cF "$KPROBE_WARNING" "$ch_log")
  ch_want_warn=0; [ "$EXPECT_HOOKS" = kprobe ] && ch_want_warn=1
  ch_detail="hooks=${ch_seen:-<absent>} hooks_lines=$ch_lines kretprobe_warnings=$ch_warn"
  if [ "$ch_seen" = "$EXPECT_HOOKS" ] && [ "$ch_lines" = 1 ] && [ "$ch_warn" = "$ch_want_warn" ]; then
    pass "$1_hooks: $ch_detail"
  else
    fail "$1_hooks" "$ch_detail (want hooks=$EXPECT_HOOKS on the final stats line, 1 hooks line, $ch_want_warn warnings)"
  fi
}

# preflight_btf label: ecapture tcp (the plain source) needs BTF; without it tcap
# exits 2 before capturing, which is a harness/host problem, not a capture failure.
preflight_btf() {
  if [ ! -r /sys/kernel/btf/vmlinux ]; then
    fail "$1_preflight_btf" "/sys/kernel/btf/vmlinux is not readable in the container (kernel $(uname -r)); the plain source (ecapture tcp) needs BTF and Linux >= 5.5"
    return 1
  fi
  pass "$1_preflight_btf: kernel $(uname -r)"
}

IN_STARTED="tcap: plain source: direction=read (ecapture tcp --direction recv)"
OUT_STARTED="tcap: plain source: direction=write (ecapture tcp --direction send)"

if [ "$MODE" = "grpcs" ]; then
  #############################################################################
  # grpcs: one full session, all five criteria.
  #############################################################################
  # rate=50/s (ticker-paced, C=8 connections round-robined, up to 8 in flight) is
  # the same sustained rate test/local-e2e.sh's own client A already proves
  # tcap/ecapture handle cleanly. Earlier attempts at this script with no pacing at
  # all (200 unary calls fired as fast as 8 workers could, either all multiplexed
  # onto one shared HTTP/2 connection, or even spread across 8 connections but
  # fired in lockstep bursts every tick) produced catastrophic or partial loss (as
  # low as 131/200 emitted, with real outOfOrder/lost/partial counts, never a
  # miscount) -- a burst profile far outside what any other exercised capture path
  # in this repo sends, not a representative gRPC workload.
  run_session grpcs 19100 /out/grpcs.gor 200 8 50 /out/grpcs_expected.jsonl
  CLIENT=$(cat /tmp/grpcs.client.pid); CAP=$(cat /tmp/grpcs.cap.pid); SRV=$(cat /tmp/grpcs.srv.pid)
  wait "$CLIENT"; CLIENT_EXIT=$?
  info "grpcs: client exit=$CLIENT_EXIT"
  kill -TERM "$CAP" 2>/dev/null
  wait "$CAP" 2>/dev/null; CAP_EXIT=$?
  info "grpcs: capture exit=$CAP_EXIT"
  kill "$SRV" 2>/dev/null

  echo "---- grpcs_capture.log ----"; cat /tmp/logs/grpcs_capture.log
  echo "---- grpcs_client.log ----"; cat /tmp/logs/grpcs_client.log

  check_session grpcs /out/grpcs.gor /out/grpcs_expected.jsonl

elif [ "$MODE" = "h2c-out" ]; then
  #############################################################################
  # h2c-out: the plain source (ecapture tcp) on both ends of one h2c
  # flow. Server in pod/b, client in pod/a; OUT captures the client's writes by
  # destination (pod/capture), IN the server's reads by port (pod/capture2, its own
  # --ecapture-port so the two sessions' listeners don't collide).
  #############################################################################
  # Anything still running if this branch stops early (the outer script's docker rm -f
  # is the final backstop).
  SRV_O=""; CLIENT_O=""; CAP_O=""; CAP_I=""
  trap 'kill $SRV_O $CLIENT_O $CAP_O $CAP_I 2>/dev/null' EXIT

  # Preflight: ecapture tcp needs BTF; without it tcap exits 2 before capturing, which
  # is a harness/host problem, not a capture failure.
  if [ ! -r /sys/kernel/btf/vmlinux ]; then
    fail h2cout_preflight_btf "/sys/kernel/btf/vmlinux is not readable in the container (kernel $(uname -r)); the plain source (ecapture tcp) needs BTF and Linux >= 5.5"
  else
    pass "h2cout_preflight_btf: kernel $(uname -r)"

    mkdir -p /sys/fs/cgroup/pod/b /sys/fs/cgroup/pod/capture2
    rm -f /out/h2cout* /out/h2cin*

    # Server in its own cgroup: IN's --target-pid is the server, so its cgroup filter
    # must not also match the client.
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/b/cgroup.procs; exec $B/grpc-server -addr 127.0.0.1:19400 -mode h2c" > /tmp/logs/h2cout_server.log 2>&1 &
    SRV_O=$!
    sleep 1

    # Client dials by name (bench.local -> 127.0.0.1, the container's --add-host), the
    # name OUT filters on. grpc-go's default dns resolver also looks up a TXT service
    # config for the name; with no DNS answer for bench.local that lookup outlasts the
    # first call's 10s deadline (each connection's first call failed this way), so it is
    # switched off -- the A lookup still comes from /etc/hosts. -delay 15s with both
    # captures started 2s in: same handshake-burst reasoning as run_session above.
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; export GRPC_ENABLE_TXT_SERVICE_CONFIG=false; exec $B/grpc-client -mode h2c -addr bench.local:19400 -n 200 -c 8 -rate 50 -sizes 1,20,40 -delay 15s -out /out/h2cout_expected.jsonl" > /tmp/logs/h2cout_client.log 2>&1 &
    CLIENT_O=$!
    sleep 0.2
    info "h2cout: server pid=$SRV_O cgroup=$(cat /proc/$SRV_O/cgroup 2>/dev/null) client pid=$CLIENT_O cgroup=$(cat /proc/$CLIENT_O/cgroup 2>/dev/null)"

    sleep 2
    CAPTURE_OUT_CMD="$TCAP/tcap --source plain --dst-host bench.local:19400 --target-pid $CLIENT_O --duration 120s --output file:///out/h2cout.gor --output 'file:///out/h2cout.jsonl?format=jsonl'"
    CAPTURE_IN_CMD="$TCAP/tcap --source plain --port 19400 --target-pid $SRV_O --ecapture-port 9901 --duration 120s --output file:///out/h2cin.gor"
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE_OUT_CMD" > /tmp/logs/h2cout_capture.log 2>&1 &
    CAP_O=$!
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture2/cgroup.procs; exec $CAPTURE_IN_CMD" > /tmp/logs/h2cin_capture.log 2>&1 &
    CAP_I=$!
    info "h2cout: capture OUT pid=$CAP_O, capture IN pid=$CAP_I"

    # Both must be up (direction as derived from the flags) well before the
    # client's -delay elapses.
    wait_started h2cout "$CAP_O" "$OUT_STARTED"
    wait_started h2cin "$CAP_I" "$IN_STARTED"

    wait "$CLIENT_O"; CLIENT_O_EXIT=$?
    info "h2cout: client exit=$CLIENT_O_EXIT"
    kill -TERM "$CAP_O" "$CAP_I" 2>/dev/null
    wait "$CAP_O" 2>/dev/null; CAP_O_EXIT=$?
    wait "$CAP_I" 2>/dev/null; CAP_I_EXIT=$?
    info "h2cout: capture OUT exit=$CAP_O_EXIT, capture IN exit=$CAP_I_EXIT"
    kill "$SRV_O" 2>/dev/null
    wait "$SRV_O" 2>/dev/null

    echo "---- h2cout_capture.log ----"; cat /tmp/logs/h2cout_capture.log
    echo "---- h2cin_capture.log ----"; cat /tmp/logs/h2cin_capture.log
    echo "---- h2cout_client.log ----"; cat /tmp/logs/h2cout_client.log

    # OUT: the shared criteria (decoded == sent, 0 authorization headers, identity,
    # foreignConns=0, jsonl lines == gor records), then the plain source's own.
    check_session h2cout /out/h2cout.gor /out/h2cout_expected.jsonl jsonl
    if stats_has h2cout " source=plain direction=write "; then
      pass h2cout_stats_label
    else
      fail h2cout_stats_label "final stats line lacks \"source=plain direction=write\": [$FINAL_STATS]"
    fi
    check_hooks h2cout
    if stats_has h2cout " uncountableTails=0 "; then
      pass h2cout_uncountable_tails
    else
      fail h2cout_uncountable_tails "want uncountableTails=0 on the final stats line: [$FINAL_STATS]"
    fi

    # IN: same decode/identity criteria against the client's SENT, and the read label.
    check_session h2cin /out/h2cin.gor "" "" h2cout
    if stats_has h2cin " source=plain direction=read "; then
      pass h2cin_stats_label
    else
      fail h2cin_stats_label "final stats line lacks \"source=plain direction=read\": [$FINAL_STATS]"
    fi
    check_hooks h2cin
    # CROSS (IN vs OUT) is compared on the host, from /out/h2c{in,out}_decoded.jsonl.
  fi

  kill $SRV_O $CLIENT_O $CAP_O $CAP_I 2>/dev/null
  trap - EXIT

elif [ "$MODE" = "h2c" ] || [ "$MODE" = "h2c-kprobe" ]; then
  #############################################################################
  # h2c on the plain source: inbound by port, --target-pid the server
  # (pod/b). Run A: a full session, every criterion. Run B: SIGTERM mid-traffic.
  #############################################################################
  # Anything still running if this branch stops early (the outer script's docker rm -f
  # is the final backstop).
  SRV=""; CLIENT=""; CAP=""; SRV_B=""; CLIENT_B=""; CAP_B=""
  trap 'kill $SRV $CLIENT $CAP $SRV_B $CLIENT_B $CAP_B 2>/dev/null' EXIT

  if preflight_btf h2c; then
    mkdir -p /sys/fs/cgroup/pod/b

    run_session h2ca 19200 /out/h2ca.gor 200 8 50 /out/h2ca_expected.jsonl 9910
    CLIENT=$(cat /tmp/h2ca.client.pid); CAP=$(cat /tmp/h2ca.cap.pid); SRV=$(cat /tmp/h2ca.srv.pid)
    info "h2ca: server pid=$SRV cgroup=$(cat "/proc/$SRV/cgroup" 2>/dev/null)"
    T_CAP=$SECONDS
    wait_started h2ca "$CAP" "$IN_STARTED" && info "h2ca: capture started within $((SECONDS - T_CAP))s of its spawn (traffic starts ~13s after it)"
    wait "$CLIENT"; CLIENT_EXIT=$?
    info "h2ca: client exit=$CLIENT_EXIT"
    kill -TERM "$CAP" 2>/dev/null
    wait "$CAP" 2>/dev/null; CAP_EXIT=$?
    info "h2ca: capture exit=$CAP_EXIT"
    kill "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null

    echo "---- h2ca_capture.log ----"; cat /tmp/logs/h2ca_capture.log
    echo "---- h2ca_client.log ----"; cat /tmp/logs/h2ca_client.log

    check_session h2ca /out/h2ca.gor /out/h2ca_expected.jsonl
    if stats_has h2ca " source=plain direction=read "; then
      pass h2ca_stats_label
    else
      fail h2ca_stats_label "final stats line lacks \"source=plain direction=read\": [$FINAL_STATS]"
    fi
    check_hooks h2ca
    if stats_field_is h2ca uncountableTails 0; then
      pass h2ca_uncountable_tails
    else
      fail h2ca_uncountable_tails "want uncountableTails=0 on the final stats line: [$FINAL_STATS]"
    fi

    ###########################################################################
    # Run B: the shutdown check -- SIGTERM tcap mid-traffic, then emitted == the
    # records actually in the output file, and the requests in flight at the stop
    # are accounted.
    ###########################################################################
    rm -f /out/h2cb.gor* /out/h2cb_[0-9]*.gor /out/h2cb_expected.jsonl
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/b/cgroup.procs; exec $B/grpc-server -addr 127.0.0.1:19300 -mode h2c" > /tmp/logs/h2cb_server.log 2>&1 &
    SRV_B=$!
    sleep 1

    # 800 calls at rate=100/s =~ 8s of traffic, from T+15 (-delay 15s) to ~T+23; the
    # capture is spawned at T+2 and must be up before T+15 (same handshake-burst
    # reasoning as run_session).
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; exec $B/grpc-client -mode h2c -addr 127.0.0.1:19300 -n 800 -c 4 -rate 100 -delay 15s -out /out/h2cb_expected.jsonl" > /tmp/logs/h2cb_client.log 2>&1 &
    CLIENT_B=$!
    info "h2cb: server pid=$SRV_B client pid=$CLIENT_B"

    sleep 2
    CAPTURE_B_CMD="$TCAP/tcap --source plain --port 19300 --target-pid $SRV_B --ecapture-port 9911 --duration 120s $PLAIN_HOOK_ARGS --output file:///out/h2cb.gor"
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE_B_CMD" > /tmp/logs/h2cb_capture.log 2>&1 &
    CAP_B=$!
    T_CAP=$SECONDS
    info "h2cb: capture pid=$CAP_B"
    wait_started h2cb "$CAP_B" "$IN_STARTED" && info "h2cb: capture started within $((SECONDS - T_CAP))s of its spawn"

    # SIGTERM 18s after the capture's spawn (T+20, ~5s into the traffic window); the
    # plain source has no hold buffer, so it emits from the first request on.
    REMAIN=$((18 - (SECONDS - T_CAP)))
    [ "$REMAIN" -gt 0 ] && sleep "$REMAIN"
    CLIENT_B_RUNNING=no
    kill -0 "$CLIENT_B" 2>/dev/null && CLIENT_B_RUNNING=yes
    info "h2cb: sending SIGTERM to capture pid=$CAP_B mid-traffic (client still running: $CLIENT_B_RUNNING)"
    kill -TERM "$CAP_B" 2>/dev/null
    wait "$CAP_B" 2>/dev/null; CAP_B_EXIT=$?
    info "h2cb: capture exit=$CAP_B_EXIT (after mid-traffic SIGTERM)"

    wait "$CLIENT_B" 2>/dev/null; CLIENT_B_EXIT=$?
    info "h2cb: client exit=$CLIENT_B_EXIT"
    kill "$SRV_B" 2>/dev/null
    wait "$SRV_B" 2>/dev/null

    echo "---- h2cb_capture.log ----"; cat /tmp/logs/h2cb_capture.log
    echo "---- h2cb_client.log ----"; cat /tmp/logs/h2cb_client.log

    FINAL_STATS_B=$(grep 'tcap: stats ' /tmp/logs/h2cb_capture.log | tail -1)
    stat_b() { v=$(printf '%s\n' "$FINAL_STATS_B" | grep -oE " $1=[0-9]+" | cut -d= -f2); echo "${v:-0}"; }
    EMITTED_B=$(stat_b emitted); PARTIAL_B=$(stat_b partial); AUTHMM_B=$(stat_b authMismatch)
    LOST_B=$(stat_b lost); OOO_B=$(stat_b outOfOrder)
    SENT_B=$(grep -oE 'sent=[0-9]+' /tmp/logs/h2cb_client.log | tail -1 | cut -d= -f2); SENT_B=${SENT_B:-0}

    VALIDATE_B_OUT=$("$TCAP/tcap" validate --bodies none /out/h2cb.gor 2>&1)
    VALIDATE_B_EXIT=$?
    echo "---- validate h2cb.gor ----"
    echo "$VALIDATE_B_OUT"
    RECORDS_B=$(echo "$VALIDATE_B_OUT" | grep -oE 'Records: [0-9]+' | awk '{print $2}'); RECORDS_B=${RECORDS_B:-0}

    info "h2cb: shutdown check: emitted=$EMITTED_B records_in_file=$RECORDS_B validate_exit=$VALIDATE_B_EXIT final_stats=[$FINAL_STATS_B]"
    if [ "$VALIDATE_B_EXIT" = "0" ] && [ "$EMITTED_B" = "$RECORDS_B" ] && [ "$EMITTED_B" -gt 0 ]; then
      pass h2c_shutdown_mid_traffic
    else
      fail h2c_shutdown_mid_traffic "emitted=$EMITTED_B records_in_file=$RECORDS_B (want equal and >0) validate_exit=$VALIDATE_B_EXIT"
    fi
    if stats_has h2cb " source=plain direction=read "; then
      pass h2cb_stats_label
    else
      fail h2cb_stats_label "final stats line lacks \"source=plain direction=read\": [$FINAL_STATS_B]"
    fi
    check_hooks h2cb

    # The SIGTERM must have cut the traffic: the client still running at the stop,
    # and fewer requests emitted than it sent.
    if [ "$CLIENT_B_RUNNING" = yes ] && [ "$EMITTED_B" -gt 0 ] && [ "$EMITTED_B" -lt "$SENT_B" ]; then
      pass "h2cb_sigterm_mid_traffic: emitted=$EMITTED_B of sent=$SENT_B"
    else
      fail h2cb_sigterm_mid_traffic "client running at SIGTERM=$CLIENT_B_RUNNING emitted=$EMITTED_B sent=$SENT_B (want running, 0 < emitted < sent)"
    fi

    # Accounting at the stop. The capture was up before the first request and the
    # client's ids are sequential, so every request below the highest id in the file
    # started while the capture ran: any of them not in the file must be counted in
    # partial/authMismatch/lost/outOfOrder (in flight at the stop is "lost"). And no
    # request is counted twice: accounted <= sent. Every record decodes, each id once.
    "$TCAP/tcap-decode" --in "/out/h2cb*.gor" --from records --proto-path "$PROTO_PATH" --out /tmp/h2cb_decoded.jsonl > /tmp/logs/h2cb_decode.log 2>&1
    DECODE_B_EXIT=$?
    DECODED_B=$(wc -l < /tmp/h2cb_decoded.jsonl 2>/dev/null | tr -d ' '); DECODED_B=${DECODED_B:-0}
    grep -oE '"id": *"req-[0-9]+"' /tmp/h2cb_decoded.jsonl 2>/dev/null | grep -oE '[0-9]+' | sort -n | uniq > /tmp/h2cb_ids
    DISTINCT_B=$(wc -l < /tmp/h2cb_ids | tr -d ' ')
    HI_B=$(tail -1 /tmp/h2cb_ids | sed 's/^0*//'); HI_B=${HI_B:-0}
    ACCOUNTED_B=$((EMITTED_B + PARTIAL_B + AUTHMM_B + LOST_B + OOO_B))
    BELOW_B=$((HI_B + 1))
    DETAIL_B="decoded=$DECODED_B distinct_ids=$DISTINCT_B highest_id=$HI_B missing_below_highest=$((BELOW_B - DISTINCT_B)) accounted=$ACCOUNTED_B (emitted=$EMITTED_B partial=$PARTIAL_B authMismatch=$AUTHMM_B lost=$LOST_B outOfOrder=$OOO_B) sent=$SENT_B decode_exit=$DECODE_B_EXIT"
    if [ "$DECODE_B_EXIT" = "0" ] && [ "$DECODED_B" = "$EMITTED_B" ] && [ "$DISTINCT_B" = "$DECODED_B" ] &&
       [ "$ACCOUNTED_B" -ge "$BELOW_B" ] && [ "$ACCOUNTED_B" -le "$SENT_B" ]; then
      pass "h2cb_shutdown_accounting: $DETAIL_B"
    else
      fail h2cb_shutdown_accounting "$DETAIL_B (want decoded == emitted == distinct ids, highest_id+1 <= accounted <= sent)"
    fi
  fi

  # shellcheck disable=SC2086 # unquoted on purpose: an unset pid is dropped, not ""
  kill $SRV $CLIENT $CAP $SRV_B $CLIENT_B $CAP_B 2>/dev/null
  trap - EXIT

elif [ "$MODE" = "h2c-sndbuf" ]; then
  #############################################################################
  # h2c-sndbuf: short writes. The client's tiny SO_SNDBUF makes the kernel accept only
  # part of each large write; the Go runtime sends the rest as a new write. IN (the
  # server's reads, pod/capture) and OUT (the client's writes, pod/capture2) must
  # both decode exactly what was sent -- a module emitting a call's requested size
  # instead of its return value would duplicate bytes and break both.
  #############################################################################
  SNDBUF=4096; WBUF=$((256 * 1024)); SB_PORT=19500; MIN_BODY=$((64 * 1024))
  SRV_S=""; CLIENT_S=""; CAP_SI=""; CAP_SO=""; OBS_S=""
  trap 'kill $SRV_S $CLIENT_S $CAP_SI $CAP_SO $OBS_S 2>/dev/null; rm -f /tmp/h2csb_obs.txt' EXIT

  if preflight_btf h2csb; then
    mkdir -p /sys/fs/cgroup/pod/b /sys/fs/cgroup/pod/capture2
    rm -f /out/h2csb* /tmp/h2csb_obs.txt

    sh -c "echo \$\$ > /sys/fs/cgroup/pod/b/cgroup.procs; exec $B/grpc-server -addr 127.0.0.1:$SB_PORT -mode h2c" > /tmp/logs/h2csb_server.log 2>&1 &
    SRV_S=$!
    sleep 1

    # 100 calls of 64/128/256 KiB at 20/s on 2 connections; -delay 15s with the
    # captures started 2s in (same handshake-burst reasoning as run_session). A write
    # only comes back short when it is larger than what the kernel can queue at once,
    # and on loopback one segment holds up to ~64 KiB -- more than grpc-go's default
    # 32 KiB write batch -- so -wbuf raises the batch to 256 KiB.
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; exec $B/grpc-client -mode h2c -addr 127.0.0.1:$SB_PORT -n 100 -c 2 -rate 20 -sizes 64,128,256 -sndbuf $SNDBUF -wbuf $WBUF -delay 15s -out /out/h2csb_expected.jsonl" > /tmp/logs/h2csb_client.log 2>&1 &
    CLIENT_S=$!
    sleep 0.2
    info "h2csb: server pid=$SRV_S cgroup=$(cat /proc/$SRV_S/cgroup 2>/dev/null) client pid=$CLIENT_S cgroup=$(cat /proc/$CLIENT_S/cgroup 2>/dev/null)"

    sleep 2
    CAPTURE_SI_CMD="$TCAP/tcap --source plain --port $SB_PORT --target-pid $SRV_S --ecapture-port 9920 --duration 120s --output file:///out/h2csbin.gor"
    CAPTURE_SO_CMD="$TCAP/tcap --source plain --dst-ip 127.0.0.1:$SB_PORT --target-pid $CLIENT_S --ecapture-port 9921 --duration 120s --output file:///out/h2csbout.gor"
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE_SI_CMD" > /tmp/logs/h2csbin_capture.log 2>&1 &
    CAP_SI=$!
    sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture2/cgroup.procs; exec $CAPTURE_SO_CMD" > /tmp/logs/h2csbout_capture.log 2>&1 &
    CAP_SO=$!
    # Evidence only (not a capture under test): a raw ecapture tcp on the client's
    # sends prints one header line per event (... Last:<0|1>, Seg:<n>, ..., Len:<n>);
    # only those header lines are counted below, and the file is removed.
    "$TCAP/ecapture" tcp --cgroup_path /sys/fs/cgroup/pod/a --direction send --dst 127.0.0.1:$SB_PORT --perf-reorder --hex > /tmp/h2csb_obs.txt 2> /tmp/logs/h2csb_obs.log &
    OBS_S=$!
    info "h2csb: capture IN pid=$CAP_SI, capture OUT pid=$CAP_SO, observer pid=$OBS_S"

    wait_started h2csbin "$CAP_SI" "$IN_STARTED"
    wait_started h2csbout "$CAP_SO" "$OUT_STARTED"

    wait "$CLIENT_S"; CLIENT_S_EXIT=$?
    info "h2csb: client exit=$CLIENT_S_EXIT"
    kill -TERM "$CAP_SI" "$CAP_SO" "$OBS_S" 2>/dev/null
    wait "$CAP_SI" 2>/dev/null; CAP_SI_EXIT=$?
    wait "$CAP_SO" 2>/dev/null; CAP_SO_EXIT=$?
    wait "$OBS_S" 2>/dev/null
    info "h2csb: capture IN exit=$CAP_SI_EXIT, capture OUT exit=$CAP_SO_EXIT"
    kill "$SRV_S" 2>/dev/null
    wait "$SRV_S" 2>/dev/null

    echo "---- h2csbin_capture.log ----"; cat /tmp/logs/h2csbin_capture.log
    echo "---- h2csbout_capture.log ----"; cat /tmp/logs/h2csbout_capture.log
    echo "---- h2csb_client.log ----"; cat /tmp/logs/h2csb_client.log

    # The client's own report of SO_SNDBUF on each of its 2 connections (Linux doubles
    # the request and clamps it to net.core.wmem_min/max).
    EFFS=$(grep -oE 'sndbuf requested=[0-9]+ effective=[0-9]+' /tmp/logs/h2csb_client.log | grep -oE 'effective=[0-9]+' | cut -d= -f2 | sort -u | tr '\n' ' ')
    N_EFF=$(grep -cE 'sndbuf requested=[0-9]+ effective=[0-9]+' /tmp/logs/h2csb_client.log)
    EFF_OK=yes
    [ "$N_EFF" = 2 ] || EFF_OK=no
    for e in $EFFS; do [ "$e" -gt 0 ] && [ "$e" -le $((2 * SNDBUF + 1024)) ] || EFF_OK=no; done
    if [ "$EFF_OK" = yes ]; then
      pass "h2csb_sndbuf_effective: requested=$SNDBUF effective=[ ${EFFS}] on $N_EFF connections"
    else
      fail h2csb_sndbuf_effective "requested=$SNDBUF effective=[ ${EFFS}] on $N_EFF connections (want 2, each in (0, $((2 * SNDBUF + 1024))])"
    fi

    # The short writes themselves, as the client counted its write(2) calls: some
    # must have come back short, or this mode is not testing what it is for.
    WCALLS=$(grep -oE 'write calls=[0-9]+ short=[0-9]+' /tmp/logs/h2csb_client.log | tail -1)
    WSHORT=$(printf '%s\n' "$WCALLS" | grep -oE 'short=[0-9]+' | cut -d= -f2); WSHORT=${WSHORT:-0}
    if [ "$WSHORT" -gt 0 ]; then
      pass "h2csb_short_writes: client $WCALLS"
    else
      fail h2csb_short_writes "client reported [${WCALLS}] (want short > 0)"
    fi

    # Short-write evidence from the observer: per write call (Seg 0 .. Last:1 on one
    # socket) its return value = the sum of its events' Len.
    OBS_SUMMARY=$(grep -E '^(\[log_type=event [^]]*\] )?PID:[0-9]+, TID:[0-9]+, .*, FD:[0-9]+, .*, Last:[01], Seg:[0-9]+, Prev:[0-9]+, TS:[0-9]+, Len:[0-9]+$' /tmp/h2csb_obs.txt 2>/dev/null |
      awk -v min="$MIN_BODY" '
        { fd = $0; sub(/.*FD:/, "", fd); sub(/,.*/, "", fd)
          last = $0; sub(/.*Last:/, "", last); sub(/,.*/, "", last)
          seg = $0; sub(/.*Seg:/, "", seg); sub(/,.*/, "", seg)
          len = $0; sub(/.*Len:/, "", len)
          events++
          if (seg == 0) acc[fd] = 0
          acc[fd] += len
          if (last == 1) { calls++; r = acc[fd]; bytes += r; if (r < min) short++; if (r < 32768) lt32k++; if (r > max) max = r; delete acc[fd] } }
        END { printf "events=%d calls=%d bytes=%d calls_ret_lt_min_body=%d calls_ret_lt_32KiB=%d max_ret=%d", events, calls, bytes, short, lt32k, max }')
    rm -f /tmp/h2csb_obs.txt
    info "h2csb: client write calls (raw ecapture tcp, send): $OBS_SUMMARY (min body=$MIN_BODY)"

    # IN: the server's reads; OUT: the client's (short) writes. Each: decoded == sent,
    # 0 authorization headers, the identity (with authMismatch), foreignConns=0, and the
    # engine's label, truncated=0 and dupFrames (reported).
    # (IN's file stem, h2csbin, must not be a prefix of OUT's: check_session decodes
    # <stem>*.gor.)
    check_session h2csbin /out/h2csbin.gor /out/h2csb_expected.jsonl "" h2csb
    if stats_has h2csbin " source=plain direction=read "; then
      pass h2csbin_stats_label
    else
      fail h2csbin_stats_label "final stats line lacks \"source=plain direction=read\": [$FINAL_STATS]"
    fi
    check_hooks h2csbin
    if stats_field_is h2csbin truncated 0; then
      pass h2csbin_truncated
    else
      fail h2csbin_truncated "want truncated=0 on the final stats line: [$FINAL_STATS]"
    fi
    info "h2csbin: dupFrames=$(stat_of dupFrames) (informational)"

    check_session h2csbout /out/h2csbout.gor /out/h2csb_expected.jsonl "" h2csb
    if stats_has h2csbout " source=plain direction=write "; then
      pass h2csbout_stats_label
    else
      fail h2csbout_stats_label "final stats line lacks \"source=plain direction=write\": [$FINAL_STATS]"
    fi
    check_hooks h2csbout
    if stats_field_is h2csbout truncated 0; then
      pass h2csbout_truncated
    else
      fail h2csbout_truncated "want truncated=0 on the final stats line: [$FINAL_STATS]"
    fi
    info "h2csbout: dupFrames=$(stat_of dupFrames) (informational)"
    # Content (both against the client's expected.jsonl) and CROSS are compared on the
    # host.
    cp /out/h2csb_expected.jsonl /out/h2csbin_expected.jsonl 2>/dev/null
    cp /out/h2csb_expected.jsonl /out/h2csbout_expected.jsonl 2>/dev/null
  fi

  kill $SRV_S $CLIENT_S $CAP_SI $CAP_SO $OBS_S 2>/dev/null
  rm -f /tmp/h2csb_obs.txt
  trap - EXIT

else
  fail mode "unknown MODE=$MODE"
fi

sleep 1
LEFTOVER=$(ps -eo comm | grep -cE '^(ecapture|tcap|grpc-server|grpc-client)$')
info "leftover processes: $LEFTOVER"
if [ "$LEFTOVER" = "0" ]; then
  pass no_leftovers
else
  fail no_leftovers "leftover processes: $LEFTOVER"
  ps -ef | grep -E 'ecapture|tcap|grpc-' | grep -v grep
fi

[ -n "$HOOKS_SEEN" ] && echo "HOOKS:$HOOKS_SEEN (expected $EXPECT_HOOKS)"
if [ "$RESULT" -eq 0 ]; then
  echo "RESULT: ALL_PASS"
else
  echo "RESULT: HAS_FAILURES"
fi
exit "$RESULT"
INNER_SCRIPT_EOF

echo "== starting container ($IMAGE, linux/$ARCH) ==" >&2
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
if ! docker run -d --name "$CONTAINER" --privileged --platform "linux/$ARCH" \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v "$BIN_DIR:/b:ro" \
  -v "$OUT_DIR:/out" \
  -v "$GRPC_MODULE_DIR:/proto:ro" \
  --add-host bench.local:127.0.0.1 \
  "$IMAGE" sleep infinity >"$WORK_DIR/docker-run.log" 2>&1; then
  echo "FAIL setup: docker run failed, see $WORK_DIR/docker-run.log"
  cat "$WORK_DIR/docker-run.log"
  exit 1
fi
sleep 1

docker cp "$WORK_DIR/inner.sh" "$CONTAINER:/inner.sh" >/dev/null

echo "== running checks inside the container (mode=$MODE_ARG; this takes a minute or two) ==" >&2
docker exec -e MODE="$MODE_ARG" -e EXPECT_HOOKS="$EXPECT_HOOKS" -e TCAP_CPU_LIMIT="${TCAP_CPU_LIMIT:-}" -e GRPCS_MAX_LOSS_PCT="$GRPCS_MAX_LOSS_PCT" "$CONTAINER" bash /inner.sh 2>&1 | tee "$WORK_DIR/inner.log"
INNER_EXIT=${PIPESTATUS[0]}

# ---- content comparison, done on the host with jq: semantic (parsed+re-serialized),
# not byte-for-byte, comparing the decoded "request" field (id, payload) against
# expected.jsonl, as sets keyed by id. ----
# compare_content label [max_missing]: with no max_missing, decoded must equal expected
# exactly; with one (grpcs), decoded rows must all be in expected (no unexpected or
# duplicated rows) and at most max_missing expected rows may be absent.
compare_content() {
  label=$1
  max_missing=${2:-0}
  decoded="$OUT_DIR/${label}_decoded.jsonl"
  expected="$OUT_DIR/${label}_expected.jsonl"
  if [ ! -f "$decoded" ] || [ ! -f "$expected" ]; then
    echo "FAIL ${label}_content_match: missing decoded or expected file ($decoded / $expected)"
    return 1
  fi
  jq -c '.request' "$decoded" | sort > "$WORK_DIR/${label}_decoded.sorted"
  jq -c '{id,payload}' "$expected" | sort > "$WORK_DIR/${label}_expected.sorted"
  MISSING=$(comm -23 "$WORK_DIR/${label}_expected.sorted" "$WORK_DIR/${label}_decoded.sorted" | wc -l | tr -d ' ')
  EXTRA=$(comm -13 "$WORK_DIR/${label}_expected.sorted" "$WORK_DIR/${label}_decoded.sorted" | wc -l | tr -d ' ')
  if [ "$EXTRA" = "0" ] && [ "$MISSING" -le "$max_missing" ]; then
    echo "PASS ${label}_content_match: $MISSING missing (max $max_missing), 0 unexpected"
  else
    echo "FAIL ${label}_content_match: $MISSING expected rows missing from decoded output (max $max_missing), $EXTRA decoded rows not in expected (see $WORK_DIR/${label}_{decoded,expected}.sorted)"
    return 1
  fi
}

# cross_check in_label out_label: the two captures of one flow saw the same requests --
# the multiset of (method, sha256 of the decoded request, keys sorted) from in_label is
# contained in out_label's, and both have the same size. Hashes, not payloads, are kept.
sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi
}
cross_check() {
  in_label=$1; out_label=$2
  for l in "$in_label" "$out_label"; do
    if [ ! -f "$OUT_DIR/${l}_decoded.jsonl" ]; then
      echo "FAIL ${in_label}_${out_label}_cross: missing $OUT_DIR/${l}_decoded.jsonl"
      return 1
    fi
    jq -r '.method + "\t" + (.request | tojson)' "$OUT_DIR/${l}_decoded.jsonl" 2>/dev/null |
      while IFS="$(printf '\t')" read -r method req; do
        # a request that doesn't re-parse is marked, not hashed as "" (which would match).
        canon=$(printf '%s' "$req" | jq -cS . 2>/dev/null)
        if [ -n "$canon" ]; then
          printf '%s %s\n' "$method" "$(printf '%s' "$canon" | sha256_stdin)"
        else
          printf '%s INVALID\n' "$method"
        fi
      done | sort > "$WORK_DIR/${l}_cross.sorted"
  done
  N_IN=$(wc -l < "$WORK_DIR/${in_label}_cross.sorted" | tr -d ' ')
  N_OUT=$(wc -l < "$WORK_DIR/${out_label}_cross.sorted" | tr -d ' ')
  NOT_IN_OUT=$(comm -23 "$WORK_DIR/${in_label}_cross.sorted" "$WORK_DIR/${out_label}_cross.sorted" | wc -l | tr -d ' ')
  INVALID=$(cat "$WORK_DIR/${in_label}_cross.sorted" "$WORK_DIR/${out_label}_cross.sorted" | grep -c ' INVALID$')
  DETAIL="|IN|=$N_IN |OUT|=$N_OUT IN-not-in-OUT=$NOT_IN_OUT invalid=$INVALID"
  if [ "$N_IN" -gt 0 ] && [ "$N_IN" = "$N_OUT" ] && [ "$NOT_IN_OUT" = "0" ] && [ "$INVALID" = "0" ]; then
    echo "PASS ${in_label}_${out_label}_cross: $DETAIL"
  else
    echo "FAIL ${in_label}_${out_label}_cross: $DETAIL (want equal sizes and 0; see $WORK_DIR/{${in_label},${out_label}}_cross.sorted)"
    return 1
  fi
}

CONTENT_EXIT=0
if [ "$MODE_ARG" = "grpcs" ]; then
  GRPCS_SENT=$(wc -l < "$OUT_DIR/grpcs_expected.jsonl" 2>/dev/null | tr -d ' '); GRPCS_SENT=${GRPCS_SENT:-0}
  compare_content grpcs $((GRPCS_SENT * GRPCS_MAX_LOSS_PCT / 100)) || CONTENT_EXIT=1
elif [ "$MODE_ARG" = "h2c-out" ]; then
  compare_content h2cout || CONTENT_EXIT=1
  cross_check h2cin h2cout || CONTENT_EXIT=1
elif [ "$MODE_ARG" = "h2c-sndbuf" ]; then
  # Bodies byte-identical to what the client sent, on both ends of the short writes.
  compare_content h2csbin || CONTENT_EXIT=1
  compare_content h2csbout || CONTENT_EXIT=1
  cross_check h2csbin h2csbout || CONTENT_EXIT=1
elif [ "$MODE_ARG" = h2c ] || [ "$MODE_ARG" = h2c-kprobe ]; then
  compare_content h2ca || CONTENT_EXIT=1
  # h2cb (the shutdown run) is deliberately a partial capture -- content is not compared.
fi

echo ""
echo "== full log: $WORK_DIR/inner.log =="
if [ "$MODE_ARG" = "grpcs" ]; then
  echo "== grpcs loss: $(grep -oE 'sent=[0-9]+ decoded=[0-9]+ loss=[0-9-]+ \([^)]*\) bound=[0-9]+ \([^)]*\)' "$WORK_DIR/inner.log" | tail -1) =="
fi
echo "== exit code: inner=$INNER_EXIT content=$CONTENT_EXIT =="

if [ "$INNER_EXIT" -ne 0 ] || [ "$CONTENT_EXIT" -ne 0 ]; then
  exit 1
fi
exit 0
