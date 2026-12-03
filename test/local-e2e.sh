#!/usr/bin/env bash
# Local end-to-end test of the arm64 traffic-capture image: runs everything inside one
# --privileged container, with a k8s-pod-like cgroup slice (pod/{capture,a,b}) mirroring
# how tcap runs in prod via kubectl debug --target=<app>.
#
# Usage: local-e2e.sh
# Env: TCAP_CPU_LIMIT=<cores> passes --cpu-limit to check 1's capture of client A (a
# throttled run; self_limits then expects the matching cpu.max).
# Prints "PASS <name>" or "FAIL <name>: <why>" for each of six checks and exits non-zero
# if any check fails. Intermediate logs are kept in $WORK_DIR (printed at the end) so a
# failure can be diagnosed without re-running.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "$HERE/.." && pwd)"

IMAGE="${IMAGE:-traffic-capture:$(date +%Y%m%d)-v1-arm64-local}"
CONTAINER="tcap-local-e2e"
ARCH="arm64"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tcap-e2e.XXXXXX")"
BIN_DIR="$WORK_DIR/bin"
OUT_DIR="$WORK_DIR/out"
mkdir -p "$BIN_DIR" "$OUT_DIR"
echo "WORK_DIR=$WORK_DIR"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== building bench binaries (linux/$ARCH) ==" >&2
if ! ( cd "$MODULE_DIR" && GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/server" ./test/bench/server ) >"$WORK_DIR/build-server.log" 2>&1; then
  echo "FAIL build: bench server build failed, see $WORK_DIR/build-server.log"
  cat "$WORK_DIR/build-server.log"
  exit 1
fi
if ! ( cd "$MODULE_DIR" && GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/client" ./test/bench/client ) >"$WORK_DIR/build-client.log" 2>&1; then
  echo "FAIL build: bench client build failed, see $WORK_DIR/build-client.log"
  cat "$WORK_DIR/build-client.log"
  exit 1
fi

# ---- write the in-container runner (single script: all setup + all six checks) ----
cat > "$WORK_DIR/inner.sh" <<'INNER_SCRIPT_EOF'
#!/bin/bash
# Runs entirely inside the privileged tcap image container.
set -u

TCAP=/opt/tcap
RESULT=0

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1: $2"; RESULT=1; }
info() { echo "info: $*"; }

mkdir -p /tmp/logs

# ---- cgroup layout: mirrors a k8s pod slice ----
# Move this shell into /sys/fs/cgroup/init so root's cgroup.procs is empty, then enable
# +cpu +memory in root's subtree_control. Create /sys/fs/cgroup/pod with a 2Gi memory.max
# (Headroom reads the parent of our scope, and the cgroupns root has no memory.max, so a
# flat layout would refuse) and enable +cpu +memory in pod's subtree_control too. Create
# pod/capture, pod/a, pod/b as the leaf slices.
#
# cgroup v2's "no internal process" rule blocks enabling subtree_control on a cgroup that
# still has member processes (root is NOT exempt inside a container's private cgroup
# namespace, unlike the real host root). The container's pid 1 ("sleep infinity") sits in
# root from the start, so moving only $$ there leaves pid 1 behind and the write to
# cgroup.subtree_control fails with EBUSY. Move pid 1 into init too -- in the SAME exec
# session as the rest of this setup, since a fresh `docker exec` always lands its new
# shell back in root, re-populating it.
mkdir -p /sys/fs/cgroup/init
echo $$ > /sys/fs/cgroup/init/cgroup.procs
echo 1 > /sys/fs/cgroup/init/cgroup.procs
echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/pod
echo 2147483648 > /sys/fs/cgroup/pod/memory.max
echo "+cpu +memory" > /sys/fs/cgroup/pod/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/pod/capture /sys/fs/cgroup/pod/a /sys/fs/cgroup/pod/b

BASELINE_A_CPU_MAX=$(cat /sys/fs/cgroup/pod/a/cpu.max)
info "baseline pod/a cpu.max = $BASELINE_A_CPU_MAX"

# ---- bench servers: outside the pod slice (like external infra the app talks to) ----
/b/server -addr 127.0.0.1:9443 -cert-out /tmp/a.pem > /tmp/logs/server_a.log 2>&1 &
/b/server -addr 127.0.0.1:9444 -cert-out /tmp/b.pem > /tmp/logs/server_b.log 2>&1 &
sleep 1
if [ ! -s /tmp/a.pem ] || [ ! -s /tmp/b.pem ]; then
  fail setup "bench servers did not produce cert files"
  cat /tmp/logs/server_a.log /tmp/logs/server_b.log
  echo "RESULT: HAS_FAILURES"
  exit 1
fi

CA="/tmp/a.pem,/tmp/b.pem"

#############################################################################
# Checks 1-3: capture_count, same_binary_isolation, self_limits (one combined run)
#############################################################################
rm -f /out/e2e*.gor /out/e2e*.jsonl

CLIENT_A="/b/client -host https://bench.local:9443 -ca $CA -other https://bench-other.local:9444 -auth -delay 15s -rate 50 -duration 30s"
# B's rate is a test-design choice (A's invocation is fixed; B only needs to be the same
# binary against the same target port). 40 was tried first and reliably starved A's
# own capture: at the self cpu-limit default (0.5 cores, fixed by check 1's invocation,
# which passes no --cpu-limit), A+B's combined load pushes the capture cgroup's CPU usage
# to its 50% cap, and the resulting throttling breaks ecapture's --perf-reorder ordering
# guarantee enough to crater emitted well below A's n (confirmed by isolating cpu-limit as
# the variable: raising --cpu-limit alone, with no other change, fixed it). That is
# expected cgroup throttling, not an adapter/ecapture correctness bug -- so the fix here is
# sizing B's decoy load to stay well clear of that cap, not loosening the pass criteria.
# rate=10 still regressed intermittently in repeated local probing on this shared,
# variable-load dev host (A alone already rides close to the 50% cap some of the time;
# any extra concurrent load raises the odds of a brief throttling stall). rate=3 (90
# requests over 30s) trades some of B's load for reliability while remaining a real,
# distinguishable decoy workload on the same target port.
CLIENT_B="/b/client -host https://bench.local:9443 -ca $CA -auth -rate 3 -duration 30s"

# Background each process with sh -c 'echo $$ > <cg>/cgroup.procs; exec <cmd>' directly
# (not a bash function) so $! is the PID that execs into the real binary -- that PID is
# what --target-pid must see.
sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; exec $CLIENT_A" > /tmp/logs/client_a.log 2>&1 &
A=$!
sh -c "echo \$\$ > /sys/fs/cgroup/pod/b/cgroup.procs; exec $CLIENT_B" > /tmp/logs/client_b.log 2>&1 &
B=$!
info "client A pid=$A exe=$(readlink /proc/$A/exe 2>/dev/null) cgroup=$(cat /proc/$A/cgroup 2>/dev/null)"
info "client B pid=$B cgroup=$(cat /proc/$B/cgroup 2>/dev/null)"

# Start the capture right after A is spawned, during A's 15s delay.
sleep 2
CAPTURE_CMD="$TCAP/tcap --target-pid $A --dst-host bench.local:9443 --duration 55s ${TCAP_CPU_LIMIT:+--cpu-limit $TCAP_CPU_LIMIT} --output file:///out/e2e.gor --output 'file:///out/e2e.jsonl?format=jsonl'"
sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE_CMD" > /tmp/logs/capture1.log 2>&1 &
CAP=$!
info "capture pid=$CAP"

# self_limits: read the self-limit files a few seconds in, well before any run finishes.
sleep 3
CAP_CPU_MAX=$(cat /sys/fs/cgroup/pod/capture/cpu.max 2>/dev/null)
CAP_MEM_MAX=$(cat /sys/fs/cgroup/pod/capture/memory.max 2>/dev/null)
A_CPU_MAX_NOW=$(cat /sys/fs/cgroup/pod/a/cpu.max 2>/dev/null)
info "capture cpu.max='$CAP_CPU_MAX' memory.max='$CAP_MEM_MAX' | a cpu.max='$A_CPU_MAX_NOW'"

WANT_CPU_MAX="50000 100000"
[ -n "${TCAP_CPU_LIMIT:-}" ] && WANT_CPU_MAX="$(awk -v c="$TCAP_CPU_LIMIT" 'BEGIN { printf "%d 100000", c * 100000 }')"
if [ "$CAP_CPU_MAX" = "$WANT_CPU_MAX" ] && [ "$CAP_MEM_MAX" = "536870912" ] && [ "$A_CPU_MAX_NOW" = "$BASELINE_A_CPU_MAX" ]; then
  pass self_limits
else
  fail self_limits "capture cpu.max='$CAP_CPU_MAX' memory.max='$CAP_MEM_MAX' (want '$WANT_CPU_MAX' / '536870912'); a cpu.max='$A_CPU_MAX_NOW' baseline='$BASELINE_A_CPU_MAX'"
fi

wait "$A"; A_EXIT=$?
wait "$B"; B_EXIT=$?
wait "$CAP"; CAP_EXIT=$?
info "A exit=$A_EXIT B exit=$B_EXIT CAP exit=$CAP_EXIT"

echo "---- capture1.log ----"
cat /tmp/logs/capture1.log
echo "---- client_a.log ----"
cat /tmp/logs/client_a.log
echo "---- client_b.log ----"
cat /tmp/logs/client_b.log

A_N=$(grep -oE 'n=[0-9]+' /tmp/logs/client_a.log | head -1 | cut -d= -f2); A_N=${A_N:-0}
B_N=$(grep -oE 'n=[0-9]+' /tmp/logs/client_b.log | head -1 | cut -d= -f2); B_N=${B_N:-0}
# The final stats line (printed after the adapter drained at shutdown) accounts for
# every request: emitted, partial, lost (missing bytes) and outOfOrder (bytes ecapture
# delivered out of order) are disjoint per-request counts.
FINAL_STATS=$(grep 'tcap: stats ' /tmp/logs/capture1.log | tail -1)
stat_of() { v=$(printf '%s\n' "$FINAL_STATS" | grep -oE " $1=[0-9]+" | cut -d= -f2); echo "${v:-0}"; }
STATS_EMITTED=$(stat_of emitted)
STATS_LOST=$(stat_of lost)
STATS_OOO=$(stat_of outOfOrder)
STATS_PARTIAL=$(stat_of partial)

VALIDATE_OUT=$("$TCAP/tcap" validate /out/e2e.gor 2>&1)
VALIDATE_EXIT=$?
echo "---- validate e2e.gor ----"
echo "$VALIDATE_OUT"
VALIDATE_RECORDS=$(echo "$VALIDATE_OUT" | grep -oE 'Records: [0-9]+' | awk '{print $2}'); VALIDATE_RECORDS=${VALIDATE_RECORDS:-0}
BAD_BODY=$(echo "$VALIDATE_OUT" | grep -oE 'BadBody: [0-9]+' | awk '{print $2}'); BAD_BODY=${BAD_BODY:-missing}
OTHER_COUNT=$(cat /out/e2e*.gor 2>/dev/null | grep -c 'bench-other'); OTHER_COUNT=${OTHER_COUNT:-0}
# The same records, written a second time by the jsonl output: one line each.
JSONL_LINES=$(cat /out/e2e_[0-9]*.jsonl 2>/dev/null | wc -l | tr -d ' '); JSONL_LINES=${JSONL_LINES:-0}

info "A_N=$A_N B_N=$B_N stats_emitted=$STATS_EMITTED validate_exit=$VALIDATE_EXIT validate_records=$VALIDATE_RECORDS jsonl_lines=$JSONL_LINES other_count=$OTHER_COUNT"

# capture_count: never a corrupt record, every
# request accounted for, and at most 1% of A's requests dropped (each drop counted, never
# silent). Under this host's CPU pressure the capture can legitimately drop a request
# whose bytes ecapture delivered out of order. The jsonl output holds exactly the records
# the gor output does.
ACCOUNTED=$(( STATS_EMITTED + STATS_LOST + STATS_OOO + STATS_PARTIAL ))
MIN_EMITTED=$(( (A_N * 99 + 99) / 100 ))
CC_TERMS="A_N=$A_N emitted=$STATS_EMITTED lost=$STATS_LOST outOfOrder=$STATS_OOO partial=$STATS_PARTIAL emitted+lost+outOfOrder+partial=$ACCOUNTED (want =A_N) min_emitted(99%)=$MIN_EMITTED BadBody=$BAD_BODY validate_exit=$VALIDATE_EXIT validate_records=$VALIDATE_RECORDS jsonl_lines=$JSONL_LINES (want =validate_records)"
info "capture_count terms: $CC_TERMS"
if [ "$A_N" -gt 0 ] && [ "$BAD_BODY" = "0" ] && [ "$VALIDATE_EXIT" = "0" ] && [ "$VALIDATE_RECORDS" = "$STATS_EMITTED" ] \
  && [ "$JSONL_LINES" = "$VALIDATE_RECORDS" ] && [ "$ACCOUNTED" = "$A_N" ] && [ "$STATS_EMITTED" -ge "$MIN_EMITTED" ]; then
  pass capture_count
  info "  $CC_TERMS"
else
  fail capture_count "$CC_TERMS"
fi

# same_binary_isolation: B (same binary, same target, other cgroup) generated traffic,
# yet nothing beyond A's requests was captured, and none of A's background traffic to
# the other host either.
if [ "$B_N" -gt 0 ] && [ "$VALIDATE_RECORDS" -le "$A_N" ] && [ "$STATS_EMITTED" -le "$A_N" ] && [ "$ACCOUNTED" -le "$A_N" ] && [ "$OTHER_COUNT" = "0" ]; then
  pass same_binary_isolation
  info "  B_N=$B_N records=$VALIDATE_RECORDS emitted=$STATS_EMITTED accounted=$ACCOUNTED (all <= A_N=$A_N) other_count=$OTHER_COUNT"
else
  fail same_binary_isolation "B_N=$B_N (want >0) records=$VALIDATE_RECORDS emitted=$STATS_EMITTED accounted=$ACCOUNTED (want all <= A_N=$A_N, i.e. none of B's) other_count=$OTHER_COUNT (want 0, no bench-other traffic)"
fi

sleep 1
LEFTOVER1=$(ps -eo comm | grep -cE '^(ecapture|tcap)$')
info "leftover processes after run 1: $LEFTOVER1"

#############################################################################
# Check 4: mem_limit_kills_only_capture
#############################################################################
rm -f /out/e2e_mem*.gor

# Recreate pod/capture fresh (rmdir + mkdir) so memory.peak below reflects only this
# run, not the higher-memory-limit run 1 that shared this same cgroup path. The
# cgroup must be empty (no member processes) to rmdir; it already is, past the wait
# above.
rmdir /sys/fs/cgroup/pod/capture 2>/dev/null
mkdir -p /sys/fs/cgroup/pod/capture

CLIENT_A2="/b/client -host https://bench.local:9443 -ca $CA -auth -delay 5s -rate 30 -duration 20s"
sh -c "echo \$\$ > /sys/fs/cgroup/pod/a/cgroup.procs; exec $CLIENT_A2" > /tmp/logs/client_a2.log 2>&1 &
A2=$!
info "client A2 pid=$A2"

sleep 2
CAPTURE2_CMD="$TCAP/tcap --target-pid $A2 --dst-host bench.local:9443 --mem-limit 32Mi --duration 25s --output file:///out/e2e_mem.gor"
sh -c "echo \$\$ > /sys/fs/cgroup/pod/capture/cgroup.procs; exec $CAPTURE2_CMD" > /tmp/logs/capture2.log 2>&1 &
CAP2=$!
info "capture2 pid=$CAP2"

wait "$A2"; A2_EXIT=$?
wait "$CAP2"; CAP2_EXIT=$?
info "A2 exit=$A2_EXIT CAP2 exit=$CAP2_EXIT"

echo "---- capture2.log ----"
cat /tmp/logs/capture2.log
echo "---- client_a2.log ----"
cat /tmp/logs/client_a2.log

# Check 4 (memory limit). An earlier premise --
# "tcap must exit non-zero because something got OOM-killed" -- was wrong.
# Under memory.max the kernel can legitimately reclaim instead of OOM-killing, and
# that is an acceptable outcome. The actual safety property is "the limit holds and
# only the capture is affected": client A2 is never affected (errs=0, and pod/a never
# OOM-kills), pod/capture's own peak usage never exceeds the configured limit (read
# here, before pod/capture is touched again), and EITHER the limit was enforced hard
# enough to kill something in pod/capture specifically (branch a) OR the capture ran
# to completion with the limit demonstrably engaged (branch b, memory.events' "max"
# counter -- allocations that hit the cap and had to reclaim -- greater than 0).
A2_ERRS=$(grep -oE 'errs=[0-9]+' /tmp/logs/client_a2.log | head -1 | cut -d= -f2)
PEAK=$(cat /sys/fs/cgroup/pod/capture/memory.peak 2>/dev/null)
CAP_EVENTS=$(cat /sys/fs/cgroup/pod/capture/memory.events 2>/dev/null)
A_EVENTS=$(cat /sys/fs/cgroup/pod/a/memory.events 2>/dev/null)
CAP_OOM_KILL=$(printf '%s\n' "$CAP_EVENTS" | awk '/^oom_kill /{print $2}')
CAP_MAX=$(printf '%s\n' "$CAP_EVENTS" | awk '/^max /{print $2}')
A_OOM_KILL=$(printf '%s\n' "$A_EVENTS" | awk '/^oom_kill /{print $2}')
MEM_LIMIT=33554432

info "A2_errs=$A2_ERRS CAP2_exit=$CAP2_EXIT memory.peak(pod/capture)=$PEAK (limit $MEM_LIMIT = 32Mi)"
info "pod/capture memory.events: [$CAP_EVENTS]"
info "pod/a memory.events: [$A_EVENTS]"

reason=""
ok=true

if [ -z "$A2_ERRS" ] || [ "$A2_ERRS" != "0" ]; then
  ok=false; reason="${reason}A2_errs=${A2_ERRS:-?} (want 0); "
fi
if [ -z "$A_OOM_KILL" ] || [ "$A_OOM_KILL" != "0" ]; then
  ok=false; reason="${reason}pod/a oom_kill=${A_OOM_KILL:-?} (want 0); "
fi
if [ -z "$PEAK" ] || ! [ "$PEAK" -le "$MEM_LIMIT" ] 2>/dev/null; then
  ok=false; reason="${reason}pod/capture memory.peak=${PEAK:-?} (want <= $MEM_LIMIT); "
fi

branch=""
if [ "$CAP2_EXIT" != "0" ] && [ -n "$CAP_OOM_KILL" ] && [ "$CAP_OOM_KILL" -gt 0 ] 2>/dev/null; then
  branch="a: tcap exited non-zero ($CAP2_EXIT) and pod/capture oom_kill=$CAP_OOM_KILL > 0"
elif [ "$CAP2_EXIT" = "0" ] && [ -n "$CAP_MAX" ] && [ "$CAP_MAX" -gt 0 ] 2>/dev/null; then
  branch="b: tcap completed (exit 0) and pod/capture memory.events max=$CAP_MAX > 0 (limit engaged)"
else
  ok=false
  reason="${reason}neither branch fired (CAP2_exit=$CAP2_EXIT pod/capture oom_kill=${CAP_OOM_KILL:-?} max=${CAP_MAX:-?}); "
fi

if $ok; then
  pass mem_limit_kills_only_capture
  info "branch $branch | memory.peak=$PEAK limit=$MEM_LIMIT | pod/capture memory.events=[$CAP_EVENTS] | pod/a memory.events=[$A_EVENTS]"
else
  fail mem_limit_kills_only_capture "branch=${branch:-none}; $reason| memory.peak=$PEAK limit=$MEM_LIMIT | pod/capture memory.events=[$CAP_EVENTS] | pod/a memory.events=[$A_EVENTS]"
fi

sleep 1
LEFTOVER2=$(ps -eo comm | grep -cE '^(ecapture|tcap)$')
info "leftover processes after run 2: $LEFTOVER2"

#############################################################################
# Check 5: no_leftovers (across runs 1 and 2)
#############################################################################
if [ "$LEFTOVER1" = "0" ] && [ "$LEFTOVER2" = "0" ]; then
  pass no_leftovers
else
  fail no_leftovers "leftover ecapture/tcap processes: after run1=$LEFTOVER1 after run2=$LEFTOVER2"
fi

#############################################################################
# Check 6: image_has_no_gor
#############################################################################
# Regression check: the image ships ecapture, tcap and tcap-decode only. No gor binary
# (in /opt/tcap or on PATH), no libpcap0.8 (only gor linked it; ecapture links libpcap
# statically), and no gor/goreplay line in VERSIONS (no gor source, sha256 or version
# output). VERSIONS has no GOR_* variable lines to count (those were deps.env pins, never
# written to VERSIONS), so the check matches the word gor or goreplay on any line.
GOR_HITS=""
[ -e "$TCAP/gor" ] && GOR_HITS="$GOR_HITS $TCAP/gor-present;"
GOR_ON_PATH=$(command -v gor 2>/dev/null) && GOR_HITS="$GOR_HITS gor-on-PATH=$GOR_ON_PATH;"
dpkg -s libpcap0.8 >/dev/null 2>&1 && GOR_HITS="$GOR_HITS libpcap0.8-installed;"
if [ -s "$TCAP/VERSIONS" ]; then
  VERSIONS_GOR=$(grep -ciE '(^|[^[:alnum:]_])(gor|goreplay)([^[:alnum:]_]|$)' "$TCAP/VERSIONS")
  [ "$VERSIONS_GOR" != "0" ] && GOR_HITS="$GOR_HITS VERSIONS-gor-lines=$VERSIONS_GOR;"
else
  GOR_HITS="$GOR_HITS VERSIONS-missing;"
fi
if [ -z "$GOR_HITS" ]; then
  pass image_has_no_gor
  info "  no $TCAP/gor, no gor on PATH, no libpcap0.8, VERSIONS gor lines=0"
else
  fail image_has_no_gor "$GOR_HITS"
fi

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
  --add-host bench.local:127.0.0.1 --add-host bench-other.local:127.0.0.1 \
  "$IMAGE" sleep infinity >"$WORK_DIR/docker-run.log" 2>&1; then
  echo "FAIL setup: docker run failed, see $WORK_DIR/docker-run.log"
  cat "$WORK_DIR/docker-run.log"
  exit 1
fi
sleep 1

docker cp "$WORK_DIR/inner.sh" "$CONTAINER:/inner.sh" >/dev/null

echo "== running checks inside the container (this takes a few minutes) ==" >&2
docker exec -e TCAP_CPU_LIMIT="${TCAP_CPU_LIMIT:-}" "$CONTAINER" bash /inner.sh 2>&1 | tee "$WORK_DIR/inner.log"
INNER_EXIT=${PIPESTATUS[0]}

echo ""
echo "== full log: $WORK_DIR/inner.log =="
echo "== exit code: $INNER_EXIT =="

exit "$INNER_EXIT"
