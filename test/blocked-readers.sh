#!/usr/bin/env bash
# Blocked-reader test of ecapture tcp's hook routes (docs/issues/0004, "Kretprobe
# instances"). Inside one --privileged container from the tcap image:
#   1. test/bench/blockedreads holds N threads blocked in read(2) on 127.0.0.1:PORT
#      (each one inside tcp_recvmsg), then sends each connection one 16-byte message;
#   2. `ecapture tcp --direction recv --local-port PORT --hook <h>` captures it, started
#      (and attached) before the readers block;
#   3. the READ events (preamble lines, Type:READ) are counted; no payload is printed.
# Run once per hook route in HOOKS (default "kprobe fexit"):
#   - kprobe: a kretprobe takes a return slot per call in flight, host-wide; the pool is
#     max(10, 2*CPUs), so with N above it some returns are skipped and fewer than N READ
#     events come out. Reported, not asserted (it depends on the CPU count and on what
#     else on the host sits in tcp_recvmsg/tcp_sendmsg); the log must show
#     "hooks=kprobe" and the return-slot WARNING line.
#   - fexit: BPF trampolines have no such pool: asserts READ events == reads completed
#     == N and that the log shows "hooks=fexit".
# Prints one line per route, "<hook>: connections=N reads_completed=K read_events=E
# hooks_line=<yes|no>", then PASS/FAIL lines and "RESULT: ALL_PASS" or
# "RESULT: HAS_FAILURES" (exit 0 / 1). On a kernel without fexit support (tracing
# programs, bpf_get_func_arg/ret, BPF trampolines for the arch) `--hook fexit` exits
# non-zero: set ALLOW_NO_FEXIT=1 to report that as SKIP instead of FAIL.
#
# Usage: test/blocked-readers.sh
# Env: IMAGE (default traffic-capture:$(date +%Y%m%d)-v1-arm64-local), ARCH (arm64),
#      N (200), PORT (19500), HOOKS ("kprobe fexit"), ALLOW_NO_FEXIT (0),
#      TIMEOUT (60s; blockedreads -timeout: past it, the partial count and a FAIL).
# Needs docker and a Go toolchain on the host (builds blockedreads for linux/$ARCH).
# Binds 127.0.0.1 only. Never pushes anything.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "$HERE/.." && pwd)"
IMAGE="${IMAGE:-traffic-capture:$(date +%Y%m%d)-v1-arm64-local}"
ARCH="${ARCH:-arm64}"
N="${N:-200}"
PORT="${PORT:-19500}"
HOOKS="${HOOKS:-kprobe fexit}"
ALLOW_NO_FEXIT="${ALLOW_NO_FEXIT:-0}"
TIMEOUT="${TIMEOUT:-60s}"
CONTAINER="tcap-blocked-readers"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tcap-blocked-readers.XXXXXX")"
BIN_DIR="$WORK_DIR/bin"
OUT_DIR="$WORK_DIR/out"
mkdir -p "$BIN_DIR" "$OUT_DIR"
echo "WORK_DIR=$WORK_DIR"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== building blockedreads (linux/$ARCH) ==" >&2
if ! ( cd "$MODULE_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$BIN_DIR/blockedreads" ./test/bench/blockedreads ) >"$WORK_DIR/build.log" 2>&1; then
  echo "FAIL build: see $WORK_DIR/build.log"
  cat "$WORK_DIR/build.log"
  exit 1
fi

cat > "$WORK_DIR/inner.sh" <<'INNER_SCRIPT_EOF'
#!/bin/bash
# Runs inside the privileged tcap image container; N, PORT, HOOKS, ALLOW_NO_FEXIT,
# TIMEOUT come from `docker exec -e`.
set -u
E=/opt/tcap/ecapture
RESULT=0
echo "kernel=$(uname -r) online_cpus=$(nproc) possible_cpus=$(cat /sys/devices/system/cpu/possible)"
for hook in $HOOKS; do
  log=/out/$hook.log
  "$E" tcp --direction recv --local-port "$PORT" --hook "$hook" > "/out/$hook.stdout" 2> "$log" &
  CAP=$!
  # Wait until the probe is attached (or ecapture has exited).
  for _ in $(seq 1 120); do
    grep -q "TCP probe started successfully" "$log" "/out/$hook.stdout" 2>/dev/null && break
    kill -0 "$CAP" 2>/dev/null || break
    sleep 0.5
  done
  if ! kill -0 "$CAP" 2>/dev/null; then
    wait "$CAP"; rc=$?
    if [ "$hook" = fexit ] && [ "$ALLOW_NO_FEXIT" = 1 ]; then
      echo "SKIP $hook: ecapture exited $rc before attaching (kernel without fexit support?)"
    else
      echo "FAIL $hook: ecapture exited $rc before attaching; log tail:"; tail -5 "$log"
      RESULT=1
    fi
    continue
  fi
  app=$(/b/blockedreads -n "$N" -port "$PORT" -timeout "$TIMEOUT") || { echo "FAIL $hook: blockedreads exited non-zero (timeout $TIMEOUT): $app"; RESULT=1; }
  sleep 2
  kill -INT "$CAP"; wait "$CAP"
  events=$(cat "/out/$hook.stdout" "$log" | grep -c "Type:READ")
  completed=$(echo "$app" | sed -n 's/.*reads_completed=\([0-9]*\).*/\1/p')
  line=no
  grep -q "tcp module: hooks=$hook" "$log" "/out/$hook.stdout" && line=yes
  echo "$hook: connections=$N reads_completed=$completed read_events=$events hooks_line=$line"
  grep -h "tcp module:" "$log" "/out/$hook.stdout" | sed 's/^.*\(tcp module:\)/  \1/' | cut -c1-200
  if [ "$line" != yes ]; then echo "FAIL $hook: no 'tcp module: hooks=$hook' log line"; RESULT=1; fi
  if [ "$completed" != "$N" ]; then echo "FAIL $hook: the app completed $completed of $N reads"; RESULT=1; fi
  case $hook in
    fexit)
      if [ "$events" = "$N" ]; then echo "PASS fexit: $events/$N READ events"
      else echo "FAIL fexit: $events/$N READ events"; RESULT=1; fi ;;
    kprobe)
      if grep -q "tcp module: WARNING: kretprobe return slots" "$log" "/out/$hook.stdout"; then
        echo "PASS kprobe: return-slot WARNING logged; $events/$N READ events (not asserted)"
      else echo "FAIL kprobe: no return-slot WARNING line"; RESULT=1; fi ;;
  esac
done
if [ "$RESULT" -eq 0 ]; then echo "RESULT: ALL_PASS"; else echo "RESULT: HAS_FAILURES"; fi
exit "$RESULT"
INNER_SCRIPT_EOF

echo "== starting container ($IMAGE, linux/$ARCH) ==" >&2
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
if ! docker run -d --name "$CONTAINER" --privileged --platform "linux/$ARCH" \
  -v "$BIN_DIR:/b:ro" -v "$OUT_DIR:/out" \
  "$IMAGE" sleep infinity >"$WORK_DIR/docker-run.log" 2>&1; then
  echo "FAIL setup: docker run failed, see $WORK_DIR/docker-run.log"
  cat "$WORK_DIR/docker-run.log"
  exit 1
fi
docker cp "$WORK_DIR/inner.sh" "$CONTAINER:/inner.sh" >/dev/null
docker exec -e N="$N" -e PORT="$PORT" -e HOOKS="$HOOKS" -e ALLOW_NO_FEXIT="$ALLOW_NO_FEXIT" -e TIMEOUT="$TIMEOUT" \
  "$CONTAINER" bash /inner.sh 2>&1 | tee "$WORK_DIR/inner.log"
exit "${PIPESTATUS[0]}"
