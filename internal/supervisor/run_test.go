package supervisor_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
	"github.com/sumanthkumarc/traffic-capture/internal/supervisor"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

// testTargetScope is the target's cgroup-v2-relative path used by every test that
// builds its tree via baseConfig/safetyTree. Kept as a named constant (rather than a
// string literal repeated at each call site) so a test asserting on the derived
// filesystem path (CgroupFS + this) can't drift from what baseConfig actually set up.
const testTargetScope = "/target.scope"

// --- helper-process plumbing (see TestHelperProcess) ---------------------------------
//
// ecapture is faked by re-exec'ing this test binary with -test.run=
// TestHelperProcess, via a tiny shell wrapper script that sets GO_WANT_HELPER (and,
// optionally, GOTLS_FIXTURE / GOTLS_ARGV_FILE) before the exec. Run (in run.go) treats
// EcaptureBin as an opaque executable, so the wrapper stands in for the real binary.

// TestHelperProcess is not a real test: go test runs it like any other, but it no-ops
// unless GO_WANT_HELPER is set, which only happens when a wrapper script re-execs this
// binary on purpose.
func TestHelperProcess(t *testing.T) {
	role := os.Getenv("GO_WANT_HELPER")
	if role == "" {
		return
	}

	args := os.Args
	for len(args) > 0 {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		args = args[1:]
	}

	// Record the argv every fake ecapture was actually
	// invoked with, before doing anything else that might fail or block, so a test can
	// both inspect the exact flags a role received and detect that a role was (or
	// wasn't) ever started at all, just from whether this file exists.
	if argvFile := os.Getenv("GOTLS_ARGV_FILE"); argvFile != "" {
		_ = os.WriteFile(argvFile, []byte(strings.Join(args, "\x00")), 0o644)
	}
	if envFile := os.Getenv("GOTLS_ENV_FILE"); envFile != "" {
		_ = os.WriteFile(envFile, []byte(os.Getenv("GOMEMLIMIT")), 0o644)
	}
	switch role {
	case "ecapture-ok":
		os.Exit(fakeEcapture(args, 0))
	case "ecapture-ok-slow":
		os.Exit(fakeEcapture(args, 1500*time.Millisecond))
	case "ecapture-on-signal":
		os.Exit(fakeEcaptureOnSignal(args))
	case "ecapture-exit":
		os.Exit(7)
	case "ecapture-crash-after-connect":
		os.Exit(fakeEcaptureCrashAfterConnect(args))
	case "ecapture-idle":
		os.Exit(fakeEcaptureIdle(args))
	default:
		fmt.Fprintf(os.Stderr, "fake helper: unknown role %q\n", role)
		os.Exit(1)
	}
}

// fakeEcapture stands in for the patched ecapture: after an optional startup delay
// (to simulate "ecapture is still starting"), it dials --output and streams the
// GOTLS_FIXTURE jsonl.gz fixture into that connection, then parks until signalled.
func fakeEcapture(args []string, delay time.Duration) int {
	outAddr := strings.TrimPrefix(flagValue(args, "--output"), "tcp://")
	if outAddr == "" {
		fmt.Fprintln(os.Stderr, "fake ecapture: missing --output")
		return 1
	}
	if delay > 0 {
		time.Sleep(delay)
	}

	data, err := readFixtureGz(os.Getenv("GOTLS_FIXTURE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: fixture:", err)
		return 1
	}

	deadline := time.Now().Add(5 * time.Second)
	var conn net.Conn
	for {
		conn, err = net.Dial("tcp", outAddr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "fake ecapture: dial:", err)
			return 1
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer conn.Close()

	if os.Getenv("GOTLS_FIXTURE_RAW") == "" {
		// The recorded fixtures predate ecapture patches 0003 and 0004; the supervisor
		// requires their TS, Last and Prev fields (adapter.Config.RequireTS), so add them
		// the way patched ecapture would (GOTLS_FIXTURE_TS_ONLY: TS alone, as an
		// ecapture with 0003 but not 0004 would).
		// Done after connecting: it is slow under -race, and the accept timeout is short.
		if data, err = addFixtureTS(data, os.Getenv("GOTLS_FIXTURE_TS_ONLY") == ""); err != nil {
			fmt.Fprintln(os.Stderr, "fake ecapture: add TS:", err)
			return 1
		}
	}

	if _, err := conn.Write(data); err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: write:", err)
		return 1
	}

	parkUntilKilled()
	return 0
}

// fakeEcaptureOnSignal connects and sends nothing until it is signalled (SIGINT, as
// shutdown sends it), then streams the whole GOTLS_FIXTURE fixture and exits, closing
// the connection: every record is produced while tcap is draining, i.e. during
// shutdown, not during supervision.
func fakeEcaptureOnSignal(args []string) int {
	outAddr := strings.TrimPrefix(flagValue(args, "--output"), "tcp://")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	// Before connecting (unlike fakeEcapture), so the write below starts the moment the
	// signal arrives; adding TS is slow under -race, so the caller sets a long
	// AcceptTimeout.
	data, err := readFixtureGz(os.Getenv("GOTLS_FIXTURE"))
	if err == nil {
		data, err = addFixtureTS(data, true)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: fixture:", err)
		return 1
	}
	conn, err := net.Dial("tcp", outAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: dial:", err)
		return 1
	}
	defer conn.Close()
	<-stop
	// An adapter that stops reading (a sink error) must not leave this write blocked
	// until shutdown's SIGKILL (ecaptureStopGrace, 10s); a draining one, even under
	// -race, reads the whole fixture well within this.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(data); err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: write:", err)
		return 1
	}
	return 0
}

// fakeEcaptureCrashAfterConnect stands in for a real ecapture that connects and then
// crashes almost immediately: it dials --output (so the supervisor's accept succeeds
// and the adapter starts, exactly as with a real attach), sends no events at all,
// logs one line to its own stderr (so a test can confirm that line was forwarded with
// the "[ecapture] " prefix), and exits non-zero. Closing the connection on exit makes
// adapter.Run return nil at essentially the same instant ecapW.Done() fires -- the
// race supervise's adapterW.Done() case covers.
func fakeEcaptureCrashAfterConnect(args []string) int {
	outAddr := strings.TrimPrefix(flagValue(args, "--output"), "tcp://")
	if outAddr == "" {
		fmt.Fprintln(os.Stderr, "fake ecapture: missing --output")
		return 1
	}
	conn, err := net.Dial("tcp", outAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: dial:", err)
		return 1
	}
	defer conn.Close()

	fmt.Fprintln(os.Stderr, "fake ecapture: crashing now")
	return 7
}

// fakeEcaptureIdle connects, logs two "dst filter added" process logs (the 0002 host/ip
// form and the 0001 static dst form), then sends nothing more: an idle capture.
func fakeEcaptureIdle(args []string) int {
	outAddr := strings.TrimPrefix(flagValue(args, "--output"), "tcp://")
	conn, err := net.Dial("tcp", outAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake ecapture: dial:", err)
		return 1
	}
	defer conn.Close()
	runLogs := []string{
		`{"level":"info","host":"bench.local","ip":"10.0.0.7","time":"2026-11-27T00:00:00Z","message":"dst filter added"}`,
		`{"level":"info","dst":"10.0.0.8:9443","time":"2026-11-27T00:00:00Z","message":"dst filter added"}`,
	}
	// GOTLS_HOOK: the tcp module's hook-route line(s), info level, as ecapture sends its
	// logs with --output tcp:// (in the event stream), twice: tcap reports the mode and
	// warns once.
	for i := 0; i < 2; i++ {
		switch os.Getenv("GOTLS_HOOK") {
		case "fexit":
			runLogs = append(runLogs, `{"level":"info","probe":"tcp","time":"2026-12-02T00:00:00Z","message":"tcp module: hooks=fexit (BPF trampoline; no kretprobe return-slot limit)"}`)
		case "kprobe":
			runLogs = append(runLogs,
				`{"level":"info","probe":"tcp","time":"2026-12-02T00:00:00Z","message":"tcp module: hooks=kprobe"}`,
				`{"level":"info","probe":"tcp","time":"2026-12-02T00:00:00Z","message":"tcp module: WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=24 for the whole host; threads blocked in tcp_recvmsg or tcp_sendmsg in any cgroup consume them and missed returns are dropped silently (traffic-capture docs/issues/0004). Reason: --hook kprobe"}`)
		}
	}
	for _, runLog := range runLogs {
		line, _ := json.Marshal(map[string]string{"log_type": "LOG_TYPE_PROCESS_LOG", "run_log": runLog})
		if _, err := conn.Write(append(line, '\n')); err != nil {
			fmt.Fprintln(os.Stderr, "fake ecapture: write:", err)
			return 1
		}
	}
	parkUntilKilled()
	return 0
}

// parkUntilKilled blocks "forever" without tripping the Go runtime's deadlock
// detector (which select{} or <-make(chan struct{}) would, since this is the only
// goroutine in the re-exec'd helper process): a timer-based sleep is treated as future
// work, not a deadlock. The process is expected to be signalled (SIGINT/SIGTERM) well
// before this returns; the OS's default disposition for those (no handler is
// installed) terminates the process immediately regardless of where it is sleeping.
func parkUntilKilled() {
	time.Sleep(24 * time.Hour)
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// addFixtureTS inserts ecapture patch 0003's "TS:<n>" preamble field into every event
// line of a recorded (pre-0003) fixture, and with lastPrev also patch 0004's "Last:",
// "Seg:" and "Prev:" fields. Like real ecapture, the chunks of one write share a TS: an
// event directly following a full-size (16384-byte) chunk on the same connection is treated
// as that write's next chunk (so a fixture event is Last unless the next event on its
// connection is a full-size chunk's continuation -- decided by lookahead).
func addFixtureTS(data []byte, lastPrev bool) ([]byte, error) {
	const maxChunk = 16384
	var out bytes.Buffer
	ts := uint64(1000)
	lastLen := map[string]int{}
	lastTS := map[string]uint64{}
	prevWrite := map[string]uint64{} // TS of the connection's previous write
	segOf := map[string]int{}        // chunk index of the connection's latest event
	type pending struct {
		m    map[string]any
		raw  []byte
		j    int
		ts   uint64
		prev uint64
		seg  int
	}
	var events []*pending
	open := map[string]*pending{} // last event per connection, Last not yet decided
	setFields := func(p *pending, last bool) {
		text := p.m["event_payload"].(map[string]any)["text"].(map[string]any)
		field := fmt.Sprintf(", TS:%d", p.ts)
		if lastPrev {
			l := 0
			if last {
				l = 1
			}
			field = fmt.Sprintf(", Last:%d, Seg:%d, Prev:%d", l, p.seg, p.prev) + field
		}
		withTS := append(append(append([]byte{}, p.raw[:p.j]...), field...), p.raw[p.j:]...)
		text["payload"] = base64.StdEncoding.EncodeToString(withTS)
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil || m["log_type"] != "LOG_TYPE_EVENT" {
			out.Write(line)
			out.WriteByte('\n')
			continue
		}
		text := m["event_payload"].(map[string]any)["text"].(map[string]any)
		raw, err := base64.StdEncoding.DecodeString(text["payload"].(string))
		if err != nil {
			return nil, err
		}
		i := bytes.Index(raw, []byte("\nData:\n"))
		j := bytes.LastIndex(raw[:i], []byte(", Len:"))
		if i < 0 || j < 0 {
			return nil, fmt.Errorf("unexpected preamble %q", raw[:min(len(raw), 120)])
		}
		uuid := text["uuid"].(string)
		n := len(raw) - i - len("\nData:\n")
		ets := lastTS[uuid]
		continues := lastLen[uuid] == maxChunk
		if !continues {
			ts++
			ets = ts
		}
		if p := open[uuid]; p != nil {
			setFields(p, !continues)
		}
		if !continues {
			prevWrite[uuid], lastTS[uuid] = lastTS[uuid], ets
		}
		lastLen[uuid] = n
		if continues {
			segOf[uuid]++
		} else {
			segOf[uuid] = 0
		}
		p := &pending{m: m, raw: raw, j: j, ts: ets, prev: prevWrite[uuid], seg: segOf[uuid]}
		events = append(events, p)
		open[uuid] = p
	}
	for _, p := range open {
		setFields(p, true)
	}
	for _, p := range events {
		b, err := json.Marshal(p.m)
		if err != nil {
			return nil, err
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

func readFixtureGz(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return io.ReadAll(gz)
}

// --- test scaffolding ----------------------------------------------------------------

// wrapperOpts configures writeWrapper. Role is required; Fixture and ArgvFile are
// forwarded to the re-exec'd helper only when set.
type wrapperOpts struct {
	role     string
	fixture  string // GOTLS_FIXTURE: jsonl.gz path for an ecapture-* role to stream
	argvFile string // GOTLS_ARGV_FILE: where to record this invocation's post-"--" argv
	envFile  string // GOTLS_ENV_FILE: where to record this invocation's GOMEMLIMIT
	raw      bool   // GOTLS_FIXTURE_RAW: stream the fixture as recorded (no TS added)
	tsOnly   bool   // GOTLS_FIXTURE_TS_ONLY: add TS but not Last/Prev (no patch 0004)
	hook     string // GOTLS_HOOK: ecapture-idle logs the tcp module's hooks=<hook> line(s)
}

// writeWrapper creates a shell script at dir/name that sets the given env and
// re-execs testBin with -test.run=TestHelperProcess, forwarding its own arguments
// after "--".
func writeWrapper(t *testing.T, dir, name, testBin string, opts wrapperOpts) string {
	t.Helper()
	path := filepath.Join(dir, name)
	var sb strings.Builder
	sb.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&sb, "export GO_WANT_HELPER=%s\n", opts.role)
	if opts.fixture != "" {
		fmt.Fprintf(&sb, "export GOTLS_FIXTURE=%s\n", opts.fixture)
	}
	if opts.argvFile != "" {
		fmt.Fprintf(&sb, "export GOTLS_ARGV_FILE=%s\n", opts.argvFile)
	}
	if opts.envFile != "" {
		fmt.Fprintf(&sb, "export GOTLS_ENV_FILE=%s\n", opts.envFile)
	}
	if opts.raw {
		sb.WriteString("export GOTLS_FIXTURE_RAW=1\n")
	}
	if opts.tsOnly {
		sb.WriteString("export GOTLS_FIXTURE_TS_ONLY=1\n")
	}
	if opts.hook != "" {
		fmt.Fprintf(&sb, "export GOTLS_HOOK=%s\n", opts.hook)
	}
	fmt.Fprintf(&sb, "exec %q -test.run=TestHelperProcess -- \"$@\"\n", testBin)
	if err := os.WriteFile(path, []byte(sb.String()), 0o755); err != nil {
		t.Fatalf("write wrapper: %v", err)
	}
	return path
}

func testBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "adapter", "testdata", name+".jsonl.gz"))
	if err != nil {
		t.Fatalf("fixture path: %v", err)
	}
	return abs
}

type fixtureMeta struct {
	Sent int `json:"sent"`
}

func loadFixtureMeta(t *testing.T, name string) fixtureMeta {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "adapter", "testdata", name+".meta.json"))
	if err != nil {
		t.Fatalf("meta path: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	var m fixtureMeta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	return m
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// safetyTree builds a temp ProcFS/CgroupFS pair that satisfies (or deliberately fails)
// Run's cgroup safety checks, without root: ProcFS/<pid>/cgroup files for the real test
// process (self) and an arbitrary target pid, plus a minimal cgroup v2 filesystem with
// memory accounting files and a writable self scope.
func safetyTree(t *testing.T, targetPID int, selfScope, targetScope string, memMaxBytes, memCurrentBytes int64) (procFS, cgroupFS string) {
	t.Helper()
	procFS = t.TempDir()
	cgroupFS = t.TempDir()

	selfPID := os.Getpid()
	mustWriteFile(t, filepath.Join(procFS, strconv.Itoa(selfPID), "cgroup"), "0::"+selfScope+"\n")
	mustWriteFile(t, filepath.Join(procFS, strconv.Itoa(targetPID), "cgroup"), "0::"+targetScope+"\n")

	memMaxStr := "max"
	if memMaxBytes > 0 {
		memMaxStr = strconv.FormatInt(memMaxBytes, 10)
	}
	mustWriteFile(t, filepath.Join(cgroupFS, "memory.max"), memMaxStr+"\n")
	mustWriteFile(t, filepath.Join(cgroupFS, "memory.current"), strconv.FormatInt(memCurrentBytes, 10)+"\n")

	mustWriteFile(t, filepath.Join(cgroupFS, selfScope, "cpu.max"), "max 100000\n")
	mustWriteFile(t, filepath.Join(cgroupFS, selfScope, "memory.max"), "max\n")
	mustWriteFile(t, filepath.Join(cgroupFS, selfScope, "memory.current"), "0\n")
	mustWriteFile(t, filepath.Join(cgroupFS, selfScope, "cpu.stat"), "usage_usec 0\n")
	mustWriteFile(t, filepath.Join(cgroupFS, targetScope, "cgroup.procs"), strconv.Itoa(targetPID)+"\n")

	return procFS, cgroupFS
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// baseConfig returns a Config with ample headroom and an isolated target cgroup (at
// testTargetScope), writing to a file output in its own temp dir, ready for a test to
// point EcaptureBin at a fake binary (and Outputs elsewhere) and run.
func baseConfig(t *testing.T) supervisor.Config {
	t.Helper()
	const targetPID = 999999
	procFS, cgroupFS := safetyTree(t, targetPID, "/self.scope", testTargetScope, 10*1024*1024*1024, 0)

	// The fake tree answers the cgroup and memory checks. The peer-ownership check (on
	// Linux) reads the real /proc instead, so it verifies the real fake-ecapture child
	// exactly as production does. Do not turn the check off here instead: these run
	// tests are its only end-to-end exercise against a real child process.
	return supervisor.Config{
		DstHost:         "bench.local",
		DstPort:         9443,
		ResolveInterval: 60 * time.Second,
		TargetPID:       targetPID,
		Elf:             "/proc/999999/exe",
		CPULimit:        0.5,
		MemLimit:        64 * 1024 * 1024,
		IdleWarn:        10 * time.Second,
		StatsInterval:   50 * time.Millisecond,
		AcceptTimeout:   3 * time.Second,
		EcapturePort:    freePort(t),
		CgroupFS:        cgroupFS,
		ProcFS:          procFS,
		PeerProcFS:      "/proc",
		Format:          "gor",
		JSONLBody:       "auto",
		Outputs:         mustOutputs(t, fileOutput(filepath.Join(t.TempDir(), "cap.gor"))),
	}
}

// fileOutput is a file:// output URL for path, flushed every 20ms (instead of every
// second) so waitForFileQuiet sees records as soon as the adapter writes them.
func fileOutput(path string) string { return "file://" + path + "?flush-interval=20ms" }

// mustOutputs parses raw output URLs the way ParseArgs does (default Options).
func mustOutputs(t *testing.T, raws ...string) []sink.OutputURL {
	t.Helper()
	var out []sink.OutputURL
	for _, raw := range raws {
		u, err := sink.ParseOutput(raw, sink.Options{})
		if err != nil {
			t.Fatalf("ParseOutput(%q): %v", raw, err)
		}
		out = append(out, u)
	}
	return out
}

// testSinkDriver is a test-only sink driver ("tcaptest:"), registered from this
// package the way a real driver registers itself. Its parameters pick a behaviour:
// write=error fails every Write, fail-at=N fails the Nth Write and every one after it,
// close=error fails Close, errors=N is reported as Stats().Errors, and secret (from TCAP_TEST_SINK_SECRET only) stands in for a
// credential that must never be logged.
type testSinkDriver struct{}

func (testSinkDriver) Scheme() string { return "tcaptest" }

func (testSinkDriver) Params() []sink.ParamSpec {
	return []sink.ParamSpec{
		{Name: "write", Enum: []string{"error"}, Help: "error: every Write fails"},
		{Name: "fail-at", Help: "the Nth and later Writes fail"},
		{Name: "close", Enum: []string{"error"}, Help: "error: Close fails"},
		{Name: "errors", Help: "Stats().Errors to report"},
		{Name: "secret", Env: "TCAP_TEST_SINK_SECRET", Help: "a credential"},
	}
}

func (testSinkDriver) Open(_ context.Context, u sink.OutputURL, _ sink.Encoder, _ sink.Options) (sink.Sink, error) {
	s := &testSink{failWrite: u.Params["write"] == "error", failClose: u.Params["close"] == "error"}
	if v := u.Params["errors"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, err
		}
		s.errs = n
	}
	if v := u.Params["fail-at"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, err
		}
		s.failAt = n
	}
	return s, nil
}

type testSink struct {
	failWrite, failClose bool
	errs                 int64
	failAt, writes       int // Write is called from one goroutine (the adapter's)
}

func (s *testSink) Write(context.Context, record.Record) error {
	s.writes++
	if s.failWrite || (s.failAt > 0 && s.writes >= s.failAt) {
		return fmt.Errorf("test sink: write failed")
	}
	return nil
}

func (s *testSink) Close(context.Context) error {
	if s.failClose {
		return fmt.Errorf("test sink: close failed")
	}
	return nil
}

func (s *testSink) Stats() sink.SinkStats { return sink.SinkStats{Errors: s.errs} }

func init() { sink.RegisterDriver(testSinkDriver{}) }

// waitForFileQuiet polls path (a goreplay record file the file sink is writing live) until
// its size has stopped growing for quiet, or timeout elapses. It deliberately does not
// parse records while polling: validate.ReadRecords (reasonably) discards everything
// it has parsed so far when the file ends mid-record, which a plain record count
// would see as "no progress" on almost every poll while the stream is still live.
// Polling size-stability instead of sleeping a fixed amount avoids a race against how
// long the fixture takes to flow end to end through ecapture -> adapter -> sink on a
// loaded machine.
func waitForFileQuiet(t *testing.T, path string, quiet, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastSize int64 = -1
	var stableSince time.Time
	for {
		if fi, err := os.Stat(path); err == nil {
			if fi.Size() != lastSize {
				lastSize = fi.Size()
				stableSince = time.Now()
			} else if lastSize > 0 && time.Since(stableSince) >= quiet {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s to go quiet (last size %d)", path, lastSize)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitForFileExists polls until path exists, or timeout elapses. Used to detect that
// a fake process was actually started (it records its argv as soon as it runs, before
// doing anything else that could block).
func waitForFileExists(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s to exist", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// --- tests -----------------------------------------------------------------------------

// runAsync starts Run in the background; waitExit waits up to wait for its exit code.
func runAsync(cfg supervisor.Config, ctx context.Context, stderr *bytes.Buffer) <-chan int {
	done := make(chan int, 1)
	go func() { done <- supervisor.Run(ctx, cfg, stderr) }()
	return done
}

func waitExit(t *testing.T, done <-chan int, wait time.Duration, stderr *bytes.Buffer) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(wait):
		t.Fatalf("Run did not return in time; stderr so far:\n%s", stderr.String())
		return -1
	}
}

func readRecordFile(t *testing.T, path string) []validate.Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open output: %v", err)
	}
	defer f.Close()
	recs, err := validate.ReadRecords(f)
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	return recs
}

func TestRunHappyPath(t *testing.T) {
	testBin := testBinary(t)
	tmp := t.TempDir()

	cfg := baseConfig(t)
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBin, wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h2_start"),
	})
	outFile := filepath.Join(tmp, "cap_0.gor") // the file sink's first chunk

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileQuiet(t, outFile, 300*time.Millisecond, 25*time.Second)
	cancel()
	if code := waitExit(t, done, 10*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}

	recs := readRecordFile(t, outFile)
	meta := loadFixtureMeta(t, "h2_start")
	if len(recs) != meta.Sent {
		t.Errorf("records in %s: got %d, want the fixture's %d", filepath.Base(outFile), len(recs), meta.Sent)
	}
	report := validate.Check(recs, validate.Options{BodyCheck: "none"})
	if !report.OK() {
		t.Errorf("validate: %v", report.Errors)
	}
}

// The plain source labels its records "plain" (the adapter defaults to "tls").
func TestRunPlainLabelsSourcePlain(t *testing.T) {
	tmp := t.TempDir()

	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "5.10.0-1234-aws", false, "")
	cfg.DstIPs = []string{"127.0.0.1:19200"}
	cfg.Direction = "write"
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.jsonl"))+"&format=jsonl")
	outFile := filepath.Join(tmp, "cap_0.jsonl")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileQuiet(t, outFile, 300*time.Millisecond, 25*time.Second)
	cancel()
	if code := waitExit(t, done, 15*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}

	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for i, line := range lines {
		var ev struct {
			Source string `json:"source"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d is not JSON: %v", i+1, err)
		}
		if ev.Source != "plain" {
			t.Errorf("line %d: source = %q, want plain", i+1, ev.Source)
		}
	}
	if len(lines) == 0 {
		t.Fatal("no records written")
	}
}

func TestRunEcaptureExitsEarly(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-exit"})
	cfg.AcceptTimeout = 2 * time.Second

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 5*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "ecapture exited unexpectedly") {
		t.Errorf("stderr missing %q:\n%s", "ecapture exited unexpectedly", stderrBuf.String())
	}
}

// When the adapter itself exits (here, because every sink Write fails), the
// supervisor must notice and shut everything down, rather than leaving ecapture
// running against a connection nobody drains any more.
func TestRunAdapterExitsEarly(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.Outputs = mustOutputs(t, "tcaptest:?write=error")
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h2_start"),
	})
	cfg.AcceptTimeout = 3 * time.Second

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	if want := "adapter exited unexpectedly: test sink: write failed"; !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
	}
}

// An ecapture that exits right after connecting closes its connection to
// the adapter, which makes adapter.Run return nil at essentially the same moment
// ecapW.Done() fires -- without supervise's adapterW.Done() case giving ecapW a brief
// window to report in first, Go's select picks either case at random, and this is
// reported as a bare "adapter exited unexpectedly: <nil>" on the unlucky draw, with no
// child name, status, or last-20-lines. The fake here (connects, writes one stderr
// line, sends no events, exits 7) reproduces exactly that race; the assertions must
// hold regardless of which case the select happens to pick.
func TestRunEcaptureExitsAfterConnect(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-crash-after-connect"})
	cfg.AcceptTimeout = 3 * time.Second

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 10*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "ecapture exited unexpectedly") {
		t.Errorf("stderr missing %q:\n%s", "ecapture exited unexpectedly", stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "fake ecapture: crashing now") {
		t.Errorf("stderr missing the fake's own stderr line (last-20-lines block):\n%s", stderrBuf.String())
	}
}

func TestRunRefusesWithoutHeadroom(t *testing.T) {
	const targetPID = 999998
	procFS, cgroupFS := safetyTree(t, targetPID, "/self.scope", "/target.scope", 100*1024*1024, 95*1024*1024)

	cfg := supervisor.Config{
		DstHost:       "bench.local",
		DstPort:       9443,
		TargetPID:     targetPID,
		CPULimit:      0.5,
		MemLimit:      64 * 1024 * 1024, // needs +256Mi headroom; only ~5MiB free
		StatsInterval: time.Second,
		IdleWarn:      time.Second,
		AcceptTimeout: time.Second,
		EcapturePort:  freePort(t),
		CgroupFS:      cgroupFS,
		ProcFS:        procFS,
		EcaptureBin:   "/nonexistent/ecapture",
		Outputs:       mustOutputs(t, fileOutput(filepath.Join(t.TempDir(), "cap.gor"))),
	}

	var stderrBuf bytes.Buffer
	code := supervisor.Run(context.Background(), cfg, &stderrBuf)
	if code != 2 {
		t.Errorf("Run: got exit %d, want 2; stderr:\n%s", code, stderrBuf.String())
	}
	// The refusal reason, not just the exit code, must be visible.
	if !strings.Contains(stderrBuf.String(), "MiB free") || !strings.Contains(stderrBuf.String(), "need") {
		t.Errorf("stderr missing the free/need MiB headroom message:\n%s", stderrBuf.String())
	}
}

func TestRunRefusesWhenTargetInsideSelf(t *testing.T) {
	const targetPID = 999997
	procFS, cgroupFS := safetyTree(t, targetPID, "/self.scope", "/self.scope/child", 10*1024*1024*1024, 0)

	cfg := supervisor.Config{
		DstHost:       "bench.local",
		DstPort:       9443,
		TargetPID:     targetPID,
		CPULimit:      0.5,
		MemLimit:      64 * 1024 * 1024,
		StatsInterval: time.Second,
		IdleWarn:      time.Second,
		AcceptTimeout: time.Second,
		EcapturePort:  freePort(t),
		CgroupFS:      cgroupFS,
		ProcFS:        procFS,
		EcaptureBin:   "/nonexistent/ecapture",
		Outputs:       mustOutputs(t, fileOutput(filepath.Join(t.TempDir(), "cap.gor"))),
	}

	var stderrBuf bytes.Buffer
	code := supervisor.Run(context.Background(), cfg, &stderrBuf)
	if code != 2 {
		t.Errorf("Run: got exit %d, want 2; stderr:\n%s", code, stderrBuf.String())
	}
	// The refusal reason, not just the exit code, must be visible.
	if !strings.Contains(stderrBuf.String(), "child of self") {
		t.Errorf("stderr missing the isolation failure message:\n%s", stderrBuf.String())
	}
}

// Something else already listening on EcapturePort (plausible in this container,
// which shares the target pod's network namespace) must be refused up front, not
// discovered by accident much later.
func TestRunRefusesPortInUse(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port

	cfg := baseConfig(t)
	cfg.EcapturePort = port
	cfg.EcaptureBin = "/nonexistent/ecapture"

	var stderrBuf bytes.Buffer
	code := supervisor.Run(context.Background(), cfg, &stderrBuf)
	if code != 2 {
		t.Errorf("Run: got exit %d, want 2; stderr:\n%s", code, stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), strconv.Itoa(port)) {
		t.Errorf("stderr missing the busy port %d:\n%s", port, stderrBuf.String())
	}
}

// ecapture needs a real filesystem cgroup path it can open
// (CgroupFS joined with the target's cgroup-v2-relative path), not the bare
// cgroup-relative value PathOf returns on its own -- the bash reference passes
// "$CG$TARGET", not "$TARGET".
func TestRunPassesFullCgroupPathToEcapture(t *testing.T) {
	tmp := t.TempDir()
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:     "ecapture-ok",
		fixture:  fixturePath(t, "h2_start"),
		argvFile: argvFile,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileExists(t, argvFile, 3*time.Second)
	cancel()
	waitExit(t, done, 5*time.Second, &stderrBuf)

	argv := readArgv(t, argvFile)
	got := flagValue(argv, "--cgroup_path")
	want := filepath.Join(cfg.CgroupFS, testTargetScope)
	if got != want {
		t.Errorf("--cgroup_path: got %q, want %q (full argv: %v)", got, want, argv)
	}
}

// A cancel before ecapture has connected must still stop everything cleanly (exit 0).
func TestRunCancelDuringAccept(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok-slow",
		fixture: fixturePath(t, "h2_start"),
	})
	cfg.AcceptTimeout = 5 * time.Second // well past the ecapture fake's startup delay

	ctx, cancel := context.WithCancel(context.Background())
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	time.Sleep(150 * time.Millisecond) // well before the fake's 1.5s dial delay
	cancel()
	if code := waitExit(t, done, 5*time.Second, &stderrBuf); code != 0 {
		t.Errorf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}
}

// The supervisor runs the adapter with RequireTS, so an ecapture
// without patch 0003 (events without TS) is a hard failure, not a silent fallback to
// unprotected reassembly.
func TestRunFailsOnEventsWithoutTS(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h2_start"),
		raw:     true,
	})

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 20*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	want := "adapter exited unexpectedly: ecapture events lack TS: needs patch 0003"
	if !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
	}
}

// The bundled ecapture also carries patch 0004 (Last/Prev), so an
// ecapture whose events have TS but lack those fields is a hard failure too, not a
// silent fallback to the chunk-size rules.
func TestRunFailsOnEventsWithoutLastPrev(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h2_start"),
		tsOnly:  true,
	})

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 20*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	want := "adapter exited unexpectedly: ecapture events lack Last/Seg/Prev: needs patch 0004"
	if !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
	}
}

// HTTP/1.1 reassembly is not protected against out-of-order
// delivery yet, so the first HTTP/1.1 connection prints a one-time warning.
func TestRunWarnsOnceOnHTTP1(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h1_start"),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileQuiet(t, filepath.Join(tmp, "cap_0.gor"), 300*time.Millisecond, 25*time.Second)
	cancel()
	if code := waitExit(t, done, 10*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}
	want := "tcap: WARNING: HTTP/1.1 capture is experimental: under CPU throttling request bodies may be wrong"
	if got := strings.Count(stderrBuf.String(), want); got != 1 {
		t.Errorf("warning printed %d times, want 1; stderr:\n%s", got, stderrBuf.String())
	}
}

// A target cgroup path that doesn't exist would make ecapture disable cgroup
// filtering and capture every cgroup on the node, so it is refused (exit 2) before
// anything starts or opens -- even with --allow-unlimited, since isolation is not a
// resource limit.
func TestRunRefusesMissingTargetCgroup(t *testing.T) {
	for _, allowUnlimited := range []bool{false, true} {
		t.Run(fmt.Sprintf("allowUnlimited=%v", allowUnlimited), func(t *testing.T) {
			tmp := t.TempDir()
			cfg := baseConfig(t)
			cfg.AllowUnlimited = allowUnlimited
			cfg.EcaptureBin = "/nonexistent/ecapture"
			cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
			if err := os.Remove(filepath.Join(cfg.CgroupFS, testTargetScope, "cgroup.procs")); err != nil {
				t.Fatalf("remove cgroup.procs: %v", err)
			}

			var stderrBuf bytes.Buffer
			code := supervisor.Run(context.Background(), cfg, &stderrBuf)
			if code != 2 {
				t.Errorf("Run: got exit %d, want 2; stderr:\n%s", code, stderrBuf.String())
			}
			if !strings.Contains(stderrBuf.String(), "ecapture would capture every cgroup on the node") {
				t.Errorf("stderr missing the isolation refusal:\n%s", stderrBuf.String())
			}
			if _, err := os.Stat(filepath.Join(tmp, "cap_0.gor")); err == nil {
				t.Errorf("the output was opened, but nothing should open before the target cgroup check")
			}
		})
	}
}

// ecapture's GOMEMLIMIT is its 60% share of --mem-limit (64MiB in baseConfig).
func TestRunSetsChildGOMEMLIMIT(t *testing.T) {
	tmp := t.TempDir()
	ecapEnv := filepath.Join(tmp, "ecapture.env")

	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle", envFile: ecapEnv})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileExists(t, ecapEnv, 5*time.Second)
	cancel()
	waitExit(t, done, 10*time.Second, &stderrBuf)
	if got, err := os.ReadFile(ecapEnv); err != nil || string(got) != "38MiB" {
		t.Errorf("ecapture: GOMEMLIMIT = %q (%v), want %q", got, err, "38MiB")
	}
}

// Forwarded "dst filter added" logs keep their fields, and the idle warning
// fires once Emitted has been unchanged for IdleWarn (not 2x IdleWarn), listing the
// destination IP set those logs reported.
func TestRunIdleWarningAndDstFilterLogs(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle"})
	cfg.StatsInterval = time.Hour
	// Duration and the idle check both start with supervise: the first warning must come
	// at ~IdleWarn, well before Duration (the old 2x IdleWarn would be after it).
	cfg.IdleWarn = 600 * time.Millisecond
	cfg.Duration = 1000 * time.Millisecond

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 20*time.Second, &stderrBuf)
	got := stderrBuf.String()
	if code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, got)
	}
	for _, want := range []string{
		"[ecapture] info dst filter added host=bench.local ip=10.0.0.7\n",
		"[ecapture] info dst filter added dst=10.0.0.8:9443\n",
		"tcap: WARNING: no requests captured for 600ms: the app may be idle or the destination IP set may be stale (dst IPs: 10.0.0.7, 10.0.0.8:9443)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stderr missing %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "WARNING: no requests captured"); n != 1 {
		t.Errorf("idle warning printed %d times, want 1:\n%s", n, got)
	}
}

// A sink whose Close fails (records it accepted were not flushed) makes an otherwise
// clean stop exit 1, and says so; the other outputs are still closed in full.
func TestRunExitsOneOnSinkCloseError(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")), "tcaptest:?close=error")
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
		role:    "ecapture-ok",
		fixture: fixturePath(t, "h2_start"),
	})
	outFile := filepath.Join(tmp, "cap_0.gor")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)

	waitForFileQuiet(t, outFile, 300*time.Millisecond, 25*time.Second)
	cancel()
	if code := waitExit(t, done, 10*time.Second, &stderrBuf); code != 1 {
		t.Fatalf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	if want := "tcap: sink close: test sink: close failed\n"; !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
	}
	if got, want := len(readRecordFile(t, outFile)), loadFixtureMeta(t, "h2_start").Sent; got != want {
		t.Errorf("file output: %d records, want %d", got, want)
	}
}

// Records a sink accepted but never delivered (its Stats().Errors, the stats line's
// sinkErrors) make an otherwise clean stop exit 1, even though every Close succeeded.
func TestRunExitsOneOnSinkDeliveryErrors(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")), "tcaptest:?errors=3")
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle"})
	cfg.Duration = 300 * time.Millisecond

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf)
	if code != 1 {
		t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
	}
	if want := "tcap: 3 records were not delivered by the sinks (see sinkErrors)\n"; !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
	}
	if strings.Contains(stderrBuf.String(), "tcap: sink close:") {
		t.Errorf("Close succeeded, but stderr reports a close error:\n%s", stderrBuf.String())
	}
}

// An adapter that stops with an error while draining at shutdown -- here a sink Write
// failing on the 3rd record, all of which arrive only after the stop signal -- makes the
// stop exit 1 and says why. The same drain without the failing sink exits 0: an
// adapter that ends at EOF is clean, and every drained record reaches the file.
func TestRunExitsOneOnAdapterWriteError(t *testing.T) {
	for _, c := range []struct {
		name     string
		extra    []string
		wantCode int
	}{
		{"write error during drain", []string{"tcaptest:?fail-at=3"}, 1},
		{"clean drain", nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := baseConfig(t)
			cfg.Outputs = mustOutputs(t, append([]string{fileOutput(filepath.Join(tmp, "cap.gor"))}, c.extra...)...)
			cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
				role:    "ecapture-on-signal",
				fixture: fixturePath(t, "h2_start"),
			})
			cfg.AcceptTimeout = 30 * time.Second // the fake prepares the fixture first
			cfg.Duration = 500 * time.Millisecond

			var stderrBuf bytes.Buffer
			code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 30*time.Second, &stderrBuf)
			got := stderrBuf.String()
			if code != c.wantCode {
				t.Fatalf("Run: got exit %d, want %d; stderr:\n%s", code, c.wantCode, got)
			}
			const line = "tcap: adapter stopped with error: test sink: write failed\n"
			if c.wantCode == 1 && !strings.Contains(got, line) {
				t.Errorf("stderr missing %q:\n%s", line, got)
			}
			if c.wantCode == 0 {
				if strings.Contains(got, "adapter stopped with error") {
					t.Errorf("clean drain reported an adapter error:\n%s", got)
				}
				if n, want := len(readRecordFile(t, filepath.Join(tmp, "cap_0.gor"))), loadFixtureMeta(t, "h2_start").Sent; n != want {
					t.Errorf("records drained at shutdown: %d, want %d", n, want)
				}
			}
		})
	}
}

// An output that cannot be opened fails the run (exit 1) before any capture child
// starts.
func TestSinkOpenFailureBeforeCapture(t *testing.T) {
	for _, source := range []string{"tls", "plain"} {
		t.Run(source, func(t *testing.T) {
			tmp := t.TempDir()
			argvFile := filepath.Join(tmp, "child.argv")
			cfg := baseConfig(t)
			cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
				role: "ecapture-ok", fixture: fixturePath(t, "h2_start"), argvFile: argvFile,
			})
			if source == "plain" {
				cfg = plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "5.5.0", false, argvFile)
				cfg.PlainPort = 19200
			}
			cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "missing-dir", "cap.gor")))

			var stderrBuf bytes.Buffer
			code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 10*time.Second, &stderrBuf)
			if code != 1 {
				t.Errorf("Run: got exit %d, want 1; stderr:\n%s", code, stderrBuf.String())
			}
			if want := "tcap: open outputs: "; !strings.Contains(stderrBuf.String(), want) {
				t.Errorf("stderr missing %q:\n%s", want, stderrBuf.String())
			}
			time.Sleep(100 * time.Millisecond) // a started child records its argv at once
			if _, err := os.Stat(argvFile); err == nil {
				t.Errorf("a capture child was started although the output could not be opened")
			}
		})
	}
}

// The stats line has no gor field any more; it reports sinkErrors (the sum of every
// output's Stats().Errors) and keeps foreignConns (the ecapture listener check).
func TestStatsLineHasNoGorFields(t *testing.T) {
	for _, source := range []string{"tls", "plain"} {
		t.Run(source, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := baseConfig(t)
			cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle"})
			if source == "plain" {
				cfg = plainEBPFConfig(t, tmp, "ecapture-idle", "", "5.5.0", false, "")
				cfg.PlainPort = 19200
			}
			cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")), "tcaptest:?errors=2", "tcaptest:?errors=3")
			cfg.StatsInterval = 50 * time.Millisecond
			cfg.Duration = 500 * time.Millisecond

			var stderrBuf bytes.Buffer
			// sinkErrors > 0 makes the stop exit 1 (TestRunExitsOneOnSinkDeliveryErrors).
			code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf)
			if code != 1 {
				t.Fatalf("Run: got exit %d, want 1 (sinkErrors=5); stderr:\n%s", code, stderrBuf.String())
			}
			var stats []string
			for _, line := range strings.Split(stderrBuf.String(), "\n") {
				if strings.HasPrefix(line, "tcap: stats ") {
					stats = append(stats, line)
				}
			}
			if len(stats) == 0 {
				t.Fatalf("no stats line; stderr:\n%s", stderrBuf.String())
			}
			for _, line := range stats {
				if !strings.Contains(line, " source="+source+" ") || !strings.Contains(line, " sinkErrors=5 ") || !strings.Contains(line, " foreignConns=0 ") {
					t.Errorf("stats line lacks source=%s, sinkErrors=5 or foreignConns=0: %s", source, line)
				}
				if strings.Contains(strings.ToLower(line), "gor") {
					t.Errorf("stats line names gor: %s", line)
				}
			}
		})
	}
}

// The startup log names every output by OutputURL.String(): the URL as given, never a
// parameter read from the environment.
func TestStartupLogPrintsOutputsSafely(t *testing.T) {
	const secret = "s3cr3t-sink-credential"
	t.Setenv("TCAP_TEST_SINK_SECRET", secret)
	tmp := t.TempDir()
	cfg := baseConfig(t)
	fileURL := fileOutput(filepath.Join(tmp, "cap.gor"))
	cfg.Outputs = mustOutputs(t, fileURL, "tcaptest://broker:9092/topic")
	if cfg.Outputs[1].Params["secret"] != secret {
		t.Fatalf("test setup: the secret was not read from the environment")
	}
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle"})
	cfg.Duration = 300 * time.Millisecond

	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf)
	got := stderrBuf.String()
	if code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, got)
	}
	for _, want := range []string{
		"tcap: output " + fileURL + "\n", "tcap: output tcaptest://broker:9092/topic\n",
		// StripHeaders is nil here: the line names the defaults the adapter still strips.
		"tcap: stripHeaders=authorization,proxy-authorization,x-amz-security-token\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stderr missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, secret) {
		t.Errorf("stderr contains the environment secret:\n%s", got)
	}
}

// The startup log names the effective strip list (Config.StripHeaders), header names
// only, on both sources; the list reaches the adapter (a configured header is gone
// from the records); and no header value from the captured traffic is logged.
func TestStartupLogListsStripHeadersNamesOnly(t *testing.T) {
	// Values the fixtures carry: the -auth fixtures' dummy Authorization credential, the
	// h2_start fixture's Content-Type and the tcp-send-h2c fixture's.
	values := []string{"ZHVtbXk6ZHVtbXk=", "application/json", "application/grpc"}
	const wantLine = "tcap: stripHeaders=authorization,proxy-authorization,x-amz-security-token,content-type\n"

	for _, source := range []string{"tls", "plain"} {
		t.Run(source, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := baseConfig(t)
			cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{
				role: "ecapture-ok", fixture: fixturePath(t, "h2_start"),
			})
			if source == "plain" {
				cfg = plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "5.5.0", false, "")
				cfg.DstIPs = []string{"127.0.0.1:19200"}
				cfg.Direction = "write"
			}
			cfg.StripHeaders = []string{"authorization", "proxy-authorization", "x-amz-security-token", "content-type"}
			cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
			outFile := filepath.Join(tmp, "cap_0.gor")

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stderrBuf bytes.Buffer
			done := runAsync(cfg, ctx, &stderrBuf)
			waitForFileQuiet(t, outFile, 300*time.Millisecond, 25*time.Second)
			cancel()
			if code := waitExit(t, done, 15*time.Second, &stderrBuf); code != 0 {
				t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
			}

			got := stderrBuf.String()
			if strings.Count(got, wantLine) != 1 {
				t.Errorf("stderr has %d copies of %q, want 1:\n%s", strings.Count(got, wantLine), wantLine, got)
			}
			for i, v := range values {
				if strings.Contains(got, v) {
					t.Errorf("stderr contains captured header value #%d", i) // never print the value itself
				}
			}

			recs := readRecordFile(t, outFile)
			if len(recs) == 0 {
				t.Fatal("no records written")
			}
			for i, r := range recs {
				if bytes.Contains(bytes.ToLower(r.Payload), []byte("\r\ncontent-type:")) {
					t.Fatalf("record %d carries content-type: Config.StripHeaders did not reach the adapter", i)
				}
			}
		})
	}
}

// readArgv reads and splits an argv file written by GOTLS_ARGV_FILE (see
// TestHelperProcess).
func readArgv(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read argv file %s: %v", path, err)
	}
	return strings.Split(string(raw), "\x00")
}
