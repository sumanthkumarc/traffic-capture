package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/cgroup"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

const (
	ringSize       = 20
	childWaitDelay = 2 * time.Second // exec.Cmd.WaitDelay: a grandchild holding a pipe open can't hang Wait forever

	// adapterExitAttributionGrace bounds how long supervise waits, once the adapter
	// has exited, to see whether the upstream child (ecapture) also reports in
	// before attributing the exit to the adapter itself. ecapture exiting closes its
	// connection to the adapter, which makes adapter.Run return nil at essentially the
	// same moment ecapW.Done() fires -- without this, Go's select picks either case at
	// random, and a real ecapture crash can be misreported as a bare "adapter exited
	// unexpectedly: <nil>", with no child name, status, or last-20-lines block.
	adapterExitAttributionGrace = time.Second
)

// ecaptureStopGrace bounds how long shutdown waits for ecapture to exit after SIGINT,
// and then each of its two waits for the adapter goroutine to finish. sinkCloseGrace
// bounds the sinks' Close (the kafka sink's flush of what it has buffered). Both are
// plain vars, not consts, so a test can shorten them (shutdown_test.go) rather than
// waiting out the real durations.
var (
	ecaptureStopGrace = 10 * time.Second
	sinkCloseGrace    = 10 * time.Second
)

// probePortFree reports an error if something is already listening on
// 127.0.0.1:port. The container shares the target pod's network namespace, so a
// foreign process (or a previous, still-dying tcap) can already own one of
// our configured ports; finding that out only once our own child failed to connect
// would be much harder to diagnose.
func probePortFree(port int) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return ln.Close()
}

// openSinks opens every output (sink.OpenAll) before any capture child starts, so an
// output that cannot be opened -- a missing directory, an unreachable broker, a wrong
// credential -- fails the run before anything is captured, and prints each opened
// output by OutputURL.String() (the URL as given: never an environment parameter),
// then the effective header strip list (stripHeaders=, header names only).
// The sinks get their own context, sinkCtx, not ctx: an operator's stop must still let
// the adapter drain into them; only shutdown cancels it (cancel), to end a Write stuck
// on back-pressure. On failure ok is false and code is what Run returns: 1, with the
// error printed (the registry's errors never contain a credential), or 0 if ctx was
// cancelled meanwhile (a clean stop during startup).
func openSinks(ctx context.Context, c Config, out *safeWriter) (sinks sink.Sink, sinkCtx context.Context, cancel context.CancelFunc, code int, ok bool) {
	sinkCtx, cancel = context.WithCancel(context.Background())
	sinks, err := sink.OpenAll(sinkCtx, c.Outputs, c.SinkOptions())
	if err != nil {
		cancel()
		out.Printf("tcap: open outputs: %v\n", err)
		return nil, nil, nil, 1, false
	}
	for _, u := range c.Outputs {
		out.Printf("tcap: output %s\n", u.String())
	}
	// What the adapter will strip: c.StripHeaders merged with the defaults, as the
	// adapter itself does, so a Config built without ParseArgs logs the truth too.
	out.Printf("tcap: stripHeaders=%s\n", strings.Join(adapter.MergeStripHeaders(c.StripHeaders), ","))
	if ctx.Err() != nil {
		out.Printf("tcap: stopping (cancelled during startup)...\n")
		code = exitCode((&session{out: out, sinks: sinks, cancelSinks: cancel}).shutdown())
		out.Printf("tcap: stopped.\n")
		return nil, nil, nil, code, false
	}
	return sinks, sinkCtx, cancel, 0, true
}

// ctxSink hands every Write ctx in place of the caller's own. The adapter writes with
// context.Background(); shutdown cancels ctx to end a Write blocked on back-pressure
// (the kafka sink waiting for a buffer slot), which nothing else would.
type ctxSink struct {
	sink.Sink
	ctx context.Context
}

func (s ctxSink) Write(_ context.Context, r record.Record) error { return s.Sink.Write(s.ctx, r) }

// sinkErrors is the stats line's sinkErrors: records the outputs accepted whose
// delivery later failed (sink.Statser; OpenAll's fan-out sums its outputs), or 0 for
// outputs that do not count them.
func sinkErrors(s sink.Sink) int64 {
	if st, ok := s.(sink.Statser); ok {
		return st.Stats().Errors
	}
	return 0
}

// closeSinks closes s within sinkCloseGrace. Close gets nine tenths of it as its own
// deadline, so a sink that honours its ctx (the kafka sink stops flushing and fails
// what is left) still has time to say what it lost before the hard stop; a Close that
// ignores its ctx is abandoned at the hard stop, as an error.
func closeSinks(s sink.Sink) error {
	ctx, cancel := context.WithTimeout(context.Background(), sinkCloseGrace-sinkCloseGrace/10)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Close(ctx) }()
	timer := time.NewTimer(sinkCloseGrace)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("not finished within %s", sinkCloseGrace)
	}
}

// exitCode is the exit code of a stop whose shutdown reported clean.
func exitCode(clean bool) int {
	if clean {
		return 0
	}
	return 1
}

// acceptResultKind tags why acceptUpstreamChild returned, so the caller can report and
// shut down the way each outcome needs.
type acceptResultKind int

const (
	acceptOK          acceptResultKind = iota
	acceptErr                          // acceptOwned itself failed (deadline exceeded, or a real Accept error)
	acceptChildExited                  // the upstream child's (ecapture's) own waiter fired first
	acceptTimedOut                     // c.AcceptTimeout elapsed from this call's own perspective (belt-and-braces: acceptOwned's own deadline normally reports acceptErr first)
	acceptCancelled                    // ctx was cancelled first
)

// acceptUpstreamChildArgs bundles what the shared accept-and-race loop needs.
// childPID is the upstream child's pid, for acceptOwned's peer verification; childW is
// its waiter; label is passed through to acceptOwned for its own rejection log line.
type acceptUpstreamChildArgs struct {
	ln            net.Listener
	childPID      int
	childW        *procWaiter
	acceptTimeout time.Duration
	procFS        string
	label         string
}

// acceptUpstreamChild runs runEcapture's accept-and-race loop: acceptOwned's
// peer-verified accept on its own goroutine, raced against the upstream child's own
// waiter, ctx, and a timeout backstop. It does not shut anything down itself -- the
// caller decides what to print for each outcome; this only holds the goroutine/select
// mechanics.
func acceptUpstreamChild(ctx context.Context, a acceptUpstreamChildArgs) (conn net.Conn, kind acceptResultKind, err error) {
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		// This container shares its network namespace with the target pod, so any
		// process there (not only our own upstream child) can dial this loopback
		// listener; acceptOwned verifies -- on Linux, via procfs -- that the accepted
		// connection is actually held by the child we started, closing and counting
		// (foreignConns) anything else, under the same deadline acceptTimeout already
		// bounds below.
		conn, err := acceptOwned(a.ln, a.childPID, time.Now().Add(a.acceptTimeout), a.procFS, a.label)
		acceptCh <- acceptResult{conn, err}
	}()

	select {
	case res := <-acceptCh:
		if res.err != nil {
			return nil, acceptErr, res.err
		}
		return res.conn, acceptOK, nil

	case <-a.childW.Done():
		return nil, acceptChildExited, a.childW.Err()

	case <-time.After(a.acceptTimeout):
		return nil, acceptTimedOut, nil

	case <-ctx.Done():
		return nil, acceptCancelled, nil
	}
}

// childRef names one child process for runSuperviseLoop's "it exited" cases:
// msgLabel is used in "tcap: <msgLabel> exited unexpectedly: ..."; ringLabel names its
// ring/lineWriter (and so formatLastLines' output) -- "ecapture"/"ecapture".
type childRef struct {
	w    *procWaiter
	ring *ring

	msgLabel  string
	ringLabel string
}

// runSuperviseLoop is supervise's main loop: periodic stats and idle warnings, until
// ctx is cancelled, Duration elapses, or the upstream child or the adapter exits on its
// own. printStats and checkIdle are built by the caller, which closes over the
// adapter's stats and the idle message; the ticker/timer setup and the
// ctx/duration/upstream-exited/adapter-exit-attribution cases live here. upstream is
// the child whose connection feeds the adapter (ecapture); adapterLabel ("adapter") is
// the one piece of the attribution messages that isn't a child name. A stop (ctx,
// Duration) exits 0 only if shutdown reports it clean; any exit of the upstream child
// or the adapter is 1.
func runSuperviseLoop(ctx context.Context, c Config, out *safeWriter, sess *session, upstream childRef, adapterW *adapterWaiter, adapterLabel string, printStats, checkIdle func()) int {
	// ParseArgs rejects a non-positive --stats-interval, but Run must never panic
	// regardless of how Config was built (time.NewTicker panics on <= 0), so this is
	// guarded defensively too: a nil channel in the select below just never fires.
	var statsCh <-chan time.Time
	if c.StatsInterval > 0 {
		statsTicker := time.NewTicker(c.StatsInterval)
		defer statsTicker.Stop()
		statsCh = statsTicker.C
	}

	// --idle-warn 0 disables the idle warning outright (same nil-channel trick). The
	// check polls at a tenth of IdleWarn, so the warning fires within ~10% of Emitted
	// having been unchanged for IdleWarn.
	var idleCh <-chan time.Time
	if c.IdleWarn > 0 {
		idleTicker := time.NewTicker(max(c.IdleWarn/10, time.Millisecond))
		defer idleTicker.Stop()
		idleCh = idleTicker.C
	}

	var durationCh <-chan time.Time
	if c.Duration > 0 {
		timer := time.NewTimer(c.Duration)
		defer timer.Stop()
		durationCh = timer.C
	}

	reportExit := func(ref childRef) {
		out.Printf("tcap: %s exited unexpectedly: %v\n", ref.msgLabel, ref.w.Err())
		if ref.ring != nil {
			out.Printf("tcap: %s", formatLastLines(ref.ringLabel, ref.ring.snapshot()))
		}
	}

	for {
		select {
		case <-ctx.Done():
			out.Printf("tcap: stopping...\n")
			code := exitCode(sess.shutdown())
			printStats()
			out.Printf("tcap: stopped.\n")
			return code

		case <-durationCh:
			out.Printf("tcap: stopping (duration elapsed)...\n")
			code := exitCode(sess.shutdown())
			printStats()
			out.Printf("tcap: stopped.\n")
			return code

		case <-upstream.w.Done():
			reportExit(upstream)
			sess.shutdown()
			printStats()
			return 1

		case <-adapterW.Done():
			// The upstream child exiting closes its connection to the adapter, which
			// can race the adapter goroutine returning nil with upstream.w.Done()
			// firing at essentially the same instant. Give the child a brief window to
			// report in first, so a real crash is attributed to it -- name, status, and
			// last-20-lines -- rather than surfacing as a bare, uninformative
			// adapter error.
			select {
			case <-upstream.w.Done():
				reportExit(upstream)
			case <-time.After(adapterExitAttributionGrace):
				if err := adapterW.Err(); err != nil {
					out.Printf("tcap: %s exited unexpectedly: %v\n", adapterLabel, err)
				} else {
					out.Printf("tcap: %s exited unexpectedly: %s closed its output connection\n", adapterLabel, upstream.msgLabel)
				}
			}
			sess.shutdown()
			printStats()
			return 1

		case <-statsCh:
			printStats()

		case <-idleCh:
			checkIdle()
		}
	}
}

// formatLastLines renders a child's ring buffer for an error report.
func formatLastLines(name string, lines []string) string {
	if len(lines) == 0 {
		return fmt.Sprintf("%s: (no output captured)\n", name)
	}
	s := fmt.Sprintf("%s: last %d lines:\n", name, len(lines))
	for _, l := range lines {
		s += "  " + l + "\n"
	}
	return s
}

// gomemlimitEnv returns the GOMEMLIMIT env entry: percent% of memLimitBytes, in MiB.
func gomemlimitEnv(memLimitBytes, percent int64) string {
	memMiB := memLimitBytes / (1024 * 1024)
	return fmt.Sprintf("GOMEMLIMIT=%dMiB", memMiB*percent/100)
}

// ecaptureEnv is ecapture's environment: ours plus a GOMEMLIMIT of 60% of --mem-limit,
// so its Go GC works harder well before the shared cgroup's memory.max is reached. The
// rest is tcap's own: the adapter and the sinks run in-process.
func ecaptureEnv(c Config) []string {
	return append(os.Environ(), gomemlimitEnv(c.MemLimit, 60))
}

// checkTargetCgroup verifies that the target's cgroup directory exists, by its
// cgroup.procs file, before ecapture is pointed at it: upstream ecapture only warns
// "failed to get cgroup id, cgroup filtering disabled" on a bad --cgroup_path and then
// captures every cgroup on the node. Isolation is not a resource limit, so
// --allow-unlimited does not override this.
func checkTargetCgroup(cgroupFS, targetPath string) error {
	if targetPath == "" {
		return fmt.Errorf("target cgroup could not be resolved")
	}
	procs := filepath.Join(cgroupFS, targetPath, "cgroup.procs")
	if _, err := os.Stat(procs); err != nil {
		return fmt.Errorf("target cgroup %s not usable: %v", filepath.Join(cgroupFS, targetPath), err)
	}
	return nil
}

// dstIPSet collects the destination IPs from ecapture's "dst filter added" logs (the
// "ip" field for --dst-host resolutions, the "dst" ip:port for static --dst entries), in
// first-seen order, for the idle warning. Safe for concurrent use.
type dstIPSet struct {
	mu   sync.Mutex
	seen map[string]bool
	ips  []string
}

func (d *dstIPSet) observe(msg string, fields []adapter.LogField) {
	if !strings.Contains(msg, "dst filter added") {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range fields {
		if (f.Key == "ip" || f.Key == "dst") && f.Value != "" && !d.seen[f.Value] {
			if d.seen == nil {
				d.seen = map[string]bool{}
			}
			d.seen[f.Value] = true
			d.ips = append(d.ips, f.Value)
		}
	}
}

func (d *dstIPSet) String() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ips) == 0 {
		return "none"
	}
	return strings.Join(d.ips, ", ")
}

// formatLogLine renders a forwarded ecapture process log as "<level> <msg> k=v ...".
func formatLogLine(level, msg string, fields []adapter.LogField) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", level, msg)
	for _, f := range fields {
		fmt.Fprintf(&b, " %s=%s", f.Key, f.Value)
	}
	return b.String()
}

// cpuPercent is the CPU usage, as a percentage of one core, over the wall-clock
// interval [lastAt, now], given cgroup cpu.stat usage_usec readings taken at each end
// (lastUsec at lastAt, usec at now). It returns 0 for a non-positive wall-clock delta
// (e.g. two calls landing on the same clock tick) instead of dividing by zero or
// going negative.
func cpuPercent(lastUsec, usec int64, lastAt, now time.Time) float64 {
	dtWall := now.Sub(lastAt).Microseconds()
	if dtWall <= 0 {
		return 0
	}
	return float64(usec-lastUsec) / float64(dtWall) * 100
}

// cpuMemSampler tracks the CPU-usage baseline across successive stats-line prints and
// renders the cpu/mem fields each one is shown with. selfPath == "" means the
// supervisor's own
// cgroup could not be resolved (only reachable under --allow-unlimited); sample then
// always returns "?"/"?", without ever touching cgroupFS.
type cpuMemSampler struct {
	cgroupFS    string
	selfPath    string
	lastUsec    int64
	lastStatsAt time.Time
}

// newCPUMemSampler primes the CPU-usage baseline immediately, so the first sample call
// reports usage since this call, not cumulative usage divided by one interval's wall
// time.
func newCPUMemSampler(cgroupFS, selfPath string) *cpuMemSampler {
	s := &cpuMemSampler{cgroupFS: cgroupFS, selfPath: selfPath, lastStatsAt: time.Now()}
	if selfPath != "" {
		if usec, _, err := cgroup.Usage(cgroupFS, selfPath); err == nil {
			s.lastUsec = usec
			s.lastStatsAt = time.Now()
		}
	}
	return s
}

// sample returns the cpu%/mem strings for one stats line, advancing the baseline only
// on success: if cgroup.Usage fails this call, the next successful one's delta should
// still be measured from the last good reading, not from "now" (which would
// understate it).
func (s *cpuMemSampler) sample() (cpuStr, memStr string) {
	cpuStr, memStr = "?", "?"
	if s.selfPath == "" {
		return cpuStr, memStr
	}
	if usec, memBytes, err := cgroup.Usage(s.cgroupFS, s.selfPath); err == nil {
		now := time.Now()
		cpuStr = fmt.Sprintf("%.1f%%", cpuPercent(s.lastUsec, usec, s.lastStatsAt, now))
		memStr = fmt.Sprintf("%dMiB", memBytes/(1024*1024))
		s.lastUsec = usec
		s.lastStatsAt = now
	}
	return cpuStr, memStr
}

// applySafety runs the self-limit and isolation checks (step 1-2 of the Run
// lifecycle): oom_score_adj, then the cgroup isolation/headroom/self-limit chain. It
// returns the resolved self and target cgroup paths (best-effort; a path may be ""
// if it could not be resolved) and whether the caller must refuse (exit 2). With
// AllowUnlimited, a failing check is logged as a warning and the remaining checks are
// skipped rather than attempted against unknown state.
func applySafety(c Config, out *safeWriter) (selfPath, targetPath string, refuse bool) {
	fail := func(reason string) bool {
		if c.AllowUnlimited {
			out.Printf("tcap: WARNING: %s (continuing: --allow-unlimited, not for prod)\n", reason)
			return false
		}
		out.Printf("tcap: %s (refusing; --allow-unlimited overrides, not for prod)\n", reason)
		return true
	}

	if err := cgroup.SetOOMScoreAdj(c.ProcFS, os.Getpid(), 1000); err != nil {
		if fail(fmt.Sprintf("set oom_score_adj: %v", err)) {
			return "", "", true
		}
	}

	self, err := cgroup.PathOf(c.ProcFS, os.Getpid())
	if err != nil {
		return "", "", fail(fmt.Sprintf("resolve own cgroup: %v", err))
	}
	target, err := cgroup.PathOf(c.ProcFS, c.TargetPID)
	if err != nil {
		return self, "", fail(fmt.Sprintf("resolve target cgroup: %v", err))
	}
	if err := cgroup.CheckIsolation(self, target); err != nil {
		return self, target, fail(err.Error())
	}
	free, unlimited, err := cgroup.Headroom(c.CgroupFS, self)
	if err != nil {
		return self, target, fail(fmt.Sprintf("check headroom: %v", err))
	}
	needed := c.MemLimit + 256*1024*1024
	if !unlimited && free < needed {
		reason := fmt.Sprintf("pod has %dMiB free, need %dMiB", free/(1024*1024), needed/(1024*1024))
		return self, target, fail(reason)
	}
	if err := cgroup.Apply(c.CgroupFS, self, c.CPULimit, c.MemLimit); err != nil {
		return self, target, fail(fmt.Sprintf("apply self-limits: %v", err))
	}
	return self, target, false
}

// session carries everything the shutdown sequence needs, filled in as the run starts
// each part. ecapCmd/ecapW/ecapConn/ecapRing are the ecapture child (gotls on the TLS
// source, tcp on the plain source), upstream of the adapter. adapterW is the
// in-process adapter goroutine reading ecapture's connection. sinks are the opened
// outputs the adapter writes to (through ctxSink), and cancelSinks cancels the context
// those writes carry. out is where shutdown reports what it had to give up on.
type session struct {
	out         *safeWriter
	ecapCmd     *exec.Cmd
	ecapW       *procWaiter
	ecapConn    net.Conn
	ecapRing    *ring
	adapterW    *adapterWaiter
	sinks       sink.Sink
	cancelSinks context.CancelFunc

	// hooks is the plain source's hook route as ecapture tcp logged it ("fexit" or
	// "kprobe"; unset reads as "unknown"), and kprobeWarned that tcap's kretprobe
	// warning was printed (observeHookLine).
	hooks        atomic.Value
	kprobeWarned atomic.Bool
}

// Hook-route lines of ecapture's tcp module (each after a JSON logger header), and
// tcap's own warning for the kprobe route.
const (
	hookLinePrefix = "tcp module: hooks="
	hookUnknown    = "unknown"
	kprobeWarning  = "tcap: WARNING: plain source is running on kretprobes; reads may be dropped silently when the host-wide return-slot pool (max(10, 2*CPUs)) is exhausted; see docs/issues/0004\n"
)

// hooksMode is the stats line's hooks= value.
func (s *session) hooksMode() string {
	if v, _ := s.hooks.Load().(string); v != "" {
		return v
	}
	return hookUnknown
}

// observeHookLine sees the plain source's ecapture process logs as the adapter forwards
// them (with --output tcp:// ecapture sends its logs in the event stream, not on
// stdout/stderr; the adapter passes the tcp module's hook lines on). On a
// "tcp module: hooks=fexit|kprobe" line it records the route and, when it changes,
// prints "tcap: plain source: hooks=<mode>" (the startup line is printed before
// ecapture starts, so the mode always arrives after it); on kprobe it also prints
// kprobeWarning, once. ecapture's own WARNING line is forwarded as usual.
func (s *session) observeHookLine(line string) {
	i := strings.Index(line, hookLinePrefix)
	if i < 0 {
		return
	}
	var mode string
	switch rest := line[i+len(hookLinePrefix):]; {
	case strings.HasPrefix(rest, "fexit"):
		mode = "fexit"
	case strings.HasPrefix(rest, "kprobe"):
		mode = "kprobe"
	default:
		return
	}
	if old, _ := s.hooks.Swap(mode).(string); old != mode {
		s.printf("tcap: plain source: hooks=%s\n", mode)
	}
	if mode == "kprobe" && s.kprobeWarned.CompareAndSwap(false, true) {
		s.printf("%s", kprobeWarning)
	}
}

func (s *session) printf(format string, args ...any) {
	if s.out != nil {
		s.out.Printf(format, args...)
	}
}

// shutdown runs the ordered stop sequence and reports whether it was clean; false
// means records may have been lost, and the run exits 1. A stop is clean (exit 0) only
// when the adapter drained to EOF without error in time (steps 2-4), every sink closed
// without error in time (5), and no sink reports undelivered records (6). Every step
// tolerates a child, connection, adapter or sink that was never started.
//
//  1. Stop the upstream child: SIGINT ecapture (ecaptureStopGrace, else SIGKILL), on
//     either source. The child exiting closes its end of its connection, which is what
//     makes the adapter's blocked Read return io.EOF.
//  2. Wait, bounded by ecaptureStopGrace, for the adapter goroutine to drain that
//     connection to EOF and finish. Every record it read has then reached the sinks:
//     the same goroutine calls Sink.Write synchronously. The upstream connection is not
//     closed before this, because closing a socket with unread data discards it.
//  3. If the adapter is still running -- stuck reading (something still holds the
//     child's end open), or stuck inside a Sink.Write (the kafka sink back-pressured,
//     waiting for a buffer slot) -- cancel the sinks' context, which ends such a Write
//     with an error, and close the upstream connection, which ends a Read; then wait
//     once more, bounded the same way. Records may have been dropped, so the stop is
//     not clean. If the adapter still has not finished, shutdown gives up on it and
//     goes on.
//  4. If the adapter finished with an error other than step 3's cancellation (a sink
//     Write failing, e.g. a full disk; an event stream it cannot read), print it as
//     "tcap: adapter stopped with error: <err>": records were lost, the stop is not
//     clean. Ending at EOF (nil) is clean. Then close the upstream connection.
//  5. Close the sinks, bounded by sinkCloseGrace (closeSinks). Close flushes
//     everything Write accepted -- the file sink's buffer, the kafka sink's buffered
//     records -- or returns an error. An error, or a Close still running at the
//     deadline, is printed as "tcap: sink close: <err>" and the stop is not clean.
//  6. Check the sinks' delivery count (sinkErrors, final once Close has returned):
//     records a sink accepted but never delivered -- the kafka sink's failed
//     deliveries -- are printed as "tcap: <n> records were not delivered by the sinks
//     (see sinkErrors)" and the stop is not clean, even though Close succeeded.
func (s *session) shutdown() (clean bool) {
	clean = true
	upstream := s.ecapConn
	signalIfRunning(s.ecapCmd, syscall.SIGINT)
	waitOrKill(s.ecapW, s.ecapCmd, ecaptureStopGrace)
	closeUpstream := func() {
		if upstream != nil {
			_ = upstream.Close()
		}
	}

	if s.adapterW != nil {
		select {
		case <-s.adapterW.Done():
		case <-time.After(ecaptureStopGrace):
			s.printf("tcap: WARNING: the adapter was still running %s after the capture stopped; cancelling sink writes and closing its input (records may be lost)\n", ecaptureStopGrace)
			clean = false
			if s.cancelSinks != nil {
				s.cancelSinks()
			}
			closeUpstream()
			select {
			case <-s.adapterW.Done():
			case <-time.After(ecaptureStopGrace):
				s.printf("tcap: WARNING: the adapter did not finish; closing the outputs anyway\n")
			}
		}
	}
	if s.adapterW != nil {
		select {
		case <-s.adapterW.Done():
			// nil: it drained to EOF. context.Canceled (through ctxSink) and
			// net.ErrClosed (its input closed under it) are step 3's own doing, already
			// counted as not clean. Anything else -- a sink Write failing, a bad event
			// stream -- lost records. The adapter's errors carry no record contents.
			if err := s.adapterW.Err(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
				s.printf("tcap: adapter stopped with error: %v\n", err)
				clean = false
			}
		default: // given up on in step 3; its error cannot be read yet
		}
	}
	closeUpstream()

	if s.sinks != nil {
		if err := closeSinks(s.sinks); err != nil {
			s.printf("tcap: sink close: %v\n", err)
			clean = false
		}
		if n := sinkErrors(s.sinks); n > 0 {
			s.printf("tcap: %d records were not delivered by the sinks (see sinkErrors)\n", n)
			clean = false
		}
	}
	if s.cancelSinks != nil {
		s.cancelSinks() // releases the context; every Write has returned or been given up on
	}
	return clean
}

// Run executes one capture session: on the plain source first the kernel preflight
// (before anything is applied), then self-limits (shared by every source: the
// target-pid/cgroup isolation checks are unconditional), then runEcapture, the one run
// path for both sources. It returns the process exit code (0 clean, 1 a child, the
// adapter or a sink failed, 2 refused).
func Run(ctx context.Context, c Config, stderr io.Writer) int {
	out := &safeWriter{dst: stderr}

	if c.Source == sourcePlain {
		// Refuse a kernel ecapture tcp cannot load on before anything is applied,
		// opened or started (not overridable: ecapture would only fail later, less
		// clearly).
		if err := preflightEcaptureTCP(c.ProcFS, c.SysFS); err != nil {
			out.Printf("tcap: %v (refusing)\n", err)
			return 2
		}
	}

	selfPath, targetPath, refuse := applySafety(c, out)
	if refuse {
		return 2
	}
	if err := checkTargetCgroup(c.CgroupFS, targetPath); err != nil {
		out.Printf("tcap: %s: ecapture would capture every cgroup on the node (refusing; --allow-unlimited does not override isolation)\n", err)
		return 2
	}

	if c.Source == sourcePlain {
		out.Printf("tcap: plain source: direction=%s (ecapture tcp --direction %s)%s\n", c.direction(), ecaptureDirections[c.direction()], plainDstSuffix(c))
	}
	return runEcapture(ctx, c, out, selfPath, targetPath)
}

// plainDstSuffix is the plain source's startup-line destination set, " dst=a,b" (the
// --dst-host as host:port, then each --dst-ip as given; ecapture resolves the host),
// or "" when there is none (inbound only).
func plainDstSuffix(c Config) string {
	var dsts []string
	if c.DstHost != "" {
		dsts = append(dsts, net.JoinHostPort(c.DstHost, strconv.Itoa(c.DstPort)))
	}
	dsts = append(dsts, c.DstIPs...)
	if len(dsts) == 0 {
		return ""
	}
	return " dst=" + strings.Join(dsts, ",")
}

// btfFloor is the plain source's kernel requirement, named by the preflight's
// refusal: ecapture's tcp module ships CO-RE bytecode only (it needs the kernel's
// BTF) and its kprobes' argument handling needs Linux 5.5 or later.
const (
	btfFloorMajor, btfFloorMinor = 5, 5
	btfFloorText                 = "ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux)"
)

// preflightEcaptureTCP checks the plain source's kernel floor before ecapture
// tcp is started: <sysFS>/kernel/btf/vmlinux readable and the kernel release
// (<procFS>/sys/kernel/osrelease, what `uname -r` prints) at least 5.5. procFS and
// sysFS are Config.ProcFS/SysFS, so tests can fake both. The error names the floor
// and the release found; it checks nothing else about the kernel.
func preflightEcaptureTCP(procFS, sysFS string) error {
	release := "unknown"
	if b, err := os.ReadFile(filepath.Join(procFS, "sys", "kernel", "osrelease")); err == nil && strings.TrimSpace(string(b)) != "" {
		release = strings.TrimSpace(string(b))
	}
	btf := filepath.Join(sysFS, "kernel", "btf", "vmlinux")
	f, err := os.Open(btf)
	if err != nil {
		return fmt.Errorf("%s; found %s (BTF not readable: %v)", btfFloorText, release, err)
	}
	f.Close()
	if !kernelAtLeast(release, btfFloorMajor, btfFloorMinor) {
		return fmt.Errorf("%s; found %s", btfFloorText, release)
	}
	return nil
}

// kernelAtLeast reports whether a kernel release string ("6.1.0-18-arm64",
// "7.2.12-orbstack") is major.minor or later; an unparsable release is not.
func kernelAtLeast(release string, major, minor int) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minStr := parts[1]
	if i := strings.IndexFunc(minStr, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minStr = minStr[:i]
	}
	mn, err := strconv.Atoi(minStr)
	if err != nil {
		return false
	}
	return maj > major || (maj == major && mn >= minor)
}

// runEcapture executes a capture session on either source -- the TLS source (ecapture
// gotls) or the plain source (ecapture tcp): the outputs, then ecapture, the
// in-process adapter turning ecapture's events into records written to the outputs,
// and supervision until ctx is cancelled, Duration elapses, a signal arrives (via
// ctx), or ecapture (or the adapter) exits on its own. The two differ only in
// ecapture's argv (EcaptureCommandArgs) and the adapter's Config (ecaptureAdapterConfig).
func runEcapture(ctx context.Context, c Config, out *safeWriter, selfPath, targetPath string) int {
	if err := probePortFree(c.EcapturePort); err != nil {
		out.Printf("tcap: port %d is already in use (needed for ecapture's --output): %v\n", c.EcapturePort, err)
		return 2
	}

	// A fresh session's foreign-connection count, for the stats line below; it is a
	// package-level counter (see peer.go) only because acceptOwned's signature has no
	// room for one, not because it's meant to persist across sessions.
	foreignConns.Store(0)

	// --- open the outputs, before anything is captured ---
	sinks, sinkCtx, cancelSinks, code, ok := openSinks(ctx, c, out)
	if !ok {
		return code
	}
	sess := &session{out: out, sinks: sinks, cancelSinks: cancelSinks}

	// --- listen for ecapture, start it, accept with AcceptTimeout ---
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", c.EcapturePort))
	if err != nil {
		out.Printf("tcap: listen for ecapture: %v\n", err)
		sess.shutdown()
		return 1
	}

	ecapRing := newRing()
	ecapOut := newLineWriter("ecapture", out, ecapRing)
	ecapCmd := exec.Command(c.EcaptureBin, EcaptureCommandArgs(c, filepath.Join(c.CgroupFS, targetPath))...)
	ecapCmd.Env = ecaptureEnv(c)
	ecapCmd.SysProcAttr = sysProcAttr()
	ecapCmd.Stdout = ecapOut
	ecapCmd.Stderr = ecapOut
	ecapCmd.WaitDelay = childWaitDelay
	if err := ecapCmd.Start(); err != nil {
		out.Printf("tcap: start ecapture: %v\n", err)
		ln.Close()
		sess.shutdown()
		return 1
	}
	ecapW := waitFor(ecapCmd, ecapOut)
	sess.ecapCmd, sess.ecapW, sess.ecapRing = ecapCmd, ecapW, ecapRing

	// This container shares its network namespace with the target pod, so any process
	// there (not only our own ecapture child) can dial this loopback listener;
	// acceptOwned verifies -- on Linux, via procfs -- that the accepted connection is
	// actually held by the ecapture process we started, closing and counting
	// (foreignConns) anything else, under the same deadline AcceptTimeout already
	// bounds below.
	res, kind, acceptErrV := acceptUpstreamChild(ctx, acceptUpstreamChildArgs{
		ln: ln, childPID: ecapCmd.Process.Pid, childW: ecapW,
		acceptTimeout: c.AcceptTimeout, procFS: c.peerProcFS(), label: "ecapture",
	})
	ln.Close()

	switch kind {
	case acceptErr:
		out.Printf("tcap: accept ecapture: %v\n", acceptErrV)
		sess.shutdown()
		return 1

	case acceptChildExited:
		out.Printf("tcap: ecapture exited unexpectedly: %v\n", acceptErrV)
		out.Printf("tcap: %s", formatLastLines("ecapture", ecapRing.snapshot()))
		sess.shutdown()
		return 1

	case acceptTimedOut:
		out.Printf("tcap: ecapture did not connect within %s\n", c.AcceptTimeout)
		out.Printf("tcap: %s", formatLastLines("ecapture", ecapRing.snapshot()))
		sess.shutdown()
		return 1

	case acceptCancelled:
		out.Printf("tcap: stopping (cancelled during startup)...\n")
		code := exitCode(sess.shutdown())
		out.Printf("tcap: stopped.\n")
		return code

	default: // acceptOK
		sess.ecapConn = res
	}

	// --- run the adapter: ecapture events in, records out to the sinks ---
	dstIPs := &dstIPSet{}
	acfg := ecaptureAdapterConfig(c)
	acfg.LogFunc = func(level, msg string, fields []adapter.LogField) {
		line := formatLogLine(level, msg, fields)
		out.Printf("[ecapture] %s\n", line)
		ecapRing.add(line)
		dstIPs.observe(msg, fields)
		if c.Source == sourcePlain {
			sess.observeHookLine(msg)
		}
	}
	acfg.Warn = func(msg string) {
		out.Printf("tcap: WARNING: %s\n", msg)
	}
	ad := adapter.NewWithSink(acfg, ctxSink{Sink: sinks, ctx: sinkCtx})

	adapterW := &adapterWaiter{done: make(chan struct{})}
	ecapConn := sess.ecapConn
	go func() {
		adapterW.err = ad.Run(ecapConn)
		close(adapterW.done)
	}()
	sess.adapterW = adapterW

	return supervise(ctx, c, out, ad, sess, selfPath, dstIPs)
}

// ecaptureAdapterConfig is the adapter's Config, without its LogFunc and Warn
// (runEcapture's output). TLS: the authority guard (--dst-host plus any
// --allow-authority) and dst-port filter from --dst-host/--dst-ip, write events only. Plain: neither -- ecapture tcp filters
// destinations and the local port in the kernel and its events carry no dst_port --
// and the direction --port/--dst-* selected.
func ecaptureAdapterConfig(c Config) adapter.Config {
	cfg := adapter.Config{
		// The bundled ecapture carries patch 0003 (event timestamps) and patch 0004
		// (each event's Last and Prev write-boundary fields), which the adapter's
		// out-of-order protection depends on: events without them are an error (adapter
		// exits, reported as "adapter exited unexpectedly: ..."), never a silent
		// fallback. ecapture tcp emits them too.
		RequireTS:    true,
		Source:       sourceTLS,
		Direction:    adapter.DirectionWrite,
		StripHeaders: c.StripHeaders,
		Protocols:    c.Protocols,
	}
	if c.Source == sourcePlain {
		cfg.Source = sourcePlain
		cfg.Direction = c.direction()
	} else {
		cfg.DstHost, cfg.DstPort = c.DstHost, c.DstPort
		cfg.AllowAuthorities = c.AllowAuthorities
	}
	return cfg
}

// statsLine is the "tcap: stats" line (README "The stats line"): label, the adapter's
// counters st, the foreign connections and sink errors, and the cgroup cpu/mem.
func statsLine(label string, st adapter.Stats, foreign, sinkErrs int64, cpuStr, memStr string) string {
	return fmt.Sprintf("tcap: stats %s emitted=%d partial=%d dupFrames=%d hdrGaps=%d authMismatch=%d truncated=%d lost=%d outOfOrder=%d hdrUnknown=%d grpcBadEnv=%d chainBreaks=%d anchors=%d writeDrops=%d holdBreaks=%d held=%d uncountableTails=%d extRequests=%d extEmitted=%d extPartial=%d extLost=%d foreignConns=%d sinkErrors=%d resyncDrops=%d cpu=%s mem=%s\n",
		label, st.Emitted, st.Partial, st.DupFrames, st.HdrGaps, st.AuthorityMismatch, st.Truncated, st.LostStreams, st.OutOfOrder, st.HdrUnknown, st.GRPCBadEnvelope, st.ChainBreaks, st.Anchors, st.WriteDrops, st.HoldBreaks, st.HeldPeak, st.UncountableTails,
		st.ExtRequests, st.ExtEmitted, st.ExtPartial, st.ExtLost, foreign, sinkErrs, st.ResyncDrops, cpuStr, memStr)
}

// supervise runs the session's main loop (step 6-9 of the Run lifecycle) through
// runSuperviseLoop: only the stats-line format and the idle-warning message are built
// here. The stats line is the same for both sources (the same adapter), labelled
// "source=tls direction=write" or "source=plain direction=<write|read|requests>
// hooks=<fexit|kprobe|unknown>". selfPath is "" when the supervisor's own cgroup could
// not be resolved (only reachable under --allow-unlimited), in which case stats always
// print cpu=? mem=?.
func supervise(ctx context.Context, c Config, out *safeWriter, ad *adapter.Adapter, sess *session, selfPath string, dstIPs *dstIPSet) int {
	sampler := newCPUMemSampler(c.CgroupFS, selfPath)

	label := func() string { return "source=tls direction=" + adapter.DirectionWrite }
	if c.Source == sourcePlain {
		// hooks= follows direction=: "unknown" until ecapture tcp has logged its route.
		label = func() string { return "source=plain direction=" + c.direction() + " hooks=" + sess.hooksMode() }
	}
	printStats := func() {
		cpuStr, memStr := sampler.sample()
		out.Printf("%s", statsLine(label(), ad.Stats(), foreignConns.Load(), sinkErrors(sess.sinks), cpuStr, memStr))
	}
	// idleCause: why nothing may be captured. Inbound plain capture has no destination
	// set; the TLS source and outbound plain capture do.
	idleCause := func() string {
		dst := fmt.Sprintf("the destination IP set may be stale (dst IPs: %s)", dstIPs)
		switch {
		case c.Source != sourcePlain || c.PlainPort == 0:
			return "the app may be idle or " + dst
		case c.DstHost != "" || len(c.DstIPs) > 0:
			return fmt.Sprintf("the target app on port %d may be idle or %s", c.PlainPort, dst)
		}
		return fmt.Sprintf("the target app on port %d may be idle", c.PlainPort)
	}

	// lastIdleEmitted/idleSince: the Emitted value last seen and when it last changed (or
	// the warning last fired, so it repeats every IdleWarn while idle).
	lastIdleEmitted := ad.Stats().Emitted
	idleSince := time.Now()
	checkIdle := func() {
		st := ad.Stats()
		if st.Emitted != lastIdleEmitted {
			lastIdleEmitted, idleSince = st.Emitted, time.Now()
			return
		}
		if time.Since(idleSince) >= c.IdleWarn {
			out.Printf("tcap: WARNING: no requests captured for %s: %s\n", c.IdleWarn, idleCause())
			idleSince = time.Now()
		}
	}

	upstream := childRef{w: sess.ecapW, ring: sess.ecapRing, msgLabel: "ecapture", ringLabel: "ecapture"}
	return runSuperviseLoop(ctx, c, out, sess, upstream, sess.adapterW, "adapter", printStats, checkIdle)
}
