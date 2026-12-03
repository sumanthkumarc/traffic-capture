package supervisor_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/supervisor"
)

// plainEBPFConfig is baseConfig for --source plain (ecapture tcp, faked by an
// ecapture-* role streaming fixture as recorded), with a kernel that
// passes the preflight: <ProcFS>/sys/kernel/osrelease is release and <SysFS> has
// kernel/btf/vmlinux unless noBTF. The ecapture fake records its argv in argvFile.
func plainEBPFConfig(t *testing.T, tmp, role, fixture, release string, noBTF bool, argvFile string) supervisor.Config {
	t.Helper()
	cfg := baseConfig(t)
	cfg.Source = "plain"
	cfg.DstHost, cfg.DstPort = "", 0
	cfg.Elf = ""
	cfg.SysFS = t.TempDir()
	mustWriteFile(t, filepath.Join(cfg.ProcFS, "sys", "kernel", "osrelease"), release+"\n")
	if !noBTF {
		mustWriteFile(t, filepath.Join(cfg.SysFS, "kernel", "btf", "vmlinux"), "BTF")
	}
	opts := wrapperOpts{role: role, argvFile: argvFile, raw: true}
	if fixture != "" {
		opts.fixture = fixturePath(t, fixture)
	}
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), opts)
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
	return cfg
}

// statsLines returns stderr's "tcap: stats " lines.
func statsLines(t *testing.T, stderr string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "tcap: stats ") {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no stats line; stderr:\n%s", stderr)
	}
	return out
}

// plainField matches a stats field of the removed plain reader: plainReorder=, ...
var plainField = regexp.MustCompile(` plain[A-Z][A-Za-z]*=`)

// runPlainFixture runs cfg until the output has gone quiet, stops it, and returns the
// records' count and stderr.
func runPlainFixture(t *testing.T, cfg supervisor.Config, outFile string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderrBuf bytes.Buffer
	done := runAsync(cfg, ctx, &stderrBuf)
	waitForFileQuiet(t, outFile, 300*time.Millisecond, 25*time.Second)
	cancel()
	if code := waitExit(t, done, 10*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}
	return len(readRecordFile(t, outFile)), stderrBuf.String()
}

// Outbound: the client-side send fixture through ecapture tcp --direction send.
func TestRunPlainHappyPathViaFakeEcapture(t *testing.T) {
	tmp := t.TempDir()
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "7.2.12-orbstack", false, argvFile)
	cfg.DstIPs = []string{"127.0.0.1:19200"}
	cfg.Direction = "write"

	n, stderr := runPlainFixture(t, cfg, filepath.Join(tmp, "cap_0.gor"))
	if want := loadFixtureMeta(t, "tcp-send-h2c").Sent; n != want {
		t.Errorf("records: got %d, want the fixture's %d; stderr:\n%s", n, want, stderr)
	}
	for _, line := range statsLines(t, stderr) {
		if !strings.Contains(line, " source=plain direction=write ") || plainField.MatchString(line) {
			t.Errorf("stats line: want source=plain direction=write and no plain* field: %s", line)
		}
	}
	argv := readArgv(t, argvFile)
	if len(argv) == 0 || argv[0] != "tcp" || slices.Contains(argv, "--elfpath") || !slices.Contains(argv, "send") {
		t.Errorf("ecapture argv %v: want the tcp module, --direction send, no --elfpath", argv)
	}
	if !strings.Contains(stderr, "tcap: plain source: direction=write (ecapture tcp --direction send) dst=127.0.0.1:19200\n") || strings.Contains(stderr, "engine=") {
		t.Errorf("startup log: want the direction and no engine=; stderr:\n%s", stderr)
	}
}

// Inbound: the server-side recv fixture through ecapture tcp --direction recv
// --local-port, the reads taken as the request stream.
func TestRunPlainInboundViaFakeEcapture(t *testing.T) {
	tmp := t.TempDir()
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-recv-h2c", "7.2.12-orbstack", false, argvFile)
	cfg.DstIPs = nil
	cfg.PlainPort = 19200
	cfg.Direction = "read"

	n, stderr := runPlainFixture(t, cfg, filepath.Join(tmp, "cap_0.gor"))
	if want := loadFixtureMeta(t, "tcp-recv-h2c").Sent; n != want {
		t.Errorf("records: got %d, want the fixture's %d; stderr:\n%s", n, want, stderr)
	}
	for _, line := range statsLines(t, stderr) {
		if !strings.Contains(line, " source=plain direction=read ") {
			t.Errorf("stats line lacks source=plain direction=read: %s", line)
		}
	}
	argv := strings.Join(readArgv(t, argvFile), " ")
	if !strings.Contains(argv, "--direction recv --local-port 19200 --output tcp://127.0.0.1:") {
		t.Errorf("ecapture argv %q: want --direction recv --local-port 19200", argv)
	}
}

// Inbound and outbound together: one ecapture tcp --direction both (its fake replays
// the recv fixture, then the send fixture, as one stream), both request streams
// parsed (direction=requests).
func TestRunPlainBothViaFakeEcapture(t *testing.T) {
	tmp := t.TempDir()
	// Two gzip members back to back are one gzip stream (gzip.Reader is multistream).
	var both []byte
	for _, name := range []string{"tcp-recv-h2c", "tcp-send-h2c"} {
		b, err := os.ReadFile(fixturePath(t, name))
		if err != nil {
			t.Fatal(err)
		}
		both = append(both, b...)
	}
	combined := filepath.Join(tmp, "tcp-both-h2c.jsonl.gz")
	if err := os.WriteFile(combined, both, 0o644); err != nil {
		t.Fatal(err)
	}
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "", "7.2.12-orbstack", false, argvFile)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-ok", fixture: combined, argvFile: argvFile, raw: true})
	cfg.PlainPort = 19200
	cfg.DstIPs = []string{"127.0.0.1:19200"}
	cfg.Direction = "requests"

	n, stderr := runPlainFixture(t, cfg, filepath.Join(tmp, "cap_0.gor"))
	if want := loadFixtureMeta(t, "tcp-recv-h2c").Sent + loadFixtureMeta(t, "tcp-send-h2c").Sent; n != want {
		t.Errorf("records: got %d, want both fixtures' %d; stderr:\n%s", n, want, stderr)
	}
	for _, line := range statsLines(t, stderr) {
		if !strings.Contains(line, " source=plain direction=requests ") {
			t.Errorf("stats line lacks source=plain direction=requests: %s", line)
		}
	}
	argv := strings.Join(readArgv(t, argvFile), " ")
	if !strings.Contains(argv, "--direction both --dst 127.0.0.1:19200 --local-port 19200 --output tcp://127.0.0.1:") {
		t.Errorf("ecapture argv %q: want --direction both --dst ... --local-port 19200", argv)
	}
}

// runPreflightRefusal runs a config the preflight must refuse and checks exit 2,
// the floor text, that ecapture never started, and that the refusal came before any
// self-limit was applied (oom_score_adj never written, cpu.max untouched).
func runPreflightRefusal(t *testing.T, cfg supervisor.Config, argvFile, wantFound string) {
	t.Helper()
	var stderrBuf bytes.Buffer
	code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 10*time.Second, &stderrBuf)
	if code != 2 {
		t.Fatalf("Run: got exit %d, want 2; stderr:\n%s", code, stderrBuf.String())
	}
	want := "ecapture tcp needs Linux >= 5.5 with BTF (/sys/kernel/btf/vmlinux); found " + wantFound
	if !strings.Contains(stderrBuf.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, stderrBuf.String())
	}
	time.Sleep(200 * time.Millisecond) // a started fake would have written its argv by now
	if _, err := os.Stat(argvFile); err == nil {
		t.Errorf("ecapture was started despite the failed preflight")
	}
	if _, err := os.Stat(filepath.Join(cfg.ProcFS, strconv.Itoa(os.Getpid()), "oom_score_adj")); err == nil {
		t.Errorf("oom_score_adj was set before the preflight refused")
	}
	if b, err := os.ReadFile(filepath.Join(cfg.CgroupFS, "self.scope", "cpu.max")); err != nil || string(b) != "max 100000\n" {
		t.Errorf("self cpu.max = %q (%v), want untouched \"max 100000\": self-limits applied before the preflight refused", b, err)
	}
}

func TestRunPlainRefusesWithoutBTF(t *testing.T) {
	tmp := t.TempDir()
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "6.1.0-18-arm64", true, argvFile)
	cfg.DstIPs = []string{"127.0.0.1:19200"}
	runPreflightRefusal(t, cfg, argvFile, "6.1.0-18-arm64")
}

func TestRunPlainRefusesOldKernel(t *testing.T) {
	tmp := t.TempDir()
	argvFile := filepath.Join(tmp, "ecapture.argv")
	cfg := plainEBPFConfig(t, tmp, "ecapture-ok", "tcp-send-h2c", "4.19.0", false, argvFile)
	cfg.DstIPs = []string{"127.0.0.1:19200"}
	runPreflightRefusal(t, cfg, argvFile, "4.19.0")
}

// The plain source's stats line is the TLS source's (the same adapter, the same
// ecapture-driven run) labelled source=plain direction=<...>: no engine= (there is one
// engine) and none of the removed plain reader's plain* fields.
func TestStatsLinePlainHasNoPlainFields(t *testing.T) {
	tmp := t.TempDir()
	cfg := plainEBPFConfig(t, tmp, "ecapture-idle", "", "5.5.0", false, "")
	cfg.PlainPort = 19200
	cfg.DstIPs = []string{"10.0.0.8:9443"}
	cfg.Direction = "requests"
	cfg.Duration = 500 * time.Millisecond

	var stderrBuf bytes.Buffer
	if code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}
	for _, line := range statsLines(t, stderrBuf.String()) {
		if !strings.HasPrefix(line, "tcap: stats source=plain direction=requests hooks=unknown emitted=") || plainField.MatchString(line) || strings.Contains(line, "engine=") {
			t.Errorf("stats line: want source=plain direction=requests hooks=unknown, no engine= and no plain* field: %s", line)
		}
		for _, f := range []string{" authMismatch=", " chainBreaks=", " uncountableTails=", " foreignConns=", " sinkErrors="} {
			if !strings.Contains(line, f) {
				t.Errorf("stats line lacks the TLS line's %s: %s", f, line)
			}
		}
	}
}

// The plain source's startup line names the destination set the kernel filter gets:
// --dst-host as host:port, then each --dst-ip as given; no dst= on an inbound-only
// capture.
func TestRunPlainStartupLineNamesDestinations(t *testing.T) {
	for _, tc := range []struct {
		name      string
		host      string
		port      int
		ips       []string
		plainPort int
		direction string
		want      string
	}{
		{"outbound", "svc.example", 6060, []string{"10.0.0.8:6060", "10.0.0.9:7070"}, 0, "write",
			"tcap: plain source: direction=write (ecapture tcp --direction send) dst=svc.example:6060,10.0.0.8:6060,10.0.0.9:7070\n"},
		{"both", "svc.example", 6060, nil, 19200, "requests",
			"tcap: plain source: direction=requests (ecapture tcp --direction both) dst=svc.example:6060\n"},
		{"inbound", "", 0, nil, 19200, "read",
			"tcap: plain source: direction=read (ecapture tcp --direction recv)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := plainEBPFConfig(t, tmp, "ecapture-idle", "", "5.5.0", false, "")
			cfg.DstHost, cfg.DstPort, cfg.DstIPs = tc.host, tc.port, tc.ips
			cfg.PlainPort = tc.plainPort
			cfg.Direction = tc.direction
			cfg.Duration = 300 * time.Millisecond

			var stderrBuf bytes.Buffer
			if code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf); code != 0 {
				t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
			}
			if !strings.Contains(stderrBuf.String(), tc.want) {
				t.Errorf("startup line: want %q; stderr:\n%s", tc.want, stderrBuf.String())
			}
		})
	}
}

// The plain source's hook route (ecapture tcp --hook): the tcp module logs
// "tcp module: hooks=fexit|kprobe"; tcap prints it as a second startup line and puts
// hooks=<mode> on the stats line after direction= ("unknown" until seen). On kprobe
// tcap also warns, once, about the kretprobe return-slot pool; ecapture's own WARNING
// still flows through as "[ecapture] ...".
func TestStatsLineHooksField(t *testing.T) {
	const tcapWarning = "tcap: WARNING: plain source is running on kretprobes; reads may be dropped silently when the host-wide return-slot pool (max(10, 2*CPUs)) is exhausted; see docs/issues/0004\n"
	for _, hook := range []string{"fexit", "kprobe"} {
		t.Run(hook, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := plainEBPFConfig(t, tmp, "ecapture-idle", "", "5.5.0", false, "")
			cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle", hook: hook})
			cfg.PlainPort = 19200
			cfg.Direction = "read"
			cfg.StatsInterval = 100 * time.Millisecond
			cfg.Duration = 800 * time.Millisecond

			var stderrBuf bytes.Buffer
			if code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf); code != 0 {
				t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
			}
			stderr := stderrBuf.String()
			if n := strings.Count(stderr, "tcap: plain source: hooks="+hook+"\n"); n != 1 {
				t.Errorf("want one \"tcap: plain source: hooks=%s\" line, got %d; stderr:\n%s", hook, n, stderr)
			}
			stats := statsLines(t, stderr)
			if last := stats[len(stats)-1]; !strings.HasPrefix(last, "tcap: stats source=plain direction=read hooks="+hook+" emitted=") {
				t.Errorf("last stats line: want source=plain direction=read hooks=%s: %s", hook, last)
			}
			for _, line := range stats {
				if !strings.Contains(line, " hooks=") {
					t.Errorf("stats line lacks hooks=: %s", line)
				}
			}
			warnings := strings.Count(stderr, tcapWarning)
			if hook == "kprobe" {
				if warnings != 1 {
					t.Errorf("want the tcap kretprobe WARNING exactly once, got %d; stderr:\n%s", warnings, stderr)
				}
				if !strings.Contains(stderr, "[ecapture] ") || !strings.Contains(stderr, "tcp module: WARNING: kretprobe return slots are limited") {
					t.Errorf("ecapture's own WARNING was not passed through; stderr:\n%s", stderr)
				}
			} else if warnings != 0 {
				t.Errorf("fexit: want no kretprobe WARNING, got %d; stderr:\n%s", warnings, stderr)
			}
		})
	}
}

// The TLS source (ecapture gotls) has no hook route: no hooks= on its stats line and
// no plain-source hooks line, even if such a line were logged.
func TestStatsLineNoHooksOnTLS(t *testing.T) {
	tmp := t.TempDir()
	cfg := baseConfig(t)
	cfg.EcaptureBin = writeWrapper(t, tmp, "ecapture-wrapper", testBinary(t), wrapperOpts{role: "ecapture-idle", hook: "kprobe"})
	cfg.Outputs = mustOutputs(t, fileOutput(filepath.Join(tmp, "cap.gor")))
	cfg.StatsInterval = 100 * time.Millisecond
	cfg.Duration = 600 * time.Millisecond

	var stderrBuf bytes.Buffer
	if code := waitExit(t, runAsync(cfg, context.Background(), &stderrBuf), 15*time.Second, &stderrBuf); code != 0 {
		t.Fatalf("Run: got exit %d, want 0; stderr:\n%s", code, stderrBuf.String())
	}
	stderr := stderrBuf.String()
	for _, line := range statsLines(t, stderr) {
		if !strings.HasPrefix(line, "tcap: stats source=tls direction=write emitted=") || strings.Contains(line, "hooks=") {
			t.Errorf("TLS stats line: want source=tls direction=write and no hooks=: %s", line)
		}
	}
	if strings.Contains(stderr, "tcap: plain source:") || strings.Contains(stderr, "tcap: WARNING: plain source is running on kretprobes") {
		t.Errorf("TLS source printed a plain-source hooks line or warning; stderr:\n%s", stderr)
	}
}
