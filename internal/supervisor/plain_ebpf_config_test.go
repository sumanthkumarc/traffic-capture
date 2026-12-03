package supervisor

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// parsePlain is ParseArgs for --source plain with a file output, failing the test on
// a config error.
func parsePlain(t *testing.T, args ...string) Config {
	t.Helper()
	cfg, err := ParseArgs(append([]string{"--source", "plain", "--output", "file:///tmp/req.gor"}, args...))
	if err != nil {
		t.Fatalf("ParseArgs(%q): %v", args, err)
	}
	return cfg
}

// Outbound plain capture (--dst-host): ecapture tcp on the client's sends to the
// destination, no ELF.
func TestEcaptureArgsPlainOutbound(t *testing.T) {
	cfg := parsePlain(t, "--dst-host", "svc:6060")
	if cfg.Direction != "write" {
		t.Fatalf("Direction %q, want write", cfg.Direction)
	}
	got := EcaptureCommandArgs(cfg, "/sys/fs/cgroup/pod/a")
	want := []string{
		"tcp", "--perf-reorder",
		"--cgroup_path", "/sys/fs/cgroup/pod/a",
		"--direction", "send",
		"--hook", "auto",
		"--dst-host", "svc:6060",
		"--dst-resolve-interval", "1m0s",
		"--output", "tcp://127.0.0.1:9900",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EcaptureCommandArgs:\n got  %v\n want %v", got, want)
	}
	if slices.Contains(got, "--elfpath") {
		t.Errorf("--elfpath passed to ecapture tcp: %v", got)
	}
}

// Inbound plain capture (--port): ecapture tcp on the server's receives on its own
// port.
func TestEcaptureArgsPlainInbound(t *testing.T) {
	cfg := parsePlain(t, "--port", "6060")
	if cfg.Direction != "read" {
		t.Fatalf("Direction %q, want read", cfg.Direction)
	}
	got := EcaptureCommandArgs(cfg, "/sys/fs/cgroup/pod/b")
	want := []string{
		"tcp", "--perf-reorder",
		"--cgroup_path", "/sys/fs/cgroup/pod/b",
		"--direction", "recv",
		"--hook", "auto",
		"--local-port", "6060",
		"--output", "tcp://127.0.0.1:9900",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EcaptureCommandArgs:\n got  %v\n want %v", got, want)
	}
}

// Both: the inbound request stream (recv on --port) and the outbound one (send to the
// destinations), in one ecapture tcp --direction both; the adapter parses both as
// requests (Direction "requests").
func TestEcaptureArgsPlainBoth(t *testing.T) {
	cfg := parsePlain(t, "--port", "6060", "--dst-host", "svc:7070", "--dst-ip", "10.0.0.1:7070", "--ecapture-port", "9911")
	if cfg.Direction != "requests" {
		t.Fatalf("Direction %q, want requests", cfg.Direction)
	}
	if got := ecaptureAdapterConfig(cfg).Direction; got != "requests" {
		t.Errorf("adapter Config.Direction %q, want requests", got)
	}
	got := EcaptureCommandArgs(cfg, "/cg")
	want := []string{
		"tcp", "--perf-reorder",
		"--cgroup_path", "/cg",
		"--direction", "both",
		"--hook", "auto",
		"--dst-host", "svc:7070",
		"--dst-resolve-interval", "1m0s",
		"--dst", "10.0.0.1:7070",
		"--local-port", "6060",
		"--output", "tcp://127.0.0.1:9911",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EcaptureCommandArgs:\n got  %v\n want %v", got, want)
	}
}

func TestParseArgsPlainRequiresPortOrDst(t *testing.T) {
	const want = "--source plain needs --port (inbound) and/or --dst-host/--dst-ip (outbound)"
	for _, args := range [][]string{
		{"--source", "plain", "--output", "file:///tmp/req.gor"},
		{"--source", "plain", "--port", "0", "--output", "file:///tmp/req.gor"},
	} {
		if _, err := ParseArgs(args); err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", args, err, want)
		}
	}
	for _, args := range [][]string{
		{"--source", "plain", "--port", "-1", "--output", "file:///tmp/req.gor"},
		{"--source", "plain", "--port", "70000", "--output", "file:///tmp/req.gor"},
	} {
		if _, err := ParseArgs(args); err == nil {
			t.Errorf("ParseArgs(%q): want a --port range error", args)
		}
	}
	// Each of them alone is enough.
	for _, args := range [][]string{{"--port", "6060"}, {"--dst-host", "svc:6060"}, {"--dst-ip", "10.0.0.1:6060"}} {
		parsePlain(t, args...)
	}
}

func TestParseArgsPlainRejectsElf(t *testing.T) {
	const want = "--elf is TLS-source only: ecapture tcp hooks the kernel, not a binary"
	args := []string{"--source", "plain", "--port", "6060", "--elf", "/proc/1/exe", "--output", "file:///tmp/req.gor"}
	if _, err := ParseArgs(args); err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
}

// --plain-engine is gone with the gor engine: the flag package rejects it as unknown
// (cmd/tcap maps that config error to exit 2), whatever value it is given.
func TestParseArgsRejectsPlainEngineFlag(t *testing.T) {
	for _, engine := range []string{"ebpf", "gor"} {
		_, err := ParseArgs([]string{"--source", "plain", "--plain-engine", engine, "--port", "6060", "--output", "file:///tmp/req.gor"})
		if err == nil || !strings.Contains(err.Error(), "flag provided but not defined: -plain-engine") {
			t.Errorf("--plain-engine %s: err = %v, want \"flag provided but not defined: -plain-engine\"", engine, err)
		}
	}
}

// --plain-relay-port (the gor engine's relay listener) is gone too, and its old default port is
// an ordinary --port.
func TestParseArgsRejectsPlainRelayPort(t *testing.T) {
	_, err := ParseArgs([]string{"--source", "plain", "--port", "6060", "--plain-relay-port", "29000", "--output", "file:///tmp/req.gor"})
	if err == nil || !strings.Contains(err.Error(), "flag provided but not defined: -plain-relay-port") {
		t.Errorf("err = %v, want \"flag provided but not defined: -plain-relay-port\"", err)
	}
	if cfg := parsePlain(t, "--port", "28021"); cfg.PlainPort != 28021 {
		t.Errorf("--port 28021: PlainPort %d, want 28021", cfg.PlainPort)
	}
}

// kernelAtLeast is the preflight's 5.5 floor check on a `uname -r` string.
func TestKernelAtLeastTable(t *testing.T) {
	for _, c := range []struct {
		release string
		want    bool
	}{
		{"5.5.0", true},
		{"5.10.0-1234-aws", true},
		{"6.1", true},
		{"5.5-rc1", true},
		{"4.19.0", false},
		{"garbage", false},
		{"", false},
	} {
		if got := kernelAtLeast(c.release, btfFloorMajor, btfFloorMinor); got != c.want {
			t.Errorf("kernelAtLeast(%q, 5, 5) = %v, want %v", c.release, got, c.want)
		}
	}
}

// A plaintext service has no default port: on the plain source --dst-host must say
// host:port (the TLS source keeps its 443 default, TestParseArgsNormalizesDstHostURL).
// Without one the kernel filter would silently match port 443 and capture nothing.
func TestParseArgsPlainDstHostRequiresPort(t *testing.T) {
	const want = `--dst-host "svc" with --source plain needs a port: plaintext services have no default port; use host:port`
	for _, args := range [][]string{
		{"--dst-host", "svc"},
		{"--dst-host", "svc", "--port", "6060"},
		{"--dst-host", "svc", "--dst-ip", "10.0.0.1:6060"},
	} {
		_, err := ParseArgs(append([]string{"--source", "plain", "--output", "file:///tmp/req.gor"}, args...))
		if err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", args, err, want)
		}
	}
	// A URL without a port is the same mistake.
	if _, err := ParseArgs([]string{"--source", "plain", "--output", "file:///tmp/req.gor", "--dst-host", "http://svc/x"}); err == nil ||
		!strings.Contains(err.Error(), "plaintext services have no default port; use host:port") {
		t.Errorf("--dst-host http://svc/x: err = %v, want the no-default-port error", err)
	}
	for _, v := range []string{"svc:6060", "http://Svc:6060/x"} {
		cfg := parsePlain(t, "--dst-host", v)
		if cfg.DstHost != "svc" || cfg.DstPort != 6060 {
			t.Errorf("--dst-host %q: got %s:%d, want svc:6060", v, cfg.DstHost, cfg.DstPort)
		}
	}
}

// --plain-hook selects ecapture tcp's hook route (--hook): auto (the default: fexit
// where the kernel supports it, else kprobe), kprobe or fexit.
func TestEcaptureArgsPlainHook(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "auto"},
		{[]string{"--plain-hook", "auto"}, "auto"},
		{[]string{"--plain-hook", "kprobe"}, "kprobe"},
		{[]string{"--plain-hook", "fexit"}, "fexit"},
	} {
		cfg := parsePlain(t, append([]string{"--port", "6060"}, tc.args...)...)
		if cfg.PlainHook != tc.want {
			t.Errorf("%q: PlainHook %q, want %q", tc.args, cfg.PlainHook, tc.want)
		}
		got := strings.Join(EcaptureCommandArgs(cfg, "/cg"), " ")
		if want := "--direction recv --hook " + tc.want + " "; !strings.Contains(got, want) {
			t.Errorf("%q: argv %q lacks %q", tc.args, got, want)
		}
		if strings.Count(got, "--hook") != 1 {
			t.Errorf("%q: argv %q: want exactly one --hook", tc.args, got)
		}
	}
	// A Config not built by ParseArgs (PlainHook "") passes no --hook: ecapture's default (auto).
	if got := EcaptureCommandArgs(Config{Source: sourcePlain, PlainPort: 6060, EcapturePort: 9900}, "/cg"); slices.Contains(got, "--hook") {
		t.Errorf("PlainHook \"\": argv %v, want no --hook", got)
	}
	// The TLS source never gets --hook (gotls has none).
	cfg, err := ParseArgs([]string{"--dst-host", "svc", "--output", "file:///tmp/req.gor"})
	if err != nil {
		t.Fatal(err)
	}
	if got := EcaptureCommandArgs(cfg, "/cg"); slices.Contains(got, "--hook") {
		t.Errorf("TLS argv %v has --hook", got)
	}
}

// --plain-hook is plain-source only: with --source tls (explicit or the default) it is
// a config error (exit 2), whatever its value.
func TestParseArgsPlainHookTLSRejected(t *testing.T) {
	const want = "--plain-hook is plain-source only"
	for _, args := range [][]string{
		{"--plain-hook", "kprobe", "--dst-host", "svc", "--output", "file:///tmp/req.gor"},
		{"--source", "tls", "--plain-hook", "auto", "--dst-host", "svc", "--output", "file:///tmp/req.gor"},
		{"--source", "tls", "--plain-hook", "fexit", "--dst-host", "svc", "--output", "file:///tmp/req.gor"},
	} {
		if _, err := ParseArgs(args); err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", args, err, want)
		}
	}
}

func TestParseArgsPlainHookEnum(t *testing.T) {
	for _, v := range []string{"", "bogus", "KPROBE", "fentry", "kretprobe"} {
		_, err := ParseArgs([]string{"--source", "plain", "--port", "6060", "--plain-hook", v, "--output", "file:///tmp/req.gor"})
		want := `--plain-hook must be auto, kprobe or fexit, got "` + v + `"`
		if err == nil || err.Error() != want {
			t.Errorf("--plain-hook %q: err = %v, want %q", v, err, want)
		}
	}
	for _, v := range []string{"auto", "kprobe", "fexit"} {
		parsePlain(t, "--port", "6060", "--plain-hook", v)
	}
}
