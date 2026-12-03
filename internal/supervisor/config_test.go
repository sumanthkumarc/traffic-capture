package supervisor

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

func TestParseArgsDefaults(t *testing.T) {
	cfg, err := ParseArgs([]string{"--dst-host", "example.com", "--output", "file:///tmp/req.gor"})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"ResolveInterval", cfg.ResolveInterval, 60 * time.Second},
		{"TargetPID", cfg.TargetPID, 1},
		{"Elf", cfg.Elf, "/proc/1/exe"},
		{"CPULimit", cfg.CPULimit, 0.5},
		{"MemLimit", cfg.MemLimit, int64(512 * 1024 * 1024)},
		{"AllowUnlimited", cfg.AllowUnlimited, false},
		{"AllowStdoutOutput", cfg.AllowStdoutOutput, false},
		{"IdleWarn", cfg.IdleWarn, 60 * time.Second},
		{"Duration", cfg.Duration, time.Duration(0)},
		{"StatsInterval", cfg.StatsInterval, 10 * time.Second},
		{"AcceptTimeout", cfg.AcceptTimeout, 60 * time.Second},
		{"EcapturePort", cfg.EcapturePort, 9900},
		{"CgroupFS", cfg.CgroupFS, "/sys/fs/cgroup"},
		{"ProcFS", cfg.ProcFS, "/proc"},
		{"PeerProcFS", cfg.PeerProcFS, "/proc"},
		{"peerProcFS()", cfg.peerProcFS(), "/proc"},
		{"DstHost", cfg.DstHost, "example.com"},
		{"DstPort", cfg.DstPort, 443},
		{"Format", cfg.Format, "gor"},
		{"JSONLBody", cfg.JSONLBody, "auto"},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}

	if len(cfg.Outputs) != 1 || cfg.Outputs[0].String() != "file:///tmp/req.gor" || cfg.Outputs[0].Format != "gor" {
		t.Errorf("Outputs: got %v", cfg.Outputs)
	}
	if !strings.HasSuffix(cfg.EcaptureBin, "/ecapture") {
		t.Errorf("EcaptureBin: got %q, want suffix /ecapture", cfg.EcaptureBin)
	}
}

func TestParseArgsNormalizesDstHostURL(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-host", "https://Vpc-X.es.amazonaws.com/",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if cfg.DstHost != "vpc-x.es.amazonaws.com" {
		t.Errorf("DstHost: got %q, want vpc-x.es.amazonaws.com", cfg.DstHost)
	}
	if cfg.DstPort != 443 {
		t.Errorf("DstPort: got %d, want 443", cfg.DstPort)
	}
}

func TestParseArgsRequiresDstHostOrIP(t *testing.T) {
	_, err := ParseArgs([]string{"--output", "file:///tmp/req.gor"})
	if err == nil {
		t.Fatal("ParseArgs: expected error when neither --dst-host nor --dst-ip is given")
	}
}

func TestParseArgsDstIPOnlySharedPort(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-ip", "10.0.0.1:443",
		"--dst-ip", "10.0.0.2:443",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if cfg.DstPort != 443 {
		t.Errorf("DstPort: got %d, want 443 (shared)", cfg.DstPort)
	}
	if cfg.DstHost != "" {
		t.Errorf("DstHost: got %q, want empty", cfg.DstHost)
	}
}

func TestParseArgsDstIPOnlyDifferingPorts(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-ip", "10.0.0.1:443",
		"--dst-ip", "10.0.0.2:9443",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if cfg.DstPort != 0 {
		t.Errorf("DstPort: got %d, want 0 (differing ports)", cfg.DstPort)
	}
}

func TestParseArgsRejectsBadDstIP(t *testing.T) {
	_, err := ParseArgs([]string{
		"--dst-ip", "not-an-ip:443",
		"--output", "file:///tmp/req.gor",
	})
	if err == nil {
		t.Fatal("ParseArgs: expected error for non-IP --dst-ip")
	}
}

func TestParseArgsRejectsBadCPULimit(t *testing.T) {
	for _, v := range []string{"0", "65", "-1"} {
		_, err := ParseArgs([]string{
			"--dst-host", "example.com", "--cpu-limit", v,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("ParseArgs: expected error for --cpu-limit %s", v)
		}
	}
}

func TestEcaptureCommandArgs(t *testing.T) {
	cfg := Config{
		Elf:             "/proc/1/exe",
		DstHost:         "example.com",
		DstPort:         443,
		ResolveInterval: 60 * time.Second,
		DstIPs:          []string{"10.0.0.1:443"},
		EcapturePort:    9900,
	}
	// The full filesystem cgroup path (CgroupFS joined with PathOf's cgroup-relative
	// result), the same shape run.go passes -- not the bare cgroup-relative path
	// (see C1: ecapture needs a real path it can open, like the bash reference's
	// "$CG$TARGET", not the "/kubepods.slice/..." value PathOf returns on its own).
	args := EcaptureCommandArgs(cfg, "/sys/fs/cgroup/kubepods.slice/target.scope")
	want := []string{
		"gotls",
		"--elfpath", "/proc/1/exe",
		"--text-source", "hook",
		"--perf-reorder",
		"--write-only",
		"--cgroup_path", "/sys/fs/cgroup/kubepods.slice/target.scope",
		"--dst-host", "example.com:443",
		"--dst-resolve-interval", "1m0s",
		"--dst", "10.0.0.1:443",
		"--output", "tcp://127.0.0.1:9900",
	}
	if !reflect.DeepEqual(args, want) {
		t.Errorf("EcaptureCommandArgs:\n got  %v\n want %v", args, want)
	}
}

func TestEcaptureCommandArgsOmitsDstHostWhenEmpty(t *testing.T) {
	cfg := Config{
		Elf:             "/proc/1/exe",
		ResolveInterval: 60 * time.Second,
		DstIPs:          []string{"10.0.0.1:443"},
		EcapturePort:    9900,
	}
	args := EcaptureCommandArgs(cfg, "/kubepods.slice/target.scope")
	for i, a := range args {
		if a == "--dst-host" {
			t.Fatalf("EcaptureCommandArgs: unexpected --dst-host at %d in %v", i, args)
		}
	}
}

// --- Zero/negative intervals and out-of-range values must be
// rejected by ParseArgs (exit 2), not left to panic deep inside Run. ---

func TestParseArgsRejectsNonPositiveStatsInterval(t *testing.T) {
	for _, v := range []string{"0s", "-1s"} {
		_, err := ParseArgs([]string{
			"--dst-host", "example.com", "--stats-interval", v,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("ParseArgs: expected error for --stats-interval %s", v)
		}
	}
}

func TestParseArgsIdleWarnZeroDisables(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-host", "example.com", "--idle-warn", "0s",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if cfg.IdleWarn != 0 {
		t.Errorf("IdleWarn: got %s, want 0 (disabled)", cfg.IdleWarn)
	}
}

func TestParseArgsRejectsNegativeIdleWarn(t *testing.T) {
	_, err := ParseArgs([]string{
		"--dst-host", "example.com", "--idle-warn", "-1s",
		"--output", "file:///tmp/req.gor",
	})
	if err == nil {
		t.Fatal("ParseArgs: expected error for negative --idle-warn")
	}
}

func TestParseArgsRejectsNonFiniteCPULimit(t *testing.T) {
	for _, v := range []string{"NaN", "+Inf", "-Inf"} {
		_, err := ParseArgs([]string{
			"--dst-host", "example.com", "--cpu-limit", v,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("ParseArgs: expected error for --cpu-limit %s", v)
		}
	}
}

func TestParseArgsRejectsBadPorts(t *testing.T) {
	cases := []struct{ flag, value string }{
		{"--ecapture-port", "0"},
		{"--ecapture-port", "70000"},
	}
	for _, c := range cases {
		_, err := ParseArgs([]string{
			"--dst-host", "example.com", c.flag, c.value,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("ParseArgs: expected error for %s %s", c.flag, c.value)
		}
	}
}

func TestParseArgsRejectsTargetPIDBelowOne(t *testing.T) {
	for _, v := range []string{"0", "-1"} {
		_, err := ParseArgs([]string{
			"--dst-host", "example.com", "--target-pid", v,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("ParseArgs: expected error for --target-pid %s", v)
		}
	}
}

// --- The CPU% math, factored into a small pure function. ---

func TestCPUPercent(t *testing.T) {
	base := time.Now()

	// 500ms of CPU time (usage_usec delta) over 1s wall time = 50%.
	if got, want := cpuPercent(1_000_000, 1_500_000, base, base.Add(time.Second)), 50.0; got != want {
		t.Errorf("cpuPercent: got %v, want %v", got, want)
	}

	// A non-positive wall-clock delta (clock didn't advance, or went backwards)
	// must not divide by zero or go negative.
	if got := cpuPercent(1_000_000, 1_500_000, base, base); got != 0 {
		t.Errorf("cpuPercent (zero wall delta): got %v, want 0", got)
	}
	if got := cpuPercent(1_000_000, 1_500_000, base.Add(time.Second), base); got != 0 {
		t.Errorf("cpuPercent (negative wall delta): got %v, want 0", got)
	}
}

// TestParsePlainFlags: --source plain rejects --elf and a --port out of range, and
// needs --port and/or --dst-host/--dst-ip (the full rules: plain_ebpf_config_test.go);
// --source tls (explicit or the default) rejects --port as plain-only. There is no
// --protocol flag (the http1 mode was removed: it bypassed the adapter, and so
// Authorization stripping): the plain source is always ecapture tcp -> adapter ->
// sinks.
func TestParsePlainFlags(t *testing.T) {
	valid := []struct {
		name string
		args []string
		want Config
	}{
		{
			name: "plain minimal",
			args: []string{"--source", "plain", "--port", "8080", "--output", "file:///tmp/req.gor"},
			want: Config{Source: "plain", PlainPort: 8080},
		},
	}
	for _, c := range valid {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParseArgs(c.args)
			if err != nil {
				t.Fatalf("ParseArgs: %v", err)
			}
			if cfg.Source != c.want.Source || cfg.PlainPort != c.want.PlainPort {
				t.Errorf("got Source=%q PlainPort=%d, want Source=%q PlainPort=%d",
					cfg.Source, cfg.PlainPort, c.want.Source, c.want.PlainPort)
			}
			if cfg.DstHost != "" || len(cfg.DstIPs) != 0 {
				t.Errorf("plain source: got DstHost=%q DstIPs=%v, want both empty", cfg.DstHost, cfg.DstIPs)
			}
		})
	}

	invalid := []struct {
		name string
		args []string
	}{
		{"plain without --port or --dst-*", []string{"--source", "plain", "--output", "file:///tmp/req.gor"}},
		{"plain with --port out of range", []string{"--source", "plain", "--port", "0", "--output", "file:///tmp/req.gor"}},
		{"plain with --port too large", []string{"--source", "plain", "--port", "70000", "--output", "file:///tmp/req.gor"}},
		{"plain with --elf", []string{"--source", "plain", "--port", "8080", "--elf", "/proc/1/exe", "--output", "file:///tmp/req.gor"}},
		{"plain with --protocol (removed flag)", []string{"--source", "plain", "--port", "8080", "--protocol", "auto", "--output", "file:///tmp/req.gor"}},
		{"bad --source", []string{"--source", "bogus", "--dst-host", "example.com", "--output", "file:///tmp/req.gor"}},
		{"tls with --port", []string{"--dst-host", "example.com", "--port", "8080", "--output", "file:///tmp/req.gor"}},
		// --gor-port is gone with gor B.
		{"removed --gor-port", []string{"--source", "plain", "--port", "8080", "--gor-port", "9002", "--output", "file:///tmp/req.gor"}},
	}
	for _, c := range invalid {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseArgs(c.args); err == nil {
				t.Errorf("ParseArgs(%v): expected error", c.args)
			}
		})
	}
}

// --help/-h must not be a config error: ParseArgs returns ErrHelp carrying the usage
// text (usage lines plus every flag with its default) for the caller to print.
func TestParseArgsHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h", "-help"} {
		_, err := ParseArgs([]string{arg})
		if !errors.Is(err, ErrHelp) {
			t.Fatalf("ParseArgs(%q) err = %v, want ErrHelp", arg, err)
		}
		var he *HelpError
		if !errors.As(err, &he) {
			t.Fatalf("ParseArgs(%q) err %T is not a *HelpError", arg, err)
		}
		for _, want := range []string{
			"tcap [flags] --output <url> [--output <url>...]",
			"tcap validate [--bodies json|none] <file>...",
			"-dst-host",
			"-source string",
			`(default "tls")`,
			"-cpu-limit float",
			"(default 0.5)",
			"-port int",
			"-output value",
			"-format string",
			"-jsonl-body string",
			"-strip-header value",
			"Output sinks:",
		} {
			if !strings.Contains(he.Usage, want) {
				t.Errorf("ParseArgs(%q) usage missing %q:\n%s", arg, want, he.Usage)
			}
		}
	}
}

// The help text ends with the generated sink help and a pointer to the README.
func TestParseArgsHelpEndsWithSinkHelp(t *testing.T) {
	_, err := ParseArgs([]string{"--help"})
	var he *HelpError
	if !errors.As(err, &he) {
		t.Fatalf("ParseArgs(--help) err = %v, want a *HelpError", err)
	}
	// The protocol block (adapter.DecoderHelpText) follows them; see TestParseArgsProtoFlag.
	want := sink.HelpText(sink.Options{}) + "\n" + readmeSinksPointer + "\n\n" + adapter.DecoderHelpText()
	if !strings.HasSuffix(he.Usage, want) {
		t.Errorf("usage does not end with the sink help, README pointer and protocol block:\n%s", he.Usage)
	}
	// The format line's default follows --format.
	_, err = ParseArgs([]string{"--format", "jsonl", "--help"})
	if !errors.As(err, &he) || !strings.Contains(he.Usage, "(default jsonl)") {
		t.Errorf("--format jsonl --help: usage lacks %q (err %v)", "(default jsonl)", err)
	}
}

// gor output flags after "--" were replaced by --output: a bare "--" anywhere is a
// config error naming the replacement.
func TestParseArgsRejectsDoubleDash(t *testing.T) {
	const want = "-- is no longer accepted; gor output flags were replaced by --output <url> (see --help)"
	for _, args := range [][]string{
		{"--dst-host", "example.com", "--", "--output-file", "/tmp/req.gor"},
		{"--dst-host", "example.com", "--output", "file:///tmp/req.gor", "--"},
		{"--", "--dst-host", "example.com"},
	} {
		_, err := ParseArgs(args)
		if err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", args, err, want)
		}
	}
}

func TestParseArgsRequiresOutput(t *testing.T) {
	const want = `at least one --output is required (see "Output sinks" in --help)`
	for _, args := range [][]string{
		{"--dst-host", "example.com"},
		{"--source", "plain", "--port", "8080"},
	} {
		_, err := ParseArgs(args)
		if err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", args, err, want)
		}
	}
}

// --format sets the default encoder of every output; ?format= overrides it per output.
func TestParseArgsOutputsParsedAndFormatApplied(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-host", "example.com", "--format", "jsonl", "--jsonl-body", "base64",
		"--output", "file:///x.gor",
		"--output", "file:///y.jsonl?format=gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if cfg.Format != "jsonl" || cfg.JSONLBody != "base64" {
		t.Errorf("Format=%q JSONLBody=%q, want jsonl, base64", cfg.Format, cfg.JSONLBody)
	}
	if len(cfg.Outputs) != 2 {
		t.Fatalf("Outputs: got %d, want 2: %v", len(cfg.Outputs), cfg.Outputs)
	}
	for i, want := range []struct{ raw, path, format string }{
		{"file:///x.gor", "/x.gor", "jsonl"},
		{"file:///y.jsonl?format=gor", "/y.jsonl", "gor"},
	} {
		u := cfg.Outputs[i]
		if u.String() != want.raw || u.Scheme != "file" || u.Path != want.path || u.Format != want.format {
			t.Errorf("Outputs[%d] = %s scheme=%s path=%s format=%s, want %s file %s %s",
				i, u, u.Scheme, u.Path, u.Format, want.raw, want.path, want.format)
		}
	}
	if got, want := cfg.SinkOptions(), (sink.Options{Format: "jsonl", JSONLBody: "base64"}); got != want {
		t.Errorf("SinkOptions() = %+v, want %+v", got, want)
	}
}

// An --output the sink registry rejects is a config error, with the registry's own
// text.
func TestParseArgsOutputErrorVerbatim(t *testing.T) {
	for _, raw := range []string{"/tmp/req.gor", "file:///dev/stdout", "bogus://x", "file:///tmp/x.gor?nope=1"} {
		_, wantErr := sink.ParseOutput(raw, sink.Options{})
		if wantErr == nil {
			t.Fatalf("sink.ParseOutput(%q) accepted it; pick a rejected URL", raw)
		}
		_, err := ParseArgs([]string{"--dst-host", "example.com", "--output", raw})
		if err == nil || err.Error() != wantErr.Error() {
			t.Errorf("--output %q: err = %v, want %q", raw, err, wantErr)
		}
	}
}

func TestParseArgsRejectsBadFormatAndJSONLBody(t *testing.T) {
	cases := []struct {
		flag, value, want string
	}{
		// Every registered encoder, the test-only one included (sorted).
		{"--format", "xml", `--format must be one of gor, jsonl, testfmt, got "xml"`},
		{"--jsonl-body", "hex", `--jsonl-body must be one of auto, utf8, base64, got "hex"`},
	}
	for _, c := range cases {
		_, err := ParseArgs([]string{"--dst-host", "example.com", c.flag, c.value, "--output", "file:///tmp/req.gor"})
		if err == nil || err.Error() != c.want {
			t.Errorf("%s %s: err = %v, want %q", c.flag, c.value, err, c.want)
		}
	}
}

// A stdout output would put captured request data in the container logs: refused
// with the shared refusal text unless --allow-stdout-output.
func TestParseArgsStdoutOutputNeedsAllow(t *testing.T) {
	_, err := ParseArgs([]string{"--dst-host", "example.com", "--output", "stdout"})
	if err == nil || err.Error() != sink.StdoutRefusal {
		t.Errorf("--output stdout: err = %v, want %q", err, sink.StdoutRefusal)
	}
	cfg, err := ParseArgs([]string{"--dst-host", "example.com", "--allow-stdout-output", "--output", "stdout"})
	if err != nil {
		t.Fatalf("--allow-stdout-output --output stdout: %v", err)
	}
	if !cfg.AllowStdoutOutput || !cfg.SinkOptions().AllowStdout || len(cfg.Outputs) != 1 || cfg.Outputs[0].Scheme != "stdout" {
		t.Errorf("got AllowStdoutOutput=%v Outputs=%v", cfg.AllowStdoutOutput, cfg.Outputs)
	}
}

// --strip-header adds to the adapter's default credential-header list, never replaces
// it; Config.StripHeaders is the full effective list, lowercased and deduplicated. A
// name that is not an HTTP token is a flag error (exit 2).
func TestParseArgsStripHeaderAddsNotReplaces(t *testing.T) {
	base := []string{"--dst-host", "example.com", "--output", "file:///tmp/req.gor"}
	defaults := []string{"authorization", "proxy-authorization", "x-amz-security-token"}

	cfg, err := ParseArgs(base)
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	if !reflect.DeepEqual(cfg.StripHeaders, defaults) {
		t.Errorf("no --strip-header: StripHeaders = %v, want %v", cfg.StripHeaders, defaults)
	}

	cfg, err = ParseArgs(append(base,
		"--strip-header", "x-api-key",
		"--strip-header", "X-Api-Key",
		"--strip-header", "Authorization",
		"--strip-header", "X-Custom_Token.v2",
	))
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	want := append(append([]string{}, defaults...), "x-api-key", "x-custom_token.v2")
	if !reflect.DeepEqual(cfg.StripHeaders, want) {
		t.Errorf("StripHeaders = %v, want %v", cfg.StripHeaders, want)
	}

	for _, bad := range []string{"bad header", "", "x-api-key:", "x\"y", "naïve"} {
		_, err := ParseArgs(append(base, "--strip-header", bad))
		if err == nil {
			t.Errorf("--strip-header %q: ParseArgs succeeded, want an error", bad)
			continue
		}
		if want := fmt.Sprintf("invalid --strip-header %q", bad); err.Error() != want {
			t.Errorf("--strip-header %q: err = %q, want %q", bad, err, want)
		}
	}
}

// resyncDrops (Stats.ResyncDrops: chunks dropped at protocol detection and at every
// HTTP/1.1 or HTTP/2 resync) is on the stats line: on the HTTP/1.1 plain source it
// is the only counter that moves when ecapture tcp loses a read.
func TestStatsLineHasResyncDrops(t *testing.T) {
	line := statsLine("source=plain direction=read", adapter.Stats{Emitted: 3, ResyncDrops: 7}, 0, 0, "1.0%", "8MiB")
	if !strings.Contains(line, " resyncDrops=7 ") {
		t.Errorf("stats line lacks resyncDrops=7: %s", line)
	}
	if !strings.HasPrefix(line, "tcap: stats source=plain direction=read emitted=3 ") || !strings.HasSuffix(line, " cpu=1.0% mem=8MiB\n") {
		t.Errorf("stats line shape changed: %s", line)
	}
}

// testFormatEncoder is a test-only encoder registered from this package: --format
// must accept any registered encoder, not a hard-coded list.
type testFormatEncoder struct{}

func (testFormatEncoder) Name() string                         { return "testfmt" }
func (testFormatEncoder) Encode(record.Record) ([]byte, error) { return nil, nil }

func init() { sink.RegisterEncoder(testFormatEncoder{}) }

func TestParseArgsFormatAcceptsRegisteredEncoder(t *testing.T) {
	cfg, err := ParseArgs([]string{"--dst-host", "example.com", "--format", "testfmt", "--output", "file:///tmp/req.out"})
	if err != nil {
		t.Fatalf("--format testfmt: %v", err)
	}
	if cfg.Format != "testfmt" || len(cfg.Outputs) != 1 || cfg.Outputs[0].Format != "testfmt" {
		t.Errorf("Format = %q, Outputs = %v; want testfmt for both", cfg.Format, cfg.Outputs)
	}
}

// --allow-authority is repeatable; each value is normalised like --dst-host (scheme and
// path stripped, port dropped, lowercased), and a duplicate or a value equal to
// --dst-host is dropped silently.
func TestParseArgsAllowAuthorityRepeatable(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-host", "a.example",
		"--allow-authority", "B.Example:8443",
		"--allow-authority", "https://c.example/some/path",
		"--allow-authority", "A.example",
		"--allow-authority", "b.example",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	want := []string{"b.example", "c.example"}
	if !reflect.DeepEqual(cfg.AllowAuthorities, want) {
		t.Errorf("AllowAuthorities = %v, want %v", cfg.AllowAuthorities, want)
	}
	if cfg.DstHost != "a.example" || cfg.DstPort != 443 {
		t.Errorf("DstHost/DstPort = %s:%d, want a.example:443", cfg.DstHost, cfg.DstPort)
	}

	cfg, err = ParseArgs([]string{"--dst-host", "a.example", "--output", "file:///tmp/req.gor"})
	if err != nil {
		t.Fatalf("ParseArgs without --allow-authority: %v", err)
	}
	if len(cfg.AllowAuthorities) != 0 {
		t.Errorf("no --allow-authority: AllowAuthorities = %v, want empty", cfg.AllowAuthorities)
	}
}

func TestParseArgsAllowAuthorityPlainRejected(t *testing.T) {
	_, err := ParseArgs([]string{
		"--source", "plain",
		"--dst-host", "svc:7070",
		"--allow-authority", "b.example",
		"--output", "file:///tmp/req.gor",
	})
	const want = "--allow-authority applies to the TLS source only (the plain source filters the destination in the kernel)"
	if err == nil || err.Error() != want {
		t.Fatalf("ParseArgs err = %v, want %q", err, want)
	}
}

func TestParseArgsAllowAuthorityNeedsDstHost(t *testing.T) {
	_, err := ParseArgs([]string{
		"--dst-ip", "10.0.0.1:443",
		"--allow-authority", "b.example",
		"--output", "file:///tmp/req.gor",
	})
	const want = "--allow-authority needs --dst-host: the authority guard is off with --dst-ip alone"
	if err == nil || err.Error() != want {
		t.Fatalf("ParseArgs err = %v, want %q", err, want)
	}
}

func TestParseArgsAllowAuthorityInvalid(t *testing.T) {
	for _, v := range []string{"", "https://", ":443", "b.example:notaport"} {
		_, err := ParseArgs([]string{
			"--dst-host", "a.example",
			"--allow-authority", v,
			"--output", "file:///tmp/req.gor",
		})
		if err == nil {
			t.Errorf("--allow-authority %q: ParseArgs succeeded, want a config error", v)
			continue
		}
		if prefix := fmt.Sprintf("--allow-authority %q: ", v); !strings.HasPrefix(err.Error(), prefix) {
			t.Errorf("--allow-authority %q: err = %q, want prefix %q", v, err, prefix)
		}
	}
}

func TestParseArgsAllowAuthorityHelp(t *testing.T) {
	_, err := ParseArgs([]string{"--help"})
	var he *HelpError
	if !errors.As(err, &he) {
		t.Fatalf("ParseArgs(--help) err = %v, want a *HelpError", err)
	}
	const want = "also accept this request Host/:authority on the TLS source, for front doors where the connect host differs from :authority (repeatable; adds to --dst-host)"
	if !strings.Contains(he.Usage, "-allow-authority value") || !strings.Contains(he.Usage, want) {
		t.Errorf("usage missing the --allow-authority flag or its help text")
	}
}

// AllowAuthorities reaches the adapter's Config next to DstHost/DstPort on the TLS
// source; the plain source has no authority guard.
func TestAdapterConfigCarriesAllowAuthorities(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--dst-host", "a.example",
		"--allow-authority", "b.example",
		"--output", "file:///tmp/req.gor",
	})
	if err != nil {
		t.Fatalf("ParseArgs: %v", err)
	}
	ac := ecaptureAdapterConfig(cfg)
	if ac.DstHost != "a.example" || ac.DstPort != 443 {
		t.Errorf("adapter DstHost/DstPort = %s:%d, want a.example:443", ac.DstHost, ac.DstPort)
	}
	if !reflect.DeepEqual(ac.AllowAuthorities, []string{"b.example"}) {
		t.Errorf("adapter AllowAuthorities = %v, want [b.example]", ac.AllowAuthorities)
	}

	plain := cfg
	plain.Source = sourcePlain
	if ac := ecaptureAdapterConfig(plain); ac.DstHost != "" || len(ac.AllowAuthorities) != 0 {
		t.Errorf("plain adapter config: DstHost=%q AllowAuthorities=%v, want both empty", ac.DstHost, ac.AllowAuthorities)
	}
}

// TestPeerProcFSFallsBackToProcFS: a Config built without ParseArgs (PeerProcFS unset)
// keeps the peer-ownership check on ProcFS, as before PeerProcFS existed; a set
// PeerProcFS wins.
func TestPeerProcFSFallsBackToProcFS(t *testing.T) {
	c := Config{ProcFS: "/fake/proc"}
	if got := c.peerProcFS(); got != "/fake/proc" {
		t.Errorf("unset PeerProcFS: peerProcFS() = %q, want %q", got, "/fake/proc")
	}
	c.PeerProcFS = "/proc"
	if got := c.peerProcFS(); got != "/proc" {
		t.Errorf("set PeerProcFS: peerProcFS() = %q, want %q", got, "/proc")
	}
}
