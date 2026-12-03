package main

import (
	"bytes"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// A hangup (e.g. a dropped `kubectl debug -it` session) must also run the ordered
// shutdown, not kill the supervisor outright.
func TestStopSignalsIncludeSIGHUP(t *testing.T) {
	for _, want := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		found := false
		for _, s := range stopSignals {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("stopSignals %v missing %v", stopSignals, want)
		}
	}
}

// `tcap --help`/`-h` prints usage and flag defaults to stdout and exits 0.
func TestRunHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{arg}, &stdout, &stderr); code != 0 {
			t.Errorf("run(%q) = %d, want 0 (stderr %q)", arg, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "tcap [flags] --output <url> [--output <url>...]") ||
			!strings.Contains(stdout.String(), "-dst-host") {
			t.Errorf("run(%q) stdout lacks usage/flags:\n%s", arg, stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("run(%q) stderr = %q, want empty", arg, stderr.String())
		}
	}
}

// `tcap validate --help`/`-h` prints validate's usage to stdout and exits 0, instead
// of treating the flag as a file name.
func TestValidateHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"validate", arg}, &stdout, &stderr); code != 0 {
			t.Errorf("validate %q = %d, want 0 (stderr %q)", arg, code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "tcap validate [--bodies json|none] <file>...") ||
			!strings.Contains(out, "--bodies") || strings.Contains(out, "Records:") {
			t.Errorf("validate %q stdout is not the usage text:\n%s", arg, out)
		}
		if stderr.Len() != 0 {
			t.Errorf("validate %q stderr = %q, want empty", arg, stderr.String())
		}
	}
}

// `tcap --help` lists every registered sink (file, stdout, kafka) with its parameters,
// generated from the drivers' own declarations.
func TestHelpListsRegisteredSinks(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--help) = %d, want 0 (stderr %q)", code, stderr.String())
	}
	out := stdout.String()
	seen := map[string]bool{}
	for _, d := range sink.Drivers() {
		seen[d.Scheme()] = true
		if !strings.Contains(out, d.Scheme()) {
			t.Errorf("help lacks sink %q", d.Scheme())
		}
		for _, p := range d.Params() {
			if !strings.Contains(out, "      "+p.Name+" ") {
				t.Errorf("help lacks sink %s's parameter %q", d.Scheme(), p.Name)
			}
		}
	}
	for _, want := range []string{"file", "stdout", "kafka"} {
		if !seen[want] {
			t.Errorf("sink %q is not registered", want)
		}
	}
	if !strings.Contains(out, "Output sinks:") || !strings.Contains(out, `"Output sinks" in README.md`) {
		t.Errorf("help lacks the sink section or its README pointer:\n%s", out)
	}
}

// `tcap --help` documents the plain source's one engine (ecapture tcp and its kernel
// floor) and no longer offers the removed gor engine's flags.
func TestHelpDescribesPlainSource(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--help) = %d, want 0 (stderr %q)", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"-source string", "ecapture tcp", "tcp_sendmsg/tcp_recvmsg", "Linux >= 5.5 with BTF"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q:\n%s", want, out)
		}
	}
	for _, gone := range []string{"plain-engine", "plain-relay-port", "gor (legacy"} {
		if strings.Contains(out, gone) {
			t.Errorf("help still mentions %q:\n%s", gone, out)
		}
	}
}

// The removed gor-engine flags are config errors: exit 2, the flag package's own
// "flag provided but not defined" text.
func TestRemovedPlainFlagsExitTwo(t *testing.T) {
	for _, c := range []struct{ flag, value string }{{"--plain-engine", "ebpf"}, {"--plain-engine", "gor"}, {"--plain-relay-port", "28021"}} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"--source", "plain", "--port", "6060", c.flag, c.value, "--output", "file:///tmp/req.gor"}, &stdout, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), "flag provided but not defined: -"+strings.TrimPrefix(c.flag, "--")) {
			t.Errorf("%s %s: exit %d, stderr %q; want exit 2 and \"flag provided but not defined\"", c.flag, c.value, code, stderr.String())
		}
	}
}

// No binary links the deleted plain reader: `go list -deps` of both commands names no
// internal/plain package.
func TestNoPlainPackageImported(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not in PATH")
	}
	for _, pkg := range []string{".", "../tcap-decode"} {
		out, err := exec.Command(goBin, "list", "-deps", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
		}
		for _, dep := range strings.Fields(string(out)) {
			if strings.HasSuffix(dep, "/internal/plain") {
				t.Errorf("go list -deps %s: %s is still imported", pkg, dep)
			}
		}
	}
}
