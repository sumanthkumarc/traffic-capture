package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
)

// `tcap --help` ends with the protocol block (after the sinks), listing the built-ins
// and every registered decoder; an unknown --proto exits 2 naming the known values.
func TestHelpListsProtocols(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--help) = %d, want 0 (stderr %q)", code, stderr.String())
	}
	out := stdout.String()
	if !strings.HasSuffix(out, adapter.DecoderHelpText()) {
		t.Errorf("help does not end with DecoderHelpText():\n%s", out)
	}
	sinks, protos := strings.Index(out, "Output sinks:"), strings.Index(out, adapter.DecoderHelpText())
	if sinks < 0 || protos < sinks {
		t.Errorf("help: protocol block (at %d) not after the sinks block (at %d)", protos, sinks)
	}
	block := adapter.DecoderHelpText()
	for _, want := range []string{"--proto", "auto", "h1", "h2"} {
		if !strings.Contains(block, want) {
			t.Errorf("protocol help lacks %q:\n%s", want, block)
		}
	}
	for _, d := range adapter.Decoders() {
		if !strings.Contains(block, d.Name()) {
			t.Errorf("protocol help lacks registered decoder %q", d.Name())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--dst-host", "example.com", "--output", "file:///tmp/x.gor", "--proto", "bogus"}, &stdout, &stderr); code != 2 {
		t.Errorf("run(--proto bogus) = %d, want 2", code)
	}
	for _, want := range []string{"auto", "h1", "h2"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("--proto bogus stderr %q does not name %q", stderr.String(), want)
		}
	}
}
