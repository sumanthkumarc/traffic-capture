package sink_test

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// TestStdoutNeedsAllow: every spelling of the stdout output is refused, with the
// supervisor's --allow-stdout-output message, unless Options.AllowStdout is set.
func TestStdoutNeedsAllow(t *testing.T) {
	// The supervisor's exact text today (internal/supervisor/config.go); the constant
	// must not drift from it.
	const want = "--output stdout would send captured request data to container logs; pass --allow-stdout-output to override (check your data-classification policy first)"
	if sink.StdoutRefusal != want {
		t.Fatalf("StdoutRefusal = %q, want %q", sink.StdoutRefusal, want)
	}
	for _, raw := range []string{"stdout", "STDOUT", "stdout://", "Stdout://", "stdout:", "stdout?format=gor"} {
		_, err := sink.ParseOutput(raw, sink.Options{})
		if err == nil || err.Error() != want {
			t.Errorf("ParseOutput(%q) without AllowStdout: error %v, want the refusal", raw, err)
		}
		u, err := sink.ParseOutput(raw, sink.Options{AllowStdout: true})
		if err != nil {
			t.Errorf("ParseOutput(%q) with AllowStdout: %v", raw, err)
			continue
		}
		if u.Scheme != "stdout" || u.Raw != raw || u.Path != "" || len(u.Hosts) != 0 {
			t.Errorf("ParseOutput(%q) = %+v", raw, u)
		}
	}
	// OpenAll refuses too, for an OutputURL built without ParseOutput.
	u := sink.OutputURL{Scheme: "stdout", Format: "gor"}
	if _, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{}); err == nil || err.Error() != want {
		t.Errorf("OpenAll without AllowStdout: error %v, want the refusal", err)
	}
	// stdout takes no host, path or parameter.
	allow := sink.Options{AllowStdout: true}
	for _, raw := range []string{"stdout://host", "stdout:///x", "stdout:/x", "stdout:x"} {
		if _, err := sink.ParseOutput(raw, allow); err == nil || err.Error() != "sink stdout: takes no host or path" {
			t.Errorf("ParseOutput(%q): error %v, want the no-host-or-path error", raw, err)
		}
	}
	if _, err := sink.ParseOutput("stdout?append=1", allow); err == nil || err.Error() != "sink stdout: unknown parameter append" {
		t.Errorf("ParseOutput(stdout?append=1): error %v", err)
	}
}

// TestStdoutWritesEncoderOutput: records reach the process's stdout encoded, each one
// flushed as soon as it is written (operators tail it).
func TestStdoutWritesEncoderOutput(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	orig := os.Stdout
	os.Stdout = pw
	defer func() { os.Stdout = orig }()

	u, err := sink.ParseOutput("stdout", sink.Options{AllowStdout: true})
	if err != nil {
		t.Fatal(err)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{AllowStdout: true})
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = orig // the sink took the pipe at Open

	reqs, _ := encodedRequests(3)
	for i, r := range reqs {
		want, err := sink.Gor{}.Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write(context.Background(), r); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
		// Without a per-record flush the bytes sit in the buffer and this read times out.
		if err := pr.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(pr, got); err != nil {
			t.Fatalf("record %d not on stdout after Write: %v", i, err)
		}
		if string(got) != string(want) {
			t.Fatalf("record %d: stdout bytes differ from the encoder's output (%d bytes)", i, len(got))
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close leaves the process's stdout open.
	if _, err := pw.Write([]byte("x")); err != nil {
		t.Fatalf("stdout closed by Close: %v", err)
	}
	pw.Close()
}

func TestHelpTextListsFileAndStdoutParams(t *testing.T) {
	h := sink.HelpText(sink.Options{})
	for _, want := range []string{"file:///abs/path.gor", "append", "size-limit", "queue-limit", "flush-interval",
		"default 32MB", "default 1s", "\n  stdout ", "--allow-stdout-output"} {
		if !strings.Contains(h, want) {
			t.Errorf("HelpText lacks %q:\n%s", want, h)
		}
	}
}
