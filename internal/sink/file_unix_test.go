//go:build unix

package sink_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// openWithin opens raw and returns OpenAll's error, failing the test if Open blocks
// (opening a FIFO for writing blocks until a reader appears). unblock is opened for
// reading on timeout, so a stuck open returns and no goroutine leaks.
func openWithin(t *testing.T, raw, unblock string) error {
	t.Helper()
	u, err := sink.ParseOutput(raw, sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
		if err == nil {
			_ = s.Close(context.Background())
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		if r, err := os.OpenFile(unblock, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			defer r.Close()
		}
		<-done
		t.Fatal("Open blocked on a FIFO for 5s")
		return nil
	}
}

// TestFileRefusesNonRegularTarget: whatever the path, the sink writes only to regular
// files, so a FIFO, or a symlink to one, outside /dev is refused at Open; so is a
// regular file that is the process's own stdout.
func TestFileRefusesNonRegularTarget(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.gor")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("Mkfifo: %v", err)
	}
	chunk := filepath.Join(dir, "pipe_0.gor") // named like file://.../pipe.gor's first chunk
	if err := syscall.Mkfifo(chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.gor")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ raw, unblock string }{
		{"file://" + fifo + "?append=1", fifo},
		{"file://" + link + "?append=1", fifo},
	} {
		err := openWithin(t, tc.raw, tc.unblock)
		if err == nil || !strings.HasPrefix(err.Error(), "sink file: ") || !strings.Contains(err.Error(), "is not a regular file") {
			t.Errorf("Open(%s): error %v, want a not-a-regular-file refusal", filepath.Base(tc.raw), err)
		}
	}

	// Without append an existing chunk is never reopened (numbering continues after
	// it), so a FIFO named like a chunk is skipped, not opened.
	if err := openWithin(t, "file://"+filepath.Join(dir, "pipe.gor"), chunk); err != nil {
		t.Errorf("Open(pipe.gor) beside a FIFO pipe_0.gor: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "pipe_1.gor")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("pipe_1.gor: %v, want a new regular chunk after the FIFO", err)
	}

	// stdout redirected to a regular file, reached through a symlink.
	out := filepath.Join(dir, "stdout.log")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	outLink := filepath.Join(dir, "out.gor")
	if err := os.Symlink(out, outLink); err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = f
	err = openWithin(t, "file://"+outLink+"?append=1", out)
	os.Stdout = orig
	if err == nil || !strings.Contains(err.Error(), "is the process's stdout or stderr") {
		t.Errorf("Open(symlink to stdout's file): error %v, want the stdout refusal", err)
	}
}
