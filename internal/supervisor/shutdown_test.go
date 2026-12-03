package supervisor

// This file is deliberately `package supervisor` (not `supervisor_test`): it exercises
// session.shutdown's unexported, bounded-wait behaviour directly, through
// runSuperviseLoop (so the exit code is the real one), with fully controlled fakes (a
// `sleep` process standing in for ecapture, a stub Sink, an adapter goroutine
// the test drives) rather than needing real back-pressure or the fake-binary machinery.

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// stubSink is a Sink whose Write blocks until its ctx is done (blockWrite) and whose
// Close blocks until release is closed, ignoring its ctx (release non-nil).
type stubSink struct {
	blockWrite bool
	release    chan struct{}
}

func (s *stubSink) Write(ctx context.Context, _ record.Record) error {
	if s.blockWrite {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (s *stubSink) Close(context.Context) error {
	if s.release != nil {
		<-s.release
	}
	return nil
}

// statsStub is a Sink that implements sink.Statser.
type statsStub struct {
	*stubSink
	n int64
}

func (s statsStub) Stats() sink.SinkStats { return sink.SinkStats{Errors: s.n} }

// startUpstream starts a long `sleep` standing in for ecapture (either source):
// shutdown's signal ends it, as it would the real child.
func startUpstream(t *testing.T) (*exec.Cmd, *procWaiter) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	w := waitFor(cmd, nil)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-w.Done()
	})
	return cmd, w
}

// sessionFor builds a session around upstream and conn (the same on both sources).
func sessionFor(cmd *exec.Cmd, w *procWaiter, conn net.Conn, out *safeWriter) *session {
	return &session{out: out, ecapCmd: cmd, ecapW: w, ecapConn: conn}
}

// stopNow runs runSuperviseLoop with ctx already cancelled, i.e. the operator's stop,
// and returns its exit code and how long it took.
func stopNow(t *testing.T, sess *session, upstreamW *procWaiter) (code int, took time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	done := make(chan int, 1)
	go func() {
		done <- runSuperviseLoop(ctx, Config{}, sess.out, sess,
			childRef{w: upstreamW, ring: newRing(), msgLabel: "upstream", ringLabel: "upstream"},
			sess.adapterW, "adapter", func() {}, func() {})
	}()
	select {
	case code = <-done:
		return code, time.Since(start)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not return")
		return 0, 0
	}
}

// TestShutdownClosesSinksWithinGrace: a sink whose Close never returns cannot hold the
// shutdown past sinkCloseGrace, and the stop exits 1 (records it accepted may not have
// been flushed).
func TestShutdownClosesSinksWithinGrace(t *testing.T) {
	orig := sinkCloseGrace
	sinkCloseGrace = 200 * time.Millisecond
	t.Cleanup(func() { sinkCloseGrace = orig })

	cmd, w := startUpstream(t)
	var buf bytes.Buffer
	stub := &stubSink{release: make(chan struct{})}
	t.Cleanup(func() { close(stub.release) })
	sess := sessionFor(cmd, w, nil, &safeWriter{dst: &buf})
	sess.sinks = stub
	// The adapter drains to EOF once the upstream child is gone.
	sess.adapterW = &adapterWaiter{done: make(chan struct{})}
	go func() {
		<-w.Done()
		close(sess.adapterW.done)
	}()

	code, took := stopNow(t, sess, w)
	if code != 1 {
		t.Errorf("exit %d, want 1; output:\n%s", code, buf.String())
	}
	// The upstream stop takes a few ms; the rest is the bounded Close.
	if took > sinkCloseGrace+2*time.Second {
		t.Errorf("shutdown took %s, want about sinkCloseGrace (%s)", took, sinkCloseGrace)
	}
	if want := "tcap: sink close: not finished within 200ms\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("output missing %q:\n%s", want, buf.String())
	}
}

// TestShutdownCancelsStuckSinkWrite: if the adapter goroutine is still inside a
// Sink.Write once the upstream child is gone (a back-pressured kafka sink waiting for a
// buffer slot), shutdown cancels the sinks' context after the first bounded wait,
// which ends that Write, then closes the sinks; records were dropped, so the stop
// exits 1.
func TestShutdownCancelsStuckSinkWrite(t *testing.T) {
	orig := ecaptureStopGrace
	ecaptureStopGrace = 100 * time.Millisecond
	t.Cleanup(func() { ecaptureStopGrace = orig })

	cmd, w := startUpstream(t)
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	var buf bytes.Buffer
	sinkCtx, cancelSinks := context.WithCancel(context.Background())
	stub := &stubSink{blockWrite: true}
	sess := sessionFor(cmd, w, conn, &safeWriter{dst: &buf})
	sess.sinks = stub
	sess.cancelSinks = cancelSinks

	// The adapter writes through the ctxSink wrapper with context.Background(),
	// exactly as the adapter does; only the wrapper's ctx can end the Write.
	wrapped := ctxSink{Sink: stub, ctx: sinkCtx}
	sess.adapterW = &adapterWaiter{done: make(chan struct{})}
	writing := make(chan struct{})
	go func() {
		close(writing)
		sess.adapterW.err = wrapped.Write(context.Background(), &record.Request{})
		close(sess.adapterW.done)
	}()
	<-writing

	code, _ := stopNow(t, sess, w)
	if code != 1 {
		t.Errorf("exit %d, want 1; output:\n%s", code, buf.String())
	}
	select {
	case <-sess.adapterW.Done():
	default:
		t.Fatalf("shutdown returned with the adapter still stuck in Write")
	}
	if !errors.Is(sess.adapterW.Err(), context.Canceled) {
		t.Errorf("stuck Write returned %v, want context.Canceled", sess.adapterW.Err())
	}
	if want := "tcap: WARNING: the adapter was still running 100ms after the capture stopped; cancelling sink writes and closing its input (records may be lost)\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("output missing %q:\n%s", want, buf.String())
	}
	// The upstream connection was closed too.
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Errorf("upstream connection still open after shutdown")
	}
}

// A clean stop -- adapter drained, every sink closed without error -- exits 0.
func TestShutdownCleanExitsZero(t *testing.T) {
	cmd, w := startUpstream(t)
	var buf bytes.Buffer
	sess := sessionFor(cmd, w, nil, &safeWriter{dst: &buf})
	sess.sinks = &stubSink{}
	sess.adapterW = &adapterWaiter{done: make(chan struct{})}
	go func() {
		<-w.Done()
		close(sess.adapterW.done)
	}()
	if code, _ := stopNow(t, sess, w); code != 0 {
		t.Errorf("exit %d, want 0; output:\n%s", code, buf.String())
	}
}

// sinkErrors sums Stats().Errors when the opened outputs expose them, else 0.
func TestSinkErrorsCount(t *testing.T) {
	if got := sinkErrors(&stubSink{}); got != 0 {
		t.Errorf("sinkErrors(no Stats) = %d, want 0", got)
	}
	if got := sinkErrors(statsStub{stubSink: &stubSink{}, n: 4}); got != 4 {
		t.Errorf("sinkErrors(Stats 4) = %d, want 4", got)
	}
	if got := sinkErrors(nil); got != 0 {
		t.Errorf("sinkErrors(nil) = %d, want 0", got)
	}
}
