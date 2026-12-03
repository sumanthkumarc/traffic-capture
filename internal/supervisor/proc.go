package supervisor

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// ring is a fixed-capacity FIFO of the last N lines, used to show a dead child's
// recent output.
type ring struct {
	mu    sync.Mutex
	lines []string
}

func newRing() *ring { return &ring{} }

func (r *ring) add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
	if len(r.lines) > ringSize {
		r.lines = r.lines[len(r.lines)-ringSize:]
	}
}

func (r *ring) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

// lineWriter is an io.Writer that splits whatever is written into lines, forwarding
// each complete one to out as "[name] <line>" and recording it into ring. Assigning
// the very same *lineWriter to both a command's Stdout and Stderr is safe and
// deliberate: os/exec guarantees at most one goroutine at a time calls Write on a
// writer shared that way, and it keeps the two streams interleaved in arrival order
// (as a terminal would show them) instead of forwarding them as two disjoint halves.
//
// Using cmd.Stdout/cmd.Stderr (rather than cmd.StdoutPipe/StderrPipe, which this
// package used to use) matters beyond style: os/exec only runs its own internal copy
// goroutine, and documents that Cmd.Wait does not return until that goroutine has
// finished draining the pipe. The StdoutPipe/StderrPipe form instead hands the raw
// pipe to the caller, and its docs warn that Wait closes the pipe as soon as the
// child exits -- racing a caller-owned reader goroutine that hasn't finished draining
// it yet, and silently truncating whatever it hadn't read. Flush (called once Wait
// has returned, so no further Write can be in flight) emits any trailing partial line
// that never got a newline, so output isn't lost just because the child didn't end
// its last line.
type lineWriter struct {
	name string
	out  *safeWriter
	ring *ring

	mu  sync.Mutex
	buf []byte
}

func newLineWriter(name string, out *safeWriter, ring *ring) *lineWriter {
	return &lineWriter{name: name, out: out, ring: ring}
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.emitLocked(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
	return len(p), nil
}

func (w *lineWriter) emitLocked(line string) {
	w.out.Printf("[%s] %s\n", w.name, line)
	w.ring.add(line)
}

// Flush emits a trailing partial line (one with no final newline), if any. Call only
// once the writer is guaranteed to see no further writes (e.g. after Cmd.Wait has
// returned).
func (w *lineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emitLocked(string(w.buf))
		w.buf = nil
	}
}

// procWaiter runs cmd.Wait in the background and latches the result behind a closed
// channel, so Done() can be observed any number of times from any number of
// goroutines (unlike a plain one-shot result channel). If flush is non-nil, it is
// flushed only after Wait returns, once no more output can arrive.
type procWaiter struct {
	done chan struct{}
	err  error
}

func waitFor(cmd *exec.Cmd, flush *lineWriter) *procWaiter {
	w := &procWaiter{done: make(chan struct{})}
	go func() {
		w.err = cmd.Wait()
		if flush != nil {
			flush.Flush()
		}
		close(w.done)
	}()
	return w
}

func (w *procWaiter) Done() <-chan struct{} { return w.done }

// Err returns cmd.Wait's result. Only valid once Done() is closed.
func (w *procWaiter) Err() error { return w.err }

// adapterWaiter mirrors procWaiter for the in-process adapter goroutine, so its exit
// (a sink write error, a scanner error, or ecapture simply closing the connection) is
// observable the same way a child process's exit is, instead of going unnoticed while
// ecapture keeps running and blocks on a connection nobody is draining any more.
type adapterWaiter struct {
	done chan struct{}
	err  error
}

func (w *adapterWaiter) Done() <-chan struct{} { return w.done }
func (w *adapterWaiter) Err() error            { return w.err }

// safeWriter serializes writes to stderr from the several goroutines (child output
// forwarders, ecapture process logs, stats lines) that all target it.
type safeWriter struct {
	mu  sync.Mutex
	dst io.Writer
}

func (w *safeWriter) Printf(format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fmt.Fprintf(w.dst, format, args...)
}

// signalIfRunning signals cmd's process, ignoring the "already gone" case.
func signalIfRunning(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(sig)
}

// waitOrKill waits up to grace for w to finish; past that it SIGKILLs cmd's whole
// process group (every child runs in its own, see sysProcAttr, so anything it spawned
// dies with it) and waits for it to actually exit, so the child is always reaped before
// returning.
func waitOrKill(w *procWaiter, cmd *exec.Cmd, grace time.Duration) {
	if w == nil {
		return
	}
	select {
	case <-w.Done():
		return
	case <-time.After(grace):
	}
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	<-w.Done()
}
