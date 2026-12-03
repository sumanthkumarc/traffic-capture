package sink

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// StdoutRefusal is the error text for a stdout output without permission (the
// supervisor's --allow-stdout-output). The supervisor reuses it, so the two cannot drift.
const StdoutRefusal = "--output stdout would send captured request data to container logs; pass --allow-stdout-output to override (check your data-classification policy first)"

// Stdout writes records to the process's standard output, each one flushed as soon
// as it is written so it can be tailed. It is spelled "stdout" or "stdout://", in any
// case, takes no host, path or parameter, and is refused unless Options.AllowStdout:
// in a container, stdout is the log stream, and captured requests would land in it.
type Stdout struct{}

func init() { RegisterDriver(Stdout{}) }

// Scheme implements Driver.
func (Stdout) Scheme() string { return "stdout" }

// Usage implements Usager.
func (Stdout) Usage() string {
	return "stdout  (only with --allow-stdout-output: records go to the container's logs)"
}

// Params implements Driver: stdout has none.
func (Stdout) Params() []ParamSpec { return nil }

// CheckURL implements URLChecker.
func (Stdout) CheckURL(u OutputURL, opts Options) error {
	if len(u.Hosts) > 0 || u.Path != "" {
		return errors.New("sink stdout: takes no host or path")
	}
	if !opts.AllowStdout {
		return errors.New(StdoutRefusal)
	}
	return nil
}

// Open implements Driver. The sink writes to os.Stdout as it is at Open.
func (d Stdout) Open(_ context.Context, u OutputURL, enc Encoder, opts Options) (Sink, error) {
	if err := d.CheckURL(u, opts); err != nil {
		return nil, err
	}
	return &stdoutSink{enc: enc, w: bufio.NewWriter(os.Stdout)}, nil
}

// stdoutMu serialises every stdout sink's writes, so two stdout outputs never
// interleave inside a record.
var stdoutMu sync.Mutex

type stdoutSink struct {
	enc Encoder
	w   *bufio.Writer // guarded by stdoutMu
}

// Write implements Sink: it writes r's encoding and flushes it.
func (s *stdoutSink) Write(_ context.Context, r record.Record) error {
	b, err := s.enc.Encode(r)
	if err != nil {
		return err
	}
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	if _, err := s.w.Write(b); err != nil {
		return fmt.Errorf("sink stdout: %w", err)
	}
	if err := s.w.Flush(); err != nil {
		return fmt.Errorf("sink stdout: %w", err)
	}
	return nil
}

// Close implements Sink: it flushes, and leaves os.Stdout open.
func (s *stdoutSink) Close(context.Context) error {
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	if err := s.w.Flush(); err != nil {
		return fmt.Errorf("sink stdout: %w", err)
	}
	return nil
}
