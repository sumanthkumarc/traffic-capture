// Package sink is tcap's output layer: where captured requests go, and in what format.
//
// An output is a URL whose scheme selects a Driver (a destination type) and whose
// query parameters configure it. Each Driver declares its own parameters as a
// []ParamSpec and registers itself from its own file's init with RegisterDriver;
// formats are Encoders, registered the same way with RegisterEncoder. ParseOutput
// checks a URL against the selected driver's ParamSpecs only, so one driver's
// required parameters never constrain another's, and HelpText describes every
// registered driver from the same declarations. Adding a driver or a format needs no
// change to this package's registry.
//
// Every driver also accepts the reserved parameter "format", naming the Encoder its
// records are written with (Options.Format, then "gor", when absent).
package sink

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// ParamSpec declares one query parameter a Driver accepts.
type ParamSpec struct {
	Name     string // query-parameter name, e.g. "acks"
	Required bool   // enforced only when this driver's scheme is selected
	// Env, if set, makes the parameter a secret: its value comes only from this
	// environment variable, and giving it in the URL is an error.
	Env      string
	Help     string               // one line for HelpText
	Enum     []string             // allowed values, if non-empty
	Validate func(v string) error // extra check on a given value, if non-nil
}

// Options are supervisor-level defaults that apply to every output.
type Options struct {
	Format      string // encoder for outputs without ?format=; "" means "gor"
	JSONLBody   string // default body rendering for the jsonl format
	AllowStdout bool   // whether a stdout output is permitted
}

// OutputURL is a parsed, validated output.
type OutputURL struct {
	Raw    string   // as given; holds no Env parameter and no userinfo (ParseOutput rejects both)
	Scheme string   // lower-cased
	Path   string   // the URL path, unescaped; meaning is driver-defined (file path, topic, ...)
	Hosts  []string // the comma-separated authority, for network drivers (host:port each)
	Format string   // resolved encoder name: ?format= or Options.Format or "gor"
	// Params holds every given (non-empty) parameter, validated against the driver's
	// ParamSpecs, including Env parameters read from the environment. It can hold
	// secrets: never log it.
	Params map[string]string
}

// String returns Raw, so formatting an OutputURL never prints Env secrets from Params
// or URL credentials (ParseOutput rejects userinfo).
func (u OutputURL) String() string { return u.Raw }

// Driver is one destination type, selected by its URL scheme.
type Driver interface {
	Scheme() string
	Params() []ParamSpec
	// Open creates a Sink for u (already validated against Params) that writes
	// records encoded with enc.
	Open(ctx context.Context, u OutputURL, enc Encoder, opts Options) (Sink, error)
}

// Usager is optionally implemented by a Driver to give HelpText a URL synopsis, such
// as "kafka://host:port[,host:port]/topic"; without it HelpText shows "scheme://...".
type Usager interface {
	Usage() string
}

// Sink receives finished records of any kind. Write is called from one goroutine at
// a time unless a Sink documents otherwise. Write must not retain r, or any slice
// reachable from it, after returning: the caller may reuse their backing arrays.
// A driver reads a record's connection, source and time through r.Meta(), never by
// asserting a concrete type, so every record kind flows through every driver; only
// its Encoder looks at the kind.
type Sink interface {
	Write(ctx context.Context, r record.Record) error
	// Close flushes everything Write accepted, or returns an error, and releases the
	// sink's resources.
	Close(ctx context.Context) error
}

// SinkStats are a sink's running counters.
type SinkStats struct {
	Errors int64 // records accepted by Write whose delivery later failed
}

// Statser is implemented by a Sink that counts what happens after Write returns,
// such as asynchronous delivery failures (the kafka sink).
type Statser interface {
	Stats() SinkStats
}

// ErrUnsupportedRecord is returned (wrapped) by an Encoder given a record kind its
// format cannot represent.
var ErrUnsupportedRecord = errors.New("record kind not supported by this encoder")

// Encoder renders one record in a record format. Common fields come from r.Meta();
// an Encoder that handles only some kinds type-switches on r and returns an error
// wrapping ErrUnsupportedRecord for the rest.
type Encoder interface {
	Name() string
	Encode(r record.Record) ([]byte, error)
}

// optionsEncoder is implemented by a registered Encoder whose output depends on
// Options (JSONL's body mode). OpenAll opens each output with the Encoder its
// withOptions returns instead of the registered one, which keeps its defaults.
type optionsEncoder interface {
	withOptions(opts Options) (Encoder, error)
}

// OpenAll opens every output and returns one Sink fanning writes out to all of them.
// If any Open fails, the sinks already opened are closed and the error is returned.
func OpenAll(ctx context.Context, urls []OutputURL, opts Options) (Sink, error) {
	if len(urls) == 0 {
		return nil, errors.New("sink: no outputs")
	}
	var opened []Sink
	fail := func(err error) (Sink, error) {
		for _, s := range opened {
			_ = s.Close(ctx) // the open error is the one to report
		}
		return nil, err
	}
	for _, u := range urls {
		d, ok := lookupDriver(u.Scheme)
		if !ok {
			return fail(unknownSchemeError(u.Scheme))
		}
		format := u.Format
		if format == "" {
			format = defaultFormat(opts)
		}
		enc, ok := lookupEncoder(format)
		if !ok {
			return fail(unknownFormatError(u.Scheme, format))
		}
		if oe, ok := enc.(optionsEncoder); ok {
			var err error
			if enc, err = oe.withOptions(opts); err != nil {
				return fail(err)
			}
		}
		s, err := d.Open(ctx, u, enc, opts)
		if err != nil {
			return fail(err)
		}
		opened = append(opened, s)
	}
	if len(opened) == 1 {
		return opened[0], nil
	}
	return fanout(opened), nil
}

// fanout writes every record to each of its sinks in turn.
type fanout []Sink

// Write writes r to every sink, even after one fails, and returns the first error.
func (f fanout) Write(ctx context.Context, r record.Record) error {
	var first error
	for _, s := range f {
		if err := s.Write(ctx, r); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Close closes every sink and returns their errors joined.
func (f fanout) Close(ctx context.Context) error {
	var errs []error
	for _, s := range f {
		errs = append(errs, s.Close(ctx))
	}
	return errors.Join(errs...)
}

// Stats implements Statser: the sum over every sink that implements it (the others
// count 0), so the caller sees one total however many outputs there are.
func (f fanout) Stats() SinkStats {
	var sum SinkStats
	for _, s := range f {
		if st, ok := s.(Statser); ok {
			sum.Errors += st.Stats().Errors
		}
	}
	return sum
}

// WriterSink returns a Sink that writes each record, encoded by enc, to w with a
// single Write call. Close flushes w if it has a Flush method (a *bufio.Writer, say)
// but does not close it: w stays the caller's. Safe for concurrent use.
func WriterSink(w io.Writer, enc Encoder) Sink {
	return &writerSink{w: w, enc: enc}
}

type writerSink struct {
	mu  sync.Mutex
	w   io.Writer
	enc Encoder
}

func (s *writerSink) Write(_ context.Context, r record.Record) error {
	b, err := s.enc.Encode(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(b)
	return err
}

func (s *writerSink) Close(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch f := s.w.(type) {
	case interface{ Flush() error }:
		return f.Flush()
	case interface{ Flush() }:
		f.Flush()
	}
	return nil
}
