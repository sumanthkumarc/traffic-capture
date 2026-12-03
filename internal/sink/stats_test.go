package sink_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// statsDriver is a test-only driver whose sinks implement sink.Statser, reporting the
// "errors" parameter as their Stats().Errors.
type statsDriver struct{}

func (statsDriver) Scheme() string { return "statsmem" }

func (statsDriver) Params() []sink.ParamSpec {
	return []sink.ParamSpec{{Name: "errors", Help: "the Stats().Errors this sink reports"}}
}

func (statsDriver) Open(_ context.Context, u sink.OutputURL, _ sink.Encoder, _ sink.Options) (sink.Sink, error) {
	n, err := strconv.ParseInt(u.Params["errors"], 10, 64)
	if err != nil {
		return nil, err
	}
	return statsSink{n: n}, nil
}

type statsSink struct{ n int64 }

func (statsSink) Write(context.Context, record.Record) error { return nil }
func (statsSink) Close(context.Context) error                { return nil }
func (s statsSink) Stats() sink.SinkStats                    { return sink.SinkStats{Errors: s.n} }

func init() { sink.RegisterDriver(statsDriver{}) }

// TestFanoutStatsSums: the Sink OpenAll returns for several outputs implements
// Statser, summing every child's Stats(); a child without Stats() counts 0.
func TestFanoutStatsSums(t *testing.T) {
	var urls []sink.OutputURL
	for _, raw := range []string{"statsmem:?errors=2", "memory://m?tag=plain", "statsmem:?errors=5"} {
		u, err := sink.ParseOutput(raw, sink.Options{})
		if err != nil {
			t.Fatalf("ParseOutput(%q): %v", raw, err)
		}
		urls = append(urls, u)
	}
	takeMemSinks()
	s, err := sink.OpenAll(context.Background(), urls, sink.Options{})
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	defer s.Close(context.Background())
	takeMemSinks()
	st, ok := s.(sink.Statser)
	if !ok {
		t.Fatalf("OpenAll's fan-out (%T) does not implement sink.Statser", s)
	}
	if got := st.Stats().Errors; got != 7 {
		t.Errorf("Stats().Errors = %d, want 7 (2 + 0 + 5)", got)
	}
}

// TestHelpTextShowsResolvedDefaultFormat: the "(default ...)" of the format line is the
// Options.Format the caller resolved (the supervisor's --format), else the built-in gor.
func TestHelpTextShowsResolvedDefaultFormat(t *testing.T) {
	if h := sink.HelpText(sink.Options{}); !strings.Contains(h, "(default gor)") {
		t.Errorf("HelpText(no format) lacks %q:\n%s", "(default gor)", h)
	}
	if h := sink.HelpText(sink.Options{Format: "jsonl"}); !strings.Contains(h, "(default jsonl)") {
		t.Errorf("HelpText(Format jsonl) lacks %q:\n%s", "(default jsonl)", h)
	}
}
