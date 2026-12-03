package supervisor

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// pinOnlyDecoder is a registered decoder for flag tests: Sniff never claims a
// connection, so the auto mode of every other supervisor test is unaffected.
type pinOnlyDecoder struct{}

func (pinOnlyDecoder) Name() string               { return "testpin" }
func (pinOnlyDecoder) Sniff([]byte) adapter.Sniff { return adapter.SniffNo }
func (pinOnlyDecoder) WantsRead() bool            { return false }
func (pinOnlyDecoder) NewConn(string, func(record.Record) error, func(string)) adapter.ConnDecoder {
	return nil
}

func init() { adapter.RegisterDecoder(pinOnlyDecoder{}) }

// A pinned registered decoder's records can't be written in the gor format, so pinning
// one with any gor-format output is a flag error (exit 2); auto and jsonl are fine.
func TestParseArgsProtoPinnedRejectsGorFormat(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		wantErr bool
	}{
		{[]string{"--proto", "testpin", "--output", "file:///tmp/a.gor"}, true},
		{[]string{"--proto", "testpin", "--format", "jsonl", "--output", "file:///tmp/a.jsonl", "--output", "file:///tmp/b.gor?format=gor"}, true},
		{[]string{"--proto", "testpin", "--format", "jsonl", "--output", "file:///tmp/a.jsonl"}, false},
		{[]string{"--proto", "testpin", "--output", "file:///tmp/a.jsonl?format=jsonl"}, false},
		{[]string{"--output", "file:///tmp/a.gor"}, false},
		{[]string{"--proto", "auto", "--output", "file:///tmp/a.gor"}, false},
		{[]string{"--proto", "h2", "--output", "file:///tmp/a.gor"}, false},
	} {
		_, err := ParseArgs(append([]string{"--dst-host", "example.com"}, tc.args...))
		if !tc.wantErr {
			if err != nil {
				t.Errorf("ParseArgs(%q) = %v, want ok", tc.args, err)
			}
			continue
		}
		want := "--proto testpin records cannot be written in the gor format; use --format jsonl or ?format=jsonl on every --output"
		if err == nil || err.Error() != want {
			t.Errorf("ParseArgs(%q) err = %v, want %q", tc.args, err, want)
		}
	}
}

// --proto selects adapter.Config.Protocols: auto (the default), a built-in (h1, h2) or a
// registered decoder; anything else is a config error naming the known values.
func TestParseArgsProtoFlag(t *testing.T) {
	base := []string{"--dst-host", "example.com", "--output", "file:///tmp/req.gor"}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{nil, []string{"auto"}},
		{[]string{"--proto", "auto"}, []string{"auto"}},
		{[]string{"--proto", "h1"}, []string{"h1"}},
		{[]string{"--proto", "h2"}, []string{"h2"}},
	} {
		cfg, err := ParseArgs(append(append([]string{}, base...), tc.args...))
		if err != nil {
			t.Fatalf("ParseArgs(%q): %v", tc.args, err)
		}
		if !reflect.DeepEqual(cfg.Protocols, tc.want) {
			t.Errorf("ParseArgs(%q): Protocols = %q, want %q", tc.args, cfg.Protocols, tc.want)
		}
	}

	_, err := ParseArgs(append(append([]string{}, base...), "--proto", "bogus"))
	if err == nil {
		t.Fatal("--proto bogus: no error")
	}
	for _, want := range []string{"--proto", `"bogus"`, "auto", "h1", "h2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("--proto bogus: error %q does not contain %q", err, want)
		}
	}
}
