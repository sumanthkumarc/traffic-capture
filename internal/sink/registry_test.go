package sink_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// memoryDriver is a test-only driver registered from outside the sink package, the way
// a real driver registers itself from its own file's init: nothing in registry.go knows
// about it.
type memoryDriver struct{}

func (memoryDriver) Scheme() string { return "memory" }

func (memoryDriver) Params() []sink.ParamSpec {
	return []sink.ParamSpec{
		{Name: "tag", Required: true, Help: "label recorded with every write"},
		{Name: "mode", Enum: []string{"a", "b"}, Help: "write mode"},
		{Name: "secret", Env: "TCAP_TEST_SECRET", Help: "test credential"},
		{Name: "size", Help: "a positive number", Validate: func(v string) error {
			if strings.TrimLeft(v, "0123456789") != "" || v == "0" {
				return errors.New("must be a positive integer")
			}
			return nil
		}},
	}
}

var (
	memMu    sync.Mutex
	memSinks []*memorySink
)

func (memoryDriver) Open(_ context.Context, u sink.OutputURL, enc sink.Encoder, _ sink.Options) (sink.Sink, error) {
	if u.Params["tag"] == "fail-open" {
		return nil, errors.New("memory: refused")
	}
	s := &memorySink{u: u, enc: enc}
	memMu.Lock()
	memSinks = append(memSinks, s)
	memMu.Unlock()
	return s, nil
}

type memorySink struct {
	u      sink.OutputURL
	enc    sink.Encoder
	mu     sync.Mutex
	seen   []string // "kind conn" of every record written, read through r.Meta()
	out    [][]byte
	closed bool
	err    error // Write error, when set
}

func (m *memorySink) Write(_ context.Context, r record.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.seen = append(m.seen, r.Kind()+" "+r.Meta().Conn)
	if m.u.Params["tag"] == "record-only" { // skip the encoder: any kind is accepted
		return nil
	}
	b, err := m.enc.Encode(r)
	if err != nil {
		return err
	}
	m.out = append(m.out, b)
	return nil
}

func (m *memorySink) Close(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.u.Params["tag"] == "fail-close" {
		return errors.New("memory: close failed")
	}
	return nil
}

func init() { sink.RegisterDriver(memoryDriver{}) }

func takeMemSinks() []*memorySink {
	memMu.Lock()
	defer memMu.Unlock()
	s := memSinks
	memSinks = nil
	return s
}

func wantErr(t *testing.T, raw, want string) {
	t.Helper()
	_, err := sink.ParseOutput(raw, sink.Options{})
	if err == nil {
		t.Fatalf("ParseOutput(%q) = nil error, want %q", raw, want)
	}
	if err.Error() != want {
		t.Fatalf("ParseOutput(%q) error = %q, want %q", raw, err, want)
	}
}

func testRequest(i int) *record.Request {
	return &record.Request{
		Common: record.Common{ID: [12]byte{byte(i)}}, Method: "GET", Path: fmt.Sprintf("/r%d", i),
		Headers: []record.Header{{Name: "x", Value: "1"}},
	}
}

func TestRegistryFakeDriverRoundTrip(t *testing.T) {
	t.Setenv("TCAP_TEST_SECRET", "s3")
	u, err := sink.ParseOutput("MEMORY://x?tag=t1&mode=a", sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if u.Scheme != "memory" || u.Format != "gor" || len(u.Hosts) != 1 || u.Hosts[0] != "x" {
		t.Errorf("parsed %+v", u)
	}
	if u.Params["tag"] != "t1" || u.Params["mode"] != "a" || u.Params["secret"] != "s3" {
		t.Errorf("Params = %v (secret from env)", u.Params)
	}
	if got := fmt.Sprintf("%v %+v", u, u); strings.Contains(got, "s3") {
		t.Errorf("formatting an OutputURL shows the env secret: %s", got)
	}

	u2, err := sink.ParseOutput("memory://b1:1,b2:2/topic/x?tag=t2&format=gor", sink.Options{Format: "gor"})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if strings.Join(u2.Hosts, ",") != "b1:1,b2:2" || u2.Path != "/topic/x" {
		t.Errorf("Hosts %v Path %q", u2.Hosts, u2.Path)
	}

	takeMemSinks()
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u, u2}, sink.Options{})
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	ms := takeMemSinks()
	if len(ms) != 2 {
		t.Fatalf("opened %d memory sinks, want 2", len(ms))
	}
	for i := 1; i <= 3; i++ {
		if err := s.Write(context.Background(), testRequest(i)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for k, m := range ms {
		if m.enc.Name() != "gor" {
			t.Errorf("sink %d encoder %q", k, m.enc.Name())
		}
		if len(m.out) != 3 || !m.closed {
			t.Fatalf("sink %d: %d writes, closed %v", k, len(m.out), m.closed)
		}
		want, _ := sink.Gor{}.Encode(testRequest(2))
		if string(m.out[1]) != string(want) {
			t.Errorf("sink %d write 2 = %q, want %q", k, m.out[1], want)
		}
	}
}

// TestRegistryFakeDriverAcceptsAnyRecordKind: a record of any kind reaches a driver's
// sinks through OpenAll and the fan-out, unchanged and in order.
func TestRegistryFakeDriverAcceptsAnyRecordKind(t *testing.T) {
	ctx := context.Background()
	u, err := sink.ParseOutput("memory://x?tag=record-only", sink.Options{})
	if err != nil {
		t.Fatal(err)
	}
	takeMemSinks()
	s, err := sink.OpenAll(ctx, []sink.OutputURL{u, u}, sink.Options{})
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	ms := takeMemSinks()
	if len(ms) != 2 {
		t.Fatalf("opened %d memory sinks, want 2", len(ms))
	}
	req := testRequest(1)
	req.Conn = "c-http"
	for _, r := range []record.Record{&fakeKind{record.Common{Conn: "c-fake"}}, req} {
		if err := s.Write(ctx, r); err != nil {
			t.Fatalf("Write(%s): %v", r.Kind(), err)
		}
	}
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for k, m := range ms {
		if got := strings.Join(m.seen, ","); got != "fake c-fake,http c-http" {
			t.Errorf("sink %d saw %q, want the fake record then the request", k, got)
		}
	}
}

func TestRegistryFanOutErrors(t *testing.T) {
	ctx := context.Background()
	ok, _ := sink.ParseOutput("memory://ok?tag=ok", sink.Options{})
	failClose, _ := sink.ParseOutput("memory://c?tag=fail-close", sink.Options{})
	failOpen, _ := sink.ParseOutput("memory://o?tag=fail-open", sink.Options{})

	// An Open error closes what was already opened.
	takeMemSinks()
	if _, err := sink.OpenAll(ctx, []sink.OutputURL{ok, failOpen}, sink.Options{}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("OpenAll err = %v, want the open error", err)
	}
	if ms := takeMemSinks(); len(ms) != 1 || !ms[0].closed {
		t.Fatalf("already-opened sink not closed: %v", ms)
	}

	if _, err := sink.OpenAll(ctx, nil, sink.Options{}); err == nil {
		t.Fatal("OpenAll(no outputs) = nil error")
	}

	// Write reaches every sink; the first error wins. Close closes all, joining errors.
	s, err := sink.OpenAll(ctx, []sink.OutputURL{ok, failClose, ok}, sink.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ms := takeMemSinks()
	e1, e2 := errors.New("first"), errors.New("second")
	ms[0].err, ms[1].err = e1, e2
	if err := s.Write(ctx, testRequest(1)); err != e1 {
		t.Fatalf("Write err = %v, want first", err)
	}
	if len(ms[2].out) != 1 {
		t.Errorf("third sink got %d writes, want 1 despite earlier errors", len(ms[2].out))
	}
	err = s.Close(ctx)
	if err == nil || !strings.Contains(err.Error(), "close failed") {
		t.Fatalf("Close err = %v", err)
	}
	for k, m := range ms {
		if !m.closed {
			t.Errorf("sink %d not closed", k)
		}
	}
}

func TestRegistryRejectsUnknownParam(t *testing.T) {
	wantErr(t, "memory://x?tag=t&mode2=a", "sink memory: unknown parameter mode2")
	wantErr(t, "memory://x?tag=t&tag=u", "sink memory: parameter tag given more than once")
}

func TestRegistryRequiredParamNamesSink(t *testing.T) {
	wantErr(t, "memory://x?mode=a", "sink memory requires tag")
	wantErr(t, "memory://x?tag=", "sink memory requires tag")
}

func TestRegistryEnvParamRejectedInURL(t *testing.T) {
	t.Setenv("TCAP_TEST_SECRET", "")
	wantErr(t, "memory://x?tag=t&secret=s", "sink memory: secret must come from TCAP_TEST_SECRET")
	u, err := sink.ParseOutput("memory://x?tag=t", sink.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Params["secret"]; ok {
		t.Errorf("empty env var gave a secret param: %v", u.Params)
	}
}

func TestRegistryEnumEnforced(t *testing.T) {
	wantErr(t, "memory://x?tag=t&mode=c", "sink memory: mode must be one of a, b (got c)")
	wantErr(t, "memory://x?tag=t&size=0", "sink memory: size: must be a positive integer")
	if _, err := sink.ParseOutput("memory://x?tag=t&mode=b&size=12", sink.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryUnknownScheme(t *testing.T) {
	_, err := sink.ParseOutput("carrier-pigeon://x", sink.Options{})
	if err == nil || !strings.HasPrefix(err.Error(), `sink: unknown output scheme "carrier-pigeon" (known: `) || !strings.Contains(err.Error(), "memory") {
		t.Fatalf("err = %v", err)
	}
	for _, raw := range []string{"", "no-scheme", "://x"} {
		if _, err := sink.ParseOutput(raw, sink.Options{}); err == nil {
			t.Errorf("ParseOutput(%q) = nil error", raw)
		}
	}
}

func TestRegistryUnknownFormat(t *testing.T) {
	wantErr(t, "memory://x?tag=t&format=xml", `sink memory: unknown format "xml" (known: gor, jsonl)`)
	if _, err := sink.ParseOutput("memory://x?tag=t", sink.Options{Format: "yaml"}); err == nil ||
		err.Error() != `sink memory: unknown format "yaml" (known: gor, jsonl)` {
		t.Fatalf("default format err = %v", err)
	}
}

type namedDriver string

func (d namedDriver) Scheme() string         { return string(d) }
func (namedDriver) Params() []sink.ParamSpec { return nil }
func (namedDriver) Open(context.Context, sink.OutputURL, sink.Encoder, sink.Options) (sink.Sink, error) {
	return nil, errors.New("unused")
}

var dupSeq atomic.Int64

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s did not panic", what)
		}
	}()
	f()
}

func TestRegistryDuplicateSchemePanics(t *testing.T) {
	scheme := fmt.Sprintf("dup%d", dupSeq.Add(1)) // unique per run, so -count=N works
	sink.RegisterDriver(namedDriver(scheme))
	mustPanic(t, "duplicate scheme", func() { sink.RegisterDriver(namedDriver(strings.ToUpper(scheme))) })
	mustPanic(t, "duplicate encoder", func() { sink.RegisterEncoder(sink.Gor{}) })
	mustPanic(t, "reserved format param", func() { sink.RegisterDriver(paramDriver{scheme + "f", "format"}) })
	mustPanic(t, "empty scheme", func() { sink.RegisterDriver(namedDriver("")) })
}

type paramDriver struct{ scheme, param string }

func (d paramDriver) Scheme() string           { return d.scheme }
func (d paramDriver) Params() []sink.ParamSpec { return []sink.ParamSpec{{Name: d.param}} }
func (paramDriver) Open(context.Context, sink.OutputURL, sink.Encoder, sink.Options) (sink.Sink, error) {
	return nil, errors.New("unused")
}

func TestHelpTextListsDriversAndParams(t *testing.T) {
	h := sink.HelpText(sink.Options{})
	if !strings.HasPrefix(h, "Output sinks:\n") {
		t.Fatalf("help does not start with the sinks block:\n%s", h)
	}
	for _, want := range []string{
		"memory://",
		"tag", "(required)", "label recorded with every write",
		"mode", "one of: a, b",
		"secret", "from env TCAP_TEST_SECRET",
		"format", "gor",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("help lacks %q:\n%s", want, h)
		}
	}
	ds := sink.Drivers()
	for i := 1; i < len(ds); i++ {
		if ds[i-1].Scheme() >= ds[i].Scheme() {
			t.Errorf("Drivers not sorted: %q before %q", ds[i-1].Scheme(), ds[i].Scheme())
		}
	}
}

// TestRegistryUserinfoRejected: credentials in the URL's authority are refused, so the
// printable form of an output (Raw, String) never carries one, and the error does not
// echo them.
func TestRegistryUserinfoRejected(t *testing.T) {
	const secret = "zz-secret-zz"
	for _, raw := range []string{
		"memory://user:" + secret + "@x?tag=t1",
		"memory://" + secret + "@x?tag=t1",
		"memory://a,user:" + secret + "@b?tag=t1",
	} {
		_, err := sink.ParseOutput(raw, sink.Options{})
		if err == nil {
			t.Errorf("ParseOutput with userinfo = nil error")
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes the credential: %v", err)
		}
		if want := "sink memory: credentials in the URL are not accepted; use the driver's environment parameters"; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
	}
}
