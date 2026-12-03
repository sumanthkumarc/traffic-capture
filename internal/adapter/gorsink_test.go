package adapter

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

func readGolden(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "gor_golden", name+".gor.gz"))
	if err != nil {
		t.Fatalf("open golden: %v", err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip golden: %v", err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	return b
}

// updateGolden reports whether this run rewrites the recorded-fixture goldens instead of
// comparing against them (TCAP_UPDATE_GOLDEN=1; see goldenFixtures).
func updateGolden() bool { return os.Getenv("TCAP_UPDATE_GOLDEN") == "1" }

// writeGolden stores got as the golden for name. A golden whose content already equals
// got is left as it is, so an update run rewrites only the goldens that changed.
func writeGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "gor_golden", name+".gor.gz")
	if f, err := os.Open(path); err == nil {
		zr, err := gzip.NewReader(f)
		if err == nil {
			old, err := io.ReadAll(zr)
			if err == nil && bytes.Equal(old, got) {
				f.Close()
				return
			}
		}
		f.Close()
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatalf("gzip golden: %v", err)
	}
	if _, err := zw.Write(got); err != nil {
		t.Fatalf("gzip golden: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip golden: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write golden: %v", err)
	}
	t.Logf("%s: golden rewritten (%d bytes)", name, len(got))
}

// assertSameBytes fails with the first differing offset and a little context.
func assertSameBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if bytes.Equal(got, want) {
		return
	}
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	lo := max(0, i-60)
	t.Fatalf("%s: %d bytes, golden %d; first difference at offset %d:\n got: %q\nwant: %q",
		what, len(got), len(want), i, got[lo:min(len(got), i+60)], want[lo:min(len(want), i+60)])
}

// TestGorEncodeMatchesLegacyRender: the recorded fixtures and the hand-built parts,
// through NewWithSink(WriterSink(Gor)) and through the io.Writer constructor, give
// exactly the bytes the pre-sink renderer wrote, or, for a fixture re-recorded since,
// the sink output pinned when it was re-recorded (see goldenFixtures).
func TestGorEncodeMatchesLegacyRender(t *testing.T) {
	for _, name := range goldenFixtures {
		jsonl, _ := loadFixture(t, name)
		var want []byte
		if !updateGolden() {
			want = readGolden(t, name)
		}
		for _, viaWriter := range []bool{false, true} {
			cfg := Config{DstPort: 9443, DstHost: "bench.local", Now: goldenClock(), IDFunc: goldenIDs()}
			var buf bytes.Buffer
			var a *Adapter
			if viaWriter {
				a = New(cfg, &buf)
			} else {
				a = NewWithSink(cfg, sink.WriterSink(&buf, sink.Gor{}))
			}
			if err := a.Run(bytes.NewReader(jsonl)); err != nil {
				t.Fatalf("%s: Run: %v", name, err)
			}
			if a.Stats().Emitted == 0 {
				t.Fatalf("%s: nothing emitted", name)
			}
			if updateGolden() && !viaWriter {
				// The sink path's output becomes the golden; the io.Writer path below
				// must still match it byte for byte.
				want = bytes.Clone(buf.Bytes())
				writeGolden(t, name, want)
				continue
			}
			assertSameBytes(t, name, buf.Bytes(), want)
		}
	}

	cfg := goldenPartsConfig()
	cfg.IDFunc = goldenIDs()
	var buf bytes.Buffer
	a := NewWithSink(cfg, sink.WriterSink(&buf, sink.Gor{}))
	for _, p := range goldenParts() {
		if err := a.render(p); err != nil {
			t.Fatalf("render: %v", err)
		}
	}
	assertSameBytes(t, goldenPartsName, buf.Bytes(), readGolden(t, goldenPartsName))
	st := a.Stats()
	if st.Requests != 12 || st.Emitted != 7 || st.AuthRedacted != 1 || st.HdrUnknown != 1 ||
		st.Partial != 1 || st.AuthorityMismatch != 1 || st.LostStreams != 3 || st.GRPCBadEnvelope != 1 {
		t.Errorf("stats = %+v, want the pre-sink renderer's counts", st)
	}

	// The goldens predate DefaultStripHeaders, when only authorization was stripped, so
	// the identity above says nothing about the other default entries unless no golden
	// input carries one. Scan every input as captured (nothing stripped) to pin that.
	// The scan must actually see headers: every input carries authorization (the
	// fixtures were recorded with -auth; goldenParts has both spellings).
	inputs := map[string]map[string]int{goldenPartsName: {}}
	for _, name := range goldenFixtures {
		inputs[name] = fixtureHeaderNames(t, name)
	}
	for _, p := range goldenParts() {
		for _, f := range p.headers {
			inputs[goldenPartsName][strings.ToLower(f.Name)]++
		}
	}
	for name, seen := range inputs {
		if seen["authorization"] == 0 {
			t.Errorf("%s: the header scan saw no authorization header, so it is not seeing the inputs (%d names seen)", name, len(seen))
		}
		for _, h := range DefaultStripHeaders {
			if h != "authorization" && seen[h] > 0 {
				t.Errorf("%s: golden input carries %s (%d times): the identity no longer covers the default strip list", name, h, seen[h])
			}
		}
	}
}

// fixtureHeaderNames runs a recorded fixture through an adapter that strips nothing
// and counts the (lowercased) header names of every request it emits: the fixture's
// headers as captured.
func fixtureHeaderNames(t *testing.T, name string) map[string]int {
	t.Helper()
	jsonl, _ := loadFixture(t, name)
	cs := &captureSink{}
	a := NewWithSink(Config{DstPort: 9443, DstHost: "bench.local"}, cs)
	a.strip = map[string]struct{}{} // white-box: forward every header, for this scan only
	if err := a.Run(bytes.NewReader(jsonl)); err != nil {
		t.Fatalf("%s: Run: %v", name, err)
	}
	if len(cs.reqs) == 0 {
		t.Fatalf("%s: nothing emitted", name)
	}
	seen := map[string]int{}
	for _, r := range cs.reqs {
		for _, h := range r.Headers {
			seen[strings.ToLower(h.Name)]++
		}
	}
	return seen
}

// captureSink records deep copies of every Request it is given.
type captureSink struct {
	mu   sync.Mutex
	reqs []record.Request
	err  error // returned by Write when set
}

func (c *captureSink) Write(_ context.Context, rec record.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	r, ok := rec.(*record.Request) // the adapter emits only HTTP requests
	if !ok {
		return sink.ErrUnsupportedRecord
	}
	cp := *r
	cp.Headers = append([]record.Header(nil), r.Headers...)
	cp.Body = append([]byte(nil), r.Body...)
	c.reqs = append(c.reqs, cp)
	return nil
}

func (c *captureSink) Close(context.Context) error { return nil }

func TestRequestNeverCarriesAuthorization(t *testing.T) {
	cs := &captureSink{}
	a := NewWithSink(Config{}, cs)
	p := requestParts{
		started: goldenClock()(), method: "POST", path: "/p", authority: "h:1",
		headers: []hpack.HeaderField{
			hf("Authorization", "Bearer secret-one"),
			hf("x-keep", "1"),
			hf("authorization", "Bearer secret-two"),
			hf("AUTHORIZATION", "Bearer secret-three"),
			hf("Content-Length", "2"),
			hf("x-keep-2", "2"),
		},
		body: []byte("{}"),
	}
	if err := a.render(p); err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(cs.reqs) != 1 {
		t.Fatalf("got %d requests, want 1", len(cs.reqs))
	}
	r := cs.reqs[0]
	var names []string
	for _, h := range r.Headers {
		names = append(names, h.Name)
		switch strings.ToLower(h.Name) {
		case "authorization", "content-length", "transfer-encoding":
			t.Errorf("Request carries %q", h.Name)
		}
		if strings.Contains(h.Value, "secret") {
			t.Errorf("Request carries a credential in %q", h.Name)
		}
	}
	if got := strings.Join(names, ","); got != "x-keep,x-keep-2" {
		t.Errorf("headers = %s, want x-keep,x-keep-2 in wire order", got)
	}
	if r.Method != "POST" || r.Path != "/p" || r.Authority != "h:1" || string(r.Body) != "{}" {
		t.Errorf("request = %+v", r)
	}
	st := a.Stats()
	if st.AuthRedacted != 1 || st.Emitted != 1 {
		t.Errorf("AuthRedacted = %d, Emitted = %d; want 1, 1", st.AuthRedacted, st.Emitted)
	}
	enc, err := sink.Gor{}.Encode(&r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToLower(enc), []byte("authorization")) || bytes.Contains(enc, []byte("secret")) {
		t.Errorf("encoded record carries authorization: %q", enc)
	}
}

// TestRequestSinkErrorNotEmitted: a sink error is returned and the request is not
// counted as emitted, as with a failed io.Writer before.
func TestRequestSinkErrorNotEmitted(t *testing.T) {
	cs := &captureSink{err: io.ErrClosedPipe}
	a := NewWithSink(Config{}, cs)
	err := a.render(requestParts{started: goldenClock()(), method: "GET", path: "/", hdrUnknown: true})
	if err != io.ErrClosedPipe {
		t.Fatalf("render err = %v, want io.ErrClosedPipe", err)
	}
	if st := a.Stats(); st.Emitted != 0 || st.HdrUnknown != 0 || st.Requests != 1 {
		t.Errorf("stats = %+v, want Requests 1, Emitted 0, HdrUnknown 0", st)
	}
}

// TestRequestCarriesConnMetadata: Source, Proto, Conn and Stream come from the
// connection the request was reassembled on.
func TestRequestCarriesConnMetadata(t *testing.T) {
	t.Run("h1", func(t *testing.T) {
		for _, tc := range []struct{ cfgSource, want string }{{"", "tls"}, {"tls", "tls"}, {"plain", "plain"}} {
			cs := &captureSink{}
			a := NewWithSink(Config{Source: tc.cfgSource, IDFunc: goldenIDs()}, cs)
			if err := a.HandleChunk(Chunk{Conn: "conn-h1", Data: []byte("GET /a HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n\r\n")}); err != nil {
				t.Fatal(err)
			}
			if len(cs.reqs) != 1 {
				t.Fatalf("got %d requests, want 1", len(cs.reqs))
			}
			r := cs.reqs[0]
			if r.Source != tc.want || r.Proto != "h1" || r.Conn != "conn-h1" || r.Stream != 0 {
				t.Errorf("Source %q Proto %q Conn %q Stream %d; want %q h1 conn-h1 0", r.Source, r.Proto, r.Conn, r.Stream, tc.want)
			}
			if r.ID != goldenID(1) {
				t.Errorf("ID = %x, want the IDFunc's", r.ID)
			}
			if r.Method != "GET" || r.Path != "/a" || r.Authority != "h" || len(r.Headers) != 1 || r.Headers[0] != (record.Header{Name: "X-A", Value: "1"}) {
				t.Errorf("request = %+v", r)
			}
		}
	})
	t.Run("h2", func(t *testing.T) {
		jsonl, meta := loadFixture(t, "h2_start")
		cs := &captureSink{}
		a := NewWithSink(Config{DstPort: 9443, DstHost: "bench.local"}, cs)
		if err := a.Run(bytes.NewReader(jsonl)); err != nil {
			t.Fatal(err)
		}
		if len(cs.reqs) != meta.Sent {
			t.Fatalf("got %d requests, want %d", len(cs.reqs), meta.Sent)
		}
		type key struct {
			conn string
			sid  uint32
		}
		seen := map[key]bool{}
		for i, r := range cs.reqs {
			if r.Source != "tls" || r.Proto != "h2" || r.Conn == "" || r.Stream == 0 || r.Stream%2 != 1 {
				t.Fatalf("request %d: Source %q Proto %q Conn %q Stream %d", i, r.Source, r.Proto, r.Conn, r.Stream)
			}
			k := key{r.Conn, r.Stream}
			if seen[k] {
				t.Fatalf("request %d: stream %d seen twice on one connection", i, r.Stream)
			}
			seen[k] = true
		}
	})
}

// headerNames lists a Request's header names in wire order (never their values: a
// failure message must not print a captured credential).
func headerNames(r record.Request) string {
	var names []string
	for _, h := range r.Headers {
		names = append(names, h.Name)
	}
	return strings.Join(names, ",")
}

// TestDefaultStripListRemovesAWSSessionToken: with no Config.StripHeaders, every
// DefaultStripHeaders entry is dropped in any case, and a request that had several of
// them counts once in AuthRedacted.
func TestDefaultStripListRemovesAWSSessionToken(t *testing.T) {
	cs := &captureSink{}
	a := NewWithSink(Config{}, cs)
	p := requestParts{
		started: goldenClock()(), method: "GET", path: "/t", authority: "h:1",
		headers: []hpack.HeaderField{
			hf("Authorization", "AWS4-HMAC-SHA256 Credential=dummy-secret"),
			hf("X-Amz-Security-Token", "dummy-secret-session-token"),
			hf("Proxy-Authorization", "Basic dummy-secret"),
			hf("X-Amz-Date", "20261201T000000Z"),
		},
	}
	if err := a.render(p); err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(cs.reqs) != 1 {
		t.Fatalf("got %d requests, want 1", len(cs.reqs))
	}
	if got := headerNames(cs.reqs[0]); got != "X-Amz-Date" {
		t.Errorf("headers = %s, want only X-Amz-Date", got)
	}
	if st := a.Stats(); st.AuthRedacted != 1 || st.Emitted != 1 {
		t.Errorf("AuthRedacted = %d, Emitted = %d; want 1, 1", st.AuthRedacted, st.Emitted)
	}
}

// TestStripHeadersConfigAddsCase: a configured Config.StripHeaders adds to
// DefaultStripHeaders, matched in any case; it never replaces them, so a library
// caller cannot disable the authorization strip by passing its own list.
func TestStripHeadersConfigAddsCase(t *testing.T) {
	cs := &captureSink{}
	a := NewWithSink(Config{StripHeaders: []string{"X-Api-Key"}}, cs)
	parts := []requestParts{
		{
			started: goldenClock()(), method: "GET", path: "/a", authority: "h:1",
			headers: []hpack.HeaderField{
				hf("authorization", "Bearer dummy-secret"),
				hf("x-API-key", "dummy-secret-key"),
				hf("x-keep", "1"),
				hf("X-AMZ-SECURITY-TOKEN", "dummy-secret-token"),
				hf("proxy-authorization", "Basic dummy-secret"),
			},
		},
		{ // only the configured header: still one AuthRedacted for this request
			started: goldenClock()(), method: "GET", path: "/b", authority: "h:1",
			headers: []hpack.HeaderField{hf("X-Api-Key", "dummy-secret-key"), hf("x-keep-2", "2")},
		},
		{ // nothing to strip: not counted
			started: goldenClock()(), method: "GET", path: "/c", authority: "h:1",
			headers: []hpack.HeaderField{hf("x-keep-3", "3")},
		},
	}
	for _, p := range parts {
		if err := a.render(p); err != nil {
			t.Fatalf("render: %v", err)
		}
	}
	if len(cs.reqs) != 3 {
		t.Fatalf("got %d requests, want 3", len(cs.reqs))
	}
	for i, want := range []string{"x-keep", "x-keep-2", "x-keep-3"} {
		if got := headerNames(cs.reqs[i]); got != want {
			t.Errorf("request %d: headers = %s, want %s", i, got, want)
		}
		for _, h := range cs.reqs[i].Headers {
			if strings.Contains(h.Value, "secret") {
				t.Errorf("request %d carries a credential in %q", i, h.Name)
			}
		}
	}
	if st := a.Stats(); st.AuthRedacted != 2 || st.Emitted != 3 {
		t.Errorf("AuthRedacted = %d, Emitted = %d; want 2, 3", st.AuthRedacted, st.Emitted)
	}
}

// The default strip list and validate's credential list are both record.CredentialHeaders
// (validate cannot import this package: this package's tests import it); this pins that
// neither grows a list of its own.
func TestValidateCredentialHeadersMatchDefaults(t *testing.T) {
	if !slices.Equal(validate.CredentialHeaders, DefaultStripHeaders) {
		t.Errorf("validate.CredentialHeaders = %v, want DefaultStripHeaders %v", validate.CredentialHeaders, DefaultStripHeaders)
	}
}
