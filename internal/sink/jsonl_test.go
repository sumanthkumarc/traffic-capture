package sink_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// jsonlRequest is a gRPC request with a binary body, the shape most captures have.
func jsonlRequest() *record.Request {
	return &record.Request{
		Common: record.Common{
			ID:      [12]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8},
			Started: time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.UTC),
			Source:  "tls",
			Proto:   "h2",
			Conn:    "10.0.0.1:5000->10.0.0.2:443",
		},
		Stream:    7,
		Method:    "POST",
		Path:      "/pkg.Svc/Method",
		Authority: "host:443",
		Headers: []record.Header{
			{Name: "content-type", Value: "application/grpc"},
			{Name: "grpc-encoding", Value: "gzip"},
			{Name: "te", Value: "trailers"},
			{Name: "x-note", Value: `a"b\c<d>`},
		},
		Body: []byte{0, 0, 0, 0, 2, 8, 1},
	}
}

// encodeJSONL encodes r with enc, failing the test on an error.
func encodeJSONL(t *testing.T, enc sink.JSONL, r record.Record) []byte {
	t.Helper()
	b, err := enc.Encode(r)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return b
}

// jsonlLine is the decoded form of one http line.
type jsonlLine struct {
	TS           string      `json:"ts"`
	TSNs         json.Number `json:"ts_ns"`
	ID           string      `json:"id"`
	Kind         string      `json:"kind"`
	Source       string      `json:"source"`
	Proto        string      `json:"proto"`
	Conn         string      `json:"conn"`
	Stream       uint32      `json:"stream"`
	Method       string      `json:"method"`
	Path         string      `json:"path"`
	Authority    string      `json:"authority"`
	Headers      [][]string  `json:"headers"`
	Body         string      `json:"body"`
	BodyEncoding string      `json:"body_encoding"`
	BodyLen      int         `json:"body_len"`
	HdrUnknown   bool        `json:"hdr_unknown"`
	GRPC         *struct {
		Service  string  `json:"service"`
		Method   string  `json:"method"`
		Encoding *string `json:"encoding"`
	} `json:"grpc"`
}

// decodeLine checks that b is one newline-terminated JSON object and decodes it.
func decodeLine(t *testing.T, b []byte) jsonlLine {
	t.Helper()
	if len(b) == 0 || b[len(b)-1] != '\n' || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatalf("output is not exactly one newline-terminated line (%d newlines)", bytes.Count(b, []byte("\n")))
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var l jsonlLine
	if err := dec.Decode(&l); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	return l
}

// topKeys returns the top-level keys of the JSON object in b, in emitted order.
func topKeys(t *testing.T, b []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("output does not start with an object: %v", err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("reading key: %v", err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("reading value of %s: %v", tok, err)
		}
	}
	return keys
}

func TestJSONLGolden(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "jsonl", "basic.golden"))
	if err != nil {
		t.Fatal(err)
	}
	got := encodeJSONL(t, sink.JSONL{}, jsonlRequest())
	if !bytes.Equal(got, want) {
		t.Fatalf("Encode =\n%s\nwant\n%s", got, want)
	}
}

func TestJSONLGrpcSplitsServiceMethod(t *testing.T) {
	for _, tc := range []struct {
		name, contentType string
		encoding          string // grpc-encoding header; "" = absent
		wantGRPC          bool
	}{
		{"grpc", "application/grpc", "gzip", true},
		{"grpc+proto", "application/grpc+proto", "", true},
		{"json", "application/json", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := jsonlRequest()
			r.Headers = []record.Header{{Name: "content-type", Value: tc.contentType}}
			if tc.encoding != "" {
				r.Headers = append(r.Headers, record.Header{Name: "grpc-encoding", Value: tc.encoding})
			}
			l := decodeLine(t, encodeJSONL(t, sink.JSONL{}, r))
			if !tc.wantGRPC {
				if l.GRPC != nil {
					t.Fatal("grpc object present for a non-grpc content-type")
				}
				return
			}
			if l.GRPC == nil {
				t.Fatal("grpc object missing")
			}
			if l.GRPC.Service != "pkg.Svc" || l.GRPC.Method != "Method" {
				t.Fatalf("grpc service/method = %q/%q, want pkg.Svc/Method", l.GRPC.Service, l.GRPC.Method)
			}
			switch {
			case tc.encoding == "" && l.GRPC.Encoding != nil:
				t.Fatal("grpc.encoding present without a grpc-encoding header")
			case tc.encoding != "" && (l.GRPC.Encoding == nil || *l.GRPC.Encoding != tc.encoding):
				t.Fatalf("grpc.encoding missing or not %q", tc.encoding)
			}
		})
	}
}

func TestJSONLBodyAutoBase64ForBinary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     []byte
		wantEnc  string
		wantBody string
	}{
		{"protobuf", []byte{0x0a, 0x03, 'a', 'b', 'c', 0x10, 0x96, 0x01}, "base64", base64.StdEncoding.EncodeToString([]byte{0x0a, 0x03, 'a', 'b', 'c', 0x10, 0x96, 0x01})},
		{"json text", []byte(`{"q":"héllo"}`), "utf8", `{"q":"héllo"}`},
		{"text with newline", []byte("line1\nline2\r\n\tend"), "utf8", "line1\nline2\r\n\tend"},
		{"empty", nil, "utf8", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := jsonlRequest()
			r.Body = tc.body
			l := decodeLine(t, encodeJSONL(t, sink.JSONL{Body: "auto"}, r))
			if l.BodyEncoding != tc.wantEnc {
				t.Fatalf("body_encoding = %q, want %q", l.BodyEncoding, tc.wantEnc)
			}
			if l.Body != tc.wantBody {
				t.Fatal("body does not round-trip")
			}
			if l.BodyLen != len(tc.body) {
				t.Fatalf("body_len = %d, want %d", l.BodyLen, len(tc.body))
			}
		})
	}
}

func TestJSONLBodyModes(t *testing.T) {
	t.Run("utf8 forced on binary", func(t *testing.T) {
		r := jsonlRequest()
		r.Body = []byte{0xff, 0xfe, 0x00, 'a', 0x1b}
		b := encodeJSONL(t, sink.JSONL{Body: "utf8"}, r)
		if !json.Valid(b) {
			t.Fatal("output is not valid JSON")
		}
		l := decodeLine(t, b)
		if l.BodyEncoding != "utf8" {
			t.Fatalf("body_encoding = %q, want utf8", l.BodyEncoding)
		}
		if l.Body != "��\x00a\x1b" {
			t.Fatal("invalid bytes are not replaced by U+FFFD / controls not kept")
		}
		if l.BodyLen != 5 {
			t.Fatalf("body_len = %d, want the raw length 5", l.BodyLen)
		}
	})
	t.Run("base64 forced on text", func(t *testing.T) {
		r := jsonlRequest()
		r.Body = []byte(`{"k":1}`)
		l := decodeLine(t, encodeJSONL(t, sink.JSONL{Body: "base64"}, r))
		if l.BodyEncoding != "base64" {
			t.Fatalf("body_encoding = %q, want base64", l.BodyEncoding)
		}
		if l.Body != base64.StdEncoding.EncodeToString(r.Body) {
			t.Fatal("body is not the padded standard base64 of the raw body")
		}
	})
	t.Run("empty mode is auto", func(t *testing.T) {
		r := jsonlRequest()
		r.Body = []byte("text")
		if l := decodeLine(t, encodeJSONL(t, sink.JSONL{}, r)); l.BodyEncoding != "utf8" {
			t.Fatalf("body_encoding = %q, want utf8", l.BodyEncoding)
		}
	})
	t.Run("unknown mode", func(t *testing.T) {
		if _, err := (sink.JSONL{Body: "hex"}).Encode(jsonlRequest()); err == nil {
			t.Fatal("Encode with body mode hex succeeded")
		}
	})
}

// TestJSONLBodyModeFromOptions checks that Options.JSONLBody reaches the encoder an
// output opened with ?format=jsonl writes with, and that a bad mode fails at open.
func TestJSONLBodyModeFromOptions(t *testing.T) {
	dir := t.TempDir()
	opts := sink.Options{JSONLBody: "base64"}
	u, err := sink.ParseOutput("file://"+dir+"/x.jsonl?format=jsonl&append=1", opts)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, opts)
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	r := jsonlRequest()
	r.Body = []byte("text")
	writeAll(t, s, []*record.Request{r})
	closeSink(t, s)
	b, err := os.ReadFile(filepath.Join(dir, "x.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if l := decodeLine(t, b); l.BodyEncoding != "base64" {
		t.Fatalf("body_encoding = %q, want base64 from Options.JSONLBody", l.BodyEncoding)
	}

	bad := sink.Options{JSONLBody: "hex"}
	u, err = sink.ParseOutput("file://"+dir+"/y.jsonl?format=jsonl", bad)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, bad); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("OpenAll with JSONLBody hex succeeded")
	} else if !strings.Contains(err.Error(), "jsonl") {
		t.Fatalf("error %q does not name the jsonl format", err)
	}
}

func TestJSONLHeadersKeepOrderAndDuplicates(t *testing.T) {
	r := jsonlRequest()
	r.Headers = []record.Header{
		{Name: "x-b", Value: "1"},
		{Name: "x-a", Value: "2"},
		{Name: "x-b", Value: "3"},
		{Name: "cookie", Value: "a=1"},
		{Name: "cookie", Value: "b=2"},
		{Name: "x-empty", Value: ""},
	}
	l := decodeLine(t, encodeJSONL(t, sink.JSONL{}, r))
	want := [][]string{{"x-b", "1"}, {"x-a", "2"}, {"x-b", "3"}, {"cookie", "a=1"}, {"cookie", "b=2"}, {"x-empty", ""}}
	if !reflect.DeepEqual(l.Headers, want) {
		t.Fatal("headers are not the [name, value] pairs in wire order with duplicates")
	}

	r.Headers = nil
	b := encodeJSONL(t, sink.JSONL{}, r)
	if !bytes.Contains(b, []byte(`"headers":[]`)) {
		t.Fatal("no headers is not encoded as an empty array")
	}
}

func TestJSONLNoAuthorizationEver(t *testing.T) {
	const name = "authorization"
	const secret = "Bearer s3cr3t-token"
	for mask := 0; mask < 1<<len(name); mask++ {
		cased := []byte(name)
		for i := range cased {
			if mask&(1<<i) != 0 {
				cased[i] -= 'a' - 'A'
			}
		}
		for pos := 0; pos < 3; pos++ {
			r := jsonlRequest()
			h := record.Header{Name: string(cased), Value: secret}
			r.Headers = append(r.Headers[:pos:pos], append([]record.Header{h}, r.Headers[pos:]...)...)
			b, err := sink.JSONL{}.Encode(r)
			if err == nil {
				t.Fatalf("header %q at %d: Encode succeeded", cased, pos)
			}
			if b != nil {
				t.Fatalf("header %q at %d: Encode returned output with its error", cased, pos)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("header %q at %d: error carries the header value", cased, pos)
			}
		}
	}
	// a name merely containing the word is not the authorization header
	r := jsonlRequest()
	r.Headers = append(r.Headers, record.Header{Name: "x-authorization-hint", Value: "v"})
	encodeJSONL(t, sink.JSONL{}, r)
}

func TestJSONLOneLineNoRawNewline(t *testing.T) {
	const nasty = "a\nb\rc d e\x00f\x7f"
	r := jsonlRequest()
	r.Headers = []record.Header{{Name: "x-nasty", Value: nasty}}
	r.Path = "/p\n?q=\r"
	r.Body = []byte(nasty)
	fake := &fakeRecord{Op: "SET", Args: []string{nasty}}
	for _, tc := range []struct {
		name string
		enc  sink.JSONL
		rec  record.Record
	}{
		{"http auto", sink.JSONL{}, r},
		{"http utf8", sink.JSONL{Body: "utf8"}, r},
		{"http base64", sink.JSONL{Body: "base64"}, r},
		{"other kind", sink.JSONL{}, fake},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := encodeJSONL(t, tc.enc, tc.rec)
			body := b[:len(b)-1]
			switch {
			case b[len(b)-1] != '\n':
				t.Fatal("line does not end in a newline")
			case bytes.ContainsAny(body, "\n\r"):
				t.Fatal("raw CR or LF inside the line")
			case bytes.ContainsRune(body, ' ') || bytes.ContainsRune(body, ' '):
				t.Fatal("raw U+2028/U+2029 inside the line")
			case !json.Valid(b):
				t.Fatal("line is not valid JSON")
			}
			if tc.rec != r {
				return
			}
			l := decodeLine(t, b)
			if len(l.Headers) != 1 || l.Headers[0][1] != nasty || l.Path != r.Path {
				t.Fatal("escaped header value or path does not round-trip")
			}
			if l.BodyEncoding == "utf8" && l.Body != nasty {
				t.Fatal("utf8 body does not round-trip")
			}
		})
	}
	// auto picks base64 here: the body has a NUL, a C0 control other than \t\n\r
	if l := decodeLine(t, encodeJSONL(t, sink.JSONL{}, r)); l.BodyEncoding != "base64" {
		t.Fatalf("auto body_encoding = %q for a body with NUL, want base64", l.BodyEncoding)
	}
}

func TestJSONLTimestampFields(t *testing.T) {
	started := time.Date(2026, 12, 1, 15, 30, 0, 120, time.FixedZone("x", 5*3600+1800))
	r := jsonlRequest()
	r.Started = started
	l := decodeLine(t, encodeJSONL(t, sink.JSONL{}, r))
	if want := started.UTC().Format(time.RFC3339Nano); l.TS != want {
		t.Fatalf("ts = %q, want %q", l.TS, want)
	}
	if !strings.HasSuffix(l.TS, "Z") {
		t.Fatalf("ts %q is not UTC", l.TS)
	}
	parsed, err := time.Parse(time.RFC3339Nano, l.TS)
	if err != nil || !parsed.Equal(started) {
		t.Fatalf("ts %q does not parse back to Started (%v)", l.TS, err)
	}
	ns, err := l.TSNs.Int64()
	if err != nil {
		t.Fatalf("ts_ns %q is not an integer: %v", l.TSNs, err)
	}
	if ns != started.UnixNano() || ns != parsed.UnixNano() {
		t.Fatalf("ts_ns = %d, want %d", ns, started.UnixNano())
	}
}

func TestJSONLWritesThroughFileSink(t *testing.T) {
	const n = 5
	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/x.jsonl?format=jsonl")
	var reqs []*record.Request
	for i := 0; i < n; i++ {
		r := jsonlRequest()
		r.ID[11] = byte(i)
		r.Body = append(r.Body, byte(i), '\n')
		reqs = append(reqs, r)
	}
	writeAll(t, s, reqs)
	closeSink(t, s)

	b, err := os.ReadFile(filepath.Join(dir, "x_0.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("x_0.jsonl has %d lines, want %d", len(lines), n)
	}
	for i, line := range lines {
		l := decodeLine(t, []byte(line+"\n"))
		if want := reqs[i].ID; l.ID != hexID(want) {
			t.Fatalf("line %d: id = %s, want %s", i, l.ID, hexID(want))
		}
	}
}

func hexID(id [12]byte) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range id {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

// fakeRecord is a record kind the jsonl encoder has never heard of.
type fakeRecord struct {
	record.Common
	Op   string
	Args []string
}

func (*fakeRecord) Kind() string { return "fake" }

func TestJSONLEncodesUnknownKindAsData(t *testing.T) {
	f := &fakeRecord{
		Common: record.Common{ID: [12]byte{1}, Started: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Source: "plain", Proto: "resp", Conn: "c1"},
		Op:     "SET",
		Args:   []string{"k", "v"},
	}
	b := encodeJSONL(t, sink.JSONL{}, f)
	if b[len(b)-1] != '\n' || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatal("output is not one newline-terminated line")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if string(m["kind"]) != `"fake"` {
		t.Fatalf("kind = %s, want \"fake\"", m["kind"])
	}
	want := []string{"ts", "ts_ns", "id", "kind", "source", "proto", "conn", "data"}
	if got := topKeys(t, b); !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
	wantData, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m["data"], wantData) {
		t.Fatal("data is not json.Marshal of the record")
	}
	for _, k := range []string{"method", "headers", "body"} {
		if _, ok := m[k]; ok {
			t.Fatalf("http key %s present for a non-http kind", k)
		}
	}

	// a kind whose Marshal fails is an error, not a broken line
	if _, err := (sink.JSONL{}).Encode(&badRecord{Ch: make(chan int)}); err == nil {
		t.Fatal("Encode of an unmarshalable record succeeded")
	} else if errors.Is(err, sink.ErrUnsupportedRecord) {
		t.Fatal("a marshal failure is reported as an unsupported kind")
	}
}

// badRecord cannot be marshalled: encoding/json refuses channels.
type badRecord struct {
	record.Common
	Ch chan int
}

func (*badRecord) Kind() string { return "bad" }

func TestJSONLEnvelopeOrderForAllKinds(t *testing.T) {
	want := []string{"ts", "ts_ns", "id", "kind", "source", "proto", "conn"}
	for _, tc := range []struct {
		name string
		rec  record.Record
	}{
		{"http", jsonlRequest()},
		{"fake", &fakeRecord{Op: "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := topKeys(t, encodeJSONL(t, sink.JSONL{}, tc.rec))
			if len(keys) < len(want) || !reflect.DeepEqual(keys[:len(want)], want) {
				t.Fatalf("first keys = %v, want %v", keys, want)
			}
		})
	}
}

// TestJSONLRejectsAnyCredentialHeader: a Request carrying any record.CredentialHeaders
// header, in any case and at any position, is refused; the error names the header and
// never carries its value.
func TestJSONLRejectsAnyCredentialHeader(t *testing.T) {
	const secret = "s3cr3t-credential-value"
	for _, name := range []string{"authorization", "proxy-authorization", "x-amz-security-token"} {
		for _, cased := range []string{name, strings.ToUpper(name), titleCase(name), alternateCase(name)} {
			for pos := 0; pos < 3; pos++ {
				r := jsonlRequest()
				h := record.Header{Name: cased, Value: secret}
				r.Headers = append(r.Headers[:pos:pos], append([]record.Header{h}, r.Headers[pos:]...)...)
				b, err := sink.JSONL{}.Encode(r)
				if err == nil {
					t.Fatalf("header %q at %d: Encode succeeded", cased, pos)
				}
				if b != nil {
					t.Fatalf("header %q at %d: Encode returned output with its error", cased, pos)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("header %q at %d: error carries the header value", cased, pos)
				}
				if !strings.Contains(err.Error(), name) {
					t.Errorf("header %q at %d: error %q does not name the header", cased, pos, err)
				}
			}
		}
		// a name merely containing a credential header's name is not that header
		r := jsonlRequest()
		r.Headers = append(r.Headers, record.Header{Name: name + "-hint", Value: "v"}, record.Header{Name: "x-" + name, Value: "v"})
		encodeJSONL(t, sink.JSONL{}, r)
	}
}

// titleCase upper-cases the first letter of each '-'-separated word: X-Amz-Security-Token.
func titleCase(s string) string {
	b := []byte(s)
	for i := range b {
		if (i == 0 || b[i-1] == '-') && 'a' <= b[i] && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

// alternateCase upper-cases every other letter: aUtHoRiZaTiOn.
func alternateCase(s string) string {
	b := []byte(s)
	for i := range b {
		if i%2 == 1 && 'a' <= b[i] && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}
