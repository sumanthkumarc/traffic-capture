package adapter

import (
	"bytes"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

func TestH1ContentLength(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte(
		"POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 7\r\n\r\n{\"q\":1}" +
			"POST /two HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 7\r\n\r\n{\"q\":2}",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(recs), a.Stats())
	}
	report := validate.Check(recs, validate.Options{BodyCheck: "json"})
	if !report.OK() {
		t.Fatalf("report not OK: %+v", report)
	}
	if s := a.Stats(); s.Emitted != 2 || s.Requests != 2 || s.Partial != 0 {
		t.Fatalf("stats = %+v, want Emitted=2 Requests=2 Partial=0", s)
	}
	line0 := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	line1 := bytes.SplitN(recs[1].Payload, []byte(" "), 3)
	if string(line0[1]) != "/one" || string(line1[1]) != "/two" {
		t.Fatalf("paths = %q, %q, want /one, /two", line0[1], line1[1])
	}
}

func TestH1Chunked(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte(
		"POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4\r\ntest\r\n" +
			"3\r\ning\r\n" +
			"0\r\n\r\n",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	payload := recs[0].Payload
	if bytes.Contains(bytes.ToLower(payload), []byte("transfer-encoding")) {
		t.Fatalf("payload still contains Transfer-Encoding: %q", payload)
	}
	if !bytes.Contains(payload, []byte("Content-Length: 7\r\n")) {
		t.Fatalf("payload missing Content-Length: 7: %q", payload)
	}
	if !bytes.HasSuffix(payload, []byte("testing")) {
		t.Fatalf("payload body = %q, want to end with %q", payload, "testing")
	}
	// BodyCheck "none": "testing" isn't JSON, but this still verifies Content-Length
	// matches the de-chunked body length and no Authorization header leaked through.
	report := validate.Check(recs, validate.Options{BodyCheck: "none"})
	if !report.OK() {
		t.Fatalf("report not OK: %+v", report)
	}
}

// TestH1ChunkedThenPipelined is a regression test: dechunk used to
// find the end of a (trailer-less) chunked body by searching ahead for "\r\n\r\n", which
// incorrectly matched a pipelined second request's own header terminator and swallowed
// its request line/headers as if they were trailers, losing the whole request.
func TestH1ChunkedThenPipelined(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte(
		"POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4\r\ntest\r\n" +
			"3\r\ning\r\n" +
			"0\r\n\r\n" +
			"POST /two HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 2\r\n\r\n{}",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(recs), a.Stats())
	}
	if s := a.Stats(); s.Emitted != 2 || s.ResyncDrops != 0 {
		t.Fatalf("stats = %+v, want Emitted=2 ResyncDrops=0", s)
	}
	line0 := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	line1 := bytes.SplitN(recs[1].Payload, []byte(" "), 3)
	if string(line0[1]) != "/one" || string(line1[1]) != "/two" {
		t.Fatalf("paths = %q, %q, want /one, /two", line0[1], line1[1])
	}
	if !bytes.HasSuffix(recs[0].Payload, []byte("testing")) {
		t.Fatalf("record 0 body = %q, want to end with %q", recs[0].Payload, "testing")
	}
	if !bytes.HasSuffix(recs[1].Payload, []byte("{}")) {
		t.Fatalf("record 1 body = %q, want to end with %q", recs[1].Payload, "{}")
	}
}

// TestH1ChunkedWithTrailerThenPipelined is the same regression, but with one real
// trailer line before the terminating blank line — dechunk must consume trailer lines
// one at a time rather than ever searching ahead for "\r\n\r\n".
func TestH1ChunkedWithTrailerThenPipelined(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte(
		"POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4\r\ntest\r\n" +
			"3\r\ning\r\n" +
			"0\r\nX-Trailer: value\r\n\r\n" +
			"POST /two HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 2\r\n\r\n{}",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(recs), a.Stats())
	}
	if s := a.Stats(); s.Emitted != 2 || s.ResyncDrops != 0 {
		t.Fatalf("stats = %+v, want Emitted=2 ResyncDrops=0", s)
	}
	line0 := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	line1 := bytes.SplitN(recs[1].Payload, []byte(" "), 3)
	if string(line0[1]) != "/one" || string(line1[1]) != "/two" {
		t.Fatalf("paths = %q, %q, want /one, /two", line0[1], line1[1])
	}
	if bytes.Contains(bytes.ToLower(recs[0].Payload), []byte("x-trailer")) {
		t.Fatalf("record 0 payload still contains the trailer header: %q", recs[0].Payload)
	}
	if !bytes.HasSuffix(recs[0].Payload, []byte("testing")) {
		t.Fatalf("record 0 body = %q, want to end with %q", recs[0].Payload, "testing")
	}
	if !bytes.HasSuffix(recs[1].Payload, []byte("{}")) {
		t.Fatalf("record 1 body = %q, want to end with %q", recs[1].Payload, "{}")
	}
}

// TestH1ChunkedTrailerSplitAcrossEvents: the terminating "0\r\n" chunk arrives in one
// event, and the final blank-line "\r\n" that ends the chunked body arrives only in the
// next. dechunk must report h1Incomplete (not malformed, and not resync) while waiting.
func TestH1ChunkedTrailerSplitAcrossEvents(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	first := []byte(
		"POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4\r\ntest\r\n" +
			"3\r\ning\r\n" +
			"0\r\n",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, first)); err != nil {
		t.Fatalf("HandleLine (first): %v", err)
	}
	if s := a.Stats(); s.Emitted != 0 || s.ResyncDrops != 0 {
		t.Fatalf("stats after first event = %+v, want Emitted=0 ResyncDrops=0 (still incomplete)", s)
	}

	second := []byte("\r\n")
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, second)); err != nil {
		t.Fatalf("HandleLine (second): %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	if s := a.Stats(); s.Emitted != 1 || s.ResyncDrops != 0 {
		t.Fatalf("stats = %+v, want Emitted=1 ResyncDrops=0", s)
	}
	if !bytes.HasSuffix(recs[0].Payload, []byte("testing")) {
		t.Fatalf("record body = %q, want to end with %q", recs[0].Payload, "testing")
	}
}

func TestH1SplitAcrossEvents(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	headers := []byte("POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 7\r\n\r\n")
	body := []byte(`{"q":1}`)

	if err := a.HandleLine(writeEvent(t, "conn-1", 0, headers)); err != nil {
		t.Fatalf("HandleLine (headers): %v", err)
	}
	if s := a.Stats(); s.Emitted != 0 {
		t.Fatalf("stats.Emitted = %d before the body arrived, want 0", s.Emitted)
	}

	if err := a.HandleLine(writeEvent(t, "conn-1", 0, body)); err != nil {
		t.Fatalf("HandleLine (body): %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	if !bytes.HasSuffix(recs[0].Payload, body) {
		t.Fatalf("payload = %q, want to end with %q", recs[0].Payload, body)
	}
	if s := a.Stats(); s.Emitted != 1 || s.Requests != 1 {
		t.Fatalf("stats = %+v, want Emitted=1 Requests=1", s)
	}
}

// TestH1MidRequestAttachResyncs: the connection's very first captured write is the tail
// of a body whose request line/headers were sent before ecapture attached, so it
// matches neither the HTTP/2 preface/frame-header check nor any recognized HTTP/1.1
// method. Protocol detection can't decide from this write at all, so it's dropped
// (ResyncDrops++) and detection is retried on the next event, which is a full,
// self-contained request and must be emitted normally.
func TestH1MidRequestAttachResyncs(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	midBody := []byte("zzz tail of a body that started before attach zzz")
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, midBody)); err != nil {
		t.Fatalf("HandleLine (mid-body): %v", err)
	}
	if s := a.Stats(); s.ResyncDrops != 1 {
		t.Fatalf("stats.ResyncDrops = %d, want 1", s.ResyncDrops)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written yet, got %q", out.Bytes())
	}

	full := []byte("POST /ok HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 2\r\n\r\n{}")
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, full)); err != nil {
		t.Fatalf("HandleLine (full request): %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	line := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	if len(line) < 2 || string(line[1]) != "/ok" {
		t.Fatalf("record path = %q, want /ok", line)
	}
}

func TestH1TruncatedNotEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte("POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Length: 7\r\n\r\n{\"q\":1}")
	line := truncatedWriteEvent(t, "conn-1", 0, len(raw)+4096, raw)
	if err := a.HandleLine(line); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.Truncated != 1 {
		t.Fatalf("stats.Truncated = %d, want 1", s.Truncated)
	}
	if s.Emitted != 0 {
		t.Fatalf("stats.Emitted = %d, want 0", s.Emitted)
	}
	if s.Partial != 0 {
		t.Fatalf("stats.Partial = %d, want 0 (truncated requests are never emitted, not counted partial)", s.Partial)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written for a truncated event, got %q", out.Bytes())
	}
}

func TestFixtureH1Start(t *testing.T) {
	stats, recs, meta := runFixture(t, "h1_start")

	if stats.Emitted != int64(meta.Sent) {
		t.Errorf("Emitted = %d, want %d (meta.sent)", stats.Emitted, meta.Sent)
	}
	if stats.AuthRedacted != stats.Emitted {
		t.Errorf("AuthRedacted = %d, want %d (== Emitted)", stats.AuthRedacted, stats.Emitted)
	}

	report := validate.Check(recs, validate.Options{BodyCheck: "json"})
	if !report.OK() {
		t.Errorf("report not OK: %+v", report)
	}
}

// A header name padded with whitespace ("Authorization : x") is still Authorization:
// render must strip it, not forward it.
func TestH1PaddedAuthorizationStripped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte("POST /one HTTP/1.1\r\nHost: bench.local:9443\r\nAuthorization : Basic ZHVtbXk6ZHVtbXk=\r\n" +
		" Content-Length\t: 7\r\n\r\n{\"q\":1}")
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	if bytes.Contains(bytes.ToLower(recs[0].Payload), []byte("authorization")) {
		t.Fatalf("Authorization forwarded:\n%s", recs[0].Payload)
	}
	if report := validate.Check(recs, validate.Options{BodyCheck: "json"}); !report.OK() {
		t.Fatalf("report not OK: %+v\n%s", report, recs[0].Payload)
	}
	if s := a.Stats(); s.AuthRedacted != 1 || s.Emitted != 1 {
		t.Fatalf("stats = %+v, want AuthRedacted=1 Emitted=1", s)
	}
}

func TestAllowAuthorityH1Host(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstHost: "a.example", AllowAuthorities: []string{"b.example"}})

	raw := []byte(
		"POST /one HTTP/1.1\r\nHost: b.example\r\nContent-Length: 7\r\n\r\n{\"q\":1}" +
			"POST /two HTTP/1.1\r\nHost: c.example\r\nContent-Length: 7\r\n\r\n{\"q\":2}",
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(recs), a.Stats())
	}
	if s := a.Stats(); s.Emitted != 1 || s.AuthorityMismatch != 1 {
		t.Fatalf("stats = %+v, want Emitted=1 AuthorityMismatch=1", s)
	}
	line := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	if string(line[1]) != "/one" {
		t.Fatalf("emitted path = %q, want /one", line[1])
	}
}
