package adapter

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

const h2TestPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func newTestAdapterOut(cfg Config) (*Adapter, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return New(cfg, out), out
}

func readRecords(t *testing.T, out *bytes.Buffer) []validate.Record {
	t.Helper()
	recs, err := validate.ReadRecords(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	return recs
}

func TestH2FromStart(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	body := []byte(`{"q":1}`)
	raw := concatBytes(
		[]byte(h2TestPreface),
		h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), body),
		h2Request(t, enc, 3, reqFields("POST", "/two", "bench.local:9443"), body),
		h2Request(t, enc, 5, reqFields("POST", "/three", "bench.local:9443"), body),
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	report := validate.Check(recs, validate.Options{BodyCheck: "json"})
	if !report.OK() {
		t.Fatalf("report not OK: %+v", report)
	}
	if s := a.Stats(); s.Emitted != 3 || s.Partial != 0 {
		t.Fatalf("stats = %+v, want Emitted=3 Partial=0", s)
	}
}

func TestHeadersOutOfOrderDecodedInStreamOrder(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	body := []byte(`{"q":1}`)
	// Encode in true stream order (1, 3, 5) so the shared HPACK dynamic table grows the
	// way a real client's would, but deliver the wire bytes as 1, 5, 3.
	r1 := h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), body)
	r3 := h2Request(t, enc, 3, reqFields("POST", "/two", "bench.local:9443"), body)
	r5 := h2Request(t, enc, 5, reqFields("POST", "/three", "bench.local:9443"), body)

	raw := concatBytes([]byte(h2TestPreface), r1, r5, r3)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	report := validate.Check(recs, validate.Options{BodyCheck: "json"})
	if !report.OK() {
		t.Fatalf("report not OK: %+v", report)
	}
	if s := a.Stats(); s.Partial != 0 {
		t.Fatalf("stats = %+v, want Partial=0", s)
	}
	// Headers are decoded in sid order (so the shared HPACK dynamic table stays
	// aligned), but a stream is only *emitted* once its body also completes, and body
	// completion here does not follow sid order (stream 5's DATA arrives on the wire
	// before stream 3's). So assert the three paths all decoded correctly as a set,
	// not that they were written out in sid order.
	gotPaths := map[string]bool{}
	for _, rec := range recs {
		line := bytes.SplitN(rec.Payload, []byte(" "), 3)
		if len(line) < 2 {
			t.Fatalf("malformed request line in payload: %q", rec.Payload)
		}
		gotPaths[string(line[1])] = true
	}
	for _, want := range []string{"/one", "/two", "/three"} {
		if !gotPaths[want] {
			t.Errorf("missing decoded path %q in records: %v", want, gotPaths)
		}
	}
}

func TestDuplicateHeadersWriteDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	body := []byte(`{"q":1}`)
	r1 := h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), body)
	r3 := h2Request(t, enc, 3, reqFields("POST", "/two", "bench.local:9443"), body)

	// ecapture re-fires the write uprobe: the same stream-1 request bytes arrive twice.
	raw := concatBytes([]byte(h2TestPreface), r1, r1, r3)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	if s := a.Stats(); s.DupFrames < 1 {
		t.Fatalf("stats.DupFrames = %d, want >= 1", s.DupFrames)
	}
	recs := readRecords(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2 (duplicate dropped): %+v", len(recs), a.Stats())
	}
	line := bytes.SplitN(recs[1].Payload, []byte(" "), 3)
	if len(line) < 2 || string(line[1]) != "/two" {
		t.Fatalf("second record path = %q, want /two", line)
	}
	if s := a.Stats(); s.Partial != 0 {
		t.Fatalf("stats.Partial = %d, want 0", s.Partial)
	}
}

func TestDuplicateDataFrameDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	block := enc.block(t, reqFields("POST", "/one", "bench.local:9443"))
	chunkA := []byte("AAAAAAAAAA")
	chunkB := []byte("BBBBBBBBBB")
	raw := concatBytes(
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, block, false, true),
		dataFrameBytes(t, 1, chunkA, false),
		dataFrameBytes(t, 1, chunkA, false), // exact duplicate of the previous DATA frame
		dataFrameBytes(t, 1, chunkB, true),
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	if s := a.Stats(); s.DupFrames < 1 {
		t.Fatalf("stats.DupFrames = %d, want >= 1", s.DupFrames)
	}
	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	wantBody := append(append([]byte{}, chunkA...), chunkB...)
	if !bytes.HasSuffix(recs[0].Payload, wantBody) {
		t.Fatalf("payload = %q, want to end with %q (duplicate chunk must appear once)", recs[0].Payload, wantBody)
	}
}

func TestDataBeforeHeaders(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	block1 := enc.block(t, reqFields("POST", "/one", "bench.local:9443"))
	body1 := []byte(`{"n":1}`)
	block3 := enc.block(t, reqFields("POST", "/three", "bench.local:9443"))
	body3 := []byte(`{"n":3}`)

	raw := concatBytes(
		[]byte(h2TestPreface),
		// Stream 1 anchors nextSid and completes normally.
		headersFrameBytes(t, 1, block1, false, true),
		dataFrameBytes(t, 1, body1, true),
		// Stream 3's DATA arrives before its own HEADERS.
		dataFrameBytes(t, 3, body3, true),
		headersFrameBytes(t, 3, block3, false, true),
	)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(recs), a.Stats())
	}
	if s := a.Stats(); s.Partial != 0 {
		t.Fatalf("stats.Partial = %d, want 0", s.Partial)
	}
	if !bytes.HasSuffix(recs[1].Payload, body3) {
		t.Fatalf("second record payload = %q, want to end with body %q", recs[1].Payload, body3)
	}
}

func TestMidConnectionUnknownPathIsPartial(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	// A real client would have sent 5 identical requests before the capture attached;
	// each later one (after the first) collapses to a pure dynamic-table index for
	// :path/:authority in the real encoder. We only feed the 6th to our adapter, whose
	// decoder never saw the earlier blocks, so it cannot resolve those indices.
	fields := reqFields("POST", "/constant", "bench.local:9443")
	for i := 0; i < 5; i++ {
		enc.block(t, fields) // advances the shared dynamic table; discarded
	}
	sixth := h2Request(t, enc, 11, fields, []byte(`{"n":6}`))

	raw := concatBytes([]byte(h2TestPreface), sixth)
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.Partial != 1 {
		t.Fatalf("stats.Partial = %d, want 1 (stats: %+v)", s.Partial, s)
	}
	if s.Emitted != 0 {
		t.Fatalf("stats.Emitted = %d, want 0", s.Emitted)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written for a partial request, got %q", out.Bytes())
	}
}

func TestAuthorizationStripped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	fields := reqFields("POST", "/one", "bench.local:9443",
		hpack.HeaderField{Name: "authorization", Value: "Basic ZHVtbXk6ZHVtbXk="},
		hpack.HeaderField{Name: "content-type", Value: "application/json"},
	)
	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, fields, []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if bytes.Contains(bytes.ToLower(recs[0].Payload), []byte("authorization")) {
		t.Fatalf("payload still contains an authorization header: %q", recs[0].Payload)
	}
	if s := a.Stats(); s.AuthRedacted != 1 {
		t.Fatalf("stats.AuthRedacted = %d, want 1", s.AuthRedacted)
	}
}

func TestAuthorityMismatchDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstHost: "a.example"})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "b.example:443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.AuthorityMismatch != 1 {
		t.Fatalf("stats.AuthorityMismatch = %d, want 1", s.AuthorityMismatch)
	}
	if s.Emitted != 0 {
		t.Fatalf("stats.Emitted = %d, want 0", s.Emitted)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written for an authority mismatch, got %q", out.Bytes())
	}
}

func TestAllowAuthorityAccepted(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstHost: "a.example", AllowAuthorities: []string{"b.example"}})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "b.example:443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.Emitted != 1 || s.AuthorityMismatch != 0 {
		t.Fatalf("stats = %+v, want Emitted=1 AuthorityMismatch=0", s)
	}
	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	// The record keeps the request's own authority; it is not rewritten to DstHost.
	if !bytes.Contains(recs[0].Payload, []byte("\r\nHost: b.example:443\r\n")) {
		t.Fatalf("record does not carry the request's own Host b.example:443")
	}
}

func TestAllowAuthorityOtherStillDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstHost: "a.example", AllowAuthorities: []string{"b.example"}})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "c.example"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.AuthorityMismatch != 1 || s.Emitted != 0 {
		t.Fatalf("stats = %+v, want AuthorityMismatch=1 Emitted=0", s)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written for an authority mismatch, got %d bytes", out.Len())
	}
}

func TestAllowAuthorityCaseAndPortIgnored(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstHost: "a.example", AllowAuthorities: []string{"b.example"}})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "B.EXAMPLE:8443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.Emitted != 1 || s.AuthorityMismatch != 0 {
		t.Fatalf("stats = %+v, want Emitted=1 AuthorityMismatch=0", s)
	}
	if recs := readRecords(t, out); len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
}

// TestAllowAuthorityNeedsDstHost: the list alone never turns the guard on.
func TestAllowAuthorityNeedsDstHost(t *testing.T) {
	a, out := newTestAdapterOut(Config{AllowAuthorities: []string{"b.example"}})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "c.example"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.Emitted != 1 || s.AuthorityMismatch != 0 {
		t.Fatalf("stats = %+v, want Emitted=1 AuthorityMismatch=0", s)
	}
	if recs := readRecords(t, out); len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
}

func TestOtherPortIgnored(t *testing.T) {
	a, out := newTestAdapterOut(Config{DstPort: 9443})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-1", 9444, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	if s := a.Stats(); s.Events != 0 {
		t.Fatalf("stats.Events = %d, want 0", s.Events)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written, got %q", out.Bytes())
	}
}

func TestTruncatedEventNotEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), []byte(`{"q":1}`)))
	// Declare a Len far larger than the actual captured bytes.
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
		t.Fatalf("stats.Partial = %d, want 0 (truncated streams are never emitted, not counted partial)", s.Partial)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing written for a truncated event, got %q", out.Bytes())
	}
}

func TestStreamCapDropsOldest(t *testing.T) {
	a, _ := newTestAdapterOut(Config{})

	const n = maxStreamsPerConn + 50
	raw := []byte(h2TestPreface)
	for i := 0; i < n; i++ {
		sid := uint32(2*i + 1)
		// No END_HEADERS: the stream stays pending (never decoded, never emitted, never
		// removed from c.streams on its own), so every one of these adds a map entry.
		raw = append(raw, headersFrameBytes(t, sid, []byte{0x00}, false, false)...)
	}
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	c := a.conns["conn-1"]
	if c == nil {
		t.Fatalf("connection state missing")
	}
	if len(c.streams) > maxStreamsPerConn {
		t.Fatalf("len(c.streams) = %d, want <= %d", len(c.streams), maxStreamsPerConn)
	}
	if got, want := a.Stats().LostStreams, int64(n-maxStreamsPerConn); got != want {
		t.Fatalf("stats.LostStreams = %d, want %d", got, want)
	}
}

// TestStreamCapEvictingNextSidDoesNotStall is a regression test: an
// eviction that removes exactly the stream at c.nextSid must not stall decode forever.
// It builds: a pending (never-completing) stream at sid 1, which anchors c.nextSid at
// 1; a fully-formed, decodable request at sid 3 right behind it (so it just waits,
// already hdrDone+ended, for its turn); then enough more pending filler streams to
// push the connection over the cap. The cap eviction that removes sid 1 (still ==
// c.nextSid, never decoded) must jump c.nextSid to the next remaining sid (3) and
// drain it immediately, rather than leaving drain permanently stuck looking for a sid
// 1 that no longer exists.
func TestStreamCapEvictingNextSidDoesNotStall(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	raw := []byte(h2TestPreface)
	// sid 1: anchors c.nextSid, never completes (no END_HEADERS) -> stays pending.
	raw = append(raw, headersFrameBytes(t, 1, []byte{0x00}, false, false)...)
	// sid 3: a complete, decodable request from a fresh encoder/table (matching our
	// still-untouched decoder state), queued right behind sid 1.
	enc := newTestHPACKEncoder()
	raw = append(raw, h2Request(t, enc, 3, reqFields("POST", "/legit", "bench.local:9443"), []byte(`{"q":1}`))...)
	// Enough more pending fillers (sids 5, 7, ...) to push the connection from 2
	// streams to maxStreamsPerConn+1, forcing exactly one cap eviction: the lowest
	// remaining sid at that point is 1, which is still c.nextSid.
	const fillers = maxStreamsPerConn - 1
	for i := 0; i < fillers; i++ {
		sid := uint32(5 + 2*i)
		raw = append(raw, headersFrameBytes(t, sid, []byte{0x00}, false, false)...)
	}

	if err := a.HandleLine(writeEvent(t, "conn-1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	s := a.Stats()
	if s.HdrGaps < 1 {
		t.Fatalf("stats.HdrGaps = %d, want >= 1 (evicting the stream at nextSid must count as a gap)", s.HdrGaps)
	}
	if s.Emitted < 1 {
		t.Fatalf("stats.Emitted = %d, want >= 1 (the sid-3 request must not be stuck behind the evicted sid-1 slot)", s.Emitted)
	}

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	line := bytes.SplitN(recs[0].Payload, []byte(" "), 3)
	if len(line) < 2 || string(line[1]) != "/legit" {
		t.Fatalf("record path = %q, want /legit", line)
	}
}

func TestIdleConnEvicted(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a, _ := newTestAdapterOut(Config{Now: func() time.Time { return now }})
	enc := newTestHPACKEncoder()

	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-A", 0, raw)); err != nil {
		t.Fatalf("HandleLine (A): %v", err)
	}
	if _, ok := a.conns["conn-A"]; !ok {
		t.Fatalf("conn-A missing right after its own event")
	}

	now = now.Add(6 * time.Minute)
	raw2 := concatBytes([]byte(h2TestPreface), h2Request(t, newTestHPACKEncoder(), 1, reqFields("POST", "/two", "bench.local:9443"), []byte(`{"q":1}`)))
	if err := a.HandleLine(writeEvent(t, "conn-B", 0, raw2)); err != nil {
		t.Fatalf("HandleLine (B): %v", err)
	}

	if _, ok := a.conns["conn-A"]; ok {
		t.Fatalf("conn-A should have been evicted as idle after 6 minutes, got %d conns: %v", len(a.conns), mapKeys(a.conns))
	}
	if _, ok := a.conns["conn-B"]; !ok {
		t.Fatalf("conn-B missing")
	}
}

func mapKeys(m map[string]*conn) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestStatsConcurrentWithRun(t *testing.T) {
	jsonl, _ := loadFixture(t, "h2_start")
	var out bytes.Buffer
	a := New(Config{DstPort: 9443, DstHost: "bench.local"}, &out)

	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := a.Run(bytes.NewReader(jsonl)); err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	for {
		select {
		case <-done:
			_ = a.Stats() // one last read after Run returns
			return
		default:
			_ = a.Stats()
		}
	}
}

func TestProcessLogForwarded(t *testing.T) {
	var gotLevel, gotMsg string
	a, _ := newTestAdapterOut(Config{LogFunc: func(level, msg string, _ []LogField) {
		gotLevel, gotMsg = level, msg
	}})

	line := processLogLine(t, "warn", "text mode: for more complete data, use pcapng")
	if err := a.HandleLine(line); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	if gotLevel != "warn" {
		t.Fatalf("LogFunc level = %q, want %q", gotLevel, "warn")
	}
	if gotMsg == "" {
		t.Fatalf("LogFunc message was empty")
	}
}

// An emitted record that left out an undecodable header field (here content-type,
// indexed into a dynamic-table entry the decoder never saw) is counted in HdrUnknown;
// a fully decoded one is not.
func TestHdrUnknownCountsEmittedRecordsMissingHeaders(t *testing.T) {
	a, out := newTestAdapterOut(Config{})

	// conn-1: the capture attached after content-type was inserted into the table.
	enc := newTestHPACKEncoder()
	ct := hpack.HeaderField{Name: "content-type", Value: "application/json"}
	enc.block(t, []hpack.HeaderField{ct}) // advances the shared dynamic table; discarded
	mid := h2Request(t, enc, 3, reqFields("POST", "/mid", "", ct), []byte(`{"n":1}`))
	if err := a.HandleLine(writeEvent(t, "conn-1", 0, concatBytes([]byte(h2TestPreface), mid))); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	// conn-2: from the start, every field decodes.
	full := h2Request(t, newTestHPACKEncoder(), 1, reqFields("POST", "/full", "", ct), []byte(`{"n":2}`))
	if err := a.HandleLine(writeEvent(t, "conn-2", 0, concatBytes([]byte(h2TestPreface), full))); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	if s := a.Stats(); s.Emitted != 2 || s.HdrUnknown != 1 {
		t.Fatalf("stats = %+v, want Emitted=2 HdrUnknown=1", s)
	}
	recs := readRecords(t, out)
	if len(recs) != 2 || bytes.Contains(recs[0].Payload, []byte("content-type")) || !bytes.Contains(recs[1].Payload, []byte("content-type")) {
		t.Fatalf("records = %q", recs)
	}
}

// The other zerolog fields of a forwarded log (here "dst filter added"'s host and ip)
// reach LogFunc, sorted by key; time is dropped.
func TestProcessLogFieldsForwarded(t *testing.T) {
	var gotMsg string
	var gotFields []LogField
	a, _ := newTestAdapterOut(Config{LogFunc: func(level, msg string, fields []LogField) {
		gotMsg, gotFields = msg, fields
	}})

	runLog := `{"level":"info","ip":"10.0.0.7","host":"bench.local","n":3,"time":"2026-11-27T00:00:00Z","message":"dst filter added"}`
	line, err := json.Marshal(ecaptureProcessLog{LogType: "LOG_TYPE_PROCESS_LOG", RunLog: runLog})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := a.HandleLine(line); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	want := []LogField{{"host", "bench.local"}, {"ip", "10.0.0.7"}, {"n", "3"}}
	if gotMsg != "dst filter added" || !reflect.DeepEqual(gotFields, want) {
		t.Fatalf("LogFunc got (%q, %v), want (%q, %v)", gotMsg, gotFields, "dst filter added", want)
	}
}

// The tcp module's hook-route lines are info level but reach LogFunc (tcap reads the
// route from them and shows ecapture's WARNING); other info lines, including the
// fexit-fallback line that carries the whole verifier log, do not.
func TestProcessLogForwardsTCPHookLines(t *testing.T) {
	var got []string
	a, _ := newTestAdapterOut(Config{LogFunc: func(level, msg string, fields []LogField) {
		got = append(got, msg)
	}})
	for _, msg := range []string{
		"tcp module: hooks=fexit (BPF trampoline; no kretprobe return-slot limit)",
		"tcp module: hooks=kprobe",
		"tcp module: WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=24 for the whole host; ... Reason: --hook kprobe",
		"tcp module: fexit route failed to load or attach, falling back to kprobe",
		"TCP probe started successfully",
	} {
		runLog, _ := json.Marshal(map[string]string{"level": "info", "probe": "tcp", "message": msg})
		line, err := json.Marshal(ecaptureProcessLog{LogType: "LOG_TYPE_PROCESS_LOG", RunLog: string(runLog)})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := a.HandleLine(line); err != nil {
			t.Fatalf("HandleLine: %v", err)
		}
	}
	if len(got) != 3 || !strings.HasPrefix(got[0], "tcp module: hooks=fexit") || got[1] != "tcp module: hooks=kprobe" || !strings.HasPrefix(got[2], "tcp module: WARNING:") {
		t.Fatalf("LogFunc got %q, want the two hooks lines and the WARNING only", got)
	}
}
