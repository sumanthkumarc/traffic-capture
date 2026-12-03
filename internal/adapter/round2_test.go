package adapter

// Regression tests for out-of-order dispatch (order.go), second set.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// TestMultiWriteBodyWithoutContentLengthNotEmitted: a body sent as several DATA writes
// with no content-length can't be length-checked, so if its END_STREAM frame is
// dispatched before an earlier DATA frame it would be emitted short. On TS-bearing
// connections such a request is dropped (lost), never emitted.
func TestMultiWriteBodyWithoutContentLengthNotEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	p1, p2, p3 := jsonBody(3000, 1), jsonBody(3000, 2), jsonBody(3000, 3)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)), // no content-length
		oneChunk(t, u, 120, dataFrameBytes(t, 1, p1, false)),
		oneChunk(t, u, 140, dataFrameBytes(t, 1, p3, true)), // END_STREAM before frame 2
		oneChunk(t, u, 130, dataFrameBytes(t, 1, p2, false)),
	)

	if recs := readRecords(t, out); len(recs) != 0 {
		t.Fatalf("got %d records, want 0 (the body would be %d bytes short)", len(recs), len(p2))
	}
	wantCounts(t, a.Stats(), 0, 0, 1, 0)
}

// TestRequireTSRejectsEventsWithoutTS: with RequireTS (set by the supervisor, whose
// bundled ecapture has patch 0003), a write event without a TS stops the adapter with a
// clear error instead of silently falling back to unprotected reassembly.
func TestRequireTSRejectsEventsWithoutTS(t *testing.T) {
	enc := newTestHPACKEncoder()
	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, h2Fields("/one"), jsonBody(100, 1)))

	var withTS, without bytes.Buffer
	for _, l := range (&ecapSim{uuid: "conn-1"}).write(t, 100, raw) {
		withTS.Write(l)
		withTS.WriteByte('\n')
	}
	without.Write(writeEvent(t, "conn-1", 0, raw))
	without.WriteByte('\n')

	a, _ := newTestAdapterOut(Config{RequireTS: true})
	if err := a.Run(&withTS); err != nil {
		t.Fatalf("Run with TS-bearing events: %v", err)
	}
	if a.Stats().Emitted != 1 {
		t.Fatalf("stats = %+v, want Emitted=1", a.Stats())
	}

	a, _ = newTestAdapterOut(Config{RequireTS: true})
	err := a.Run(bytes.NewReader(without.Bytes()))
	if err == nil || err.Error() != "ecapture events lack TS: needs patch 0003" {
		t.Fatalf("Run without TS: err = %v, want %q", err, "ecapture events lack TS: needs patch 0003")
	}

	a, _ = newTestAdapterOut(Config{}) // RequireTS false: unchanged behaviour
	if err := a.Run(bytes.NewReader(without.Bytes())); err != nil || a.Stats().Emitted != 1 {
		t.Fatalf("RequireTS=false: err=%v stats=%+v, want nil and Emitted=1", err, a.Stats())
	}
}

// TestRequireTSRejectsEventsWithoutLastPrev: the supervisor's bundled ecapture also
// carries patch 0004 (each event's Last and Prev fields); with RequireTS, a write event
// lacking either stops the adapter with a clear error instead of silently falling back
// to the old chunk-size rules (which drop every request a grpc-go 32KiB flush cuts).
func TestRequireTSRejectsEventsWithoutLastPrev(t *testing.T) {
	enc := newTestHPACKEncoder()
	raw := concatBytes([]byte(h2TestPreface), h2Request(t, enc, 1, h2Fields("/one"), jsonBody(100, 1)))
	const want = "ecapture events lack Last/Seg/Prev: needs patch 0004"
	for name, line := range map[string][]byte{
		"TS only":           oneChunk(t, "conn-1", 100, raw),
		"TS and Last":       eventLine(t, "conn-1", 0, "write", tsLastPreamble(100, true, raw)),
		"TS, Last and Prev": eventLine(t, "conn-1", 0, "write", []byte(fmt.Sprintf("PID:1, TID:7, Comm:c, FD:3, Tuple:[…], Type:WRITE, Last:1, Prev:0, TS:100, Len:%d\nData:\n%s", len(raw), raw))),
	} {
		a, _ := newTestAdapterOut(Config{RequireTS: true})
		err := a.Run(bytes.NewReader(append(line, '\n')))
		if err == nil || err.Error() != want {
			t.Errorf("%s: Run err = %v, want %q", name, err, want)
		}
		a, _ = newTestAdapterOut(Config{}) // RequireTS false: old rules, no error
		if err := a.Run(bytes.NewReader(append(line, '\n'))); err != nil || a.Stats().Emitted != 1 {
			t.Errorf("%s, RequireTS=false: err=%v stats=%+v, want nil and Emitted=1", name, err, a.Stats())
		}
	}
}

// TestHPACKDecodeErrorTaintsAndResets: a header block that fails to decode yields
// partial headers and leaves the decoder's table short of whatever the rest of the
// block inserted. The request must not be emitted, and the decoder must start over so
// later references don't resolve to the wrong entries.
func TestHPACKDecodeErrorTaintsAndResets(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	// Block 1 inserts :path /p1 ... and finally x-a: v1; cut it inside the x-a literal.
	full := enc.block(t, h2Fields("/p1", hpack.HeaderField{Name: "x-a", Value: "v1"}))
	cut := full[:len(full)-2]
	// Block 3 re-uses :path /p1 by index; with x-a missing from the decoder's table that
	// index would land on the wrong entry.
	reuse := h2Request(t, enc, 3, h2Fields("/p1"), jsonBody(100, 3))
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, concatBytes(headersFrameBytes(t, 1, cut, false, true), dataFrameBytes(t, 1, jsonBody(100, 1), true))),
		oneChunk(t, u, 120, reuse),
		oneChunk(t, u, 130, h2Request(t, newTestHPACKEncoder(), 5, h2Fields("/fresh"), jsonBody(100, 5))),
	)

	recs := parseRecords(t, out)
	checkNoWrongHeaders(t, recs, map[string]int{"/fresh": 1})
	if len(recs) != 1 || recs[0].path != "/fresh" {
		t.Fatalf("records = %+v, want only /fresh", recs)
	}
	s := a.Stats()
	if s.HpackErrs != 1 {
		t.Fatalf("stats = %+v, want HpackErrs=1", s)
	}
	wantCounts(t, s, 1, 1, 1, 0) // /fresh emitted, the re-use Partial, the failed block lost
}

// TestDelayedChunkOfEvictedOpenWriteDropped: orderState.open is bounded; once a
// write's TS has been evicted from it, a delayed chunk of that write is no longer
// recognised as one and would be parsed as if it started on a frame boundary. Late
// events with a TS at or below the highest evicted one are dropped and taint what's in
// flight instead.
func TestDelayedChunkOfEvictedOpenWriteDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	b1, b3, b5 := jsonBody(100, 1), jsonBody(100, 3), jsonBody(100, 5)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h2Request(t, enc, 1, h2Fields("/one"), b1)),
	)
	// maxOpenWrites+1 full-size writes (frames for the finished stream 1, ignored): each
	// may still have chunks to come, so the first one's TS is evicted from open.
	filler := dataFrameBytes(t, 1, bytes.Repeat([]byte{'x'}, ecaptureMaxChunk-9), false)
	for i := 0; i <= maxOpenWrites; i++ {
		feed(t, a, oneChunk(t, u, uint64(200+i), filler))
	}
	feed(t, a, oneChunk(t, u, 5000, headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true)))
	// A delayed chunk of the evicted write (TS 200) whose bytes happen to look like a
	// whole DATA frame for stream 3.
	feed(t, a, oneChunk(t, u, 200, dataFrameBytes(t, 3, []byte(`{"forged":true}`), true)))
	feed(t, a,
		oneChunk(t, u, 5100, dataFrameBytes(t, 3, b3, true)),
		oneChunk(t, u, 5200, h2Request(t, enc, 5, h2Fields("/five"), b5)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 0, 1)
}

// TestHTTP1WarnsOnce: HTTP/1.1 reassembly can still splice a request's writes under
// CPU throttling (only HTTP/2 is protected), so the first HTTP/1.1 connection triggers
// one warning through Config.Warn.
func TestHTTP1WarnsOnce(t *testing.T) {
	var warnings []string
	a, _ := newTestAdapterOut(Config{Warn: func(msg string) { warnings = append(warnings, msg) }})
	feed(t, a,
		oneChunk(t, "conn-1", 100, h1Req("/one", jsonBody(100, 1))),
		oneChunk(t, "conn-2", 110, h1Req("/two", jsonBody(100, 2))),
		oneChunk(t, "conn-1", 120, h1Req("/three", jsonBody(100, 3))),
	)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "HTTP/1.1 capture is experimental: under CPU throttling request bodies may be wrong") {
		t.Fatalf("warnings = %q, want exactly one HTTP/1.1 warning", warnings)
	}
	if s := a.Stats(); s.Emitted != 3 {
		t.Fatalf("stats = %+v, want Emitted=3", s)
	}
}
