package adapter

// Regression tests for out-of-order dispatch (order.go): under capture CPU pressure ecapture's --perf-reorder
// dispatches events out of kernel-timestamp (TS) order, so chunks of one >16KB write
// (same TS) can arrive separated by later writes, and whole writes can arrive late. The
// adapter must never emit a record built from misordered bytes, and must count what it
// drops. Event shapes mirror ecapture v2.12.0 + patch 0003: one event per <=16384-byte
// chunk, every chunk of one write carrying the write's TS in the text preamble.

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// tsPreamble is the ecapture text preamble with patch 0003's TS field.
func tsPreamble(ts uint64, data []byte) []byte {
	return []byte(fmt.Sprintf("PID:1, TID:7, Comm:c, FD:3, Tuple:[…], Type:WRITE, TS:%d, Len:%d\nData:\n", ts, len(data)) + string(data))
}

// writeChunks returns the event lines ecapture emits for one hooked write: the write
// split into ecaptureMaxChunk-byte chunks, each carrying the same TS.
func writeChunks(t *testing.T, uuid string, ts uint64, write []byte) [][]byte {
	t.Helper()
	var lines [][]byte
	for off := 0; off < len(write); off += ecaptureMaxChunk {
		end := off + ecaptureMaxChunk
		if end > len(write) {
			end = len(write)
		}
		lines = append(lines, eventLine(t, uuid, 0, "write", tsPreamble(ts, write[off:end])))
	}
	return lines
}

// oneChunk asserts write fits one ecapture event and returns that event line.
func oneChunk(t *testing.T, uuid string, ts uint64, write []byte) []byte {
	t.Helper()
	l := writeChunks(t, uuid, ts, write)
	if len(l) != 1 {
		t.Fatalf("write of %d bytes is %d chunks, want 1", len(write), len(l))
	}
	return l[0]
}

func feed(t *testing.T, a *Adapter, lines ...[]byte) {
	t.Helper()
	for _, l := range lines {
		if err := a.HandleLine(l); err != nil {
			t.Fatalf("HandleLine: %v", err)
		}
	}
}

// jsonBody returns a deterministic JSON body of exactly n bytes.
func jsonBody(n int, seed byte) []byte {
	const pre, post = `{"q":"`, `"}`
	b := make([]byte, 0, n)
	b = append(b, pre...)
	for i := 0; len(b) < n-len(post); i++ {
		b = append(b, "0123456789abcdef"[(i+int(seed))%16])
	}
	return append(b, post...)
}

// recordBodies returns each emitted record's path and body.
func recordBodies(t *testing.T, out *bytes.Buffer) map[string][]byte {
	t.Helper()
	got := map[string][]byte{}
	for _, r := range readRecords(t, out) {
		p := r.Payload
		line := p[:bytes.Index(p, []byte("\r\n"))]
		path := strings.Fields(string(line))[1]
		body := p[bytes.Index(p, []byte("\r\n\r\n"))+4:]
		if _, dup := got[path]; dup {
			t.Fatalf("path %s emitted twice", path)
		}
		got[path] = body
	}
	return got
}

func wantExactly(t *testing.T, got map[string][]byte, want map[string][]byte) {
	t.Helper()
	for p, b := range got {
		w, ok := want[p]
		if !ok {
			t.Errorf("unexpected record %s emitted (len %d): it was built from misordered data", p, len(b))
			continue
		}
		if !bytes.Equal(b, w) {
			t.Errorf("record %s body differs from what the client sent (len %d vs %d)", p, len(b), len(w))
		}
	}
	for p := range want {
		if _, ok := got[p]; !ok {
			t.Errorf("record %s missing", p)
		}
	}
}

// wantCounts asserts the per-request accounting exactly: every request lands in one
// of Emitted, Partial, LostStreams and OutOfOrder.
func wantCounts(t *testing.T, s Stats, emitted, partial, lost, ooo int64) {
	t.Helper()
	if s.Emitted != emitted || s.Partial != partial || s.LostStreams != lost || s.OutOfOrder != ooo {
		t.Fatalf("stats = %+v, want Emitted=%d Partial=%d LostStreams=%d OutOfOrder=%d", s, emitted, partial, lost, ooo)
	}
}

func h2Fields(path string, extra ...hpack.HeaderField) []hpack.HeaderField {
	return reqFields("POST", path, "bench.local:9443", append([]hpack.HeaderField{{Name: "content-type", Value: "application/json"}}, extra...)...)
}

func withCL(n int) hpack.HeaderField {
	return hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(n)}
}

// TestDisplacedWriteChunkNeverEmitted reproduces an e2e corruption exactly: a
// request whose body is one DATA frame larger than 16KB is captured as several same-TS
// chunks, and ecapture dispatches later writes (the next request) between them. The
// old adapter let the DATA frame's payload absorb the next request's frames (correct
// length, wrong bytes), then misparsed the late chunk as frame headers and stalled.
func TestDisplacedWriteChunkNeverEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	big := jsonBody(40000, 1) // one DATA frame of 40009 bytes -> chunks 16384, 16384, 7241
	b3, b5 := jsonBody(5000, 3), jsonBody(3000, 5)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)
	d1 := writeChunks(t, u, 120, dataFrameBytes(t, 1, big, true))
	h3 := headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true)
	h5 := headersFrameBytes(t, 5, enc.block(t, h2Fields("/five")), false, true)
	if len(d1) != 3 {
		t.Fatalf("setup: %d chunks, want 3", len(d1))
	}

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h1),
		d1[0], d1[1], // first two chunks of sid 1's DATA write
		oneChunk(t, u, 130, h3), // later writes dispatched before the last chunk
		oneChunk(t, u, 140, dataFrameBytes(t, 3, b3, true)),
		d1[2], // late continuation chunk (TS 120)
		oneChunk(t, u, 150, h5),
		oneChunk(t, u, 160, dataFrameBytes(t, 5, b5, true)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 0, 1)
}

// TestDisplacedOneByteTailNeverEmitted is the other observed shape: a 16385-byte DATA
// write (16384 + 1-byte chunk) whose 1-byte tail is dispatched after the next write, so
// the old adapter completed the body with the next frame's first byte (0x00).
func TestDisplacedOneByteTailNeverEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	big := jsonBody(16376, 1) // DATA frame of exactly 16385 bytes
	b3 := jsonBody(2000, 3)
	d1 := writeChunks(t, u, 120, dataFrameBytes(t, 1, big, true))
	if len(d1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(d1))
	}

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)),
		d1[0],
		oneChunk(t, u, 130, headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true)),
		d1[1], // the 1-byte tail, late
		oneChunk(t, u, 140, dataFrameBytes(t, 3, b3, true)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
	wantCounts(t, a.Stats(), 1, 0, 0, 1)
}

// TestDataFramesOfOneStreamOutOfOrderNotEmitted: whole DATA writes of one stream
// dispatched out of TS order would concatenate the body in the wrong order (same
// length, wrong bytes). The stream must be dropped; other streams are unaffected.
func TestDataFramesOfOneStreamOutOfOrderNotEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	p1, p2, p3 := jsonBody(3000, 1), jsonBody(3000, 2), jsonBody(3000, 3)
	b3 := jsonBody(1000, 4)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)),
		oneChunk(t, u, 130, dataFrameBytes(t, 1, p2, false)),
		oneChunk(t, u, 120, dataFrameBytes(t, 1, p1, false)), // late: belongs before p2
		oneChunk(t, u, 140, dataFrameBytes(t, 1, p3, true)),
		oneChunk(t, u, 150, h2Request(t, enc, 3, h2Fields("/three"), b3)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
	wantCounts(t, a.Stats(), 1, 0, 0, 1)
}

// TestEndStreamBeforeEarlierDataCaughtByContentLength: when a stream's END_STREAM DATA
// frame is dispatched before an earlier DATA frame, the request completes before the
// late frame is seen. The declared content-length no longer matches the reassembled
// body, so the record must be dropped rather than re-labelled with a "correct" length.
func TestEndStreamBeforeEarlierDataCaughtByContentLength(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	p1, p2 := jsonBody(3000, 1), jsonBody(3000, 2)
	b3 := jsonBody(1000, 4)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(p1)+len(p2)))), false, true)),
		oneChunk(t, u, 130, dataFrameBytes(t, 1, p2, true)), // END_STREAM first
		oneChunk(t, u, 120, dataFrameBytes(t, 1, p1, false)),
		oneChunk(t, u, 150, h2Request(t, enc, 3, h2Fields("/three", withCL(len(b3))), b3)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
	wantCounts(t, a.Stats(), 1, 0, 1, 0) // content-length mismatch: lost
}

// TestLostSamplesLogTaintsInFlightStreams: ecapture logs "Perf buffer full, samples
// lost" per CPU ring, not per connection, so every request in flight at that point may
// be missing bytes and must not be emitted. Requests that start afterwards are fine.
func TestLostSamplesLogTaintsInFlightStreams(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	p1, p2 := jsonBody(3000, 1), jsonBody(3000, 2)
	b3 := jsonBody(1000, 4)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)),
		oneChunk(t, u, 120, dataFrameBytes(t, 1, p1, false)),
		processLogLine(t, "warn", "Perf buffer full, samples lost"),
		oneChunk(t, u, 140, dataFrameBytes(t, 1, p2, true)),
		oneChunk(t, u, 150, h2Request(t, enc, 3, h2Fields("/three"), b3)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
	wantCounts(t, a.Stats(), 1, 0, 1, 0)
}

// TestSkippedStreamIDsCountedOnce: when skipGap gives up on a header block that has
// not arrived (here sid 3's, dispatched far too late), that stream is counted in
// LostStreams exactly once -- previously a stream never seen at all was not counted --
// and not again when its HEADERS frame finally shows up.
func TestSkippedStreamIDsCountedOnce(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h2Request(t, enc, 1, h2Fields("/one"), jsonBody(100, 1))),
	)
	// sid 3's block is encoded on its own table so the shared encoder (and so the
	// adapter's decoder) stays aligned for the later requests.
	late3 := headersFrameBytes(t, 3, newTestHPACKEncoder().block(t, h2Fields("/three")), true, true)
	ts := uint64(130)
	n := maxPendingBlocks + 1
	for i := 0; i < n; i++ {
		sid := uint32(5 + 2*i)
		feed(t, a, oneChunk(t, u, ts, h2Request(t, enc, sid, h2Fields(fmt.Sprintf("/r%d", sid)), jsonBody(100, byte(i)))))
		ts += 10
	}
	feed(t, a, oneChunk(t, u, 120, late3)) // the missing block, far too late

	s := a.Stats()
	if s.HdrGaps != 1 || s.LostStreams != 1 || s.Emitted != int64(n+1) {
		t.Fatalf("stats = %+v, want HdrGaps=1 LostStreams=1 Emitted=%d", s, n+1)
	}
	if got := len(readRecords(t, out)); int64(got) != s.Emitted {
		t.Fatalf("records=%d, stats.Emitted=%d", got, s.Emitted)
	}
}

// h1Req renders one HTTP/1.1 request with a Content-Length body.
func h1Req(path string, body []byte) []byte {
	return []byte(fmt.Sprintf("POST %s HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body))
}

// TestH1LateWriteNeverEmittedCorrupt: an HTTP/1.1 request whose header write is
// dispatched after its body write. The old adapter resync-dropped the body, buffered the
// late headers, then took the next request's bytes as their body.
func TestH1LateWriteNeverEmittedCorrupt(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	const u = "conn-1"

	b0, b1, b2 := jsonBody(200, 0), jsonBody(300, 1), jsonBody(400, 2)
	r1 := h1Req("/one", b1)
	hdr1, body1 := r1[:len(r1)-len(b1)], r1[len(r1)-len(b1):]
	feed(t, a,
		oneChunk(t, u, 100, h1Req("/zero", b0)),
		oneChunk(t, u, 120, body1), // body write first
		oneChunk(t, u, 110, hdr1),  // then its (late) header write
		oneChunk(t, u, 130, h1Req("/two", b2)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/zero": b0, "/two": b2})
	wantCounts(t, a.Stats(), 2, 0, 0, 1)
}

// TestH1DisplacedChunkNeverEmitted: an HTTP/1.1 request written in one >16KB write
// whose second chunk is dispatched after the next request.
func TestH1DisplacedChunkNeverEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	const u = "conn-1"

	b0, b1, b2 := jsonBody(200, 0), jsonBody(20000, 1), jsonBody(400, 2)
	c1 := writeChunks(t, u, 110, h1Req("/one", b1))
	if len(c1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(c1))
	}
	feed(t, a,
		oneChunk(t, u, 100, h1Req("/zero", b0)),
		c1[0],
		oneChunk(t, u, 130, h1Req("/two", b2)),
		c1[1], // late
		oneChunk(t, u, 140, h1Req("/three", b0)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/zero": b0, "/two": b2, "/three": b0})
	wantCounts(t, a.Stats(), 3, 0, 0, 1)
}

// TestInOrderChunksStillReassembled: the ordering checks must not reject the normal
// case -- a >16KB DATA write whose chunks arrive back to back, interleaved with other
// streams' whole writes before and after it.
func TestInOrderChunksStillReassembled(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	big, b3 := jsonBody(49144, 1), jsonBody(5000, 3)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)
	h3 := headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true)
	lines := [][]byte{oneChunk(t, u, 100, []byte(h2TestPreface)), oneChunk(t, u, 110, h1), oneChunk(t, u, 115, h3)}
	lines = append(lines, writeChunks(t, u, 120, dataFrameBytes(t, 1, big, true))...)
	lines = append(lines, oneChunk(t, u, 130, dataFrameBytes(t, 3, b3, true)))
	feed(t, a, lines...)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": big, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
}

// TestDroppedWriteRestNotParsedAsFrames: once a partly assembled frame is dropped
// (here because ecapture reported lost samples between two chunks of one write), the
// rest of that write must be dropped too, not parsed as if it started on a frame
// boundary. The body below is crafted so its second chunk starts with a valid-looking
// DATA frame (END_STREAM) for the next stream, which would otherwise complete that
// stream with forged bytes.
func TestDroppedWriteRestNotParsedAsFrames(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	big := jsonBody(30000, 1)
	forged := concatBytes(dataFrameBytes(t, 3, []byte(`{"forged":true}`), true))
	copy(big[ecaptureMaxChunk-9:], forged) // lands at the start of chunk 2
	b3 := jsonBody(1000, 3)
	d1 := writeChunks(t, u, 120, dataFrameBytes(t, 1, big, true))
	if len(d1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(d1))
	}
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)),
		d1[0],
		processLogLine(t, "warn", "Perf buffer full, samples lost"),
		d1[1],
		oneChunk(t, u, 130, headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true)),
		oneChunk(t, u, 140, dataFrameBytes(t, 3, b3, true)),
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
	wantCounts(t, a.Stats(), 1, 0, 1, 0)
}

// TestInFlightCountedAtEOF: requests still in flight when ecapture's stream ends (Run
// reaches EOF) are counted, so the final stats account for every request seen.
func TestInFlightCountedAtEOF(t *testing.T) {
	a, _ := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"
	var in bytes.Buffer
	for _, l := range [][]byte{
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h2Request(t, enc, 1, h2Fields("/one"), jsonBody(100, 1))),
		// sid 3's HEADERS never arrives; sid 5 is complete but waits for sid 3's turn.
		oneChunk(t, u, 130, h2Request(t, enc, 5, h2Fields("/five"), jsonBody(100, 5))),
	} {
		in.Write(l)
		in.WriteByte('\n')
	}
	if err := a.Run(&in); err != nil {
		t.Fatal(err)
	}
	// /one emitted; sid 3 (never seen) and sid 5 (waiting) lost at EOF.
	wantCounts(t, a.Stats(), 1, 0, 2, 0)
}
