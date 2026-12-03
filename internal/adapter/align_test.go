package adapter

// Transition tests for the staged-anchor alignment rule (align.go) on
// connections whose events carry ecapture patch 0004's Last/Seg/Prev fields. Each test
// feeds one connection's events in a chosen dispatch order and checks what is emitted,
// how every request is accounted for, and the connection's alignment state.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// alignOf returns the alignment state of connection uuid (before Finish removes it).
func alignOf(t *testing.T, a *Adapter, uuid string) (seq, aligned bool) {
	t.Helper()
	c := a.conns[uuid]
	if c == nil {
		t.Fatalf("no connection %q", uuid)
	}
	return c.al.on, c.al.aligned
}

func wantAligned(t *testing.T, a *Adapter, uuid string, want bool) {
	t.Helper()
	seq, aligned := alignOf(t, a, uuid)
	if !seq || aligned != want {
		t.Errorf("connection %s: seq mode=%v aligned=%v, want seq mode and aligned=%v", uuid, seq, aligned, want)
	}
}

// wantBreaksAnchors checks how many chain breaks and committed anchors there were.
func wantBreaksAnchors(t *testing.T, s Stats, breaks, anchors int64) {
	t.Helper()
	if s.ChainBreaks != breaks || s.Anchors != anchors {
		t.Errorf("chainBreaks=%d anchors=%d, want %d and %d (stats %+v)", s.ChainBreaks, s.Anchors, breaks, anchors, s)
	}
}

// clRequest is one request with a content-length: HEADERS, then one DATA frame with
// END_STREAM.
func clRequest(t *testing.T, enc *testHPACKEncoder, sid uint32, path string, body []byte) []byte {
	t.Helper()
	return concatBytes(headersFrameBytes(t, sid, enc.block(t, h2Fields(path, withCL(len(body)))), false, true), dataFrameBytes(t, sid, body, true))
}

// one returns the single event line of a write that fits one chunk.
func one(t *testing.T, lines [][]byte) []byte {
	t.Helper()
	if len(lines) != 1 {
		t.Fatalf("setup: write is %d chunks, want 1", len(lines))
	}
	return lines[0]
}

// fakeHeaders is a complete, plausible client HEADERS frame (END_STREAM|END_HEADERS)
// for sid whose block is static-table only (GET / https): bytes a binary body can
// contain, which decode to a request nobody sent if they are ever parsed as a frame.
func fakeHeaders(sid byte) []byte {
	return []byte{0, 0, 3, 0x1, 0x5, 0, 0, 0, sid, 0x82, 0x84, 0x87}
}

// TestAlignChainOK: an unbroken chain (a grpc-go 32KiB flush ending mid-frame, its
// direct successor, then the next request) is parsed as one stream: no break, no anchor
// needed (the connection started with the preface), every request emitted exactly.
func TestAlignChainOK(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	req1 := grpcGoRequest(t, enc, 1, "/one", env1)
	b3 := jsonBody(2000, 3)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	wantAligned(t, a, "c", true)
	w1 := sim.write(t, 110, req1[:32768])
	if len(w1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(w1))
	}
	feed(t, a, w1...)
	feed(t, a, sim.write(t, 120, req1[32768:])...)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
	wantAligned(t, a, "c", true)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": env1, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestAlignUnseenPrevBreaks: a write whose Prev was not processed yet (it overtook its
// predecessor). Without the reorder buffer the chain broke there; now it is held (and
// W140, whose Prev W130 overtook too) until the chain reaches it: nothing breaks, every request is
// emitted.
func TestAlignUnseenPrevBreaks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7, b9 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7), jsonBody(1009, 9)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	w110 := sim.write(t, 110, clRequest(t, enc, 3, "/three", b3))
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
	w130 := sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))
	w140 := sim.write(t, 140, clRequest(t, enc, 9, "/nine", b9))

	feed(t, a, w100...)
	feed(t, a, w120...) // Prev 110 not seen yet: held
	wantAligned(t, a, "c", true)
	feed(t, a, w110...) // W110, then W120
	feed(t, a, w140...) // Prev 130 not seen yet: held
	feed(t, a, w130...) // W130, then W140
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5, "/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 5, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestAlignMissingSegBreaks: a chunk that is not its write's next Seg (here the middle
// chunk never arrives) breaks the chain; the request it belonged to is counted lost,
// and the next whole write re-aligns.
func TestAlignMissingSegBreaks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1 := jsonBody(2*ecaptureMaxChunk+5000, 1)
	b3, b5 := jsonBody(2000, 3), jsonBody(2000, 5)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	c1 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	if len(c1) != 3 {
		t.Fatalf("setup: %d chunks, want 3", len(c1))
	}
	feed(t, a, c1[0], c1[2]) // c1[1] never arrives
	wantAligned(t, a, "c", false)
	feed(t, a, sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))...)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))...)
	wantAligned(t, a, "c", true)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 1, 0)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
}

// TestAlignMissingLastBreaks: a write that arrives before its predecessor's Last chunk
// names that predecessor as Prev, which was not fully received. Without the reorder
// buffer the chain broke there (and the late Last chunk was dropped); now the write is
// held until the Last chunk arrives, and everything is emitted.
func TestAlignMissingLastBreaks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5 := jsonBody(20000, 1), jsonBody(1003, 3), jsonBody(1005, 5)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	c1 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	if len(c1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(c1))
	}
	w120 := sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))
	w130 := sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))
	feed(t, a, c1[0])
	feed(t, a, w120...) // W110's Last chunk not seen yet: held
	feed(t, a, c1[1])   // completes W110; W120 released
	feed(t, a, w130...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestAlignResyncInChainedWriteBreaks: a frame header no client sends, met while
// parsing a chained write, breaks the chain: the rest of that write is dropped, the
// request in flight counted, and the next whole write re-aligns (together with its
// successor: the two-write commit).
func TestAlignResyncInChainedWriteBreaks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1 := jsonBody(3000, 1)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true)
	garbage := bytes.Repeat([]byte{0xff}, 2*ecaptureMaxChunk+100)
	b3, b5 := jsonBody(1000, 3), jsonBody(1000, 5)

	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), h1))...)
	feed(t, a, sim.write(t, 110, garbage)...)
	wantAligned(t, a, "c", false)
	feed(t, a, sim.write(t, 120, concatBytes(dataFrameBytes(t, 1, b1, true), clRequest(t, enc, 3, "/three", b3)))...)
	wantAligned(t, a, "c", false) // an anchor candidate, waiting for its successor
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))...)
	wantAligned(t, a, "c", true)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 1, 0)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
	if s := a.Stats(); s.ResyncDrops != 1 {
		t.Errorf("ResyncDrops = %d, want 1", s.ResyncDrops)
	}
}

// TestAlignMidStreamAnchorAccepted: a connection first seen mid-stream starts
// UNALIGNED; its first complete write that is exactly whole frames is an anchor, and
// the chain continues from it. The candidate first waits HoldTimeout for its
// predecessor (which might still arrive), then commits together with its successor.
func TestAlignMidStreamAnchorAccepted(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c", prev: 190}
	b5, b7 := jsonBody(1005, 5), jsonBody(1007, 7)

	feed(t, a, sim.write(t, 200, clRequest(t, enc, 5, "/five", b5))...)
	feed(t, a, sim.write(t, 210, clRequest(t, enc, 7, "/seven", b7))...)
	wantAligned(t, a, "c", false)
	clk.add(DefaultHoldTimeout)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 1)
}

// TestAlignAnchorRejectedMidFrameContinuation: after a break, a continuation write
// that starts mid-frame is not an anchor even though its first bytes form a plausible
// client HEADERS frame (bytes of the body of /three): it is dropped, never parsed, so
// that frame never becomes an invented request. An earlier version parsed it ("case
// (e)") and emitted GET /. W110's last chunk never arrives, so the continuation and
// the writes after it are held until Finish, which breaks the chain there (/three in
// flight: OutOfOrder) and offers them to the anchor rule.
func TestAlignAnchorRejectedMidFrameContinuation(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b5, b7 := jsonBody(1001, 1), jsonBody(1005, 5), jsonBody(1007, 7)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	// /three's body ends with: a fake HEADERS for sid 9, then a DATA frame header (sid 1,
	// length 256) whose payload runs past the end of the write.
	tail := concatBytes(fakeHeaders(9), []byte{0, 1, 0, 0x0, 0, 0, 0, 0, 1}, bytes.Repeat([]byte("x"), 20))
	b3 := concatBytes(jsonBody(20000, 3), tail)
	req3 := clRequest(t, enc, 3, "/three", b3)
	cut := len(req3) - len(tail)
	w110 := sim.write(t, 110, req3[:cut]) // ends mid-frame, 2 chunks
	if len(w110) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(w110))
	}
	w120 := sim.write(t, 120, req3[cut:]) // the continuation: starts with the fake frame
	w130 := sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))
	w140 := sim.write(t, 140, clRequest(t, enc, 7, "/seven", b7))

	feed(t, a, w100...)
	feed(t, a, w110[0])
	feed(t, a, w130...) // held
	feed(t, a, w120...) // held: W110 not complete
	feed(t, a, w140...) // held; W110's last chunk never arrives
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 3, 0, 0, 1)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
}

// TestAlignPrefaceStart: a connection whose first event starts with the client preface
// (Seg 0, Prev 0: the first hooked write on the tls.Conn) is ALIGNED from the start;
// that write may end mid-frame. A preface-looking write whose Prev is not 0 cannot be the
// connection's first write: it is treated as a mid-stream attach (and here, ending
// mid-frame, it is not an anchor either). (There, the writes wait HoldTimeout
// for the unseen predecessor before the anchor rule decides them.)
func TestAlignPrefaceStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		prev uint64
	}{{"first write", 0}, {"prev not 0", 90}} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newTestClock()
			a, out := newTestAdapterOut(Config{Now: clk.now})
			enc := newTestHPACKEncoder()
			sim := &ecapSim{uuid: "c", prev: tc.prev}
			b1, b3, b5 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5)
			settings := []byte{0, 0, 6, 0x4, 0, 0, 0, 0, 0, 0, 0x4, 0, 0x1, 0, 0}
			req1 := clRequest(t, enc, 1, "/one", b1)

			feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), settings, req1[:5]))...) // ends inside a frame header
			wantAligned(t, a, "c", tc.prev == 0)
			feed(t, a, sim.write(t, 110, req1[5:])...)
			feed(t, a, sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))...)
			w130 := sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))
			feed(t, a, w130...)
			if tc.prev != 0 {
				wantAligned(t, a, "c", false) // held: W90 might still arrive
				clk.add(DefaultHoldTimeout)
				feed(t, a, w130...) // (delivered twice) the held writes time out first
			}
			wantAligned(t, a, "c", true)
			a.Finish()

			if tc.prev == 0 {
				wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
				wantCounts(t, a.Stats(), 3, 0, 0, 0)
				wantBreaksAnchors(t, a.Stats(), 0, 0)
				return
			}
			// Mid-stream attach: /one's write and its continuation are not anchors, so
			// /one is never seen (before the attach point, not counted).
			wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
			wantCounts(t, a.Stats(), 2, 0, 0, 0)
			wantBreaksAnchors(t, a.Stats(), 0, 1)
		})
	}
}

// TestAlignMidStreamFirstWriteNotParsed: a connection first seen mid-frame, where the
// captured bytes happen to start with a plausible HEADERS frame: not an anchor (the
// frames don't end exactly at the write's end), so nothing in it is parsed. An earlier
// version took the first write as aligned and emitted the fake GET /.
func TestAlignMidStreamFirstWriteNotParsed(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c", prev: 190}
	b7, b9 := jsonBody(1007, 7), jsonBody(1009, 9)

	feed(t, a, sim.write(t, 200, concatBytes(fakeHeaders(5), []byte{0, 1, 0, 0x0, 0, 0, 0, 0, 1}, bytes.Repeat([]byte("x"), 20)))...)
	wantAligned(t, a, "c", false)
	feed(t, a, sim.write(t, 210, clRequest(t, enc, 7, "/seven", b7))...)
	feed(t, a, sim.write(t, 220, clRequest(t, enc, 9, "/nine", b9))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 1)
}

// TestAlignRefire covers a write reported twice by ecapture (a re-fire: new TS, Prev =
// the original) and an event delivered twice (same TS).
func TestAlignRefire(t *testing.T) {
	// The original write is whole frames: the duplicate is discarded, never parsed.
	// Here it carried only DATA (no END_STREAM) for /one: had it been a genuine
	// identical write, /one would be missing those frames, so /one is never emitted
	// (counted lost). The chain continues through the duplicate.
	t.Run("whole write, DATA only", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{})
		enc := newTestHPACKEncoder()
		sim := &ecapSim{uuid: "c"}
		b1, b3 := jsonBody(3000, 1), jsonBody(1003, 3)
		w110 := dataFrameBytes(t, 1, b1[:1000], false)

		feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true)))...)
		feed(t, a, sim.write(t, 110, w110)...)
		feed(t, a, sim.write(t, 115, w110)...) // re-fire
		feed(t, a, sim.write(t, 120, dataFrameBytes(t, 1, b1[1000:], true))...)
		feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
		wantAligned(t, a, "c", true)
		a.Finish()

		wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3})
		wantCounts(t, a.Stats(), 1, 0, 1, 0)
		wantBreaksAnchors(t, a.Stats(), 0, 0)
	})
	// The same with the stream's opening HEADERS in the original write: a client never
	// sends that HEADERS twice (RFC 9113 section 8.1), so the copy can only be a re-fire
	// and nothing is lost.
	t.Run("whole write with HEADERS", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{})
		enc := newTestHPACKEncoder()
		sim := &ecapSim{uuid: "c"}
		b1, b3 := jsonBody(3000, 1), jsonBody(1003, 3)
		w110 := concatBytes(headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true), dataFrameBytes(t, 1, b1[:1000], false))

		feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
		feed(t, a, sim.write(t, 110, w110)...)
		feed(t, a, sim.write(t, 115, w110)...) // re-fire
		feed(t, a, sim.write(t, 120, dataFrameBytes(t, 1, b1[1000:], true))...)
		feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
		a.Finish()

		wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
		wantCounts(t, a.Stats(), 2, 0, 0, 0)
		wantBreaksAnchors(t, a.Stats(), 0, 0)
	})
	// A control-only write re-fired: nothing in flight is affected.
	t.Run("control write", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{})
		enc := newTestHPACKEncoder()
		sim := &ecapSim{uuid: "c"}
		b1, b3 := jsonBody(1001, 1), jsonBody(1003, 3)
		wu := windowUpdateFrame(0, 1<<20)

		feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
		feed(t, a, sim.write(t, 110, wu)...)
		feed(t, a, sim.write(t, 115, wu)...) // re-fire
		feed(t, a, sim.write(t, 120, clRequest(t, enc, 1, "/one", b1))...)
		feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
		a.Finish()

		wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
		wantCounts(t, a.Stats(), 2, 0, 0, 0)
		wantBreaksAnchors(t, a.Stats(), 0, 0)
	})
	// The original write ended mid-frame: whether the next write is a duplicate or a
	// genuine identical write decides where every later frame starts, so it can't be
	// classified safely: chain break. The continuation (mid-frame) is not an anchor;
	// the next whole write is.
	t.Run("write ending mid-frame", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{})
		enc := newTestHPACKEncoder()
		sim := &ecapSim{uuid: "c"}
		b1, b3, b5 := jsonBody(20000, 1), jsonBody(1003, 3), jsonBody(1005, 5)
		req1 := clRequest(t, enc, 1, "/one", b1)

		feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
		feed(t, a, sim.write(t, 110, req1[:10000])...)
		feed(t, a, sim.write(t, 115, req1[:10000])...) // re-fire
		feed(t, a, sim.write(t, 120, req1[10000:])...)
		feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
		feed(t, a, sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))...)
		a.Finish()

		wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
		wantCounts(t, a.Stats(), 2, 0, 1, 0)
		wantBreaksAnchors(t, a.Stats(), 1, 1)
	})
	// The same event delivered twice (identical TS and Seg): the copy is dropped
	// silently, never parsed twice, and nothing is lost.
	t.Run("event delivered twice", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{})
		enc := newTestHPACKEncoder()
		sim := &ecapSim{uuid: "c"}
		b1, b3 := jsonBody(3000, 1), jsonBody(1003, 3)
		w110 := one(t, sim.write(t, 110, concatBytes([]byte(h2TestPreface), headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true), dataFrameBytes(t, 1, b1[:1000], false))))

		feed(t, a, w110, w110)
		feed(t, a, sim.write(t, 120, dataFrameBytes(t, 1, b1[1000:], true))...)
		feed(t, a, w110) // and once more, late
		feed(t, a, sim.write(t, 130, clRequest(t, enc, 3, "/three", b3))...)
		wantAligned(t, a, "c", true)
		a.Finish()

		wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
		wantCounts(t, a.Stats(), 2, 0, 0, 0)
		wantBreaksAnchors(t, a.Stats(), 0, 0)
	})
}

// TestAlignFakeHeadersInContinuation is a deterministic repro of the
// "case (e)" flaw. /three's body holds, at the offset where the continuation write W120
// begins, a complete fake HEADERS frame for sid 5 (GET /). Dispatch: W110[0], W120
// (Prev 110), W110[1], then W130, whose request (sid 7) names /five's :path by dynamic
// HPACK index. An earlier version parsed W120 from offset 0: it emitted the invented GET /
// and, because that fake sid 5 masked the loss of /five's header block (so the HPACK
// decoder was never reset), emitted sid 7's body as POST /zero. The one-write anchor
// rule dropped W120 (only /zero emitted). The reorder buffer holds W120 until W110 is
// complete and parses it on the chain: every request is emitted exactly as sent, the fake frame stays body bytes.
func TestAlignFakeHeadersInContinuation(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	// Only the :path fields of /zero and /five enter the dynamic table (the rest are
	// never-indexed literals), so the index sid 7 uses for "/five" is the one a decoder
	// that missed /five's block resolves to "/zero".
	fields := func(path string, n int) []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
			{Name: ":path", Value: path, Sensitive: path != "/zero" && path != "/five"},
			{Name: ":authority", Value: "bench.local:9443", Sensitive: true},
			{Name: "content-length", Value: fmt.Sprint(n), Sensitive: true},
		}
	}
	req := func(sid uint32, path string, body []byte) []byte {
		return concatBytes(headersFrameBytes(t, sid, enc.block(t, fields(path, len(body))), false, true), dataFrameBytes(t, sid, body, true))
	}
	b0, b5, b7 := jsonBody(500, 0), jsonBody(1005, 5), []byte(`{"q":"seven"}`)
	// (Header blocks built in stream-id order, the order a client encodes them in.)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), req(1, "/zero", b0)))
	// /three's body: JSON, then (where W120 begins) the fake frame, then more JSON.
	b3pre, b3post := jsonBody(20000, 3), jsonBody(300, 4)
	b3 := concatBytes(b3pre, fakeHeaders(5), b3post)
	req3 := req(3, "/three", b3)
	cut := len(req3) - len(fakeHeaders(5)) - len(b3post)
	w110 := sim.write(t, 110, req3[:cut])
	if len(w110) != 2 {
		t.Fatalf("setup: W110 is %d chunks, want 2", len(w110))
	}
	w120 := sim.write(t, 120, concatBytes(req3[cut:], req(5, "/five", b5)))
	hdr7 := []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/five"},
		{Name: ":authority", Value: "bench.local:9443", Sensitive: true}, {Name: "content-length", Value: fmt.Sprint(len(b7)), Sensitive: true}}
	w130 := sim.write(t, 130, concatBytes(headersFrameBytes(t, 7, enc.block(t, hdr7), false, true), dataFrameBytes(t, 7, b7, true)))

	feed(t, a, w100...)
	feed(t, a, w110[0])
	feed(t, a, w120...)
	feed(t, a, w110[1])
	feed(t, a, w130...)
	a.Finish()

	want := map[string]bool{
		"POST /zero " + string(b0): true, "POST /three " + string(b3): true,
		"POST /five " + string(b5): true, "POST /five " + string(b7): true,
	}
	var lines []string
	for _, r := range readRecords(t, out) {
		p := r.Payload
		reqLine := string(p[:bytes.Index(p, []byte("\r\n"))])
		body := p[bytes.Index(p, []byte("\r\n\r\n"))+4:]
		lines = append(lines, fmt.Sprintf("%s (body %q)", reqLine, truncateForLog(body)))
		key := strings.TrimSuffix(reqLine, " HTTP/1.1") + " " + string(body)
		if !want[key] {
			t.Errorf("emitted a record the client did not send: %s (body %q)", reqLine, truncateForLog(body))
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("emitted %v; %d sent requests missing", lines, len(want))
	}
	wantCounts(t, a.Stats(), 4, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

func truncateForLog(b []byte) []byte {
	if len(b) > 40 {
		return b[:40]
	}
	return b
}

// TestAlignLatePrefaceWriteCounted: the connection's first write (the preface, Prev 0)
// dispatched after a later write. Without the reorder buffer the connection was anchored
// mid-stream on the later write and sid 1 counted lost once the start was known; now the
// later write is held (its predecessor may still arrive), the connection starts at the
// preface write when it arrives, and everything is parsed in chain order. (The late connection start while
// ALIGNED: TestHoldLatePrefaceDroppedWithoutBreak.)
func TestAlignLatePrefaceWriteCounted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3 := jsonBody(1001, 1), jsonBody(1003, 3)
	w100 := sim.write(t, 100, []byte(h2TestPreface))
	w110 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	w120 := sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))

	feed(t, a, w120...)
	feed(t, a, w100...)
	feed(t, a, w110...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestAlignFalseAnchorOfEmptyDataFrames: the one-write anchor test's known residual
// (align.go). Two zero-valued protobuf fixed64 fields (8 zero bytes, then the next
// field's odd tag byte, twice) read as two empty DATA frames on streams 89 and 25,
// exactly 18 bytes: a write holding just them, from the middle of /three's body, passes
// the one-write anchor test (randomized test, protobuf-like seed 2923). The one-write
// rule committed it (inert: DATA for a stream never opened leaves no state). With the
// two-write commit, its successor, the
// rest of /three's body, starts mid-frame relative to that fake framing, so the
// two-write commit rejects it; the next anchor is /five's write with /seven's.
func TestAlignFalseAnchorOfEmptyDataFrames(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	fixed64Zeros := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x59, 0, 0, 0, 0, 0, 0, 0, 0, 0x19}
	b1, b5, b7 := jsonBody(1001, 1), jsonBody(1005, 5), jsonBody(1007, 7)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	pre, post := jsonBody(2000, 3), jsonBody(500, 4)
	b3 := concatBytes(pre, fixed64Zeros, post)
	req3 := clRequest(t, enc, 3, "/three", b3)
	cut := len(req3) - len(post) - len(fixed64Zeros)
	_ = sim.write(t, 110, req3[:cut]) // lost
	w120 := sim.write(t, 120, req3[cut:cut+len(fixed64Zeros)])
	w130 := sim.write(t, 130, req3[cut+len(fixed64Zeros):])
	w140 := sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))
	w150 := sim.write(t, 150, clRequest(t, enc, 7, "/seven", b7))
	var anchored []uint64
	anchorHook = func(_ *conn, ts uint64) { anchored = append(anchored, ts) }
	defer func() { anchorHook = nil }()

	feed(t, a, w100...)
	if !anchorable(a.conns["c"], req3[cut:cut+len(fixed64Zeros)]) {
		t.Fatal("setup: the fixed64 bytes are not accepted by the anchor test")
	}
	feed(t, a, w130...)
	feed(t, a, w120...)
	feed(t, a, w140...)
	feed(t, a, w150...)
	a.Finish() // the chain broke at the lost W110: held writes go to the anchor rule
	if len(anchored) != 1 || anchored[0] != 140 {
		t.Errorf("anchors %v, want only W140 (the fixed64 write must not be committed)", anchored)
	}

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 3, 0, 1, 0)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
}

// TestAlignResyncAfterFalseAnchorNoPhantomStream: a chained
// write whose first 9 bytes are rejected as a frame header (a DATA frame for a stream id
// far beyond any seen) breaks the chain by resync. The chain break must not then read a
// stream id out of those rejected bytes: before the fix it made a tainted placeholder
// for sid 0x2b63c5c3, which finishConn counted as a lost request (identity over by one).
// Under the one-write anchor rule this was reachable through a false anchor (exactly
// SETTINGS ack + PING from /three's body) followed by its successor; the two-write
// commit rejects that
// anchor (the successor is the rejected header), so the chained write here comes
// straight after a real one.
func TestAlignResyncAfterFalseAnchorNoPhantomStream(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	garbage := []byte{0, 0, 5, 0x0, 0, 0x2b, 0x63, 0xc5, 0xc3} // DATA, sid 0x2b63c5c3
	b1, b3, b5 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5)

	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))...)
	feed(t, a, sim.write(t, 110, concatBytes(garbage, jsonBody(500, 4)))...) // chained, resync: break
	wantAligned(t, a, "c", false)
	feed(t, a, sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))...)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))...) // anchor W120 with it
	wantAligned(t, a, "c", true)
	c := a.conns["c"]
	for sid := range c.streams {
		if sid > 5 {
			t.Errorf("stream %d exists; the largest real stream id is 5", sid)
		}
	}
	if c.maxSid > 5 {
		t.Errorf("maxSid = %d, want <= 5", c.maxSid)
	}
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
	s := a.Stats()
	if sum := s.Emitted + s.LostStreams + s.OutOfOrder + s.Partial + s.AuthorityMismatch; sum != 3 {
		t.Errorf("accounted %d, want 3 (stats %+v)", sum, s)
	}
	wantCounts(t, s, 3, 0, 0, 0)
	if s.ResyncDrops != 1 {
		t.Errorf("ResyncDrops = %d, want 1", s.ResyncDrops)
	}
}

// TestAlignRefireAfterManyParsedWritesNotParsedAgain:
// a re-fire of a whole write arrives, while UNALIGNED, more than 8 parsed writes after
// the original. It must still be recognised as a copy of a parsed write and dropped,
// not committed as an anchor and parsed a second time: the window is al.recent's.
// (W120, the write after the re-fire, is lost until the end, so the chain stalls,
// times out and re-anchors at W130; 14 writes are parsed; a chunk of W270 seen without
// its first one breaks the chain; then the re-fire arrives, with its successor W120 so
// that it could be committed if it were not recognised.)
func TestAlignRefireAfterManyParsedWritesNotParsedAgain(t *testing.T) {
	clk := newTestClock()
	a, _ := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	req1 := clRequest(t, enc, 1, "/one", jsonBody(1001, 1))
	w110 := sim.write(t, 110, req1)
	d115 := sim.write(t, 115, req1) // re-fire of W110 (Prev 110), dispatched much later
	var chain [][][]byte
	ts := uint64(120)
	for sid := uint32(3); sid <= 37; sid += 2 { // W120 .. W290
		n := 1000 + int(sid)
		if ts == 270 {
			n = 20000 // two chunks
		}
		chain = append(chain, sim.write(t, ts, clRequest(t, enc, sid, fmt.Sprintf("/r%d", sid), jsonBody(n, byte(sid)))))
		ts += 10
	}
	var anchored []uint64
	anchorHook = func(_ *conn, ts uint64) { anchored = append(anchored, ts) }
	defer func() { anchorHook = nil }()

	feed(t, a, w110...)
	for _, w := range chain[1:14] {
		feed(t, a, w...) // W130 .. W250: held behind the lost W120
	}
	clk.add(DefaultHoldTimeout)
	feed(t, a, chain[14]...) // W260; W130 times out and anchors with W140; W140..W260 parsed
	wantAligned(t, a, "c", true)
	if len(chain[15]) != 2 {
		t.Fatalf("setup: W270 is %d chunks, want 2", len(chain[15]))
	}
	feed(t, a, chain[15][1]) // W270's second chunk without its first: break
	wantAligned(t, a, "c", false)
	feed(t, a, d115...)     // the re-fire, now UNALIGNED: must not be parsed again
	feed(t, a, chain[0]...) // W120, its successor
	feed(t, a, chain[16]...)
	feed(t, a, chain[17]...)
	a.Finish()

	for _, ts := range anchored {
		if ts == 115 {
			t.Fatalf("the re-fire of W110 was committed as an anchor and parsed a second time (anchors %v)", anchored)
		}
	}
	if len(anchored) != 2 || anchored[0] != 130 || anchored[1] != 280 {
		t.Errorf("anchors %v, want W130 and W280", anchored)
	}
}
