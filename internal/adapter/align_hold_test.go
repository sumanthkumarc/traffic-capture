package adapter

// Transition tests for the reorder buffer in front of the staged-anchor rule
// (align.go): a write that arrives before its predecessor is held and released in Prev
// order; the hold is bounded (writes, bytes, total bytes, time); Finish drains it; a late
// connection-start write is dropped without a chain break; and an UNALIGNED connection
// commits an anchor only together with its direct successor.

import (
	"fmt"
	"testing"
	"time"
)

// testClock is an injectable adapter clock (Config.Now).
type testClock struct{ t time.Time }

func newTestClock() *testClock           { return &testClock{t: time.Unix(1_700_000_000, 0)} }
func (k *testClock) now() time.Time      { return k.t }
func (k *testClock) add(d time.Duration) { k.t = k.t.Add(d) }

// heldOf returns how many writes connection uuid holds.
func heldOf(t *testing.T, a *Adapter, uuid string) int {
	t.Helper()
	c := a.conns[uuid]
	if c == nil {
		t.Fatalf("no connection %q", uuid)
	}
	return len(c.al.held)
}

func wantHeld(t *testing.T, a *Adapter, uuid string, n int) {
	t.Helper()
	if got := heldOf(t, a, uuid); got != n {
		t.Errorf("connection %s holds %d writes, want %d", uuid, got, n)
	}
}

func wantHoldBreaks(t *testing.T, s Stats, n int64) {
	t.Helper()
	if s.HoldBreaks != n {
		t.Errorf("holdBreaks=%d, want %d (stats %+v)", s.HoldBreaks, n, s)
	}
}

// TestHoldUnseenPrev: a write whose Prev was not seen yet is held, not dropped: the chain
// does not break, and the write is parsed once its predecessor has been.
func TestHoldUnseenPrev(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	w110 := sim.write(t, 110, clRequest(t, enc, 3, "/three", b3))
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))

	feed(t, a, w100...)
	feed(t, a, w120...) // Prev 110 not seen yet: held
	wantAligned(t, a, "c", true)
	wantHeld(t, a, "c", 1)
	if got := recordBodies(t, out); len(got) != 1 {
		t.Errorf("records %v, want only /one before W110 arrives", got)
	}
	out2 := len(out.Bytes())
	feed(t, a, w110...)
	wantHeld(t, a, "c", 0)
	if len(out.Bytes()) == out2 {
		t.Error("nothing emitted once W110 arrived")
	}
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
	if s := a.Stats(); s.WriteDrops != 0 {
		t.Errorf("writeDrops=%d, want 0", s.WriteDrops)
	}
}

// TestHoldIncompletePredecessor: a write whose predecessor's Last chunk was not seen yet
// is held until it is.
func TestHoldIncompletePredecessor(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3 := jsonBody(20000, 1), jsonBody(1003, 3)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	c1 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	if len(c1) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(c1))
	}
	w120 := sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))
	feed(t, a, c1[0])
	feed(t, a, w120...) // W110's Last chunk not seen yet: held
	wantAligned(t, a, "c", true)
	wantHeld(t, a, "c", 1)
	feed(t, a, c1[1])
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestHoldRelease: a held write is released as soon as its predecessor is parsed whole,
// and continues a frame that predecessor left half-assembled (a grpc-go 32KiB flush).
func TestHoldRelease(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	req1 := grpcGoRequest(t, enc, 1, "/one", env1)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	w110 := sim.write(t, 110, req1[:32768]) // ends mid-frame
	w120 := sim.write(t, 120, req1[32768:])
	feed(t, a, w120...)
	wantHeld(t, a, "c", 1)
	feed(t, a, w110...)
	wantHeld(t, a, "c", 0)
	if c := a.conns["c"]; c.al.lastTS != 120 || !c.al.lastDone {
		t.Errorf("lastTS=%d lastDone=%v, want 120 and true", c.al.lastTS, c.al.lastDone)
	}
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": env1})
	wantCounts(t, a.Stats(), 1, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestHoldCascadeOfThree: three writes overtake their common predecessor, in reverse
// order; once it arrives they are released one after another in chain order.
func TestHoldCascadeOfThree(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	w110 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	w120 := sim.write(t, 120, clRequest(t, enc, 3, "/three", b3))
	w130 := sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))
	w140 := sim.write(t, 140, clRequest(t, enc, 7, "/seven", b7))
	feed(t, a, w140...)
	feed(t, a, w130...)
	feed(t, a, w120...)
	wantHeld(t, a, "c", 3)
	feed(t, a, w110...)
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 4, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// capScenario: W110 (/three) never arrives; W120.. are held behind it until a bound
// breaks the chain. The break taints nothing here (no request in flight); the held writes
// are then offered to the UNALIGNED path in TS order: W120 (whole) and its successor W130
// commit together, the rest follow on the chain, and /three is counted lost when /five
// skips its stream id.
func capScenario(t *testing.T, cfg Config, body int) {
	t.Helper()
	a, out := newTestAdapterOut(cfg)
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7, b9, b11 := jsonBody(1001, 1), jsonBody(body, 3), jsonBody(body, 5), jsonBody(body, 7), jsonBody(body, 9), jsonBody(1011, 11)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	_ = sim.write(t, 110, clRequest(t, enc, 3, "/three", b3)) // lost
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
	w130 := sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))
	w140 := sim.write(t, 140, clRequest(t, enc, 9, "/nine", b9))
	w150 := sim.write(t, 150, clRequest(t, enc, 11, "/eleven", b11))

	feed(t, a, w100...)
	feed(t, a, w120...)
	feed(t, a, w130...)
	wantAligned(t, a, "c", true)
	wantHeld(t, a, "c", 2)
	wantHoldBreaks(t, a.Stats(), 0)
	feed(t, a, w140...) // over the bound: chain break at the hold point, then re-anchor
	wantHoldBreaks(t, a.Stats(), 1)
	wantAligned(t, a, "c", true)
	wantHeld(t, a, "c", 0)
	feed(t, a, w150...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7, "/nine": b9, "/eleven": b11})
	wantCounts(t, a.Stats(), 5, 0, 1, 0)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
	if s := a.Stats(); s.UncountableTails != 0 {
		t.Errorf("uncountableTails=%d, want 0", s.UncountableTails)
	}
}

// TestHoldWriteCap: the per-connection write cap.
func TestHoldWriteCap(t *testing.T) {
	capScenario(t, Config{MaxHeldWrites: 2}, 1000)
}

// TestHoldByteCap: the per-connection byte cap (each held write is ~2.1KB).
func TestHoldByteCap(t *testing.T) {
	capScenario(t, Config{MaxHeldBytes: 5000}, 2000)
}

// TestHoldTotalCap: the adapter-wide byte cap. Connection a holds two writes; the write
// connection b would hold on top of them exceeds the total, so b's chain breaks there (a's
// is untouched) and that write is dropped: nothing else b holds could make room. b
// re-anchors on its next write and that one's successor.
func TestHoldTotalCap(t *testing.T) {
	a, out := newTestAdapterOut(Config{MaxHeldBytesTotal: 5500})
	encA, encB := newTestHPACKEncoder(), newTestHPACKEncoder()
	simA, simB := &ecapSim{uuid: "a"}, &ecapSim{uuid: "b"}
	reqA := func(sid uint32, path string) []byte { return clRequest(t, encA, sid, path, jsonBody(2000, byte(sid))) }
	reqB := func(sid uint32, path string) []byte {
		return clRequest(t, encB, sid, path, jsonBody(2000, byte(sid+100)))
	}

	a100 := simA.write(t, 100, concatBytes([]byte(h2TestPreface), reqA(1, "/a1")))
	a110 := simA.write(t, 110, reqA(3, "/a3"))
	a120 := simA.write(t, 120, reqA(5, "/a5"))
	a130 := simA.write(t, 130, reqA(7, "/a7"))
	b100 := simB.write(t, 1100, concatBytes([]byte(h2TestPreface), reqB(1, "/b1")))
	_ = simB.write(t, 1110, reqB(3, "/b3")) // lost
	b120 := simB.write(t, 1120, reqB(5, "/b5"))
	b130 := simB.write(t, 1130, reqB(7, "/b7"))
	b140 := simB.write(t, 1140, reqB(9, "/b9"))

	feed(t, a, a100...)
	feed(t, a, b100...)
	feed(t, a, a120...)
	feed(t, a, a130...)
	wantHeld(t, a, "a", 2)
	feed(t, a, b120...) // ~6.3KB held in total: b breaks, B120 dropped
	wantHoldBreaks(t, a.Stats(), 1)
	wantAligned(t, a, "a", true)
	wantHeld(t, a, "a", 2)
	wantAligned(t, a, "b", false)
	wantHeld(t, a, "b", 0)
	feed(t, a, a110...) // a's chain resumes
	wantHeld(t, a, "a", 0)
	feed(t, a, b130...) // a candidate
	feed(t, a, b140...) // and its successor: anchor
	wantAligned(t, a, "b", true)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{
		"/a1": jsonBody(2000, 1), "/a3": jsonBody(2000, 3), "/a5": jsonBody(2000, 5), "/a7": jsonBody(2000, 7),
		"/b1": jsonBody(2000, 101), "/b7": jsonBody(2000, 107), "/b9": jsonBody(2000, 109),
	})
	wantCounts(t, a.Stats(), 7, 0, 2, 0)
	if s := a.Stats(); s.WriteDrops != 1 {
		t.Errorf("writeDrops=%d, want 1", s.WriteDrops)
	}
}

// TestHoldTimeout: a held write whose predecessor never arrives is held for HoldTimeout,
// measured by the adapter clock from its first chunk's arrival; then the chain breaks at
// the hold point (the request in flight counted OutOfOrder) and the held writes re-anchor.
func TestHoldTimeout(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now, HoldTimeout: 500 * time.Millisecond})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7, b9 := jsonBody(3000, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7), jsonBody(1009, 9)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true)

	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), h1, dataFrameBytes(t, 1, b1[:1000], false)))...)
	_ = sim.write(t, 110, concatBytes(dataFrameBytes(t, 1, b1[1000:], true), clRequest(t, enc, 3, "/three", b3))) // lost
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
	w130 := sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))
	w140 := sim.write(t, 140, clRequest(t, enc, 9, "/nine", b9))

	feed(t, a, w120...)
	clk.add(400 * time.Millisecond)
	feed(t, a, w130...)
	wantHoldBreaks(t, a.Stats(), 0)
	wantHeld(t, a, "c", 2)
	clk.add(200 * time.Millisecond) // W120 has waited 600ms
	feed(t, a, w140...)
	wantHoldBreaks(t, a.Stats(), 1)
	wantAligned(t, a, "c", true)
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5, "/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 3, 0, 1, 1) // /three lost (sid skipped), /one out of order
	wantBreaksAnchors(t, a.Stats(), 1, 1)
}

// TestHoldFinishDrain: Finish handles held writes exactly as a timeout would: chain
// break, then anchor attempts, before the connection is finished.
func TestHoldFinishDrain(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7)

	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))...)
	_ = sim.write(t, 110, clRequest(t, enc, 3, "/three", b3)) // lost
	feed(t, a, sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))...)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))...)
	wantHeld(t, a, "c", 2)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 3, 0, 1, 0)
	wantHoldBreaks(t, a.Stats(), 1)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
	if s := a.Stats(); s.UncountableTails != 0 {
		t.Errorf("uncountableTails=%d, want 0", s.UncountableTails)
	}
}

// TestHoldLatePrefaceDroppedWithoutBreak: the connection's first
// write (Prev 0, the preface) dispatched while the connection is ALIGNED on a later
// anchor is wire-earlier than everything parsed: dropped and counted, without a chain
// break; the requests before the first block decoded are counted lost (connStart).
func TestHoldLatePrefaceDroppedWithoutBreak(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	b1, b3, b5, b7, b9 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7), jsonBody(1009, 9)
	first := &ecapSim{uuid: "c"}
	w100 := first.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	_ = first.write(t, 110, clRequest(t, enc, 3, "/three", b3)) // lost
	sim := &ecapSim{uuid: "c", prev: 190}
	w200 := sim.write(t, 200, clRequest(t, enc, 5, "/five", b5))
	w210 := sim.write(t, 210, clRequest(t, enc, 7, "/seven", b7))
	w220 := sim.write(t, 220, clRequest(t, enc, 9, "/nine", b9))

	feed(t, a, w200...)
	feed(t, a, w210...)
	wantAligned(t, a, "c", false) // W200 waits for its predecessor, up to HoldTimeout
	clk.add(DefaultHoldTimeout)
	feed(t, a, w100...) // times out first: W200 anchors with its successor; then the late connection start
	wantAligned(t, a, "c", true)
	wantAligned(t, a, "c", true)
	feed(t, a, w220...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5, "/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 3, 0, 2, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 1)
	if s := a.Stats(); s.WriteDrops != 1 || s.UncountableTails != 0 {
		t.Errorf("writeDrops=%d uncountableTails=%d, want 1 and 0", s.WriteDrops, s.UncountableTails)
	}
}

// TestTwoWriteAnchorAccepted: an UNALIGNED candidate W (exactly whole frames) is committed
// only once its direct successor W' is also complete and sandbox-parses cleanly from W's
// start; W' may end mid-frame, and the write after it continues that frame. (W's own
// predecessor is never seen: W waits for it for HoldTimeout first.)
func TestTwoWriteAnchorAccepted(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c", prev: 190}
	b5, b7, b9 := jsonBody(1005, 5), jsonBody(3007, 7), jsonBody(1009, 9)
	w200 := sim.write(t, 200, clRequest(t, enc, 5, "/five", b5)) // (blocks encoded in stream-id order)
	req7 := clRequest(t, enc, 7, "/seven", b7)
	w210 := sim.write(t, 210, req7[:1500]) // ends mid-frame
	w220 := sim.write(t, 220, concatBytes(req7[1500:], clRequest(t, enc, 9, "/nine", b9)))

	feed(t, a, w200...)
	feed(t, a, w210...)
	wantAligned(t, a, "c", false)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
	clk.add(DefaultHoldTimeout)
	feed(t, a, w220...) // W200 timed out waiting for W190: it commits with its successor
	wantAligned(t, a, "c", true)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5, "/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 1)
}

// TestTwoWriteAnchorRejected: a write that is exactly a fake HEADERS frame from the body
// of a request already in flight when the capture attached (here, GET / on sid 9) passes
// the one-write anchor test; its successor continues the body, so it starts mid-frame
// relative to the fake framing and fails the sandbox: the fake write is dropped, never
// parsed, and the successor, not an anchor on its own, is dropped too. 7c committed the
// fake write and emitted GET /.
func TestTwoWriteAnchorRejected(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c", prev: 190}
	b5, b7 := jsonBody(1005, 5), jsonBody(1007, 7)
	var anchored []uint64
	anchorHook = func(_ *conn, ts uint64) { anchored = append(anchored, ts) }
	defer func() { anchorHook = nil }()

	feed(t, a, sim.write(t, 200, fakeHeaders(9))...)
	feed(t, a, sim.write(t, 210, concatBytes(jsonBody(700, 3), dataFrameBytes(t, 3, nil, true)))...)
	wantAligned(t, a, "c", false)
	feed(t, a, sim.write(t, 220, clRequest(t, enc, 5, "/five", b5))...)
	feed(t, a, sim.write(t, 230, clRequest(t, enc, 7, "/seven", b7))...)
	a.Finish()

	for _, ts := range anchored {
		if ts == 200 {
			t.Errorf("the fake write was committed as an anchor (anchors %v)", anchored)
		}
	}
	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5, "/seven": b7})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 1)
}

// TestAnchorCandidateNoSuccessorAtFinish: an UNALIGNED connection's only candidate has no
// successor when the input ends: it is dropped at drain, its request is not counted, and
// the connection is reported as an uncountable tail.
func TestAnchorCandidateNoSuccessorAtFinish(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c", prev: 190}
	feed(t, a, sim.write(t, 200, clRequest(t, enc, 5, "/five", jsonBody(1005, 5)))...)
	a.Finish()

	if got := recordBodies(t, out); len(got) != 0 {
		t.Errorf("records %v, want none", got)
	}
	s := a.Stats()
	wantCounts(t, s, 0, 0, 0, 0)
	wantBreaksAnchors(t, s, 0, 0)
	if s.WriteDrops != 1 || s.UncountableTails != 1 {
		t.Errorf("writeDrops=%d uncountableTails=%d, want 1 and 1", s.WriteDrops, s.UncountableTails)
	}
}

// TestHoldRefireOfHeldWrite: a whole write and ecapture's re-fire of it are both held
// (their predecessor is late); released in chain order, the copy is recognised and
// discarded as before, and the chain continues through it.
func TestHoldRefireOfHeldWrite(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5 := jsonBody(3000, 1), jsonBody(1003, 3), jsonBody(1005, 5)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	w105 := sim.write(t, 105, clRequest(t, enc, 1, "/one", b1))
	w110 := clRequest(t, enc, 3, "/three", b3)
	l110 := sim.write(t, 110, w110)
	d115 := sim.write(t, 115, w110) // re-fire
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
	feed(t, a, d115...)
	feed(t, a, l110...)
	feed(t, a, w120...)
	wantHeld(t, a, "c", 3)
	feed(t, a, w105...)
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
	if s := a.Stats(); s.DupFrames != 1 {
		t.Errorf("dupFrames=%d, want 1 (the re-fire)", s.DupFrames)
	}
}

// TestHoldRefireOfReleasedWrite: a held write is released and parsed; ecapture's re-fire
// of it arrives after that, overtaken by the real successor (held: its Prev is the
// re-fire). The copy is discarded and the successor released.
func TestHoldRefireOfReleasedWrite(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5)
	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	w110 := sim.write(t, 110, clRequest(t, enc, 1, "/one", b1))
	r3 := clRequest(t, enc, 3, "/three", b3)
	w120 := sim.write(t, 120, r3)
	d125 := sim.write(t, 125, r3) // re-fire of W120
	w130 := sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))

	feed(t, a, w120...) // held
	feed(t, a, w110...) // releases W120
	feed(t, a, w130...) // Prev 125 not seen: held
	wantHeld(t, a, "c", 1)
	feed(t, a, d125...)
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestHoldUnalignedWaitsForPredecessor: a connection whose first event dispatched is not
// its first write (the preface write comes last) starts UNALIGNED. Its first write seen,
// /one's HEADERS and part of its DATA (not an anchor: it ends mid-frame), and the one
// after it wait for their unseen predecessor instead of being dropped: when the preface
// write arrives the chain places both. (A first event that does not even look like the
// start of a frame is still dropped before this rule sees it: detectProto.)
func TestHoldUnalignedWaitsForPredecessor(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3 := jsonBody(3001, 1), jsonBody(1003, 3)
	settings := []byte{0, 0, 6, 0x4, 0, 0, 0, 0, 0, 0, 0x4, 0, 0x1, 0, 0}
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), settings))
	req1 := clRequest(t, enc, 1, "/one", b1)
	w110 := sim.write(t, 110, req1[:500]) // ends mid-frame
	w120 := sim.write(t, 120, concatBytes(req1[500:], clRequest(t, enc, 3, "/three", b3)))

	feed(t, a, w110...)
	wantAligned(t, a, "c", false)
	wantHeld(t, a, "c", 1)
	feed(t, a, w120...)
	feed(t, a, w100...)
	wantHeld(t, a, "c", 0)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
	wantBreaksAnchors(t, a.Stats(), 0, 0)
}

// TestHoldLoneCandidateWaitsForSuccessor: after a lost write,
// requests on a quiet connection arrive 2 x HoldTimeout apart. The first held write times
// out (hold break) and becomes an anchor candidate with no successor yet; it is the only
// write held, so it keeps waiting for one instead of being dropped, and commits when the
// next request's write arrives. Only the lost request is missing.
func TestHoldLoneCandidateWaitsForSuccessor(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	want := map[string][]byte{}
	b1 := jsonBody(1001, 1)
	want["/one"] = b1
	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))...)
	_ = sim.write(t, 110, clRequest(t, enc, 3, "/three", jsonBody(1003, 3))) // lost
	for i, ts := 0, uint64(120); i < 10; i, ts = i+1, ts+10 {
		sid := uint32(5 + 2*i)
		path, body := fmt.Sprintf("/r%d", sid), jsonBody(1000+int(sid), byte(sid))
		want[path] = body
		clk.add(2 * DefaultHoldTimeout)
		feed(t, a, sim.write(t, ts, clRequest(t, enc, sid, path, body))...)
	}
	a.Finish()

	wantExactly(t, recordBodies(t, out), want)
	wantCounts(t, a.Stats(), 11, 0, 1, 0)
	wantHoldBreaks(t, a.Stats(), 1)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
	if s := a.Stats(); s.WriteDrops != 0 || s.UncountableTails != 0 {
		t.Errorf("writeDrops=%d uncountableTails=%d, want 0 and 0", s.WriteDrops, s.UncountableTails)
	}
}

// TestHoldTimeoutDeadline (the deadline cliff): W120 is held
// waiting for W110, which arrives just before, exactly at, or just after W120's
// HoldTimeout. Before: the chain resumes, no break. At or after: the chain breaks at the
// hold point (nothing is in flight), W120 waits as a lone anchor candidate, and W110,
// arriving then, commits with W120 as its successor: every request is emitted either way.
func TestHoldTimeoutDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     time.Duration
		breaks int64
	}{
		{"just before", DefaultHoldTimeout - time.Nanosecond, 0},
		{"exactly at", DefaultHoldTimeout, 1},
		{"just after", DefaultHoldTimeout + time.Millisecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newTestClock()
			a, out := newTestAdapterOut(Config{Now: clk.now})
			enc := newTestHPACKEncoder()
			sim := &ecapSim{uuid: "c"}
			b1, b3, b5, b7 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7)
			w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
			w110 := sim.write(t, 110, clRequest(t, enc, 3, "/three", b3))
			w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
			w130 := sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))

			feed(t, a, w100...)
			feed(t, a, w120...) // held from here
			clk.add(tc.at)
			feed(t, a, w110...)
			feed(t, a, w130...)
			a.Finish()

			wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/three": b3, "/five": b5, "/seven": b7})
			wantCounts(t, a.Stats(), 4, 0, 0, 0)
			wantHoldBreaks(t, a.Stats(), tc.breaks)
			wantBreaksAnchors(t, a.Stats(), tc.breaks, tc.breaks)
		})
	}
}

// TestHoldStaleWriteAfterReanchorDroppedWithoutBreak: W110 is
// delayed past HoldTimeout, so the chain breaks there and W120 re-anchors with W130; W140
// chains and ends mid-frame (/nine in flight). W110 then arrives: its TS is below lastTS,
// so it is wire-earlier than everything parsed since the anchor (TS increases along the
// chain): dropped and counted, without a second chain break, and /nine completes.
func TestHoldStaleWriteAfterReanchorDroppedWithoutBreak(t *testing.T) {
	clk := newTestClock()
	a, out := newTestAdapterOut(Config{Now: clk.now})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b1, b3, b5, b7, b9 := jsonBody(1001, 1), jsonBody(1003, 3), jsonBody(1005, 5), jsonBody(1007, 7), jsonBody(3009, 9)
	w100 := sim.write(t, 100, concatBytes([]byte(h2TestPreface), clRequest(t, enc, 1, "/one", b1)))
	w110 := sim.write(t, 110, clRequest(t, enc, 3, "/three", b3))
	w120 := sim.write(t, 120, clRequest(t, enc, 5, "/five", b5))
	w130 := sim.write(t, 130, clRequest(t, enc, 7, "/seven", b7))
	req9 := clRequest(t, enc, 9, "/nine", b9)
	w140 := sim.write(t, 140, req9[:1500]) // ends mid-frame
	w150 := sim.write(t, 150, req9[1500:])

	feed(t, a, w100...)
	feed(t, a, w120...)
	feed(t, a, w130...)
	clk.add(DefaultHoldTimeout)
	feed(t, a, w140...) // W120 times out: break, W120+W130 commit, W140 chains
	wantAligned(t, a, "c", true)
	feed(t, a, w110...) // stale: TS 110 < lastTS 140
	wantAligned(t, a, "c", true)
	feed(t, a, w150...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7, "/nine": b9})
	wantCounts(t, a.Stats(), 4, 0, 1, 0)
	wantBreaksAnchors(t, a.Stats(), 1, 1)
	if s := a.Stats(); s.WriteDrops != 1 || s.UncountableTails != 0 {
		t.Errorf("writeDrops=%d uncountableTails=%d, want 1 and 0", s.WriteDrops, s.UncountableTails)
	}
}
