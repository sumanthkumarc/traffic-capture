package adapter

// Regression tests: a hooked write whose length is an exact multiple of
// ecaptureMaxChunk ends on a chunk boundary, so without more information its last
// chunk is indistinguishable from a chunk that more of the same write will follow.
// grpc-go hits this on every request larger than its 32KiB write buffer: the buffer
// is flushed as one 32768-byte write (two full 16384-byte events), cutting a DATA
// frame in two, and the rest of the request follows as the next write. ecapture's
// "Last:" preamble field (set on the event that ends its hooked write) and "Prev:" field
// (the TS of the connection's previous hooked write) resolve the ambiguity: the next
// write continues the cut frame only if the cut write is over and the next one is its
// direct successor. Without them the adapter must keep dropping such a request rather
// than guess.

import (
	"bytes"
	"fmt"
	"testing"
)

// tsLastPreamble is the ecapture text preamble with patch 0003's TS field and the
// Last field (1 on the event that ends its hooked write), in ecapture's field order.
func tsLastPreamble(ts uint64, last bool, data []byte) []byte {
	l := 0
	if last {
		l = 1
	}
	return []byte(fmt.Sprintf("PID:1, TID:7, Comm:c, FD:3, Tuple:[…], Type:WRITE, Last:%d, TS:%d, Len:%d\nData:\n", l, ts, len(data)) + string(data))
}

// tsLastPrevPreamble adds the Prev field: the TS of the previous hooked write on the
// same connection (0 for its first); seg is the chunk's index within its write.
func tsLastPrevPreamble(ts, prev uint64, last bool, seg int, data []byte) []byte {
	l := 0
	if last {
		l = 1
	}
	return []byte(fmt.Sprintf("PID:1, TID:7, Comm:c, FD:3, Tuple:[…], Type:WRITE, Last:%d, Seg:%d, Prev:%d, TS:%d, Len:%d\nData:\n", l, seg, prev, ts, len(data)) + string(data))
}

// ecapSim produces one connection's events the way the patched ecapture does: every
// chunk carries its write's TS, Last on the write's final chunk, Seg (its index within
// the write), and Prev, the TS of the connection's previous hooked write.
type ecapSim struct {
	uuid string
	prev uint64
}

func (e *ecapSim) write(t *testing.T, ts uint64, w []byte) [][]byte {
	t.Helper()
	var lines [][]byte
	for off := 0; off < len(w); off += ecaptureMaxChunk {
		end := min(off+ecaptureMaxChunk, len(w))
		lines = append(lines, eventLine(t, e.uuid, 0, "write", tsLastPrevPreamble(ts, e.prev, end == len(w), off/ecaptureMaxChunk, w[off:end])))
	}
	e.prev = ts
	return lines
}

// writeChunksLast is writeChunks with the Last field: every chunk but the write's
// final one carries Last:0.
func writeChunksLast(t *testing.T, uuid string, ts uint64, write []byte) [][]byte {
	t.Helper()
	var lines [][]byte
	for off := 0; off < len(write); off += ecaptureMaxChunk {
		end := min(off+ecaptureMaxChunk, len(write))
		lines = append(lines, eventLine(t, uuid, 0, "write", tsLastPreamble(ts, end == len(write), write[off:end])))
	}
	return lines
}

// grpcGoRequest returns one gRPC request's frames the way grpc-go's loopy writer
// produces them: HEADERS, then the envelope in DATA frames of at most 16384 bytes, the
// last one with END_STREAM.
func grpcGoRequest(t *testing.T, enc *testHPACKEncoder, sid uint32, path string, env []byte) []byte {
	t.Helper()
	out := headersFrameBytes(t, sid, enc.block(t, grpcFields(path)), false, true)
	for off := 0; off < len(env); off += 16384 {
		end := min(off+16384, len(env))
		out = append(out, dataFrameBytes(t, sid, env[off:end], end == len(env))...)
	}
	return out
}

// TestWriteEndingOnChunkBoundaryContinues reproduces a grpcs e2e loss exactly:
// the first 32768 bytes of a 40KiB gRPC request (HEADERS, one full DATA frame and most
// of the second) are one write, i.e. two full-size events, the last marked Last:1; the
// remaining 42 bytes of that DATA frame and the final DATA frame are the next write.
// The second write is the first one's continuation, so the request must be emitted
// with its exact body, and the connection must stay frame-aligned for the next one.
func TestWriteEndingOnChunkBoundaryContinues(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "grpc-conn-1"

	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))
	req1 := grpcGoRequest(t, enc, 1, "/echobench.Echo/One", env1)
	if len(req1) <= 32768 {
		t.Fatalf("setup: request is %d bytes, want > 32768", len(req1))
	}
	sim := &ecapSim{uuid: u}
	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	w1 := sim.write(t, 110, req1[:32768])
	if len(w1) != 2 {
		t.Fatalf("setup: first write is %d chunks, want 2", len(w1))
	}
	feed(t, a, w1...)
	feed(t, a, sim.write(t, 120, req1[32768:])...)
	feed(t, a, sim.write(t, 130, grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3))...)

	wantExactly(t, recordBodies(t, out), map[string][]byte{
		"/echobench.Echo/One":   env1,
		"/echobench.Echo/Three": env3,
	})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
}

// TestWriteEndingOnChunkBoundaryWithoutLastStillDropped: the same events from an
// ecapture without the Last and Prev fields, or with Last only. The full-size last
// chunk may be followed by more of its write (no Last), or the next write dispatched may
// not be its successor (no Prev), so the adapter cannot tell the next write is the
// continuation: the request is dropped and counted (never emitted possibly spliced),
// and the next one is unaffected.
func TestWriteEndingOnChunkBoundaryWithoutLastStillDropped(t *testing.T) {
	for _, withLast := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", withLast), func(t *testing.T) { testChunkBoundaryWithoutPrev(t, withLast) })
	}
}

func testChunkBoundaryWithoutPrev(t *testing.T, withLast bool) {
	chunks := writeChunks
	if withLast {
		chunks = writeChunksLast
	}
	one := func(ts uint64, b []byte) []byte {
		l := chunks(t, "grpc-conn-1", ts, b)
		if len(l) != 1 {
			t.Fatalf("setup: %d chunks, want 1", len(l))
		}
		return l[0]
	}
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "grpc-conn-1"

	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))
	req1 := grpcGoRequest(t, enc, 1, "/echobench.Echo/One", env1)
	w2 := req1[32768:]
	// The 42-byte frame tail must not open a plausible frame header, or the
	// misaligned parse would swallow later frames (a separate case).
	if w2[3] <= 0x9 {
		t.Fatalf("setup: frame tail starts with a plausible frame type %d", w2[3])
	}

	feed(t, a, one(100, []byte(h2TestPreface)))
	feed(t, a, chunks(t, u, 110, req1[:32768])...)
	feed(t, a, one(120, w2))
	feed(t, a, one(130, grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3)))
	for _, c := range a.conns {
		a.finishConn(c)
	}

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/echobench.Echo/Three": env3})
	wantCounts(t, a.Stats(), 1, 0, 0, 1)
}

// TestDisplacedChunkWithLastNeverEmitted: the Last field must not weaken the
// out-of-order protection. A 3-chunk write whose second chunk is marked Last:0 is
// still open when a later write is dispatched before its last chunk: the request being
// assembled is dropped (OutOfOrder), the late chunk is discarded, and later requests
// are emitted with their exact bodies.
//
// Without the reorder buffer the later write (/three's HEADERS) broke the chain. Now it
// is held, with
// /three's DATA write, until the late last chunk completes its predecessor; then both are
// parsed in chain order and every request is emitted exactly.
func TestDisplacedChunkWithLastNeverEmitted(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"

	big := jsonBody(40000, 1) // one DATA frame of 40009 bytes -> chunks 16384, 16384, 7241
	b3, b5 := jsonBody(5000, 3), jsonBody(3000, 5)
	sim := &ecapSim{uuid: u}
	one := func(ts uint64, b []byte) []byte {
		l := sim.write(t, ts, b)
		if len(l) != 1 {
			t.Fatalf("setup: %d chunks, want 1", len(l))
		}
		return l[0]
	}
	// Built in TS (= write) order, fed in dispatch order.
	pre := one(100, []byte(h2TestPreface))
	h1 := one(110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true))
	d1 := sim.write(t, 120, dataFrameBytes(t, 1, big, true))
	if len(d1) != 3 {
		t.Fatalf("setup: %d chunks, want 3", len(d1))
	}
	h3 := one(130, headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true))
	d3 := one(140, dataFrameBytes(t, 3, b3, true))
	h5 := one(150, headersFrameBytes(t, 5, enc.block(t, h2Fields("/five")), false, true))
	d5 := one(160, dataFrameBytes(t, 5, b5, true))

	feed(t, a,
		pre, h1,
		d1[0], d1[1], // Last:0 on both: the write continues
		h3, d3,
		d1[2], // late last chunk (TS 120, Last:1)
		h5, d5,
	)

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": big, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
}

// TestPreambleLast covers parsing of the Last field.
func TestPreambleLast(t *testing.T) {
	for _, tc := range []struct {
		raw          string
		last, hasVal bool
	}{
		{"PID:1, Type:WRITE, Last:1, TS:5, Len:3\nData:\nabc", true, true},
		{"PID:1, Type:WRITE, Last:0, TS:5, Len:3\nData:\nabc", false, true},
		{"PID:1, Type:WRITE, TS:5, Last:1, Len:3\nData:\nabc", true, true},
		{"PID:1, Type:WRITE, TS:5, Last:0, Len:3\nData:\nabc", false, true},
		{"PID:1, Type:WRITE, TS:5, Len:3\nData:\nabc", false, false},
		{"PID:1, Type:WRITE, TS:5, Last:x, Len:3\nData:\nabc", false, false},
		{"no preamble, Last:1, at all", false, false},
	} {
		last, ok := preambleLast([]byte(tc.raw))
		if last != tc.last || ok != tc.hasVal {
			t.Errorf("preambleLast(%q) = %v, %v; want %v, %v", tc.raw, last, ok, tc.last, tc.hasVal)
		}
	}
	if p := tsLastPreamble(7, true, nil); !bytes.Contains(p, []byte(", Last:1, TS:7, ")) {
		t.Fatalf("test helper does not produce the Last field: %q", p)
	}
	if ts, ok := preambleTS(tsLastPreamble(7, true, nil)); !ok || ts != 7 {
		t.Fatalf("preambleTS with the Last field = %d, %v; want 7, true", ts, ok)
	}
	full := tsLastPrevPreamble(7, 5, true, 2, []byte("x"))
	if seg, ok := preambleSeg(full); !ok || seg != 2 {
		t.Fatalf("preambleSeg(%q) = %d, %v; want 2, true", full, seg, ok)
	}
	if _, ok := preambleSeg(tsLastPreamble(7, true, nil)); ok {
		t.Fatal("preambleSeg found a Seg field in a preamble without one")
	}
	if prev, ok := preamblePrev(full); !ok || prev != 5 {
		t.Fatalf("preamblePrev(%q) = %d, %v; want 5, true", full, prev, ok)
	}
	if ts, ok := preambleTS(full); !ok || ts != 7 {
		t.Fatalf("preambleTS(%q) = %d, %v; want 7, true", full, ts, ok)
	}
	if last, ok := preambleLast(full); !ok || !last {
		t.Fatalf("preambleLast(%q) = %v, %v; want true, true", full, last, ok)
	}
	if _, ok := preamblePrev(tsLastPreamble(7, true, nil)); ok {
		t.Fatal("preamblePrev found a Prev field in a preamble without one")
	}
}

// TestRefiredWriteEndingMidFrameNotSpliced: ecapture's write uprobe sometimes reports
// one hooked write twice (the entry probe fires again when the goroutine's stack grows
// and the function restarts), with a new TS: seen in a grpcs e2e capture for a
// 32768-byte grpc-go write. When the reported write ended mid-frame, its duplicate must
// not be taken as the frame's continuation: here the duplicate's first 9 bytes would
// complete the request's last DATA frame (END_STREAM, envelope length intact) with the
// wrong bytes. The duplicate is discarded, the request in flight is dropped and
// counted, and the connection re-aligns for the next request (on /Three's write
// together with its successor, /five's).
func TestRefiredWriteEndingMidFrameNotSpliced(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "grpc-conn-1"

	hdr := headersFrameBytes(t, 1, enc.block(t, grpcFields("/echobench.Echo/One")), false, true)
	// HEADERS + DATA(16384) + DATA(END_STREAM) totalling 32768+9 bytes: the first write
	// is 32768 bytes, the second the last DATA frame's final 9 bytes.
	p2 := 32768 + 9 - len(hdr) - (9 + 16384) - 9
	env1 := grpcEnvelope(false, jsonBody(16384+p2-5, 1))
	req1 := concatBytes(hdr, dataFrameBytes(t, 1, env1[:16384], false), dataFrameBytes(t, 1, env1[16384:], true))
	if len(req1) != 32768+9 {
		t.Fatalf("setup: request is %d bytes, want %d", len(req1), 32768+9)
	}
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))

	sim := &ecapSim{uuid: u}
	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, req1[:32768])...)
	feed(t, a, sim.write(t, 115, req1[:32768])...) // the re-fired duplicate (Prev 110)
	feed(t, a, sim.write(t, 120, req1[32768:])...) // Prev 115
	feed(t, a, sim.write(t, 130, grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3))...)
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/echobench.Echo/Three": env3, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 1, 0)
}

// TestFinishCountsInFlightChunks: the plain source drives the adapter through
// HandleChunk, never Run, so nothing counted the requests still in flight when its
// input ended (they used to land in no counter). Finish counts them, exactly like
// Run does at EOF.
func TestFinishCountsInFlightChunks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "plain-conn-1"

	b1 := jsonBody(3000, 1)
	for _, d := range [][]byte{
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true),
		dataFrameBytes(t, 1, b1, true),
		headersFrameBytes(t, 3, enc.block(t, h2Fields("/three")), false, true), // its DATA never comes
	} {
		if err := a.HandleChunk(Chunk{Conn: u, Data: d}); err != nil {
			t.Fatal(err)
		}
	}
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1})
	wantCounts(t, a.Stats(), 1, 0, 1, 0)
}

// TestInterloperBeforeContinuationNotSpliced: a write that ends mid-frame must only be
// continued by its direct successor. Here the first 32768 bytes of a gRPC request end
// 20 bytes short of its final (END_STREAM) DATA frame; ecapture dispatches a later
// 26-byte control write (another thread, another CPU ring) before the 20-byte
// continuation. Taking the control write as the continuation would complete the final
// frame with the wrong bytes (envelope length intact) and emit a corrupt record. Its
// Prev names the continuation, not the write that ended mid-frame. Without the reorder
// buffer the request was dropped; now the control write is held until the
// continuation has been parsed, so both requests are emitted exactly.
func TestInterloperBeforeContinuationNotSpliced(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "grpc-conn-1"}

	hdr := headersFrameBytes(t, 1, enc.block(t, grpcFields("/echobench.Echo/One")), false, true)
	p2 := 32768 + 20 - len(hdr) - (9 + 16384) - 9
	env1 := grpcEnvelope(false, jsonBody(16384+p2-5, 1))
	req1 := concatBytes(hdr, dataFrameBytes(t, 1, env1[:16384], false), dataFrameBytes(t, 1, env1[16384:], true))
	if len(req1) != 32768+20 || req1[32768+3] <= 0x9 {
		t.Fatalf("setup: request is %d bytes (want %d), tail type byte %d", len(req1), 32768+20, req1[32768+3])
	}
	ctl := concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)) // 26 bytes
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, req1[:32768])...)
	cont := sim.write(t, 120, req1[32768:])
	interloper := sim.write(t, 130, ctl)
	feed(t, a, interloper...) // dispatched before the continuation
	feed(t, a, cont...)       // late
	feed(t, a, sim.write(t, 140, grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/echobench.Echo/One": env1, "/echobench.Echo/Three": env3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
}

// windowUpdateFrame returns one 13-byte WINDOW_UPDATE frame.
func windowUpdateFrame(sid, incr uint32) []byte {
	return []byte{0, 0, 4, 0x8, 0, byte(sid >> 24), byte(sid >> 16), byte(sid >> 8), byte(sid), byte(incr >> 24), byte(incr >> 16), byte(incr >> 8), byte(incr)}
}

// TestDirectSuccessorContinuesEvenWhenLate: a control write from another
// thread overtakes a 32KiB write and its continuation, seen constantly in grpcs e2e
// captures.
//
// Without the reorder buffer the overtaking write broke the chain and /One was lost.
// Now it is held until its predecessor (the continuation) has been parsed, so /One is
// emitted.
func TestDirectSuccessorContinuesEvenWhenLate(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "grpc-conn-1"}

	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	req1 := grpcGoRequest(t, enc, 1, "/echobench.Echo/One", env1)
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))

	pre := sim.write(t, 100, []byte(h2TestPreface))
	w1 := sim.write(t, 110, req1[:32768])
	w2 := sim.write(t, 120, req1[32768:])
	ctl := sim.write(t, 130, concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)))
	feed(t, a, pre...)
	feed(t, a, ctl...) // overtakes both
	feed(t, a, w1...)
	feed(t, a, w2...)
	feed(t, a, sim.write(t, 140, grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/echobench.Echo/One": env1, "/echobench.Echo/Three": env3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
}

// TestCutFrameTailSkippedInSuccessor: when a cut frame had to be dropped (an
// interloper arrived first), its direct successor still starts with the rest of that
// frame.
//
// Without the reorder buffer the interloper broke the chain and the successor (starting
// mid-frame) was dropped. Now the interloper is held until the successor has been
// parsed: nothing
// is cut or skipped, every request is emitted exactly, nothing is parsed off a frame
// boundary.
func TestCutFrameTailSkippedInSuccessor(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "grpc-conn-1"}

	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	req1 := grpcGoRequest(t, enc, 1, "/echobench.Echo/One", env1)
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))
	req3 := grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3)
	if req1[32768+3] <= 0x9 {
		t.Fatalf("setup: tail type byte %d is a plausible frame type", req1[32768+3])
	}

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, req1[:32768])...)
	w2 := sim.write(t, 120, concatBytes(req1[32768:], req3))
	ctl := sim.write(t, 130, concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)))
	feed(t, a, ctl...) // interloper: /One's cut frame is dropped
	feed(t, a, w2...)  // late direct successor of the cut write
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/echobench.Echo/One": env1, "/echobench.Echo/Three": env3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	if s := a.Stats(); s.ResyncDrops != 0 {
		t.Errorf("ResyncDrops = %d, want 0: the successor was parsed off its frame boundaries", s.ResyncDrops)
	}
}

// TestRefireOfCutWriteNotTakenAsItsSuccessor: the re-fired duplicate of a
// write is, by Prev, that write's direct successor. When the original's last frame was
// dropped half-assembled, the duplicate must not be taken for the continuation.
//
// After the interloper's chain break the duplicate is recognised as a copy of
// a write already parsed and never parsed again; the real continuation starts mid-frame
// and is not an anchor, so /Three (batched into it) is lost, counted when the final
// request's HEADERS skips its id.
func TestRefireOfCutWriteNotTakenAsItsSuccessor(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "grpc-conn-1"}

	env1 := grpcEnvelope(false, jsonBody(40*1024+20, 1))
	req1 := grpcGoRequest(t, enc, 1, "/echobench.Echo/One", env1)
	env3 := grpcEnvelope(false, jsonBody(1024+20, 3))
	req3 := grpcGoRequest(t, enc, 3, "/echobench.Echo/Three", env3)

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, req1[:32768])...)
	dup := sim.write(t, 115, req1[:32768]) // re-fired duplicate
	w2 := sim.write(t, 120, concatBytes(req1[32768:], req3))
	ctl := sim.write(t, 130, concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)))
	feed(t, a, ctl...) // interloper: /One's cut frame is dropped
	feed(t, a, dup...) // late
	feed(t, a, w2...)  // late
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/five": b5})
	if s := a.Stats(); s.Emitted != 1 || s.Emitted+s.LostStreams+s.OutOfOrder+s.Partial != 3 || s.ResyncDrops != 0 {
		t.Fatalf("stats = %+v, want /five emitted, /One and /Three dropped and counted once each, no resync", s)
	}
}

// TestCutFrameTailSkippedAcrossSuccessorChunks: the rest of a dropped cut
// frame can be longer than one event (a DATA frame larger than 16KiB, which a peer
// allowing a larger SETTINGS_MAX_FRAME_SIZE permits), so the successor write's later
// chunks also start mid-frame.
//
// There is no tail skip any more. Without the reorder buffer the successor was dropped
// whole; now the interloper is held until the successor (all its chunks) has been parsed on the chain,
// so every request is emitted exactly and nothing is parsed as if it started a frame.
func TestCutFrameTailSkippedAcrossSuccessorChunks(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "conn-1"}

	big := jsonBody(40000, 1)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(big)))), false, true)
	d1 := dataFrameBytes(t, 1, big, true) // one 40009-byte DATA frame
	b3 := jsonBody(2000, 3)
	req3 := concatBytes(headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true), dataFrameBytes(t, 3, b3, true))
	if d1[10000+16384+3] <= 0x9 {
		t.Fatalf("setup: tail at the second chunk boundary looks like a frame type (%d)", d1[10000+16384+3])
	}

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, concatBytes(h1, d1[:10000]))...) // ends mid-frame
	w2 := sim.write(t, 120, concatBytes(d1[10000:], req3))        // 30009 bytes of tail, then /three
	if len(w2) < 2 {
		t.Fatalf("setup: successor write is %d chunks, want >= 2", len(w2))
	}
	ctl := sim.write(t, 130, concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)))
	feed(t, a, ctl...) // interloper: /one's cut frame is dropped
	feed(t, a, w2...)  // late direct successor, several chunks
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 140, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": big, "/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 3, 0, 0, 0)
	if s := a.Stats(); s.ResyncDrops != 0 {
		t.Errorf("ResyncDrops = %d, want 0: the rest of the tail was parsed as frames", s.ResyncDrops)
	}
}

// TestRefireTaintsStreamOfHalfAssembledHeaders: when the re-fired write ended in the
// middle of a HEADERS frame, that stream is not in c.streams yet; it must still be
// covered by the re-fire's "nothing in flight may be emitted" rule once its header
// block completes.
func TestRefireTaintsStreamOfHalfAssembledHeaders(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "conn-1"}

	b1, b3 := jsonBody(1000, 1), jsonBody(1000, 3)
	req1 := concatBytes(headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true), dataFrameBytes(t, 1, b1, true))
	h3 := headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true)
	w1 := concatBytes(req1, h3[:14]) // ends inside sid 3's HEADERS frame

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	feed(t, a, sim.write(t, 110, w1)...)
	feed(t, a, sim.write(t, 115, w1)...) // re-fired duplicate
	feed(t, a, sim.write(t, 120, concatBytes(h3[14:], dataFrameBytes(t, 3, b3, true)))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1})
	wantCounts(t, a.Stats(), 1, 0, 1, 0)
}

// TestDelayedSuccessorChunkKeepsTailOutOfNextWrite: the rest of a
// dropped cut frame spans the successor write's two chunks, and the write after the
// successor is dispatched between them. That next write starts on a frame boundary and
// must not have the tail skipped from it; the successor's delayed chunk is the tail.
// The interloper and the next write are held until the successor is complete,
// so both requests are emitted exactly.
func TestDelayedSuccessorChunkKeepsTailOutOfNextWrite(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "conn-1"}

	big := jsonBody(40000, 1)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(big)))), false, true)
	d1 := dataFrameBytes(t, 1, big, true) // 40009 bytes
	b3 := jsonBody(2000, 3)
	req3 := concatBytes(headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true), dataFrameBytes(t, 3, b3, true))

	pre := sim.write(t, 100, []byte(h2TestPreface))
	w1 := sim.write(t, 110, concatBytes(h1, d1[:10000]))
	w2 := sim.write(t, 120, d1[10000:]) // 30009 bytes: two chunks, all tail
	w3 := sim.write(t, 130, req3)
	ctl := sim.write(t, 140, concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000)))
	if len(w2) != 2 {
		t.Fatalf("setup: successor is %d chunks, want 2", len(w2))
	}
	feed(t, a, pre...)
	feed(t, a, w1...)
	feed(t, a, ctl...)
	feed(t, a, w2[0])
	feed(t, a, w3...)
	feed(t, a, w2[1])
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": big, "/three": b3})
	wantCounts(t, a.Stats(), 2, 0, 0, 0)
}

// TestRefireWithShortFrameHeaderInBuf: the re-fired write ended
// inside a frame header (fewer than 9 bytes of it buffered), so the frame's stream
// can't be named yet. The buffered bytes must be kept for the real continuation, and
// the stream tainted once its header is complete; later requests are unaffected.
// (The copy of a write ending mid-frame breaks the chain, and /five's write re-anchors
// only together with its successor, /seven's.)
func TestRefireWithShortFrameHeaderInBuf(t *testing.T) {
	for _, cut := range []int{1, 2, 5, 8} {
		t.Run(fmt.Sprintf("cut=%d", cut), func(t *testing.T) {
			a, out := newTestAdapterOut(Config{})
			enc := newTestHPACKEncoder()
			sim := &ecapSim{uuid: "conn-1"}

			b1, b3, b5 := jsonBody(1000, 1), jsonBody(1000, 3), jsonBody(1000, 5)
			req1 := concatBytes(headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true), dataFrameBytes(t, 1, b1, true))
			h3 := headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true)
			req5 := concatBytes(headersFrameBytes(t, 5, enc.block(t, h2Fields("/five", withCL(len(b5)))), false, true), dataFrameBytes(t, 5, b5, true))
			w1 := concatBytes(req1, h3[:cut])

			feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
			feed(t, a, sim.write(t, 110, w1)...)
			feed(t, a, sim.write(t, 115, w1)...) // re-fired duplicate
			feed(t, a, sim.write(t, 120, concatBytes(h3[cut:], dataFrameBytes(t, 3, b3, true)))...)
			feed(t, a, sim.write(t, 130, req5)...)
			b7 := jsonBody(1000, 7)
			feed(t, a, sim.write(t, 140, clRequest(t, enc, 7, "/seven", b7))...)
			a.Finish()

			wantExactly(t, recordBodies(t, out), map[string][]byte{"/one": b1, "/five": b5, "/seven": b7})
			wantCounts(t, a.Stats(), 3, 0, 1, 0)
		})
	}
}

// TestMissingMiddleChunkNotSpliced: a write's middle chunk never arrives (ecapture skips
// a segment whose bpf_probe_read fails). Without Seg, its last chunk and then the next
// write would complete the DATA frame that spans the gap: right length (content-length
// matches), wrong bytes. Seg shows the gap: the request is dropped and counted, and the
// next requests are unaffected (they re-anchor as a pair, /three's write and its
// successor).
func TestMissingMiddleChunkNotSpliced(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "conn-1"}

	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(40000))), false, true)
	body := jsonBody(2*ecaptureMaxChunk+5000-len(h1)-9, 1)
	h1 = headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(body)))), false, true)
	body = jsonBody(2*ecaptureMaxChunk+5000-len(h1)-9, 1)
	w1 := concatBytes(h1, dataFrameBytes(t, 1, body, true)) // one DATA frame over 3 chunks
	b3 := jsonBody(2*ecaptureMaxChunk, 3)
	req3 := concatBytes(headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true), dataFrameBytes(t, 3, b3, true))

	feed(t, a, sim.write(t, 100, []byte(h2TestPreface))...)
	c1 := sim.write(t, 110, w1)
	if len(c1) != 3 {
		t.Fatalf("setup: %d chunks, want 3", len(c1))
	}
	feed(t, a, c1[0], c1[2]) // c1[1] never arrives
	feed(t, a, sim.write(t, 120, req3)...)
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
	wantCounts(t, a.Stats(), 2, 0, 1, 0)
}

// TestMisalignedWriteDoesNotSwallowLaterRequests: an adversarial
// dispatch order, with a body heavy in bytes 0x00-0x09. The successor W120 names the
// re-fire W115 as Prev, which arrives after W120's first chunk, so W120 is read from a
// position that is not a frame start, and its bytes parse as a plausible frame header
// whose length swallows W130 (/three), which is then lost uncounted (an earlier version
// accounted for 2 of 3). A misaligned header must be rejected (it isn't one a client sends), the rest
// of that write dropped, and every request still counted.
func TestMisalignedWriteDoesNotSwallowLaterRequests(t *testing.T) {
	var sc permScenario
	for _, s := range permScenarios(t, binaryBody(1, true)) {
		if s.name == "big frame tail over two chunks + re-fire" {
			sc = s
		}
	}
	a, out := newTestAdapterOut(Config{})
	feed(t, a, sc.pre...)
	for _, i := range []int{0, 2, 1, 3, 4, 5} { // W110, W120[0], W115 (re-fire), W120[1], W130, ctl
		if err := a.HandleChunk(sc.events[i].chunk); err != nil {
			t.Fatal(err)
		}
	}
	for _, ch := range sc.post { // the final requests (see permBuilder.finals)
		if err := a.HandleChunk(ch); err != nil {
			t.Fatal(err)
		}
	}
	a.Finish()
	for path, body := range recordBodies(t, out) {
		if !bytes.Equal(sc.want[path], body) {
			t.Errorf("%s emitted with a body that differs from what was sent", path)
		}
	}
	s := a.Stats()
	if sum := s.Emitted + s.LostStreams + s.OutOfOrder + s.Partial; sum != int64(len(sc.want)) {
		t.Fatalf("accounted %d (%+v), want %d", sum, s, len(sc.want))
	}
}

// TestPlausibleClientFrame: the frame-header check rejects headers no HTTP/2 client
// sends and accepts every valid client frame, including DATA frames above the default
// 16KiB (peers raise SETTINGS_MAX_FRAME_SIZE; recorded Go client traffic has 100KB ones).
func TestPlausibleClientFrame(t *testing.T) {
	c := &conn{maxSid: 41}
	for _, tc := range []struct {
		name          string
		length        uint32
		typ, flags    byte
		reserved      bool
		sid           uint32
		wantPlausible bool
	}{
		{"DATA", 16384, 0x0, 0x1, false, 41, true},
		{"large DATA", 102392, 0x0, 0x0, false, 41, true},
		{"HEADERS next stream", 200, 0x1, 0x4, false, 43, true},
		{"CONTINUATION", 100, 0x9, 0x4, false, 43, true},
		{"SETTINGS", 18, 0x4, 0x0, false, 0, true},
		{"SETTINGS ack", 0, 0x4, 0x1, false, 0, true},
		{"PING", 8, 0x6, 0x0, false, 0, true},
		{"WINDOW_UPDATE conn", 4, 0x8, 0x0, false, 0, true},
		{"WINDOW_UPDATE stream", 4, 0x8, 0x0, false, 41, true},
		{"RST_STREAM", 4, 0x3, 0x0, false, 41, true},
		{"PRIORITY", 5, 0x2, 0x0, false, 41, true},
		{"GOAWAY", 8, 0x7, 0x0, false, 0, true},
		{"a 14MB GOAWAY", 14137080, 0x7, 0x0, false, 7, false},
		{"DATA on stream 0", 10, 0x0, 0x0, false, 0, false},
		{"HEADERS on an even (server) stream", 10, 0x1, 0x4, false, 42, false},
		{"HEADERS far beyond any stream seen", 10, 0x1, 0x4, false, 41 + 2*maxSidJump + 2, false},
		{"PUSH_PROMISE", 10, 0x5, 0x4, false, 41, false},
		{"unknown type", 10, 0xa, 0x0, false, 41, false},
		{"reserved bit", 10, 0x0, 0x0, true, 41, false},
		{"PING wrong length", 9, 0x6, 0x0, false, 0, false},
		{"SETTINGS not a multiple of 6", 7, 0x4, 0x0, false, 0, false},
		{"SETTINGS ack with payload", 6, 0x4, 0x1, false, 0, false},
		{"WINDOW_UPDATE wrong length", 5, 0x8, 0x0, false, 0, false},
	} {
		if got := plausibleClientFrame(c, tc.length, tc.typ, tc.flags, tc.reserved, tc.sid); got != tc.wantPlausible {
			t.Errorf("%s: plausible = %v, want %v", tc.name, got, tc.wantPlausible)
		}
	}
}

// TestResyncDropsRestOfWriteAndTaints (rule 2): a write that turns out not to start on
// a frame boundary is dropped from that point to its last chunk, and the requests in
// flight -- whose bytes it may have carried -- are dropped and counted, not completed
// from later writes. (The next write re-anchors together with its successor.)
func TestResyncDropsRestOfWriteAndTaints(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "conn-1"}
	b1 := jsonBody(3000, 1)
	h1 := headersFrameBytes(t, 1, enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true)
	garbage := bytes.Repeat([]byte{0xff}, 2*ecaptureMaxChunk+100) // not a frame header anywhere
	b3 := jsonBody(1000, 3)
	req3 := concatBytes(headersFrameBytes(t, 3, enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true), dataFrameBytes(t, 3, b3, true))

	feed(t, a, sim.write(t, 100, concatBytes([]byte(h2TestPreface), h1))...)
	w := sim.write(t, 110, garbage) // 3 chunks: the first resyncs, the rest must be dropped
	feed(t, a, w...)
	feed(t, a, sim.write(t, 120, concatBytes(dataFrameBytes(t, 1, b1, true), req3))...)
	b5 := jsonBody(1005, 5)
	feed(t, a, sim.write(t, 130, clRequest(t, enc, 5, "/five", b5))...)
	a.Finish()

	wantExactly(t, recordBodies(t, out), map[string][]byte{"/three": b3, "/five": b5})
	if s := a.Stats(); s.ResyncDrops != 1 || s.Emitted != 2 || s.Emitted+s.LostStreams+s.OutOfOrder+s.Partial != 3 {
		t.Fatalf("stats = %+v, want 1 resync, /one dropped and counted, /three and /five emitted", s)
	}
}
