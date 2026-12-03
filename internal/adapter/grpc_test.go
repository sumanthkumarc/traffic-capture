package adapter

// Regression tests: the source-neutral Chunk API (HandleChunk) and the gRPC
// envelope integrity rule that replaces part of render's declared-content-length drop
// for gRPC bodies assembled without a Content-Length header.

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// grpcEnvelope returns one gRPC length-prefixed message envelope: a 1-byte compressed
// flag, a 4-byte big-endian message length, and the message itself.
func grpcEnvelope(compressed bool, msg []byte) []byte {
	var flag byte
	if compressed {
		flag = 1
	}
	hdr := make([]byte, 5)
	hdr[0] = flag
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(msg)))
	return append(hdr, msg...)
}

// grpcFields returns header fields for a gRPC request: POST, the given path, and a
// "content-type: application/grpc" header (never a content-length -- gRPC's framing
// lives in the envelope instead).
func grpcFields(path string, extra ...hpack.HeaderField) []hpack.HeaderField {
	all := append([]hpack.HeaderField{{Name: "content-type", Value: "application/grpc"}}, extra...)
	return reqFields("POST", path, "bench.local:9443", all...)
}

// TestGRPCMultiWriteEnvelopeOK: a 40KB gRPC message, with no content-length, arrives as
// three separate DATA writes (distinct TS, so dataWrites > 1 and the old multi-write
// rule would have dropped it). It is emitted once with the exact envelope bytes.
func TestGRPCMultiWriteEnvelopeOK(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "grpc-conn-1"

	msg := jsonBody(40*1024, 7) // varying bytes: a uniform-byte body would make the two
	// outer 1/3 chunks byte-identical, tripping parseFrames's DATA-frame dedup (an
	// unrelated, documented limitation -- see its comment) instead of exercising the
	// gRPC envelope rule this test is about.
	env := grpcEnvelope(false, msg)
	third := len(env) / 3

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/M")), false, true)),
		oneChunk(t, u, 120, dataFrameBytes(t, 1, env[:third], false)),
		oneChunk(t, u, 130, dataFrameBytes(t, 1, env[third:2*third], false)),
		oneChunk(t, u, 140, dataFrameBytes(t, 1, env[2*third:], true)),
	)

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	body := recs[0].Payload[bytes.Index(recs[0].Payload, []byte("\r\n\r\n"))+4:]
	if !bytes.Equal(body, env) {
		t.Errorf("body mismatch: got %d bytes, want %d bytes equal to the envelope", len(body), len(env))
	}
	wantCounts(t, a.Stats(), 1, 0, 0, 0)
	if a.Stats().GRPCBadEnvelope != 0 {
		t.Errorf("GRPCBadEnvelope = %d, want 0", a.Stats().GRPCBadEnvelope)
	}
}

// TestGRPCInterleavedStreams: two gRPC streams interleaved on one connection -- each
// emitted record's :path must pair with its own body, never the other stream's.
func TestGRPCInterleavedStreams(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	envA := grpcEnvelope(false, []byte("hello-from-A"))
	envB := grpcEnvelope(false, []byte("hello-from-B"))

	raw := concatBytes(
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/A")), false, true),
		headersFrameBytes(t, 3, enc.block(t, grpcFields("/a.S/B")), false, true),
		dataFrameBytes(t, 3, envB, false),
		dataFrameBytes(t, 1, envA, true),
		dataFrameBytes(t, 3, nil, true),
	)
	feed(t, a, writeEvent(t, "conn-interleave", 0, raw))

	got := recordBodies(t, out)
	wantExactly(t, got, map[string][]byte{"/a.S/A": envA, "/a.S/B": envB})
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2: %v", len(got), got)
	}
	if a.Stats().GRPCBadEnvelope != 0 {
		t.Errorf("GRPCBadEnvelope = %d, want 0", a.Stats().GRPCBadEnvelope)
	}
}

// TestGRPCBadEnvelopeDropped: an envelope that declares a 100-byte message but only 90
// bytes follow is never emitted (would be a corrupt record), and is counted in the new
// Stats.GRPCBadEnvelope -- not silently absorbed into Emitted or left out of the
// accounting identity.
func TestGRPCBadEnvelopeDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	badEnv := make([]byte, 5+90)
	binary.BigEndian.PutUint32(badEnv[1:5], 100) // declares 100 bytes; only 90 follow
	for i := range badEnv[5:] {
		badEnv[5+i] = 0x11
	}

	raw := concatBytes(
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/Bad")), false, true),
		dataFrameBytes(t, 1, badEnv, true),
	)
	feed(t, a, writeEvent(t, "conn-bad-env", 0, raw))

	if recs := readRecords(t, out); len(recs) != 0 {
		t.Fatalf("got %d records, want 0", len(recs))
	}
	if a.Stats().GRPCBadEnvelope != 1 {
		t.Errorf("GRPCBadEnvelope = %d, want 1", a.Stats().GRPCBadEnvelope)
	}
	// The identity (Emitted+Partial+AuthorityMismatch+LostStreams+OutOfOrder==Requests)
	// must still hold: a bad-envelope drop also lands in LostStreams.
	wantCounts(t, a.Stats(), 0, 0, 1, 0)
}

// TestGRPCCompressedFlagPreserved: the envelope's compressed-message flag (and the
// message bytes themselves) are forwarded exactly as captured -- never decompressed or
// otherwise reinterpreted.
func TestGRPCCompressedFlagPreserved(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	env := grpcEnvelope(true, []byte("opaque-compressed-payload"))

	raw := concatBytes(
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/C")), false, true),
		dataFrameBytes(t, 1, env, true),
	)
	feed(t, a, writeEvent(t, "conn-compressed", 0, raw))

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	body := recs[0].Payload[bytes.Index(recs[0].Payload, []byte("\r\n\r\n"))+4:]
	if !bytes.Equal(body, env) {
		t.Errorf("body mismatch: got %x, want %x (compressed flag %d must survive)", body, env, env[0])
	}
}

// TestGRPCMultipleMessagesOneStream: three gRPC envelopes arriving in one DATA write
// are emitted as a single record whose body is all three, concatenated.
func TestGRPCMultipleMessagesOneStream(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()

	e1 := grpcEnvelope(false, []byte("one"))
	e2 := grpcEnvelope(false, []byte("two"))
	e3 := grpcEnvelope(false, []byte("three"))
	body := concatBytes(e1, e2, e3)

	raw := concatBytes(
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/Multi")), false, true),
		dataFrameBytes(t, 1, body, true),
	)
	feed(t, a, writeEvent(t, "conn-multi-msg", 0, raw))

	recs := readRecords(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	got := recs[0].Payload[bytes.Index(recs[0].Payload, []byte("\r\n\r\n"))+4:]
	if !bytes.Equal(got, body) {
		t.Errorf("body mismatch: got %d bytes, want %d bytes (3 envelopes concatenated)", len(got), len(body))
	}
}

// TestNonGRPCMultiWriteStillDropped pins the unchanged half of the :435 rule: a
// non-gRPC body assembled from more than one DATA write, with no content-length, is
// still dropped (never checked against the new gRPC envelope rule).
func TestNonGRPCMultiWriteStillDropped(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "non-grpc-conn-1"

	p1, p2 := jsonBody(2000, 1), jsonBody(2000, 2)
	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, headersFrameBytes(t, 1, enc.block(t, h2Fields("/one")), false, true)), // application/json, no content-length
		oneChunk(t, u, 120, dataFrameBytes(t, 1, p1, false)),
		oneChunk(t, u, 130, dataFrameBytes(t, 1, p2, true)),
	)

	if recs := readRecords(t, out); len(recs) != 0 {
		t.Fatalf("got %d records, want 0", len(recs))
	}
	wantCounts(t, a.Stats(), 0, 0, 1, 0)
	if a.Stats().GRPCBadEnvelope != 0 {
		t.Errorf("GRPCBadEnvelope = %d, want 0", a.Stats().GRPCBadEnvelope)
	}
}

// TestHandleChunkMatchesEvents: the same HTTP/2 bytes, fed once through the ecapture
// event path (HandleLine -> handleEvent -> HandleChunk) and once directly through
// HandleChunk, produce byte-identical emitted request content (method/path/headers/
// body -- the parts of the record that don't depend on the random record id or wall
// clock that render stamps on each record independently).
func TestHandleChunkMatchesEvents(t *testing.T) {
	enc := newTestHPACKEncoder()
	body := []byte(`{"q":1}`)
	raw := concatBytes(
		[]byte(h2TestPreface),
		h2Request(t, enc, 1, reqFields("POST", "/one", "bench.local:9443"), body),
	)

	aEvent, outEvent := newTestAdapterOut(Config{})
	if err := aEvent.HandleLine(writeEvent(t, "c1", 0, raw)); err != nil {
		t.Fatalf("HandleLine: %v", err)
	}

	aChunk, outChunk := newTestAdapterOut(Config{})
	if err := aChunk.HandleChunk(Chunk{Conn: "c1", Data: raw}); err != nil {
		t.Fatalf("HandleChunk: %v", err)
	}

	eventRecs := readRecords(t, outEvent)
	chunkRecs := readRecords(t, outChunk)
	if len(eventRecs) != 1 || len(chunkRecs) != 1 {
		t.Fatalf("got %d event records, %d chunk records, want 1 each", len(eventRecs), len(chunkRecs))
	}
	if !bytes.Equal(eventRecs[0].Payload, chunkRecs[0].Payload) {
		t.Errorf("event path and chunk path produced different request content:\nevent: %q\nchunk: %q", eventRecs[0].Payload, chunkRecs[0].Payload)
	}
}

// TestNoTSResyncTaintsInFlight: on a connection whose chunks carry no timestamp (the
// plain source: gor's raw capture gives no loss signal), a hole in the byte stream is
// only seen when the bytes after it fail the frame-header check. The parse position
// was wrong, so every request in flight is dropped and counted in LostStreams. Here
// the middle DATA frame of /a.S/Hole is missing (its tail arrives instead), and the
// final DATA frame then completes the request with two valid envelopes; emitting it
// would send a request with a message missing. A request that starts after the resync
// on a frame boundary (/a.S/After) is still emitted.
func TestNoTSResyncTaintsInFlight(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "plain-hole-conn"

	env1 := grpcEnvelope(false, []byte("first"))
	env3 := grpcEnvelope(false, []byte("third"))
	envAfter := grpcEnvelope(false, []byte("after"))
	hole := bytes.Repeat([]byte{0xff}, 40) // mid-frame bytes: reserved bit set, not a frame header

	for _, d := range [][]byte{
		[]byte(h2TestPreface),
		headersFrameBytes(t, 1, enc.block(t, grpcFields("/a.S/Hole")), false, true),
		dataFrameBytes(t, 1, env1, false),
		hole,
		dataFrameBytes(t, 1, env3, true),
		concatBytes(
			headersFrameBytes(t, 3, enc.block(t, grpcFields("/a.S/After")), false, true),
			dataFrameBytes(t, 3, envAfter, true),
		),
	} {
		if err := a.HandleChunk(Chunk{Conn: u, Data: d}); err != nil {
			t.Fatal(err)
		}
	}
	a.Finish()

	recs := readRecords(t, out)
	if len(recs) != 1 || !bytes.Contains(recs[0].Payload, []byte("/a.S/After")) {
		var paths []string
		for _, r := range recs {
			paths = append(paths, string(r.Payload[:bytes.IndexByte(r.Payload, '\n')]))
		}
		t.Fatalf("records = %q, want only /a.S/After", paths)
	}
	if s := a.Stats(); s.ResyncDrops != 1 {
		t.Errorf("ResyncDrops = %d, want 1", s.ResyncDrops)
	}
	wantCounts(t, a.Stats(), 1, 0, 1, 0)
}
