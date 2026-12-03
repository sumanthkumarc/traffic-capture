package adapter

import (
	"encoding/binary"
	"time"

	"golang.org/x/net/http2/hpack"
)

// The byte-identity golden files under testdata/gor_golden were produced by the
// HTTP/1.1 rendering that predates the sink package (render writing straight to an
// io.Writer), with the clock pinned by goldenClock and each record's random id
// replaced by goldenID(n) for the n-th record written (1-based). The id is the only
// random field of a gor record; every other byte is the old renderer's own.
// TestGorEncodeMatchesLegacyRender replays the same inputs through the sink path
// with Config.IDFunc = goldenIDs() and compares byte for byte.

// goldenFixtures are the recorded ecapture captures (testdata/*.jsonl.gz) replayed
// for the golden comparison.
//
// A golden whose fixture is re-recorded no longer comes from the pre-sink renderer
// (which no longer exists): it pins the sink path's own output, so its byte-identity
// check guards future drift, not legacy parity. h2_start's golden is of this kind
// (fixture re-recorded 2026-12-03). h1_start was not re-recorded: its fixture and
// golden had three index names in request paths replaced in place by same-length
// placeholders (2026-12-03), so its golden is still the pre-sink renderer's output
// with only those bytes changed. To regenerate the goldens after
// re-recording a fixture, run
//
//	TCAP_UPDATE_GOLDEN=1 go test ./internal/adapter/ -run TestGorEncodeMatchesLegacyRender
//
// which writes each fixture's sink-path output to testdata/gor_golden/<name>.gor.gz
// (only goldens whose content changed are rewritten; the parts golden is always
// compared, never written). Without the variable the test compares, as before.
var goldenFixtures = []string{"h2_start", "h1_start"}

// goldenPartsName is the golden file for goldenParts.
const goldenPartsName = "parts"

// goldenClock is a deterministic Config.Now: every call returns 1µs past the previous.
func goldenClock() func() time.Time {
	t := time.Unix(1764547200, 0).UTC()
	return func() time.Time {
		t = t.Add(time.Microsecond)
		return t
	}
}

// goldenID is the n-th id goldenIDs returns (1-based).
func goldenID(n uint32) [12]byte {
	var id [12]byte
	copy(id[:], "gor-gold")
	binary.BigEndian.PutUint32(id[8:], n)
	return id
}

// goldenIDs is a deterministic Config.IDFunc: goldenID(1), goldenID(2), ...
func goldenIDs() func() [12]byte {
	var n uint32
	return func() [12]byte {
		n++
		return goldenID(n)
	}
}

// goldenPartsConfig is the Config the goldenParts are rendered with.
func goldenPartsConfig() Config {
	return Config{DstHost: "bench.local", Now: goldenClock()}
}

func hf(name, value string) hpack.HeaderField { return hpack.HeaderField{Name: name, Value: value} }

// goldenParts are hand-built render inputs covering the rendering rules directly:
// authorization stripping in any case, content-length/transfer-encoding removal and
// recomputation, Host from the authority, header order, the POST/PUT empty-body
// Content-Length, and requests render drops (which must write nothing).
func goldenParts() []requestParts {
	t0 := time.Unix(1764547200, 123456789).UTC()
	grpcBody := []byte{0, 0, 0, 0, 3, 0x0a, 0x01, 'x'}
	return []requestParts{
		{ // GET, authority, both authorization spellings, a stray transfer-encoding
			started: t0, method: "GET", path: "/search?q=a%20b&x=1", authority: "bench.local:9443",
			headers: []hpack.HeaderField{
				hf("user-agent", "bench/1.0"),
				hf("Authorization", "Bearer one"),
				hf("accept", "application/json"),
				hf("authorization", "Bearer two"),
				hf("transfer-encoding", "chunked"),
				hf("x-trace", "a: b , c"),
			},
		},
		{ // POST with an empty body and no authority: Content-Length: 0 is added
			started: t0.Add(time.Millisecond), method: "POST", path: "/empty",
			headers: []hpack.HeaderField{hf("content-type", "application/json")},
		},
		{ // PUT whose declared content-length matches: replaced by the recomputed one
			started: t0.Add(2 * time.Millisecond), method: "PUT", path: "/doc/1", authority: "Bench.Local",
			headers: []hpack.HeaderField{
				hf("Content-Length", "13"),
				hf("content-type", "application/json"),
				hf("X-Unicode", "naïve ✓"),
			},
			body: []byte(`{"a":"b\nc"}` + "\n"),
		},
		{ // gRPC with a valid envelope, an undecodable header left out
			started: t0.Add(3 * time.Millisecond), method: "POST", path: "/pkg.Svc/Call", authority: "bench.local:9443",
			headers: []hpack.HeaderField{
				hf("content-type", "application/grpc"),
				hf("te", "trailers"),
				hf("grpc-timeout", "1S"),
			},
			hdrUnknown: true,
			body:       grpcBody,
		},
		{ // DELETE with a body and no declared length: Content-Length added
			started: t0.Add(4 * time.Millisecond), method: "DELETE", path: "/x", authority: "bench.local",
			body: []byte("bye"),
		},
		{ // HEAD, no headers at all
			started: t0.Add(5 * time.Millisecond), method: "HEAD", path: "/",
		},
		{ // dropped: truncated
			started: t0, method: "GET", path: "/never-1", truncated: true,
		},
		{ // dropped: authority mismatch
			started: t0, method: "GET", path: "/never-2", authority: "other.host:443",
		},
		{ // dropped: partial (no path)
			started: t0, method: "GET",
		},
		{ // dropped: declared content-length disagrees with the body
			started: t0, method: "POST", path: "/never-3",
			headers: []hpack.HeaderField{hf("content-length", "10")}, body: []byte("short"),
		},
		{ // dropped: gRPC body that is not whole envelopes
			started: t0, method: "POST", path: "/never-4",
			headers: []hpack.HeaderField{hf("content-type", "application/grpc+proto")}, body: []byte{0, 0, 0, 0, 9, 1},
		},
		{ // last emitted record: a long body with a separator-like line inside it
			started: t0.Add(6 * time.Millisecond), method: "POST", path: "/tail", authority: "bench.local:9443",
			headers: []hpack.HeaderField{hf("content-type", "text/plain")},
			body:    []byte("line1\n🐵🙈🙉 not at line start\nend"),
		},
	}
}
