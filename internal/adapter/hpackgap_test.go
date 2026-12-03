package adapter

// Whenever a header block on a connection is skipped
// or lost, the connection's HPACK decoder must start over, so that references to
// dynamic-table entries the lost block inserted (or that later entries were shifted
// past) resolve to "unknown" -- making the request Partial -- instead of silently
// resolving to the wrong entry.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

type parsedRecord struct {
	path    string
	headers map[string]string // lower-cased name -> value
}

func parseRecords(t *testing.T, out *bytes.Buffer) []parsedRecord {
	t.Helper()
	var recs []parsedRecord
	for _, r := range readRecords(t, out) {
		p := r.Payload
		head := string(p[:bytes.Index(p, []byte("\r\n\r\n"))])
		lines := strings.Split(head, "\r\n")
		pr := parsedRecord{path: strings.Fields(lines[0])[1], headers: map[string]string{}}
		for _, l := range lines[1:] {
			if i := strings.Index(l, ": "); i > 0 {
				pr.headers[strings.ToLower(l[:i])] = l[i+2:]
			}
		}
		recs = append(recs, pr)
	}
	return recs
}

// checkNoWrongHeaders fails on any emitted record whose path is not one of paths or
// whose Host/content-type, when present, isn't what every request in these tests sent.
func checkNoWrongHeaders(t *testing.T, recs []parsedRecord, paths map[string]int) {
	t.Helper()
	seen := map[string]int{}
	for _, r := range recs {
		seen[r.path]++
		if _, ok := paths[r.path]; !ok {
			t.Errorf("record emitted with path %q that no request was sent with", r.path)
		}
		if h, ok := r.headers["host"]; ok && h != "bench.local:9443" {
			t.Errorf("record %s: Host %q is a wrong (misaligned HPACK) value", r.path, h)
		}
		if v, ok := r.headers["content-type"]; ok && v != "application/json" {
			t.Errorf("record %s: content-type %q is a wrong (misaligned HPACK) value", r.path, v)
		}
	}
	for p, max := range paths {
		if seen[p] > max {
			t.Errorf("path %s emitted %d times, at most %d requests used it: a later request decoded to it", p, seen[p], max)
		}
	}
}

// gapFillers sends maxPendingBlocks complete requests from ts on, enough for skipGap to
// give up on a missing header block. Their paths are new literals; their other fields
// reference entries of the shared encoder's table.
func gapFillers(t *testing.T, a *Adapter, enc *testHPACKEncoder, firstSid uint32, ts uint64, paths map[string]int) (uint32, uint64) {
	sid := firstSid
	for i := 0; i < maxPendingBlocks; i++ {
		p := fmt.Sprintf("/filler%d", i)
		paths[p] = 1
		feed(t, a, oneChunk(t, "conn-1", ts, h2Request(t, enc, sid, h2Fields(p), jsonBody(100, byte(i)))))
		sid += 2
		ts += 10
	}
	return sid, ts
}

// TestHeaderGapResetsHPACK: blocks 1..N come from one encoder with indexed inserts;
// block k never arrives; the next block re-uses (by index) the :path entry only block k
// inserted. It must not be emitted with a wrong value (Partial instead), and a later
// block made only of literals/static references must be emitted correctly.
func TestHeaderGapResetsHPACK(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"
	paths := map[string]int{"/p1": 1}

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h2Request(t, enc, 1, h2Fields("/p1"), jsonBody(100, 1))),
	)
	_ = h2Request(t, enc, 3, h2Fields("/p2"), jsonBody(100, 2)) // block k: encoded (inserts :path /p2), never delivered
	reuse := h2Request(t, enc, 5, h2Fields("/p2"), jsonBody(100, 3))
	if !bytes.Contains(reuse[:20], []byte{0xbe}) { // 0xbe = indexed field 62 (newest dynamic entry)
		t.Fatalf("setup: block for sid 5 does not reference the newest dynamic entry: % x", reuse[:20])
	}
	feed(t, a, oneChunk(t, u, 130, reuse))
	sid, ts := gapFillers(t, a, enc, 7, 140, paths)

	fresh := newTestHPACKEncoder() // literal/static only, from the decoder's point of view
	feed(t, a, oneChunk(t, u, ts, h2Request(t, fresh, sid, h2Fields("/fresh"), jsonBody(100, 4))))
	paths["/fresh"] = 1

	recs := parseRecords(t, out)
	checkNoWrongHeaders(t, recs, paths)
	var gotFresh *parsedRecord
	for i := range recs {
		if recs[i].path == "/fresh" {
			gotFresh = &recs[i]
		}
	}
	if gotFresh == nil || gotFresh.headers["host"] != "bench.local:9443" || gotFresh.headers["content-type"] != "application/json" {
		t.Errorf("literal/static-only block after the gap not emitted correctly: %+v", gotFresh)
	}
	s := a.Stats()
	if s.HdrGaps != 1 {
		t.Fatalf("stats = %+v, want HdrGaps=1", s)
	}
	// 68 requests: /p1, the 64 fillers and /fresh emitted; the re-use of block k's
	// entry Partial; block k itself lost.
	wantCounts(t, s, int64(len(paths)), 1, 1, 0)
}

// TestSplicedHeadersFrameResetsHPACK: the order.go path. A >16KB HEADERS frame is cut
// at a chunk boundary by a later write and dropped; its header block (and its inserts)
// is lost, so once skipGap gives up on that stream the decoder must start over.
func TestSplicedHeadersFrameResetsHPACK(t *testing.T) {
	a, out := newTestAdapterOut(Config{})
	enc := newTestHPACKEncoder()
	const u = "conn-1"
	paths := map[string]int{"/p1": 1}

	feed(t, a,
		oneChunk(t, u, 100, []byte(h2TestPreface)),
		oneChunk(t, u, 110, h2Request(t, enc, 1, h2Fields("/p1"), jsonBody(100, 1))),
	)
	big := hpack.HeaderField{Name: "x-big", Value: strings.Repeat("v", 20000)}
	h3 := writeChunks(t, u, 120, headersFrameBytes(t, 3, enc.block(t, h2Fields("/p3", big)), true, true))
	if len(h3) != 2 {
		t.Fatalf("setup: %d chunks, want 2", len(h3))
	}
	reuse := h2Request(t, enc, 5, h2Fields("/p3"), jsonBody(100, 3)) // :path /p3 by index
	feed(t, a, h3[0], oneChunk(t, u, 130, reuse), h3[1])
	sid, ts := gapFillers(t, a, enc, 7, 140, paths)
	feed(t, a, oneChunk(t, u, ts, h2Request(t, newTestHPACKEncoder(), sid, h2Fields("/fresh"), jsonBody(100, 4))))
	paths["/fresh"] = 1

	checkNoWrongHeaders(t, parseRecords(t, out), paths)
	s := a.Stats()
	if s.HdrGaps != 1 {
		t.Fatalf("stats = %+v, want HdrGaps=1", s)
	}
	// 68 requests: /p1, the 64 fillers and /fresh emitted; the re-use of sid 3's entry
	// Partial; sid 3 (its spliced header block dropped, then skipped) lost.
	wantCounts(t, s, int64(len(paths)), 1, 1, 0)
}
