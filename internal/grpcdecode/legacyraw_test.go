package grpcdecode

import (
	"bytes"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// The legacy dump parser's separator is gor's record terminator, the one the gor sink
// writes.
func TestLegacyRawSeparatorMatchesSink(t *testing.T) {
	if legacyRawSeparator != sink.GorPayloadSeparator {
		t.Errorf("legacyRawSeparator = %q, want sink.GorPayloadSeparator %q", legacyRawSeparator, sink.GorPayloadSeparator)
	}
}

// legacyRawChunks keys a record by the first 16 hex characters of its id (the TCP
// connection; the rest is gor's per-request Ack), skips non-request and malformed
// records, and hands a connection's records over in meta-timestamp order, not file
// order.
func TestLegacyRawChunksParseKeyAndSort(t *testing.T) {
	rec := func(typ, id, ts, payload string) string {
		return typ + " " + id + " " + ts + " 0\n" + payload + legacyRawSeparator
	}
	dump := rec("1", "aaaaaaaaaaaaaaaa00000002", "300", "late") +
		rec("2", "aaaaaaaaaaaaaaaa00000003", "250", "a response") +
		rec("1", "bbbbbbbbbbbbbbbb00000001", "200", "other conn") +
		rec("1", "tooshort", "100", "malformed meta") +
		rec("1", "aaaaaaaaaaaaaaaa00000001", "100", "early\nwith a newline") +
		"1 aaaaaaaaaaaaaaaa00000009 900 0\nno separator at EOF"

	chunks, err := legacyRawChunks(bytes.NewReader([]byte(dump)))
	if err != nil {
		t.Fatalf("legacyRawChunks: %v", err)
	}
	type got struct {
		conn string
		ts   uint64
		data string
	}
	want := []got{
		{"aaaaaaaaaaaaaaaa", 100, "early\nwith a newline"},
		{"bbbbbbbbbbbbbbbb", 200, "other conn"},
		{"aaaaaaaaaaaaaaaa", 300, "late"},
	}
	if len(chunks) != len(want) {
		t.Fatalf("got %d chunks %+v, want %d", len(chunks), chunks, len(want))
	}
	for i, ch := range chunks {
		if g := (got{ch.Conn, ch.TS, string(ch.Data)}); g != want[i] || ch.HasTS || ch.Truncated {
			t.Errorf("chunk %d = %+v (HasTS %v Truncated %v), want %+v", i, g, ch.HasTS, ch.Truncated, want[i])
		}
	}
}

// End to end: a gRPC request split over two records of one connection, written to the
// dump out of timestamp order (DATA before HEADERS), still decodes, because the
// records reach the adapter sorted.
func TestDecodeRawSortsByTimestamp(t *testing.T) {
	source := loadTestDescriptor(t)
	body, _ := mustMarshalSayRequest(t, source, "sorted", 1, "s", nil)
	headerBlock := hpackEncode(t, []hpack.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":path", Value: "/test.Echo/Say"},
		{Name: ":scheme", Value: "http"}, {Name: ":authority", Value: "a"},
		{Name: "content-type", Value: "application/grpc"},
	})
	record := func(ts string, payload []byte) []byte {
		return append(append([]byte("1 "+testConnID+" "+ts+" 0\n"), payload...), legacyRawSeparator...)
	}
	var dump []byte
	dump = append(dump, record("1700000000000000020", h2Frame(0x0, 0x1, 1, grpcEnvelope(false, body)))...)
	dump = append(dump, record("1700000000000000010", h2Frame(0x1, 0x4, 1, headerBlock))...)

	var out bytes.Buffer
	counters, err := DecodeRaw(bytes.NewReader(dump), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRaw: %v", err)
	}
	if want := (Counters{Decoded: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
}
