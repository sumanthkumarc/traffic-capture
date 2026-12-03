package grpcdecode

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"strconv"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// h2Frame renders one HTTP/2 frame: 9-byte header (24-bit length, 8-bit type, 8-bit
// flags, 32-bit stream id) followed by payload.
func h2Frame(typ, flags byte, streamID uint32, payload []byte) []byte {
	buf := make([]byte, 9+len(payload))
	length := len(payload)
	buf[0], buf[1], buf[2] = byte(length>>16), byte(length>>8), byte(length)
	buf[3] = typ
	buf[4] = flags
	binary.BigEndian.PutUint32(buf[5:9], streamID)
	copy(buf[9:], payload)
	return buf
}

// hpackEncode encodes an ordered list of header fields into one HPACK block (no
// dynamic-table tricks needed for a single, self-contained request).
func hpackEncode(t *testing.T, fields []hpack.HeaderField) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("hpack encode %+v: %v", f, err)
		}
	}
	return buf.Bytes()
}

// buildLegacyRawDump renders one gor binary-mode record (as legacyRawChunks reads: meta
// line "1 <24-hex id> <ts> <lat>\n" + raw TCP payload of an HTTP/2 connection, here a
// single HEADERS frame (no END_STREAM) followed by one DATA frame carrying the gRPC
// envelope and END_STREAM) -- the "raw" legacy dump shape TestDecodeRawLegacyDump
// exercises end to end through DecodeRaw.
func buildLegacyRawDump(t *testing.T, id string, tsNs int64, method, path, authority string, extraHeaders []hpack.HeaderField, body []byte) []byte {
	t.Helper()
	fields := append([]hpack.HeaderField{
		{Name: ":method", Value: method},
		{Name: ":path", Value: path},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: authority},
	}, extraHeaders...)
	headerBlock := hpackEncode(t, fields)

	const streamID = 1
	const flagEndHeaders = 0x4
	const flagEndStream = 0x1

	var payload bytes.Buffer
	payload.Write(h2Frame(0x1 /* HEADERS */, flagEndHeaders, streamID, headerBlock))
	payload.Write(h2Frame(0x0 /* DATA */, flagEndStream, streamID, body))

	var rec bytes.Buffer
	rec.WriteString("1 " + id + " ")
	rec.WriteString(strconv.FormatInt(tsNs, 10))
	rec.WriteString(" 0\n")
	rec.Write(payload.Bytes())
	rec.WriteString("\n🐵🙈🙉\n")
	return rec.Bytes()
}

func TestDecodeRawLegacyDump(t *testing.T) {
	source := loadTestDescriptor(t)
	body, wantReq := mustMarshalSayRequest(t, source, "raw-case", 3, "rw", []string{"r1"})
	envelope := grpcEnvelope(false, body)

	dump := buildLegacyRawDump(t, testConnID, 1700000000000000005, "POST", "/test.Echo/Say", "test-authority",
		[]hpack.HeaderField{{Name: "content-type", Value: "application/grpc"}}, envelope)

	var out bytes.Buffer
	counters, err := DecodeRaw(bytes.NewReader(dump), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRaw: %v", err)
	}
	if want := (Counters{Decoded: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}

	msg, req := decodeOneLine(t, out.Bytes(), 0)
	if msg.Timestamp <= 0 {
		t.Errorf("Timestamp = %d, want > 0", msg.Timestamp)
	}
	if msg.Method != "test.Echo/Say" {
		t.Errorf("Method = %q, want test.Echo/Say", msg.Method)
	}
	if got := msg.Headers["content-type"]; got != "application/grpc" {
		t.Errorf("Headers[content-type] = %q, want application/grpc", got)
	}
	if got := msg.Headers["Host"]; got != "test-authority" {
		t.Errorf("Headers[Host] = %q, want test-authority (from :authority)", got)
	}
	for k := range msg.Headers {
		if k == "authorization" || k == "Authorization" || k[0] == ':' {
			t.Errorf("Headers must never contain pseudo-headers or authorization, got keys %v", msg.Headers)
		}
	}
	if !reflect.DeepEqual(req, wantReq) {
		t.Errorf("Request = %#v, want %#v", req, wantReq)
	}
}
