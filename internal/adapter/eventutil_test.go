package adapter

// Test helpers that build ecapture-shaped JSONL lines and raw HTTP/2 byte streams, so
// the adapter tests can feed HandleLine exactly what ecapture's `gotls --text-source
// hook` would produce, without a real capture.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// preambleWithLen wraps raw HTTP/2 bytes in ecapture's text preamble, declaring
// declaredLen as the write's length regardless of how much data actually follows (used
// to simulate a truncated capture).
func preambleWithLen(declaredLen int, data []byte) []byte {
	return []byte(fmt.Sprintf("PID:1, TID:7, Comm:c, FD:3, Tuple:[…], Type:WRITE, Len:%d\nData:\n", declaredLen) + string(data))
}

// preamble wraps raw HTTP/2 bytes in ecapture's text preamble with an accurate length.
func preamble(data []byte) []byte {
	return preambleWithLen(len(data), data)
}

// eventLine builds one ecapture LOG_TYPE_EVENT JSONL line for a connection write.
func eventLine(t *testing.T, uuid string, dstPort int, direction string, payload []byte) []byte {
	t.Helper()
	var ev ecaptureEvent
	ev.LogType = "LOG_TYPE_EVENT"
	ev.EventPayload.Text.UUID = uuid
	ev.EventPayload.Text.DstIP = "127.0.0.1"
	ev.EventPayload.Text.DstPort = dstPort
	ev.EventPayload.Text.Pid = "1"
	ev.EventPayload.Text.Direction = direction
	ev.EventPayload.Text.Payload = base64.StdEncoding.EncodeToString(payload)
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event line: %v", err)
	}
	return b
}

// writeEvent builds a LOG_TYPE_EVENT "write" line carrying h2Bytes, with an accurate
// declared length.
func writeEvent(t *testing.T, uuid string, dstPort int, h2Bytes []byte) []byte {
	t.Helper()
	return eventLine(t, uuid, dstPort, "write", preamble(h2Bytes))
}

// truncatedWriteEvent builds a LOG_TYPE_EVENT "write" line whose preamble declares more
// bytes than h2Bytes actually contains.
func truncatedWriteEvent(t *testing.T, uuid string, dstPort int, declaredLen int, h2Bytes []byte) []byte {
	t.Helper()
	return eventLine(t, uuid, dstPort, "write", preambleWithLen(declaredLen, h2Bytes))
}

// processLogLine builds one ecapture LOG_TYPE_PROCESS_LOG JSONL line with the given
// level and message, matching ecapture's nested run_log JSON-in-a-string shape.
func processLogLine(t *testing.T, level, message string) []byte {
	t.Helper()
	body, err := json.Marshal(ecaptureLogBody{Level: level, Message: message})
	if err != nil {
		t.Fatalf("marshal log body: %v", err)
	}
	line, err := json.Marshal(ecaptureProcessLog{LogType: "LOG_TYPE_PROCESS_LOG", RunLog: string(body)})
	if err != nil {
		t.Fatalf("marshal process log line: %v", err)
	}
	return line
}

// testHPACKEncoder wraps a real hpack.Encoder so a test can build successive header
// blocks on one shared dynamic table, the way a real HTTP/2 client would across
// requests on the same connection.
type testHPACKEncoder struct {
	buf *bytes.Buffer
	enc *hpack.Encoder
}

func newTestHPACKEncoder() *testHPACKEncoder {
	buf := &bytes.Buffer{}
	return &testHPACKEncoder{buf: buf, enc: hpack.NewEncoder(buf)}
}

// block encodes fields as one complete header block, using (and growing) the shared
// dynamic table.
func (e *testHPACKEncoder) block(t *testing.T, fields []hpack.HeaderField) []byte {
	t.Helper()
	e.buf.Reset()
	for _, f := range fields {
		if err := e.enc.WriteField(f); err != nil {
			t.Fatalf("hpack WriteField(%s): %v", f.Name, err)
		}
	}
	out := make([]byte, e.buf.Len())
	copy(out, e.buf.Bytes())
	return out
}

// reqFields returns a minimal set of pseudo-headers for one request, plus any extra
// (regular) headers in arrival order.
func reqFields(method, path, authority string, extra ...hpack.HeaderField) []hpack.HeaderField {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: path},
		{Name: ":authority", Value: authority},
	}
	return append(fields, extra...)
}

func framerBuf() (*bytes.Buffer, *http2.Framer) {
	buf := &bytes.Buffer{}
	return buf, http2.NewFramer(buf, nil)
}

func headersFrameBytes(t *testing.T, sid uint32, block []byte, endStream, endHeaders bool) []byte {
	t.Helper()
	buf, fr := framerBuf()
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: block, EndStream: endStream, EndHeaders: endHeaders}); err != nil {
		t.Fatalf("WriteHeaders: %v", err)
	}
	return buf.Bytes()
}

func continuationFrameBytes(t *testing.T, sid uint32, block []byte, endHeaders bool) []byte {
	t.Helper()
	buf, fr := framerBuf()
	if err := fr.WriteContinuation(sid, endHeaders, block); err != nil {
		t.Fatalf("WriteContinuation: %v", err)
	}
	return buf.Bytes()
}

func dataFrameBytes(t *testing.T, sid uint32, data []byte, endStream bool) []byte {
	t.Helper()
	buf, fr := framerBuf()
	if err := fr.WriteData(sid, endStream, data); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	return buf.Bytes()
}

// h2Request returns the raw HTTP/2 bytes for one request: a HEADERS frame (END_HEADERS
// set, END_STREAM set only if there is no body) and, when body is non-empty, a
// following DATA frame carrying it with END_STREAM set.
func h2Request(t *testing.T, enc *testHPACKEncoder, sid uint32, fields []hpack.HeaderField, body []byte) []byte {
	t.Helper()
	block := enc.block(t, fields)
	if len(body) == 0 {
		return headersFrameBytes(t, sid, block, true, true)
	}
	out := append([]byte{}, headersFrameBytes(t, sid, block, false, true)...)
	return append(out, dataFrameBytes(t, sid, body, true)...)
}

func concatBytes(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
