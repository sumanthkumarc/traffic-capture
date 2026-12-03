package adapter_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
)

// tcpEventLine is one ecapture tcp-module event line (LOG_TYPE_EVENT, as streamed by
// --output tcp://) carrying data in the given direction ("write" or "read"), with the
// TS/Last/Seg/Prev preamble the module emits.
func tcpEventLine(t *testing.T, uuid, direction string, ts uint64, data []byte) []byte {
	t.Helper()
	typ := "WRITE"
	if direction == "read" {
		typ = "READ"
	}
	pre := fmt.Sprintf("PID:1, TID:1, Comm:c, FD:3, Tuple:[127.0.0.1]:1->[127.0.0.1]:2, Type:%s, Last:1, Seg:0, Prev:0, TS:%d, Len:%d\nData:\n", typ, ts, len(data))
	ev := map[string]any{
		"log_type": "LOG_TYPE_EVENT",
		"module":   "tcp",
		"event_payload": map[string]any{
			"capture_format": "CAPTURE_FORMAT_TEXT",
			"text": map[string]any{
				"uuid":      uuid,
				"direction": direction,
				"payload":   base64.StdEncoding.EncodeToString(append([]byte(pre), data...)),
			},
		},
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Direction "both": a registered decoder that wants reads gets the connection's read
// events as DirRead chunks; the built-in HTTP decoders take writes only, as before.
func TestAdapterBothDeliversReadToDecoders(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{Direction: "both", RequireTS: true}, ms)
	for _, line := range [][]byte{
		tcpEventLine(t, "both-echo", "write", 10, []byte("ECHO hello\n")),
		tcpEventLine(t, "both-echo", "read", 11, []byte("+OK\n")),
		tcpEventLine(t, "both-echo", "read", 12, []byte("+OK\n")),
		// Built-ins: an HTTP/1.1 request read on one connection is ignored (no
		// connection, nothing emitted); the same request written on another is emitted.
		tcpEventLine(t, "both-h1-read", "read", 13, []byte("GET /r HTTP/1.1\r\nHost: x\r\n\r\n")),
		tcpEventLine(t, "both-h1-write", "write", 14, []byte("GET /w HTTP/1.1\r\nHost: x\r\n\r\n")),
	} {
		if err := a.HandleLine(line); err != nil {
			t.Fatalf("HandleLine: %v", err)
		}
	}
	c := echoConnFor(t, "echo", "both-echo")
	if c.readFeeds != 2 || c.feeds != 1 {
		t.Errorf("echo conn: readFeeds %d feeds %d, want 2 and 1", c.readFeeds, c.feeds)
	}
	if got := ms.echoLines(); len(got) != 1 || got[0] != "ECHO hello" {
		t.Errorf("echo records %q, want [ECHO hello]", got)
	}
	st := a.Stats()
	if st.Emitted != 1 || st.Conns != 2 || st.ExtConns != 1 {
		t.Errorf("stats %+v: want Emitted=1 (GET /w only), Conns=2 (echo + h1 write), ExtConns=1", st)
	}

	// Direction "write" (the default) never delivers reads, even to a decoder that
	// wants them.
	b := adapter.NewWithSink(adapter.Config{RequireTS: true}, &memSink{})
	for _, line := range [][]byte{
		tcpEventLine(t, "write-echo", "write", 10, []byte("ECHO hi\n")),
		tcpEventLine(t, "write-echo", "read", 11, []byte("+OK\n")),
	} {
		if err := b.HandleLine(line); err != nil {
			t.Fatalf("HandleLine: %v", err)
		}
	}
	if c := echoConnFor(t, "echo", "write-echo"); c.readFeeds != 0 {
		t.Errorf("Direction write: readFeeds %d, want 0", c.readFeeds)
	}
}

// Direction "requests": the built-ins parse read and write streams alike (see
// TestAdapterRequestsModeParsesBothDirections); a registered decoder still learns each
// chunk's true direction.
func TestAdapterRequestsModeDecodersSeeTrueDirection(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{Direction: "requests", RequireTS: true}, ms)
	for _, line := range [][]byte{
		tcpEventLine(t, "req-echo-read", "read", 10, []byte("ECHO in\n")),
		tcpEventLine(t, "req-echo-write", "write", 11, []byte("ECHO out\n")),
		tcpEventLine(t, "req-h1-read", "read", 12, []byte("GET /in HTTP/1.1\r\nHost: x\r\n\r\n")),
		tcpEventLine(t, "req-h1-write", "write", 13, []byte("GET /out HTTP/1.1\r\nHost: x\r\n\r\n")),
	} {
		if err := a.HandleLine(line); err != nil {
			t.Fatalf("HandleLine: %v", err)
		}
	}
	if c := echoConnFor(t, "echo", "req-echo-read"); c.readFeeds != 1 || c.feeds != 0 {
		t.Errorf("read connection: readFeeds %d feeds %d, want 1 and 0", c.readFeeds, c.feeds)
	}
	if c := echoConnFor(t, "echo", "req-echo-write"); c.readFeeds != 0 || c.feeds != 1 {
		t.Errorf("write connection: readFeeds %d feeds %d, want 0 and 1", c.readFeeds, c.feeds)
	}
	if st := a.Stats(); st.Emitted != 2 || st.Conns != 4 || st.ExtConns != 2 {
		t.Errorf("stats %+v: want Emitted=2 (GET /in and GET /out), Conns=4, ExtConns=2", st)
	}
}
