package grpcdecode

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fullstorydev/grpcurl"
	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/dynamic"
)

// testdataProtoDir resolves testdata/proto relative to this test file, regardless of
// the working directory `go test` is run from.
func testdataProtoDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// this file lives at <repoRoot>/internal/grpcdecode/testutil_test.go
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "proto")
}

// loadTestDescriptor loads test.proto (package test; service Echo) via
// LoadDescriptorSource. test.proto imports nothing outside proto3 built-ins, so an
// empty, unused well-known path is safe here: no network access ever happens in this
// test package.
func loadTestDescriptor(t *testing.T) grpcurl.DescriptorSource {
	t.Helper()
	source, err := LoadDescriptorSource(testdataProtoDir(t), t.TempDir())
	if err != nil {
		t.Fatalf("LoadDescriptorSource: %v", err)
	}
	return source
}

// sayRequestDescriptor returns test.Echo/Say's input message descriptor.
func sayRequestDescriptor(t *testing.T, source grpcurl.DescriptorSource) *desc.MessageDescriptor {
	t.Helper()
	md, err := source.FindSymbol("test.Echo.Say")
	if err != nil {
		t.Fatalf("FindSymbol(test.Echo.Say): %v", err)
	}
	methodDesc, ok := md.(*desc.MethodDescriptor)
	if !ok {
		t.Fatalf("test.Echo.Say is not a method descriptor: %T", md)
	}
	return methodDesc.GetInputType()
}

// mustMarshalSayRequest builds a test.SayRequest via a dynamic message constructed
// from the descriptor (no generated code), sets every field so none are left at their
// zero value (which jsonpb would otherwise omit), and returns its protobuf-encoded
// bytes plus the JSON object Decode's output is expected to produce for it.
func mustMarshalSayRequest(t *testing.T, source grpcurl.DescriptorSource, message string, count int32, nestedID string, tags []string) (protoBytes []byte, expectedJSON map[string]any) {
	t.Helper()
	reqDesc := sayRequestDescriptor(t, source)
	msg := dynamic.NewMessage(reqDesc)

	if err := msg.TrySetFieldByName("message", message); err != nil {
		t.Fatalf("set message: %v", err)
	}
	if err := msg.TrySetFieldByName("count", count); err != nil {
		t.Fatalf("set count: %v", err)
	}

	nestedDesc := reqDesc.FindFieldByName("nested").GetMessageType()
	nested := dynamic.NewMessage(nestedDesc)
	if err := nested.TrySetFieldByName("id", nestedID); err != nil {
		t.Fatalf("set nested.id: %v", err)
	}
	if err := msg.TrySetFieldByName("nested", nested); err != nil {
		t.Fatalf("set nested: %v", err)
	}

	for _, tag := range tags {
		if err := msg.TryAddRepeatedFieldByName("tags", tag); err != nil {
			t.Fatalf("add tags: %v", err)
		}
	}

	b, err := msg.Marshal()
	if err != nil {
		t.Fatalf("marshal SayRequest: %v", err)
	}

	tagsAny := make([]any, len(tags))
	for i, tag := range tags {
		tagsAny[i] = tag
	}
	expected := map[string]any{
		"message": message,
		"count":   float64(count),
		"nested":  map[string]any{"id": nestedID},
		"tags":    tagsAny,
	}
	return b, expected
}

// grpcEnvelope wraps msg in the gRPC wire envelope: 1-byte compressed flag, 4-byte
// big-endian length, then the message bytes.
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

// buildRecord renders one tcap-style goreplay request record (meta line + HTTP/1.1
// text + body), exactly the shape DecodeRecords reads via validate.ReadRecords: a
// gor "1" (request) record payload is "<method> <path> HTTP/1.1\r\n" + headers +
// "\r\n" + body, framed by "<type> <id> <ts> <lat>\n...\n🐵🙈🙉\n" the same way
// gor's own --output-file and tcap's adapter.render both do.
func buildRecord(id string, tsNs int64, method, path string, headers map[string]string, body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "1 %s %d 0\n", id, tsNs)
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	for k, v := range headers {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	b.WriteString("\r\n")
	b.Write(body)
	b.WriteString("\n🐵🙈🙉\n")
	return b.Bytes()
}

// decodeOneLine parses line n (0-indexed) of JSONL output into an OutputMessage, and
// its Request field into a generic map for structural comparison.
func decodeOneLine(t *testing.T, out []byte, n int) (OutputMessage, map[string]any) {
	t.Helper()
	lines := bytes.Split(bytes.TrimRight(out, "\n"), []byte("\n"))
	if n >= len(lines) {
		t.Fatalf("want line %d, output has %d lines:\n%s", n, len(lines), out)
	}
	var msg OutputMessage
	if err := json.Unmarshal(lines[n], &msg); err != nil {
		t.Fatalf("unmarshal output line %d: %v\nline: %s", n, err, lines[n])
	}
	var req map[string]any
	if err := json.Unmarshal(msg.Request, &req); err != nil {
		t.Fatalf("unmarshal request JSON: %v\nrequest: %s", err, msg.Request)
	}
	return msg, req
}

func outputLineCount(out []byte) int {
	trimmed := bytes.TrimRight(out, "\n")
	if len(trimmed) == 0 {
		return 0
	}
	return bytes.Count(trimmed, []byte("\n")) + 1
}
