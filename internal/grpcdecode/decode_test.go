package grpcdecode

import (
	"bytes"
	"compress/gzip"
	"reflect"
	"strings"
	"testing"

	"github.com/golang/snappy"
)

const testConnID = "0123456789abcdef01234567"

func TestDecodeRecordsUnary(t *testing.T) {
	source := loadTestDescriptor(t)
	body, wantReq := mustMarshalSayRequest(t, source, "hello", 5, "abc", []string{"a", "b"})
	rec := buildRecord(testConnID, 1700000000000000000, "POST", "/test.Echo/Say", map[string]string{
		"content-type":  "application/grpc",
		"authorization": "Basic ZHVtbXk6ZHVtbXk=",
		"x-test":        "v",
	}, grpcEnvelope(false, body))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	want := Counters{Decoded: 1}
	if counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}

	msg, req := decodeOneLine(t, out.Bytes(), 0)
	if msg.Timestamp != 1700000000000000000 {
		t.Errorf("Timestamp = %d, want 1700000000000000000", msg.Timestamp)
	}
	if msg.Method != "test.Echo/Say" {
		t.Errorf("Method = %q, want test.Echo/Say", msg.Method)
	}
	if got := msg.Headers["content-type"]; got != "application/grpc" {
		t.Errorf("Headers[content-type] = %q, want application/grpc", got)
	}
	if got := msg.Headers["x-test"]; got != "v" {
		t.Errorf("Headers[x-test] = %q, want v", got)
	}
	for k := range msg.Headers {
		if k == "authorization" || k == "Authorization" {
			t.Errorf("Headers must never contain authorization, got keys %v", msg.Headers)
		}
	}
	if !reflect.DeepEqual(req, wantReq) {
		t.Errorf("Request = %#v, want %#v", req, wantReq)
	}
}

func TestDecodeMultiMessage(t *testing.T) {
	source := loadTestDescriptor(t)
	body1, want1 := mustMarshalSayRequest(t, source, "first", 1, "n1", []string{"x"})
	body2, want2 := mustMarshalSayRequest(t, source, "second", 2, "n2", []string{"y", "z"})

	var envelopes bytes.Buffer
	envelopes.Write(grpcEnvelope(false, body1))
	envelopes.Write(grpcEnvelope(false, body2))

	rec := buildRecord(testConnID, 1700000000000000001, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc"}, envelopes.Bytes())

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{Decoded: 2}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	if n := outputLineCount(out.Bytes()); n != 2 {
		t.Fatalf("output has %d lines, want 2:\n%s", n, out.Bytes())
	}

	_, req1 := decodeOneLine(t, out.Bytes(), 0)
	if !reflect.DeepEqual(req1, want1) {
		t.Errorf("line 0 Request = %#v, want %#v", req1, want1)
	}
	_, req2 := decodeOneLine(t, out.Bytes(), 1)
	if !reflect.DeepEqual(req2, want2) {
		t.Errorf("line 1 Request = %#v, want %#v", req2, want2)
	}
}

func TestDecodeSnappy(t *testing.T) {
	source := loadTestDescriptor(t)
	body, wantReq := mustMarshalSayRequest(t, source, "snappy-case", 7, "sn", []string{"s1"})

	var compressed bytes.Buffer
	w := snappy.NewBufferedWriter(&compressed)
	if _, err := w.Write(body); err != nil {
		t.Fatalf("snappy write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("snappy close: %v", err)
	}

	rec := buildRecord(testConnID, 1700000000000000002, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc", "grpc-encoding": "snappy"},
		grpcEnvelope(true, compressed.Bytes()))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{Decoded: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	_, req := decodeOneLine(t, out.Bytes(), 0)
	if !reflect.DeepEqual(req, wantReq) {
		t.Errorf("Request = %#v, want %#v", req, wantReq)
	}
}

func TestDecodeGzip(t *testing.T) {
	source := loadTestDescriptor(t)
	body, wantReq := mustMarshalSayRequest(t, source, "gzip-case", 9, "gz", []string{"g1", "g2"})

	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(body); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	rec := buildRecord(testConnID, 1700000000000000003, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc", "grpc-encoding": "gzip"},
		grpcEnvelope(true, compressed.Bytes()))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{Decoded: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	_, req := decodeOneLine(t, out.Bytes(), 0)
	if !reflect.DeepEqual(req, wantReq) {
		t.Errorf("Request = %#v, want %#v", req, wantReq)
	}
}

func TestDecodeUnknownMethodCounted(t *testing.T) {
	source := loadTestDescriptor(t)
	rec := buildRecord(testConnID, 1700000000000000004, "POST", "/test.Echo/Nope",
		map[string]string{"content-type": "application/grpc"},
		grpcEnvelope(false, []byte("doesn't matter, method lookup fails first")))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{UnknownMethod: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	if out.Len() != 0 {
		t.Errorf("output should be empty for an unknown method, got:\n%s", out.Bytes())
	}
}

// TestDecodeDropsAnyCredentialHeader: every record.CredentialHeaders header, in any
// case, is dropped defensively on both paths into the output -- a rendered record
// (DecodeRecords -> parseRenderedRequest) and Decode's own header copy -- while other
// headers are kept.
func TestDecodeDropsAnyCredentialHeader(t *testing.T) {
	const secret = "s3cr3t-credential-value"
	source := loadTestDescriptor(t)
	body, _ := mustMarshalSayRequest(t, source, "hello", 5, "abc", []string{"a", "b"})
	headers := map[string]string{
		"content-type":         "application/grpc",
		"Authorization":        "Basic " + secret,
		"PROXY-AUTHORIZATION":  "Basic " + secret,
		"X-Amz-Security-Token": secret,
		"x-amz-date":           "20261201T000000Z",
	}
	check := func(what string, got map[string]string) {
		t.Helper()
		for k, v := range got {
			switch strings.ToLower(k) {
			case "authorization", "proxy-authorization", "x-amz-security-token":
				t.Errorf("%s: output carries credential header %q", what, k)
			}
			if strings.Contains(v, secret) {
				t.Errorf("%s: output header %q carries a credential value", what, k)
			}
		}
		if got["x-amz-date"] == "" || got["content-type"] != "application/grpc" {
			t.Errorf("%s: non-credential headers not kept; keys %v", what, keys(got))
		}
	}

	var out bytes.Buffer
	rec := buildRecord(testConnID, 1700000000000000000, "POST", "/test.Echo/Say", headers, grpcEnvelope(false, body))
	if _, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, &out); err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if bytes.Contains(out.Bytes(), []byte(secret)) {
		t.Errorf("DecodeRecords output carries a credential value")
	}
	msg, _ := decodeOneLine(t, out.Bytes(), 0)
	check("DecodeRecords", msg.Headers)

	direct, err := Decode(1, "/test.Echo/Say", headers, body, source)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	check("Decode", direct.Headers)
}

// keys lists a header map's names (never its values: a failure must not print one).
func keys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}
