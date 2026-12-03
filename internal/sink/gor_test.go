package sink_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

func TestGorEncodeExactBytes(t *testing.T) {
	r := &record.Request{
		Common: record.Common{
			ID:      [12]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8},
			Started: time.Unix(1764547200, 5),
		},
		Method:    "POST",
		Path:      "/a?b=c",
		Authority: "h:443",
		Headers:   []record.Header{{Name: "content-type", Value: "application/json"}, {Name: "X-B", Value: "2"}},
		Body:      []byte(`{"k":1}`),
	}
	got, err := sink.Gor{}.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	want := "1 deadbeef0102030405060708 1764547200000000005 0\n" +
		"POST /a?b=c HTTP/1.1\r\nHost: h:443\r\ncontent-type: application/json\r\nX-B: 2\r\nContent-Length: 7\r\n\r\n" +
		`{"k":1}` + "\n🐵🙈🙉\n"
	if string(got) != want {
		t.Fatalf("Encode =\n%q\nwant\n%q", got, want)
	}

	get := &record.Request{Method: "GET", Path: "/"}
	got, _ = sink.Gor{}.Encode(get)
	if want := "1 000000000000000000000000 " + fmt.Sprint(time.Time{}.UnixNano()) + " 0\nGET / HTTP/1.1\r\n\r\n\n🐵🙈🙉\n"; string(got) != want {
		t.Fatalf("Encode(GET) = %q, want %q", got, want)
	}
	if (sink.Gor{}).Name() != "gor" {
		t.Fatal("Name")
	}
}

func encodedRequests(n int) ([]*record.Request, []byte) {
	var reqs []*record.Request
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s := sink.WriterSink(bw, sink.Gor{})
	base := time.Unix(1764547200, 0)
	for i := 0; i < n; i++ {
		r := &record.Request{
			Common: record.Common{
				ID:      [12]byte{byte(i >> 8), byte(i)},
				Started: base.Add(time.Duration(i) * time.Millisecond),
			},
			Method: "POST", Path: fmt.Sprintf("/i/%d", i), Authority: "bench.local:9443",
			Headers: []record.Header{{Name: "content-type", Value: "application/json"}},
			Body:    []byte(fmt.Sprintf(`{"i":%d,"s":"line\nbreak"}`, i)),
		}
		if i%3 == 0 {
			r.Body = append(r.Body, '\n') // a body ending in a newline
		}
		reqs = append(reqs, r)
		if err := s.Write(context.Background(), r); err != nil {
			panic(err)
		}
	}
	if err := s.Close(context.Background()); err != nil { // flushes bw
		panic(err)
	}
	return reqs, buf.Bytes()
}

func TestValidateReadsEncoderOutput(t *testing.T) {
	const n = 25
	reqs, out := encodedRequests(n)
	recs, err := validate.ReadRecords(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(recs) != n {
		t.Fatalf("ReadRecords gave %d records, want %d", len(recs), n)
	}
	for i, rec := range recs {
		if rec.Type != '1' || rec.TsNs != reqs[i].Started.UnixNano() || rec.ID != hex.EncodeToString(reqs[i].ID[:]) {
			t.Fatalf("record %d: type %q ts %d id %s", i, rec.Type, rec.TsNs, rec.ID)
		}
	}
	if rep := validate.Check(recs, validate.Options{BodyCheck: "json"}); !rep.OK() {
		t.Fatalf("validate.Check: %+v", rep)
	}
}

// TestWriterSinkCloseFlushes: Close flushes a buffered writer, and writes nothing
// before then if the buffer is large enough.
func TestWriterSinkCloseFlushes(t *testing.T) {
	var buf bytes.Buffer
	bw := bufio.NewWriterSize(&buf, 1<<16)
	s := sink.WriterSink(bw, sink.Gor{})
	if err := s.Write(context.Background(), &record.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("written before Close: %d bytes", buf.Len())
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("Close did not flush")
	}
}

// fakeKind is a test-only, non-HTTP record kind: a Record the gor encoder knows
// nothing about.
type fakeKind struct{ record.Common }

func (*fakeKind) Kind() string { return "fake" }

func TestGorRejectsNonHTTPRecord(t *testing.T) {
	r := &fakeKind{record.Common{Conn: "c1"}}
	b, err := sink.Gor{}.Encode(r)
	if !errors.Is(err, sink.ErrUnsupportedRecord) {
		t.Fatalf("Encode(fake) err = %v, want ErrUnsupportedRecord", err)
	}
	if !strings.Contains(err.Error(), `"fake"`) {
		t.Errorf("Encode(fake) err = %q, want it to name the kind", err)
	}
	if b != nil {
		t.Errorf("Encode(fake) returned %d bytes, want none", len(b))
	}

	var buf bytes.Buffer
	if err := sink.WriterSink(&buf, sink.Gor{}).Write(context.Background(), r); !errors.Is(err, sink.ErrUnsupportedRecord) {
		t.Fatalf("WriterSink.Write(fake) err = %v, want ErrUnsupportedRecord", err)
	}
	if buf.Len() != 0 {
		t.Errorf("WriterSink wrote %d bytes for a rejected record", buf.Len())
	}
}

// kindEncoder is a test encoder that reads a record only through the Record interface.
type kindEncoder struct{ kinds, conns []string }

func (*kindEncoder) Name() string { return "kinds" }

func (e *kindEncoder) Encode(r record.Record) ([]byte, error) {
	e.kinds = append(e.kinds, r.Kind())
	e.conns = append(e.conns, r.Meta().Conn)
	return []byte(r.Kind() + " " + r.Meta().Conn + "\n"), nil
}

func TestWriterSinkPassesAnyKindToEncoder(t *testing.T) {
	var buf bytes.Buffer
	enc := &kindEncoder{}
	if err := sink.WriterSink(&buf, enc).Write(context.Background(), &fakeKind{record.Common{Conn: "conn-7"}}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if len(enc.kinds) != 1 || enc.kinds[0] != "fake" || enc.conns[0] != "conn-7" {
		t.Errorf("encoder saw kinds %v conns %v, want [fake] [conn-7]", enc.kinds, enc.conns)
	}
	if got := buf.String(); got != "fake conn-7\n" {
		t.Errorf("buf = %q, want the encoder's bytes", got)
	}
}
